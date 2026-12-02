//! Small helpers shared across the crate.

use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub fn format_ts(ts_ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ts_ms as i64)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| ts_ms.to_string())
}

/// Shell-style glob: `*` matches any run of characters (including `/`),
/// `?` matches exactly one. Everything else is literal.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn any_glob(patterns: &[String], text: &str) -> bool {
    patterns.iter().any(|p| glob_match(p, text))
}

/// An IPv4 or IPv6 network in CIDR notation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>()?, Some(p.parse::<u8>()?)),
            None => (s.parse::<IpAddr>()?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        anyhow::ensure!(prefix <= max, "prefix /{prefix} too long for {addr}");
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let ip = normalize_ip(*ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) compare as IPv4.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

pub fn is_local_ip(ip: &IpAddr) -> bool {
    let ip = normalize_ip(*ip);
    ip.is_loopback() || ip.is_unspecified()
}

/// The kernel stores `dev_t` as `major << 20 | minor`; `stat(2)` returns the
/// glibc encoding. BPF map keys must use the kernel form.
pub fn kernel_dev(st_dev: u64) -> u32 {
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    ((major << 20) | (minor & 0xfffff)) as u32
}

/// (kernel dev, inode) for a path, following symlinks.
pub fn inode_of(path: &Path) -> std::io::Result<(u32, u64)> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path)?;
    Ok((kernel_dev(md.dev()), md.ino()))
}

/// Expand `*` in individual path segments (e.g. `/home/*/.ssh`). Paths
/// without wildcards are returned as-is if they exist.
pub fn expand_path_glob(pattern: &str) -> Vec<String> {
    let mut current = vec![String::from("/")];
    for seg in pattern.split('/').filter(|s| !s.is_empty()) {
        let mut next = Vec::new();
        for base in &current {
            if seg.contains('*') || seg.contains('?') {
                if let Ok(rd) = std::fs::read_dir(base) {
                    for entry in rd.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if glob_match(seg, &name) {
                            next.push(join(base, &name));
                        }
                    }
                }
            } else {
                next.push(join(base, seg));
            }
        }
        current = next;
    }
    current.sort();
    current
        .into_iter()
        .filter(|p| Path::new(p).exists())
        .collect()
}

fn join(base: &str, name: &str) -> String {
    if base.ends_with('/') {
        format!("{base}{name}")
    } else {
        format!("{base}/{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob_match("*/bash", "/usr/bin/bash"));
        assert!(glob_match("python*", "python3.12"));
        assert!(glob_match("/etc/cron*", "/etc/cron.d/evil"));
        assert!(glob_match("/var/log/*", "/var/log/auth.log"));
        assert!(!glob_match("*/sh", "/usr/bin/bash"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn cidr() {
        let lo = Cidr::parse("127.0.0.0/8").unwrap();
        assert!(lo.contains(&"127.1.2.3".parse().unwrap()));
        assert!(!lo.contains(&"10.0.0.1".parse().unwrap()));
        assert!(lo.contains(&"::ffff:127.0.0.1".parse().unwrap()));
        let v6 = Cidr::parse("fe80::/10").unwrap();
        assert!(v6.contains(&"fe80::1".parse().unwrap()));
        let host = Cidr::parse("10.0.2.2").unwrap();
        assert!(host.contains(&"10.0.2.2".parse().unwrap()));
        assert!(!host.contains(&"10.0.2.3".parse().unwrap()));
        let all = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(&"8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn dev_encoding() {
        // glibc makedev(8, 1) = 0x801; kernel MKDEV(8, 1) = 8 << 20 | 1
        assert_eq!(kernel_dev(0x801), (8 << 20) | 1);
        // makedev(259, 2) = 0x10302
        assert_eq!(kernel_dev(0x10302), (259 << 20) | 2);
    }
}
