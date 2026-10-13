//! Compiles src/bpf/edr.bpf.c with clang and generates the libbpf-rs
//! skeleton. Needs clang with the BPF target (Arch: `pacman -S clang`).
//!
//! Kernel type definitions come from the pinned `vmlinux` crate. To build
//! against headers generated from your own kernel instead:
//!   bpftool btf dump file /sys/kernel/btf/vmlinux format c > /some/dir/vmlinux.h
//!   EDR_VMLINUX_DIR=/some/dir cargo build --release

fn main() {
    #[cfg(feature = "bpf")]
    bpf::build();
}

#[cfg(feature = "bpf")]
mod bpf {
    use libbpf_cargo::SkeletonBuilder;
    use std::env;
    use std::ffi::OsString;
    use std::path::PathBuf;

    const SRC: &str = "src/bpf/edr.bpf.c";
    const HDR: &str = "src/bpf/edr.h";

    pub fn build() {
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("edr.skel.rs");
        let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH");

        let vmlinux_dir = match env::var_os("EDR_VMLINUX_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => vmlinux::include_path_root().join(&arch),
        };
        let target_arch = match arch.as_str() {
            "x86_64" => "x86",
            "aarch64" => "arm64",
            "riscv64" => "riscv",
            "powerpc64" => "powerpc",
            "s390x" => "s390",
            "loongarch64" => "loongarch",
            other => other,
        };

        let mut args: Vec<OsString> = vec![
            "-I".into(),
            vmlinux_dir.into_os_string(),
            format!("-D__TARGET_ARCH_{target_arch}").into(),
            // Newer vmlinux.h files contain anonymous tagged struct members.
            "-fms-extensions".into(),
            "-Wno-microsoft-anon-tag".into(),
            "-Wno-unknown-warning-option".into(),
        ];
        if let Some(extra) = env::var_os("EDR_BPF_CFLAGS") {
            args.extend(extra.to_string_lossy().split_whitespace().map(OsString::from));
        }

        if let Err(e) = SkeletonBuilder::new()
            .source(SRC)
            .clang_args(args)
            .build_and_generate(&out)
        {
            panic!(
                "failed to build the eBPF object ({e:#}).\n\
                 Is clang installed with the BPF target? (Arch: pacman -S clang)\n\
                 To build without kernel support: cargo build --no-default-features"
            );
        }
        println!("cargo:rerun-if-changed={SRC}");
        println!("cargo:rerun-if-changed={HDR}");
        println!("cargo:rerun-if-env-changed=EDR_VMLINUX_DIR");
        println!("cargo:rerun-if-env-changed=EDR_BPF_CFLAGS");
    }
}
