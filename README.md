# Linux eBPF Runtime Security Engine

An endpoint detection and response (EDR) agent for Linux. It watches
security-relevant kernel activity through eBPF, detects suspicious behaviour,
and **changes its own policy at runtime**: it quarantines processes, blocks
executables and network destinations, and raises or lowers a system-wide
posture based on what it has seen. Enforcement happens in the kernel (BPF LSM),
so a blocked operation fails with `-EPERM` even if user space is compromised.

No cloud service and no AI model is involved.

## Layout

```
src/bpf/edr.bpf.c      kernel programs: sensors (tracepoints, fentry) and BPF LSM enforcement
src/bpf/edr.h          kernel <-> user ABI (sizes asserted on both sides)
crates/edr-core        user-space engine: enrichment, detection, adaptive policy, evidence store
crates/edr-agent       `edr` binary: BPF loader, daemon, management CLI
rules/default.toml     detection rules (declarative TOML)
config/edr.toml        agent configuration (every key optional)
scenarios/*.jsonl      recorded attack and benign event streams, replayed in tests
scripts/               install and in-VM simulation helpers
```

Data flow:

```
kernel ring buffer → decode → enrich (process tree) → detect (rules, thresholds)
                                                   → policy (rule actions, risk, posture)
                                                   → BPF maps (enforced in kernel)
                                                   → SQLite evidence store
```

## Adaptive enforcement

Three loops feed the kernel policy:

1. **Rule responses.** A rule can ask for `kill`, `quarantine`, `block_exec`,
   `block_dest` (plus parent variants). Each becomes a policy with a TTL.
2. **Per-process risk.** Each alert adds points (low 10 … critical 100) to the
   process and half to its parent. Scores decay with a half-life. Crossing
   `quarantine_score` or `kill_score` escalates even without a rule asking.
3. **System posture.** Alert pressure across the host raises posture from
   `normal` to `elevated` to `lockdown`. Lockdown adds kernel-wide denials for
   exec from `/tmp`, ptrace, module loads and foreign eBPF loads. It steps back
   down after a quiet period.

Guard rails: PID 1, kernel threads, the agent itself and `protected_comms` are
never killed or quarantined. System binaries are never put on the exec
deny-list (the process is contained instead), so blocking `/usr/bin/bash` can't
brick the machine.

Monitor mode (`--monitor` or `mode = "monitor"`) installs everything but the
kernel only audits, and nothing is killed. Use it first on a new machine.

## Building

Requirements: Rust 1.89+, clang with the BPF target, libelf, zlib, and
`bpftool` optional. On Arch:

```sh
sudo pacman -S rust clang libelf zlib base-devel
```

```sh
cargo build --release           # builds edr with the BPF feature
cargo test                      # unit tests + scenario replays (no root needed)
cargo build --no-default-features   # user-space only: replay and queries, no kernel
```

If your kernel's `vmlinux.h` differs from the pinned one, generate your own
and point the build at it:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/vmlinux/vmlinux.h
EDR_VMLINUX_DIR=/tmp/vmlinux cargo build --release
```

## Running in a VM (virtme-ng / QEMU)

Kernel BPF LSM needs the `bpf` LSM enabled at boot. Build a kernel with
`CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y` (Arch's stock kernel has both).
Boot the VM with:

```sh
vng --run --append "lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
```

Inside the VM:

```sh
sudo ./scripts/install.sh       # build, install /usr/local/bin/edr and /etc/edr
edr check                       # is this kernel ready? prints what's missing
sudo edr run --monitor          # start in audit mode first
# in a second terminal:
./scripts/simulate.sh           # harmless behaviours the rules target
sudo edr alerts                 # what fired, and what the response was
sudo edr alert <id>             # full context, response and evidence trail
sudo edr status                 # posture, counters, riskiest processes
```

Switch to enforcement once the alerts look right:

```sh
sudo edr mode enforce
```

## Operator commands

| Command | Purpose |
| --- | --- |
| `edr alerts [-s high] [--rule ID]` | recent alerts |
| `edr alert <id>` | one alert, its response and evidence |
| `edr events [-k exec] [--blocked]` | stored events |
| `edr policy list [--all]` | active (or historical) policies |
| `edr policy quarantine <pid> [--restrict exec,net]` | contain a process |
| `edr policy block-exec <path>` | deny a binary by inode |
| `edr policy block-ip <addr> [--port N]` | deny a destination |
| `edr policy release <id>` | remove a policy |
| `edr kill <pid>` | SIGKILL through the agent |
| `edr posture [normal\|elevated\|lockdown\|auto]` | set or show posture |
| `edr mode [enforce\|monitor]` | switch modes at runtime |
| `edr risk` | processes ranked by risk |
| `edr audit` | agent and operator action log |
| `edr rules` | list and validate rules |
| `edr replay <file> --check` | run a recorded stream through the engine |

Evidence is stored in `/var/lib/edr/edr.db` (SQLite, WAL). Alerts are also
appended to `/var/lib/edr/alerts.jsonl` for log shippers. The agent protects
its own binary, config and evidence files from writes and deletion, and denies
signals and ptrace aimed at itself. To stop it, use `sudo edr shutdown`.

## Replaying scenarios

`scenarios/` holds recorded event streams for seven attack patterns and one
benign admin session. Each file states its expectations in `# expect:` lines,
and `cargo test` checks all of them. To run one by hand:

```sh
cargo run -p edr-agent -- replay scenarios/ransomware.jsonl --check
```

The replay uses the same engine code as the live agent, with an in-memory
enforcer, so detection logic can be tested without root or a kernel.

## Writing rules

Rules are TOML in `rules/default.toml`. Every condition under `[rule.match]`
must hold. Lists match if any entry matches, and globs use `*` and `?`. See the
comments at the top of the file for the full condition list.

```toml
[[rule]]
id = "EDR-2001"
name = "Example: shell from a web server"
severity = "high"
events = ["exec"]
[rule.match]
exe = ["*/sh", "*/bash"]
parent_comm = ["nginx", "httpd"]
[rule.response]
actions = ["quarantine_parent"]
```

Run `edr rules --file my-rules.toml` to validate a file before using it.

## Limits

- Blocking needs the BPF LSM active. Without it the agent still detects and
  can kill, but the kernel only audits (`edr check` tells you which).
- The rules are signature-style heuristics, not a complete threat model. Expect
  false positives on build tools and package managers; the built-in rules
  already exempt the common ones, and `edr alerts` plus monitor mode is how you
  tune the exemptions.
- Process-tree enrichment depends on seeing fork and exec events. Events lost to
  ring-buffer overflow are counted (`edr status` shows `dropped in kernel`).
- Path names reported for unlink and rename come from watched directories only.
