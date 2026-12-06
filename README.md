# Linux eBPF Runtime Security Engine

A local Linux endpoint detection and response agent. Kernel sensors produce security events; a Rust engine enriches them, evaluates TOML rules, stores evidence, and updates kernel enforcement maps. Responses include process quarantine, executable and destination blocking, SIGKILL, and adaptive host posture. No cloud service or AI model participates in detection.

**Verification boundary:** Lean 4 proves selected properties of an abstract policy model. TLC checks a finite TLA+ transition system. Rust regressions exercise the implementation, including real BPF maps. These checks do not constitute an end-to-end proof of the Rust/C implementation, Linux kernel, or detection completeness.

## Technology stack

| Layer | Technology | Responsibility |
| --- | --- | --- |
| Kernel | C, eBPF, CO-RE, kernel BTF | Process/security-hook telemetry |
| Enforcement | BPF LSM | Policy-matching operations return `-EPERM` |
| Fallback | fentry and process tracepoints | Observation when enforcement is unavailable |
| Runtime | Rust 2021, Rust 1.89+ | Detection, enrichment, policy, CLI |
| Integration | libbpf-rs/libbpf-cargo 0.27 | Compilation, skeletons, maps, attachment |
| Build | Cargo, Clang BPF target, libelf, zlib | Binary and embedded kernel object |
| Configuration | TOML, serde, regex | Defaults, rule matching, serialization |
| Storage | SQLite/rusqlite 0.37, WAL, JSONL | Events, alerts, policies, audit history |
| Operator interface | clap 4, log/env_logger, Unix socket | Commands and diagnostics |
| Deductive verification | Lean 4.24.0, Std | Parameterized policy-model theorems |
| Temporal verification | TLA+, TLC, Java 17+ | Exhaustive finite-state safety checks |
| Architecture | Graphify | Source graph, communities, interactive HTML |

Cargo.lock pins application dependencies. Kernel headers come from a pinned vmlinux Git revision unless overridden. `lean-toolchain` pins Lean. Formal tools are build/development tools, not runtime dependencies.

## System architecture

```mermaid
flowchart TB
  subgraph Kernel[Linux kernel]
    Hooks[LSM or fentry security hooks]
    Lifecycle[Exec / fork / exit tracepoints]
    Maps[Configuration and policy maps]
    Ring[Ring buffer]
    Maps --> Hooks
    Hooks --> Ring
    Lifecycle --> Ring
  end
  subgraph Agent[Rust agent]
    Collector[Collector and ABI decoder]
    Engine[Engine thread]
    Enrichment[ProcessTable and ancestry]
    Detection[Compiled rules / thresholds / dedup]
    Policy[PolicyManager / risk / posture]
    Adapter[BpfEnforcer]
    Storage[SQLite and JSONL]
    Control[Root-only Unix socket]
    Ring --> Collector --> Engine
    Control --> Engine
    Engine --> Enrichment --> Detection --> Policy
    Policy --> Adapter --> Maps
    Engine --> Storage
  end
  CLI[Operator CLI] --> Control
  CLI --> Storage
  Replay[Scenario replay] --> Engine
```

The engine thread owns process, detection, policy, risk, and evidence state. Collection and management threads forward messages into it. The current message channels are unbounded. Captured boot timestamps become wall-clock milliseconds; kernel device/inode identity remains authoritative even when display paths are resolved later.

`edr-core` holds reusable decisions without libbpf. `edr-agent` implements Linux collection, map writes, signals, startup, and CLI. The `Enforcer` trait connects them. Replay substitutes an in-memory `RecordingEnforcer`, allowing the same engine to process fixtures without root.

### Kernel/userspace boundary

```mermaid
flowchart LR
  subgraph Build[Build environment]
    Cargo[Cargo and Rust]
    Clang[Clang BPF compiler]
    BTF[Kernel type headers]
    BTF --> Clang
    Clang --> Cargo
  end
  subgraph Host[Monitored Linux host]
    Binary[edr binary with embedded BPF object]
    Config[Local TOML configuration and rules]
    KernelBTF[Running kernel BTF]
    Loaded[Loaded programs and maps]
    Files[Local SQLite and JSONL evidence]
    Config --> Binary
    KernelBTF --> Loaded
    Binary --> Loaded
    Binary --> Files
  end
  Cargo --> Binary
```

Kernel programs consult maps rather than interpreting rules. Detection is asynchronous: an initial suspicious operation may complete before userspace installs a response. Once installed, a matching LSM policy can deny operations without a userspace round trip. Blocking requires the relevant hook to have attached successfully.

| Map | Key | Purpose |
| --- | --- | --- |
| `config` | Singleton | Agent identity, mode, posture, self-protection |
| `restricted` | TGID | Inherited process policy ID |
| `restriction_policies` | Policy ID | Active family restriction flags |
| `blocked_exes` | Device/inode | Executable denial |
| `blocked_dests` | Address/family/port | Future connection denial; zero port means all ports |
| `watched_inodes`, `watched_dirs` | Device/inode | Sensor selection |
| `untrusted_dirs` | Device/inode | Posture execution restrictions |
| `protected_inodes` | Device/inode | Agent-file protections |
| `dropped` | Per-CPU singleton | Ring-buffer reservation failures |

The shared event ABI has a 64-byte header and 616-byte total record. Rust size assertions and C static assertions check layout sizes. The BPF object's `LICENSE` symbol declares GPL licensing.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/edr-core/src/config.rs` | Defaults and configuration decoding |
| `event.rs`, `enrich.rs` | Event types, process snapshot, ancestry |
| `rules.rs`, `detect.rs` | Conditions, compilation, windows, deduplication |
| `policy.rs` | Responses, risk, posture, policy lifecycle, Enforcer |
| `pipeline.rs`, `storage.rs` | Engine/control dispatch, SQLite/JSONL |
| `scenario.rs` | Replay and executable expectations |
| `crates/edr-agent/src/main.rs` | CLI dispatch |
| `daemon.rs`, `control.rs` | Threads, startup/shutdown, Unix transport |
| `bpf.rs`, `raw.rs` | Loader, maps, collector, raw ABI decoding |
| `check.rs`, `show.rs` | Capability diagnostics and terminal output |
| `crates/edr-agent/src/bpf/` | Kernel C and shared header |
| `config/`, `rules/` | Example configuration and embedded rules |
| `scenarios/` | Seven JSONL fixtures including benign activity |
| `formal/` | Lean source, TLA+ model/config, verification evidence |
| `graphify-out/` | Graph JSON, analysis, interactive HTML |
| `scripts/` | Installation, simulation, verification utilities |

README.md is the only maintained Markdown document. Code comments are removed. Shell shebangs and JSONL `# expect` directives remain because they control execution/test assertions.

## Event and policy lifecycle

1. Startup reads config/rules, opens storage, loads BPF maps/programs, sets agent identity, populates sensor maps, attaches hooks, and snapshots `/proc`.
2. Events update process ancestry and executable metadata, then acquire parent/user/network context.
3. Every supplied rule condition must match. Optional sliding-window thresholds aggregate hits. A rule/process deduplication window suppresses repeat alerts for 60 seconds.
4. Detections apply explicit responses, add severity risk, escalate processes/parents, and update host alert pressure.
5. Successful map updates produce policy history; alerts include action outcomes and recent process/parent session evidence.
6. Maintenance expires policies, decays risk, relaxes posture, collects exited processes, flushes evidence, and enforces retention.

### Adaptive enforcement

```mermaid
sequenceDiagram
  participant K as Kernel sensor
  participant C as Collector
  participant E as Engine
  participant D as Detector
  participant P as PolicyManager
  participant B as BpfEnforcer
  participant S as Evidence store
  K->>C: Ring-buffer record
  C->>E: Decoded event with captured identity
  E->>D: Enriched event
  D-->>E: Detections after threshold and dedup
  E->>P: Respond and accumulate risk
  P->>B: Install restriction or send signal
  B-->>P: Success or failure
  P-->>E: Action outcome and policy changes
  E->>S: Alert, evidence, policy history
  Note over K,B: Subsequent operations consult installed kernel maps
```

Severity points: info 0, low 10, medium 25, high 50, critical 100. Half the points also go to the parent. Defaults quarantine at 60, kill at 150, and halve scores every 600 seconds. Automatic policies last 3,600 seconds and ordinarily restrict execution/network operations.

Host pressure sums alert points over 600 seconds. Elevated posture starts at 100; lockdown at 250. Elevated controls deny untrusted execution and ptrace; lockdown adds modules and foreign BPF program loads. A 900-second quiet period lowers automatic posture one level. Operators can set a manual posture/TTL or return control to automatic mode.

Forked children inherit a quarantine policy ID. Effective restrictions consult the active-policy map, so revoking an ID disables the family even if a fork races cleanup. Parent exit retains the family policy until TTL/release. Reused parent PIDs receive separate policies. Independently assigned policies survive another family's revocation.

```mermaid
flowchart TB
  Parent[Parent TGID 100] --> ID7[Policy ID 7]
  Child[Inherited child TGID 101] --> ID7
  Grandchild[Inherited grandchild TGID 102] --> ID7
  Independent[Independently quarantined TGID 103] --> ID8[Policy ID 8]
  ID7 --> Revoke[Delete active entry for ID 7]
  Revoke --> Inactive[All ID 7 lookups become inactive]
  ID8 --> Active[ID 8 remains active]
```

```mermaid
stateDiagram-v2
  [*] --> Requested
  Requested --> Active: Kernel update succeeds
  Requested --> Failed: Kernel update fails
  Failed --> Requested: Retry
  Active --> Active: Merge restrictions or extend expiry
  Active --> FamilyActive: Parent exits
  FamilyActive --> Revoking: TTL or explicit release
  Active --> Revoking: TTL or explicit release
  Revoking --> Released: Kernel revoke succeeds
  Revoking --> Retryable: Kernel revoke fails
  Retryable --> Revoking: Retry
  Released --> [*]
```

This lifecycle diagram describes the intended successful/retry paths. Parent exit does not imply that all descendants have exited. A reused parent TGID starts a distinct policy lifecycle.

## Build and installation

Target Linux. Native Windows currently fails on unconditional Unix APIs even with BPF disabled. WSL can run development tests, but does not necessarily provide active BPF LSM enforcement.

Arch Linux prerequisites:

```sh
sudo pacman -S rust clang libelf zlib base-devel
rustup component add rustfmt clippy
cargo build --release --locked
cargo test --workspace --locked
cargo build --no-default-features --locked
```

With distro-managed Rust, install matching rustfmt/clippy packages if rustup is unavailable. The feature-disabled Linux binary supports replay and evidence queries, but cannot collect kernel events. Skeleton generation requires rustfmt.

Custom BTF headers:

```sh
mkdir -p /tmp/vmlinux
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/vmlinux/vmlinux.h
EDR_VMLINUX_DIR=/tmp/vmlinux cargo build --release --locked
```

`EDR_BPF_CFLAGS` supplies extra Clang arguments. `sudo ./scripts/install.sh` builds and installs `/usr/local/bin/edr`, config/rules under `/etc/edr`, and a mode-0700 `/var/lib/edr`. Installation overwrites installed config/rules. Save local edits first. Embedded rules are used unless `agent.rules` selects a file.

## Operation and CLI

```sh
edr check
sudo edr run --monitor
sudo edr status
sudo edr alerts
sudo edr mode enforce
sudo edr shutdown
```

Enforcement requires kernel BTF, BPF LSM support, and `bpf` in the active LSM list. Preserve other required LSMs when changing boot configuration. Loading falls back from LSM to fentry to process tracepoints. Review startup warnings and per-hook attachment failures.

| Command | Purpose |
| --- | --- |
| `run [--monitor] [--no-lsm] [--record FILE]` | Start daemon, optionally record normalized events |
| `check`, `status [--json]` | Host capability and live state |
| `alerts [-n N] [-s high] [--rule ID] [--pid PID] [--json]` | Query alerts |
| `alert ID [--json]` | Full context, evidence, responses |
| `events [-n N] [-k exec] [--pid PID] [--blocked] [--json]` | Stored events |
| `policy list [--all] [--json]` | Live policies or stored history |
| `policy quarantine PID [--restrict exec,net,write] [--ttl SEC]` | Restrict process/future children |
| `policy block-exec PATH [--ttl SEC]` | Block executable inode |
| `policy block-ip ADDRESS [--port N] [--ttl SEC]` | Block future connections |
| `policy release ID` | Revoke policy |
| `kill PID` | Explicit operator SIGKILL |
| `posture [normal\|elevated\|lockdown\|auto] [--ttl SEC]` | Inspect/override posture |
| `mode enforce\|monitor`, `risk [-n N]`, `audit [-n N]` | Runtime management/history |
| `rules [--file PATH]` | Validate/list rules |
| `replay FILE [--check] [--monitor] [--json] [--rules PATH]` | Offline engine replay |
| `shutdown` | Stop daemon and detach programs |

Global options: `--config`, `--socket`, `--db`. The Unix socket defaults to `/run/edr.sock`, mode 0600. Evidence queries read SQLite directly. Monitor mode suppresses automatic kills/kernel denials; explicit operator `kill` calls the enforcer directly and remains destructive.

## Configuration

Every field has a default; unknown keys fail decoding. A missing default config selects defaults; an explicitly named missing config fails.

| Section | Settings |
| --- | --- |
| `agent` | `mode`, `data_dir`, `socket`, `rules`, `ringbuf_mb`, `self_protect` |
| `storage` | `store_events`, `events_retention_days`, `alerts_retention_days`, `alerts_jsonl`, `evidence_per_process` |
| `sensors` | `watch_read`, `watch_write`, `watch_dirs`, `untrusted_exec_dirs` |
| `policy` | TTL/restrictions, score half-life/thresholds, posture window/thresholds/cooldown/controls, protected names, system executable prefixes |

Defaults: enforce, 16 MiB ring buffer, `/var/lib/edr`, seven-day event retention, 90-day alert retention, JSONL enabled, 32 evidence events/process. `security` storage omits ordinary fork/exit and loopback events; `alerts_only` still keeps denied/audited events. Directory watches cover direct children. Sensor inode sets populate at startup.

```toml
[agent]
mode = "monitor"
rules = "/etc/edr/rules.toml"
[policy]
default_ttl_secs = 3600
default_restrict = ["exec", "net"]
```

## Detection rules

Built-in heuristics cover socket-wired shells, shell connections, network parents spawning shells, fresh/untrusted/fileless execution, download pipelines, credentials, persistence, privilege transitions, ptrace, modules/BPF, ransomware renames, log tampering, and enforcement feedback.

All conditions must hold; list entries use any-match semantics. Globs support `*` and `?`, including `/`. Regexes and CIDRs compile on load. Conditions cover process/parent executable/name, ancestors, paths, command line, UID, write/open flags, destinations/ports, execution flags/mtime age, network history, verdict, and denial reason.

```toml
[[rule]]
id = "LOCAL-2001"
name = "Shell from a web server"
severity = "high"
events = ["exec"]
[rule.match]
exe = ["*/sh", "*/bash"]
parent_comm = ["nginx", "httpd"]
[rule.response]
actions = ["quarantine_parent"]
```

Responses: `kill`, `kill_parent`, `quarantine`, `quarantine_parent`, `block_exec`, `block_dest`. Thresholds define `count`, `window_secs`, and process/executable/user/global grouping. Duplicate IDs and invalid enabled-rule expressions fail validation. Tune exemptions on real workload telemetry.

## Evidence and storage

```mermaid
erDiagram
  ALERT ||--o{ EVENT : "embeds recent event evidence in JSON"
  ALERT ||--o{ POLICY : "may originate"
  EVENT {
    integer id
    integer ts_ms
    integer tgid
    text json
  }
  ALERT {
    text id
    text rule_id
    text severity
    text json
  }
  POLICY {
    integer id
    text alert_id
    integer expires_ms
    integer removed_ms
    text json
  }
  AUDIT_LOG {
    integer id
    integer ts_ms
    text kind
    text detail
  }
```

The relationships above are logical associations; SQLite does not declare foreign-key constraints between these tables. Alert evidence embeds event objects, rather than referencing event row IDs. Operator-created policies can have no originating alert.

SQLite WAL stores events, alerts, policies, and audit history. Events batch into transactions. A failed transaction keeps the in-memory batch for retry; successful commit clears it. Alerts include event/context, evidence, responses/outcomes, risk, and posture. Policy merges update persistent restrictions/expiry.

`alerts.jsonl` appends alerts independently of SQLite retention and is not rotated by the agent. Monitor disk usage and arrange external rotation. Row deletion need not reduce allocated database file size. Installer permissions protect the data directory; direct daemon startup depends on existing permissions and umask. In-memory retry does not survive a daemon crash.

## Testing

```sh
cargo test --workspace --locked
sudo -E cargo test --workspace --locked -- --include-ignored
cargo clippy --workspace --all-targets --locked -- -D warnings
git diff --check
cargo run -p edr-agent -- replay scenarios/ransomware.jsonl --check
```

Use a disposable Linux environment for privileged checks. The ignored map regression loads BPF programs/maps without attaching live enforcement hooks. The suite has 35 tests including that check. Scenario `# expect` directives are executable assertions. Replay uses the same engine, but does not emulate syscall timing, attachment, or actual kernel fork inheritance.

`scripts/simulate.sh` uses temporary files, credential reads without retained output, and loopback/TEST-NET addresses. Separate `mv` processes do not reliably meet a per-process ransomware threshold; use the replay fixture for that assertion.

## Formal verification

```mermaid
flowchart LR
  Source[Rust and C implementation] --> Tests[Implementation regression tests]
  Source -. Manual correspondence review .-> Lean[Lean abstract definitions]
  Source -. Manual correspondence review .-> TLA[TLA transition system]
  Lean --> Kernel[Lean kernel checks seven theorems]
  TLA --> TLC[TLC explores finite reachable states]
  TLA --> Mutant[Disable revocation in temporary model]
  Mutant --> Counterexample[TLC must detect invariant violation]
  Kernel --> Evidence[Logs and source hashes]
  TLC --> Evidence
  Counterexample --> Evidence
```

Dashed edges are manual abstraction boundaries. No automatic refinement proof connects the Rust/C implementation to either formal model.

### Lean 4

[`formal/Policy.lean`](formal/Policy.lean) contains seven checked theorems using Lean 4.24.0/Std, without Mathlib, custom axioms, or `sorry`:

| Theorem | Property | Implementation correspondence |
| --- | --- | --- |
| `revoked_family_inactive` | A revoked ID is ineffective for every owner | `restriction_of`, active-policy deletion |
| `revoke_preserves_other_policy` | Another ID's effective state is unchanged | ID-specific lookup/deletion |
| `fork_after_revoke_cannot_escape` | Inheritance after revoke stays inactive | Kernel fork ID inheritance |
| `revoke_after_fork_cannot_escape` | Inheritance before revoke becomes inactive | Shared ID invalidation |
| `monitor_never_records_kill` | Automatic monitor response records no kill | PolicyManager monitor branch |
| `failed_kill_is_retryable` | Failed kill does not mark success | Success-only killed flag |
| `failed_flush_preserves_evidence` | Failed flush retains pending evidence | Store clears after commit |

```sh
elan toolchain install leanprover/lean4:v4.24.0
lean formal/Policy.lean
```

These properties quantify arbitrary natural IDs in the abstract model. They do not prove Rust implements it. Correspondence is manually reviewed and backed by regression tests. `#print axioms` exposes standard Lean `propext`/`Quot.sound` dependencies where used; the flush theorem uses no axioms.

### TLA+ / TLC

[`formal/Quarantine.tla`](formal/Quarantine.tla) models install, fork, revoke, exit, mode changes, and automatic kill recording. The configuration uses three process slots and two non-reused policy IDs. Invariants check type safety, active/revoked disjointness, revoked children inactivity, and monitor kill safety.

TLC completed 32,945 generated states, 2,256 distinct states, depth 12, with no queued states or invariant errors. This establishes safety within that finite model, not an unbounded TLA+ theorem or liveness/fairness proof. TTL is abstracted to revoke; restriction flags to active/inactive; successful map updates to atomic transitions. Numeric overflow, capacity exhaustion, event loss, kernel failures, time decay, and the complete syscall surface are outside scope.

Download [official tla2tools.jar](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0) into `formal/tools/` (ignored by Git), or set `TLA2TOOLS_JAR` for the runner. Record the actual jar hash/version; a release label alone does not identify its bytes.

```sh
python scripts/verify_formal.py
```

The runner checks Lean, runs TLC, then disables revocation in a temporary model and requires an invariant counterexample. Evidence logs and `formal/results.json` contain commands, source hashes, and the TLC jar hash. Direct invocation:

```sh
cd formal
java -XX:+UseParallelGC -cp tools/tla2tools.jar tlc2.TLC -workers 1 -config Quarantine.cfg Quarantine
```

[TLC is an explicit-state model checker](https://docs.tlapl.us/using%3Atlc%3Astart). Its finite results and Lean's abstract proofs complement implementation testing; neither certifies the entire security engine.

## Graphify architecture graph

Open [`graphify-out/graph.html`](graphify-out/graph.html) locally; [`graphify-out/graph.json`](graphify-out/graph.json) provides raw relationships. Initial extraction found 765 nodes, 1,646 clustered edges, 38 communities. Leading hubs: PolicyManager (47), BPF_PROG (44), ProcessTable/Event (32), Store (31). Cleanup/rebuilds change these counts.

The graph highlights policy-to-enforcer and event-to-enrichment/storage seams. Some cross-file edges are inferred and require source confirmation. Graph relationships and apparent import cycles are navigation aids, not correctness proofs. Structural extraction used no external LLM token spend. Analysis JSON retains cohesion scores.

The rebuilt cleanup snapshot contains 784 nodes, 1,670 edges and 45 communities. Graphify does not parse Lean/TLA+ into proof relationships; inspect the formal sources directly. `analysis.json` preserves the structural analysis without a separate Markdown report.

```sh
graphify update . --no-cluster
graphify cluster-only . --no-label
graphify query "How does policy revocation reach the kernel?"
```

Graphify can regenerate Markdown reports; remove those after rebuilds to retain README.md as the sole Markdown file.

## Audit defenses

| Commit | Finding | Defense |
| --- | --- | --- |
| `db57048` | Spoofed protected names; dry-run kill suppression | Trusted system executable identities; record kills only after success |
| `2753cd7` | Later path lookup replaced captured executable identity | Preserve kernel identity; bootstrap through process exe handle |
| `34d76e4` | Flush lost evidence; merged history stale | Retain pending batches; persist policy merges |
| `0c0f161` | Quarantine family leaks, PID reuse, false enforcement state | Shared revocable IDs; family lifetimes; success-dependent state |

Each regression was reproduced before its defense. Previous full Linux validation passed 35 tests and strict Clippy. Historical audit documentation is consolidated here.

The post-cleanup Linux rerun was blocked by WSL's missing `E:\wsl\archlinux\ext4.vhdx`. The current cleanup is checked by syntax-tree token comparison against the pre-cleanup commit, parsed TOML equality, and unchanged executable JSONL directives. No fresh Linux test pass is claimed for this cleanup. Run the Linux suite after restoring a working environment.

## Trust boundary and known limitations

- Root daemon, config, socket, trusted system executable locations, compiler/toolchain, kernel and libbpf are trusted. Root attackers with sufficient system/BPF privileges are not comprehensively contained.
- Programs/maps are not pinned; policies disappear when daemon handles close. First-event detection is asynchronous.
- `kernel_can_block` reflects selected LSM mode, not verified attachment of every hook. Live enforcement still needs validation on supported target kernels.
- Network restrictions cover connect, not all traffic. Existing sockets and unconnected UDP sends are not comprehensively isolated.
- Write restrictions cover selected open/unlink/rename operations, not every write through pre-opened descriptors, mappings, or other filesystem APIs.
- Untrusted-directory walking has an eight-parent bound; alternate paths/mount boundaries need live testing.
- Watch maps are startup inode snapshots; replacement files/new watch locations can leave coverage gaps.
- Protected identities assume trusted system locations. Other rule exemptions still use spoofable name/path patterns.
- Event loss can invalidate ancestry. Ring-buffer drops are counted, but unbounded userspace queues can consume memory under overload.
- JSONL retention/rotation is external. Failed batches survive only in memory. Database/disk failures require monitoring.
- Lean models natural IDs; production uses finite integers. Counter/timestamp overflow, long-run resource exhaustion, and compiler correctness are not proven.
- Formal sources can drift from code. Review implementation correspondence after every enforcement change. Passing proofs are not evidence of detection completeness or absence of all vulnerabilities.
