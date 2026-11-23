# Audit fixes and verification

The audit produced four commits on main:

| Commit | Reproduced finding | Defense and regression evidence |
| --- | --- | --- |
| db57048 | An attacker-owned executable named sshd received a protected-process exemption. Monitor-mode kill decisions suppressed later real kills. | Resolve protected system executables to device/inode identities. Record kills only after success. Tests cover impersonation, legitimate protection, and monitor-to-enforce transitions. |
| 2753cd7 | Decoder replaced the kernel's executable identity with a later path lookup. | Preserve captured device/inode/mtime; bootstrap through the process exe handle. The decoder regression failed before the fix. |
| 34d76e4 | Failed SQLite transactions discarded queued evidence. Merged policies did not update persistent history. | Retain pending events until commit succeeds and emit updated persistence records. Tests inject a SQLite failure and check merged expiry records. |
| 0c0f161 | Inherited quarantines leaked after release. Parent exit and PID reuse broke family lifetimes. Failed enforcement changed reported state. | Consult revocable shared policy IDs, retain descendant policies until expiry/release, separate reused PIDs, and update state after success. Tests cover real BPF maps and injected enforcement errors. |

## Reproduce

Run in Linux with Rust, Clang's BPF target, libelf, zlib, and rustfmt installed:

```sh
cargo test --workspace --locked -- --include-ignored
cargo clippy --workspace --all-targets --locked -- -D warnings
git diff --check
```

The ignored kernel-map test requires root and kernel BPF support. It loads
programs but does not attach monitoring or enforcement hooks. The committed
test sources contain the reproducible proofs.

## Validation limits

The full suite previously passed 35 tests in Arch Linux WSL, including the
privileged kernel-map regression. Each reported regression was observed failing
before its corresponding defense. These results validate compilation, engine
behavior, and map operations; they do not establish end-to-end live LSM
enforcement on a production kernel. Native Windows compilation is unsupported
by the current unconditional Unix APIs, even with default features disabled.

An attempt to recapture test and lint output while preparing this record stalled
in WSL before producing output. No new passing result is claimed for that retry;
the 35-test and Clippy results above are from the completed validation of
0c0f161 before it was committed.

This record covers the implemented fixes, not a guarantee that the project has
no remaining defects or security gaps.
