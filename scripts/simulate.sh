#!/usr/bin/env bash
# Harmless behaviours that the detection rules are written to catch.
# Run inside the test VM while `sudo edr run` is active in another terminal.
# Nothing here reaches the internet or modifies real system files: targets are
# decoys under a temp directory, and network traffic goes to 127.0.0.1 or
# TEST-NET addresses that are dropped by design.
set -uo pipefail

DECOY=$(mktemp -d /tmp/edr-sim.XXXXXX)
trap 'rm -rf "$DECOY"' EXIT
step() { printf '\n== %s\n' "$*"; }

step "1. Exec from a world-writable directory (EDR-1004)"
cp /bin/true "$DECOY/payload" && "$DECOY/payload"

step "2. Read of a credential store (EDR-1101): reads only, no output kept"
cat /etc/shadow >/dev/null 2>&1 || echo "(needs root for a real hit; skipped)"

step "3. Burst of renames to ransomware-style extensions (EDR-1502)"
mkdir -p "$DECOY/docs"
for i in $(seq 1 8); do echo "x$i" > "$DECOY/docs/file$i.txt"; done
for i in $(seq 1 8); do mv "$DECOY/docs/file$i.txt" "$DECOY/docs/file$i.txt.locked"; done

step "4. Outbound connection to a common C2 port on TEST-NET (EDR-1701)"
timeout 2 bash -c 'exec 3<>/dev/tcp/192.0.2.1/4444' 2>/dev/null || true

step "5. Connection from a shell to loopback (must stay quiet)"
timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null || true

step "Done. Inspect results with:  sudo edr alerts  and  sudo edr status"
