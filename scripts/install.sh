#!/usr/bin/env bash
# Build the agent and install it with its config and rules.
# Usage: sudo ./scripts/install.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $EUID -ne 0 ]]; then
  echo "run as root: sudo $0" >&2
  exit 1
fi

cargo build --release -p edr-agent
install -Dm755 target/release/edr /usr/local/bin/edr
install -Dm644 config/edr.toml /etc/edr/edr.toml
install -Dm644 rules/default.toml /etc/edr/rules.toml
install -d -m 0700 /var/lib/edr

echo "installed. Check the kernel first:  edr check"
echo "then start the agent:              sudo edr run"
