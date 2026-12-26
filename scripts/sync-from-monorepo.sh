#!/usr/bin/env bash
# Sync systemd sandbox units, LICENSE, and NOTICE from the taonex-cloud monorepo into this standalone repository.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MONOREPO="${1:-/Users/yuyuetao/Documents/Taonex/src/taonex-cloud}"

mkdir -p "$REPO_ROOT/systemd"
cp "$MONOREPO/infra/control-plane/taonex-dedicated@.service" "$REPO_ROOT/systemd/"
cp "$MONOREPO/infra/control-plane/updater/"* "$REPO_ROOT/systemd/"
chmod +x "$REPO_ROOT/systemd/install-updater.sh"
cp "$MONOREPO/packages/agent-profiles/LICENSE" "$REPO_ROOT/LICENSE"
[ -f "$MONOREPO/packages/agent-profiles/NOTICE" ] && cp "$MONOREPO/packages/agent-profiles/NOTICE" "$REPO_ROOT/NOTICE"
echo "Synced systemd units, LICENSE & NOTICE from $MONOREPO"
