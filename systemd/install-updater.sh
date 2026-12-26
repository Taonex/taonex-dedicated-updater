#!/usr/bin/env bash
# Idempotent installer for the zero-privacy-leak dedicated control-plane auto-updater.
# Works identically on Taonex-managed multi-tenant dedicated hosts and customer self-hosted (BYOC) VMs.
#
# Usage:
#   sudo ./install-updater.sh <release-pub.pem> <static-manifest-url> [mode: auto|delayed|security-only|manual]
set -euo pipefail
umask 022
cd "$(dirname "$0")"

if [[ $(id -u) -ne 0 ]]; then
  echo "install-updater.sh must be run as root" >&2
  exit 1
fi

PUB_KEY_SRC="${1:-}"
MANIFEST_URL="${2:-}"
MODE="${3:-auto}"

if [[ -z "$PUB_KEY_SRC" || ! -f "$PUB_KEY_SRC" || -z "$MANIFEST_URL" ]]; then
  echo "Usage: sudo $0 <release-pub.pem> <static-manifest-url> [auto|delayed|security-only|manual]" >&2
  exit 1
fi

case "$MODE" in
  auto|delayed|security-only|manual) ;;
  *) echo "Invalid mode: $MODE (expected auto, delayed, security-only, or manual)" >&2; exit 1 ;;
esac

UPDATER_MJS=""
for cand in ./taonex-dedicated-updater.mjs ../../../services/control-plane/bundle/taonex-dedicated-updater.mjs; do
  if [[ -f "$cand" ]]; then
    UPDATER_MJS="$cand"
    break
  fi
done
if [[ -z "$UPDATER_MJS" ]]; then
  echo "Missing taonex-dedicated-updater.mjs bundle (run: npm run bundle:dedicated-updater -w @taonex/control-plane)" >&2
  exit 1
fi

node --check "$UPDATER_MJS"

if ! getent passwd tnx-updater >/dev/null; then
  useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin tnx-updater
fi

install -d -o root -g root -m 0755 /opt/taonex-dedicated /opt/taonex-dedicated/bin /etc/taonex-dedicated
install -d -o tnx-updater -g tnx-updater -m 0755 \
  /opt/taonex-dedicated/releases \
  /opt/taonex-dedicated/staged \
  /opt/taonex-dedicated/status

install -o root -g root -m 0644 "$UPDATER_MJS" /opt/taonex-dedicated/bin/taonex-dedicated-updater.mjs
install -o root -g root -m 0644 "$PUB_KEY_SRC" /etc/taonex-dedicated/release-pub.pem

# Preserve an existing customer-configured updater.json so manual/delayed preferences are never overwritten.
if [[ ! -f /etc/taonex-dedicated/updater.json ]]; then
  cat > /etc/taonex-dedicated/updater.json.tmp <<EOF
{
  "manifestUrl": "${MANIFEST_URL}",
  "channel": "stable",
  "mode": "${MODE}",
  "delayHours": 48,
  "keepReleases": 3,
  "healthTimeoutMs": 15000
}
EOF
  chmod 0644 /etc/taonex-dedicated/updater.json.tmp
  mv /etc/taonex-dedicated/updater.json.tmp /etc/taonex-dedicated/updater.json
fi

cat > /usr/local/bin/taonex-dedicated-updater <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/node --disable-warning=ExperimentalWarning /opt/taonex-dedicated/bin/taonex-dedicated-updater.mjs "$@"
EOF
chmod 0755 /usr/local/bin/taonex-dedicated-updater

for unit in \
  taonex-dedicated-fetch.service \
  taonex-dedicated-fetch.timer \
  taonex-dedicated-apply.service \
  taonex-dedicated-apply.timer \
  taonex-dedicated-apply.path; do
  install -o root -g root -m 0644 "./$unit" "/etc/systemd/system/$unit"
done

systemctl daemon-reload
systemctl enable --now \
  taonex-dedicated-fetch.timer \
  taonex-dedicated-apply.timer \
  taonex-dedicated-apply.path
