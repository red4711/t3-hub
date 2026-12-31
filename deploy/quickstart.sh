#!/usr/bin/env bash
# MIT-NC (MIT Non-Commercial) License (see top-level LICENSE)
# Standalone one-command quickstart onboarding script for self-hosting t3-hub
# on Debian / Ubuntu / Proxmox LXC (`tag:t3-hub`).
#
# Usage:
#   sudo ./deploy/quickstart.sh --tailnet <your-tailnet.ts.net> --owner-login <you@example.com> [options]

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_SCRIPT="${SCRIPT_DIR}/lxc/install-lxc.sh"

TAILNET=""
OWNER_LOGIN=""
APP_DIR="/opt/t3-hub"
SKIP_SERVE=0
DRY_RUN=0

ENV_FILE="/etc/t3-hub/t3-hub.env"
SERVICE_NAME="t3-hub.service"
ADMIN_SOCK="/run/t3-hub/admin.sock"
HUB_SOCK="/run/t3-hub/hub.sock"
BOOTSTRAP_TOKEN_CRED="/etc/credstore.encrypted/t3-hub-bootstrap.token"
BOOTSTRAP_DROPIN="/etc/systemd/system/t3-hub.service.d/bootstrap.conf"
MIN_NODE_MAJOR=26

usage() {
  cat <<'EOF'
Usage: quickstart.sh [options]

One-command onboarding wrapper for self-hosting t3-hub on Debian/Ubuntu/Proxmox LXC:
  1. Verifies host prerequisites (Node >= 26 or delegates install, systemd-creds, tailscale status)
  2. Delegates hardened installation to deploy/lxc/install-lxc.sh
  3. Applies --tailnet and --owner-login into /etc/t3-hub/t3-hub.env (if provided)
  4. Configures Tailscale Serve over unix:/run/t3-hub/hub.sock (unless --skip-serve)
  5. Prints first-run passkey bootstrap instructions and runs `t3-hub doctor --human`

Options:
  --tailnet <ts.net>       Your tailnet MagicDNS suffix (e.g. tail01234.ts.net)
  --owner-login <email>    Your untagged Tailscale owner login (e.g. alice@example.com)
  --app-dir <dir>          Target install directory (default: /opt/t3-hub)
  --skip-serve             Skip configuring `tailscale serve`
  --dry-run                Preview all actions without modifying the host
  -h, --help               Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --tailnet)
      [ "$#" -ge 2 ] || { printf 'ERROR: --tailnet requires a value\n' >&2; exit 2; }
      TAILNET="$2"
      shift 2
      ;;
    --owner-login)
      [ "$#" -ge 2 ] || { printf 'ERROR: --owner-login requires a value\n' >&2; exit 2; }
      OWNER_LOGIN="$2"
      shift 2
      ;;
    --app-dir)
      [ "$#" -ge 2 ] || { printf 'ERROR: --app-dir requires a value\n' >&2; exit 2; }
      APP_DIR="$2"
      shift 2
      ;;
    --skip-serve)
      SKIP_SERVE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'ERROR: Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

log() {
  printf '[quickstart] %s\n' "$1"
}

fail() {
  printf '[quickstart] ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

if [ ! -f "$INSTALL_SCRIPT" ]; then
  fail "Missing installer script: ${INSTALL_SCRIPT}" 1
fi

# Validate optional flags strictly
if [ -n "$TAILNET" ]; then
  TAILNET="$(printf '%s' "$TAILNET" | tr '[:upper:]' '[:lower:]' | sed 's/^\.*//; s/\.*$//')"
  if [[ ! "$TAILNET" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
    fail "Invalid --tailnet DNS suffix: ${TAILNET}" 2
  fi
fi

if [ -n "$OWNER_LOGIN" ]; then
  OWNER_LOGIN="$(printf '%s' "$OWNER_LOGIN" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$OWNER_LOGIN" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
    fail "Invalid --owner-login email: ${OWNER_LOGIN}" 2
  fi
fi

if [[ ! "$APP_DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || [[ "$APP_DIR" == *".."* ]]; then
  fail "Invalid --app-dir path: ${APP_DIR}" 2
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  fail "Run as root (sudo ./deploy/quickstart.sh ...) or pass --dry-run to preview" 1
fi

# 1. Verify prerequisites (Node >= 26 or installed by install-lxc.sh, systemd-creds, tailscale status unless --dry-run)
check_prerequisites() {
  local node_major=0
  if command -v node >/dev/null 2>&1; then
    node_major="$(node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || printf '0')"
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    if [ "$node_major" -ge "$MIN_NODE_MAJOR" ]; then
      log "[dry-run] Prerequisite check: Node.js $(node --version) (>= v${MIN_NODE_MAJOR}) OK"
    else
      log "[dry-run] Prerequisite check: Node.js >= v${MIN_NODE_MAJOR} not found (install-lxc.sh will install Node ${MIN_NODE_MAJOR}.x)"
    fi
    if command -v systemd-creds >/dev/null 2>&1; then
      log "[dry-run] Prerequisite check: systemd-creds found OK"
    else
      log "[dry-run] Prerequisite check: would verify systemd-creds (systemd >= 250)"
    fi
    log "[dry-run] Prerequisite check: would verify \`tailscale status\` (skipped in --dry-run)"
    return 0
  fi

  if [ "$node_major" -ge "$MIN_NODE_MAJOR" ]; then
    log "Verified Node.js $(node --version) (>= v${MIN_NODE_MAJOR})"
  else
    log "Node.js >= v${MIN_NODE_MAJOR} not found (detected major=${node_major}); delegating installation to install-lxc.sh"
  fi

  if ! command -v systemd-creds >/dev/null 2>&1; then
    fail "systemd-creds is required (systemd >= 250) to encrypt the master key and bootstrap token" 1
  fi
  log "Verified systemd-creds is available"

  if ! command -v tailscale >/dev/null 2>&1; then
    fail "tailscale CLI not found; install Tailscale and join your tailnet with --advertise-tags=tag:t3-hub first" 1
  fi
  if ! tailscale status >/dev/null 2>&1; then
    fail "\`tailscale status\` failed; ensure tailscaled is running and authenticated on your tailnet" 1
  fi
  log "Verified tailscale status is healthy"
}

check_prerequisites

# 2. Delegate hardened installation to deploy/lxc/install-lxc.sh
install_args=(--app-dir "$APP_DIR" --skip-tailscale-serve)
if [ "$DRY_RUN" -eq 1 ]; then
  install_args+=(--dry-run)
fi

log "Delegating installation to ${INSTALL_SCRIPT} ${install_args[*]}"
bash "$INSTALL_SCRIPT" "${install_args[@]}"

# 3. Apply --tailnet and --owner-login into /etc/t3-hub/t3-hub.env (non-destructive)
HUB_HOST="t3-hub"
EFFECTIVE_TAILNET="${TAILNET:-your-tailnet.ts.net}"
HUB_FQDN="${HUB_HOST}.${EFFECTIVE_TAILNET}"

configure_env_file() {
  if [ -z "$TAILNET" ] && [ -z "$OWNER_LOGIN" ]; then
    log "No --tailnet / --owner-login passed; review ${ENV_FILE} before starting ${SERVICE_NAME}"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would update ${ENV_FILE}:"
    if [ -n "$TAILNET" ]; then
      log "[dry-run]   T3_HUB_TAILNET_DOMAIN=${TAILNET}"
      log "[dry-run]   T3_HUB_RP_ID=${HUB_FQDN}"
      log "[dry-run]   T3_HUB_ORIGIN=https://${HUB_FQDN}"
      log "[dry-run]   T3_HUB_ADMIN_CAPABILITY=${HUB_FQDN}/cap/admin"
    fi
    if [ -n "$OWNER_LOGIN" ]; then
      log "[dry-run]   T3_HUB_OWNER_LOGIN=${OWNER_LOGIN}"
    fi
    log "[dry-run] Would restart ${SERVICE_NAME} after updating ${ENV_FILE}"
    return 0
  fi

  [ -f "$ENV_FILE" ] || fail "Expected environment file missing: ${ENV_FILE}" 1

  set_env_kv() {
    local key="$1"
    local val="$2"
    if grep -q "^${key}=" "$ENV_FILE"; then
      sed -i "s|^${key}=.*|${key}=${val}|" "$ENV_FILE"
    else
      printf '%s=%s\n' "$key" "$val" >> "$ENV_FILE"
    fi
  }

  if [ -n "$TAILNET" ]; then
    set_env_kv "T3_HUB_TAILNET_DOMAIN" "$TAILNET"
    set_env_kv "T3_HUB_RP_ID" "$HUB_FQDN"
    set_env_kv "T3_HUB_ORIGIN" "https://${HUB_FQDN}"
    set_env_kv "T3_HUB_ADMIN_CAPABILITY" "${HUB_FQDN}/cap/admin"
  fi
  if [ -n "$OWNER_LOGIN" ]; then
    set_env_kv "T3_HUB_OWNER_LOGIN" "$OWNER_LOGIN"
  fi

  chown root:t3hub "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  log "Updated ${ENV_FILE} and restarting ${SERVICE_NAME}"
  systemctl restart "$SERVICE_NAME"
}

configure_env_file

# 4. Configure Tailscale Serve over Unix socket (optional, skipped if --skip-serve)
if [ "$SKIP_SERVE" -eq 1 ]; then
  log "Skipping tailscale serve configuration (--skip-serve)"
elif [ "$DRY_RUN" -eq 1 ]; then
  log "[dry-run] Would run: tailscale serve --bg --service=svc:t3-hub --https=443 unix:${HUB_SOCK}"
else
  log "Configuring Tailscale Serve: svc:t3-hub -> unix:${HUB_SOCK}"
  tailscale serve --bg --service=svc:t3-hub --https=443 "unix:${HUB_SOCK}"
fi

# 5. Print clear first-run next steps
cat <<EOF

========================================================================
t3-hub Quickstart Summary
========================================================================
Control Plane UI : https://${HUB_FQDN}/hub
Install Dir      : ${APP_DIR}
Config File      : ${ENV_FILE}
Local Admin Sock : ${ADMIN_SOCK} (local-only 0600, NEVER exposed via serve)

Next Steps:
  1. Ensure your Tailscale ACL includes deploy/lxc/tailscale-acl.example.jsonc
     (adapted to ${EFFECTIVE_TAILNET}).
  2. Retrieve your one-time WebAuthn passkey bootstrap token:
       sudo systemd-creds decrypt --name=bootstrap.token ${BOOTSTRAP_TOKEN_CRED} -
  3. Open https://${HUB_FQDN}/hub and complete the Getting Started wizard:
       - Register your first hardware WebAuthn passkey
       - Delete the bootstrap token afterward:
         sudo rm -f ${BOOTSTRAP_TOKEN_CRED} ${BOOTSTRAP_DROPIN} && sudo systemctl daemon-reload
       - Pull-enroll your first core T3 Code environment
       - Verify upgrades non-destructively with: t3-hub canary run <env> --human
       - Grant temporary access elevations with: t3-hub mesh edge set <src> <dst> --access full-access --for 2h
========================================================================
EOF

# 6. Finish with `t3-hub --socket /run/t3-hub/admin.sock doctor --human`
if [ "$DRY_RUN" -eq 1 ]; then
  log "[dry-run] Would run: t3-hub --socket ${ADMIN_SOCK} doctor --human"
  log "[dry-run] Simulated dry-run complete — zero host modifications were made."
  exit 0
fi

# Wait briefly for admin.sock after service restart
for _ in $(seq 1 15); do
  if [ -S "$ADMIN_SOCK" ]; then
    break
  fi
  sleep 1
done

T3_HUB_CLI="${APP_DIR}/bin/t3-hub"
if [ ! -x "$T3_HUB_CLI" ]; then
  T3_HUB_CLI="$(command -v t3-hub || true)"
fi
[ -n "$T3_HUB_CLI" ] || fail "t3-hub CLI not found to run doctor" 1

log "Running final diagnostics: ${T3_HUB_CLI} --socket ${ADMIN_SOCK} doctor --human"
"$T3_HUB_CLI" --socket "$ADMIN_SOCK" doctor --human
