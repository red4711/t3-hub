#!/usr/bin/env bash
# MIT-NC (MIT Non-Commercial) License (see top-level LICENSE) — Idempotent, non-destructive setup script for t3-hub inside a
# dedicated Debian 12/13 unprivileged Proxmox LXC (`tag:t3-hub`).
#
# Usage:
#   sudo ./install-lxc.sh [--dry-run] [--app-dir /opt/t3-hub] [--skip-tailscale-serve]

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

DRY_RUN=0
SKIP_TAILSCALE_SERVE=0
APP_DIR="/opt/t3-hub"
ENV_DIR="/etc/t3-hub"
ENV_FILE="${ENV_DIR}/t3-hub.env"
DATA_DIR="/var/lib/t3-hub"
DB_FILE="${DATA_DIR}/hub.db"
CREDSTORE_DIR="/etc/credstore.encrypted"
MASTER_KEY_CRED="${CREDSTORE_DIR}/t3-hub-master.key"
BOOTSTRAP_TOKEN_CRED="${CREDSTORE_DIR}/t3-hub-bootstrap.token"
UNIT_DEST="/etc/systemd/system/t3-hub.service"
UNIT_DROPIN_DIR="/etc/systemd/system/t3-hub.service.d"
BOOTSTRAP_DROPIN="${UNIT_DROPIN_DIR}/bootstrap.conf"
SERVICE_NAME="t3-hub.service"
SERVICE_USER="t3hub"
SERVICE_GROUP="t3hub"
INSTALL_MARKER=".t3-hub-install"
MIN_NODE_MAJOR=26
DB_BACKUP_RETENTION=5
TEMPLATE_STAGE_DIR=""
TMP_SECRET_FILE=""
ROLLBACK_ARMED=0
SERVICE_WAS_STOPPED=0
SWAP_IN_PROGRESS=0
SWAP_COMPLETED=0

usage() {
  cat <<'EOF'
Usage: install-lxc.sh [options]

Idempotently provisions t3-hub inside a Debian 12/13 unprivileged LXC:
  - Verifies /dev/net/tun and kernel (non-userspace) Tailscale networking
  - Creates dedicated system user/group `t3hub`
  - Verifies or installs Node.js >= 26
  - Installs t3-hub files into /opt/t3-hub, links /usr/local/bin/t3-hub and /usr/local/bin/t3-hub-backup, and runs `npm ci --omit=dev --ignore-scripts`
  - Encrypts a 32-byte master key and one-time passkey bootstrap token via `systemd-creds`
  - Installs hardened /etc/systemd/system/t3-hub.service with resolved node path (hub.sock + local-only 0600 admin.sock)
  - Configures `tailscale serve --bg --service=svc:t3-hub --https=443 unix:/run/t3-hub/hub.sock` (admin.sock is NEVER exposed)

Options:
  --dry-run                Print every action without modifying the system
  --app-dir <path>         Target install directory (default: /opt/t3-hub)
  --skip-tailscale-serve   Skip running `tailscale serve` configuration
  -h, --help               Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --app-dir)
      [ "$#" -ge 2 ] || { printf 'ERROR: --app-dir requires a value\n' >&2; exit 2; }
      APP_DIR="$2"
      shift 2
      ;;
    --skip-tailscale-serve)
      SKIP_TAILSCALE_SERVE=1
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
  printf '[install-lxc] %s\n' "$1"
}

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

cleanup_temp_artifacts() {
  if [ -n "${TMP_SECRET_FILE:-}" ] && [ -e "$TMP_SECRET_FILE" ]; then
    rm -f "$TMP_SECRET_FILE"
  fi
  if [ -n "${TEMPLATE_STAGE_DIR:-}" ] && [ -d "$TEMPLATE_STAGE_DIR" ]; then
    rm -rf "$TEMPLATE_STAGE_DIR"
  fi
}

perform_rollback() {
  if [ "$ROLLBACK_ARMED" -ne 1 ]; then
    return 0
  fi
  ROLLBACK_ARMED=0
  trap - ERR
  log "ERROR: Upgrade failed; rolling back and restarting ${SERVICE_NAME}"
  if [ "$SWAP_IN_PROGRESS" -eq 1 ] || [ "$SWAP_COMPLETED" -eq 1 ]; then
    if [ -d "$PREV_DIR" ]; then
      if [ -d "$APP_DIR" ]; then
        rm -rf "${APP_DIR}.failed"
        mv "$APP_DIR" "${APP_DIR}.failed" || true
      fi
      if [ ! -d "$APP_DIR" ]; then
        mv "$PREV_DIR" "$APP_DIR" && log "Restored previous release ${PREV_DIR} -> ${APP_DIR}" || true
      fi
    fi
  fi
  if [ "$SERVICE_WAS_STOPPED" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl start "$SERVICE_NAME" || true
    SERVICE_WAS_STOPPED=0
    log "Restarted ${SERVICE_NAME} after rollback"
  fi
}

rollback_on_upgrade_err() {
  local exit_code=$?
  perform_rollback
  exit "$exit_code"
}

fail_with_rollback() {
  local msg="$1"
  local code="${2:-1}"
  printf '[install-lxc] ERROR: %s\n' "$msg" >&2
  perform_rollback
  exit "$code"
}

trap cleanup_temp_artifacts EXIT
trap rollback_on_upgrade_err ERR

is_same_or_inside() {
  local child="$1"
  local parent="$2"
  [ "$child" = "$parent" ] || [[ "$child" == "${parent}/"* ]]
}

# Normalize and validate --app-dir to prevent destructive operations on system roots or source clones (R-7)
if [[ ! "$APP_DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || [[ "$APP_DIR" == *".."* ]]; then
  printf '[install-lxc] ERROR: Invalid --app-dir path: %s\n' "$APP_DIR" >&2
  exit 2
fi
APP_DIR="$(realpath -m "$APP_DIR")"
APP_DIR="${APP_DIR%/}"
REPO_REAL="$(realpath -m "$REPO_ROOT")"

# Require at least 2 path components (e.g. /opt/t3-hub; refuses /, /opt, /srv, /var, etc.)
IFS='/' read -r -a app_dir_parts <<< "${APP_DIR#/}"
if [ -z "$APP_DIR" ] || [ "${#app_dir_parts[@]}" -lt 2 ]; then
  printf '[install-lxc] ERROR: Refusing unsafe --app-dir (must have at least 2 path components, e.g. /opt/t3-hub): %s\n' "${APP_DIR:-/}" >&2
  exit 2
fi

case "$APP_DIR" in
  /usr/*|/etc/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/boot/*|/dev/*|/proc/*|/sys/*|/run/*|/var/lib)
    printf '[install-lxc] ERROR: Refusing unsafe system --app-dir: %s\n' "$APP_DIR" >&2
    exit 2
    ;;
esac

if [ "${app_dir_parts[0]:-}" = "home" ] && [ "${#app_dir_parts[@]}" -le 2 ]; then
  printf '[install-lxc] ERROR: Refusing user home directory as --app-dir (use a subdirectory such as %s/t3-hub): %s\n' "$APP_DIR" "$APP_DIR" >&2
  exit 2
fi

STAGE_DIR="${APP_DIR}.new"
PREV_DIR="${APP_DIR}.prev"

# R-7: Refuse when source repo is equal to or inside APP_DIR, STAGE_DIR, or PREV_DIR
if is_same_or_inside "$REPO_REAL" "$APP_DIR" \
  || is_same_or_inside "$REPO_REAL" "$STAGE_DIR" \
  || is_same_or_inside "$REPO_REAL" "$PREV_DIR"; then
  printf '[install-lxc] ERROR: Refusing install because REPO_ROOT (%s) is equal to or inside %s, %s, or %s. Clone to a separate source directory.\n' \
    "$REPO_REAL" "$APP_DIR" "$STAGE_DIR" "$PREV_DIR" >&2
  exit 2
fi

# R-7: If APP_DIR already exists, require .t3-hub-install marker (or verified pre-marker t3-hub install)
if [ -e "$APP_DIR" ]; then
  if [ ! -d "$APP_DIR" ]; then
    printf '[install-lxc] ERROR: --app-dir exists and is not a directory: %s\n' "$APP_DIR" >&2
    exit 2
  fi
  if [ -f "${APP_DIR}/${INSTALL_MARKER}" ]; then
    :
  elif [ -f "${APP_DIR}/package.json" ] && [ -f "${APP_DIR}/src/core/hub-core.ts" ] \
    && grep -qE '"name"[[:space:]]*:[[:space:]]*"t3-hub"' "${APP_DIR}/package.json"; then
    log "Detected pre-marker t3-hub installation at ${APP_DIR}; will write ${INSTALL_MARKER} on upgrade"
  else
    printf '[install-lxc] ERROR: Refusing to overwrite existing directory %s without %s marker\n' \
      "$APP_DIR" "$INSTALL_MARKER" >&2
    exit 2
  fi
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  printf '[install-lxc] ERROR: Run as root (or pass --dry-run to preview)\n' >&2
  exit 1
fi

# 1. Verify Debian OS & LXC TUN / kernel Tailscale networking prerequisites (P2-9)
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if [ "${ID:-}" != "debian" ]; then
    log "WARN: Expected Debian 12/13 LXC (detected ID=${ID:-unknown}); continuing cautiously"
  fi
fi

check_lxc_tailscale_prereqs() {
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would verify /dev/net/tun character device and kernel (non-userspace) Tailscale networking"
    log "[dry-run] Proxmox LXC config lines if /dev/net/tun is missing:"
    log "[dry-run]   lxc.cgroup2.devices.allow: c 10:200 rwm"
    log "[dry-run]   lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file"
    return 0
  fi

  local tun_ok=1
  if [ ! -c /dev/net/tun ]; then
    tun_ok=0
    log "WARN: /dev/net/tun is missing! Without TUN, tailscaled falls back to userspace networking and Node.js cannot reach *.ts.net hosts."
    log "      Add these lines to /etc/pve/lxc/<VMID>.conf on the Proxmox host and restart the LXC:"
    log "        lxc.cgroup2.devices.allow: c 10:200 rwm"
    log "        lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file"
    printf '[install-lxc] ERROR: /dev/net/tun is required for kernel Tailscale networking\n' >&2
    exit 1
  else
    log "Verified /dev/net/tun character device is present"
  fi

  if command -v tailscale >/dev/null 2>&1; then
    local ts_status=""
    ts_status="$(tailscale status --json 2>/dev/null || true)"
    if [ -n "$ts_status" ]; then
      local backend_state=""
      local tun_enabled=""
      if command -v node >/dev/null 2>&1; then
        backend_state="$(printf '%s' "$ts_status" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); process.stdout.write(String(d.BackendState||''));" 2>/dev/null || true)"
        tun_enabled="$(printf '%s' "$ts_status" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); process.stdout.write(String(d.TUN));" 2>/dev/null || true)"
      fi
      if [ "$tun_enabled" = "false" ] || ps -ef 2>/dev/null | grep -q '[t]ailscaled.*--tun=userspace-networking'; then
        log "WARN: tailscaled appears to be running in userspace-networking mode (TUN=${tun_enabled:-unknown})."
        log "      Ensure /dev/net/tun is passed into the LXC and tailscaled uses kernel TUN mode."
        printf '[install-lxc] ERROR: tailscaled must run in kernel TUN mode (not userspace-networking)\n' >&2
        exit 1
      else
        log "Tailscale status check: BackendState=${backend_state:-unknown} TUN=${tun_enabled:-unknown} (tun_device=${tun_ok})"
      fi
    fi
  else
    log "INFO: tailscale CLI not yet installed; verify kernel TUN mode after installing Tailscale"
  fi
}

check_lxc_tailscale_prereqs

# 2. Ensure dedicated unprivileged system user/group `t3hub`
if id -u "$SERVICE_USER" >/dev/null 2>&1; then
  log "System user '${SERVICE_USER}' already exists"
else
  log "Creating system user/group '${SERVICE_USER}'"
  run_cmd groupadd --system "$SERVICE_GROUP"
  run_cmd useradd \
    --system \
    --gid "$SERVICE_GROUP" \
    --home-dir /nonexistent \
    --no-create-home \
    --shell /usr/sbin/nologin \
    "$SERVICE_USER"
fi

# 3. Verify or install Node.js >= 26
ensure_node() {
  local current_major=0
  if command -v node >/dev/null 2>&1; then
    current_major="$(node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || printf '0')"
  fi

  if [ "$current_major" -ge "$MIN_NODE_MAJOR" ]; then
    log "Found Node.js $(node --version) (>= v${MIN_NODE_MAJOR})"
    return 0
  fi

  log "Node.js >= v${MIN_NODE_MAJOR} not found (current major=${current_major}); installing Node.js ${MIN_NODE_MAJOR}.x via NodeSource APT repo"
  run_cmd apt-get update
  run_cmd apt-get install -y --no-install-recommends ca-certificates curl gnupg rsync
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would configure NodeSource Node ${MIN_NODE_MAJOR}.x repository and install nodejs"
  else
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
      | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
    printf 'deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_%s.x nodistro main\n' \
      "$MIN_NODE_MAJOR" > /etc/apt/sources.list.d/nodesource.list
    apt-get update
    apt-get install -y --no-install-recommends nodejs
  fi
}

ensure_node
NODE_BIN="$(command -v node 2>/dev/null || printf '/usr/bin/node')"
log "Resolved Node.js binary: ${NODE_BIN}"

# 4. Staged atomic release prep (H-38 / R-7): stage into ${APP_DIR}.new, write ${INSTALL_MARKER},
# copy unit/env templates to mktemp -d, and run `npm ci --omit=dev --ignore-scripts` BEFORE stopping t3-hub.service!
stage_templates() {
  for tpl in t3-hub.service t3-hub.env.example; do
    if [ ! -f "${SCRIPT_DIR}/${tpl}" ]; then
      printf '[install-lxc] ERROR: Missing expected template: %s\n' "${SCRIPT_DIR}/${tpl}" >&2
      exit 1
    fi
  done

  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would copy t3-hub.service and t3-hub.env.example to a mktemp -d staging directory before stopping/swapping"
    return 0
  fi

  TEMPLATE_STAGE_DIR="$(mktemp -d /tmp/t3-hub-templates.XXXXXX)"
  cp -f "${SCRIPT_DIR}/t3-hub.service" "${TEMPLATE_STAGE_DIR}/t3-hub.service"
  cp -f "${SCRIPT_DIR}/t3-hub.env.example" "${TEMPLATE_STAGE_DIR}/t3-hub.env.example"
}

stage_new_release() {
  log "Staging new t3-hub release into ${STAGE_DIR} before stopping running service"
  for item in package.json package-lock.json tsconfig.json src bin; do
    if [ ! -e "${REPO_ROOT}/${item}" ]; then
      printf '[install-lxc] ERROR: Missing expected source path: %s\n' "${REPO_ROOT}/${item}" >&2
      exit 1
    fi
  done

  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would stage package.json, package-lock.json, tsconfig.json, src/, bin/ and ${INSTALL_MARKER} into ${STAGE_DIR}"
    log "[dry-run] Would run BEFORE stopping service: (cd ${STAGE_DIR} && npm ci --omit=dev --ignore-scripts)"
    log "[dry-run] Would set ownership root:${SERVICE_GROUP} and read-only perms on ${STAGE_DIR}"
    return 0
  fi

  rm -rf "$STAGE_DIR"
  install -d -m 0755 "$STAGE_DIR"
  cp -f "${REPO_ROOT}/package.json" "${REPO_ROOT}/package-lock.json" "${REPO_ROOT}/tsconfig.json" "${STAGE_DIR}/"
  cp -a "${REPO_ROOT}/src" "${STAGE_DIR}/src"
  cp -a "${REPO_ROOT}/bin" "${STAGE_DIR}/bin"
  printf 't3-hub-install\n' > "${STAGE_DIR}/${INSTALL_MARKER}"
  (cd "$STAGE_DIR" && npm ci --omit=dev --ignore-scripts)
  chown -R "root:${SERVICE_GROUP}" "$STAGE_DIR"
  chmod -R a-w,g+rX "$STAGE_DIR"
  chmod 0755 "${STAGE_DIR}/bin/t3-hub" "${STAGE_DIR}/bin/t3-hub-backup" "${STAGE_DIR}/src/cli.ts" "${STAGE_DIR}/src/backup-cli.ts"
}

enforce_db_ownership() {
  chown "${SERVICE_USER}:${SERVICE_GROUP}" "$DB_FILE" "${DB_FILE}-wal" "${DB_FILE}-shm" 2>/dev/null || true
  chmod 0600 "$DB_FILE" "${DB_FILE}-wal" "${DB_FILE}-shm" 2>/dev/null || true
}

get_service_active_state() {
  if ! command -v systemctl >/dev/null 2>&1; then
    printf ''
    return 0
  fi
  systemctl show -p ActiveState --value "$SERVICE_NAME" 2>/dev/null || true
}

service_needs_stop() {
  local active_state
  active_state="$(get_service_active_state)"
  case "$active_state" in
    active|activating|reloading) return 0 ;;
    *) return 1 ;;
  esac
}

prune_old_db_backups() {
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would prune ${DB_FILE}.pre-upgrade-* backups to the ${DB_BACKUP_RETENTION} newest"
    return 0
  fi

  local -a backups=()
  local f
  while IFS= read -r f; do
    [ -n "$f" ] && backups+=("$f")
  done < <(ls -1t "${DB_FILE}".pre-upgrade-* 2>/dev/null || true)

  if [ "${#backups[@]}" -gt "$DB_BACKUP_RETENTION" ]; then
    local idx
    for ((idx = DB_BACKUP_RETENTION; idx < ${#backups[@]}; idx++)); do
      rm -f "${backups[$idx]}"
    done
    log "Pruned old pre-upgrade DB backups (kept ${DB_BACKUP_RETENTION} newest)"
  fi
}

# 4b. Safe upgrade swap (H-38 / P2-12 / R-6 / R-7): stop active/activating/reloading service,
# run VACUUM INTO backup as $SERVICE_USER (no readOnly:true, avoiding root-owned WAL/SHM),
# then swap staged ${APP_DIR}.new -> ${APP_DIR} with top-level set -E ERR rollback trap
stop_backup_and_swap() {
  local backup_ts
  backup_ts="$(date -u +%Y%m%dT%H%M%SZ)"
  local backup_file="${DB_FILE}.pre-upgrade-${backup_ts}"

  if [ "$DRY_RUN" -eq 1 ]; then
    local dry_active_state
    dry_active_state="$(get_service_active_state)"
    if service_needs_stop; then
      log "[dry-run] Upgrade safety: detected ${SERVICE_NAME} ActiveState=${dry_active_state}; would run: systemctl stop ${SERVICE_NAME}"
    else
      log "[dry-run] Upgrade safety: ${SERVICE_NAME} ActiveState=${dry_active_state:-inactive} (skipping systemctl stop ${SERVICE_NAME}; runs only when active|activating|reloading)"
    fi
    log "[dry-run] Upgrade safety: if ${DB_FILE} exists, would run safe SQLite backup as ${SERVICE_USER} (Node DatabaseSync VACUUM INTO -> ${backup_file}, mode 0600)"
    prune_old_db_backups
    log "[dry-run] Would swap ${APP_DIR} -> ${PREV_DIR} (if present) and ${STAGE_DIR} -> ${APP_DIR}"
    log "[dry-run] Would install CLI symlinks: /usr/local/bin/t3-hub -> ${APP_DIR}/bin/t3-hub, /usr/local/bin/t3-hub-backup -> ${APP_DIR}/bin/t3-hub-backup"
    return 0
  fi

  local active_state
  active_state="$(get_service_active_state)"
  if service_needs_stop; then
    log "Stopping ${SERVICE_NAME} (ActiveState=${active_state}) to swap staged release"
    ROLLBACK_ARMED=1
    systemctl stop "$SERVICE_NAME"
    SERVICE_WAS_STOPPED=1
  else
    ROLLBACK_ARMED=1
  fi

  if [ -f "$DB_FILE" ]; then
    log "Backing up existing SQLite database ${DB_FILE} -> ${backup_file} as ${SERVICE_USER}"
    enforce_db_ownership
    if runuser -u "$SERVICE_USER" -- env T3_DB_SRC="$DB_FILE" T3_DB_DST="$backup_file" "$NODE_BIN" -e '
      const { DatabaseSync } = require("node:sqlite");
      const db = new DatabaseSync(process.env.T3_DB_SRC);
      const dst = process.env.T3_DB_DST.replace(/'\''/g, "'\'''\''");
      db.exec("VACUUM INTO '\''" + dst + "'\''");
      db.close();
    '; then
      chmod 0600 "$backup_file"
      chown "${SERVICE_USER}:${SERVICE_GROUP}" "$backup_file"
      enforce_db_ownership
      log "Verified SQLite VACUUM INTO backup at ${backup_file}"
    elif command -v sqlite3 >/dev/null 2>&1; then
      runuser -u "$SERVICE_USER" -- sqlite3 "$DB_FILE" ".backup '${backup_file}'"
      chmod 0600 "$backup_file"
      chown "${SERVICE_USER}:${SERVICE_GROUP}" "$backup_file"
      enforce_db_ownership
      log "Verified sqlite3 .backup at ${backup_file}"
    else
      enforce_db_ownership
      rm -rf "$STAGE_DIR"
      fail_with_rollback "Failed to back up ${DB_FILE} before upgrade" 1
    fi
    prune_old_db_backups
  fi

  SWAP_IN_PROGRESS=1
  if [ -d "$APP_DIR" ]; then
    rm -rf "$PREV_DIR"
    mv "$APP_DIR" "$PREV_DIR"
  fi
  mv "$STAGE_DIR" "$APP_DIR"
  SWAP_IN_PROGRESS=0
  SWAP_COMPLETED=1
  ln -sfn "${APP_DIR}/bin/t3-hub" /usr/local/bin/t3-hub
  ln -sfn "${APP_DIR}/bin/t3-hub-backup" /usr/local/bin/t3-hub-backup
  log "Swapped staged release into ${APP_DIR} (previous release kept at ${PREV_DIR})"
}

stage_templates
stage_new_release
stop_backup_and_swap

# 5. Install parameterized environment config (non-destructive if already exists)
run_cmd install -d -m 0750 -o root -g "$SERVICE_GROUP" "$ENV_DIR"
if [ -f "$ENV_FILE" ]; then
  log "Preserving existing environment file ${ENV_FILE}"
else
  log "Installing template environment file ${ENV_FILE} (0640 root:${SERVICE_GROUP})"
  run_cmd install -m 0640 -o root -g "$SERVICE_GROUP" "${TEMPLATE_STAGE_DIR:-${SCRIPT_DIR}}/t3-hub.env.example" "$ENV_FILE"
fi

# 6. Provision encrypted 32-byte AES-256-GCM master key via systemd-creds (P3-12)
run_cmd install -d -m 0700 -o root -g root "$CREDSTORE_DIR"
if [ -f "$MASTER_KEY_CRED" ]; then
  log "Encrypted master key already present at ${MASTER_KEY_CRED}"
else
  log "Generating and encrypting 32-byte master key at ${MASTER_KEY_CRED}"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would generate 32-byte key with node crypto.randomBytes(32) and encrypt via systemd-creds encrypt --name=master.key"
    log "[dry-run] Recovery command: systemd-creds decrypt --name=master.key ${MASTER_KEY_CRED} -"
  else
    command -v systemd-creds >/dev/null 2>&1 || \
      fail_with_rollback "systemd-creds is required (systemd >= 250)" 1
    tmp_key="$(mktemp /run/t3-hub-master-key.XXXXXX)"
    TMP_SECRET_FILE="$tmp_key"
    chmod 0600 "$tmp_key"
    "$NODE_BIN" -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex') + '\n')" > "$tmp_key"
    [ -f /var/lib/systemd/credential.secret ] || systemd-creds setup
    systemd-creds encrypt --with-key=host --name=master.key "$tmp_key" "$MASTER_KEY_CRED"
    chmod 0400 "$MASTER_KEY_CRED"
    chown root:root "$MASTER_KEY_CRED"
    rm -f "$tmp_key"
    TMP_SECRET_FILE=""
    log "IMPORTANT: Encrypted master key stored at ${MASTER_KEY_CRED}."
    log "           Back up your raw key off-box before production use via:"
    log "             sudo systemd-creds decrypt --name=master.key ${MASTER_KEY_CRED} -"
  fi
fi

# 6b. Provision encrypted one-time WebAuthn bootstrap.token credential ONLY if no passkey exists (H-10 / R-6)
has_registered_passkey() {
  [ -f "$DB_FILE" ] || return 1
  local cnt="0"
  cnt="$(runuser -u "$SERVICE_USER" -- env T3_DB_SRC="$DB_FILE" "$NODE_BIN" -e '
    try {
      const { DatabaseSync } = require("node:sqlite");
      const db = new DatabaseSync(process.env.T3_DB_SRC);
      const row = db.prepare("SELECT COUNT(*) AS cnt FROM webauthn_credentials").get();
      db.close();
      process.stdout.write(String(row ? row.cnt : 0));
    } catch {
      process.stdout.write("0");
    }
  ' 2>/dev/null || printf '0')"
  enforce_db_ownership
  [ "${cnt:-0}" -gt 0 ]
}

if [ -f "$BOOTSTRAP_TOKEN_CRED" ]; then
  log "Encrypted passkey bootstrap token already present at ${BOOTSTRAP_TOKEN_CRED}"
elif [ "$DRY_RUN" -eq 0 ] && has_registered_passkey; then
  log "Passkey already registered in ${DB_FILE}; skipping bootstrap token generation"
else
  log "Generating encrypted one-time WebAuthn bootstrap token at ${BOOTSTRAP_TOKEN_CRED}"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would generate 32-byte bootstrap token (if no passkey registered) and encrypt via systemd-creds encrypt --name=bootstrap.token ${BOOTSTRAP_TOKEN_CRED}"
    log "[dry-run] Decrypt command: sudo systemd-creds decrypt --name=bootstrap.token ${BOOTSTRAP_TOKEN_CRED} -"
  else
    command -v systemd-creds >/dev/null 2>&1 || \
      fail_with_rollback "systemd-creds is required (systemd >= 250)" 1
    tmp_boot="$(mktemp /run/t3-hub-bootstrap-token.XXXXXX)"
    TMP_SECRET_FILE="$tmp_boot"
    chmod 0600 "$tmp_boot"
    "$NODE_BIN" -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url') + '\n')" > "$tmp_boot"
    [ -f /var/lib/systemd/credential.secret ] || systemd-creds setup
    systemd-creds encrypt --with-key=host --name=bootstrap.token "$tmp_boot" "$BOOTSTRAP_TOKEN_CRED"
    chmod 0400 "$BOOTSTRAP_TOKEN_CRED"
    chown root:root "$BOOTSTRAP_TOKEN_CRED"
    rm -f "$tmp_boot"
    TMP_SECRET_FILE=""
    log "IMPORTANT: Encrypted one-time WebAuthn passkey bootstrap token stored at ${BOOTSTRAP_TOKEN_CRED}."
    log "           Retrieve it when registering your first passkey:"
    log "             sudo systemd-creds decrypt --name=bootstrap.token ${BOOTSTRAP_TOKEN_CRED} -"
    log "           After registering your first passkey, delete BOTH the token and its drop-in, then reload systemd:"
    log "             sudo rm -f ${BOOTSTRAP_TOKEN_CRED} ${BOOTSTRAP_DROPIN} && sudo systemctl daemon-reload"
  fi
fi

# 7. Install hardened systemd unit + optional bootstrap drop-in (H-10)
log "Installing hardened systemd unit at ${UNIT_DEST}"
if [ "$DRY_RUN" -eq 1 ]; then
  log "[dry-run] Would install ${SCRIPT_DIR}/t3-hub.service -> ${UNIT_DEST} (ExecStart=${NODE_BIN}, WorkingDirectory=${APP_DIR})"
  log "[dry-run] Would manage optional drop-in ${BOOTSTRAP_DROPIN} ONLY while ${BOOTSTRAP_TOKEN_CRED} exists (removing it cleanly once deleted)"
  log "[dry-run] Would run: systemctl daemon-reload && systemctl enable t3-hub.service"
else
  sed \
    -e "s|/usr/bin/node|${NODE_BIN}|g" \
    -e "s|/opt/t3-hub|${APP_DIR}|g" \
    "${TEMPLATE_STAGE_DIR}/t3-hub.service" > "$UNIT_DEST"
  chmod 0644 "$UNIT_DEST"
  chown root:root "$UNIT_DEST"

  if [ -f "$BOOTSTRAP_TOKEN_CRED" ]; then
    install -d -m 0755 -o root -g root "$UNIT_DROPIN_DIR"
    cat > "$BOOTSTRAP_DROPIN" <<EOF
# Optional one-time passkey bootstrap credential drop-in (H-10).
# Remove this file together with ${BOOTSTRAP_TOKEN_CRED} after registering your first passkey,
# then run: systemctl daemon-reload
[Service]
LoadCredentialEncrypted=bootstrap.token:${BOOTSTRAP_TOKEN_CRED}
EOF
    chmod 0644 "$BOOTSTRAP_DROPIN"
    chown root:root "$BOOTSTRAP_DROPIN"
  else
    rm -f "$BOOTSTRAP_DROPIN"
    rmdir "$UNIT_DROPIN_DIR" 2>/dev/null || true
  fi

  systemctl daemon-reload
  systemctl enable t3-hub.service
fi

# 8. Start service only if environment file has been customized beyond example.ts.net
if [ "$DRY_RUN" -eq 1 ]; then
  log "[dry-run] Would start t3-hub.service once ${ENV_FILE} is configured"
elif grep -q 'example\.ts\.net' "$ENV_FILE"; then
  ROLLBACK_ARMED=0
  trap - ERR
  log "Skipping service start: edit ${ENV_FILE} to replace example.ts.net and owner@example.com, then run: systemctl restart t3-hub.service"
else
  log "Starting ${SERVICE_NAME}"
  systemctl restart "$SERVICE_NAME"
  ROLLBACK_ARMED=0
  trap - ERR
  SERVICE_WAS_STOPPED=0
  systemctl --no-pager --full status "$SERVICE_NAME" || true
fi

# 9. Configure Tailscale Serve over Unix domain socket
if [ "$SKIP_TAILSCALE_SERVE" -eq 1 ]; then
  log "Skipping tailscale serve configuration (--skip-tailscale-serve)"
elif [ "$DRY_RUN" -eq 1 ]; then
  log "[dry-run] Would run: tailscale serve --bg --service=svc:t3-hub --https=443 unix:/run/t3-hub/hub.sock"
elif command -v tailscale >/dev/null 2>&1; then
  log "Configuring Tailscale Serve for svc:t3-hub -> unix:/run/t3-hub/hub.sock"
  tailscale serve --bg --service=svc:t3-hub --https=443 unix:/run/t3-hub/hub.sock
else
  log "WARN: tailscale CLI not found; install Tailscale, join with --advertise-tags=tag:t3-hub, then run:"
  log "      tailscale serve --bg --service=svc:t3-hub --https=443 unix:/run/t3-hub/hub.sock"
fi

log "Post-install note (P2-9): verify 'tailscale whois --json <owner-tailnet-ip>' includes your admin capability."
log "                          If Tailscale Services omits Service app caps in WhoIs, set T3_HUB_ADMIN_CAPABILITY= (empty) in ${ENV_FILE}."
log "Done."
