#!/usr/bin/env bash
# MIT-NC (MIT Non-Commercial) License (see top-level LICENSE) — t3-worker hardened 4-step lifecycle entrypoint (SPEC v2 Section 5.2)
#
# 1. Pre-seed $T3CODE_HOME/userdata/settings.json (if missing or lifecycle=ephemeral).
# 2. Read & scrub T3_HUB_JOIN_TOKEN before starting `t3 serve` on 127.0.0.1 piped through
#    scrub-logs.mjs (zero leaked tokens/QR in logs or subprocess environ).
# 3. Wait for /.well-known/t3/environment (200), verify hub reachability via tailscale
#    outbound proxy (TS_OUTBOUND_HTTP_PROXY_LISTEN), mint 5m pairing code, join t3-hub
#    (WhoIs-derived URL; never sends a caller URL), revoke ONLY script-owned/startup
#    pairing IDs, and record .hub-enrolled.
# 4. Trap SIGTERM/SIGINT: if lifecycle=ephemeral, call /workers/:id/leave (3s + 0.5s backoff + 2s retry = 5.5s max)
#    before stopping `t3 serve` (<=2.5s grace after /leave; <9s total teardown inside Docker's 10s default);
#    if persistent, stop `t3 serve` cleanly (<=8s grace) without unlinking.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

T3_BIN="${T3_BIN:-t3}"
export T3CODE_HOME="${T3CODE_HOME:-${HOME}/.t3}"
export T3CODE_HOST="${T3CODE_HOST:-127.0.0.1}"
export T3CODE_PORT="${T3CODE_PORT:-3773}"
export T3CODE_TELEMETRY_ENABLED=false
export DO_NOT_TRACK=1
export T3CODE_NO_BROWSER=1

T3_WORKER_LIFECYCLE="${T3_WORKER_LIFECYCLE:-persistent}"
case "$T3_WORKER_LIFECYCLE" in
  persistent|ephemeral) ;;
  *)
    printf '[t3-worker] ERROR: T3_WORKER_LIFECYCLE must be "persistent" or "ephemeral" (got "%s")\n' "$T3_WORKER_LIFECYCLE" >&2
    exit 2
    ;;
esac

T3_WORKER_NAME="${T3_WORKER_NAME:-$(hostname)}"
T3_PROVIDERS="${T3_PROVIDERS:-}"
T3_PROVIDER_CONFIG_FILE="${T3_PROVIDER_CONFIG_FILE:-}"
T3_HUB_URL="${T3_HUB_URL:-}"
T3_HUB_URL="${T3_HUB_URL%/}"
if [ "${T3_HUB_PROXY+x}" != "x" ]; then
  T3_HUB_PROXY="http://127.0.0.1:1055"
fi
T3_HUB_JOIN_TOKEN_FILE="${T3_HUB_JOIN_TOKEN_FILE:-/run/secrets/t3_hub_join_token}"
T3_WORKER_READY_TIMEOUT_S="${T3_WORKER_READY_TIMEOUT_S:-30}"
T3_HUB_JOIN_RETRIES="${T3_HUB_JOIN_RETRIES:-5}"
T3_HUB_PREFLIGHT_RETRIES="${T3_HUB_PREFLIGHT_RETRIES:-5}"

if [ -n "${T3_SCRUBBER_SCRIPT:-}" ] && [ -f "${T3_SCRUBBER_SCRIPT}" ]; then
  SCRUBBER_SCRIPT="${T3_SCRUBBER_SCRIPT}"
elif [ -f "${SCRIPT_DIR}/scrub-logs.mjs" ]; then
  SCRUBBER_SCRIPT="${SCRIPT_DIR}/scrub-logs.mjs"
elif [ -f "/usr/local/lib/t3-worker/scrub-logs.mjs" ]; then
  SCRUBBER_SCRIPT="/usr/local/lib/t3-worker/scrub-logs.mjs"
else
  printf '[t3-worker] ERROR: scrub-logs.mjs not found\n' >&2
  exit 1
fi

USERDATA_DIR="${T3CODE_HOME}/userdata"
SETTINGS_FILE="${USERDATA_DIR}/settings.json"
ENROLLED_MARKER="${USERDATA_DIR}/.hub-enrolled"

mkdir -p "$USERDATA_DIR"

log_info() {
  printf '[t3-worker] %s\n' "$1"
}

log_warn() {
  printf '[t3-worker] WARN: %s\n' "$1" >&2
}

log_error() {
  printf '[t3-worker] ERROR: %s\n' "$1" >&2
}

# Atomically write a 0600 file inside USERDATA_DIR without a world-readable TOCTOU window
write_secret_file() {
  local target_path="$1"
  local value="$2"
  local tmp_file
  tmp_file="$(umask 077 && mktemp "${USERDATA_DIR}/.secret.XXXXXX")"
  chmod 0600 "$tmp_file"
  printf '%s\n' "$value" > "$tmp_file"
  mv -f "$tmp_file" "$target_path"
}

# Build curl extra args: uses Tailscale outbound HTTP proxy (P0-1) in production,
# or optional local CI Unix socket in T3_WORKER_TEST_MODE=1 (NEVER used in production)
build_hub_curl_args() {
  HUB_CURL_ARGS=(-sS -H "Content-Type: application/json")
  if [ "${T3_WORKER_TEST_MODE:-}" = "1" ]; then
    if [ -n "${T3_HUB_TEST_UNIX_SOCKET:-}" ]; then
      HUB_CURL_ARGS+=(--unix-socket "${T3_HUB_TEST_UNIX_SOCKET}")
    fi
    if [ -n "${T3_HUB_TEST_FORWARDED_FOR:-}" ]; then
      HUB_CURL_ARGS+=(-H "X-Forwarded-For: ${T3_HUB_TEST_FORWARDED_FOR}")
    fi
  else
    if [ -n "${T3_HUB_PROXY:-}" ]; then
      HUB_CURL_ARGS+=(--proxy "${T3_HUB_PROXY}")
    fi
  fi
}

# ---- Step 1: Pre-seed $T3CODE_HOME/userdata/settings.json ----
seed_settings_if_needed() {
  if [ -f "$SETTINGS_FILE" ] && [ "$T3_WORKER_LIFECYCLE" = "persistent" ]; then
    log_info "Preserving existing persistent settings at ${SETTINGS_FILE}"
    return 0
  fi

  local providers_csv="$T3_PROVIDERS"
  # Auto-detect mounted Antigravity / Muse credentials if T3_PROVIDERS is unset
  if [ -z "$providers_csv" ]; then
    local detected=()
    if [ -d "${HOME}/.gemini" ] && [ -f "${HOME}/.config/antigravity/credential-user-scope" ]; then
      detected+=("antigravity")
    fi
    if [ -f "${HOME}/.config/muse/auth.json" ]; then
      detected+=("muse")
    fi
    if [ "${#detected[@]}" -gt 0 ]; then
      providers_csv="$(IFS=,; printf '%s' "${detected[*]}")"
    fi
  fi

  local instances_json='{}'
  if [ -n "$providers_csv" ]; then
    IFS=',' read -r -a prov_arr <<< "$providers_csv"
    for raw_prov in "${prov_arr[@]}"; do
      local prov
      prov="$(printf '%s' "$raw_prov" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
      [ -n "$prov" ] || continue
      case "$prov" in
        antigravity)
          instances_json="$(printf '%s' "$instances_json" | jq '. + {"antigravity-worker":{"driver":"antigravity","displayName":"Antigravity Worker","enabled":true,"config":{}}}')"
          ;;
        muse)
          instances_json="$(printf '%s' "$instances_json" | jq '. + {"muse-worker":{"driver":"muse","displayName":"Muse Worker","enabled":true,"config":{}}}')"
          ;;
        claude|claudeagent)
          instances_json="$(printf '%s' "$instances_json" | jq '. + {"claude-worker":{"driver":"claudeAgent","displayName":"Claude Code Worker","enabled":true,"config":{}}}')"
          ;;
        codex)
          instances_json="$(printf '%s' "$instances_json" | jq '. + {"codex-worker":{"driver":"codex","displayName":"Codex Worker","enabled":true,"config":{}}}')"
          ;;
        opencode)
          instances_json="$(printf '%s' "$instances_json" | jq '. + {"opencode-worker":{"driver":"opencode","displayName":"OpenCode Worker","enabled":true,"config":{}}}')"
          ;;
        *)
          instances_json="$(printf '%s' "$instances_json" | jq --arg p "$prov" '. + {($p + "-worker"):{"driver":$p,"displayName":($p + " Worker"),"enabled":true,"config":{}}}')"
          ;;
      esac
    done
  fi

  if [ -n "$T3_PROVIDER_CONFIG_FILE" ] && [ -f "$T3_PROVIDER_CONFIG_FILE" ]; then
    instances_json="$(jq -s '.[0] * .[1]' <(printf '%s' "$instances_json") "$T3_PROVIDER_CONFIG_FILE")"
  fi

  local tmp_settings
  tmp_settings="$(mktemp "${USERDATA_DIR}/.settings.json.XXXXXX")"
  jq -n \
    --arg envName "$T3_WORKER_NAME" \
    --argjson providerInstances "$instances_json" \
    '{
      linkedEnvironmentsEnabled: true,
      environmentName: $envName,
      providerInstances: $providerInstances
    }' > "$tmp_settings"
  chmod 0600 "$tmp_settings"
  mv -f "$tmp_settings" "$SETTINGS_FILE"
  log_info "Pre-seeded ${SETTINGS_FILE} (lifecycle=${T3_WORKER_LIFECYCLE}, name=${T3_WORKER_NAME})"
}

# P1-4 / P3-9: Revoke ONLY the explicitly captured startup + script-created pairing IDs,
# NEVER wiping concurrent peer-link pairing tokens minted by t3-hub's async reconciler!
revoke_specific_pairing_ids() {
  local id
  for id in "$@"; do
    [ -n "$id" ] || continue
    "$T3_BIN" auth pairing revoke --base-dir "$T3CODE_HOME" "$id" >/dev/null 2>&1 || true
  done
}

# ---- Step 4: Graceful SIGTERM / SIGINT Teardown ----
T3_PID=""
SCRUBBER_PID=""
LOG_FIFO=""
RESP_FILE=""
HUB_ENV_ID=""
HUB_LEAVE_TOKEN=""
SHUTTING_DOWN=0

stop_scrubber() {
  local max_flush_ticks="${1:-20}"
  local max_term_ticks="${2:-10}"
  if [ -n "$SCRUBBER_PID" ] && kill -0 "$SCRUBBER_PID" 2>/dev/null; then
    local waited=0
    while kill -0 "$SCRUBBER_PID" 2>/dev/null && [ "$waited" -lt "$max_flush_ticks" ]; do
      sleep 0.1
      waited=$((waited + 1))
    done
    if kill -0 "$SCRUBBER_PID" 2>/dev/null; then
      kill -TERM "$SCRUBBER_PID" 2>/dev/null || true
      waited=0
      while kill -0 "$SCRUBBER_PID" 2>/dev/null && [ "$waited" -lt "$max_term_ticks" ]; do
        sleep 0.1
        waited=$((waited + 1))
      done
    fi
    if kill -0 "$SCRUBBER_PID" 2>/dev/null; then
      kill -KILL "$SCRUBBER_PID" 2>/dev/null || true
    fi
    wait "$SCRUBBER_PID" 2>/dev/null || true
  fi
}

cleanup_on_exit() {
  unset JOIN_TOKEN HUB_LEAVE_TOKEN 2>/dev/null || true
  if [ -n "$RESP_FILE" ] && [ -e "$RESP_FILE" ]; then
    rm -f "$RESP_FILE" || true
  fi
  if [ -n "$T3_PID" ] && kill -0 "$T3_PID" 2>/dev/null; then
    kill -TERM "$T3_PID" 2>/dev/null || true
    local waited=0
    while kill -0 "$T3_PID" 2>/dev/null && [ "$waited" -lt 30 ]; do
      sleep 0.1
      waited=$((waited + 1))
    done
    if kill -0 "$T3_PID" 2>/dev/null; then
      kill -KILL "$T3_PID" 2>/dev/null || true
    fi
    wait "$T3_PID" 2>/dev/null || true
  fi
  stop_scrubber
  if [ -n "$LOG_FIFO" ] && [ -e "$LOG_FIFO" ]; then
    rm -f "$LOG_FIFO" || true
  fi
}

# P3-10: Pass exit_code through handle_shutdown so STARTUP_TIMEOUT / errors exit non-zero
handle_shutdown() {
  local sig="$1"
  local exit_code="${2:-0}"
  if [ "$SHUTTING_DOWN" -eq 1 ]; then
    return 0
  fi
  SHUTTING_DOWN=1
  log_info "Received ${sig}; beginning ${T3_WORKER_LIFECYCLE} shutdown"

  local leave_attempted=0
  if [ "$T3_WORKER_LIFECYCLE" = "ephemeral" ] && [ -n "$T3_HUB_URL" ]; then
    if [ -z "$HUB_ENV_ID" ] && [ -s "$ENROLLED_MARKER" ]; then
      HUB_ENV_ID="$(tr -d '[:space:]' < "$ENROLLED_MARKER" 2>/dev/null || true)"
    fi
    if [ -z "$HUB_LEAVE_TOKEN" ] && [ -s "${ENROLLED_MARKER}.leave" ]; then
      HUB_LEAVE_TOKEN="$(tr -d '[:space:]' < "${ENROLLED_MARKER}.leave" 2>/dev/null || true)"
    fi
    if [ -n "$HUB_ENV_ID" ]; then
      if [[ ! "$HUB_ENV_ID" =~ ^[A-Za-z0-9_-]+$ ]]; then
        log_warn "Invalid enrolled environment ID format; skipping /leave notification"
      elif [ -z "$HUB_LEAVE_TOKEN" ]; then
        log_warn "Missing leave token (${ENROLLED_MARKER}.leave); skipping /leave for env=${HUB_ENV_ID} (hub will auto-reap or delete manually)"
      else
        leave_attempted=1
        build_hub_curl_args
        local leave_url="${T3_HUB_URL}/hub/api/v1/workers/${HUB_ENV_ID}/leave"
        local leave_payload
        leave_payload="$(printf '%s' "$HUB_LEAVE_TOKEN" | jq -Rsc '{"leaveToken": .}' 2>/dev/null || true)"
        local leave_status="000"
        if [ -n "$leave_payload" ]; then
          # Bounded /leave budget: attempt 1 (3s) + 0.5s backoff + attempt 2 (2s) = 5.5s max
          leave_status="$(printf '%s' "$leave_payload" | curl "${HUB_CURL_ARGS[@]}" --connect-timeout 3 --max-time 3 -X POST --data-binary @- -o /dev/null -w '%{http_code}' "$leave_url" 2>/dev/null || true)"
          [ -n "$leave_status" ] || leave_status="000"
          # Retry once on transient network/5xx errors; never retry 4xx
          case "$leave_status" in
            000|500|502|503|504)
              sleep 0.5
              leave_status="$(printf '%s' "$leave_payload" | curl "${HUB_CURL_ARGS[@]}" --connect-timeout 2 --max-time 2 -X POST --data-binary @- -o /dev/null -w '%{http_code}' "$leave_url" 2>/dev/null || true)"
              [ -n "$leave_status" ] || leave_status="000"
              ;;
          esac
        fi
        unset leave_payload
        if [ "$leave_status" = "200" ] || [ "$leave_status" = "204" ]; then
          log_info "Notified t3-hub of ephemeral leave (env=${HUB_ENV_ID}, status=${leave_status})"
        else
          log_warn "t3-hub leave returned HTTP ${leave_status} for env=${HUB_ENV_ID}"
        fi
      fi
      unset HUB_LEAVE_TOKEN
      rm -f "$ENROLLED_MARKER" "${ENROLLED_MARKER}.leave" || true
    fi
  fi

  # Keep total teardown comfortably inside Docker's default 10s stop_grace_period:
  # - after /leave (<=5.5s): <=2.5s for t3 serve + <=0.6s for scrubber = <=8.6s total
  # - persistent (no /leave): <=8s for t3 serve + <=1s for scrubber = <=9s total
  local t3_wait_ticks=80
  local scrubber_flush_ticks=8
  local scrubber_term_ticks=2
  if [ "$leave_attempted" -eq 1 ]; then
    t3_wait_ticks=25
    scrubber_flush_ticks=4
    scrubber_term_ticks=2
  fi

  if [ -n "$T3_PID" ] && kill -0 "$T3_PID" 2>/dev/null; then
    kill -TERM "$T3_PID" 2>/dev/null || true
    local waited=0
    while kill -0 "$T3_PID" 2>/dev/null && [ "$waited" -lt "$t3_wait_ticks" ]; do
      sleep 0.1
      waited=$((waited + 1))
    done
    if kill -0 "$T3_PID" 2>/dev/null; then
      log_warn "t3 serve did not exit within grace period; sending SIGKILL"
      kill -KILL "$T3_PID" 2>/dev/null || true
    fi
    wait "$T3_PID" 2>/dev/null || true
  fi

  stop_scrubber "$scrubber_flush_ticks" "$scrubber_term_ticks"
  cleanup_on_exit
  log_info "Shutdown complete (exit=${exit_code})"
  exit "$exit_code"
}

trap 'handle_shutdown SIGTERM 0' TERM
trap 'handle_shutdown SIGINT 0' INT
trap 'cleanup_on_exit' EXIT

# Execute Step 1
seed_settings_if_needed
if [ "$T3_WORKER_LIFECYCLE" = "ephemeral" ]; then
  rm -f "$ENROLLED_MARKER" "${ENROLLED_MARKER}.leave"
fi

# P2-7: Read join token into shell var and unset T3_HUB_JOIN_TOKEN BEFORE spawning t3 serve
# so neither t3 serve nor any agent subprocess ever inherits T3_HUB_JOIN_TOKEN!
JOIN_TOKEN="$(printf '%s' "${T3_HUB_JOIN_TOKEN:-}" | tr -d '[:space:]')"
unset T3_HUB_JOIN_TOKEN
if [ -z "$JOIN_TOKEN" ] && [ -r "$T3_HUB_JOIN_TOKEN_FILE" ]; then
  JOIN_TOKEN="$(tr -d '[:space:]' < "$T3_HUB_JOIN_TOKEN_FILE")"
fi

# P2-7: Fail non-zero if T3_HUB_URL is configured and .hub-enrolled is absent/empty, but no join token can be read
if [ -n "$T3_HUB_URL" ] && [ ! -s "$ENROLLED_MARKER" ] && [ -z "$JOIN_TOKEN" ]; then
  if [ -e "$T3_HUB_JOIN_TOKEN_FILE" ] && [ ! -r "$T3_HUB_JOIN_TOKEN_FILE" ]; then
    log_error "T3_HUB_URL is set but join token file '${T3_HUB_JOIN_TOKEN_FILE}' is not readable by UID $(id -u). Fix ownership (chown 1000:1000) or mode (0644 in a 0700 host dir)."
  else
    log_error "T3_HUB_URL is set (${T3_HUB_URL}) and no existing enrollment marker exists, but no join token was found in T3_HUB_JOIN_TOKEN or '${T3_HUB_JOIN_TOKEN_FILE}'."
  fi
  exit 1
fi

# ---- Step 2: Start t3 serve foreground piped through credential scrubber ----
LOG_FIFO="$(mktemp -u "${TMPDIR:-/tmp}/t3-worker-log.XXXXXX")"
mkfifo -m 0600 "$LOG_FIFO"

env -u T3_HUB_JOIN_TOKEN node "$SCRUBBER_SCRIPT" < "$LOG_FIFO" &
SCRUBBER_PID=$!

env -u T3_HUB_JOIN_TOKEN "$T3_BIN" serve \
  --host "$T3CODE_HOST" \
  --port "$T3CODE_PORT" \
  --base-dir "$T3CODE_HOME" \
  --no-browser \
  >"$LOG_FIFO" 2>&1 &
T3_PID=$!

# ---- Step 3: Wait for /.well-known/t3/environment (200) -> Pre-flight -> Auto-Join -> Cleanup ----
WELL_KNOWN_URL="http://127.0.0.1:${T3CODE_PORT}/.well-known/t3/environment"
ready=0
max_checks=$((T3_WORKER_READY_TIMEOUT_S * 5))
for ((i = 0; i < max_checks; i++)); do
  if ! kill -0 "$T3_PID" 2>/dev/null; then
    log_warn "t3 serve exited before becoming ready"
    wait "$T3_PID" || exit $?
    exit 1
  fi
  http_code="$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' "$WELL_KNOWN_URL" 2>/dev/null || printf '000')"
  if [ "$http_code" = "200" ]; then
    ready=1
    break
  fi
  sleep 0.2
done

if [ "$ready" -ne 1 ]; then
  log_warn "Timed out waiting for ${WELL_KNOWN_URL} after ${T3_WORKER_READY_TIMEOUT_S}s"
  handle_shutdown "STARTUP_TIMEOUT" 1
  exit 1
fi

log_info "t3 serve is healthy at ${WELL_KNOWN_URL}"

# Capture initial startup pairing IDs BEFORE join so we revoke only our own IDs (P1-4 / P3-9)
INITIAL_PAIRING_IDS=()
while IFS= read -r init_id; do
  [ -n "$init_id" ] || continue
  INITIAL_PAIRING_IDS+=("$init_id")
done < <("$T3_BIN" auth pairing list --base-dir "$T3CODE_HOME" --json 2>/dev/null | jq -r '.[].id // empty' || true)

if [ -n "$T3_HUB_URL" ] && [ -n "$JOIN_TOKEN" ] && [ ! -s "$ENROLLED_MARKER" ]; then
  build_hub_curl_args

  # P0-1: Pre-flight reachability check before minting a pairing code
  HEALTH_URL="${T3_HUB_URL}/hub/api/v1/health"
  hub_reachable=0
  for ((pf = 1; pf <= T3_HUB_PREFLIGHT_RETRIES; pf++)); do
    if curl "${HUB_CURL_ARGS[@]}" -fsS --connect-timeout 5 --max-time 5 "$HEALTH_URL" >/dev/null 2>&1; then
      hub_reachable=1
      break
    fi
    if [ "$pf" -lt "$T3_HUB_PREFLIGHT_RETRIES" ]; then
      sleep 1
    fi
  done

  if [ "$hub_reachable" -ne 1 ]; then
    unset JOIN_TOKEN
    revoke_specific_pairing_ids "${INITIAL_PAIRING_IDS[@]}"
    log_error "Worker cannot reach t3-hub over tailnet at ${HEALTH_URL} (proxy=${T3_HUB_PROXY:-none}). Verify ts sidecar TS_OUTBOUND_HTTP_PROXY_LISTEN=127.0.0.1:1055 and tailnet ACLs."
    handle_shutdown "HUB_UNREACHABLE" 1
    exit 1
  fi

  PAIRING_JSON="$("$T3_BIN" auth pairing create --base-dir "$T3CODE_HOME" --ttl 5m --label "t3-hub" --json 2>/dev/null || true)"
  PAIRING_ID="$(printf '%s' "$PAIRING_JSON" | jq -r '.id // empty' 2>/dev/null || true)"
  PAIRING_CODE="$(printf '%s' "$PAIRING_JSON" | jq -r '.credential // empty' 2>/dev/null || true)"
  if [ -z "$PAIRING_CODE" ]; then
    log_warn "Failed to mint pairing code via t3 auth pairing create"
    unset JOIN_TOKEN PAIRING_JSON PAIRING_CODE
    revoke_specific_pairing_ids "${INITIAL_PAIRING_IDS[@]}" "$PAIRING_ID"
    handle_shutdown "PAIRING_CREATE_FAILED" 1
    exit 1
  fi

  PROVIDERS_JSON="$(printf '%s' "$T3_PROVIDERS" | jq -Rsc 'split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))')"
  # P3-10: Pass secrets (JOIN_TOKEN, PAIRING_CODE) to jq via stdin, NEVER via --arg argv!
  # NOTE: Never send url/primaryUrl in payload; t3-hub derives worker URL exclusively from Tailscale WhoIs!
  JOIN_PAYLOAD="$(
    printf '%s\n%s' "$JOIN_TOKEN" "$PAIRING_CODE" | jq -Rsc \
      --arg workerLabel "$T3_WORKER_NAME" \
      --arg lifecycle "$T3_WORKER_LIFECYCLE" \
      --argjson providers "$PROVIDERS_JSON" \
      'split("\n") | {"joinToken": .[0], "pairingCode": .[1], "label": $workerLabel, "lifecycle": $lifecycle, "providers": $providers}'
  )"

  JOIN_URL="${T3_HUB_URL}/hub/api/v1/workers/join"
  joined=0
  RESP_FILE="$(umask 077 && mktemp "${TMPDIR:-/tmp}/t3-worker-join-resp.XXXXXX")"
  chmod 0600 "$RESP_FILE"

  for ((attempt = 1; attempt <= T3_HUB_JOIN_RETRIES; attempt++)); do
    # P1-4: 60s timeout + idempotent retry support
    join_http="$(printf '%s' "$JOIN_PAYLOAD" | curl "${HUB_CURL_ARGS[@]}" --connect-timeout 10 --max-time 60 -X POST --data-binary @- -o "$RESP_FILE" -w '%{http_code}' "$JOIN_URL" 2>/dev/null || true)"
    [ -n "$join_http" ] || join_http="000"
    if [ "$join_http" = "200" ] || [ "$join_http" = "201" ]; then
      HUB_ENV_ID="$(jq -r '.environment.id // .hubEnvId // .id // empty' "$RESP_FILE" 2>/dev/null || true)"
      HUB_LEAVE_TOKEN="$(jq -r '.leaveToken // empty' "$RESP_FILE" 2>/dev/null || true)"
      if [ -n "$HUB_ENV_ID" ]; then
        joined=1
        break
      fi
    fi
    # Do not retry permanent 4xx client/auth errors
    case "$join_http" in
      400|401|403|404|409)
        log_warn "t3-hub join rejected with HTTP ${join_http}"
        break
        ;;
    esac
    if [ "$attempt" -lt "$T3_HUB_JOIN_RETRIES" ]; then
      log_warn "t3-hub join attempt ${attempt}/${T3_HUB_JOIN_RETRIES} returned HTTP ${join_http}; retrying..."
      sleep "$attempt"
    fi
  done

  rm -f "$RESP_FILE"
  RESP_FILE=""
  unset JOIN_PAYLOAD PAIRING_JSON PAIRING_CODE

  # P1-4 / P3-9: Revoke ONLY our startup + join pairing IDs (never wiping concurrent hub peer-link tokens!)
  revoke_specific_pairing_ids "${INITIAL_PAIRING_IDS[@]}" "$PAIRING_ID"

  if [ "$joined" -ne 1 ]; then
    unset JOIN_TOKEN
    log_warn "Failed to enroll worker with t3-hub at ${JOIN_URL}"
    handle_shutdown "JOIN_FAILED" 1
    exit 1
  fi

  write_secret_file "$ENROLLED_MARKER" "$HUB_ENV_ID"
  if [ -n "$HUB_LEAVE_TOKEN" ]; then
    write_secret_file "${ENROLLED_MARKER}.leave" "$HUB_LEAVE_TOKEN"
  fi
  log_info "Enrolled with t3-hub (env=${HUB_ENV_ID}, lifecycle=${T3_WORKER_LIFECYCLE})"
elif [ -s "$ENROLLED_MARKER" ]; then
  HUB_ENV_ID="$(tr -d '[:space:]' < "$ENROLLED_MARKER")"
  if [ -s "${ENROLLED_MARKER}.leave" ]; then
    HUB_LEAVE_TOKEN="$(tr -d '[:space:]' < "${ENROLLED_MARKER}.leave")"
  fi
  revoke_specific_pairing_ids "${INITIAL_PAIRING_IDS[@]}"
  log_info "Reusing existing t3-hub enrollment (env=${HUB_ENV_ID})"
else
  revoke_specific_pairing_ids "${INITIAL_PAIRING_IDS[@]}"
  log_info "Running standalone (T3_HUB_URL not configured)"
fi

# Scrub join token variable from shell memory immediately after enrollment
unset JOIN_TOKEN

# Foreground wait loop (interruptible by SIGTERM/SIGINT traps)
t3_exit=0
while kill -0 "$T3_PID" 2>/dev/null; do
  if wait "$T3_PID"; then
    t3_exit=0
  else
    rc=$?
    if [ "$SHUTTING_DOWN" -eq 1 ]; then
      exit 0
    fi
    # If process is still alive (e.g. wait interrupted), keep waiting
    if kill -0 "$T3_PID" 2>/dev/null; then
      continue
    fi
    t3_exit=$rc
  fi
done

stop_scrubber
exit "$t3_exit"
