# t3-worker: T3 Code Docker worker

Container and Docker Compose templates for a non-root `t3 serve` worker that joins [t3-hub](../../README.md) over Tailscale on its own. No secrets or tailnet-specific settings go into the image. Licensed under [MIT-NC](../../LICENSE).

## Quickstart

### 1. Mint a Worker Join Token in `t3-hub`

1. Open `https://t3-hub.<your-tailnet>.ts.net/hub`.
2. Authenticate with your WebAuthn passkey and open **Workers → Mint Join Token**.
3. Choose lifecycle (`persistent` or `ephemeral`), TTL, and max uses.
4. Save the returned token into a `0600` secret file owned by UID `1000` (or `0644` inside a `0700` host directory so the non-root worker container can read it):

```bash
cd docker/t3-worker
cp .env.example .env
printf '%s' '<paste-t3w-join-token>' > ./t3_hub_join_token.secret
chown 1000:1000 ./t3_hub_join_token.secret
chmod 0600 ./t3_hub_join_token.secret
```

### 2. Configure `.env`

Set `T3_HUB_URL`, `TS_AUTHKEY` (scoped to `tag:t3-worker`), `T3_WORKER_NAME`, and `T3_PROVIDERS` in `.env`.

### 3. Launch a Profile

Long-lived worker, on named volumes:

```bash
docker compose -f docker-compose.persistent.yml up -d --build
```

Throwaway worker, on `tmpfs` with a read-only root filesystem:

```bash
docker compose -f docker-compose.ephemeral.yml up --build
```

On shutdown (`Ctrl-C` or `docker compose -f docker-compose.ephemeral.yml down`), the ephemeral worker calls `POST /hub/api/v1/workers/:id/leave`. The hub then unlinks its inbound peer edges before the container exits.

---

## Persistent and ephemeral profiles

| | Persistent | Ephemeral |
| --- | --- | --- |
| Tailscale auth key | Non-ephemeral `tag:t3-worker` key | Ephemeral `tag:t3-worker` key (`--ephemeral`) |
| Tailscale state | Named volume `ts-state` | `tmpfs` (64 MB), gone on stop |
| `T3CODE_HOME` | Named volume `t3-data`, keeps `environment-id` and `settings.json` | `tmpfs` (1 GB, `0700`), fresh `environment-id` per run |
| `/workspace` | Named volume `workspace`, or a host bind mount | `tmpfs` (4 GB) |
| Root filesystem | Writable, non-root | `read_only: true` |
| On `SIGTERM` | Stops `t3 serve` (<=8s grace); hub marks it offline until restart | Calls `/workers/:id/leave` (3s + 0.5s + 2s = 5.5s max), stops `t3 serve` (<=3s), exits `0` (<9s total) |
| Crash recovery | Reconnects on restart (`restart: unless-stopped`) | Hub reaps it after `reap_after_minutes` (default `15m`) |

---

## Security

- Only the `tailscale/tailscale` sidecar holds `NET_ADMIN` and `TS_AUTHKEY`. It sets `TS_OUTBOUND_HTTP_PROXY_LISTEN=127.0.0.1:1055`, and `entrypoint.sh` sends hub join, leave, and health requests through `T3_HUB_PROXY` (`http://127.0.0.1:1055`). MagicDNS then resolves in userspace mode and `WhoIs` reports the worker `tag:t3-worker` node. The worker container shares the sidecar network namespace (`network_mode: service:ts`) and runs as UID 1000 / GID 1000 with `cap_drop: [ALL]` and `no-new-privileges:true`.
- The worker never sends its own URL to the hub. The hub checks `tag:t3-worker` with Tailscale `WhoIs` and derives the worker URL as `https://<WhoIs.Node.Name>:7443`.
- Workers get no outbound peer access by default. Join tokens set `worker -> * = none`, and the ACL in [../../deploy/lxc/tailscale-acl.example.jsonc](../../deploy/lxc/tailscale-acl.example.jsonc) gives `tag:t3-worker` no outbound access to core servers or workstations.
- Credentials stay out of `docker logs`, process arguments, and child processes. `entrypoint.sh` removes `T3_HUB_JOIN_TOKEN` from the environment (`env -u T3_HUB_JOIN_TOKEN`) before starting `t3 serve`, passes `joinToken`, `pairingCode`, and `leaveToken` to `jq` and `curl` via stdin (`--data-binary @-`), and pipes `t3 serve` output through [scrub-logs.mjs](./scrub-logs.mjs). The scrubber strips startup `Token:`, `Pairing URL:`, `App link:`, `/pair#token=`, `t3code://pair`, `t3w_*` join tokens, `t3wl_*` leave tokens, bearer/DPoP headers, and the terminal QR block. After enrollment, the worker revokes only its own join and startup pairing links.
- The `t3` binary is pinned and checked. `Dockerfile` defaults to `T3_VERSION=0.1.17` and verifies the download SHA-256 against both the upstream `SHA256SUMS` file and the digest pinned in the `Dockerfile`. To use another T3 Code release, set `T3_VERSION` and the matching `T3_SHA256_AMD64` (or `T3_SHA256_X64`) and `T3_SHA256_ARM64` build args. The hub allowlist (`0.1.15,0.1.16,0.1.17` by default) still decides whether the hub will manage that version.

---

## Join and `leaveToken` lifecycle

`t3-hub` authenticates ephemeral worker self-removal with both Tailscale `WhoIs` (`Node.StableID`) and a per-worker cryptographic `leaveToken` (`t3wl_...`, derived via HKDF-HMAC from the hub master key, worker ID, and DPoP key thumbprint).

1. **Mint join token:** Operator mints a scoped `t3w_...` join token in `t3-hub` and stores it in a `0600` secret file readable by UID `1000`.
2. **Join (`POST /hub/api/v1/workers/join`):** On first boot (when `$T3CODE_HOME/userdata/.hub-enrolled` is absent), `entrypoint.sh` starts `t3 serve`, runs a pre-flight `/hub/api/v1/health` check through `T3_HUB_PROXY`, mints a 5-minute pairing code, and posts `joinToken` + `pairingCode` via stdin.
3. **Persist `leaveToken` atomically (`0600`):** The hub returns `{ environment, derivedUrl, leaveToken }`. `entrypoint.sh` atomically writes (with `umask 077`, `chmod 0600`, `mv -f`) both:
   - `$T3CODE_HOME/userdata/.hub-enrolled` (hub environment ID)
   - `$T3CODE_HOME/userdata/.hub-enrolled.leave` (`t3wl_...` leave token)
4. **Restart behavior:**
   - **Persistent (`T3_WORKER_LIFECYCLE=persistent`):** Keeps `settings.json`, `.hub-enrolled`, and `.hub-enrolled.leave` on the `t3-data` volume. On restart, `entrypoint.sh` reloads the enrollment ID and `.leave` token without needing `t3_hub_join_token.secret`. On `SIGTERM`, it stops `t3 serve` cleanly without calling `/leave`.
   - **Ephemeral (`T3_WORKER_LIFECYCLE=ephemeral`):** Clears any stale `.hub-enrolled` and `.hub-enrolled.leave` on startup (in case a non-`tmpfs` directory survived a `SIGKILL`). On `SIGTERM`/`SIGINT`, `entrypoint.sh` reads `.hub-enrolled` and `.hub-enrolled.leave`, submits `{"leaveToken":"t3wl_..."}` via stdin (`--data-binary @-`) to `POST /hub/api/v1/workers/:id/leave` with a bounded budget (attempt 1: 3s connect/max timeout; on transient `000`/`5xx` only, 0.5s backoff + attempt 2: 2s connect/max timeout = **5.5s max**; never retries `4xx`), deletes both marker files, stops `t3 serve` (<=3s grace after `/leave`, keeping total teardown `<9s` inside Docker's default 10s `stop_grace_period`), and exits `0`.
5. **Replay and force-delete guarantees:** Once the worker leaves or an operator deletes it from `t3-hub`, all inbound peer links and device links are cleaned up. Replaying the same `leaveToken` returns a uniform `403 worker_leave_forbidden` (no existence oracle).

---

## Building and cutting over worker images

### Local build and lint

Validate the Compose files and Dockerfile before building:

```bash
docker buildx build --check docker/t3-worker
```

Build the default pinned image (`T3_VERSION=0.1.17`):

```bash
docker build -t t3-worker:0.1.17 docker/t3-worker
```

Build a different allowlisted T3 Code release without editing `Dockerfile` by passing pinned SHA-256 digests from the official `SHA256SUMS`:

```bash
docker build \
  --build-arg T3_VERSION=<version> \
  --build-arg T3_SHA256_AMD64=<amd64-sha256> \
  --build-arg T3_SHA256_ARM64=<arm64-sha256> \
  -t t3-worker:<version> \
  docker/t3-worker
```

Verify the built image runs non-root and contains the expected `t3` binary:

```bash
docker run --rm --entrypoint /bin/sh t3-worker:0.1.17 -c 'id && t3 --version'
```

### Cutover procedure for existing workers

- **Ephemeral workers:** Stop the old stack (`docker compose -f docker-compose.ephemeral.yml down`). If the old image predates `leaveToken` support, `/leave` will return `403` and you MUST delete the stale worker once in `t3-hub` (or wait for `reap_after_minutes`). Mint a fresh ephemeral join token, update `T3_WORKER_IMAGE` in `.env`, and start the new image (`up -d`).
- **Persistent workers (keeping enrollment):** Update `T3_WORKER_IMAGE` in `.env` and recreate only the `worker` container (`docker compose -f docker-compose.persistent.yml up -d --no-deps worker`). The `t3-data` volume preserves `environment-id`, `settings.json`, and `.hub-enrolled`. If the worker was originally enrolled before `leaveToken` existed, it stays enrolled cleanly for persistent operation; if you ever need a fresh `.hub-enrolled.leave` or if the worker was force-deleted from `t3-hub`, remove `.hub-enrolled` and `.hub-enrolled.leave` from `t3-data`, mount a new join token, and restart.

---

## Troubleshooting `403 worker_leave_forbidden`

`t3-hub` intentionally returns a uniform `403 worker_leave_forbidden` on every rejected `/workers/:id/leave` request so unauthenticated callers cannot probe worker IDs. Check the hub audit log (`worker.leave.denied`) for the exact `reason`:

| Hub audit `reason` | Cause | Fix |
| --- | --- | --- |
| `invalid_leave_token` | Image predates `leaveToken`, or `.hub-enrolled.leave` is missing/empty/corrupted | Rebuild `t3-worker` from current `docker/t3-worker`, delete the old worker in `t3-hub`, and re-enroll. |
| `worker_not_found` | Worker was already force-deleted, auto-reaped, or previously left (replay) | Expected for already-removed workers; no action required. |
| `whois_not_found` | Tailscale sidecar (`ts`) stopped before `worker` finished `/leave`, or proxy was bypassed | Keep `depends_on: [ts]` and `stop_grace_period: 15s` so `worker` stops before `ts`. |
| `stable_id_mismatch` | Leave request came from a different Tailscale node (`Node.StableID`) than the one that joined | Ensure persistent `ts-state` is preserved and do not copy `.hub-enrolled.leave` between nodes. |

---

## Provider mounts

Do not bake API keys or OAuth credentials into the image. Set the provider name in `T3_PROVIDERS` (comma-separated) so `entrypoint.sh` seeds `$T3CODE_HOME/userdata/settings.json` on first boot, then mount the credentials and binaries the provider needs at runtime.

### 1. Antigravity (`agy`)

> **Important:** Antigravity requires **BOTH** `~/.gemini/` **and** `~/.config/antigravity/` (which stores `credential-user-scope` with mode `0600`). Mounting only `~/.gemini/` fails authentication.

1. Set `T3_PROVIDERS=antigravity` (or include `antigravity` in a comma-separated list).
2. Add these volume mounts to `services.worker.volumes`:

```yaml
volumes:
  - ${HOME}/.gemini:/home/worker/.gemini
  - ${HOME}/.config/antigravity:/home/worker/.config/antigravity
  # Mount host `agy` binary if not installed in a custom child image:
  - ${HOME}/.local/bin/agy:/home/worker/.local/bin/agy:ro
```

For ephemeral read-only workers that do not need OAuth refresh writes, append `:ro` to both credential mounts.

### 2. Muse (`muse`)

> **Important:** Muse uses the XDG config directory **`~/.config/muse/`** (`auth.json` `0600`, `settings.json`, `trust.json`, `approval-policy.json`), **not** `~/.muse/`.

1. Set `T3_PROVIDERS=muse`.
2. Add these volume mounts to `services.worker.volumes`:

```yaml
volumes:
  - ${HOME}/.config/muse:/home/worker/.config/muse
  # Mount host `muse` binary if not installed in a custom child image:
  - ${HOME}/.local/bin/muse:/home/worker/.local/bin/muse:ro
```

### 3. Claude Code (`claudeAgent`)

1. Build with `INSTALL_CLAUDE=true` in `.env` (installs `@anthropic-ai/claude-code`).
2. Set `T3_PROVIDERS=claudeAgent` (or `T3_PROVIDERS=claude`, which maps to the `"claudeAgent"` provider driver in T3 Code v0.1.15–0.1.17+).
3. Give it credentials in one of two ways. For an API key, pass `ANTHROPIC_API_KEY` by Docker secret or env file. This suits ephemeral workers. For OAuth, mount these paths read-write if the CLI refreshes tokens:

```yaml
volumes:
  - ${HOME}/.claude:/home/worker/.claude
  - ${HOME}/.claude.json:/home/worker/.claude.json
```

### 4. Codex (`codex`)

1. Build with `INSTALL_CODEX=true` in `.env` (installs `@openai/codex`).
2. Set `T3_PROVIDERS=codex`.
3. Provide credentials via **either** `OPENAI_API_KEY` or bind mount:

```yaml
volumes:
  - ${HOME}/.codex:/home/worker/.codex
```

### 5. OpenCode (`opencode`)

1. Build with `INSTALL_OPENCODE=true` in `.env` (installs `opencode-ai`).
2. Set `T3_PROVIDERS=opencode`.
3. Mount config and pass your provider API key(s):

```yaml
volumes:
  - ${HOME}/.config/opencode:/home/worker/.config/opencode
```

### Custom `providerInstances` JSON

For advanced provider options, mount a JSON file containing a `providerInstances` map and point `T3_PROVIDER_CONFIG_FILE` to it (e.g., `/config/providers.json:ro`). `entrypoint.sh` merges it on initial seed without overwriting existing persistent `settings.json`.

---

## License

[MIT-NC (MIT Non-Commercial)](../../LICENSE). Free for personal, educational, research, and non-commercial use. Commercial use requires separate written permission.
