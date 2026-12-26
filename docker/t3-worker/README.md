# `t3-worker` — Hardened T3 Code Docker Worker

[MIT-NC (MIT Non-Commercial)](../../LICENSE)-licensed container and Docker Compose template for running isolated, non-root `t3 serve` agent workers that auto-enroll into [`t3-hub`](../../README.md) over Tailscale with zero manual UI clicks and zero secrets baked into the image.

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

**Long-lived worker (persistent named volumes):**

```bash
docker compose -f docker-compose.persistent.yml up -d --build
```

**Throwaway worker (ephemeral `tmpfs`, read-only rootfs, auto-leave on `SIGTERM`):**

```bash
docker compose -f docker-compose.ephemeral.yml up --build
```

On shutdown (`Ctrl-C` or `docker compose -f docker-compose.ephemeral.yml down`), the ephemeral worker calls `POST /hub/api/v1/workers/:id/leave` so `t3-hub` unlinks all inbound peer edges cleanly before exiting.

---

## Persistent vs. Ephemeral Profiles

| Dimension | `docker-compose.persistent.yml` | `docker-compose.ephemeral.yml` |
| --- | --- | --- |
| **Tailscale Auth Key** | Non-ephemeral `tag:t3-worker` key | **Ephemeral** `tag:t3-worker` key (`--ephemeral`) |
| **Tailscale State** | Named volume `ts-state` | `tmpfs` (64 MB) — vanishes on stop |
| **`T3CODE_HOME`** | Named volume `t3-data` (preserves `environment-id` & `settings.json`) | `tmpfs` (1 GB, `0700`) — fresh `environment-id` per run |
| **`/workspace`** | Named volume `workspace` (or host bind mount) | `tmpfs` (4 GB) |
| **Root Filesystem** | Standard non-root | `read_only: true` |
| **`SIGTERM` Behavior** | Stops `t3 serve` cleanly; hub marks offline until restart | Calls `/workers/:id/leave` (≤5s timeout), unlinks inbound edges, exits `0` |
| **Crash Recovery** | Reconnects on restart (`restart: unless-stopped`) | Hub auto-reaps after `reap_after_minutes` (default `15m`) |

---

## Security Model

- **Sidecar isolation & userspace outbound proxy:** Only the official `tailscale/tailscale` sidecar holds `NET_ADMIN` and `TS_AUTHKEY`. It enables `TS_OUTBOUND_HTTP_PROXY_LISTEN=127.0.0.1:1055`, and `entrypoint.sh` routes hub join/leave/health requests through `T3_HUB_PROXY` (`http://127.0.0.1:1055`) so MagicDNS resolves and WhoIs reports the worker's `tag:t3-worker` node identity in userspace mode. The `worker` container shares the sidecar's network namespace via `network_mode: service:ts` and runs as **UID `1000` / GID `1000`** with `cap_drop: [ALL]` and `no-new-privileges:true`.
- **Zero SSRF / URL spoofing:** `entrypoint.sh` never sends a URL to `t3-hub`. `t3-hub` verifies `tag:t3-worker` via Tailscale `WhoIs` and derives the worker URL strictly as `https://<WhoIs.Node.Name>:7443`.
- **Inbound-only delegation:** Default worker join tokens enforce `worker → * = none`, and the recommended Tailscale ACL (`deploy/lxc/tailscale-acl.example.jsonc`) grants `tag:t3-worker` zero outbound access to core servers or owner workstations.
- **Zero leaked credentials in `docker logs` or subprocesses:** `entrypoint.sh` reads the join token and scrubs `T3_HUB_JOIN_TOKEN` via `env -u T3_HUB_JOIN_TOKEN` *before* spawning `t3 serve`, pipes all `t3 serve` output through [`scrub-logs.mjs`](./scrub-logs.mjs) (stripping startup `Token:`, `Pairing URL:`, `App link:`, `/pair#token=`, `t3code://pair`, `t3w_*` join tokens, and the terminal QR block), and revokes only its own join/startup pairing link IDs after enrollment so concurrent hub peer-link tokens are never disturbed.
- **Pinned & verified `t3` binary:** `Dockerfile` downloads `t3` `v0.1.15` from GitHub Releases and verifies its SHA-256 digest against both upstream `SHA256SUMS` and the pinned digest in `Dockerfile`.

---

## Provider Mount Recipes (Zero Secrets in Image)

Never bake API keys or OAuth credentials into the image. Enable the matching provider name in `T3_PROVIDERS` (comma-separated) so `entrypoint.sh` pre-seeds `$T3CODE_HOME/userdata/settings.json` on first boot, then mount only the required credentials/binaries at runtime.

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

### 3. Claude Code (`claude`)

1. Build with `INSTALL_CLAUDE=true` in `.env` (installs `@anthropic-ai/claude-code`).
2. Set `T3_PROVIDERS=claude`.
3. Provide credentials via **either** API key or OAuth bind mount:

**Option A — API Key (recommended for ephemeral workers):**
Add `ANTHROPIC_API_KEY` via a Docker secret or env file.

**Option B — OAuth credentials (mount RW if CLI refreshes tokens):**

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

[MIT-NC (MIT Non-Commercial)](../../LICENSE) — free for personal, educational, research, and non-commercial use; commercial use requires separate written permission.
