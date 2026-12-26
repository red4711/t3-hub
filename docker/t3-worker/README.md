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
| On `SIGTERM` | Stops `t3 serve`; hub marks it offline until restart | Calls `/workers/:id/leave` (5s timeout), unlinks inbound edges, exits `0` |
| Crash recovery | Reconnects on restart (`restart: unless-stopped`) | Hub reaps it after `reap_after_minutes` (default `15m`) |

---

## Security

- Only the `tailscale/tailscale` sidecar holds `NET_ADMIN` and `TS_AUTHKEY`. It sets `TS_OUTBOUND_HTTP_PROXY_LISTEN=127.0.0.1:1055`, and `entrypoint.sh` sends hub join, leave, and health requests through `T3_HUB_PROXY` (`http://127.0.0.1:1055`). MagicDNS then resolves in userspace mode and `WhoIs` reports the worker `tag:t3-worker` node. The worker container shares the sidecar network namespace (`network_mode: service:ts`) and runs as UID 1000 / GID 1000 with `cap_drop: [ALL]` and `no-new-privileges:true`.
- The worker never sends its own URL to the hub. The hub checks `tag:t3-worker` with Tailscale `WhoIs` and derives the worker URL as `https://<WhoIs.Node.Name>:7443`.
- Workers get no outbound peer access by default. Join tokens set `worker -> * = none`, and the ACL in [../../deploy/lxc/tailscale-acl.example.jsonc](../../deploy/lxc/tailscale-acl.example.jsonc) gives `tag:t3-worker` no outbound access to core servers or workstations.
- Credentials stay out of `docker logs` and child processes. `entrypoint.sh` removes `T3_HUB_JOIN_TOKEN` from the environment (`env -u T3_HUB_JOIN_TOKEN`) before it starts `t3 serve`, and pipes `t3 serve` output through [scrub-logs.mjs](./scrub-logs.mjs). The scrubber strips startup `Token:`, `Pairing URL:`, `App link:`, `/pair#token=`, `t3code://pair`, `t3w_*` join tokens, and the terminal QR block. After enrollment the worker revokes only its own join and startup pairing links.
- The `t3` binary is pinned and checked. `Dockerfile` defaults to `T3_VERSION=0.1.15` and verifies the download SHA-256 against both the upstream `SHA256SUMS` file and the digest pinned in the `Dockerfile`. To use another T3 Code release (such as `0.1.17`+), set `T3_VERSION` and the matching `T3_SHA256_AMD64` (or `T3_SHA256_X64`) and `T3_SHA256_ARM64` build args. The hub allowlist (`0.1.15,0.1.16,0.1.17` by default) still decides whether the hub will manage that version.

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
