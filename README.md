# `t3-hub`

Self-hosted Tailscale control plane for managing [T3 Code](https://github.com/pingdotgg/t3code) environments (`v0.1.15`) across Linux, macOS, Windows, and containerized Docker workers — over 100% pure HTTPS + WSS Effect RPC with **zero data-plane involvement** and **zero Tailscale SSH dependency**.

- **Human Device Onboarding & Fleet Session Control (P0 #1):** Queued Desktop deep links (`t3code://pair`), Mobile QR carousel & 1-tap copy, Browser `/pair#token=...` launchers, 2-minute server-side auto-revoke, Devices × Hosts coverage matrix, 1-click **Panic Revoke** (with durable offline queue), **Safe Lockdown** (preserving `protected_sessions` such as MCP clients), and **Lost Host** quarantine.
- **Desired-State $N \times N$ Peer-Link Mesh (P0 #2):** Single-flight per-target reconciler with sliding 30-day ES256 DPoP sessions (`rnw: 1`), snapshot-diff `target_session_id` tracking (0 orphaned `mcp-client` sessions), proactive `< 7d` idle-edge rotation, sleeping-laptop (`WAITING_HOST` / `CO_PRESENCE`) awareness, and version-allowlisted `observe_only` fallback.
- **Hardened `t3-worker` Docker Package (`docker/t3-worker/`, MIT-NC):** Hardened, non-root (`UID 1000`) persistent and ephemeral container profiles with a `tailscale/tailscale` sidecar, stdout credential/QR scrubbing, Tailscale `WhoIs`-verified auto-join (inbound-only by default), and clean `SIGTERM` leave.

---

## Architecture

```mermaid
flowchart LR
  subgraph LXC["Dedicated Unprivileged LXC (tag:t3-hub, UID t3hub)"]
    TS["tailscale serve\n(svc:t3-hub -> unix:/run/t3-hub/hub.sock)"] --> HUB["t3-hub Control Plane (/hub)\nWebAuthn Gate + WhoIs AuthZ"]
    HUB <-->|"LocalAPI WhoIs"| TSD["/var/run/tailscale/tailscaled.sock"]
    HUB --> DB[("SQLite WAL (0600)\nAES-256-GCM via systemd-creds")]
    HUB --> REC["Single-Flight Reconciler\n(60s / 15s fast-poll + auto-reap)"]
  end

  subgraph DP["Direct Data Plane (Zero Hub Involvement)"]
    DEV["Human Devices\n(Desktop / Mobile / Browser)"] <-->|"Direct HTTPS/WSS + DPoP"| CORE["Core Server\n(svc:t3)"]
    DEV <-->|"Direct HTTPS/WSS + DPoP"| WS["Workstation\n(MagicDNS :7443)"]
    CORE <-->|"core->* full-access\nws->core approval-req"| WS
    CORE -->|"Inbound-only full-access"| WRK["t3-worker Docker Container\n(tag:t3-worker, MagicDNS :7443)"]
    WS -->|"Inbound-only auto"| WRK
  end

  REC -.->|"Direct Ticket-Less WSS + HTTPS (ES256 DPoP)"| CORE
  REC -.->|"Direct Ticket-Less WSS + HTTPS (ES256 DPoP)"| WS
  REC -.->|"Direct Ticket-Less WSS + HTTPS (ES256 DPoP)"| WRK
  WRK -.->|"POST /workers/{join,leave} (WhoIs-bound)"| TS
```

If `t3-hub` stops or is destroyed, all paired human devices and all $N \times N$ peer links continue working directly over Tailscale WireGuard.

---

## Security Model

- **Physical/LXC isolation & zero TCP surface:** Designed for a dedicated unprivileged Debian LXC (`User=t3hub`) with no TCP listener — binds exclusively to a `0600` Unix domain socket (`/run/t3-hub/hub.sock`) behind `tailscale serve`.
- **Two-layer human authentication:** Owner routes require (1) Tailscale LocalAPI `WhoIs` confirming untagged `autogroup:owner` + admin app capability, AND (2) a hardware-backed **WebAuthn passkey** (`userVerification: "required"`) issuing an `HttpOnly; Secure; SameSite=Strict` `__Host-` cookie (max TTL 10 minutes), plus strict `Origin`, `Sec-Fetch-Site`, `X-T3-Hub-CSRF`, and `script-src 'self'` CSP headers.
- **Two-lane enrollment (zero SSRF):**
  - **Lane 1 (Persistent hosts):** Pull-model only behind WebAuthn, strict `.your-tailnet.ts.net` + Tailscale CGNAT/ULA DNS validation, immutable `primary_url`, landing `quarantined` until approved.
  - **Lane 2 (`t3-worker` containers):** Caller never supplies a URL. `t3-hub` verifies `tag:t3-worker` via `WhoIs`, derives `https://<WhoIs.Node.Name>:7443`, enforces `worker`/`sandbox` tier, and applies inbound-only default edges (`worker → * = none`).
- **Encrypted secrets at rest:** Per-host ES256 private JWKs and DPoP access tokens are encrypted in SQLite with AES-256-GCM (HKDF per-row subkeys + AAD) using a 32-byte master key loaded via systemd `LoadCredentialEncrypted=`.
- **No same-origin agent UI:** `t3-hub` serves only its `/hub` control plane, preventing agent-output XSS from reaching control-plane APIs.

---

## Quickstart

### 1. Deploy `t3-hub` on a Debian 12/13 Unprivileged LXC

Use the standalone one-command quickstart script [`deploy/quickstart.sh`](./deploy/quickstart.sh) (which delegates hardened provisioning to [`deploy/lxc/install-lxc.sh`](./deploy/lxc/install-lxc.sh) and finishes with `t3-hub doctor`):

```bash
# Preview every action first (non-destructive, zero host changes)
./deploy/quickstart.sh --dry-run --tailnet your-tailnet.ts.net --owner-login you@example.com

# Run inside the dedicated LXC (tag:t3-hub)
sudo ./deploy/quickstart.sh --tailnet your-tailnet.ts.net --owner-login you@example.com
```

1. Apply [`deploy/lxc/tailscale-acl.example.jsonc`](./deploy/lxc/tailscale-acl.example.jsonc) to your tailnet (replacing `example.ts.net`).
2. Retrieve the one-time passkey bootstrap token (`sudo systemd-creds decrypt --name=bootstrap.token /etc/credstore.encrypted/t3-hub-bootstrap.token -`).
3. Open `https://t3-hub.<your-tailnet>.ts.net/hub` and follow the built-in **Getting Started** wizard to register your WebAuthn passkey, enroll your first core environment, and download an encrypted backup.
4. For rollback or decommission, follow [`deploy/lxc/REVERT.md`](./deploy/lxc/REVERT.md).

### 2. Spin Up a `t3-worker` Docker Container

See [`docker/t3-worker/README.md`](./docker/t3-worker/README.md) for persistent/ephemeral Compose profiles and provider mount guides (**Antigravity**, **Muse**, **Claude Code**, **Codex**, **OpenCode**):

```bash
cd docker/t3-worker
cp .env.example .env
printf '%s' '<worker-join-token-from-hub>' > ./t3_hub_join_token.secret
chmod 0600 ./t3_hub_join_token.secret

# Long-lived worker
docker compose -f docker-compose.persistent.yml up -d --build

# Or throwaway ephemeral worker (read-only rootfs, tmpfs, auto-leave on SIGTERM)
docker compose -f docker-compose.ephemeral.yml up --build
```

---

## Day-2 Operability (`t3-hub doctor`, `canary run`, Time-Boxed Elevations & Encrypted Backups)

- **1-Command Fleet Diagnostics (`t3-hub doctor`):** Read-only health checks across SQLite integrity (`quick_check`, `synchronous=FULL`, `user_version`, WAL size), master-key decryption canary, passkey/bootstrap hygiene, Tailscale LocalAPI state, per-environment status/DPoP expiry, multi-route health/verification freshness, mesh edge states (`BACKOFF_ERROR`, `UNREACHABLE_ZONE`), expiring overrides, and open `pending_revocations`. Available via CLI (`t3-hub doctor [--env <id|label>] [--human] [--strict]`), MCP (`hub_doctor`), and the `/hub` **Doctor** tab.
- **T3 Upgrade Compatibility Canary (`t3-hub canary run`):** Safe, non-destructive 5-check upgrade probe (`descriptor`, `version_allowlist`, `dpop_http`, `ws_effect_rpc`, and ephemeral `pairing_roundtrip` with guaranteed revocation in `finally`) against any active or `observe_only` environment without touching live mesh edges. Available via CLI (`t3-hub canary run <env> --human`), MCP (`canary_run`), and the `/hub` UI.
- **Time-Boxed Mesh Elevations (`--for <duration>`):** Owner-approved per-edge overrides accept `--for <duration>` (`1m`..`7d`, e.g. `--for 2h`) or `--expires-at <iso>`. When the timer expires, the reconciler atomically clears the override, logs `mesh.override_expired`, and downgrades the live peer link back to the trust-tier default.
- **Encrypted Backup & Zero-Re-Enrollment Restore (`t3-hub backup create` + `t3-hub-backup`):** Bundles a live `VACUUM INTO` SQLite snapshot and the 32-byte master key into an authenticated `t3-hub-backup-v1` JSON envelope (`scrypt` + `AES-256-GCM` with canonical header AAD). Online creation is owner-only (`passkey` or local `admin.sock`; agent tokens and MCP are refused).

```bash
# Run read-only fleet diagnostics
t3-hub doctor --human --strict

# Verify T3 Code server upgrade compatibility without touching live mesh edges
t3-hub canary run core-main --human --strict

# Grant a time-boxed elevation that auto-downgrades after 2 hours
t3-hub mesh edge set ws-laptop core-main --access full-access --for 2h

# Create an encrypted online backup (owner/local-admin only; passphrase in 0600 file)
t3-hub backup create --out ./hub-backup.t3hub-backup.json --passphrase-file ./backup.pass

# Verify an encrypted backup offline (checks GCM/AAD, SHA-256, PRAGMA integrity_check & secret decrypt)
t3-hub-backup verify ./hub-backup.t3hub-backup.json --passphrase-file ./backup.pass --human

# Restore offline after a total disk wipe (zero re-enrollment required)
t3-hub-backup restore ./hub-backup.t3hub-backup.json \
  --passphrase-file ./backup.pass \
  --db-out /var/lib/t3-hub/hub.db \
  --master-key-out /run/t3-hub/master.key
```

---

## Repository Layout

| Path | Purpose |
| --- | --- |
| `src/` | Node 26 TypeScript control plane (`server.ts`, `db.ts`, `crypto.ts`, `auth/`, `t3/`, `mesh/`, `routes/`, `ui/`) |
| `docker/t3-worker/` | MIT-NC (MIT Non-Commercial) worker container (`Dockerfile`, `entrypoint.sh`, `scrub-logs.mjs`, `serve.json`, Compose profiles, provider guides) |
| `deploy/lxc/` | Hardened systemd unit, `.env.example`, Tailscale ACL policy, `install-lxc.sh`, and `REVERT.md` |
| `tests/` | Unit suites + real scratch `t3 v0.1.15` integration tests (3-host mesh + `entrypoint.sh` lifecycle) |
| `spec/SPEC.md` | Full v2 technical specification, wire contracts, and acceptance/revert gates |

---

## Development & Testing

Requires **Node.js ≥ 26** (`node:sqlite`, WebCrypto ES256, native TypeScript execution). Integration tests run strictly against isolated `$TMPDIR` scratch instances on ephemeral loopback ports and never touch live services or `~/.t3`.

```bash
npm install
npx tsc --noEmit          # Type-check all TypeScript sources and tests
npm run test:unit         # Fast unit & security suites
npm run test:integration  # Real scratch t3 v0.1.15 E2E & worker entrypoint suites
npm test                  # Run all suites
```

## License

[MIT-NC (MIT Non-Commercial)](./LICENSE) — free for personal, educational, research, and non-commercial use; commercial use requires separate written permission.
