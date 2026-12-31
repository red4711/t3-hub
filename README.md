# t3-hub

`t3-hub` is a self-hosted control plane for [T3 Code](https://github.com/pingdotgg/t3code) servers. Run it on one small Linux host, enroll your T3 Code servers, and it keeps their peer links, devices, meshing policy, and workers in the state you set.

The hub stays out of the data path. Your T3 clients talk to your T3 Code servers directly, so if the hub stops, paired devices and peer links keep working.

## What it does

- **Enroll-Once device onboarding & revocation.** Pair desktop, mobile, and browser devices across multiple routes from a single Launchpad link (QR code, deep link, or one-paste code) with already-paired probe guidance. Revoke a single route, remove a device (`device delete`), inspect per-device blast radius, panic-revoke, or lock a fleet down while keeping protected MCP/automation sessions alive.
- **Declarative N x N peer mesh & interactive graph.** Manage peer topology with Meshing Policy v1A (HuJSON policy compiler, built-in presets, dry-run preview/diff, versioned rollback, and `explain` diagnostics) and inspect live links in a directed SVG mesh graph. Each host can carry multiple routes (`tailnet`, `lan-https`, `public-https`, `t3-relay`), selected by priority and repaired automatically when hosts reconnect.
- **Passkey-gated UI, CLI, and MCP over one headless core.** The `/hub` Web UI, `t3-hub` CLI (with `t3-hub login` passkey sessions or scoped `t3h_` agent tokens), and `t3-hub mcp` stdio server all drive the same headless daemon and canonical operation registry, with step-up passkey re-authentication for destructive actions.
- **Worker containers, recipes, and pools.** Run persistent or ephemeral `t3-worker` Docker containers (pinned to `t3 v0.1.17` with fail-closed SHA-256 verification, UID 1000, dropped capabilities) and declare worker capacity intent with `recipe` and `pool` resources. See [docker/t3-worker/README.md](./docker/t3-worker/README.md).
- **Operability & disaster recovery.** Run `doctor` for read-only fleet diagnostics, `canary run` to validate a host after a T3 Code upgrade, time-boxed access overrides (`--for 2h`), Prometheus `/metrics`, live Audit SSE streaming, and encrypted backups you can verify and restore offline with `t3-hub-backup`.

T3 Code support is version-allowlisted. The default allowlist is `0.1.15,0.1.16,0.1.17` (`T3_HUB_ALLOWED_T3_VERSIONS` in [src/config.ts](./src/config.ts)). A host on another version stays visible as `observe_only` and receives no mesh mutations until its version passes canary verification and is allowlisted.

## How it works

```mermaid
flowchart LR
  subgraph hubhost["Hub host"]
    TS["tailscale serve"] --> HUB["t3-hub daemon<br/>/hub UI on a Unix socket"]
    HUB --> DB[("SQLite<br/>secrets encrypted at rest")]
    HUB --> REC["Mesh reconciler"]
  end

  DEV["Devices<br/>desktop / mobile / browser"] <-->|"direct HTTPS + WSS"| A["T3 Code host A"]
  DEV <-->|"direct HTTPS + WSS"| B["T3 Code host B"]
  A <-->|"peer link"| B
  A -->|"peer link, inbound by default"| W["t3-worker container"]
  B -->|"peer link, inbound by default"| W

  REC -.->|"status checks and link repair<br/>via Tailscale, LAN/public HTTPS, or T3 Connect"| A
  REC -.->|"status checks and link repair"| B
  REC -.->|"join and leave"| W
```

The daemon listens on a Unix socket, not a TCP port. `tailscale serve` publishes that socket to your tailnet. The Web UI, the CLI on the same host (through the local admin socket), and remote CLI or MCP clients (via passkey login or a scoped token) all call the same API.

## Quickstart

You need Debian or Ubuntu with systemd (`>= 250` for `systemd-creds`), Tailscale joined to your tailnet in kernel TUN mode, and Node 26 or later. `package.json` requires Node `>=26.0.0`. The installer installs Node 26 automatically if the host lacks it.

Preview first. The dry run changes nothing on the host:

```bash
./deploy/quickstart.sh --dry-run --tailnet your-tailnet.ts.net --owner-login you@example.com
```

Then run it for real on the hub host:

```bash
sudo ./deploy/quickstart.sh --tailnet your-tailnet.ts.net --owner-login you@example.com
```

The script checks the host, delegates installation to [deploy/lxc/install-lxc.sh](./deploy/lxc/install-lxc.sh), writes `/etc/t3-hub/t3-hub.env`, links `/usr/local/bin/t3-hub` and `/usr/local/bin/t3-hub-backup`, points `tailscale serve` at the hub socket, and ends with `t3-hub doctor`.

After it finishes:

1. Apply [deploy/lxc/tailscale-acl.example.jsonc](./deploy/lxc/tailscale-acl.example.jsonc) to your tailnet. Replace `example.ts.net` with your tailnet suffix.
2. Get the one-time bootstrap token, then open the UI to register your passkey:

```bash
sudo systemd-creds decrypt --name=bootstrap.token /etc/credstore.encrypted/t3-hub-bootstrap.token -
```

Open `https://t3-hub.<your-tailnet>.ts.net/hub`, register a passkey, remove the bootstrap token + drop-in (`sudo rm -f /etc/credstore.encrypted/t3-hub-bootstrap.token /etc/systemd/system/t3-hub.service.d/bootstrap.conf && sudo systemctl daemon-reload`), and enroll your first T3 Code host from the Getting Started flow. New hosts start quarantined in a sandbox tier with the mesh off. Approve one only after you verify its identity and route.

To remove an install, follow [deploy/lxc/REVERT.md](./deploy/lxc/REVERT.md).

To run a worker container instead, see [docker/t3-worker/README.md](./docker/t3-worker/README.md). After minting a worker join token in `/hub`:

```bash
cd docker/t3-worker
cp .env.example .env
printf '%s' '<worker-join-token-from-hub>' > ./t3_hub_join_token.secret
chown 1000:1000 ./t3_hub_join_token.secret
chmod 0600 ./t3_hub_join_token.secret

docker compose -f docker-compose.persistent.yml up -d --build
docker compose -f docker-compose.ephemeral.yml up --build
```

The first command starts a long-lived worker. The second starts a throwaway worker that leaves the hub when it stops. Use only one.

## CLI

`t3-hub` prints JSON when stdout is not a terminal, and tables with `--table` or the `--human` flag on `doctor`, `canary run`, `device blast-radius`, and `audit tail`. Run `t3-hub --help` for the full command list and `t3-hub --version` for the installed version. Secrets never go on the command line: pass tokens with `--token-file` (mode `0600`) and passphrases with `--passphrase-file`.

On the hub host itself, talk to the local admin socket. From another machine on your tailnet, either sign in interactively with your passkey (`t3-hub login --url https://t3-hub.<your-tailnet>.ts.net`) or pass `--url` and `--token-file` (or set `T3_HUB_URL` and `T3_HUB_TOKEN_FILE`).

```bash
# Sign in from a remote workstation with your WebAuthn passkey (supports --step-up)
t3-hub login --url https://t3-hub.<your-tailnet>.ts.net
t3-hub whoami

# Health checks. Add --strict to exit non-zero on a failed check.
t3-hub --socket /run/t3-hub/admin.sock doctor --human --strict

# After you upgrade one T3 Code host, probe it before the mesh trusts it again.
t3-hub --socket /run/t3-hub/admin.sock canary run core-main --human --strict

# List routes for one host (Tailscale, LAN/public HTTPS, or T3 Connect).
t3-hub env route list core-main

# Give one pair of hosts extra access for two hours, then let it fall back on its own.
t3-hub mesh edge set ws-laptop core-main --access full-access --for 2h

# Export Prometheus metrics, follow live audit events, or inspect per-device blast radius.
t3-hub metrics
t3-hub audit tail --limit 20 --follow
t3-hub device blast-radius --human
```

The `--for` override accepts `1m` to `7d`, or use `--expires-at <iso>` for an exact end time. When it expires, the hub clears it and drops the link back to the default for that trust tier or meshing policy.

## MCP

`t3-hub mcp` starts a stdio MCP server exposing the same operations as the CLI, subject to the scopes on your token:

```bash
t3-hub --url https://t3-hub.<your-tailnet>.ts.net --token-file ~/.config/t3-hub/token mcp --read-only
```

Drop `--read-only` to allow changes. Destructive operations still require a token scope that allows them and `--allow-destructive`. `--allow-local-admin` permits local admin socket access. Leave both off unless your MCP client needs them.

## Backups

Create a backup from a running hub, then verify and restore it offline with the separate `t3-hub-backup` tool ([bin/t3-hub-backup](./bin/t3-hub-backup), [src/backup-cli.ts](./src/backup-cli.ts)). The backup holds a SQLite `VACUUM INTO` snapshot and the master key in one encrypted envelope, so a restore needs no re-enrollment.

```bash
# Online backup. Owner passkey (with step-up) or local admin only.
t3-hub backup create --out ./hub-backup.t3hub-backup.json --passphrase-file ./backup.pass

# Offline verification of the encrypted envelope.
t3-hub-backup verify ./hub-backup.t3hub-backup.json --passphrase-file ./backup.pass --human

# Offline restore onto a wiped host.
t3-hub-backup restore ./hub-backup.t3hub-backup.json \
  --passphrase-file ./backup.pass \
  --db-out /var/lib/t3-hub/hub.db \
  --master-key-out /run/t3-hub/master.key
```

Keep `backup.pass` at mode `0600` and store the backup file off-box.

## Security

See [SECURITY.md](./SECURITY.md) for the supported versions table, vulnerability reporting instructions, and full threat model. Key invariants:

- **No TCP listener.** The daemon binds a Unix socket (`/run/t3-hub/hub.sock`, mode `0600`) published via `tailscale serve`. A second socket, `/run/t3-hub/admin.sock`, stays local and is never exposed through `tailscale serve`.
- **Two checks for people, plus step-up.** Owner access requires a Tailscale `WhoIs` check confirming the tailnet owner plus a WebAuthn passkey with user verification. Durable sessions are bound to the Tailscale node `StableID` by default and enforce strict Origin/CSRF checks; destructive mutations require fresh step-up re-authentication.
- **Scoped tokens for machines.** Remote CLI and MCP clients use `t3h_` agent tokens with named scopes, expiry, and optional Tailscale node binding so a leaked token cannot be replayed from another node.
- **Secrets encrypted at rest.** Per-host keys and tokens live in SQLite encrypted with AES-256-GCM. The 32-byte master key loads from `systemd-creds`, never from the repository or the database.
- **Verified identity & default quarantine.** The hub verifies route identity before promoting a route, derives worker URLs from `WhoIs` rather than trusting self-reported URLs, gives workers no outbound peer access by default, and quarantines newly enrolled or identity-mismatched hosts.

## Repository layout

| Path | What is there |
| --- | --- |
| `src/` | TypeScript daemon, Web UI, CLI, MCP server, meshing policy compiler, reconciler, and backup code |
| `bin/` | `t3-hub` and `t3-hub-backup` entry points |
| `deploy/` | [deploy/quickstart.sh](./deploy/quickstart.sh) and the LXC installer, systemd unit, env example, ACL example, and revert notes in `deploy/lxc/` |
| `docker/t3-worker/` | Hardened worker image (`t3 v0.1.17`), entrypoint, log scrubber, and persistent/ephemeral Compose files |
| `tests/` | Unit tests plus integration tests that run real T3 Code servers in a temp dir |
| `CHANGELOG.md` | Release history and upgrade notes |
| `SECURITY.md` | Supported versions, private vulnerability reporting, and threat model |
| `LICENSE` | MIT-NC license text |

## Development

You need Node 26 or later. The code uses native TypeScript execution and the built-in `node:sqlite`, so there is no build step.

```bash
npm ci --ignore-scripts
npx tsc --noEmit
npm run test:unit
npm run test:integration
npm test
```

Integration tests start scratch T3 Code instances on loopback ports under a temp dir. They do not touch live services or your real T3 Code data.

## License

[MIT-NC](./LICENSE). You may use this for personal, educational, research, and other non-commercial work. Commercial use requires separate written permission from the copyright holders.
