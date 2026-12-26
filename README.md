# t3-hub

`t3-hub` is a self-hosted control plane for [T3 Code](https://github.com/pingdotgg/t3code) servers. Run it on one small Linux host, enroll your T3 Code servers, and it keeps their peer links, devices, and workers in the state you set.

The hub stays out of the data path. Your T3 clients talk to your T3 Code servers directly, so if the hub stops, paired devices and peer links keep working.

## What it does

- Pairs desktop, mobile, and browser devices. The hub gives you a QR code, deep link, or browser link per device, and you can revoke one device, revoke everything in a panic, or lock a fleet down. Lockdown can keep protected sessions, such as MCP clients, alive.
- Keeps an N x N peer mesh in sync. Each host can have several routes at once over Tailscale, LAN HTTPS, public HTTPS, or the T3 Connect relay (`t3-relay`). The hub picks routes by priority (`tailnet`, then `lan-https`, then `public-https`, then `t3-relay`) and repairs links when hosts go offline and come back.
- Gives you the same operations in three places: the Web UI at `/hub`, the `t3-hub` CLI, and an MCP server started with `t3-hub mcp`. They share one headless daemon and one operation set.
- Runs throwaway or persistent `t3-worker` Docker containers. A worker joins with a short-lived join token and runs `t3 serve` as UID 1000. See [docker/t3-worker/README.md](./docker/t3-worker/README.md).
- Checks a fleet before you trust it: `doctor` for read-only health checks, `canary run` to probe one host after a T3 Code upgrade, time-boxed access overrides such as `--for 2h`, and encrypted backups you can verify and restore offline.

T3 Code support is version-allowlisted. The default allowlist is `0.1.15,0.1.16,0.1.17` (`T3_HUB_ALLOWED_T3_VERSIONS` in [src/config.ts](./src/config.ts)). A host on another version is kept visible as `observe_only` and gets no mesh changes until its version is allowlisted.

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

The daemon listens on a Unix socket, not a TCP port. `tailscale serve` publishes that socket to your tailnet. The Web UI, the CLI on the same host (through the local admin socket), and remote CLI or MCP clients (with a scoped token) all call the same API.

## Quickstart

You need Debian or Ubuntu with systemd, Tailscale joined to your tailnet, and Node 26 or later. `package.json` requires Node `>=26.0.0`. The installer will install Node if the host lacks it.

Preview first. The dry run changes nothing on the host:

```bash
./deploy/quickstart.sh --dry-run --tailnet your-tailnet.ts.net --owner-login you@example.com
```

Then run it for real on the hub host:

```bash
sudo ./deploy/quickstart.sh --tailnet your-tailnet.ts.net --owner-login you@example.com
```

The script checks the host, delegates the install to [deploy/lxc/install-lxc.sh](./deploy/lxc/install-lxc.sh), writes `/etc/t3-hub/t3-hub.env`, points `tailscale serve` at the hub socket, and ends with `t3-hub doctor`.

After it finishes:

1. Apply [deploy/lxc/tailscale-acl.example.jsonc](./deploy/lxc/tailscale-acl.example.jsonc) to your tailnet. Replace the example domain with yours.
2. Get the one-time bootstrap token, then open the UI to set up your passkey:

```bash
sudo systemd-creds decrypt --name=bootstrap.token /etc/credstore.encrypted/t3-hub-bootstrap.token -
```

Open `https://t3-hub.<your-tailnet>.ts.net/hub`, register a passkey, and enroll your first T3 Code host from the Getting Started flow. New hosts start quarantined in a sandbox tier with the mesh off. Approve one only after you check its identity and route.

To remove an install, follow [deploy/lxc/REVERT.md](./deploy/lxc/REVERT.md).

To run a worker container instead, see [docker/t3-worker/README.md](./docker/t3-worker/README.md). The short version, after you mint a worker join token in `/hub`:

```bash
cd docker/t3-worker
cp .env.example .env
printf '%s' '<worker-join-token-from-hub>' > ./t3_hub_join_token.secret
chmod 0600 ./t3_hub_join_token.secret

docker compose -f docker-compose.persistent.yml up -d --build
docker compose -f docker-compose.ephemeral.yml up --build
```

The first command starts a long-lived worker. The second starts a throwaway worker that leaves the hub when it stops. Use only one.

## CLI

`t3-hub` prints JSON when stdout is not a terminal, and tables with `--table` or the `--human` flag on `doctor` and `canary run`. Run `t3-hub --help` for the full list. Secrets never go on the command line: pass tokens with `--token-file` (a `0600` file) and passphrases with `--passphrase-file`.

On the hub host itself, talk to the local admin socket. From another machine, add `--url https://t3-hub.<your-tailnet>.ts.net --token-file ~/.config/t3-hub/token` or set `T3_HUB_URL` and `T3_HUB_TOKEN_FILE`.

```bash
# Health checks. Add --strict to exit non-zero on a failed check.
t3-hub --socket /run/t3-hub/admin.sock doctor --human --strict

# After you upgrade one T3 Code host, probe it before the mesh trusts it again.
t3-hub --socket /run/t3-hub/admin.sock canary run core-main --human --strict

# List the routes for one host. Routes can be Tailscale, LAN/public HTTPS, or T3 Connect.
t3-hub env route list core-main

# Give one pair of hosts extra access for two hours, then let it fall back on its own.
t3-hub mesh edge set ws-laptop core-main --access full-access --for 2h

# Export Prometheus metrics, follow live audit events, or inspect per-device blast radius.
t3-hub metrics
t3-hub audit tail --limit 20 --follow
t3-hub device blast-radius --human
```

The `--for` override accepts `1m` to `7d`, or use `--expires-at <iso>` for an exact end time. When it expires, the hub clears it and drops the link back to the default for that trust tier.

## MCP

`t3-hub mcp` starts a stdio MCP server. It exposes the same operations as the CLI, subject to the scopes on your token:

```bash
t3-hub --url https://t3-hub.<your-tailnet>.ts.net --token-file ~/.config/t3-hub/token mcp --read-only
```

Drop `--read-only` to allow changes. Destructive operations still need a token scope that allows them, and `--allow-destructive` where the tool requires it. `--allow-local-admin` permits local admin socket access. Leave both off unless your MCP client needs them.

## Backups

Create a backup from a running hub, then verify and restore it offline with the separate `t3-hub-backup` tool ([bin/t3-hub-backup](./bin/t3-hub-backup), [src/backup-cli.ts](./src/backup-cli.ts)). The backup holds a SQLite snapshot and the master key in one encrypted file, so a restore needs no re-enrollment.

```bash
# Online backup. Owner or local admin only.
t3-hub backup create --out ./hub-backup.t3hub-backup.json --passphrase-file ./backup.pass

# Offline check of the file.
t3-hub-backup verify ./hub-backup.t3hub-backup.json --passphrase-file ./backup.pass --human

# Offline restore onto a wiped host.
t3-hub-backup restore ./hub-backup.t3hub-backup.json \
  --passphrase-file ./backup.pass \
  --db-out /var/lib/t3-hub/hub.db \
  --master-key-out /run/t3-hub/master.key
```

Keep `backup.pass` at mode `0600` and store the backup file somewhere other than the hub host.

## Security

- No TCP listener. The daemon binds a Unix socket (`/run/t3-hub/hub.sock`, mode `0600`) and `tailscale serve` is the only way in from the network. A second local socket, `/run/t3-hub/admin.sock`, stays local and never goes through `tailscale serve`.
- Two checks for people. Owner access needs a Tailscale `WhoIs` lookup that confirms the tailnet owner and a WebAuthn passkey with user verification. Sessions are short-lived cookies with strict origin and CSRF checks.
- Scoped tokens for machines. CLI and MCP clients use `t3h_` agent tokens bound to a Tailscale node where the token is node-bound, with named scopes and expiry. A leaked token cannot be replayed from another node.
- Secrets stay encrypted at rest. Per-host keys and tokens sit in SQLite encrypted with AES-256-GCM. The master key loads from systemd credentials, not from a file in the repo or the database.
- Routes and workers do not get to choose who they are. The hub verifies route identity before it promotes a route, and a worker never sends its own URL: the hub derives it from the worker node name that `WhoIs` reports. Workers get no outbound peer access by default.
- New and mismatched hosts get quarantined. A fresh enrollment lands in a sandbox tier with the mesh off, and a host whose reported environment ID does not match its record is quarantined and refused token renewal.

The tradeoff is trust in your tailnet and in the hub host. Anyone who can pass `WhoIs` as owner and hold a registered passkey controls the fleet. Keep the hub on its own host or LXC, and keep backups of the database and master key material accounted for.

## Repository layout

| Path | What is there |
| --- | --- |
| `src/` | TypeScript daemon, Web UI, CLI, MCP server, mesh reconciler, and backup code |
| `bin/` | `t3-hub` and `t3-hub-backup` entry points |
| `deploy/` | [deploy/quickstart.sh](./deploy/quickstart.sh) and the LXC installer, systemd unit, env example, ACL example, and revert notes in `deploy/lxc/` |
| `docker/t3-worker/` | Worker image, entrypoint, log scrubber, and persistent and ephemeral Compose files |
| `tests/` | Unit tests plus integration tests that run real T3 Code servers in a temp dir |
| `LICENSE` | MIT-NC license text |

## Development

You need Node 26 or later. The code uses native TypeScript execution and the built-in `node:sqlite`, so there is no build step.

```bash
npm install
npx tsc --noEmit
npm run test:unit
npm run test:integration
npm test
```

Integration tests start scratch T3 Code instances on loopback ports under a temp dir. They do not touch live services or your real T3 Code data.

## License

[MIT-NC](./LICENSE). You may use this for personal, educational, research, and other non-commercial work. Commercial use needs separate written permission from the copyright holders.
