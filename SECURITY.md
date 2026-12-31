# Security

This file says which versions get security fixes, how to report a problem, and what `t3-hub` does and does not protect against. For setup and day-to-day use, see [README.md](./README.md).

## Supported versions

| Version | Supported | Notes |
| --- | --- | --- |
| `0.3.x` | Yes | Active release line receiving security and bug fixes |
| `0.2.x` | No | End of life; upgrade to `0.3.x` |
| `< 0.2.0` | No | Unsupported pre-release builds |

Fix releases go out as new `0.3.x` releases, and the release notes state which versions are affected. If you run an older release, upgrade to the latest `0.3.x` build before reporting a problem that may already be fixed.

## How to report a vulnerability

Use GitHub Private Vulnerability Reporting on this repository (enabled on `red4711/t3-hub`). Open the **Security** tab, choose **Report a vulnerability**, and submit the details there. That opens a private security advisory visible only to you and the maintainers.

Do not open a public issue, pull request, or discussion for a security problem, and do not publish details until a fix is released.

There is no security contact email for this project. The GitHub private advisory form is the only reporting channel.

A useful report covers:

- The version you run (`t3-hub --version`) and how you installed it.
- What the problem is and what an attacker gains from it.
- Steps to reproduce it, with the smallest setup that shows it.
- Any logs or requests that show it happening. Remove tokens (`t3h_`, `t3w_`, `t3s_`), join tokens, passphrases, and backup files before you attach anything.

## What to expect after you report

We aim to confirm receipt within three business days and provide an initial severity assessment within seven business days. Those are targets, not SLAs; this is a small project and fixes land when they are verified.

Fix time depends on severity and complexity. We keep you updated in the advisory while working on a fix.

Please keep the report private until the fix is released. After release we can coordinate disclosure timing and credit you in the advisory unless you prefer to stay unnamed.

If a report turns out not to be a security vulnerability, we will explain why in the advisory and close it so you can file a regular issue if it still needs work.

## What t3-hub trusts

`t3-hub` is built for one setup: a hub host that you control, reached only over your own tailnet. Two things are trusted by design.

The first is your tailnet. The hub daemon has no TCP listener. It listens on a Unix socket (`/run/t3-hub/hub.sock`), and `tailscale serve` is the only network path in. Owner access requires two checks together: a Tailscale `WhoIs` lookup confirming the request comes from the untagged tailnet owner, and a WebAuthn passkey with user verification (`UV`). When `/localapi/v0/whois` returns `404` for a Tailscale Service (`svc:*`) VIP, the hub falls back fail-closed to `/localapi/v0/status` exact host prefixes (`/32` IPv4 or `/128` IPv6) and never derives inbound admin capabilities from that fallback. If an attacker can pass both Tailscale identity and owner passkey checks, they are treated as you.

The second is the hub host itself. Whoever has root on that host, or holds the master key material and a backup passphrase, controls the fleet. Keep the hub on its own host or container, keep the database and master key accounted for, and store encrypted backups off-box with the passphrase kept separate at file mode `0600`.

Secrets at rest sit in SQLite encrypted with AES-256-GCM. The 32-byte master key loads from `systemd-creds` (`$CREDENTIALS_DIRECTORY/master.key`), never from the repository or the database.

## Sessions, step-up auth, and `/hub` isolation

`/hub` is the control plane. It enrolls hosts, mints and revokes tokens, manages meshing policies, and creates backups. The T3 Code servers it manages have their own interfaces, and your devices talk to those servers directly.

Keeping the two apart means a session on one T3 Code server is not a session on the hub, and a token for one enrolled host does not open the control plane. Only the hub daemon serves `/hub`, only over `tailscale serve` on the hub host, and only after owner authentication. Enrolled hosts never serve or proxy `/hub`.

- **Durable passkey sessions:** Owner Web UI and remote CLI (`t3-hub login`) sessions are persisted in SQLite with bounded absolute (default 7 days) and idle (default 24 hours) lifetimes, bound to the Tailscale WhoIs node `StableID` by default (`T3_HUB_SESSION_BIND_NODE=true`), and protected by strict Origin and CSRF checks. Revoking a session immediately tears down active SSE streams.
- **Step-up re-authentication:** Sensitive and destructive control-plane mutations (backups, lockdowns, endpoint or route changes, force-relink, device deletion or panic-revoke, policy changes, and token minting) require a fresh WebAuthn passkey check within the step-up window (default 10 minutes, `T3_HUB_STEP_UP_TTL_SECONDS`).
- **Rate limiting:** Auth and launchpad endpoints enforce DB-backed per-IP rate limits with bounded tracking stores (`T3_HUB_AUTH_RATE_LIMIT_PER_MIN`, `T3_HUB_AUTH_FAIL_LIMIT_PER_MIN`).

## Tokens, workers, and backups

- **Scoped machine tokens:** Remote CLI and MCP clients may use `t3h_` agent tokens with named scopes, expiry, and optional Tailscale node binding so a copied token cannot be replayed from another node. A token cannot mint a token with broader scopes than it holds, and non-owner tokens cannot create or read backups.
- **Enroll-Once launchpad & meshing policy:** Launchpad sessions are short-lived, scope-checked, and never expose raw pairing codes to unauthenticated callers. Meshing Policy v1A compiles HuJSON declaratively with strict validation, dry-run preview, and versioned rollback.
- **Quarantine & workers:** New hosts start quarantined in a sandbox tier with the mesh off until the owner approves them. Workers join with single-purpose `t3w_` join tokens (which grant no read access to hub data), receive no outbound peer access by default, and have their URL derived from the node name reported by `WhoIs` rather than trusting a self-reported URL. The official `t3-worker` container runs non-root (UID 1000) with dropped Linux capabilities and fail-closed SHA-256 verification on the pinned `t3` binary.

## What t3-hub does not try to do

The following are out of scope. They are not security bugs if you report them:

- Attacks by the tailnet owner, or by anyone who holds a registered owner passkey and can pass `WhoIs` as the owner.
- Attacks that start with root access, or any local account with access to `/run/t3-hub/admin.sock`, on the hub host.
- Attacks on Tailscale itself, on `tailscaled`, or on the tailnet ACL rules you configure. Review [deploy/lxc/tailscale-acl.example.jsonc](./deploy/lxc/tailscale-acl.example.jsonc) before relying on it.
- Vulnerabilities in an enrolled T3 Code server beyond the version allowlist and quarantine checks `t3-hub` enforces. Report T3 Code issues to `pingdotgg/t3code`.
- Loss of a backup file together with its passphrase, or loss of the master key. Restore requires both; the hub cannot recover them.
- Denial of service that requires access to your tailnet or to the hub host.
- Attacks that rely on a malicious enrolled host lying in ways the hub cannot independently verify beyond the identity, route, and environment checks described in [README.md](./README.md).

If you are unsure whether something qualifies as a vulnerability, submit a private report anyway and say so. A private report that turns out harmless costs little; a public post about a real vulnerability costs much more.
