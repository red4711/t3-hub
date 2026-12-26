# Security

This file says which versions get security fixes, how to report a problem, and what t3-hub does and does not protect against. For setup and day-to-day use, see README.md.

## Supported versions

Version 0.2.x gets security fixes. Older versions do not. Fix releases go out as new 0.2.x releases, and the fix notes say which versions are affected.

If you run something older than the latest 0.2.x release, upgrade before you report a problem that may already be fixed.

## How to report a vulnerability

Use GitHub Private Vulnerability Reporting on this repository. Open the Security tab, choose "Report a vulnerability", and send the report there. That opens a private security advisory that only you and the maintainers can see.

Do not open a public issue, pull request, or discussion for a security problem, and do not post the details anywhere public until a fix is out.

There is no security contact email for this project. The advisory form above is the only reporting route, so please do not go looking for a personal address.

A useful report covers:

- The version you run and how you installed it.
- What the problem is and what an attacker gains from it.
- Steps to reproduce it, with the smallest setup that shows it.
- Any logs or requests that show it happening. Remove tokens, join tokens, passphrases, and backup files before you attach anything.

## What to expect after you report

We aim to confirm receipt within three business days and to give you an initial view on severity within seven business days. Those are targets, not promises. This is a small project and fixes land when they are ready.

Fix time depends on severity and on how hard the fix is. We will keep you updated in the advisory while we work on it.

Please keep the report private until the fix is released. After the release we can agree a date to publish the details, and we are happy to credit you in the advisory unless you would rather stay unnamed.

If a report turns out not to be a security problem, we will say so in the advisory and close it. You can then raise the same thing as a normal issue if it still needs work.

## What t3-hub trusts

t3-hub is built for one setup: a hub host that you control, reached only over your own tailnet. Two things are trusted by design.

The first is your tailnet. The hub daemon has no TCP listener. It listens on a Unix socket, and tailscale serve is the only network path in. Owner access takes two checks together: a Tailscale WhoIs lookup that shows the request comes from the tailnet owner, and a WebAuthn passkey with user verification. If an attacker can pass both checks, they are treated as you.

The second is the hub host itself. Whoever has root on that host, or holds the master key material and a backup passphrase, controls the fleet. Keep the hub on its own host or container, keep the database and master key accounted for, and store backups somewhere else with the passphrase kept separate at file mode 0600.

Secrets at rest sit in SQLite encrypted with AES-256-GCM. The master key loads from systemd credentials. It is not stored in the repo or in the database.

## Why /hub is separate from the agent UIs

/hub is the control plane. It enrolls hosts, mints and revokes tokens, changes the mesh, and creates backups. The T3 Code servers it manages have their own interfaces, and your devices talk to those servers directly.

Keeping the two apart means a session on one T3 Code server is not a session on the hub, and a token for one enrolled host does not open the control plane. Only the hub daemon serves /hub, only over tailscale serve on the hub host, and only after the owner checks above. Enrolled hosts never serve or proxy it.

## Tokens and backups

Machines use scoped t3h_ tokens instead of passkeys. Each token has named scopes, an expiry, and, where the token is node-bound, a binding to one Tailscale node, so a copied token does not work from another node.

A token can only do what its scopes allow. It cannot mint a new token with scopes it does not hold itself, and it cannot hand itself more access. Paths that change trust, such as creating a backup, need more than a token: backup creation requires owner passkey sign-in or the local admin socket on the hub host. A non-owner token cannot create or read a backup, and a worker join token only lets one worker join. It grants no read access to hub data.

New hosts start quarantined in a sandbox tier with the mesh off until the owner approves them. Workers get no outbound peer access by default, and the hub works out a worker address from the node name that WhoIs reports instead of trusting an address the worker sends.

## What t3-hub does not try to do

The following are out of scope. They are not bugs if you find them:

- Attacks by the tailnet owner, or by anyone who holds a registered owner passkey and can pass WhoIs as the owner.
- Attacks that start with root access, or any local account, on the hub host.
- Attacks on Tailscale itself, on tailscaled, or on the tailnet access rules you set. Read deploy/lxc/tailscale-acl.example.jsonc before you rely on them.
- Attacks on an enrolled T3 Code server beyond the version allowlist and quarantine checks the hub already makes. Report problems in T3 Code itself to the T3 Code project.
- Loss of a backup file together with its passphrase, or loss of the master key. A restore needs both, and the hub cannot recover them for you.
- Denial of service that needs access to your tailnet or to the hub host.
- Problems that need a malicious enrolled host to lie in ways the hub has no independent way to check, beyond the identity and environment checks described in README.md.

If you are not sure whether something counts as a vulnerability, send it as a private report anyway and say that you are not sure. A private report that turns out to be harmless costs little. A public post about a real hole costs more.
