# Changelog

All notable changes to `t3-hub` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - Unreleased

### Added
- **Passkey-gated Web UI & remote CLI (`#5`, `#8`, `#10`):** Durable SQLite-backed control-panel sessions (7-day absolute TTL, 24-hour idle TTL, Tailscale node `StableID` binding by default), `t3-hub login` / `logout` / `whoami` / `auth sessions` CLI commands, and mandatory WebAuthn step-up re-authentication (10-minute default window) for sensitive and destructive mutations.
- **Enroll-Once Launchpad & multi-route pairing (`#7`, `#9`, `#11`, `#12`, `#14`):** Unified Enroll-Once Phase 1A onboarding backbone and mobile/desktop Launchpad supporting multi-route device pairing, per-route revocation, one-paste pairing, and already-paired probe guidance.
- **Meshing Policy v1A (`fd6f3ea`):** Declarative HuJSON meshing policy compiler, built-in presets, dry-run preview/diff, versioned history with rollback, `explain` diagnostics, CLI policy commands, and policy cockpit UI.
- **Directed SVG Mesh Graph (`#4`, `#6`):** Interactive directed SVG mesh topology graph in `/hub` with edge route DTO fields, route redaction, edge classification, and accessibility improvements.
- **Device removal & Signal Instrument UI redesign (`#2`, `#3`):** `device.delete` operation, removal UX, offline revocation deduplication, and Signal Instrument information architecture overhaul.
- **Observability & blast-radius cockpit (`07ba09f`):** Bounded-cardinality Prometheus `/hub/api/v1/metrics` endpoint (`t3-hub metrics`), live Audit SSE stream (`t3-hub audit tail --follow`), and per-device blast-radius analysis (`t3-hub device blast-radius`).
- **Declarative worker pools, recipes & scalable host picker (`d4d40f6`):** `t3-hub recipe` and `t3-hub pool` operations for declarative worker capacity intent plus a scalable host picker in the onboarding flow.
- **Dynamic versioning & CLI version flags:** Single-source version loader (`src/version.ts`) backed by `package.json`, `t3-hub --version` / `-V` / `version` and `t3-hub-backup --version` / `-V` flags, and automated version parity unit tests.
- **CI, container release pipeline & security policy (`ceec3e7`, `#1`):** GitHub Actions CI (`ci.yml`) running all unit test suites, typecheck, shell/UI syntax checks, leak checks, and Docker/Compose lint; multi-arch (`linux/amd64`, `linux/arm64`) GHCR `t3-worker` release workflow (`release-worker.yml`) with pinned action SHAs, SBOM, Sigstore build provenance attestations, and safe `workflow_dispatch` dry-run mode; and `SECURITY.md`.

### Changed
- **Worker container `t3` pin:** Upgraded default `docker/t3-worker` binary pin from `t3 v0.1.15` to `t3 v0.1.17` with fail-closed `amd64` (`bf4f5fb4...`) and `arm64` (`16e3f22d...`) SHA-256 verification and `SHELL ["/bin/bash", "-o", "pipefail", "-c"]`.
- **Unified version reporting:** Replaced all hardcoded `'0.1.0'` and `'t3-hub/0.1'` version strings across `/hub/api/v1/health`, `/hub/api/v1/schema`, MCP `serverInfo.version`, backup headers, and HTTP `User-Agent` headers with `HUB_VERSION` from `package.json`.
- **Installer & quickstart parity:** Aligned `deploy/quickstart.sh` with Node `>=26` (delegating installation to `deploy/lxc/install-lxc.sh` instead of failing early on fresh hosts) and added `/usr/local/bin/t3-hub-backup` symlink installation in `deploy/lxc/install-lxc.sh`.
- **Documentation:** Rewrote `README.md` and `docker/t3-worker/README.md` in plain technical English (`2811dac`) and updated `SECURITY.md` for `0.3.x`.

### Fixed
- **Tailscale Service VIP WhoIs fallback (`53a6462`):** Added fail-closed `/localapi/v0/status` exact host-prefix (`/32` IPv4 / `/128` IPv6) lookup when `/localapi/v0/whois` returns `404` for `svc:*` Service VIPs, never granting inbound admin capabilities from fallback.
- **Auth & launchpad security hardening (`#8`, `#9`, `#10`, `#14`):** Isolated and bounded rate-limit stores, enforced step-up on endpoint/force-relink mutations, tore down SSE streams on session revocation, and prevented Add Route mode from emitting new-environment deeplinks.
- **Repo & template hygiene (`#1`):** Replaced triggerable dummy Tailscale key placeholders and removed stale internal `SPEC.md` references from `deploy/lxc/REVERT.md`.

### Upgrade notes (`0.2.0` → `0.3.0`)
- **Database migrations:** SQLite automatically migrates from `PRAGMA user_version = 19` to `24` on startup. `deploy/lxc/install-lxc.sh` automatically takes a `VACUUM INTO` pre-upgrade snapshot before swapping releases; for manual upgrades, run `t3-hub backup create` first.
- **Environment variables:** New optional session and auth tuning variables (`T3_HUB_SESSION_ABSOLUTE_TTL_SECONDS`, `T3_HUB_SESSION_IDLE_TTL_SECONDS`, `T3_HUB_STEP_UP_TTL_SECONDS`, `T3_HUB_SESSION_BIND_NODE`, `T3_HUB_AUTH_RATE_LIMIT_PER_MIN`, `T3_HUB_AUTH_FAIL_LIMIT_PER_MIN`, `T3_HUB_CLI_LOGIN_TTL_SECONDS`) use safe defaults if omitted.
- **Worker containers:** Rebuild local `t3-worker` images (or pull `ghcr.io/red4711/t3-worker:0.3.0` once published) to pick up the `t3 v0.1.17` binary pin.

## [0.2.0] - 2026-12-26

### Added
- Initial public release of `t3-hub`, a self-hosted Tailscale control plane for managing T3 Code environments (`5ca7f25`).
- Headless Layer 1 daemon (`HubCore`, SQLite WAL with AES-256-GCM encrypted secrets, mesh reconciler) and Layer 2 adapters (`/hub` Web UI, `t3-hub` CLI, `t3-hub-backup` offline tool, and stdio MCP server).
- Multi-route transport support (`tailnet`, `lan-https`, `public-https`, `t3-relay`), version allowlisting (`0.1.15,0.1.16,0.1.17`), `doctor`, `canary run`, time-boxed `--for` mesh edge overrides, and encrypted offline-verifiable backups.
- Hardened non-root `docker/t3-worker` image with persistent and ephemeral Docker Compose profiles and `deploy/quickstart.sh` / `deploy/lxc/install-lxc.sh` LXC deployment scripts.

[Unreleased]: https://github.com/red4711/t3-hub/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/red4711/t3-hub/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/red4711/t3-hub/releases/tag/v0.2.0
