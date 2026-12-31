# `t3-hub` Rollback & Clean Decommission Procedure

Stopping or destroying `t3-hub` causes **zero data-plane disruption**: all already-paired human devices (Desktop, Mobile, Browser) and all existing $N \times N$ peer links keep communicating directly over Tailscale WireGuard.

---

## Option A — Fast Rollback to Observe-Only (Keep LXC Running)

If an upgrade or reconciler change causes unexpected behavior or drift:

1. On the `t3-hub` LXC, restrict `T3_HUB_ALLOWED_T3_VERSIONS` in `/etc/t3-hub/t3-hub.env` to a non-matching sentinel (e.g. `none`) or pause reconciler mutations.
2. Restart `t3-hub`:
   ```bash
   sudo systemctl restart t3-hub.service
   ```
3. All enrolled hosts drop into `observe_only` mode (probes and session visibility continue; zero link/unlink/revoke mutations execute).

---

## Option B — Encrypted Backup, Verification & Zero-Re-Enrollment Restore (or Release Rollback)

Never raw-copy a live WAL-mode SQLite file (`/var/lib/t3-hub/hub.db`) while `t3-hub.service` is running.

### Diagnostics First (`t3-hub doctor`)

Run a read-only diagnostic check before and after maintenance or recovery:

```bash
t3-hub doctor --human --strict
```

### Encrypted Online Backup (`t3-hub backup create`)

Creates a passphrase-encrypted `t3-hub-backup-v1` envelope (`VACUUM INTO` snapshot + 32-byte master key, wrapped with `scrypt` + `AES-256-GCM` with canonical header AAD). Requires owner passkey or local `admin.sock` auth (agent tokens are rejected with `403`):

```bash
# Store a 16+ char passphrase in a 0600 file (never pass --passphrase on argv)
(umask 077; printf '%s\n' '<your-strong-16+-char-passphrase>' > /tmp/backup.pass)

# Create encrypted backup via local admin.sock
t3-hub backup create \
  --socket /run/t3-hub/admin.sock \
  --out /var/backups/t3-hub-$(date -u +%Y%m%dT%H%M%SZ).t3hub-backup.json \
  --passphrase-file /tmp/backup.pass
```

### Offline Cold Backup, Verification & Full Restore (`t3-hub-backup`)

`t3-hub-backup` is a standalone offline tool that requires no running daemon:

```bash
# 1. Verify an encrypted backup (checks AAD, GCM tag, SHA-256, PRAGMA integrity_check,
#    AND verifies the unwrapped master key decrypts every environment's DPoP secrets)
t3-hub-backup verify /var/backups/t3-hub-backup.t3hub-backup.json \
  --passphrase-file /tmp/backup.pass --human

# 2. Cold offline backup (when t3-hub.service is stopped)
t3-hub-backup create \
  --db /var/lib/t3-hub/hub.db \
  --master-key-file /run/t3-hub/raw-master.key \
  --out /var/backups/t3-hub-cold.t3hub-backup.json \
  --passphrase-file /tmp/backup.pass

# 3. Disaster-recovery restore (zero re-enrollment!)
sudo systemctl stop t3-hub.service
t3-hub-backup restore /var/backups/t3-hub-backup.t3hub-backup.json \
  --passphrase-file /tmp/backup.pass \
  --db-out /var/lib/t3-hub/hub.db \
  --master-key-out /tmp/restored-master.key \
  --force

# Re-encrypt the restored master key into systemd-creds and fix ownership
sudo systemd-creds encrypt --with-key=host --name=master.key \
  /tmp/restored-master.key /etc/credstore.encrypted/t3-hub-master.key
sudo chmod 0400 /etc/credstore.encrypted/t3-hub-master.key
sudo rm -f /tmp/restored-master.key /tmp/backup.pass
sudo chown t3hub:t3hub /var/lib/t3-hub/hub.db
sudo chmod 0600 /var/lib/t3-hub/hub.db
sudo systemctl start t3-hub.service
t3-hub doctor --human --strict
```

### Low-Level Manual SQLite Snapshot (`VACUUM INTO`)

If you need a raw SQLite-only snapshot without `t3-hub-backup` (keep the raw master key strictly in an off-box password manager):

```bash
sudo runuser -u t3hub -- node -e '
  const { DatabaseSync } = require("node:sqlite");
  const db = new DatabaseSync("/var/lib/t3-hub/hub.db");
  db.exec("VACUUM INTO '\''/var/lib/t3-hub/hub.db.manual-backup'\''");
  db.close();
'
sudo chown t3hub:t3hub /var/lib/t3-hub/hub.db.manual-backup
sudo chmod 0600 /var/lib/t3-hub/hub.db.manual-backup
sudo chown t3hub:t3hub /var/lib/t3-hub/hub.db /var/lib/t3-hub/hub.db-wal /var/lib/t3-hub/hub.db-shm 2>/dev/null || true
sudo chmod 0600 /var/lib/t3-hub/hub.db /var/lib/t3-hub/hub.db-wal /var/lib/t3-hub/hub.db-shm 2>/dev/null || true
```

### Safe Restore from a Pre-Upgrade SQLite Snapshot

```bash
sudo systemctl stop t3-hub.service
sudo rm -f /var/lib/t3-hub/hub.db-wal /var/lib/t3-hub/hub.db-shm
sudo cp /var/lib/t3-hub/hub.db.pre-upgrade-<timestamp> /var/lib/t3-hub/hub.db
sudo chown t3hub:t3hub /var/lib/t3-hub/hub.db
sudo chmod 0600 /var/lib/t3-hub/hub.db
sudo systemctl start t3-hub.service
```

To also revert the application tree to the previous staged release (`/opt/t3-hub.prev`):

```bash
sudo systemctl stop t3-hub.service
sudo mv /opt/t3-hub /opt/t3-hub.failed && sudo mv /opt/t3-hub.prev /opt/t3-hub
sudo systemctl start t3-hub.service
```

---

## Option C — Full Clean Decommission & LXC Removal

### Step 1: Export Non-Secret Inventory (Optional)

Before stopping the hub, export your environment labels, trust tiers, and mesh policies from the `/hub` UI (or run the safe `VACUUM INTO` snapshot above while keeping the raw master key strictly in an off-box password manager).

### Step 2: Stop Service & Remove Tailscale Serve Handler (Inside LXC)

```bash
sudo systemctl stop t3-hub.service
sudo systemctl disable t3-hub.service
sudo tailscale serve --service=svc:t3-hub --https=443 off
sudo tailscale serve reset
```

### Step 3: Revoke `t3-hub`'s DPoP Session on Each Managed Host

Existing human sessions and peer links remain 100% intact. On each managed T3 host:

```bash
t3 auth session list
# Identify the session labeled "t3-hub" and revoke ONLY that session ID:
t3 auth session revoke <t3-hub-session-id>
```

> **WARNING:** Do **NOT** run `t3 auth session revoke-others` (or `/api/auth/clients/revoke-others`) — that revokes every peer link and automated MCP client session on the host.

### Step 4: Wipe Local Secrets, Database, and Systemd Artifacts (Inside LXC)

```bash
sudo rm -rf /etc/systemd/system/t3-hub.service /etc/systemd/system/t3-hub.service.d
sudo systemctl daemon-reload
sudo rm -rf /run/t3-hub /var/lib/t3-hub /etc/t3-hub /opt/t3-hub /opt/t3-hub.prev /opt/t3-hub.new
sudo rm -f /usr/local/bin/t3-hub /usr/local/bin/t3-hub-backup
sudo rm -f /etc/credstore.encrypted/t3-hub-master.key /etc/credstore.encrypted/t3-hub-bootstrap.token
sudo userdel t3hub || true
sudo groupdel t3hub || true
```

### Step 5: Remove Tailscale Node & ACL Grants

1. Log out the LXC from Tailscale:
   ```bash
   sudo tailscale logout
   ```
2. Remove the `svc:t3-hub` auto-approver and `tag:t3-hub` grant blocks from your Tailscale ACL policy.
3. Destroy the Proxmox LXC container from your Proxmox host (`pct stop <vmid> && pct destroy <vmid> --purge`).

---

## Verification Checklist After Decommission

- Managed T3 hosts still accept direct Desktop/Mobile/Browser connections.
- Existing peer links continue working (`t3 auth session list` shows zero `"t3-hub"` sessions).
- `https://t3-hub.<your-tailnet>.ts.net` no longer resolves or serves traffic.
- Zero leftover credentials remain in `/etc/credstore.encrypted/` or `/var/lib/t3-hub/`.
