import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { HubDatabase } from '../src/db.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import { makeTempDir } from './helpers.ts';

describe('db: SQLite 0600 permissions, WAL, FK cascades, and encrypted secrets at rest', () => {
  it('creates 0600 DB file and stores zero plaintext JWK or access_token bytes on disk', async () => {
    const tmpDir = makeTempDir('t3-hub-db-');
    const dbPath = path.join(tmpDir, 'hub.db');
    const masterKey = crypto.randomBytes(32);

    const db = new HubDatabase(dbPath, masterKey);
    try {
      const stat = fs.statSync(dbPath);
      assert.equal(stat.mode & 0o777, 0o600, 'SQLite DB file must have 0600 permissions');

      const journalRow = db.db.prepare('PRAGMA journal_mode;').get() as { journal_mode: string };
      assert.equal(journalRow.journal_mode.toLowerCase(), 'wal');

      const fkRow = db.db.prepare('PRAGMA foreign_keys;').get() as { foreign_keys: number };
      assert.equal(fkRow.foreign_keys, 1);

      const keyPair = await generateDpopKeyPair();
      const secretAccessToken = `eyJzaWQiOiJzZXNzLTEyMyJ9.super_secret_hmac_token_${crypto.randomBytes(16).toString('hex')}`;
      const envId = crypto.randomUUID();

      const inserted = db.insertEnvironment({
        id: envId,
        environmentId: 't3-env-uuid-001',
        label: 'test-core',
        primaryUrl: 'https://core.example.ts.net',
        lifecycle: 'persistent',
        trustTier: 'sandbox',
        meshEnabled: false,
        status: 'quarantined',
        dpopThumbprint: keyPair.jkt,
        dpopSessionId: 'sess-123',
        dpopPrivateJwk: keyPair.privateJwk as unknown as Record<string, unknown>,
        dpopAccessToken: secretAccessToken,
        dpopTokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
        dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
        online: true,
      });

      const decrypted = db.getEnvironmentSecrets(inserted);
      assert.equal(decrypted.accessToken, secretAccessToken);
      assert.equal(decrypted.privateJwk['d'], keyPair.privateJwk.d);

      // Force WAL checkpoint so all written pages are flushed into hub.db too
      db.db.exec('PRAGMA wal_checkpoint(FULL);');

      for (const candidateFile of [dbPath, `${dbPath}-wal`]) {
        if (!fs.existsSync(candidateFile)) continue;
        const rawBytes = fs.readFileSync(candidateFile);
        assert.equal(
          rawBytes.includes(Buffer.from(secretAccessToken, 'utf8')),
          false,
          `${path.basename(candidateFile)} must NOT contain plaintext access_token`,
        );
        assert.equal(
          rawBytes.includes(Buffer.from(keyPair.privateJwk.d, 'utf8')),
          false,
          `${path.basename(candidateFile)} must NOT contain plaintext private JWK "d"`,
        );
        assert.equal(
          rawBytes.includes(Buffer.from(keyPair.privateJwk.x, 'utf8')),
          false,
          `${path.basename(candidateFile)} must NOT contain plaintext JWK payload`,
        );
      }

      // Unique environment_id / label enforcement
      assert.throws(() =>
        db.insertEnvironment({
          id: crypto.randomUUID(),
          environmentId: 't3-env-uuid-001',
          label: 'different-label',
          primaryUrl: 'https://other.example.ts.net',
          lifecycle: 'persistent',
          trustTier: 'sandbox',
          meshEnabled: false,
          status: 'quarantined',
          dpopThumbprint: keyPair.jkt,
          dpopPrivateJwk: keyPair.privateJwk as unknown as Record<string, unknown>,
          dpopAccessToken: 'other-token',
          dpopTokenExpiresAt: new Date().toISOString(),
          dpopWindowExpiresAt: new Date().toISOString(),
        }),
      );

      // FK cascade verification
      db.db
        .prepare(
          `INSERT INTO protected_sessions (env_id, session_id, reason, created_by, created_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(envId, 'hermes-mcp-1', 'Hermes MCP', 'owner@example.com', new Date().toISOString());
      assert.equal(db.listProtectedSessions(envId).length, 1);

      assert.equal(db.deleteEnvironment(envId), true);
      assert.equal(db.listProtectedSessions(envId).length, 0);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
