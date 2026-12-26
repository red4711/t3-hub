import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { AuditLogger } from '../src/audit.ts';
import { HubDatabase } from '../src/db.ts';
import { RedactedError, redactString, redactValue } from '../src/redact.ts';
import { makeTempDir } from './helpers.ts';

describe('redact & audit: secret scrubbing in errors, SQLite audit_log, and off-box webhook', () => {
  const fakeJwt = 'eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0In0.eyJodG0iOiJQT1NUIn0.signaturePayloadXYZ123';
  const fakeT3Token = 'eyJzaWQiOiJzZXNzXzEyMyJ9.hmacSigPayloadABC987654321';

  it('scrubs JWTs, T3 2-part tokens, auth headers, query creds, and secret keys', () => {
    const rawMsg =
      `Failed calling wss://host.example.ts.net/ws?wsTicket=${fakeT3Token}&dpop=${fakeJwt} ` +
      `with Authorization: DPoP ${fakeT3Token} and {"access_token":"secret_tok_999","pairingCode":"pair_777","d":"priv_d_val"}`;

    const redacted = redactString(rawMsg);
    assert.equal(redacted.includes(fakeJwt), false);
    assert.equal(redacted.includes(fakeT3Token), false);
    assert.equal(redacted.includes('secret_tok_999'), false);
    assert.equal(redacted.includes('pair_777'), false);
    assert.equal(redacted.includes('priv_d_val'), false);

    const err = new RedactedError('test_err', rawMsg, 502);
    assert.equal(err.message.includes(fakeJwt), false);
    assert.equal(err.message.includes('secret_tok_999'), false);

    const scrubbedObj = redactValue({
      safeField: 'visible',
      access_token: 'tok-1',
      pairingCode: 'pair-2',
      dpop: fakeJwt,
      nested: {
        d: 'private-ec-d',
        authorization: `Bearer ${fakeT3Token}`,
        note: `saw ${fakeJwt}`,
      },
    }) as Record<string, unknown>;

    assert.equal(scrubbedObj['safeField'], 'visible');
    assert.equal(scrubbedObj['access_token'], '[REDACTED]');
    assert.equal(scrubbedObj['pairingCode'], '[REDACTED]');
    assert.equal(scrubbedObj['dpop'], '[REDACTED]');
    const nested = scrubbedObj['nested'] as Record<string, unknown>;
    assert.equal(nested['d'], '[REDACTED]');
    assert.equal(nested['authorization'], '[REDACTED]');
    assert.equal(String(nested['note']).includes(fakeJwt), false);
  });

  it('writes scrubbed audit_log entries and delivers scrubbed off-box webhook JSON', async () => {
    const tmpDir = makeTempDir('t3-hub-audit-');
    const db = new HubDatabase(path.join(tmpDir, 'hub.db'), crypto.randomBytes(32));
    const delivered: string[] = [];

    try {
      const audit = new AuditLogger(db, {
        webhookUrl: 'https://audit.example.ts.net/ingest',
        fetchFn: async (_url, init) => {
          delivered.push(init.body);
          return { ok: true, status: 200 };
        },
      });

      const entry = audit.record({
        actor: 'owner@example.com',
        action: 'env.enroll',
        target: 'env-1',
        outcome: 'ok',
        detail: {
          label: 'host1',
          pairingCode: 'SHOULD_NEVER_APPEAR',
          access_token: fakeT3Token,
          dpop: fakeJwt,
          privateJwk: { kty: 'EC', crv: 'P-256', x: 'pubx', y: 'puby', d: 'SECRET_D_VALUE' },
        },
      });

      await audit.flushPending();

      assert.equal(entry.detail_json.includes('SHOULD_NEVER_APPEAR'), false);
      assert.equal(entry.detail_json.includes(fakeT3Token), false);
      assert.equal(entry.detail_json.includes(fakeJwt), false);
      assert.equal(entry.detail_json.includes('SECRET_D_VALUE'), false);
      assert.equal(entry.detail_json.includes('host1'), true);

      assert.equal(delivered.length, 1);
      const webhookBody = delivered[0] ?? '';
      assert.equal(webhookBody.includes('SHOULD_NEVER_APPEAR'), false);
      assert.equal(webhookBody.includes(fakeT3Token), false);
      assert.equal(webhookBody.includes('SECRET_D_VALUE'), false);
      assert.equal(webhookBody.includes('env.enroll'), true);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
