import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import {
  decryptEnvelope,
  decryptEnvelopeUtf8,
  encryptEnvelope,
  sha256Hex,
  timingSafeEqualStrings,
} from '../src/crypto.ts';
import { parseMasterKeyMaterial } from '../src/config.ts';

describe('crypto: HKDF-SHA256 + AES-256-GCM envelope encryption', () => {
  const masterKey = crypto.randomBytes(32);
  const ctx = { table: 'environments', id: 'env-123', field: 'dpop_private_jwk_enc' };

  it('encrypts and decrypts round-trip with random per-encryption IV', () => {
    const plaintext = JSON.stringify({ kty: 'EC', crv: 'P-256', d: 'super-secret-private-d' });
    const enc1 = encryptEnvelope(masterKey, plaintext, ctx);
    const enc2 = encryptEnvelope(masterKey, plaintext, ctx);

    assert.notDeepEqual(enc1, enc2, 'Distinct random 12-byte IVs must produce distinct envelopes');
    assert.equal(enc1[0], 0x01);
    assert.equal(decryptEnvelopeUtf8(masterKey, enc1, ctx), plaintext);
    assert.equal(decryptEnvelopeUtf8(masterKey, enc2, ctx), plaintext);
  });

  it('rejects ciphertext, auth tag, and IV tampering', () => {
    const enc = encryptEnvelope(masterKey, 'secret-access-token', ctx);

    // Tamper ciphertext byte
    const tamperedCipher = Buffer.from(enc);
    tamperedCipher[tamperedCipher.length - 1] = (tamperedCipher[tamperedCipher.length - 1] ?? 0) ^ 0xff;
    assert.throws(() => decryptEnvelope(masterKey, tamperedCipher, ctx));

    // Tamper auth tag byte
    const tamperedTag = Buffer.from(enc);
    tamperedTag[15] = (tamperedTag[15] ?? 0) ^ 0x01;
    assert.throws(() => decryptEnvelope(masterKey, tamperedTag, ctx));

    // Tamper IV byte
    const tamperedIv = Buffer.from(enc);
    tamperedIv[3] = (tamperedIv[3] ?? 0) ^ 0x80;
    assert.throws(() => decryptEnvelope(masterKey, tamperedIv, ctx));

    // Tamper version byte
    const badVersion = Buffer.from(enc);
    badVersion[0] = 0x02;
    assert.throws(() => decryptEnvelope(masterKey, badVersion, ctx), /Unsupported envelope version/);

    // Truncated envelope
    assert.throws(() => decryptEnvelope(masterKey, enc.subarray(0, 10), ctx), /too short/);
  });

  it('rejects AAD context mismatch (table, id, or field swap) and wrong master key', () => {
    const enc = encryptEnvelope(masterKey, 'token-bound-to-row', ctx);

    assert.throws(() =>
      decryptEnvelope(masterKey, enc, { ...ctx, table: 'other_table' }),
    );
    assert.throws(() =>
      decryptEnvelope(masterKey, enc, { ...ctx, id: 'env-999' }),
    );
    assert.throws(() =>
      decryptEnvelope(masterKey, enc, { ...ctx, field: 'dpop_access_token_enc' }),
    );

    const wrongKey = crypto.randomBytes(32);
    assert.throws(() => decryptEnvelope(wrongKey, enc, ctx));
  });

  it('supports timingSafeEqualStrings, sha256Hex, and master key material parsing', () => {
    assert.equal(timingSafeEqualStrings('alpha-token', 'alpha-token'), true);
    assert.equal(timingSafeEqualStrings('alpha-token', 'alpha-tokeN'), false);
    assert.equal(timingSafeEqualStrings('short', 'much-longer-string'), false);
    assert.equal(sha256Hex('abc').length, 64);

    const raw = crypto.randomBytes(32);
    assert.deepEqual(parseMasterKeyMaterial(raw), raw);
    assert.deepEqual(parseMasterKeyMaterial(raw.toString('hex')), raw);
    assert.deepEqual(parseMasterKeyMaterial(raw.toString('base64')), raw);
    assert.deepEqual(parseMasterKeyMaterial(raw.toString('base64url')), raw);
    assert.throws(() => parseMasterKeyMaterial('too-short'));
  });
});
