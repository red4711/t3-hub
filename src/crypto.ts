import crypto from 'node:crypto';

const ENVELOPE_VERSION = 0x01;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MIN_ENVELOPE_BYTES = 1 + IV_BYTES + TAG_BYTES;

export interface EnvelopeContext {
  table: string;
  id: string;
  field: string;
}

function buildAad(ctx: EnvelopeContext): Buffer {
  if (!ctx.table || !ctx.id || !ctx.field) {
    throw new Error('Envelope AAD context requires non-empty table, id, and field');
  }
  return Buffer.from(`t3-hub:v1:${ctx.table}\0${ctx.id}\0${ctx.field}`, 'utf8');
}

function deriveRowSubkey(masterKey: Buffer, ctx: EnvelopeContext): Buffer {
  if (masterKey.length !== 32) {
    throw new Error(`Master key must be 32 bytes (got ${masterKey.length})`);
  }
  const info = buildAad(ctx);
  const salt = Buffer.from('t3-hub:hkdf-sha256:envelope:v1', 'utf8');
  const derived = crypto.hkdfSync('sha256', masterKey, salt, info, 32);
  return Buffer.from(derived);
}

/**
 * Encrypts plaintext using HKDF-SHA256 per-row derived subkey + AES-256-GCM
 * with a fresh random 12-byte IV and AAD bound to (table, id, field).
 * Layout: [version:1][iv:12][authTag:16][ciphertext:N]
 */
export function encryptEnvelope(
  masterKey: Buffer,
  plaintext: string | Buffer,
  ctx: EnvelopeContext,
): Buffer {
  const subkey = deriveRowSubkey(masterKey, ctx);
  const iv = crypto.randomBytes(IV_BYTES);
  const aad = buildAad(ctx);
  const input = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;

  const cipher = crypto.createCipheriv('aes-256-gcm', subkey, iv, {
    authTagLength: TAG_BYTES,
  });
  cipher.setAAD(aad);

  const encrypted = Buffer.concat([cipher.update(input), cipher.final()]);
  const tag = cipher.getAuthTag();
  subkey.fill(0);

  return Buffer.concat([Buffer.from([ENVELOPE_VERSION]), iv, tag, encrypted]);
}

/**
 * Decrypts and authenticates an AES-256-GCM envelope bound to (table, id, field).
 * Throws on invalid version, truncation, wrong key, wrong AAD, or ciphertext tampering.
 */
export function decryptEnvelope(
  masterKey: Buffer,
  envelope: Buffer | Uint8Array,
  ctx: EnvelopeContext,
): Buffer {
  const buf = Buffer.isBuffer(envelope) ? envelope : Buffer.from(envelope);
  if (buf.length < MIN_ENVELOPE_BYTES) {
    throw new Error('Envelope too short or corrupted');
  }
  if (buf[0] !== ENVELOPE_VERSION) {
    throw new Error(`Unsupported envelope version: ${buf[0]}`);
  }

  const iv = buf.subarray(1, 1 + IV_BYTES);
  const tag = buf.subarray(1 + IV_BYTES, 1 + IV_BYTES + TAG_BYTES);
  const ciphertext = buf.subarray(1 + IV_BYTES + TAG_BYTES);

  const subkey = deriveRowSubkey(masterKey, ctx);
  const aad = buildAad(ctx);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', subkey, iv, {
      authTagLength: TAG_BYTES,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } finally {
    subkey.fill(0);
  }
}

export function decryptEnvelopeUtf8(
  masterKey: Buffer,
  envelope: Buffer | Uint8Array,
  ctx: EnvelopeContext,
): string {
  return decryptEnvelope(masterKey, envelope, ctx).toString('utf8');
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function sha256Base64Url(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('base64url');
}

export function randomTokenBase64Url(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function timingSafeEqualBuffers(a: Buffer | Uint8Array, b: Buffer | Uint8Array): boolean {
  const bufA = Buffer.isBuffer(a) ? a : Buffer.from(a);
  const bufB = Buffer.isBuffer(b) ? b : Buffer.from(b);
  if (bufA.length !== bufB.length) {
    // Compare hashes of both to keep execution time independent of content
    const hA = crypto.createHash('sha256').update(bufA).digest();
    const hB = crypto.createHash('sha256').update(bufB).digest();
    crypto.timingSafeEqual(hA, hB);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  return timingSafeEqualBuffers(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}
