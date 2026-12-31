import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { decryptEnvelopeUtf8, sha256Hex } from '../crypto.ts';
import type { HubDatabase } from '../db.ts';
import { CoreError } from '../ops/types.ts';
import { sanitizeErrorMessage } from '../redact.ts';
import { HUB_VERSION } from '../version.ts';

export const BACKUP_FORMAT_VERSION = 't3-hub-backup-v1' as const;
export const MIN_BACKUP_PASSPHRASE_LENGTH = 16;
export const MAX_BACKUP_PASSPHRASE_LENGTH = 4096;
export const DEFAULT_BACKUP_SCRYPT_N = 1 << 15; // 32768
export const DEFAULT_BACKUP_SCRYPT_R = 8;
export const DEFAULT_BACKUP_SCRYPT_P = 1;
export const DEFAULT_BACKUP_SCRYPT_MAXMEM = 64 * 1024 * 1024;
export const DEFAULT_HUB_VERSION = HUB_VERSION;

const SALT_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MAX_VERIFY_SCRYPT_N = 1 << 20;
const MAX_VERIFY_SCRYPT_MAXMEM = 256 * 1024 * 1024;

export interface BackupScryptCost {
  N: number;
  r: number;
  p: number;
  maxmem?: number;
}

export interface BackupTableCounts {
  environments: number;
  environment_endpoints: number;
  passkeys: number;
  agent_tokens: number;
  mesh_edges: number;
  pending_revocations: number;
}

export interface BackupKdfHeader {
  algorithm: 'scrypt';
  N: number;
  r: number;
  p: number;
  keyLen: 32;
  saltBase64: string;
}

export interface BackupHeader {
  formatVersion: typeof BACKUP_FORMAT_VERSION;
  createdAt: string;
  hubVersion: string;
  schemaUserVersion: number;
  dbSha256: string;
  counts: BackupTableCounts;
  kdf: BackupKdfHeader;
}

export interface BackupEnvelope {
  header: BackupHeader;
  cipher: {
    algorithm: 'aes-256-gcm';
    ivBase64: string;
    tagBase64: string;
    ciphertextBase64: string;
  };
}

export interface CreateBackupResult {
  filename: string;
  envelope: BackupEnvelope;
  envelopeJson: string;
  header: BackupHeader;
}

export interface VerifyBackupResult {
  valid: true;
  header: BackupHeader;
  decryptedEnvSecretCount: number;
  integrityCheck: 'ok';
}

export interface RestoreBackupResult {
  restored: true;
  dbOutPath: string;
  masterKeyOutPath: string;
  header: BackupHeader;
  decryptedEnvSecretCount: number;
  integrityCheck: 'ok';
}

export interface CreateLiveBackupOptions {
  db: HubDatabase;
  masterKey: Buffer;
  passphrase: string;
  hubVersion?: string;
  scrypt?: Partial<BackupScryptCost>;
  nowFn?: () => number;
}

export interface CreateOfflineBackupOptions {
  dbPath: string;
  masterKey: Buffer;
  passphrase: string;
  hubVersion?: string;
  scrypt?: Partial<BackupScryptCost>;
  nowFn?: () => number;
}

export interface RestoreBackupOptions {
  dbOutPath: string;
  masterKeyOutPath: string;
  force?: boolean;
}

export function assertValidBackupPassphrase(passphrase: unknown): string {
  if (
    typeof passphrase !== 'string' ||
    passphrase.length < MIN_BACKUP_PASSPHRASE_LENGTH ||
    passphrase.trim().length < MIN_BACKUP_PASSPHRASE_LENGTH ||
    passphrase.length > MAX_BACKUP_PASSPHRASE_LENGTH
  ) {
    throw new CoreError(
      'VALIDATION',
      'weak_backup_passphrase',
      `Backup passphrase must be at least ${MIN_BACKUP_PASSPHRASE_LENGTH} non-whitespace characters`,
      400,
    );
  }
  return passphrase;
}

/**
 * Deterministic canonical JSON serialization (recursively sorted object keys)
 * used as AES-256-GCM AAD so any header modification fails authentication.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
  return `{${entries.join(',')}}`;
}

function isPowerOfTwo(n: number): boolean {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
}

function resolveScryptParams(override?: Partial<BackupScryptCost>): Required<BackupScryptCost> {
  const N = override?.N ?? DEFAULT_BACKUP_SCRYPT_N;
  const r = override?.r ?? DEFAULT_BACKUP_SCRYPT_R;
  const p = override?.p ?? DEFAULT_BACKUP_SCRYPT_P;
  if (!isPowerOfTwo(N) || N < 1024 || N > MAX_VERIFY_SCRYPT_N) {
    throw new CoreError('VALIDATION', 'invalid_kdf_params', 'Invalid scrypt N parameter', 400);
  }
  if (!Number.isInteger(r) || r < 1 || r > 16) {
    throw new CoreError('VALIDATION', 'invalid_kdf_params', 'Invalid scrypt r parameter', 400);
  }
  if (!Number.isInteger(p) || p < 1 || p > 4) {
    throw new CoreError('VALIDATION', 'invalid_kdf_params', 'Invalid scrypt p parameter', 400);
  }
  const minMem = Math.min(MAX_VERIFY_SCRYPT_MAXMEM, Math.max(DEFAULT_BACKUP_SCRYPT_MAXMEM, 256 * N * r));
  const maxmem = override?.maxmem ?? minMem;
  return { N, r, p, maxmem };
}

function formatBackupFilename(nowMs: number): string {
  const iso = new Date(nowMs).toISOString();
  const compact = iso.replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  return `t3-hub-backup-${compact}.t3hub-backup.json`;
}

function queryTableCount(db: DatabaseSync, tableName: string): number {
  const exists = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(tableName) as unknown as { ok?: number } | undefined;
  if (!exists) return 0;
  const row = db.prepare(`SELECT COUNT(*) AS c FROM "${tableName}"`).get() as unknown as {
    c?: number;
  };
  return Number(row?.c ?? 0);
}

function inspectSnapshotMetadata(snapPath: string): {
  schemaUserVersion: number;
  counts: BackupTableCounts;
} {
  const snapDb = new DatabaseSync(snapPath, { readOnly: true });
  try {
    const verRow = snapDb.prepare('PRAGMA user_version').get() as unknown as {
      user_version?: number;
    };
    const schemaUserVersion = Number(verRow?.user_version ?? 0);
    const counts: BackupTableCounts = {
      environments: queryTableCount(snapDb, 'environments'),
      environment_endpoints: queryTableCount(snapDb, 'environment_endpoints'),
      passkeys: queryTableCount(snapDb, 'webauthn_credentials'),
      agent_tokens: queryTableCount(snapDb, 'agent_tokens'),
      mesh_edges: queryTableCount(snapDb, 'mesh_edges'),
      pending_revocations: queryTableCount(snapDb, 'pending_revocations'),
    };
    return { schemaUserVersion, counts };
  } finally {
    snapDb.close();
  }
}

function createBackupFromSqlite(
  sourceDb: DatabaseSync,
  masterKey: Buffer,
  passphrase: string,
  opts: {
    hubVersion?: string;
    scrypt?: Partial<BackupScryptCost>;
    nowFn?: () => number;
  } = {},
): CreateBackupResult {
  assertValidBackupPassphrase(passphrase);
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) {
    throw new CoreError('VALIDATION', 'invalid_master_key', 'Master key must be exactly 32 bytes', 400);
  }

  const nowMs = (opts.nowFn ?? Date.now)();
  const kdfCost = resolveScryptParams(opts.scrypt);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-hub-backup-'));
  let wrappingKey: Buffer | null = null;
  let plaintextBuf: Buffer | null = null;
  let keyCopy: Buffer | null = null;

  try {
    fs.chmodSync(tmpDir, 0o700);
    const snapPath = path.join(tmpDir, 'snapshot.db');
    const escapedPath = snapPath.replace(/'/g, "''");
    sourceDb.exec(`VACUUM INTO '${escapedPath}';`);
    fs.chmodSync(snapPath, 0o600);

    const dbBytes = fs.readFileSync(snapPath);
    const dbSha256 = sha256Hex(dbBytes);
    const { schemaUserVersion, counts } = inspectSnapshotMetadata(snapPath);

    const salt = crypto.randomBytes(SALT_BYTES);
    const iv = crypto.randomBytes(IV_BYTES);

    const header: BackupHeader = {
      formatVersion: BACKUP_FORMAT_VERSION,
      createdAt: new Date(nowMs).toISOString(),
      hubVersion: opts.hubVersion ?? DEFAULT_HUB_VERSION,
      schemaUserVersion,
      dbSha256,
      counts,
      kdf: {
        algorithm: 'scrypt',
        N: kdfCost.N,
        r: kdfCost.r,
        p: kdfCost.p,
        keyLen: 32,
        saltBase64: salt.toString('base64'),
      },
    };

    keyCopy = Buffer.from(masterKey);
    plaintextBuf = Buffer.from(
      JSON.stringify({
        dbBase64: dbBytes.toString('base64'),
        masterKeyBase64: keyCopy.toString('base64'),
      }),
      'utf8',
    );

    wrappingKey = crypto.scryptSync(passphrase, salt, 32, {
      N: kdfCost.N,
      r: kdfCost.r,
      p: kdfCost.p,
      maxmem: kdfCost.maxmem,
    });

    const aad = Buffer.from(canonicalizeJson(header), 'utf8');
    const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey, iv, {
      authTagLength: TAG_BYTES,
    });
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    const tag = cipher.getAuthTag();

    const envelope: BackupEnvelope = {
      header,
      cipher: {
        algorithm: 'aes-256-gcm',
        ivBase64: iv.toString('base64'),
        tagBase64: tag.toString('base64'),
        ciphertextBase64: ciphertext.toString('base64'),
      },
    };

    return {
      filename: formatBackupFilename(nowMs),
      envelope,
      envelopeJson: JSON.stringify(envelope, null, 2),
      header,
    };
  } finally {
    if (wrappingKey) wrappingKey.fill(0);
    if (plaintextBuf) plaintextBuf.fill(0);
    if (keyCopy) keyCopy.fill(0);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Creates an authenticated, passphrase-encrypted backup envelope (`t3-hub-backup-v1`)
 * from a live `HubDatabase` using `VACUUM INTO`.
 */
export function createBackupEnvelope(opts: CreateLiveBackupOptions): CreateBackupResult {
  return createBackupFromSqlite(opts.db.db, opts.masterKey, opts.passphrase, {
    hubVersion: opts.hubVersion,
    scrypt: opts.scrypt,
    nowFn: opts.nowFn,
  });
}

/**
 * Creates an authenticated, passphrase-encrypted backup envelope (`t3-hub-backup-v1`)
 * offline from a SQLite database file path and 32-byte master key.
 */
export function createOfflineBackupEnvelope(
  opts: CreateOfflineBackupOptions,
): CreateBackupResult {
  if (!fs.existsSync(opts.dbPath)) {
    throw new CoreError('NOT_FOUND', 'db_not_found', `Database file not found: ${opts.dbPath}`, 404);
  }
  const db = new DatabaseSync(opts.dbPath);
  try {
    return createBackupFromSqlite(db, opts.masterKey, opts.passphrase, {
      hubVersion: opts.hubVersion,
      scrypt: opts.scrypt,
      nowFn: opts.nowFn,
    });
  } finally {
    db.close();
  }
}

function parseEnvelope(envelopeBytes: Buffer | string): BackupEnvelope {
  const raw = Buffer.isBuffer(envelopeBytes)
    ? envelopeBytes.toString('utf8')
    : envelopeBytes;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new CoreError(
      'VALIDATION',
      'invalid_backup_envelope',
      'Backup file is not valid JSON',
      400,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CoreError(
      'VALIDATION',
      'invalid_backup_envelope',
      'Backup envelope must be a JSON object',
      400,
    );
  }
  const env = parsed as Record<string, unknown>;
  const header = env['header'] as Record<string, unknown> | undefined;
  const cipher = env['cipher'] as Record<string, unknown> | undefined;

  if (!header || typeof header !== 'object' || Array.isArray(header)) {
    throw new CoreError('VALIDATION', 'invalid_backup_envelope', 'Missing backup header', 400);
  }
  if (header['formatVersion'] !== BACKUP_FORMAT_VERSION) {
    throw new CoreError(
      'VALIDATION',
      'unsupported_backup_format',
      `Unsupported backup formatVersion (expected ${BACKUP_FORMAT_VERSION})`,
      400,
    );
  }
  if (typeof header['dbSha256'] !== 'string' || !/^[0-9a-f]{64}$/.test(header['dbSha256'])) {
    throw new CoreError('VALIDATION', 'invalid_backup_envelope', 'Invalid header dbSha256', 400);
  }

  const kdf = header['kdf'] as Record<string, unknown> | undefined;
  if (
    !kdf ||
    typeof kdf !== 'object' ||
    kdf['algorithm'] !== 'scrypt' ||
    kdf['keyLen'] !== 32 ||
    typeof kdf['N'] !== 'number' ||
    typeof kdf['r'] !== 'number' ||
    typeof kdf['p'] !== 'number' ||
    typeof kdf['saltBase64'] !== 'string'
  ) {
    throw new CoreError('VALIDATION', 'invalid_backup_envelope', 'Invalid KDF parameters in backup header', 400);
  }

  if (
    !cipher ||
    typeof cipher !== 'object' ||
    cipher['algorithm'] !== 'aes-256-gcm' ||
    typeof cipher['ivBase64'] !== 'string' ||
    typeof cipher['tagBase64'] !== 'string' ||
    typeof cipher['ciphertextBase64'] !== 'string'
  ) {
    throw new CoreError('VALIDATION', 'invalid_backup_envelope', 'Invalid cipher metadata in backup envelope', 400);
  }

  return parsed as BackupEnvelope;
}

interface UnwrappedBackup {
  result: VerifyBackupResult;
  dbBytes: Buffer;
  masterKey: Buffer;
}

function unwrapAndVerifyBackup(
  envelopeBytes: Buffer | string,
  passphrase: string,
): UnwrappedBackup {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new CoreError('VALIDATION', 'weak_backup_passphrase', 'Backup passphrase is required', 400);
  }

  const envelope = parseEnvelope(envelopeBytes);
  const { header, cipher } = envelope;

  const kdfCost = resolveScryptParams({
    N: header.kdf.N,
    r: header.kdf.r,
    p: header.kdf.p,
  });

  const salt = Buffer.from(header.kdf.saltBase64, 'base64');
  const iv = Buffer.from(cipher.ivBase64, 'base64');
  const tag = Buffer.from(cipher.tagBase64, 'base64');
  const ciphertext = Buffer.from(cipher.ciphertextBase64, 'base64');

  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new CoreError(
      'VALIDATION',
      'invalid_backup_envelope',
      'Invalid salt, IV, or auth tag length in backup envelope',
      400,
    );
  }

  let wrappingKey: Buffer | null = null;
  let plaintextBuf: Buffer | null = null;
  let masterKey: Buffer | null = null;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-hub-verify-'));

  try {
    fs.chmodSync(tmpDir, 0o700);
    wrappingKey = crypto.scryptSync(passphrase, salt, 32, {
      N: kdfCost.N,
      r: kdfCost.r,
      p: kdfCost.p,
      maxmem: kdfCost.maxmem,
    });

    const aad = Buffer.from(canonicalizeJson(header), 'utf8');
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', wrappingKey, iv, {
        authTagLength: TAG_BYTES,
      });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      plaintextBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new CoreError(
        'VALIDATION',
        'backup_decryption_failed',
        'Backup verification failed: wrong passphrase or tampered header/ciphertext',
        400,
      );
    }

    let payload: Record<string, unknown>;
    try {
      const parsedPayload: unknown = JSON.parse(plaintextBuf.toString('utf8'));
      if (!parsedPayload || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
        throw new Error('payload must be an object');
      }
      payload = parsedPayload as Record<string, unknown>;
    } catch {
      throw new CoreError(
        'VALIDATION',
        'invalid_backup_payload',
        'Decrypted backup payload is malformed',
        400,
      );
    }

    if (
      typeof payload['dbBase64'] !== 'string' ||
      typeof payload['masterKeyBase64'] !== 'string'
    ) {
      throw new CoreError(
        'VALIDATION',
        'invalid_backup_payload',
        'Decrypted backup payload missing dbBase64 or masterKeyBase64',
        400,
      );
    }

    const dbBytes = Buffer.from(payload['dbBase64'], 'base64');
    masterKey = Buffer.from(payload['masterKeyBase64'], 'base64');

    if (masterKey.length !== 32) {
      throw new CoreError(
        'VALIDATION',
        'invalid_backup_master_key',
        'Unwrapped master key must be exactly 32 bytes',
        400,
      );
    }

    const actualSha = sha256Hex(dbBytes);
    if (actualSha !== header.dbSha256) {
      throw new CoreError(
        'VALIDATION',
        'backup_hash_mismatch',
        'Decrypted SQLite SHA-256 does not match backup header dbSha256',
        400,
      );
    }

    const scratchDbPath = path.join(tmpDir, 'verify.db');
    fs.writeFileSync(scratchDbPath, dbBytes, { mode: 0o600 });
    fs.chmodSync(scratchDbPath, 0o600);

    let decryptedEnvSecretCount = 0;
    const verifyDb = new DatabaseSync(scratchDbPath);
    try {
      const integrityRows = verifyDb
        .prepare('PRAGMA integrity_check')
        .all() as unknown as Array<Record<string, unknown>>;
      const integrityVals = integrityRows.map((r) => String(Object.values(r)[0] ?? ''));
      if (integrityVals.length !== 1 || integrityVals[0] !== 'ok') {
        throw new CoreError(
          'VALIDATION',
          'backup_integrity_check_failed',
          `SQLite PRAGMA integrity_check failed: ${integrityVals.join('; ')}`,
          400,
        );
      }

      const envRows = verifyDb
        .prepare('SELECT id, dpop_private_jwk_enc, dpop_access_token_enc FROM environments')
        .all() as unknown as Array<{
        id: string;
        dpop_private_jwk_enc: Uint8Array;
        dpop_access_token_enc: Uint8Array;
      }>;

      for (const row of envRows) {
        try {
          const jwkRaw = decryptEnvelopeUtf8(masterKey, row.dpop_private_jwk_enc, {
            table: 'environments',
            id: row.id,
            field: 'dpop_private_jwk_enc',
          });
          const jwkObj: unknown = JSON.parse(jwkRaw);
          if (!jwkObj || typeof jwkObj !== 'object') {
            throw new Error('Decrypted private JWK is not an object');
          }
          const token = decryptEnvelopeUtf8(masterKey, row.dpop_access_token_enc, {
            table: 'environments',
            id: row.id,
            field: 'dpop_access_token_enc',
          });
          if (!token) {
            throw new Error('Decrypted access token is empty');
          }
          decryptedEnvSecretCount += 1;
        } catch (err) {
          throw new CoreError(
            'VALIDATION',
            'backup_secret_decrypt_failed',
            `Master key failed to decrypt environment "${row.id}" secrets: ${sanitizeErrorMessage(err)}`,
            400,
          );
        }
      }
    } finally {
      verifyDb.close();
    }

    const returnedKey = masterKey;
    masterKey = null; // Ownership transferred to caller (which must zero it)
    return {
      result: {
        valid: true,
        header,
        decryptedEnvSecretCount,
        integrityCheck: 'ok',
      },
      dbBytes,
      masterKey: returnedKey,
    };
  } finally {
    if (wrappingKey) wrappingKey.fill(0);
    if (plaintextBuf) plaintextBuf.fill(0);
    if (masterKey) masterKey.fill(0);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Verifies an encrypted `t3-hub-backup-v1` envelope end-to-end:
 * AAD + GCM tag + SHA-256 + SQLite `PRAGMA integrity_check` + master-key decryption
 * of every encrypted environment secret row.
 */
export function verifyBackupEnvelope(
  envelopeBytes: Buffer | string,
  passphrase: string,
): VerifyBackupResult {
  const unwrapped = unwrapAndVerifyBackup(envelopeBytes, passphrase);
  unwrapped.masterKey.fill(0);
  return unwrapped.result;
}

function writeFileAtomic0600(targetPath: string, data: Buffer): void {
  const resolved = path.resolve(targetPath);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  const tmpPath = path.join(
    dir,
    `.${path.basename(resolved)}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`,
  );
  let fd: number | null = null;
  try {
    fd = fs.openSync(
      tmpPath,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
      0o600,
    );
    fs.writeFileSync(fd, data);
    fs.fchmodSync(fd, 0o600);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
}

/**
 * Verifies an encrypted backup envelope first, then atomically restores both `hub.db`
 * and the 32-byte master key (`0600` hex format compatible with `T3_HUB_MASTER_KEY_FILE`
 * and `CREDENTIALS_DIRECTORY/master.key`). Refuses to overwrite existing files unless `force: true`.
 */
export function restoreBackupEnvelope(
  envelopeBytes: Buffer | string,
  passphrase: string,
  opts: RestoreBackupOptions,
): RestoreBackupResult {
  const dbOutPath = path.resolve(opts.dbOutPath);
  const masterKeyOutPath = path.resolve(opts.masterKeyOutPath);

  if (dbOutPath === masterKeyOutPath) {
    throw new CoreError(
      'VALIDATION',
      'invalid_restore_paths',
      'dbOutPath and masterKeyOutPath must be distinct files',
      400,
    );
  }

  // Always run full cryptographic + SQLite integrity verification FIRST!
  const unwrapped = unwrapAndVerifyBackup(envelopeBytes, passphrase);
  let keyHexBuf: Buffer | null = null;

  try {
    if (!opts.force) {
      if (fs.existsSync(dbOutPath)) {
        throw new CoreError(
          'CONFLICT',
          'restore_target_exists',
          `Refusing to overwrite existing database file: ${dbOutPath} (pass force=true / --force to overwrite)`,
          409,
        );
      }
      if (fs.existsSync(masterKeyOutPath)) {
        throw new CoreError(
          'CONFLICT',
          'restore_target_exists',
          `Refusing to overwrite existing master key file: ${masterKeyOutPath} (pass force=true / --force to overwrite)`,
          409,
        );
      }
    }

    keyHexBuf = Buffer.from(`${unwrapped.masterKey.toString('hex')}\n`, 'utf8');
    writeFileAtomic0600(dbOutPath, unwrapped.dbBytes);
    // Clean any stale WAL/SHM sidecars if overwriting an existing DB
    for (const suffix of ['-wal', '-shm']) {
      const sidecar = `${dbOutPath}${suffix}`;
      if (fs.existsSync(sidecar)) {
        try {
          fs.unlinkSync(sidecar);
        } catch {
          // ignore
        }
      }
    }
    writeFileAtomic0600(masterKeyOutPath, keyHexBuf);

    return {
      restored: true,
      dbOutPath,
      masterKeyOutPath,
      header: unwrapped.result.header,
      decryptedEnvSecretCount: unwrapped.result.decryptedEnvSecretCount,
      integrityCheck: 'ok',
    };
  } finally {
    unwrapped.masterKey.fill(0);
    if (keyHexBuf) keyHexBuf.fill(0);
  }
}
