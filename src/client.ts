import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import type { OperationDescriptor } from './ops/types.ts';
import { redactString, sanitizeErrorMessage } from './redact.ts';
import { HUB_VERSION } from './version.ts';

export const DEFAULT_ADMIN_SOCKET_PATH = '/run/t3-hub/admin.sock';
export const DEFAULT_CLIENT_TIMEOUT_MS = 30_000;
export const MAX_CLIENT_RESPONSE_BYTES = 8 * 1024 * 1024; // 8 MiB (H-27)
export const MAX_PAIRING_CODE_FILE_BYTES = 256;
export const PAIRING_CODE_FORMAT_RE = /^[A-Za-z0-9._:/=#+?-]{4,256}$/;

function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return clean === '127.0.0.1' || clean === '::1' || clean === 'localhost';
}

export type HubClientTransport =
  | { kind: 'unix'; socketPath: string }
  | { kind: 'http'; baseUrl: string; bearerToken?: string };

export class HubClientError extends Error {
  public readonly exitCode: number;
  public readonly statusCode: number | null;
  public readonly errorCode: string;
  public readonly details?: Record<string, unknown>;

  constructor(
    errorCode: string,
    message: string,
    exitCode: number,
    statusCode: number | null = null,
    details?: Record<string, unknown>,
  ) {
    super(redactString(message));
    this.name = 'HubClientError';
    this.errorCode = errorCode;
    this.exitCode = exitCode;
    this.statusCode = statusCode;
    this.details = details;
  }
}

export function httpStatusToExitCode(status: number): number {
  if (status >= 200 && status < 300) return 0;
  if (status === 400 || status === 413 || status === 422) return 2;
  if (status === 401 || status === 403) return 3;
  if (status === 404) return 4;
  if (status === 409 || status === 429 || status === 502 || status === 503 || status === 504) {
    return 5;
  }
  return 1;
}

export function readSecretFileChecked(
  filePath: string,
  opts: { allowInsecurePerms?: boolean; label?: string } = {},
): string {
  const label = opts.label ?? 'Secret file';
  if (!fs.existsSync(filePath)) {
    throw new HubClientError('secret_file_missing', `${label} does not exist: ${filePath}`, 2);
  }
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new HubClientError('secret_file_invalid', `${label} is not a regular file: ${filePath}`, 2);
  }
  if (!opts.allowInsecurePerms && process.platform !== 'win32') {
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new HubClientError(
        'insecure_token_file_perms',
        `${label} ${filePath} has overly permissive mode 0${mode.toString(8)} (expected 0600 or 0400; run chmod 600 or pass --allow-insecure-perms)`,
        2,
      );
    }
  }
  const value = fs.readFileSync(filePath, 'utf8').trim();
  if (!value) {
    throw new HubClientError('secret_file_empty', `${label} is empty: ${filePath}`, 2);
  }
  return value;
}

export function readPassphraseFileChecked(
  filePath: string,
  opts: { allowInsecurePerms?: boolean } = {},
): string {
  if (!fs.existsSync(filePath)) {
    throw new HubClientError(
      'secret_file_missing',
      `Passphrase file does not exist: ${filePath}`,
      2,
    );
  }
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new HubClientError(
      'secret_file_invalid',
      `Passphrase file is not a regular file: ${filePath}`,
      2,
    );
  }
  if (!opts.allowInsecurePerms && process.platform !== 'win32') {
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new HubClientError(
        'insecure_passphrase_file_perms',
        `Passphrase file ${filePath} has overly permissive mode 0${mode.toString(8)} (expected 0600 or 0400; run chmod 600)`,
        2,
      );
    }
  }
  const value = fs.readFileSync(filePath, 'utf8').replace(/\r?\n$/, '');
  if (!value) {
    throw new HubClientError('secret_file_empty', `Passphrase file is empty: ${filePath}`, 2);
  }
  return value;
}

export function readPairingCodeFileChecked(filePath: string): string {
  if (!fs.existsSync(filePath)) {
    throw new HubClientError('secret_file_missing', `Pairing code file does not exist: ${filePath}`, 2);
  }
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new HubClientError('secret_file_invalid', `Pairing code file is not a regular file: ${filePath}`, 2);
  }
  if (process.platform !== 'win32') {
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw new HubClientError(
        'insecure_pairing_file_owner',
        `Pairing code file ${filePath} must be owned by the current user (uid ${process.getuid()})`,
        2,
      );
    }
    const mode = st.mode & 0o777;
    if (mode !== 0o600 && mode !== 0o400) {
      throw new HubClientError(
        'insecure_pairing_file_perms',
        `Pairing code file ${filePath} has mode 0${mode.toString(8)} (expected strict 0600 or 0400)`,
        2,
      );
    }
  }
  if (st.size > MAX_PAIRING_CODE_FILE_BYTES) {
    throw new HubClientError(
      'pairing_file_too_large',
      `Pairing code file exceeds maximum size of ${MAX_PAIRING_CODE_FILE_BYTES} bytes`,
      2,
    );
  }
  const rawBuf = fs.readFileSync(filePath);
  if (rawBuf.byteLength > MAX_PAIRING_CODE_FILE_BYTES) {
    throw new HubClientError(
      'pairing_file_too_large',
      `Pairing code file exceeds maximum size of ${MAX_PAIRING_CODE_FILE_BYTES} bytes`,
      2,
    );
  }
  const rawText = rawBuf.toString('utf8');
  const trimmed = rawText.replace(/\r?\n$/, '');
  if (!trimmed) {
    throw new HubClientError('secret_file_empty', `Pairing code file is empty: ${filePath}`, 2);
  }
  if (/[\s\r\n]/.test(trimmed) || trimmed.includes('-----BEGIN') || !PAIRING_CODE_FORMAT_RE.test(trimmed)) {
    throw new HubClientError(
      'invalid_pairing_code',
      'Pairing code file does not contain a valid T3 pairing code (expected 4-256 chars matching [A-Za-z0-9._:/=#+?-] with no whitespace or newlines)',
      2,
    );
  }
  return trimmed;
}

export interface ReservedSecretFile {
  filePath: string;
  writeAndClose(secret: string): void;
  abortAndCleanup(): void;
}

/**
 * H-24: Atomically reserves an `--out-file` with `O_CREAT | O_EXCL | O_WRONLY` (`0600`)
 * BEFORE sending a mint HTTP request, so an existing-file collision never orphans a minted token.
 */
export function reserveSecretFileExclusive(filePath: string): ReservedSecretFile {
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let fd: number;
  try {
    fd = fs.openSync(
      filePath,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
      0o600,
    );
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (code === 'EEXIST') {
      throw new HubClientError(
        'out_file_exists',
        `Refusing to overwrite existing output file: ${filePath}`,
        2,
      );
    }
    throw new HubClientError(
      'out_file_open_failed',
      `Failed to create output file ${filePath}: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }

  let closed = false;
  return {
    filePath,
    writeAndClose(secret: string): void {
      if (closed) return;
      try {
        fs.writeFileSync(fd, `${secret.trim()}\n`, { encoding: 'utf8' });
        fs.fchmodSync(fd, 0o600);
      } finally {
        closed = true;
        fs.closeSync(fd);
      }
    },
    abortAndCleanup(): void {
      if (!closed) {
        closed = true;
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
      }
      try {
        fs.unlinkSync(filePath);
      } catch {
        // ignore
      }
    },
  };
}

export function writeSecretFileAtomic(filePath: string, secret: string): void {
  const reserved = reserveSecretFileExclusive(filePath);
  try {
    reserved.writeAndClose(secret);
  } catch (err) {
    reserved.abortAndCleanup();
    throw err;
  }
}

export interface ResolveTransportOptions {
  socketPath?: string;
  url?: string;
  tokenFile?: string;
  tokenFromStdin?: string;
  allowInsecurePerms?: boolean;
  allowAutoAdminSocket?: boolean;
  timeoutMs?: number;
  env?: Record<string, string | undefined>;
}

export interface StoredCliConfig {
  url?: string;
  socketPath?: string;
  tokenFile?: string;
}

export function getDefaultCliConfigPath(
  env: Record<string, string | undefined> = process.env,
): string | null {
  const home = env['HOME']?.trim() || os.homedir();
  if (!home) return null;
  return path.join(home, '.config', 't3-hub', 'config.json');
}

export function getDefaultCliSessionTokenPath(
  env: Record<string, string | undefined> = process.env,
): string | null {
  const home = env['HOME']?.trim() || os.homedir();
  if (!home) return null;
  return path.join(home, '.config', 't3-hub', 'session.token');
}

export function getDefaultCliSessionMetaPath(
  env: Record<string, string | undefined> = process.env,
): string | null {
  const home = env['HOME']?.trim() || os.homedir();
  if (!home) return null;
  return path.join(home, '.config', 't3-hub', 'session.json');
}

export interface StoredCliSessionMeta {
  url: string;
  sessionId: string;
  idleExpiresAt: string;
  absoluteExpiresAt: string;
  elevatedUntil: string | null;
  loggedInAt: string;
}

function assertSecureCliDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform === 'win32') return;
  const st = fs.lstatSync(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new HubClientError(
      'insecure_cli_config',
      `CLI config directory ${dirPath} must be a regular directory (symlinks are forbidden)`,
      2,
    );
  }
  const euid = typeof process.geteuid === 'function' ? process.geteuid() : null;
  if (euid !== null && st.uid !== euid) {
    throw new HubClientError(
      'insecure_cli_config',
      `CLI config directory ${dirPath} must be owned by current euid (${euid})`,
      2,
    );
  }
  if ((st.mode & 0o077) !== 0) {
    fs.chmodSync(dirPath, 0o700);
  }
}

function writeFileAtomic0600(filePath: string, content: string): void {
  const dir = path.dirname(path.resolve(filePath));
  assertSecureCliDir(dir);
  // Refuse to overwrite a symlink target
  try {
    const existing = fs.lstatSync(filePath);
    if (existing.isSymbolicLink()) {
      throw new HubClientError(
        'insecure_cli_session',
        `Refusing to write to symlink: ${filePath}`,
        2,
      );
    }
  } catch (err) {
    if (err instanceof HubClientError) throw err;
  }

  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  let fd: number | null = null;
  try {
    fd = fs.openSync(
      tmpPath,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
      0o600,
    );
    fs.writeFileSync(fd, content, { encoding: 'utf8' });
    fs.fchmodSync(fd, 0o600);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, filePath);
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

export function saveCliSessionToken(
  token: string,
  meta: StoredCliSessionMeta,
  env: Record<string, string | undefined> = process.env,
): { tokenPath: string; metaPath: string } {
  const tokenPath = getDefaultCliSessionTokenPath(env);
  const metaPath = getDefaultCliSessionMetaPath(env);
  if (!tokenPath || !metaPath) {
    throw new HubClientError('no_home_dir', 'Unable to determine HOME directory for CLI session storage', 2);
  }
  writeFileAtomic0600(tokenPath, `${token.trim()}\n`);
  writeFileAtomic0600(metaPath, `${JSON.stringify(meta, null, 2)}\n`);
  return { tokenPath, metaPath };
}

export function clearCliSessionToken(
  env: Record<string, string | undefined> = process.env,
): { removedToken: boolean; removedMeta: boolean } {
  let removedToken = false;
  let removedMeta = false;
  const tokenPath = getDefaultCliSessionTokenPath(env);
  const metaPath = getDefaultCliSessionMetaPath(env);
  if (tokenPath && fs.existsSync(tokenPath)) {
    try {
      fs.unlinkSync(tokenPath);
      removedToken = true;
    } catch {
      // ignore
    }
  }
  if (metaPath && fs.existsSync(metaPath)) {
    try {
      fs.unlinkSync(metaPath);
      removedMeta = true;
    } catch {
      // ignore
    }
  }
  return { removedToken, removedMeta };
}

export function readStoredCliSessionMeta(
  env: Record<string, string | undefined> = process.env,
): StoredCliSessionMeta | null {
  const metaPath = getDefaultCliSessionMetaPath(env);
  if (!metaPath || !fs.existsSync(metaPath)) return null;
  try {
    const st = fs.lstatSync(metaPath);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const obj = parsed as Record<string, unknown>;
    if (typeof obj['url'] !== 'string' || typeof obj['sessionId'] !== 'string') return null;
    return {
      url: obj['url'].replace(/\/+$/, ''),
      sessionId: obj['sessionId'],
      idleExpiresAt: typeof obj['idleExpiresAt'] === 'string' ? obj['idleExpiresAt'] : '',
      absoluteExpiresAt:
        typeof obj['absoluteExpiresAt'] === 'string' ? obj['absoluteExpiresAt'] : '',
      elevatedUntil: typeof obj['elevatedUntil'] === 'string' ? obj['elevatedUntil'] : null,
      loggedInAt: typeof obj['loggedInAt'] === 'string' ? obj['loggedInAt'] : '',
    };
  } catch {
    return null;
  }
}

export function readStoredCliSessionToken(
  targetBaseUrl: string,
  env: Record<string, string | undefined> = process.env,
  allowInsecurePerms = false,
): string | undefined {
  const tokenPath = getDefaultCliSessionTokenPath(env);
  if (!tokenPath) return undefined;
  let st: fs.Stats;
  try {
    st = fs.lstatSync(tokenPath);
  } catch {
    return undefined;
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new HubClientError(
      'insecure_cli_session',
      `CLI session token file ${tokenPath} must be a regular file (symlinks are forbidden)`,
      2,
    );
  }
  const normalizedTarget = targetBaseUrl.replace(/\/+$/, '');
  const meta = readStoredCliSessionMeta(env);
  if (meta?.url && meta.url !== normalizedTarget) {
    // Never send a stored CLI session token meant for Hub A to Hub B
    return undefined;
  }
  return readSecretFileChecked(tokenPath, {
    allowInsecurePerms,
    label: 'CLI session token file',
  });
}

function assertSecureCliConfigPath(cfgPath: string): boolean {
  let fileStat: fs.Stats;
  try {
    fileStat = fs.lstatSync(cfgPath);
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return false;
    }
    throw new HubClientError(
      'insecure_cli_config',
      `Unable to stat CLI config ${cfgPath}: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }

  // H-25: Verify CLI config.json and its parent directory are not symlinks, owned by euid,
  // and have no group/world write bits (mode & 0o022 === 0).
  if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
    throw new HubClientError(
      'insecure_cli_config',
      `CLI config ${cfgPath} must be a regular file (symlinks are forbidden)`,
      2,
    );
  }

  if (process.platform !== 'win32') {
    const euid = typeof process.geteuid === 'function' ? process.geteuid() : null;
    if (euid !== null && fileStat.uid !== euid) {
      throw new HubClientError(
        'insecure_cli_config',
        `CLI config ${cfgPath} must be owned by current euid (${euid})`,
        2,
      );
    }
    const fileMode = fileStat.mode & 0o777;
    if ((fileMode & 0o022) !== 0) {
      throw new HubClientError(
        'insecure_cli_config',
        `CLI config ${cfgPath} has insecure permissions 0${fileMode.toString(8)} (group/world write forbidden; run chmod 600)`,
        2,
      );
    }

    const parentDir = path.dirname(cfgPath);
    let dirStat: fs.Stats;
    try {
      dirStat = fs.lstatSync(parentDir);
    } catch (err) {
      throw new HubClientError(
        'insecure_cli_config',
        `Unable to stat CLI config directory ${parentDir}: ${sanitizeErrorMessage(err)}`,
        2,
      );
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new HubClientError(
        'insecure_cli_config',
        `CLI config directory ${parentDir} must be a regular directory (symlinks are forbidden)`,
        2,
      );
    }
    if (euid !== null && dirStat.uid !== euid) {
      throw new HubClientError(
        'insecure_cli_config',
        `CLI config directory ${parentDir} must be owned by current euid (${euid})`,
        2,
      );
    }
    const dirMode = dirStat.mode & 0o777;
    if ((dirMode & 0o022) !== 0) {
      throw new HubClientError(
        'insecure_cli_config',
        `CLI config directory ${parentDir} has insecure permissions 0${dirMode.toString(8)} (group/world write forbidden; run chmod 700)`,
        2,
      );
    }
  }

  return true;
}

function readOptionalUserConfig(env: Record<string, string | undefined>): StoredCliConfig | null {
  const cfgPath = getDefaultCliConfigPath(env);
  if (!cfgPath || !assertSecureCliConfigPath(cfgPath)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as unknown;
  } catch (err) {
    throw new HubClientError(
      'invalid_cli_config',
      `Failed to parse ${cfgPath}: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HubClientError(
      'invalid_cli_config',
      `Invalid CLI config in ${cfgPath}: expected a JSON object`,
      2,
    );
  }
  const obj = parsed as Record<string, unknown>;
  // Never permit raw secrets in config.json; tokens MUST live only in a 0600 file referenced by tokenFile.
  if (
    Object.hasOwn(obj, 'token') ||
    Object.hasOwn(obj, 'bearerToken') ||
    Object.hasOwn(obj, 'secret')
  ) {
    throw new HubClientError(
      'secret_in_config_forbidden',
      `Refusing raw token field in ${cfgPath}; store secrets only in a 0600 file referenced by "tokenFile"`,
      2,
    );
  }
  const out: StoredCliConfig = {};
  if (obj['url'] !== undefined) {
    if (typeof obj['url'] !== 'string' || !obj['url'].trim()) {
      throw new HubClientError('invalid_cli_config', `Invalid "url" field in ${cfgPath}`, 2);
    }
    out.url = obj['url'].trim();
  }
  if (obj['socketPath'] !== undefined) {
    if (typeof obj['socketPath'] !== 'string' || !obj['socketPath'].trim()) {
      throw new HubClientError('invalid_cli_config', `Invalid "socketPath" field in ${cfgPath}`, 2);
    }
    out.socketPath = obj['socketPath'].trim();
  }
  if (obj['tokenFile'] !== undefined) {
    if (typeof obj['tokenFile'] !== 'string' || !obj['tokenFile'].trim()) {
      throw new HubClientError('invalid_cli_config', `Invalid "tokenFile" field in ${cfgPath}`, 2);
    }
    out.tokenFile = obj['tokenFile'].trim();
  }
  return out;
}

function hasExplicitTokenSource(
  opts: ResolveTransportOptions,
  env: Record<string, string | undefined>,
): boolean {
  return Boolean(
    opts.tokenFile?.trim() ||
      opts.tokenFromStdin !== undefined ||
      env['T3_HUB_TOKEN_FILE']?.trim() ||
      env['T3_HUB_TOKEN']?.trim(),
  );
}

export function resolveClientTransport(opts: ResolveTransportOptions = {}): {
  transport: HubClientTransport;
  timeoutMs: number;
} {
  const env = opts.env ?? process.env;
  const timeoutMs =
    opts.timeoutMs && Number.isFinite(opts.timeoutMs) && opts.timeoutMs >= 500
      ? opts.timeoutMs
      : DEFAULT_CLIENT_TIMEOUT_MS;

  // 1. Explicit Unix socket (--socket or T3_HUB_ADMIN_SOCKET)
  const explicitSocket = opts.socketPath?.trim() || env['T3_HUB_ADMIN_SOCKET']?.trim();
  if (explicitSocket) {
    return {
      transport: { kind: 'unix', socketPath: explicitSocket },
      timeoutMs,
    };
  }

  // 2. Explicit remote URL (--url or T3_HUB_URL)
  const explicitUrl = opts.url?.trim() || env['T3_HUB_URL']?.trim();
  if (explicitUrl) {
    const normalizedUrl = explicitUrl.replace(/\/+$/, '');
    let fallbackTokenFile: string | undefined;
    if (!hasExplicitTokenSource(opts, env)) {
      const userCfg = readOptionalUserConfig(env);
      const cfgUrl = userCfg?.url?.replace(/\/+$/, '');
      if (userCfg?.tokenFile && (!cfgUrl || cfgUrl === normalizedUrl)) {
        fallbackTokenFile = userCfg.tokenFile;
      }
    }
    const token = loadBearerToken(opts, env, fallbackTokenFile, normalizedUrl);
    return {
      transport: {
        kind: 'http',
        baseUrl: normalizedUrl,
        bearerToken: token,
      },
      timeoutMs,
    };
  }

  // 3. Auto-detect local admin.sock (Path 2 on LXC) — disabled in MCP unless --allow-local-admin (P2-8)
  const allowAutoAdmin = opts.allowAutoAdminSocket !== false;
  let adminSockDetected = false;
  try {
    if (fs.existsSync(DEFAULT_ADMIN_SOCKET_PATH)) {
      fs.accessSync(DEFAULT_ADMIN_SOCKET_PATH, fs.constants.R_OK | fs.constants.W_OK);
      adminSockDetected = true;
      if (allowAutoAdmin) {
        return {
          transport: { kind: 'unix', socketPath: DEFAULT_ADMIN_SOCKET_PATH },
          timeoutMs,
        };
      }
    }
  } catch {
    // not accessible by current user; fall through
  }

  // 4. Optional ~/.config/t3-hub/config.json
  const userCfg = readOptionalUserConfig(env);
  if (userCfg?.socketPath && allowAutoAdmin) {
    return {
      transport: { kind: 'unix', socketPath: userCfg.socketPath },
      timeoutMs,
    };
  }
  if (userCfg?.url) {
    const normalizedUrl = userCfg.url.replace(/\/+$/, '');
    const token = loadBearerToken(opts, env, userCfg.tokenFile, normalizedUrl);
    return {
      transport: {
        kind: 'http',
        baseUrl: normalizedUrl,
        bearerToken: token,
      },
      timeoutMs,
    };
  }

  // 5. Fallback to stored CLI passkey session URL (~/.config/t3-hub/session.json)
  const storedSessionMeta = readStoredCliSessionMeta(env);
  if (storedSessionMeta?.url) {
    const token = loadBearerToken(opts, env, undefined, storedSessionMeta.url);
    return {
      transport: {
        kind: 'http',
        baseUrl: storedSessionMeta.url,
        bearerToken: token,
      },
      timeoutMs,
    };
  }

  if (!allowAutoAdmin && (adminSockDetected || userCfg?.socketPath)) {
    throw new HubClientError(
      'mcp_local_admin_disabled',
      'Refusing to auto-select local admin.sock without --allow-local-admin. Pass --url and --token-file (or T3_HUB_URL / T3_HUB_TOKEN_FILE), or opt in explicitly with --allow-local-admin.',
      2,
    );
  }

  throw new HubClientError(
    'no_hub_target',
    'No t3-hub target configured. Use --socket /run/t3-hub/admin.sock (or T3_HUB_ADMIN_SOCKET) locally, or --url https://t3-hub.<tailnet> with --token-file / T3_HUB_TOKEN_FILE (or ~/.config/t3-hub/config.json) remotely.',
    2,
  );
}

function loadBearerToken(
  opts: ResolveTransportOptions,
  env: Record<string, string | undefined>,
  fallbackTokenFile?: string,
  targetBaseUrl?: string,
): string | undefined {
  if (opts.tokenFile) {
    return readSecretFileChecked(opts.tokenFile, {
      allowInsecurePerms: opts.allowInsecurePerms,
      label: 'Token file',
    });
  }
  if (opts.tokenFromStdin !== undefined) {
    const trimmed = opts.tokenFromStdin.trim();
    if (!trimmed) {
      throw new HubClientError('empty_token_stdin', 'No token received on stdin', 2);
    }
    return trimmed;
  }
  const envTokenFile = env['T3_HUB_TOKEN_FILE']?.trim();
  if (envTokenFile) {
    return readSecretFileChecked(envTokenFile, {
      allowInsecurePerms: opts.allowInsecurePerms,
      label: 'T3_HUB_TOKEN_FILE',
    });
  }
  const envToken = env['T3_HUB_TOKEN']?.trim();
  if (envToken) {
    return envToken;
  }
  const cfgTokenFile = fallbackTokenFile?.trim();
  if (cfgTokenFile) {
    return readSecretFileChecked(cfgTokenFile, {
      allowInsecurePerms: opts.allowInsecurePerms,
      label: 'Token file (config.json)',
    });
  }
  if (targetBaseUrl) {
    return readStoredCliSessionToken(targetBaseUrl, env, opts.allowInsecurePerms === true);
  }
  return undefined;
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  path: string;
  query?: Record<string, string | number | boolean | undefined>;
  body?: Record<string, unknown>;
  headers?: Record<string, string>;
  omitAuth?: boolean;
}

export interface SseEvent {
  id?: string;
  event?: string;
  data: string;
}

export interface SseStreamOptions {
  path: string;
  query?: Record<string, string | number | boolean | undefined>;
  signal?: AbortSignal;
  onEvent: (ev: SseEvent) => void;
}

/**
 * Layer 2 — Pure HTTP / Unix-socket Control-Plane API Client.
 * Shared by `src/cli.ts` and `src/mcp.ts`. Zero imports from `src/core/`, `src/db.ts`, or `src/ui/`.
 */
export class HubApiClient {
  public readonly transport: HubClientTransport;
  public readonly timeoutMs: number;

  constructor(transport: HubClientTransport, timeoutMs = DEFAULT_CLIENT_TIMEOUT_MS) {
    this.transport = transport;
    this.timeoutMs = timeoutMs;
  }

  public static fromOptions(opts: ResolveTransportOptions = {}): HubApiClient {
    const resolved = resolveClientTransport(opts);
    return new HubApiClient(resolved.transport, resolved.timeoutMs);
  }

  public request<T = Record<string, unknown>>(opts: ApiRequestOptions): Promise<T> {
    const method = opts.method ?? 'GET';
    const qs = new URLSearchParams();
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined) qs.set(k, String(v));
      }
    }
    const querySuffix = qs.toString() ? `?${qs.toString()}` : '';
    const reqPath = `${opts.path}${querySuffix}`;

    const bodyStr =
      opts.body !== undefined && method !== 'GET' ? JSON.stringify(opts.body) : undefined;

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': `t3-hub-cli/${HUB_VERSION}`,
      ...(opts.headers ?? {}),
    };
    if (bodyStr !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(bodyStr, 'utf8'));
    }

    if (!opts.omitAuth && this.transport.kind === 'http' && this.transport.bearerToken) {
      headers['Authorization'] = `Bearer ${this.transport.bearerToken}`;
    }

    return new Promise<T>((resolve, reject) => {
      let req: http.ClientRequest;

      const onResponse = (res: http.IncomingMessage) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let overflowed = false;

        res.on('data', (chunk: Buffer) => {
          if (overflowed) return;
          totalBytes += chunk.byteLength;
          // H-27: Cap HTTP response size at 8 MiB
          if (totalBytes > MAX_CLIENT_RESPONSE_BYTES) {
            overflowed = true;
            res.destroy();
            req.destroy();
            reject(
              new HubClientError(
                'response_too_large',
                `Hub response exceeded ${MAX_CLIENT_RESPONSE_BYTES} byte limit`,
                5,
              ),
            );
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (overflowed) return;
          const text = Buffer.concat(chunks).toString('utf8');
          const contentType = String(res.headers['content-type'] ?? '');
          let json: unknown = null;
          if (text.trim().length > 0 && !contentType.toLowerCase().startsWith('text/plain')) {
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
          }
          const status = res.statusCode ?? 0;
          if (status >= 200 && status < 300) {
            if (contentType.toLowerCase().startsWith('text/plain')) {
              resolve({ contentType, metrics: text, text } as unknown as T);
              return;
            }
            resolve((json ?? {}) as T);
            return;
          }
          const obj =
            json && typeof json === 'object' && !Array.isArray(json)
              ? (json as Record<string, unknown>)
              : {};
          const errCode =
            typeof obj['error'] === 'string' ? obj['error'] : `http_${status}`;
          const errMsg =
            typeof obj['message'] === 'string'
              ? obj['message']
              : typeof obj['reason'] === 'string'
                ? `${errCode}: ${obj['reason']}`
                : text
                  ? redactString(text.slice(0, 240))
                  : `HTTP ${status}`;
          reject(
            new HubClientError(errCode, errMsg, httpStatusToExitCode(status), status, obj),
          );
        });
      };

      if (this.transport.kind === 'unix') {
        req = http.request(
          {
            socketPath: this.transport.socketPath,
            path: reqPath,
            method,
            headers: {
              Host: 't3-hub.admin.local',
              ...headers,
            },
            timeout: this.timeoutMs,
          },
          onResponse,
        );
      } else {
        let targetUrl: URL;
        try {
          targetUrl = new URL(reqPath, `${this.transport.baseUrl}/`);
        } catch (err) {
          reject(
            new HubClientError(
              'invalid_hub_url',
              `Invalid hub URL: ${sanitizeErrorMessage(err)}`,
              2,
            ),
          );
          return;
        }
        // P2-11: Never send Authorization: Bearer over cleartext non-https:// unless host is loopback
        if (
          this.transport.bearerToken &&
          targetUrl.protocol !== 'https:' &&
          !isLoopbackHost(targetUrl.hostname)
        ) {
          reject(
            new HubClientError(
              'insecure_http_bearer_forbidden',
              `Refusing to send Authorization: Bearer over non-https:// URL (${targetUrl.origin}); use https:// (or loopback 127.0.0.1/::1/localhost for local testing)`,
              2,
            ),
          );
          return;
        }
        const transportMod = targetUrl.protocol === 'https:' ? https : http;
        req = transportMod.request(
          targetUrl,
          {
            method,
            headers,
            timeout: this.timeoutMs,
          },
          onResponse,
        );
      }

      req.on('timeout', () => {
        req.destroy(new Error(`Request timed out after ${this.timeoutMs}ms`));
      });
      req.on('error', (err) => {
        reject(
          new HubClientError(
            'transport_error',
            `Hub request failed: ${sanitizeErrorMessage(err)}`,
            5,
          ),
        );
      });

      if (bodyStr !== undefined) {
        req.write(bodyStr);
      }
      req.end();
    });
  }

  public requestText(
    opts: ApiRequestOptions & { accept?: string },
  ): Promise<{ text: string; contentType: string }> {
    const method = opts.method ?? 'GET';
    const qs = new URLSearchParams();
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined) qs.set(k, String(v));
      }
    }
    const querySuffix = qs.toString() ? `?${qs.toString()}` : '';
    const reqPath = `${opts.path}${querySuffix}`;

    const headers: Record<string, string> = {
      Accept: opts.accept ?? 'text/plain; charset=utf-8',
      'User-Agent': `t3-hub-cli/${HUB_VERSION}`,
    };
    if (this.transport.kind === 'http' && this.transport.bearerToken) {
      headers['Authorization'] = `Bearer ${this.transport.bearerToken}`;
    }

    return new Promise((resolve, reject) => {
      let req: http.ClientRequest;

      const onResponse = (res: http.IncomingMessage) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let overflowed = false;

        res.on('data', (chunk: Buffer) => {
          if (overflowed) return;
          totalBytes += chunk.byteLength;
          if (totalBytes > MAX_CLIENT_RESPONSE_BYTES) {
            overflowed = true;
            res.destroy();
            req.destroy();
            reject(
              new HubClientError(
                'response_too_large',
                `Hub response exceeded ${MAX_CLIENT_RESPONSE_BYTES} byte limit`,
                5,
              ),
            );
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (overflowed) return;
          const text = Buffer.concat(chunks).toString('utf8');
          const contentType = String(res.headers['content-type'] ?? 'text/plain; charset=utf-8');
          const status = res.statusCode ?? 0;
          if (status >= 200 && status < 300) {
            resolve({ text, contentType });
            return;
          }
          let obj: Record<string, unknown> = {};
          try {
            const parsed = JSON.parse(text) as unknown;
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              obj = parsed as Record<string, unknown>;
            }
          } catch {
            // non-JSON error body
          }
          const errCode = typeof obj['error'] === 'string' ? obj['error'] : `http_${status}`;
          const errMsg =
            typeof obj['message'] === 'string'
              ? obj['message']
              : typeof obj['reason'] === 'string'
                ? `${errCode}: ${obj['reason']}`
                : text
                  ? redactString(text.slice(0, 240))
                  : `HTTP ${status}`;
          reject(new HubClientError(errCode, errMsg, httpStatusToExitCode(status), status, obj));
        });
      };

      if (this.transport.kind === 'unix') {
        req = http.request(
          {
            socketPath: this.transport.socketPath,
            path: reqPath,
            method,
            headers: {
              Host: 't3-hub.admin.local',
              ...headers,
            },
            timeout: this.timeoutMs,
          },
          onResponse,
        );
      } else {
        let targetUrl: URL;
        try {
          targetUrl = new URL(reqPath, `${this.transport.baseUrl}/`);
        } catch (err) {
          reject(
            new HubClientError(
              'invalid_hub_url',
              `Invalid hub URL: ${sanitizeErrorMessage(err)}`,
              2,
            ),
          );
          return;
        }
        if (
          this.transport.bearerToken &&
          targetUrl.protocol !== 'https:' &&
          !isLoopbackHost(targetUrl.hostname)
        ) {
          reject(
            new HubClientError(
              'insecure_http_bearer_forbidden',
              `Refusing to send Authorization: Bearer over non-https:// URL (${targetUrl.origin}); use https:// (or loopback 127.0.0.1/::1/localhost for local testing)`,
              2,
            ),
          );
          return;
        }
        const transportMod = targetUrl.protocol === 'https:' ? https : http;
        req = transportMod.request(targetUrl, { method, headers, timeout: this.timeoutMs }, onResponse);
      }

      req.on('timeout', () => {
        req.destroy(new Error(`Request timed out after ${this.timeoutMs}ms`));
      });
      req.on('error', (err) => {
        reject(
          new HubClientError(
            'transport_error',
            `Hub request failed: ${sanitizeErrorMessage(err)}`,
            5,
          ),
        );
      });
      req.end();
    });
  }

  public streamSse(opts: SseStreamOptions): Promise<void> {
    const qs = new URLSearchParams();
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined) qs.set(k, String(v));
      }
    }
    const querySuffix = qs.toString() ? `?${qs.toString()}` : '';
    const reqPath = `${opts.path}${querySuffix}`;

    const headers: Record<string, string> = {
      Accept: 'text/event-stream',
      'Cache-Control': 'no-cache',
      'User-Agent': `t3-hub-cli/${HUB_VERSION}`,
    };
    if (this.transport.kind === 'http' && this.transport.bearerToken) {
      headers['Authorization'] = `Bearer ${this.transport.bearerToken}`;
    }

    return new Promise<void>((resolve, reject) => {
      if (opts.signal?.aborted) {
        resolve();
        return;
      }

      let settled = false;
      let req: http.ClientRequest | null = null;
      let activeRes: http.IncomingMessage | null = null;

      const finishResolve = () => {
        if (settled) return;
        settled = true;
        opts.signal?.removeEventListener('abort', onAbort);
        resolve();
      };

      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        opts.signal?.removeEventListener('abort', onAbort);
        reject(err);
      };

      const onAbort = () => {
        activeRes?.destroy();
        req?.destroy();
        finishResolve();
      };
      opts.signal?.addEventListener('abort', onAbort, { once: true });

      const onResponse = (res: http.IncomingMessage) => {
        activeRes = res;
        const status = res.statusCode ?? 0;

        if (status < 200 || status >= 300) {
          const errChunks: Buffer[] = [];
          let totalBytes = 0;
          res.on('data', (chunk: Buffer) => {
            totalBytes += chunk.byteLength;
            if (totalBytes <= 64 * 1024) errChunks.push(chunk);
          });
          res.on('end', () => {
            const text = Buffer.concat(errChunks).toString('utf8');
            let obj: Record<string, unknown> = {};
            try {
              const parsed = JSON.parse(text) as unknown;
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                obj = parsed as Record<string, unknown>;
              }
            } catch {
              // ignore non-JSON
            }
            const errCode = typeof obj['error'] === 'string' ? obj['error'] : `http_${status}`;
            const errMsg =
              typeof obj['message'] === 'string'
                ? obj['message']
                : typeof obj['reason'] === 'string'
                  ? `${errCode}: ${obj['reason']}`
                  : text
                    ? redactString(text.slice(0, 240))
                    : `HTTP ${status}`;
            finishReject(
              new HubClientError(errCode, errMsg, httpStatusToExitCode(status), status, obj),
            );
          });
          return;
        }

        // Long-lived stream: disable idle timeout once connected
        req?.setTimeout(0);
        res.setTimeout(0);

        let buffer = '';
        let currentId: string | undefined;
        let currentEvent: string | undefined;
        let dataLines: string[] = [];

        const dispatchEvent = () => {
          if (dataLines.length > 0) {
            opts.onEvent({
              id: currentId,
              event: currentEvent,
              data: dataLines.join('\n'),
            });
          }
          currentId = undefined;
          currentEvent = undefined;
          dataLines = [];
        };

        const processLine = (rawLine: string) => {
          const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
          if (line === '') {
            dispatchEvent();
            return;
          }
          if (line.startsWith(':')) {
            return; // SSE comment / keepalive
          }
          const colonIdx = line.indexOf(':');
          const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
          let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
          if (value.startsWith(' ')) value = value.slice(1);

          if (field === 'id') currentId = value;
          else if (field === 'event') currentEvent = value;
          else if (field === 'data') dataLines.push(value);
        };

        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          if (settled) return;
          buffer += chunk;
          let nlIdx = buffer.indexOf('\n');
          while (nlIdx !== -1) {
            const line = buffer.slice(0, nlIdx);
            buffer = buffer.slice(nlIdx + 1);
            processLine(line);
            nlIdx = buffer.indexOf('\n');
          }
        });

        res.on('end', () => {
          if (buffer.length > 0) {
            processLine(buffer);
            buffer = '';
          }
          dispatchEvent();
          finishResolve();
        });
        res.on('close', () => finishResolve());
        res.on('error', (err) => {
          if (opts.signal?.aborted) {
            finishResolve();
            return;
          }
          finishReject(
            new HubClientError(
              'transport_error',
              `SSE stream error: ${sanitizeErrorMessage(err)}`,
              5,
            ),
          );
        });
      };

      if (this.transport.kind === 'unix') {
        req = http.request(
          {
            socketPath: this.transport.socketPath,
            path: reqPath,
            method: 'GET',
            headers: {
              Host: 't3-hub.admin.local',
              ...headers,
            },
          },
          onResponse,
        );
      } else {
        let targetUrl: URL;
        try {
          targetUrl = new URL(reqPath, `${this.transport.baseUrl}/`);
        } catch (err) {
          finishReject(
            new HubClientError(
              'invalid_hub_url',
              `Invalid hub URL: ${sanitizeErrorMessage(err)}`,
              2,
            ),
          );
          return;
        }
        if (
          this.transport.bearerToken &&
          targetUrl.protocol !== 'https:' &&
          !isLoopbackHost(targetUrl.hostname)
        ) {
          finishReject(
            new HubClientError(
              'insecure_http_bearer_forbidden',
              `Refusing to send Authorization: Bearer over non-https:// URL (${targetUrl.origin}); use https:// (or loopback 127.0.0.1/::1/localhost for local testing)`,
              2,
            ),
          );
          return;
        }
        const transportMod = targetUrl.protocol === 'https:' ? https : http;
        req = transportMod.request(targetUrl, { method: 'GET', headers }, onResponse);
      }

      req.on('error', (err) => {
        if (opts.signal?.aborted) {
          finishResolve();
          return;
        }
        finishReject(
          new HubClientError(
            'transport_error',
            `Hub SSE connection failed: ${sanitizeErrorMessage(err)}`,
            5,
          ),
        );
      });
      req.end();
    });
  }

  /**
   * Invokes any canonical OperationDescriptor over HTTP/Unix-socket using its declarative HTTP binding.
   */
  public invokeOperation<T = Record<string, unknown>>(
    descriptor: OperationDescriptor,
    input: Record<string, unknown> = {},
  ): Promise<T> {
    const pathParamSet = new Set(descriptor.http.pathParams ?? []);
    const queryParamSet = new Set(descriptor.http.queryParams ?? []);

    let resolvedPath = descriptor.http.path;
    for (const p of pathParamSet) {
      const val = input[p];
      if (val === undefined || val === null || String(val).trim() === '') {
        throw new HubClientError('missing_path_param', `Missing required parameter "${p}"`, 2);
      }
      resolvedPath = resolvedPath.replace(`:${p}`, encodeURIComponent(String(val)));
    }

    const query: Record<string, string | number | boolean | undefined> = {};
    for (const q of queryParamSet) {
      const val = input[q];
      if (val !== undefined && val !== null) {
        query[q] =
          typeof val === 'boolean' || typeof val === 'number' ? val : String(val);
      }
    }

    if (descriptor.http.method === 'GET') {
      return this.request<T>({
        method: 'GET',
        path: resolvedPath,
        query,
      });
    }

    const body: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input)) {
      if (pathParamSet.has(k) || queryParamSet.has(k)) continue;
      if (v !== undefined) body[k] = v;
    }

    return this.request<T>({
      method: descriptor.http.method,
      path: resolvedPath,
      query,
      body,
    });
  }
}
