import fs from 'node:fs';
import path from 'node:path';
import { assertValidCidrList } from './auth/url-guard.ts';

export interface HubConfig {
  socketPath: string;
  adminSocketPath?: string | null;
  dbPath: string;
  masterKey: Buffer;
  tailnetDomain: string;
  rpId: string;
  origin: string;
  ownerLogin: string;
  adminCapability: string | null;
  tailscaleSockPath: string;
  allowedT3Versions: readonly string[];
  bootstrapToken: string | null;
  sessionTtlSeconds: number;
  sessionAbsoluteTtlSeconds?: number;
  sessionIdleTtlSeconds?: number;
  stepUpTtlSeconds?: number;
  sessionBindNode?: boolean;
  authRateLimitPerMin?: number;
  authFailLimitPerMin?: number;
  maxAuthRateLimitBuckets?: number;
  maxAgentAuthFailBuckets?: number;
  cliLoginTtlSeconds?: number;
  auditWebhookUrl: string | null;
  allowLoopbackForTests: boolean;
  serveUi?: boolean;
  allowedPublicHosts?: readonly string[];
  allowedLanCidrs?: readonly string[];
  denyCidrs?: readonly string[];
  healthchecksLivenessUrl?: string | null;
  healthchecksDriftUrl?: string | null;
  reconcileIntervalMs?: number;
  fastPollIntervalMs?: number;
  livenessPingIntervalMs?: number;
  cycleDeadlineMs?: number;
  agentRateLimitReadPerMin?: number;
  agentRateLimitWritePerMin?: number;
  agentAuthFailLimitPerMin?: number;
  maxEndpointsPerEnv?: number;
  probeCooldownMs?: number;
  canaryCooldownMs?: number;
  probeStaleTtlMs?: number;
  routeVerifyTtlMs?: number;
  minReconcileSpacingMs?: number;
}

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
export const DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
export const MAX_SESSION_ABSOLUTE_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const DEFAULT_SESSION_IDLE_TTL_SECONDS = 24 * 60 * 60; // 24 hours
export const DEFAULT_STEP_UP_TTL_SECONDS = 10 * 60; // 10 minutes
export const MAX_STEP_UP_TTL_SECONDS = 60 * 60; // 1 hour
export const DEFAULT_CLI_LOGIN_TTL_SECONDS = 5 * 60; // 5 minutes

export function parseMasterKeyMaterial(raw: Buffer | string): Buffer {
  if (Buffer.isBuffer(raw)) {
    if (raw.length === 32) return Buffer.from(raw);
    const asText = raw.toString('utf8').trim();
    return parseMasterKeyMaterial(asText);
  }
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  // Try base64 / base64url decoding to 32 bytes
  if (/^[A-Za-z0-9+/_-]+=*$/.test(trimmed)) {
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = Buffer.from(normalized, 'base64');
    if (decoded.length === 32) {
      return decoded;
    }
  }
  throw new Error(
    'Master key must be exactly 32 raw bytes, 64 hex characters, or 32-byte base64/base64url',
  );
}

function readOptionalSecretFile(filePath: string): string | null {
  if (!fs.existsSync(filePath)) return null;
  const content = fs.readFileSync(filePath, 'utf8').trim();
  return content.length > 0 ? content : null;
}

function isPathUnderDirectory(filePath: string, dirPath: string): boolean {
  const resolvedDir = path.resolve(dirPath);
  const resolvedFile = path.resolve(filePath);
  return resolvedFile === resolvedDir || resolvedFile.startsWith(`${resolvedDir}${path.sep}`);
}

function assertSecureMasterKeyFile(filePath: string, credsDir: string | undefined): void {
  // H-29: Reject T3_HUB_MASTER_KEY_FILE with group/world permissions or wrong owner
  // unless located under systemd's $CREDENTIALS_DIRECTORY.
  if (credsDir && isPathUnderDirectory(filePath, credsDir)) {
    return;
  }
  if (process.platform === 'win32') return;
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`insecure_master_key_file: ${filePath} must be a regular file (not a symlink)`);
  }
  const mode = st.mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `insecure_master_key_file: ${filePath} has overly permissive mode 0${mode.toString(8)} (must have no group/world permissions, e.g. 0600 or 0400)`,
    );
  }
  if (typeof process.geteuid === 'function' && st.uid !== process.geteuid()) {
    throw new Error(
      `insecure_master_key_file: ${filePath} must be owned by current euid (${process.geteuid()})`,
    );
  }
}

function loadMasterKey(env: Record<string, string | undefined>, allowLoopbackForTests: boolean): Buffer {
  const credsDir = env['CREDENTIALS_DIRECTORY'];
  if (credsDir) {
    const credPath = path.join(credsDir, 'master.key');
    if (fs.existsSync(credPath)) {
      return parseMasterKeyMaterial(fs.readFileSync(credPath));
    }
  }

  const keyFile = env['T3_HUB_MASTER_KEY_FILE'];
  if (keyFile) {
    if (!fs.existsSync(keyFile)) {
      throw new Error(`T3_HUB_MASTER_KEY_FILE does not exist: ${keyFile}`);
    }
    assertSecureMasterKeyFile(keyFile, credsDir);
    return parseMasterKeyMaterial(fs.readFileSync(keyFile));
  }

  const testKey = env['T3_HUB_TEST_MASTER_KEY'];
  if (testKey) {
    if (!allowLoopbackForTests) {
      throw new Error(
        'T3_HUB_TEST_MASTER_KEY is forbidden unless T3_HUB_ALLOW_LOOPBACK_FOR_TESTS=true; use CREDENTIALS_DIRECTORY or T3_HUB_MASTER_KEY_FILE',
      );
    }
    return parseMasterKeyMaterial(testKey);
  }

  throw new Error(
    'Missing master key: set CREDENTIALS_DIRECTORY/master.key or T3_HUB_MASTER_KEY_FILE',
  );
}

function loadBootstrapToken(env: Record<string, string | undefined>): string | null {
  const credsDir = env['CREDENTIALS_DIRECTORY'];
  if (credsDir) {
    const credVal = readOptionalSecretFile(path.join(credsDir, 'bootstrap.token'));
    if (credVal) return credVal;
  }
  const tokenFile = env['T3_HUB_BOOTSTRAP_TOKEN_FILE'];
  if (tokenFile) {
    const fileVal = readOptionalSecretFile(tokenFile);
    if (fileVal) return fileVal;
  }
  const direct = env['T3_HUB_BOOTSTRAP_TOKEN']?.trim();
  return direct && direct.length > 0 ? direct : null;
}

function normalizeTailnetDomain(raw: string | undefined): string {
  const val = (raw ?? '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!val || !DOMAIN_RE.test(val)) {
    throw new Error(
      'Invalid or missing T3_HUB_TAILNET_DOMAIN (expected a valid DNS suffix like example.ts.net)',
    );
  }
  return val;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): HubConfig {
  const allowLoopbackForTests = env['T3_HUB_ALLOW_LOOPBACK_FOR_TESTS'] === 'true';
  const tailnetDomain = normalizeTailnetDomain(env['T3_HUB_TAILNET_DOMAIN']);

  const rpId = (env['T3_HUB_RP_ID']?.trim().toLowerCase() || `t3-hub.${tailnetDomain}`);
  const origin = (env['T3_HUB_ORIGIN']?.trim() || `https://${rpId}`).replace(/\/+$/, '');
  const originUrl = new URL(origin);
  if (!allowLoopbackForTests && originUrl.protocol !== 'https:') {
    throw new Error(`T3_HUB_ORIGIN must use https:// in production (got ${origin})`);
  }

  const ownerLogin = (env['T3_HUB_OWNER_LOGIN'] ?? '').trim().toLowerCase();
  if (!ownerLogin) {
    throw new Error('Missing required T3_HUB_OWNER_LOGIN');
  }

  const adminCapRaw = env['T3_HUB_ADMIN_CAPABILITY'];
  const adminCapability =
    adminCapRaw === ''
      ? null
      : (adminCapRaw?.trim() || `${rpId}/cap/admin`);

  const allowedVersionsRaw = env['T3_HUB_ALLOWED_T3_VERSIONS'] ?? '0.1.15,0.1.16,0.1.17';
  const allowedT3Versions = allowedVersionsRaw
    .split(',')
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  if (allowedT3Versions.length === 0) {
    throw new Error('T3_HUB_ALLOWED_T3_VERSIONS must contain at least one version');
  }

  const parseCsvList = (raw: string | undefined): string[] =>
    (raw ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

  const serveUiRaw = env['T3_HUB_SERVE_UI']?.trim().toLowerCase();
  const serveUi = serveUiRaw === undefined || serveUiRaw === ''
    ? true
    : serveUiRaw !== '0' && serveUiRaw !== 'false';
  const allowedPublicHosts = parseCsvList(env['T3_HUB_ALLOWED_PUBLIC_HOSTS']);
  const allowedLanCidrs = parseCsvList(env['T3_HUB_ALLOWED_LAN_CIDRS']);
  const denyCidrs = parseCsvList(env['T3_HUB_DENY_CIDRS']);

  // P2-1: Fail closed at startup on any malformed CIDR in allow/deny lists
  assertValidCidrList(allowedLanCidrs, 'T3_HUB_ALLOWED_LAN_CIDRS');
  assertValidCidrList(denyCidrs, 'T3_HUB_DENY_CIDRS');

  const absTtlRaw =
    env['T3_HUB_SESSION_ABSOLUTE_TTL_SECONDS'] ?? env['T3_HUB_SESSION_TTL_SECONDS'];
  let sessionAbsoluteTtlSeconds = DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS;
  if (absTtlRaw !== undefined && absTtlRaw.trim() !== '') {
    const parsed = Number.parseInt(absTtlRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 30 || parsed > MAX_SESSION_ABSOLUTE_TTL_SECONDS) {
      throw new Error(
        `T3_HUB_SESSION_ABSOLUTE_TTL_SECONDS (or T3_HUB_SESSION_TTL_SECONDS) must be between 30 and ${MAX_SESSION_ABSOLUTE_TTL_SECONDS}`,
      );
    }
    sessionAbsoluteTtlSeconds = parsed;
  }
  const sessionTtlSeconds = sessionAbsoluteTtlSeconds;

  const idleTtlRaw = env['T3_HUB_SESSION_IDLE_TTL_SECONDS'];
  let sessionIdleTtlSeconds = Math.min(
    DEFAULT_SESSION_IDLE_TTL_SECONDS,
    sessionAbsoluteTtlSeconds,
  );
  if (idleTtlRaw !== undefined && idleTtlRaw.trim() !== '') {
    const parsed = Number.parseInt(idleTtlRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 30 || parsed > sessionAbsoluteTtlSeconds) {
      throw new Error(
        `T3_HUB_SESSION_IDLE_TTL_SECONDS must be between 30 and ${sessionAbsoluteTtlSeconds}`,
      );
    }
    sessionIdleTtlSeconds = parsed;
  }

  const stepUpTtlRaw = env['T3_HUB_STEP_UP_TTL_SECONDS'];
  let stepUpTtlSeconds = Math.min(DEFAULT_STEP_UP_TTL_SECONDS, sessionAbsoluteTtlSeconds);
  if (stepUpTtlRaw !== undefined && stepUpTtlRaw.trim() !== '') {
    const parsed = Number.parseInt(stepUpTtlRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 30 || parsed > MAX_STEP_UP_TTL_SECONDS) {
      throw new Error(
        `T3_HUB_STEP_UP_TTL_SECONDS must be between 30 and ${MAX_STEP_UP_TTL_SECONDS}`,
      );
    }
    stepUpTtlSeconds = Math.min(parsed, sessionAbsoluteTtlSeconds);
  }

  const bindNodeRaw = env['T3_HUB_SESSION_BIND_NODE']?.trim().toLowerCase();
  const sessionBindNode =
    bindNodeRaw === undefined || bindNodeRaw === ''
      ? true
      : bindNodeRaw !== '0' && bindNodeRaw !== 'false';

  const cliLoginTtlRaw = env['T3_HUB_CLI_LOGIN_TTL_SECONDS'];
  let cliLoginTtlSeconds = DEFAULT_CLI_LOGIN_TTL_SECONDS;
  if (cliLoginTtlRaw !== undefined && cliLoginTtlRaw.trim() !== '') {
    const parsed = Number.parseInt(cliLoginTtlRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 30 || parsed > 900) {
      throw new Error('T3_HUB_CLI_LOGIN_TTL_SECONDS must be between 30 and 900');
    }
    cliLoginTtlSeconds = parsed;
  }

  const auditWebhookUrl = env['T3_HUB_AUDIT_WEBHOOK_URL']?.trim() || null;
  if (auditWebhookUrl) {
    const u = new URL(auditWebhookUrl);
    if (!allowLoopbackForTests && u.protocol !== 'https:') {
      throw new Error('T3_HUB_AUDIT_WEBHOOK_URL must use https://');
    }
  }

  const healthchecksLivenessUrl = env['T3_HUB_HEALTHCHECKS_LIVENESS_URL']?.trim() || null;
  if (healthchecksLivenessUrl) {
    const u = new URL(healthchecksLivenessUrl);
    if (!allowLoopbackForTests && u.protocol !== 'https:') {
      throw new Error('T3_HUB_HEALTHCHECKS_LIVENESS_URL must use https://');
    }
  }

  const healthchecksDriftUrl = env['T3_HUB_HEALTHCHECKS_DRIFT_URL']?.trim() || null;
  if (healthchecksDriftUrl) {
    const u = new URL(healthchecksDriftUrl);
    if (!allowLoopbackForTests && u.protocol !== 'https:') {
      throw new Error('T3_HUB_HEALTHCHECKS_DRIFT_URL must use https://');
    }
  }

  const parsePositiveMs = (raw: string | undefined, fallback: number, name: string): number => {
    if (!raw || !raw.trim()) return fallback;
    const parsed = Number.parseInt(raw, 10);
    if (!Number.isFinite(parsed) || parsed < 100) {
      throw new Error(`${name} must be an integer >= 100`);
    }
    return parsed;
  };

  const reconcileIntervalMs = parsePositiveMs(
    env['T3_HUB_RECONCILE_INTERVAL_MS'],
    60_000,
    'T3_HUB_RECONCILE_INTERVAL_MS',
  );
  const fastPollIntervalMs = parsePositiveMs(
    env['T3_HUB_FAST_POLL_INTERVAL_MS'],
    15_000,
    'T3_HUB_FAST_POLL_INTERVAL_MS',
  );
  const livenessPingIntervalMs = parsePositiveMs(
    env['T3_HUB_LIVENESS_PING_INTERVAL_MS'],
    300_000,
    'T3_HUB_LIVENESS_PING_INTERVAL_MS',
  );

  const masterKey = loadMasterKey(env, allowLoopbackForTests);

  const adminSockRaw = env['T3_HUB_ADMIN_SOCKET_PATH'];
  const adminSocketPath =
    adminSockRaw === undefined
      ? '/run/t3-hub/admin.sock'
      : adminSockRaw.trim() === ''
        ? null
        : adminSockRaw.trim();

  const parsePositiveInt = (raw: string | undefined, fallback: number, name: string): number => {
    if (!raw || !raw.trim()) return fallback;
    const parsed = Number.parseInt(raw, 10);
    if (!Number.isFinite(parsed) || parsed < 1) {
      throw new Error(`${name} must be an integer >= 1`);
    }
    return parsed;
  };

  const agentRateLimitReadPerMin = parsePositiveInt(
    env['T3_HUB_AGENT_RATE_LIMIT_READ_PER_MIN'],
    120,
    'T3_HUB_AGENT_RATE_LIMIT_READ_PER_MIN',
  );
  const agentRateLimitWritePerMin = parsePositiveInt(
    env['T3_HUB_AGENT_RATE_LIMIT_WRITE_PER_MIN'],
    30,
    'T3_HUB_AGENT_RATE_LIMIT_WRITE_PER_MIN',
  );
  const agentAuthFailLimitPerMin = parsePositiveInt(
    env['T3_HUB_AGENT_AUTH_FAIL_LIMIT_PER_MIN'],
    20,
    'T3_HUB_AGENT_AUTH_FAIL_LIMIT_PER_MIN',
  );
  const authRateLimitPerMin = parsePositiveInt(
    env['T3_HUB_AUTH_RATE_LIMIT_PER_MIN'],
    20,
    'T3_HUB_AUTH_RATE_LIMIT_PER_MIN',
  );
  const authFailLimitPerMin = parsePositiveInt(
    env['T3_HUB_AUTH_FAIL_LIMIT_PER_MIN'],
    10,
    'T3_HUB_AUTH_FAIL_LIMIT_PER_MIN',
  );
  const maxEndpointsPerEnv = parsePositiveInt(
    env['T3_HUB_MAX_ENDPOINTS_PER_ENV'],
    8,
    'T3_HUB_MAX_ENDPOINTS_PER_ENV',
  );
  const probeCooldownRaw = env['T3_HUB_PROBE_COOLDOWN_MS'];
  let probeCooldownMs = 10_000;
  if (probeCooldownRaw !== undefined && probeCooldownRaw.trim() !== '') {
    const parsed = Number.parseInt(probeCooldownRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new Error('T3_HUB_PROBE_COOLDOWN_MS must be an integer >= 0');
    }
    probeCooldownMs = parsed;
  }

  const canaryCooldownRaw = env['T3_HUB_CANARY_COOLDOWN_MS'];
  let canaryCooldownMs = 15_000;
  if (canaryCooldownRaw !== undefined && canaryCooldownRaw.trim() !== '') {
    const parsed = Number.parseInt(canaryCooldownRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new Error('T3_HUB_CANARY_COOLDOWN_MS must be an integer >= 0');
    }
    canaryCooldownMs = parsed;
  }

  const probeStaleTtlMs = parsePositiveMs(
    env['T3_HUB_PROBE_STALE_TTL_MS'],
    600_000,
    'T3_HUB_PROBE_STALE_TTL_MS',
  );

  const routeVerifyTtlMs = parsePositiveMs(
    env['T3_HUB_ROUTE_VERIFY_TTL_MS'],
    24 * 60 * 60 * 1000,
    'T3_HUB_ROUTE_VERIFY_TTL_MS',
  );

  const minReconcileSpacingRaw = env['T3_HUB_MIN_RECONCILE_SPACING_MS'];
  let minReconcileSpacingMs = 5_000;
  if (minReconcileSpacingRaw !== undefined && minReconcileSpacingRaw.trim() !== '') {
    const parsed = Number.parseInt(minReconcileSpacingRaw, 10);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new Error('T3_HUB_MIN_RECONCILE_SPACING_MS must be an integer >= 0');
    }
    minReconcileSpacingMs = parsed;
  }

  return {
    socketPath: env['T3_HUB_SOCKET_PATH']?.trim() || '/run/t3-hub/hub.sock',
    adminSocketPath,
    dbPath: env['T3_HUB_DB_PATH']?.trim() || '/var/lib/t3-hub/hub.db',
    masterKey,
    tailnetDomain,
    rpId,
    origin,
    ownerLogin,
    adminCapability,
    tailscaleSockPath: env['T3_HUB_TAILSCALE_SOCK']?.trim() || '/var/run/tailscale/tailscaled.sock',
    allowedT3Versions,
    bootstrapToken: loadBootstrapToken(env),
    sessionTtlSeconds,
    sessionAbsoluteTtlSeconds,
    sessionIdleTtlSeconds,
    stepUpTtlSeconds,
    sessionBindNode,
    authRateLimitPerMin,
    authFailLimitPerMin,
    cliLoginTtlSeconds,
    auditWebhookUrl,
    allowLoopbackForTests,
    serveUi,
    allowedPublicHosts,
    allowedLanCidrs,
    denyCidrs,
    healthchecksLivenessUrl,
    healthchecksDriftUrl,
    reconcileIntervalMs,
    fastPollIntervalMs,
    livenessPingIntervalMs,
    agentRateLimitReadPerMin,
    agentRateLimitWritePerMin,
    agentAuthFailLimitPerMin,
    maxEndpointsPerEnv,
    probeCooldownMs,
    canaryCooldownMs,
    probeStaleTtlMs,
    routeVerifyTtlMs,
    minReconcileSpacingMs,
  };
}
