import crypto from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransportFuture,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { AuditLogger } from '../audit.ts';
import {
  DEFAULT_CLI_LOGIN_TTL_SECONDS,
  DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS,
  DEFAULT_SESSION_IDLE_TTL_SECONDS,
  DEFAULT_STEP_UP_TTL_SECONDS,
  MAX_SESSION_ABSOLUTE_TTL_SECONDS,
  type HubConfig,
} from '../config.ts';
import { randomTokenBase64Url, sha256Hex, timingSafeEqualStrings } from '../crypto.ts';
import type {
  HubDatabase,
  SessionKind,
  WebAuthnCredentialRecord,
  WebAuthnSessionRecord,
} from '../db.ts';
import { RedactedError, sanitizeErrorMessage } from '../redact.ts';
import { canonicalizePeerIp } from './whois.ts';

export const SESSION_COOKIE_NAME = '__Host-t3hub_session';
export const CLI_SESSION_TOKEN_PREFIX = 't3s_';
export const CSRF_HEADER_NAME = 'x-t3-hub-csrf';
export const CLI_CEREMONY_HEADER_NAME = 'x-t3-hub-cli';
const CHALLENGE_TTL_MS = 2 * 60 * 1000;
export const MAX_PENDING_CHALLENGES = 100; // H-28: Cap pending WebAuthn challenges

const CSRF_HKDF_SALT = Buffer.from('t3-hub:hkdf-sha256:session-csrf:v1', 'utf8');
const CSRF_HKDF_INFO = Buffer.from('t3-hub:v1:session:csrf-hmac', 'utf8');
const CLI_USER_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export const STRICT_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

export interface CsrfCheckResult {
  ok: boolean;
  reason?: string;
}

export interface SessionValidationResult {
  session: WebAuthnSessionRecord | null;
  reason?:
    | 'missing'
    | 'invalid_format'
    | 'not_found'
    | 'revoked'
    | 'owner_mismatch'
    | 'kind_mismatch'
    | 'node_binding_mismatch'
    | 'idle_expired'
    | 'absolute_expired';
}

export interface SanitizedSessionDto {
  id: string;
  sessionKind: SessionKind;
  credentialId: string;
  credentialLabel: string | null;
  nodeName: string | null;
  lastIp: string | null;
  userAgent: string | null;
  createdAt: string;
  lastSeenAt: string;
  idleExpiresAt: string;
  absoluteExpiresAt: string;
  elevatedUntil: string | null;
  isElevated: boolean;
  isCurrent: boolean;
}

export interface SanitizedPasskeyDto {
  id: string;
  label: string;
  transports: string[];
  createdAt: string;
  lastUsedAt: string | null;
}

export interface SessionContextMeta {
  nodeStableId?: string | null;
  nodeName?: string | null;
  userAgent?: string | null;
  peerIp?: string | null;
}

export interface CookieEntry {
  name: string;
  value: string;
}

/**
 * P2-4: Single canonical Cookie header parser shared across session extraction,
 * presence detection (`hasSessionCookie`), mixed Cookie+Bearer rejection,
 * CLI ceremony cookie rejection, and duplicate-cookie checks (zero parser differential).
 */
export function parseCookieEntries(
  cookieHeader: string | string[] | undefined,
): CookieEntry[] {
  if (!cookieHeader) return [];
  const combined = Array.isArray(cookieHeader) ? cookieHeader.join('; ') : cookieHeader;
  const out: CookieEntry[] = [];
  for (const part of combined.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = part.slice(0, eqIdx).trim();
    const value = part.slice(eqIdx + 1).trim();
    if (name) {
      out.push({ name, value });
    }
  }
  return out;
}

export function parseCookies(
  cookieHeader: string | string[] | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const entry of parseCookieEntries(cookieHeader)) {
    out[entry.name] = entry.value;
  }
  return out;
}

export function hasSessionCookie(cookieHeader: string | string[] | undefined): boolean {
  return parseCookieEntries(cookieHeader).some((e) => e.name === SESSION_COOKIE_NAME);
}

export function hasDuplicateSessionCookie(cookieHeader: string | string[] | undefined): boolean {
  let count = 0;
  for (const entry of parseCookieEntries(cookieHeader)) {
    if (entry.name === SESSION_COOKIE_NAME) {
      count += 1;
      if (count > 1) return true;
    }
  }
  return false;
}

export function sanitizeUserAgent(raw: string | string[] | undefined): string | null {
  const combined = Array.isArray(raw) ? raw[0] : raw;
  if (!combined) return null;
  const cleaned = combined.replace(/[\r\n\t]+/g, ' ').replace(/[^\x20-\x7e]/g, '').trim();
  return cleaned ? cleaned.slice(0, 160) : null;
}

/**
 * Formats Set-Cookie for __Host-t3hub_session.
 * RFC 6265bis strictly requires Path=/, Secure, and no Domain for __Host- cookies.
 */
export function buildSessionSetCookie(rawToken: string, maxAgeSeconds: number): string {
  const ttl = Math.max(0, Math.min(Math.floor(maxAgeSeconds), MAX_SESSION_ABSOLUTE_TTL_SECONDS));
  return `${SESSION_COOKIE_NAME}=${rawToken}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ttl}`;
}

export function buildClearSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

/**
 * Verifies Fetch Metadata (`Origin` + `Sec-Fetch-Site`) and CSRF header.
 * - When `expectedCsrfToken` is provided (authenticated cookie session), `X-T3-Hub-CSRF` MUST
 *   match the per-session cryptographic CSRF token via timing-safe comparison.
 * - When `expectedCsrfToken` is omitted (pre-login WebAuthn ceremonies), `X-T3-Hub-CSRF` MUST be `"1"`.
 */
export function verifyCsrfAndOrigin(
  req: Pick<IncomingMessage, 'headers'>,
  expectedOrigin: string,
  expectedCsrfToken?: string | null,
): CsrfCheckResult {
  const originHeader = req.headers['origin'];
  if (typeof originHeader !== 'string' || originHeader !== expectedOrigin) {
    return { ok: false, reason: 'invalid_origin' };
  }

  const fetchSite = req.headers['sec-fetch-site'];
  if (typeof fetchSite !== 'string' || fetchSite !== 'same-origin') {
    return { ok: false, reason: 'invalid_sec_fetch_site' };
  }

  const csrfHeader = req.headers[CSRF_HEADER_NAME];
  if (typeof csrfHeader !== 'string' || csrfHeader.length === 0) {
    return { ok: false, reason: 'missing_csrf_header' };
  }

  if (expectedCsrfToken) {
    if (!timingSafeEqualStrings(csrfHeader, expectedCsrfToken)) {
      return { ok: false, reason: 'invalid_csrf_token' };
    }
    return { ok: true };
  }

  if (csrfHeader !== '1') {
    return { ok: false, reason: 'missing_csrf_header' };
  }

  return { ok: true };
}

export interface WebAuthnSessionResult {
  session: WebAuthnSessionRecord;
  rawToken: string;
  csrfToken: string;
  setCookie: string;
  rotatedPreviousSession: boolean;
}

export type WebAuthnServiceConfig = Pick<
  HubConfig,
  | 'rpId'
  | 'origin'
  | 'ownerLogin'
  | 'bootstrapToken'
  | 'sessionTtlSeconds'
  | 'masterKey'
> &
  Partial<
    Pick<
      HubConfig,
      | 'sessionAbsoluteTtlSeconds'
      | 'sessionIdleTtlSeconds'
      | 'stepUpTtlSeconds'
      | 'sessionBindNode'
      | 'authRateLimitPerMin'
      | 'authFailLimitPerMin'
      | 'cliLoginTtlSeconds'
    >
  >;

const MAX_PENDING_UNAUTH_CHALLENGES_PER_IP = 10;

export class WebAuthnService {
  private readonly db: HubDatabase;
  private readonly config: WebAuthnServiceConfig;
  private readonly csrfKey: Buffer;
  private readonly nowFn: () => number;
  private readonly audit?: AuditLogger;
  private readonly unauthChallengesByIp = new Map<string, Array<{ id: string; expiresAtMs: number }>>();
  private unauthChallengeTrackCounter = 0;

  public readonly absoluteTtlSeconds: number;
  public readonly idleTtlSeconds: number;
  public readonly stepUpTtlSeconds: number;
  public readonly sessionBindNode: boolean;
  public readonly authRateLimitPerMin: number;
  public readonly authFailLimitPerMin: number;
  public readonly cliLoginTtlSeconds: number;

  constructor(
    db: HubDatabase,
    config: WebAuthnServiceConfig,
    nowFn: () => number = () => Date.now(),
    audit?: AuditLogger,
  ) {
    this.db = db;
    this.config = config;
    this.nowFn = nowFn;
    this.audit = audit;

    const absRaw =
      config.sessionAbsoluteTtlSeconds ??
      config.sessionTtlSeconds ??
      DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS;
    this.absoluteTtlSeconds = Math.max(30, Math.min(Math.floor(absRaw), MAX_SESSION_ABSOLUTE_TTL_SECONDS));

    const idleRaw = config.sessionIdleTtlSeconds ?? DEFAULT_SESSION_IDLE_TTL_SECONDS;
    this.idleTtlSeconds = Math.max(30, Math.min(Math.floor(idleRaw), this.absoluteTtlSeconds));

    const stepUpRaw = config.stepUpTtlSeconds ?? DEFAULT_STEP_UP_TTL_SECONDS;
    this.stepUpTtlSeconds = Math.max(30, Math.min(Math.floor(stepUpRaw), this.absoluteTtlSeconds));

    this.sessionBindNode = config.sessionBindNode !== false;
    this.authRateLimitPerMin = config.authRateLimitPerMin ?? 20;
    this.authFailLimitPerMin = config.authFailLimitPerMin ?? 10;
    this.cliLoginTtlSeconds = config.cliLoginTtlSeconds ?? DEFAULT_CLI_LOGIN_TTL_SECONDS;

    // P2-6: Fail closed — never fall back to deterministic SHA256(rpId:origin) for CSRF HMAC key
    if (!config.masterKey || !Buffer.isBuffer(config.masterKey) || config.masterKey.length !== 32) {
      throw new Error('WebAuthnService requires a 32-byte masterKey');
    }
    this.csrfKey = Buffer.from(
      crypto.hkdfSync('sha256', config.masterKey, CSRF_HKDF_SALT, CSRF_HKDF_INFO, 32),
    );
  }

  public nowMs(): number {
    return this.nowFn();
  }

  private canonicalIpKey(peerIp: string): string {
    return canonicalizePeerIp(peerIp) ?? peerIp.trim().toLowerCase();
  }

  private trackPerIpUnauthChallenge(peerIp: string | undefined, challengeId: string): void {
    if (!peerIp) return;
    const nowMs = this.nowFn();
    const ipKey = this.canonicalIpKey(peerIp);
    const existing = this.unauthChallengesByIp.get(ipKey);
    const activeEntries = existing ? existing.filter((e) => e.expiresAtMs > nowMs) : [];
    activeEntries.push({ id: challengeId, expiresAtMs: nowMs + CHALLENGE_TTL_MS });
    while (activeEntries.length > MAX_PENDING_UNAUTH_CHALLENGES_PER_IP) {
      const oldest = activeEntries.shift();
      if (oldest) {
        this.db.deleteWebAuthnChallengeById(oldest.id);
      }
    }
    // Refresh LRU order
    this.unauthChallengesByIp.delete(ipKey);
    this.unauthChallengesByIp.set(ipKey, activeEntries);

    this.unauthChallengeTrackCounter += 1;
    if (this.unauthChallengeTrackCounter >= 200 || this.unauthChallengesByIp.size > 2000) {
      this.unauthChallengeTrackCounter = 0;
      for (const [k, entries] of this.unauthChallengesByIp) {
        const live = entries.filter((e) => e.expiresAtMs > nowMs);
        if (live.length === 0) {
          this.unauthChallengesByIp.delete(k);
        } else if (live.length !== entries.length) {
          this.unauthChallengesByIp.set(k, live);
        }
      }
      while (this.unauthChallengesByIp.size > 2000) {
        const firstKey = this.unauthChallengesByIp.keys().next().value;
        if (firstKey === undefined) break;
        this.unauthChallengesByIp.delete(firstKey);
      }
    }
  }

  public close(): void {
    this.csrfKey.fill(0);
    this.unauthChallengesByIp.clear();
  }

  public hasRegisteredPasskeys(): boolean {
    return this.db.countWebAuthnCredentials() > 0;
  }

  public getPendingChallengeCount(): number {
    return this.db.countPendingWebAuthnChallenges(new Date(this.nowFn()).toISOString());
  }

  public validateBootstrapToken(candidate: string | undefined): boolean {
    if (!this.config.bootstrapToken || !candidate) return false;
    return timingSafeEqualStrings(candidate, this.config.bootstrapToken);
  }

  /**
   * Derives a per-session cryptographic CSRF token via HKDF-HMAC without persisting raw
   * CSRF tokens in SQLite. Rotates automatically whenever session ID or token hash rotates.
   */
  public computeSessionCsrfToken(session: Pick<WebAuthnSessionRecord, 'id' | 'token_hash'>): string {
    return crypto
      .createHmac('sha256', this.csrfKey)
      .update(`${session.id}:${session.token_hash}`, 'utf8')
      .digest('base64url');
  }

  public isSessionElevated(session: WebAuthnSessionRecord | null): boolean {
    if (!session || !session.elevated_until) return false;
    const elevatedMs = Date.parse(session.elevated_until);
    return !Number.isNaN(elevatedMs) && elevatedMs > this.nowFn();
  }

  /**
   * DB-backed rate limiter with canonical IP keying (P2-3) and per-IP-first ordering (P1-1):
   * - Always checks/consumes per-IP BEFORE charging any global ceiling so one abusive IP
   *   cannot burn global quota for other IPs.
   * - Pass `{ useGlobal: false }` for owner ceremony endpoints (login/register/cli) so
   *   unauthenticated attackers on other IPs can NEVER remotely lock out the owner.
   */
  public consumeRateLimit(
    bucket: string,
    peerIp: string,
    limitPerMin = this.authRateLimitPerMin,
    opts: { useGlobal?: boolean } = {},
  ): { allowed: boolean; retryAfterSeconds: number; scope?: 'ip' | 'global' } {
    const nowMs = this.nowFn();
    const ipKey = this.canonicalIpKey(peerIp);
    const ipRes = this.db.consumeAuthRateLimit(
      `auth:${bucket}:ip:${ipKey}`,
      nowMs,
      60_000,
      limitPerMin,
    );
    if (!ipRes.allowed) {
      return {
        allowed: false,
        retryAfterSeconds: ipRes.retryAfterSeconds,
        scope: 'ip',
      };
    }
    if (opts.useGlobal !== false) {
      const globalLimit = Math.max(limitPerMin * 3, limitPerMin + 10);
      const globalRes = this.db.consumeAuthRateLimit(
        `auth:${bucket}:global`,
        nowMs,
        60_000,
        globalLimit,
      );
      if (!globalRes.allowed) {
        return {
          allowed: false,
          retryAfterSeconds: globalRes.retryAfterSeconds,
          scope: 'global',
        };
      }
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }

  /**
   * P1-1: Per-session rate limiter for authenticated browser ceremonies (step-up,
   * backup passkey registration, CLI login approve/deny). Completely isolated from
   * unauthenticated IP or global buckets.
   */
  public consumeSessionRateLimit(
    bucket: string,
    sessionId: string,
    limitPerMin = this.authRateLimitPerMin,
  ): { allowed: boolean; retryAfterSeconds: number } {
    const nowMs = this.nowFn();
    const res = this.db.consumeAuthRateLimit(
      `auth:${bucket}:session:${sessionId}`,
      nowMs,
      60_000,
      limitPerMin,
    );
    return { allowed: res.allowed, retryAfterSeconds: res.retryAfterSeconds };
  }

  public isScopedFailureRateLimited(
    scope: string,
    subject: string,
    opts: { isIp?: boolean; limitPerMin?: number } = {},
  ): { limited: boolean; retryAfterSeconds: number } {
    const nowMs = this.nowFn();
    const key = opts.isIp !== false ? this.canonicalIpKey(subject) : subject;
    const limit = opts.limitPerMin ?? this.authFailLimitPerMin;
    return this.db.checkAuthRateLimit(`auth:fail:${scope}:${key}`, nowMs, 60_000, limit);
  }

  public recordScopedFailure(
    scope: string,
    subject: string,
    opts: { isIp?: boolean } = {},
  ): void {
    const nowMs = this.nowFn();
    const key = opts.isIp !== false ? this.canonicalIpKey(subject) : subject;
    this.db.recordAuthRateLimitHit(`auth:fail:${scope}:${key}`, nowMs, 60_000);
  }

  public isAuthFailureRateLimited(peerIp: string): { limited: boolean; retryAfterSeconds: number } {
    return this.isScopedFailureRateLimited('ip', peerIp, { isIp: true });
  }

  public recordAuthFailure(peerIp: string): void {
    this.recordScopedFailure('ip', peerIp, { isIp: true });
  }

  /**
   * P1-4: Checks whether a session ID is still unrevoked and within both idle & absolute TTLs.
   * Used by SSE heartbeats and pre-write checks without sliding idle TTL on background traffic.
   */
  public isSessionActiveById(sessionId: string): boolean {
    const session = this.db.getWebAuthnSessionById(sessionId);
    if (!session || session.revoked_at !== null) return false;
    const nowMs = this.nowFn();
    const storedAbsMs = Date.parse(session.absolute_expires_at || session.expires_at);
    const policyAbsMs = Date.parse(session.created_at) + this.absoluteTtlSeconds * 1000;
    const effectiveAbsMs = Number.isNaN(storedAbsMs)
      ? policyAbsMs
      : Math.min(storedAbsMs, policyAbsMs);
    if (nowMs >= effectiveAbsMs) return false;
    const idleDeadlineMs = Date.parse(session.expires_at);
    if (Number.isNaN(idleDeadlineMs) || nowMs >= idleDeadlineMs) return false;
    return true;
  }

  public extractRawSessionCookie(req: Pick<IncomingMessage, 'headers'>): string | null {
    const cookies = parseCookies(req.headers['cookie']);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (!rawToken || rawToken.length < 16) return null;
    return rawToken;
  }

  public validateSessionFromRequestDetailed(
    req: Pick<IncomingMessage, 'headers'>,
    ownerLogin: string,
    context: { nodeStableId?: string | null; peerIp?: string | null } = {},
  ): SessionValidationResult {
    const rawToken = this.extractRawSessionCookie(req);
    if (!rawToken) return { session: null, reason: 'missing' };
    return this.validateSessionTokenDetailed(rawToken, ownerLogin, {
      expectedKind: 'browser',
      nodeStableId: context.nodeStableId,
      peerIp: context.peerIp,
    });
  }

  public validateSessionFromRequest(
    req: Pick<IncomingMessage, 'headers'>,
    ownerLogin: string,
    context: { nodeStableId?: string | null; peerIp?: string | null } = {},
  ): WebAuthnSessionRecord | null {
    return this.validateSessionFromRequestDetailed(req, ownerLogin, context).session;
  }

  public validateCliSessionTokenDetailed(
    rawBearerToken: string,
    ownerLogin: string,
    context: { nodeStableId?: string | null; peerIp?: string | null } = {},
  ): SessionValidationResult {
    const trimmed = rawBearerToken.trim();
    if (!trimmed.startsWith(CLI_SESSION_TOKEN_PREFIX)) {
      return { session: null, reason: 'invalid_format' };
    }
    const rawSecret = trimmed.slice(CLI_SESSION_TOKEN_PREFIX.length);
    if (rawSecret.length < 32) {
      return { session: null, reason: 'invalid_format' };
    }
    return this.validateSessionTokenDetailed(trimmed, ownerLogin, {
      expectedKind: 'cli',
      nodeStableId: context.nodeStableId,
      peerIp: context.peerIp,
    });
  }

  public validateSessionTokenDetailed(
    rawToken: string,
    ownerLogin: string,
    opts: {
      expectedKind?: SessionKind;
      nodeStableId?: string | null;
      peerIp?: string | null;
    } = {},
  ): SessionValidationResult {
    const tokenHash = sha256Hex(rawToken);
    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const session = this.db.getWebAuthnSessionByHash(tokenHash);
    if (!session) return { session: null, reason: 'not_found' };
    if (session.revoked_at !== null) return { session: null, reason: 'revoked' };

    if (session.owner_login.toLowerCase() !== ownerLogin.toLowerCase()) {
      return { session: null, reason: 'owner_mismatch' };
    }

    const expectedKind = opts.expectedKind ?? 'browser';
    const actualKind = (session.session_kind || 'browser') as SessionKind;
    if (actualKind !== expectedKind) {
      return { session: null, reason: 'kind_mismatch' };
    }

    // Tailscale WhoIs node binding defense-in-depth (stolen cookie/token useless on another node)
    if (this.sessionBindNode && session.bound_node_stable_id) {
      if (!opts.nodeStableId || opts.nodeStableId !== session.bound_node_stable_id) {
        return { session: null, reason: 'node_binding_mismatch' };
      }
    }

    // Enforce immutable absolute ceiling: created_at + absoluteTtlSeconds and stored absolute_expires_at
    const storedAbsMs = Date.parse(session.absolute_expires_at || session.expires_at);
    const policyAbsMs = Date.parse(session.created_at) + this.absoluteTtlSeconds * 1000;
    const effectiveAbsMs = Number.isNaN(storedAbsMs)
      ? policyAbsMs
      : Math.min(storedAbsMs, policyAbsMs);

    if (nowMs >= effectiveAbsMs) {
      this.db.revokeWebAuthnSession(tokenHash, 'absolute_expired', nowIso);
      return { session: null, reason: 'absolute_expired' };
    }

    // Enforce sliding idle deadline
    const idleDeadlineMs = Date.parse(session.expires_at);
    if (Number.isNaN(idleDeadlineMs) || nowMs >= idleDeadlineMs) {
      this.db.revokeWebAuthnSession(tokenHash, 'idle_expired', nowIso);
      return { session: null, reason: 'idle_expired' };
    }

    // Slide idle window forward (never exceeding effective absolute ceiling)
    const nextIdleMs = Math.min(nowMs + this.idleTtlSeconds * 1000, effectiveAbsMs);
    const nextIdleIso = new Date(nextIdleMs).toISOString();
    this.db.touchWebAuthnSession(
      session.id,
      nowIso,
      nextIdleIso,
      opts.peerIp ?? session.last_ip ?? null,
    );

    return {
      session: {
        ...session,
        last_seen_at: nowIso,
        expires_at: nextIdleIso,
        absolute_expires_at: new Date(effectiveAbsMs).toISOString(),
        last_ip: opts.peerIp ?? session.last_ip ?? null,
      },
    };
  }

  public validateSessionToken(
    rawToken: string,
    ownerLogin: string,
    context: { nodeStableId?: string | null; peerIp?: string | null } = {},
  ): WebAuthnSessionRecord | null {
    return this.validateSessionTokenDetailed(rawToken, ownerLogin, {
      expectedKind: 'browser',
      nodeStableId: context.nodeStableId,
      peerIp: context.peerIp,
    }).session;
  }

  public revokeSessionFromRequest(
    req: Pick<IncomingMessage, 'headers'>,
    reason = 'logout',
  ): { revoked: boolean; sessionId: string | null } {
    const rawToken = this.extractRawSessionCookie(req);
    if (!rawToken) return { revoked: false, sessionId: null };
    return this.revokeSessionByRawToken(rawToken, reason);
  }

  public revokeSessionByRawToken(
    rawToken: string,
    reason = 'logout',
  ): { revoked: boolean; sessionId: string | null } {
    const tokenHash = sha256Hex(rawToken);
    const existing = this.db.getWebAuthnSessionByHash(tokenHash);
    const revoked = this.db.revokeWebAuthnSession(
      tokenHash,
      reason,
      new Date(this.nowFn()).toISOString(),
    );
    return { revoked, sessionId: existing?.id ?? null };
  }

  public listActiveSessions(
    ownerLogin: string,
    currentSessionId?: string | null,
  ): SanitizedSessionDto[] {
    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const creds = this.db.listWebAuthnCredentials(ownerLogin);
    const labelByCred = new Map<string, string>(creds.map((c) => [c.id, c.label]));
    const rows = this.db.listActiveWebAuthnSessions(ownerLogin, nowIso);
    return rows.map((row) => ({
      id: row.id,
      sessionKind: (row.session_kind || 'browser') as SessionKind,
      credentialId: row.credential_id,
      credentialLabel: labelByCred.get(row.credential_id) ?? null,
      nodeName: row.bound_node_name ?? null,
      lastIp: row.last_ip ?? null,
      userAgent: row.user_agent ?? null,
      createdAt: row.created_at,
      lastSeenAt: row.last_seen_at,
      idleExpiresAt: row.expires_at,
      absoluteExpiresAt: row.absolute_expires_at || row.expires_at,
      elevatedUntil: row.elevated_until ?? null,
      isElevated: this.isSessionElevated(row),
      isCurrent: Boolean(currentSessionId && row.id === currentSessionId),
    }));
  }

  public listPasskeys(ownerLogin: string): SanitizedPasskeyDto[] {
    return this.db.listWebAuthnCredentials(ownerLogin).map((c: WebAuthnCredentialRecord) => ({
      id: c.id,
      label: c.label,
      transports: safeParseTransports(c.transports_json),
      createdAt: c.created_at,
      lastUsedAt: c.last_used_at,
    }));
  }

  public revokeSessionById(
    sessionId: string,
    ownerLogin: string,
    reason = 'user_revoked',
  ): boolean {
    return this.db.revokeWebAuthnSessionById(
      sessionId,
      ownerLogin,
      reason,
      new Date(this.nowFn()).toISOString(),
    );
  }

  public revokeOtherSessions(
    ownerLogin: string,
    currentSessionId: string,
    reason = 'revoke_others',
  ): number {
    return this.db.revokeOtherWebAuthnSessions(
      ownerLogin,
      currentSessionId,
      reason,
      new Date(this.nowFn()).toISOString(),
    );
  }

  public async startRegistration(params: {
    ownerLogin: string;
    label?: string;
    bootstrapToken?: string;
    activeSession: WebAuthnSessionRecord | null;
    peerIp?: string;
  }): Promise<{ challengeId: string; options: PublicKeyCredentialCreationOptionsJSON }> {
    const existingCreds = this.db.listWebAuthnCredentials(params.ownerLogin);
    const totalCreds = this.db.countWebAuthnCredentials();

    if (totalCreds === 0) {
      if (!this.validateBootstrapToken(params.bootstrapToken)) {
        throw new RedactedError(
          'bootstrap_token_required',
          'Valid first-run bootstrap token is required to register the first passkey',
          403,
        );
      }
    } else if (!params.activeSession) {
      throw new RedactedError(
        'webauthn_session_required',
        'Active WebAuthn session required to register additional passkeys',
        401,
      );
    } else if (!this.isSessionElevated(params.activeSession)) {
      throw new RedactedError(
        'step_up_required',
        'Fresh passkey verification (step-up) required to register additional passkeys',
        403,
      );
    }

    const options = await generateRegistrationOptions({
      rpName: 't3-hub',
      rpID: this.config.rpId,
      userName: params.ownerLogin,
      userID: Buffer.from(params.ownerLogin, 'utf8'),
      attestationType: 'none',
      timeout: 60_000,
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
      excludeCredentials: existingCreds.map((c) => ({
        id: c.id,
        transports: safeParseTransports(c.transports_json),
      })),
    });

    const nowMs = this.nowFn();
    const challengeId = crypto.randomUUID();
    this.db.insertWebAuthnChallenge({
      id: challengeId,
      challenge: options.challenge,
      ownerLogin: params.ownerLogin,
      kind: 'register',
      sessionId: params.activeSession?.id ?? null,
      label: (params.label?.trim() || 'Owner Passkey').slice(0, 80),
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + CHALLENGE_TTL_MS).toISOString(),
      maxPending: MAX_PENDING_CHALLENGES,
    });
    if (!params.activeSession) {
      this.trackPerIpUnauthChallenge(params.peerIp, challengeId);
    }

    return { challengeId, options };
  }

  public async finishRegistration(params: {
    ownerLogin: string;
    challengeId: string;
    response: RegistrationResponseJSON;
    label?: string;
    previousSessionId?: string | null;
    activeSession?: WebAuthnSessionRecord | null;
    context?: SessionContextMeta;
  }): Promise<{ credentialId: string; session: WebAuthnSessionResult }> {
    // P1-5: Once any passkey is registered, NEVER accept unauthenticated (session_id=NULL)
    // registration challenges; require an active, elevated session BEFORE consuming any challenge.
    const existingCredCount = this.db.countWebAuthnCredentials();
    const isBootstrap = existingCredCount === 0;
    let expectedSessionId: string | null;
    if (!isBootstrap) {
      const sessionId = params.activeSession?.id ?? params.previousSessionId ?? null;
      if (!sessionId) {
        throw new RedactedError(
          'webauthn_session_required',
          'Active WebAuthn session required to register additional passkeys',
          401,
        );
      }
      const sess = params.activeSession ?? this.db.getWebAuthnSessionById(sessionId);
      if (!sess || sess.revoked_at !== null || !this.isSessionActiveById(sess.id)) {
        throw new RedactedError(
          'webauthn_session_required',
          'Active WebAuthn session required to register additional passkeys',
          401,
        );
      }
      if (!this.isSessionElevated(sess)) {
        throw new RedactedError(
          'step_up_required',
          'Fresh passkey verification (step-up) required to register additional passkeys',
          403,
        );
      }
      expectedSessionId = sessionId;
    } else {
      expectedSessionId = null;
    }

    const pending = this.consumeChallenge({
      challengeId: params.challengeId,
      ownerLogin: params.ownerLogin,
      expectedKind: 'register',
      expectedSessionId,
    });

    // P2-1: Wrap @simplewebauthn/server verification so malformed/invalid responses NEVER escape as 500
    let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      verification = await verifyRegistrationResponse({
        response: params.response,
        expectedChallenge: pending.challenge,
        expectedOrigin: this.config.origin,
        expectedRPID: this.config.rpId,
        requireUserPresence: true,
        requireUserVerification: true,
      });
    } catch (err) {
      this.audit?.record({
        actor: params.ownerLogin,
        action: 'auth.webauthn.register.verify_failed',
        outcome: 'denied',
        detail: { cause: sanitizeErrorMessage(err) },
      });
      throw new RedactedError(
        'webauthn_registration_failed',
        'Passkey registration verification failed',
        403,
      );
    }

    if (!verification.verified || !verification.registrationInfo) {
      throw new RedactedError(
        'webauthn_registration_failed',
        'Passkey registration verification failed',
        403,
      );
    }

    const { credential } = verification.registrationInfo;
    const label = (params.label?.trim() || pending.label || 'Owner Passkey').slice(0, 80);

    // P2-6: Validate node binding BEFORE mutating credentials so failed session creation
    // does not leave an orphaned credential behind.
    if (this.sessionBindNode && !params.context?.nodeStableId?.trim()) {
      throw new RedactedError(
        'missing_node_identity',
        'Tailscale node StableID is required for node-bound session creation',
        403,
      );
    }

    if (isBootstrap) {
      // P1-5: Atomically guard count === 0 and purge remaining bootstrap register challenges
      const inserted = this.db.insertBootstrapWebAuthnCredential({
        id: credential.id,
        ownerLogin: params.ownerLogin,
        label,
        publicKeyCose: new Uint8Array(credential.publicKey),
        counter: credential.counter,
        transports: credential.transports ?? [],
      });
      if (!inserted) {
        throw new RedactedError(
          'webauthn_session_required',
          'Passkey bootstrap already completed; active WebAuthn session required',
          401,
        );
      }
    } else {
      this.db.insertWebAuthnCredential({
        id: credential.id,
        ownerLogin: params.ownerLogin,
        label,
        publicKeyCose: new Uint8Array(credential.publicKey),
        counter: credential.counter,
        transports: credential.transports ?? [],
      });
    }

    const session = this.createBrowserSession({
      ownerLogin: params.ownerLogin,
      credentialId: credential.id,
      previousSessionId: params.previousSessionId ?? null,
      context: params.context,
    });
    return { credentialId: credential.id, session };
  }

  public async startAuthentication(
    ownerLogin: string,
    peerIp?: string,
  ): Promise<{ challengeId: string; options: PublicKeyCredentialRequestOptionsJSON }> {
    const creds = this.db.listWebAuthnCredentials(ownerLogin);
    if (creds.length === 0) {
      throw new RedactedError(
        'no_passkeys_registered',
        'No WebAuthn passkeys registered for owner; complete first-run registration first',
        409,
      );
    }

    const options = await generateAuthenticationOptions({
      rpID: this.config.rpId,
      timeout: 60_000,
      userVerification: 'required',
      allowCredentials: creds.map((c) => ({
        id: c.id,
        transports: safeParseTransports(c.transports_json),
      })),
    });

    const nowMs = this.nowFn();
    const challengeId = crypto.randomUUID();
    this.db.insertWebAuthnChallenge({
      id: challengeId,
      challenge: options.challenge,
      ownerLogin,
      kind: 'login',
      sessionId: null,
      label: null,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + CHALLENGE_TTL_MS).toISOString(),
      maxPending: MAX_PENDING_CHALLENGES,
    });
    this.trackPerIpUnauthChallenge(peerIp, challengeId);

    return { challengeId, options };
  }

  public async finishAuthentication(params: {
    ownerLogin: string;
    challengeId: string;
    response: AuthenticationResponseJSON;
    previousSessionId?: string | null;
    context?: SessionContextMeta;
  }): Promise<{ credentialId: string; session: WebAuthnSessionResult }> {
    const pending = this.consumeChallenge({
      challengeId: params.challengeId,
      ownerLogin: params.ownerLogin,
      expectedKind: 'login',
    });

    const stored = await this.verifyAssertionAgainstStoredPasskey({
      ownerLogin: params.ownerLogin,
      challenge: pending.challenge,
      response: params.response,
    });

    const session = this.createBrowserSession({
      ownerLogin: params.ownerLogin,
      credentialId: stored.id,
      previousSessionId: params.previousSessionId ?? null,
      context: params.context,
    });
    return { credentialId: stored.id, session };
  }

  public async startStepUp(
    ownerLogin: string,
    activeSession: WebAuthnSessionRecord,
  ): Promise<{ challengeId: string; options: PublicKeyCredentialRequestOptionsJSON }> {
    const creds = this.db.listWebAuthnCredentials(ownerLogin);
    if (creds.length === 0) {
      throw new RedactedError('no_passkeys_registered', 'No WebAuthn passkeys registered', 409);
    }

    const options = await generateAuthenticationOptions({
      rpID: this.config.rpId,
      timeout: 60_000,
      userVerification: 'required',
      allowCredentials: creds.map((c) => ({
        id: c.id,
        transports: safeParseTransports(c.transports_json),
      })),
    });

    const nowMs = this.nowFn();
    const challengeId = crypto.randomUUID();
    this.db.insertWebAuthnChallenge({
      id: challengeId,
      challenge: options.challenge,
      ownerLogin,
      kind: 'step_up',
      sessionId: activeSession.id,
      label: null,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + CHALLENGE_TTL_MS).toISOString(),
      maxPending: MAX_PENDING_CHALLENGES,
    });

    return { challengeId, options };
  }

  public async finishStepUp(params: {
    ownerLogin: string;
    activeSession: WebAuthnSessionRecord;
    challengeId: string;
    response: AuthenticationResponseJSON;
    context?: SessionContextMeta;
  }): Promise<{ credentialId: string; oldSessionId: string; session: WebAuthnSessionResult }> {
    const pending = this.consumeChallenge({
      challengeId: params.challengeId,
      ownerLogin: params.ownerLogin,
      expectedKind: 'step_up',
      expectedSessionId: params.activeSession.id,
    });

    const stored = await this.verifyAssertionAgainstStoredPasskey({
      ownerLogin: params.ownerLogin,
      challenge: pending.challenge,
      response: params.response,
    });

    // Preserve original absolute ceiling on step-up rotation so step-up never infinitely extends absolute lifetime
    const existingAbsMs = Date.parse(
      params.activeSession.absolute_expires_at || params.activeSession.expires_at,
    );
    const nowMs = this.nowFn();
    const maxRemainingAbsMs = Math.max(
      nowMs + 30_000,
      Number.isNaN(existingAbsMs) ? nowMs + this.absoluteTtlSeconds * 1000 : existingAbsMs,
    );

    const session = this.createBrowserSession({
      ownerLogin: params.ownerLogin,
      credentialId: stored.id,
      previousSessionId: params.activeSession.id,
      preserveAbsoluteExpiresAtMs: maxRemainingAbsMs,
      context: {
        nodeStableId: params.context?.nodeStableId ?? params.activeSession.bound_node_stable_id,
        nodeName: params.context?.nodeName ?? params.activeSession.bound_node_name,
        userAgent: params.context?.userAgent ?? params.activeSession.user_agent,
        peerIp: params.context?.peerIp ?? params.activeSession.last_ip,
      },
    });

    return {
      credentialId: stored.id,
      oldSessionId: params.activeSession.id,
      session,
    };
  }

  // ---- CLI Browser-Passkey Login Ceremony ----

  public startCliLogin(params: {
    ownerLogin: string;
    verifierHash: string;
    nodeStableId: string;
    nodeName: string;
    peerIp: string;
    clientLabel?: string;
    stepUpOnly?: boolean;
  }): {
    requestId: string;
    userCode: string;
    verificationUrl: string;
    expiresAt: string;
    pollIntervalMs: number;
  } {
    if (!/^[0-9a-f]{64}$/i.test(params.verifierHash)) {
      throw new RedactedError(
        'invalid_verifier_hash',
        'verifierHash must be a 64-character hex SHA-256 digest',
        400,
      );
    }
    if (!params.nodeStableId) {
      throw new RedactedError(
        'missing_node_identity',
        'Tailscale node StableID is required for CLI login binding',
        403,
      );
    }

    const nowMs = this.nowFn();
    const requestId = crypto.randomUUID();
    const userCode = generateCliUserCode();
    const createdAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + this.cliLoginTtlSeconds * 1000).toISOString();
    const label = params.clientLabel ? params.clientLabel.trim().slice(0, 80) : null;

    this.db.insertCliLoginRequest({
      id: requestId,
      userCode,
      verifierHash: params.verifierHash.toLowerCase(),
      ownerLogin: params.ownerLogin,
      requesterNodeStableId: params.nodeStableId,
      requesterNodeName: params.nodeName || params.peerIp,
      requesterIp: params.peerIp,
      clientLabel: label,
      stepUpOnly: params.stepUpOnly === true,
      createdAt,
      expiresAt,
    });

    const verificationUrl = `${this.config.origin}/hub#cli-login=${encodeURIComponent(requestId)}`;
    return {
      requestId,
      userCode,
      verificationUrl,
      expiresAt,
      pollIntervalMs: 2000,
    };
  }

  public getPendingCliLogin(
    requestId: string,
    ownerLogin: string,
  ): {
    requestId: string;
    userCode: string;
    status: string;
    requesterNodeName: string;
    requesterIp: string;
    clientLabel: string | null;
    stepUpOnly: boolean;
    createdAt: string;
    expiresAt: string;
  } {
    const row = this.db.getCliLoginRequestById(requestId);
    if (!row || row.owner_login.toLowerCase() !== ownerLogin.toLowerCase()) {
      throw new RedactedError('cli_login_not_found', 'CLI login request not found', 404);
    }
    const expired = Date.parse(row.expires_at) <= this.nowFn();
    return {
      requestId: row.id,
      userCode: row.user_code,
      status: expired && row.status === 'pending' ? 'expired' : row.status,
      requesterNodeName: row.requester_node_name,
      requesterIp: row.requester_ip,
      clientLabel: row.client_label,
      stepUpOnly: row.step_up_only === 1,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    };
  }

  public approveCliLogin(params: {
    requestId: string;
    ownerLogin: string;
    activeSession: WebAuthnSessionRecord;
    userCode?: string;
  }): { approved: true; issuedSessionId: string; requesterNodeName: string } {
    if (!this.isSessionElevated(params.activeSession)) {
      throw new RedactedError(
        'step_up_required',
        'Fresh passkey verification (step-up) required to approve a CLI login',
        403,
      );
    }

    const row = this.db.getCliLoginRequestById(params.requestId);
    if (!row || row.owner_login.toLowerCase() !== params.ownerLogin.toLowerCase()) {
      throw new RedactedError('cli_login_not_found', 'CLI login request not found', 404);
    }
    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    if (row.status !== 'pending' || Date.parse(row.expires_at) <= nowMs) {
      throw new RedactedError(
        'cli_login_not_pending',
        'CLI login request is expired or already resolved',
        409,
      );
    }
    if (
      typeof params.userCode !== 'string' ||
      params.userCode.trim().length === 0 ||
      !timingSafeEqualStrings(params.userCode.trim().toUpperCase(), row.user_code.toUpperCase())
    ) {
      throw new RedactedError(
        'cli_user_code_mismatch',
        'Confirmation code is required and must match the CLI login request',
        400,
      );
    }

    // Mint a dedicated CLI session bound to the requesting CLI's Tailscale StableID
    const cliSession = this.createCliSession({
      ownerLogin: params.ownerLogin,
      credentialId: params.activeSession.credential_id,
      nodeStableId: row.requester_node_stable_id,
      nodeName: row.requester_node_name,
      clientLabel: row.client_label,
      peerIp: row.requester_ip,
    });

    const ok = this.db.approveCliLoginRequest({
      id: row.id,
      ownerLogin: params.ownerLogin,
      approvedBySessionId: params.activeSession.id,
      approvedCredentialId: params.activeSession.credential_id,
      issuedSessionId: cliSession.session.id,
      rawToken: cliSession.rawToken,
      nowIso,
    });
    if (!ok) {
      // Roll back minted CLI session if approval race occurred
      this.db.revokeWebAuthnSessionById(
        cliSession.session.id,
        params.ownerLogin,
        'approval_race_rollback',
        nowIso,
      );
      throw new RedactedError(
        'cli_login_not_pending',
        'CLI login request is expired or already resolved',
        409,
      );
    }

    return {
      approved: true,
      issuedSessionId: cliSession.session.id,
      requesterNodeName: row.requester_node_name,
    };
  }

  public denyCliLogin(requestId: string, ownerLogin: string): boolean {
    return this.db.denyCliLoginRequest(requestId, ownerLogin, new Date(this.nowFn()).toISOString());
  }

  public pollCliLogin(params: {
    requestId: string;
    verifier: string;
    ownerLogin: string;
    nodeStableId: string;
  }):
    | { status: 'pending'; expiresAt: string }
    | { status: 'denied' | 'expired' }
    | {
        status: 'approved';
        token: string;
        sessionId: string;
        idleExpiresAt: string;
        absoluteExpiresAt: string;
        elevatedUntil: string | null;
      } {
    const row = this.db.getCliLoginRequestById(params.requestId);
    // Uniform 403 error across missing requestId, wrong Tailscale node, and wrong verifier
    // to prevent requestId existence or binding enumeration oracles under public exposure.
    const candidateHash = sha256Hex(params.verifier);
    if (
      !row ||
      row.owner_login.toLowerCase() !== params.ownerLogin.toLowerCase() ||
      !params.nodeStableId ||
      params.nodeStableId !== row.requester_node_stable_id ||
      !timingSafeEqualStrings(candidateHash, row.verifier_hash)
    ) {
      throw new RedactedError('cli_login_denied', 'CLI login verification failed', 403);
    }

    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    if (Date.parse(row.expires_at) <= nowMs && row.status !== 'consumed') {
      return { status: 'expired' };
    }
    if (row.status === 'pending') {
      return { status: 'pending', expiresAt: row.expires_at };
    }
    if (row.status === 'denied') {
      return { status: 'denied' };
    }
    if (row.status !== 'approved') {
      return { status: 'expired' };
    }

    const consumed = this.db.consumeApprovedCliLoginRequest(row.id, nowIso);
    if (!consumed) {
      return { status: 'expired' };
    }
    const sess = this.db.getWebAuthnSessionById(consumed.issuedSessionId);
    if (!sess) {
      return { status: 'expired' };
    }
    return {
      status: 'approved',
      token: consumed.rawToken,
      sessionId: sess.id,
      idleExpiresAt: sess.expires_at,
      absoluteExpiresAt: sess.absolute_expires_at,
      elevatedUntil: sess.elevated_until,
    };
  }

  public createCliSession(params: {
    ownerLogin: string;
    credentialId: string;
    nodeStableId: string;
    nodeName: string;
    clientLabel?: string | null;
    peerIp?: string | null;
  }): { session: WebAuthnSessionRecord; rawToken: string } {
    const boundNodeStableId = params.nodeStableId?.trim() || null;
    if (this.sessionBindNode && !boundNodeStableId) {
      throw new RedactedError(
        'missing_node_identity',
        'Tailscale node StableID is required for node-bound session creation',
        403,
      );
    }
    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const absMs = nowMs + this.absoluteTtlSeconds * 1000;
    const idleMs = Math.min(nowMs + this.idleTtlSeconds * 1000, absMs);
    const elevatedMs = Math.min(nowMs + this.stepUpTtlSeconds * 1000, absMs);

    const rawToken = `${CLI_SESSION_TOKEN_PREFIX}${randomTokenBase64Url(32)}`;
    const tokenHash = sha256Hex(rawToken);
    const id = crypto.randomUUID();

    this.db.insertWebAuthnSession({
      id,
      tokenHash,
      ownerLogin: params.ownerLogin,
      credentialId: params.credentialId,
      sessionKind: 'cli',
      createdAt: nowIso,
      expiresAt: new Date(idleMs).toISOString(),
      absoluteExpiresAt: new Date(absMs).toISOString(),
      elevatedUntil: new Date(elevatedMs).toISOString(),
      boundNodeStableId,
      boundNodeName: params.nodeName,
      userAgent: params.clientLabel ? `t3-hub-cli (${params.clientLabel})` : 't3-hub-cli',
      lastIp: params.peerIp ?? null,
    });

    const session = this.db.getWebAuthnSessionById(id);
    if (!session) {
      throw new Error('Failed to retrieve newly created CLI session');
    }
    return { session, rawToken };
  }

  // ---- Internal helpers ----

  private async verifyAssertionAgainstStoredPasskey(params: {
    ownerLogin: string;
    challenge: string;
    response: AuthenticationResponseJSON;
  }): Promise<WebAuthnCredentialRecord> {
    if (!params.response || typeof params.response !== 'object' || typeof params.response.id !== 'string') {
      throw new RedactedError(
        'webauthn_auth_failed',
        'Passkey authentication verification failed',
        403,
      );
    }
    const stored = this.db.getWebAuthnCredentialById(params.response.id);
    if (!stored || stored.owner_login.toLowerCase() !== params.ownerLogin.toLowerCase()) {
      throw new RedactedError(
        'webauthn_auth_failed',
        'Passkey authentication verification failed',
        403,
      );
    }

    // P2-1: Wrap @simplewebauthn/server verification in try/catch -> uniform 403 (zero 500 or oracle leak)
    let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
    try {
      verification = await verifyAuthenticationResponse({
        response: params.response,
        expectedChallenge: params.challenge,
        expectedOrigin: this.config.origin,
        expectedRPID: this.config.rpId,
        requireUserVerification: true,
        credential: {
          id: stored.id,
          publicKey: new Uint8Array(stored.public_key_cose),
          counter: stored.counter,
          transports: safeParseTransports(stored.transports_json),
        },
      });
    } catch (err) {
      this.audit?.record({
        actor: params.ownerLogin,
        action: 'auth.webauthn.verify_failed',
        target: stored.id,
        outcome: 'denied',
        detail: { cause: sanitizeErrorMessage(err) },
      });
      throw new RedactedError(
        'webauthn_auth_failed',
        'Passkey authentication verification failed',
        403,
      );
    }

    if (!verification.verified) {
      throw new RedactedError(
        'webauthn_auth_failed',
        'Passkey authentication verification failed',
        403,
      );
    }

    this.db.updateWebAuthnCredentialCounter(
      stored.id,
      verification.authenticationInfo.newCounter,
    );
    return stored;
  }

  private createBrowserSession(params: {
    ownerLogin: string;
    credentialId: string;
    previousSessionId?: string | null;
    preserveAbsoluteExpiresAtMs?: number;
    context?: SessionContextMeta;
  }): WebAuthnSessionResult {
    // P2-6: Fail closed when sessionBindNode is enabled and nodeStableId is missing/empty
    const boundNodeStableId = params.context?.nodeStableId?.trim() || null;
    if (this.sessionBindNode && !boundNodeStableId) {
      throw new RedactedError(
        'missing_node_identity',
        'Tailscale node StableID is required for node-bound session creation',
        403,
      );
    }

    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const absMs =
      params.preserveAbsoluteExpiresAtMs !== undefined
        ? Math.min(params.preserveAbsoluteExpiresAtMs, nowMs + this.absoluteTtlSeconds * 1000)
        : nowMs + this.absoluteTtlSeconds * 1000;
    const idleMs = Math.min(nowMs + this.idleTtlSeconds * 1000, absMs);
    const elevatedMs = Math.min(nowMs + this.stepUpTtlSeconds * 1000, absMs);
    const cookieMaxAgeSec = Math.max(1, Math.floor((absMs - nowMs) / 1000));

    const rawToken = randomTokenBase64Url(32);
    const tokenHash = sha256Hex(rawToken);
    const id = crypto.randomUUID();

    this.db.rotateWebAuthnSession({
      oldSessionId: params.previousSessionId ?? null,
      nowIso,
      newSession: {
        id,
        tokenHash,
        ownerLogin: params.ownerLogin,
        credentialId: params.credentialId,
        sessionKind: 'browser',
        createdAt: nowIso,
        expiresAt: new Date(idleMs).toISOString(),
        absoluteExpiresAt: new Date(absMs).toISOString(),
        elevatedUntil: new Date(elevatedMs).toISOString(),
        boundNodeStableId,
        boundNodeName: params.context?.nodeName ?? null,
        userAgent: params.context?.userAgent ?? null,
        lastIp: params.context?.peerIp ?? null,
      },
    });

    const session = this.db.getActiveWebAuthnSessionByHash(tokenHash, nowIso);
    if (!session) {
      throw new Error('Failed to retrieve newly created WebAuthn session');
    }

    return {
      session,
      rawToken,
      csrfToken: this.computeSessionCsrfToken(session),
      setCookie: buildSessionSetCookie(rawToken, cookieMaxAgeSec),
      rotatedPreviousSession: Boolean(params.previousSessionId),
    };
  }

  private consumeChallenge(params: {
    challengeId: string;
    ownerLogin: string;
    expectedKind: 'register' | 'login' | 'step_up';
    expectedSessionId?: string | null;
  }) {
    const res = this.db.consumeWebAuthnChallenge({
      id: params.challengeId,
      ownerLogin: params.ownerLogin,
      kind: params.expectedKind,
      nowIso: new Date(this.nowFn()).toISOString(),
      expectedSessionId: params.expectedSessionId,
    });
    if (!res.ok) {
      // P2-1: Uniform 403 code & message matching verify failures (zero challenge-state oracle)
      if (params.expectedKind === 'register') {
        throw new RedactedError(
          'webauthn_registration_failed',
          'Passkey registration verification failed',
          403,
        );
      }
      throw new RedactedError(
        'webauthn_auth_failed',
        'Passkey authentication verification failed',
        403,
      );
    }
    return res.record;
  }
}

function generateCliUserCode(): string {
  const bytes = crypto.randomBytes(8);
  let raw = '';
  for (let i = 0; i < 8; i++) {
    raw += CLI_USER_CODE_ALPHABET[bytes[i]! % CLI_USER_CODE_ALPHABET.length];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
}

function safeParseTransports(jsonStr: string): AuthenticatorTransportFuture[] {
  try {
    const parsed = JSON.parse(jsonStr);
    return Array.isArray(parsed) ? (parsed as AuthenticatorTransportFuture[]) : [];
  } catch {
    return [];
  }
}
