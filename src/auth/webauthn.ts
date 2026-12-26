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
import type { HubConfig } from '../config.ts';
import { randomTokenBase64Url, sha256Hex, timingSafeEqualStrings } from '../crypto.ts';
import type { HubDatabase, WebAuthnSessionRecord } from '../db.ts';
import { RedactedError } from '../redact.ts';

export const SESSION_COOKIE_NAME = '__Host-t3hub_session';
export const CSRF_HEADER_NAME = 'x-t3-hub-csrf';
const CHALLENGE_TTL_MS = 2 * 60 * 1000;
export const MAX_PENDING_CHALLENGES = 100; // H-28: Cap in-memory WebAuthn challenge map

export const STRICT_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

interface PendingChallenge {
  id: string;
  challenge: string;
  ownerLogin: string;
  kind: 'register' | 'login';
  label?: string;
  expiresAtMs: number;
}

export interface CsrfCheckResult {
  ok: boolean;
  reason?: string;
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

/**
 * Formats Set-Cookie for __Host-t3hub_session.
 * Note: RFC 6265bis strictly requires Path=/ (along with Secure and no Domain) for __Host- cookies;
 * browsers silently reject __Host- cookies with a non-root Path. Because t3-hub serves no non-hub
 * content at / (P0-2 cut same-origin apps/web), Path=/ is both RFC-compliant and scoped solely to t3-hub.
 */
export function buildSessionSetCookie(rawToken: string, maxAgeSeconds: number): string {
  const ttl = Math.max(0, Math.min(Math.floor(maxAgeSeconds), 600));
  return `${SESSION_COOKIE_NAME}=${rawToken}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ttl}`;
}

export function buildClearSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

export function verifyCsrfAndOrigin(
  req: Pick<IncomingMessage, 'headers'>,
  expectedOrigin: string,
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
  if (typeof csrfHeader !== 'string' || csrfHeader !== '1') {
    return { ok: false, reason: 'missing_csrf_header' };
  }

  return { ok: true };
}

export interface WebAuthnSessionResult {
  session: WebAuthnSessionRecord;
  rawToken: string;
  setCookie: string;
}

export class WebAuthnService {
  private readonly db: HubDatabase;
  private readonly config: Pick<
    HubConfig,
    'rpId' | 'origin' | 'ownerLogin' | 'bootstrapToken' | 'sessionTtlSeconds'
  >;
  private readonly challenges = new Map<string, PendingChallenge>();
  private readonly nowFn: () => number;

  constructor(
    db: HubDatabase,
    config: Pick<
      HubConfig,
      'rpId' | 'origin' | 'ownerLogin' | 'bootstrapToken' | 'sessionTtlSeconds'
    >,
    nowFn: () => number = () => Date.now(),
  ) {
    this.db = db;
    this.config = config;
    this.nowFn = nowFn;
  }

  public hasRegisteredPasskeys(): boolean {
    return this.db.countWebAuthnCredentials() > 0;
  }

  public getPendingChallengeCount(): number {
    return this.challenges.size;
  }

  public validateBootstrapToken(candidate: string | undefined): boolean {
    if (!this.config.bootstrapToken || !candidate) return false;
    return timingSafeEqualStrings(candidate, this.config.bootstrapToken);
  }

  public validateSessionFromRequest(
    req: Pick<IncomingMessage, 'headers'>,
    ownerLogin: string,
  ): WebAuthnSessionRecord | null {
    const cookies = parseCookies(req.headers['cookie']);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (!rawToken || rawToken.length < 16) return null;
    return this.validateSessionToken(rawToken, ownerLogin);
  }

  public validateSessionToken(
    rawToken: string,
    ownerLogin: string,
  ): WebAuthnSessionRecord | null {
    const tokenHash = sha256Hex(rawToken);
    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const session = this.db.getActiveWebAuthnSessionByHash(tokenHash, nowIso);
    if (!session) return null;
    if (session.owner_login.toLowerCase() !== ownerLogin.toLowerCase()) return null;

    // Enforce hard TTL ceiling (never exceeds created_at + sessionTtlSeconds)
    const hardDeadlineMs = Date.parse(session.created_at) + this.config.sessionTtlSeconds * 1000;
    if (nowMs >= hardDeadlineMs) {
      this.db.revokeWebAuthnSession(tokenHash);
      return null;
    }

    this.db.touchWebAuthnSession(session.id, nowIso);
    return session;
  }

  public revokeSessionFromRequest(req: Pick<IncomingMessage, 'headers'>): boolean {
    const cookies = parseCookies(req.headers['cookie']);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (!rawToken) return false;
    return this.db.revokeWebAuthnSession(sha256Hex(rawToken));
  }

  public async startRegistration(params: {
    ownerLogin: string;
    label?: string;
    bootstrapToken?: string;
    activeSession: WebAuthnSessionRecord | null;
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
    }

    this.pruneExpiredChallenges();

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

    const challengeId = crypto.randomUUID();
    this.storeChallenge(challengeId, {
      id: challengeId,
      challenge: options.challenge,
      ownerLogin: params.ownerLogin,
      kind: 'register',
      label: (params.label?.trim() || 'Owner Passkey').slice(0, 80),
      expiresAtMs: this.nowFn() + CHALLENGE_TTL_MS,
    });

    return { challengeId, options };
  }

  public async finishRegistration(params: {
    ownerLogin: string;
    challengeId: string;
    response: RegistrationResponseJSON;
    label?: string;
  }): Promise<{ credentialId: string; session: WebAuthnSessionResult }> {
    const pending = this.consumeChallenge(params.challengeId, params.ownerLogin, 'register');

    const verification = await verifyRegistrationResponse({
      response: params.response,
      expectedChallenge: pending.challenge,
      expectedOrigin: this.config.origin,
      expectedRPID: this.config.rpId,
      requireUserPresence: true,
      requireUserVerification: true,
    });

    if (!verification.verified || !verification.registrationInfo) {
      throw new RedactedError('webauthn_registration_failed', 'Passkey registration verification failed', 403);
    }

    const { credential } = verification.registrationInfo;
    const label = (params.label?.trim() || pending.label || 'Owner Passkey').slice(0, 80);

    this.db.insertWebAuthnCredential({
      id: credential.id,
      ownerLogin: params.ownerLogin,
      label,
      publicKeyCose: new Uint8Array(credential.publicKey),
      counter: credential.counter,
      transports: credential.transports ?? [],
    });

    const session = this.createSession(params.ownerLogin, credential.id);
    return { credentialId: credential.id, session };
  }

  public async startAuthentication(
    ownerLogin: string,
  ): Promise<{ challengeId: string; options: PublicKeyCredentialRequestOptionsJSON }> {
    const creds = this.db.listWebAuthnCredentials(ownerLogin);
    if (creds.length === 0) {
      throw new RedactedError(
        'no_passkeys_registered',
        'No WebAuthn passkeys registered for owner; complete first-run registration first',
        409,
      );
    }

    this.pruneExpiredChallenges();

    const options = await generateAuthenticationOptions({
      rpID: this.config.rpId,
      timeout: 60_000,
      userVerification: 'required',
      allowCredentials: creds.map((c) => ({
        id: c.id,
        transports: safeParseTransports(c.transports_json),
      })),
    });

    const challengeId = crypto.randomUUID();
    this.storeChallenge(challengeId, {
      id: challengeId,
      challenge: options.challenge,
      ownerLogin,
      kind: 'login',
      expiresAtMs: this.nowFn() + CHALLENGE_TTL_MS,
    });

    return { challengeId, options };
  }

  public async finishAuthentication(params: {
    ownerLogin: string;
    challengeId: string;
    response: AuthenticationResponseJSON;
  }): Promise<{ credentialId: string; session: WebAuthnSessionResult }> {
    const pending = this.consumeChallenge(params.challengeId, params.ownerLogin, 'login');

    const stored = this.db.getWebAuthnCredentialById(params.response.id);
    if (!stored || stored.owner_login.toLowerCase() !== params.ownerLogin.toLowerCase()) {
      throw new RedactedError('unknown_credential', 'Unknown WebAuthn credential', 403);
    }

    const verification = await verifyAuthenticationResponse({
      response: params.response,
      expectedChallenge: pending.challenge,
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

    if (!verification.verified) {
      throw new RedactedError('webauthn_auth_failed', 'Passkey authentication verification failed', 403);
    }

    this.db.updateWebAuthnCredentialCounter(
      stored.id,
      verification.authenticationInfo.newCounter,
    );

    const session = this.createSession(params.ownerLogin, stored.id);
    return { credentialId: stored.id, session };
  }

  private createSession(ownerLogin: string, credentialId: string): WebAuthnSessionResult {
    const nowMs = this.nowFn();
    const ttlSec = Math.min(this.config.sessionTtlSeconds, 600);
    const expiresAt = new Date(nowMs + ttlSec * 1000).toISOString();
    const rawToken = randomTokenBase64Url(32);
    const tokenHash = sha256Hex(rawToken);
    const id = crypto.randomUUID();

    this.db.insertWebAuthnSession({
      id,
      tokenHash,
      ownerLogin,
      credentialId,
      expiresAt,
    });

    const session = this.db.getActiveWebAuthnSessionByHash(tokenHash, new Date(nowMs).toISOString());
    if (!session) {
      throw new Error('Failed to retrieve newly created WebAuthn session');
    }
    return {
      session,
      rawToken,
      setCookie: buildSessionSetCookie(rawToken, ttlSec),
    };
  }

  private consumeChallenge(
    challengeId: string,
    ownerLogin: string,
    expectedKind: 'register' | 'login',
  ): PendingChallenge {
    const pending = this.challenges.get(challengeId);
    this.challenges.delete(challengeId);
    if (!pending) {
      throw new RedactedError('invalid_challenge', 'Missing, expired, or already used WebAuthn challenge', 403);
    }
    if (pending.expiresAtMs < this.nowFn()) {
      throw new RedactedError('challenge_expired', 'WebAuthn challenge expired', 403);
    }
    if (
      pending.kind !== expectedKind ||
      pending.ownerLogin.toLowerCase() !== ownerLogin.toLowerCase()
    ) {
      throw new RedactedError('challenge_mismatch', 'WebAuthn challenge does not match request', 403);
    }
    return pending;
  }

  private storeChallenge(challengeId: string, entry: PendingChallenge): void {
    this.pruneExpiredChallenges();
    // H-28: Cap in-memory challenge map at 100 entries, evicting oldest
    while (this.challenges.size >= MAX_PENDING_CHALLENGES) {
      const oldestKey = this.challenges.keys().next().value;
      if (oldestKey === undefined) break;
      this.challenges.delete(oldestKey);
    }
    this.challenges.set(challengeId, entry);
  }

  private pruneExpiredChallenges(): void {
    const nowMs = this.nowFn();
    for (const [id, entry] of this.challenges) {
      if (entry.expiresAtMs <= nowMs) {
        this.challenges.delete(id);
      }
    }
  }
}

function safeParseTransports(jsonStr: string): AuthenticatorTransportFuture[] {
  try {
    const parsed = JSON.parse(jsonStr);
    return Array.isArray(parsed) ? (parsed as AuthenticatorTransportFuture[]) : [];
  } catch {
    return [];
  }
}
