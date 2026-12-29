import crypto from 'node:crypto';
import type { AuditLogger } from '../audit.ts';
import type { HubConfig } from '../config.ts';
import { randomTokenBase64Url, timingSafeEqualBuffers } from '../crypto.ts';
import type {
  AgentTokenBindingType,
  AgentTokenRecord,
  HubDatabase,
  SanitizedAgentTokenDto,
} from '../db.ts';
import {
  AGENT_SCOPES,
  CoreError,
  SCOPE_PRESETS,
  type Actor,
  type AgentScope,
} from '../ops/types.ts';
import { canonicalizePeerIp, type WhoIsResult } from './whois.ts';

const AGENT_TOKEN_FORMAT_RE = /^t3h_([0-9a-f]{16})\.([A-Za-z0-9_-]{43})$/;
const TOKEN_LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,79}$/;
const TOKEN_HEX_ID_RE = /^[0-9a-f]{16}$/i; // H-22: Reject 16-hex labels to prevent ID/label revoke confusion
const VALID_SCOPES = new Set<string>(AGENT_SCOPES);
const VALID_BINDING_TYPES = new Set<AgentTokenBindingType>(['stable_id', 'tag', 'owner_login']);

const HKDF_SALT = Buffer.from('t3-hub:hkdf-sha256:agent-tokens:v1', 'utf8');
const HKDF_INFO = Buffer.from('t3-hub:v1:agent_tokens:hmac', 'utf8');
const DUMMY_HASH = Buffer.alloc(32, 0);
const DEFAULT_TTL_SECONDS = 90 * 24 * 60 * 60; // 90d
const USAGE_TOUCH_INTERVAL_MS = 60_000;
export const DEFAULT_MAX_AGENT_AUTH_FAIL_BUCKETS = 5000;

export interface VerifiedAgentTokenResult {
  actor: Actor;
  token: SanitizedAgentTokenDto;
}

export interface AgentTokenAuthFailure {
  statusCode: number;
  code: string;
  message: string;
  retryAfterSeconds?: number;
}

interface RateWindow {
  windowStartMs: number;
  count: number;
}

export function parseDurationToSeconds(raw: string): number | null {
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === 'never' || trimmed === 'none' || trimmed === '0') {
    return null;
  }
  const match = /^(\d+)([smhd])$/.exec(trimmed);
  if (!match?.[1] || !match[2]) {
    throw new CoreError(
      'VALIDATION',
      'invalid_ttl',
      'ttl must be a duration like 24h, 7d, 30d, 90d, 365d, or "never"',
      400,
    );
  }
  const amount = Number.parseInt(match[1], 10);
  if (!Number.isFinite(amount) || amount < 1) {
    throw new CoreError('VALIDATION', 'invalid_ttl', 'ttl duration must be positive', 400);
  }
  const unit = match[2];
  const multiplier =
    unit === 's' ? 1 : unit === 'm' ? 60 : unit === 'h' ? 3600 : 86400;
  const seconds = amount * multiplier;
  if (seconds > 10 * 365 * 86400) {
    throw new CoreError('VALIDATION', 'invalid_ttl', 'ttl exceeds maximum allowed duration (10y)', 400);
  }
  return seconds;
}

export class AgentTokenService {
  private readonly db: HubDatabase;
  private readonly audit: AuditLogger;
  private readonly tokenAuthKey: Buffer;
  private readonly nowFn: () => number;
  private readonly readLimitPerMin: number;
  private readonly writeLimitPerMin: number;
  private readonly authFailLimitPerMin: number;
  private readonly maxAuthFailBuckets: number;
  private authFailPruneCounter = 0;

  private readonly authFailBuckets = new Map<string, RateWindow>();
  private readonly tokenReadBuckets = new Map<string, RateWindow>();
  private readonly tokenWriteBuckets = new Map<string, RateWindow>();
  private readonly lastTouchedByToken = new Map<string, { atMs: number; ip: string }>();

  constructor(deps: {
    config: HubConfig;
    db: HubDatabase;
    audit: AuditLogger;
    nowFn?: () => number;
    maxAuthFailBuckets?: number;
  }) {
    this.db = deps.db;
    this.audit = deps.audit;
    this.nowFn = deps.nowFn ?? (() => Date.now());
    this.readLimitPerMin = deps.config.agentRateLimitReadPerMin ?? 120;
    this.writeLimitPerMin = deps.config.agentRateLimitWritePerMin ?? 30;
    this.authFailLimitPerMin = deps.config.agentAuthFailLimitPerMin ?? 20;
    const rawMaxFailBuckets =
      deps.maxAuthFailBuckets ??
      deps.config.maxAgentAuthFailBuckets ??
      DEFAULT_MAX_AGENT_AUTH_FAIL_BUCKETS;
    this.maxAuthFailBuckets =
      Number.isFinite(rawMaxFailBuckets) && rawMaxFailBuckets >= 10
        ? Math.floor(rawMaxFailBuckets)
        : DEFAULT_MAX_AGENT_AUTH_FAIL_BUCKETS;

    if (deps.config.masterKey.length !== 32) {
      throw new Error('AgentTokenService requires a 32-byte masterKey');
    }
    this.tokenAuthKey = Buffer.from(
      crypto.hkdfSync('sha256', deps.config.masterKey, HKDF_SALT, HKDF_INFO, 32),
    );
  }

  public close(): void {
    this.tokenAuthKey.fill(0);
    this.authFailBuckets.clear();
    this.tokenReadBuckets.clear();
    this.tokenWriteBuckets.clear();
    this.lastTouchedByToken.clear();
  }

  public getAuthFailBucketCount(): number {
    return this.authFailBuckets.size;
  }

  public getMaxAuthFailBuckets(): number {
    return this.maxAuthFailBuckets;
  }

  private computeSecretHash(salt: string, id: string, secret: string): string {
    return crypto
      .createHmac('sha256', this.tokenAuthKey)
      .update(`${salt}:${id}:${secret}`, 'utf8')
      .digest('hex');
  }

  private consumeRateBucket(
    map: Map<string, RateWindow>,
    key: string,
    limit: number,
  ): { allowed: boolean; retryAfterSeconds: number } {
    const now = this.nowFn();
    const existing = map.get(key);
    if (!existing || now - existing.windowStartMs >= 60_000) {
      map.delete(key);
      map.set(key, { windowStartMs: now, count: 1 });
      return { allowed: true, retryAfterSeconds: 0 };
    }
    if (existing.count >= limit) {
      map.delete(key);
      map.set(key, existing);
      const remainingMs = Math.max(1000, 60_000 - (now - existing.windowStartMs));
      return { allowed: false, retryAfterSeconds: Math.ceil(remainingMs / 1000) };
    }
    existing.count += 1;
    map.delete(key);
    map.set(key, existing);
    return { allowed: true, retryAfterSeconds: 0 };
  }

  private pruneAndCapAuthFailBuckets(now: number, protectedKey?: string): void {
    for (const [k, win] of this.authFailBuckets) {
      if (now - win.windowStartMs >= 60_000 && k !== protectedKey) {
        this.authFailBuckets.delete(k);
      }
    }

    while (this.authFailBuckets.size > this.maxAuthFailBuckets) {
      // Prefer evicting oldest single-hit rotating-IP entries before active repeated attackers
      let victimKey: string | undefined;
      for (const [k, win] of this.authFailBuckets) {
        if (k === protectedKey) continue;
        if (win.count <= 1) {
          victimKey = k;
          break;
        }
      }
      if (victimKey === undefined) {
        for (const k of this.authFailBuckets.keys()) {
          if (k !== protectedKey) {
            victimKey = k;
            break;
          }
        }
      }
      if (victimKey === undefined) break;
      this.authFailBuckets.delete(victimKey);
    }
  }

  private canonicalIpKey(peerIp: string): string {
    return canonicalizePeerIp(peerIp) ?? peerIp.trim().toLowerCase();
  }

  /**
   * P1-1 + P2-3: Per-IP failure rate limit ONLY (never a global failure bucket that
   * lets an attacker on one IP lock out valid t3h_ agent tokens on other IPs).
   * Called ONLY after cryptographic token verification fails, so valid t3h_ tokens
   * are NEVER blocked by failure-bucket exhaustion.
   */
  private handleFailedAuthAttempt(
    peerIp: string,
    failure: AgentTokenAuthFailure,
  ): { ok: false; failure: AgentTokenAuthFailure } {
    const ipKey = this.canonicalIpKey(peerIp);
    const now = this.nowFn();
    const existing = this.authFailBuckets.get(ipKey);
    if (existing && now - existing.windowStartMs < 60_000 && existing.count >= this.authFailLimitPerMin) {
      // Keep active limited attacker fresh in LRU order
      this.authFailBuckets.delete(ipKey);
      this.authFailBuckets.set(ipKey, existing);
      const remainingMs = Math.max(1000, 60_000 - (now - existing.windowStartMs));
      return {
        ok: false,
        failure: {
          statusCode: 429,
          code: 'rate_limited',
          message: 'Too many failed agent authentication attempts',
          retryAfterSeconds: Math.ceil(remainingMs / 1000),
        },
      };
    }
    this.consumeRateBucket(this.authFailBuckets, ipKey, this.authFailLimitPerMin + 1000);
    this.authFailPruneCounter += 1;
    const pruneInterval = Math.max(1, Math.min(250, Math.floor(this.maxAuthFailBuckets / 4)));
    if (
      this.authFailPruneCounter >= pruneInterval ||
      this.authFailBuckets.size > this.maxAuthFailBuckets
    ) {
      this.authFailPruneCounter = 0;
      this.pruneAndCapAuthFailBuckets(now, ipKey);
    }
    return { ok: false, failure };
  }

  /**
   * H-21: Returns the set of token IDs consisting of `rootTokenId` and all of its
   * descendants (`parent_token_id` subtree), terminating safely even on cycles.
   */
  private getOwnedTokenSubtreeIds(rootTokenId: string): Set<string> {
    const allRows = this.db.listAgentTokens(true);
    const childrenByParent = new Map<string, string[]>();
    for (const row of allRows) {
      if (!row.parent_token_id) continue;
      let list = childrenByParent.get(row.parent_token_id);
      if (!list) {
        list = [];
        childrenByParent.set(row.parent_token_id, list);
      }
      list.push(row.id);
    }

    const owned = new Set<string>([rootTokenId]);
    const queue: string[] = [rootTokenId];
    while (queue.length > 0) {
      const current = queue.shift()!;
      const children = childrenByParent.get(current);
      if (!children) continue;
      for (const childId of children) {
        if (!owned.has(childId)) {
          owned.add(childId);
          queue.push(childId);
        }
      }
    }
    return owned;
  }

  public listTokens(includeRevoked = true, actor?: Actor): { tokens: SanitizedAgentTokenDto[] } {
    const nowMs = this.nowFn();
    let rows = this.db.listAgentTokens(includeRevoked);
    // H-21: token:admin agent actors can list ONLY themselves and their own descendants
    if (actor?.kind === 'agent-token') {
      if (!actor.tokenId) {
        rows = [];
      } else {
        const owned = this.getOwnedTokenSubtreeIds(actor.tokenId);
        rows = rows.filter((row) => owned.has(row.id));
      }
    }
    return {
      tokens: rows.map((row) => this.db.toAgentTokenDto(row, nowMs)),
    };
  }

  public resolveToken(idOrLabel: string): AgentTokenRecord | null {
    return this.db.getAgentTokenById(idOrLabel) ?? this.db.getAgentTokenByLabel(idOrLabel);
  }

  /**
   * H-21: Resolves a token for revocation and enforces that agent actors can revoke
   * ONLY themselves or their own descendants (`parent_token_id` subtree).
   */
  public resolveTokenForActor(actor: Actor, idOrLabel: string): AgentTokenRecord {
    const existing = this.resolveToken(idOrLabel);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'token_not_found', `Agent token "${idOrLabel}" not found`, 404);
    }
    if (actor.kind === 'agent-token') {
      const owned = actor.tokenId ? this.getOwnedTokenSubtreeIds(actor.tokenId) : new Set<string>();
      if (!owned.has(existing.id)) {
        this.audit.record({
          actor: actor.id,
          action: 'token.revoke',
          target: existing.id,
          outcome: 'denied',
          detail: {
            reason: 'token_revoke_out_of_scope',
            targetLabel: existing.label,
            callerTokenId: actor.tokenId ?? null,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'token_revoke_out_of_scope',
          'Agent tokens may only revoke themselves or their own descendant tokens',
          403,
        );
      }
    }
    return existing;
  }

  /**
   * P2-4: Identifies worker tags — `tag:t3-worker`, `tag:t3-worker-*` prefix, OR any
   * currently active (unrevoked, unexpired) worker join token's `allowed_tag`.
   */
  public isWorkerTag(tag: string, nowMs = this.nowFn()): boolean {
    if (tag === 'tag:t3-worker' || tag.startsWith('tag:t3-worker-')) {
      return true;
    }
    const workerTokens = this.db.listWorkerJoinTokens();
    return workerTokens.some(
      (wt) =>
        wt.revoked_at === null &&
        Date.parse(wt.expires_at) > nowMs &&
        wt.allowed_tag === tag,
    );
  }

  public validateMintInput(actor: Actor, input: Record<string, unknown>): {
    label: string;
    bindingType: AgentTokenBindingType;
    bindingValue: string;
    scopes: AgentScope[];
    expiresAt: string | null;
    parentTokenId: string | null;
  } {
    const label = typeof input['label'] === 'string' ? input['label'].trim() : '';
    if (!label || !TOKEN_LABEL_RE.test(label)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_label',
        'label is required (1-80 chars, alphanumeric plus . _ : @ -)',
        400,
      );
    }
    // H-22: Reject 16-hex token labels to prevent ID/label revoke confusion
    if (TOKEN_HEX_ID_RE.test(label)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_label_hex_id',
        'Token label must not be a 16-character hexadecimal string (reserved for token IDs)',
        400,
      );
    }

    if (this.db.getAgentTokenByLabel(label)) {
      throw new CoreError(
        'CONFLICT',
        'label_conflict',
        `Agent token label "${label}" is already in use`,
        409,
      );
    }

    const rawBindingType =
      typeof input['bindingType'] === 'string'
        ? input['bindingType'].trim()
        : typeof input['bindType'] === 'string'
          ? input['bindType'].trim()
          : '';
    if (!VALID_BINDING_TYPES.has(rawBindingType as AgentTokenBindingType)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_binding_type',
        'bindingType must be one of: stable_id, tag, owner_login',
        400,
      );
    }
    const bindingType = rawBindingType as AgentTokenBindingType;

    const rawBindingValue =
      typeof input['bindingValue'] === 'string'
        ? input['bindingValue'].trim()
        : typeof input['bindValue'] === 'string'
          ? input['bindValue'].trim()
          : '';
    if (!rawBindingValue || rawBindingValue.length > 200) {
      throw new CoreError(
        'VALIDATION',
        'invalid_binding_value',
        'bindingValue is required and must be 1-200 characters',
        400,
      );
    }
    const bindingValue =
      bindingType === 'owner_login' ? rawBindingValue.toLowerCase() : rawBindingValue;

    if (bindingType === 'tag' && !bindingValue.startsWith('tag:')) {
      throw new CoreError(
        'VALIDATION',
        'invalid_binding_value',
        'When bindingType is "tag", bindingValue must start with "tag:"',
        400,
      );
    }

    // Resolve scopes from explicit array or named preset (default: orchestrator)
    let scopes: AgentScope[];
    if (Array.isArray(input['scopes']) && input['scopes'].length > 0) {
      const deduped = new Set<AgentScope>();
      for (const s of input['scopes']) {
        if (typeof s !== 'string' || !VALID_SCOPES.has(s)) {
          throw new CoreError(
            'VALIDATION',
            'invalid_scope',
            `Invalid scope "${String(s)}". Allowed: ${AGENT_SCOPES.join(', ')}`,
            400,
          );
        }
        deduped.add(s as AgentScope);
      }
      scopes = [...deduped];
    } else {
      const presetName =
        typeof input['preset'] === 'string' && input['preset'].trim()
          ? input['preset'].trim()
          : 'orchestrator';
      const presetScopes = SCOPE_PRESETS[presetName];
      if (!presetScopes) {
        throw new CoreError(
          'VALIDATION',
          'invalid_preset',
          `Unknown scope preset "${presetName}". Allowed: ${Object.keys(SCOPE_PRESETS).join(', ')}`,
          400,
        );
      }
      scopes = [...presetScopes];
    }

    if (scopes.length === 0) {
      throw new CoreError('VALIDATION', 'invalid_scope', 'At least one scope is required', 400);
    }

    const nowMs = this.nowFn();

    // P2-4: Hard security invariant — tag:t3-worker, tag:t3-worker-*, and active worker allowedTags
    // may NEVER receive non-read agent scopes.
    if (
      bindingType === 'tag' &&
      this.isWorkerTag(bindingValue, nowMs) &&
      scopes.some((s) => s !== 'read')
    ) {
      throw new CoreError(
        'VALIDATION',
        'worker_tag_scope_denied',
        `Tokens bound to worker tag "${bindingValue}" may only grant the "read" scope`,
        400,
      );
    }

    // Resolve expiry first so agent-token parent checks can validate both binding & expiry
    let expiresAt: string | null;
    if (input['expiresAt'] === null) {
      expiresAt = null;
    } else if (typeof input['expiresAt'] === 'string' && input['expiresAt'].trim()) {
      const parsed = Date.parse(input['expiresAt'].trim());
      if (Number.isNaN(parsed) || parsed <= nowMs) {
        throw new CoreError(
          'VALIDATION',
          'invalid_expires_at',
          'expiresAt must be a valid future ISO timestamp or null',
          400,
        );
      }
      expiresAt = new Date(parsed).toISOString();
    } else if (typeof input['ttlSeconds'] === 'number') {
      if (!Number.isFinite(input['ttlSeconds']) || input['ttlSeconds'] < 60) {
        throw new CoreError('VALIDATION', 'invalid_ttl', 'ttlSeconds must be >= 60', 400);
      }
      expiresAt = new Date(nowMs + Math.floor(input['ttlSeconds']) * 1000).toISOString();
    } else if (typeof input['ttl'] === 'string' && input['ttl'].trim()) {
      const secs = parseDurationToSeconds(input['ttl']);
      expiresAt = secs === null ? null : new Date(nowMs + secs * 1000).toISOString();
    } else {
      expiresAt = new Date(nowMs + DEFAULT_TTL_SECONDS * 1000).toISOString();
    }

    // P1-3: Prevent token:admin child token escalation (scope, token:admin, binding, and expiry)
    let parentTokenId: string | null = null;
    if (actor.kind === 'agent-token') {
      const parentRow = actor.tokenId ? this.db.getAgentTokenById(actor.tokenId) : null;
      if (!parentRow) {
        throw new CoreError(
          'FORBIDDEN',
          'parent_token_not_found',
          'Caller agent token record could not be verified',
          403,
        );
      }
      parentTokenId = parentRow.id;

      // 1. Scope subset check (cannot mint scopes not held by caller)
      const callerScopes = new Set(actor.scopes ?? []);
      const escalated = scopes.filter((s) => !callerScopes.has(s));
      if (escalated.length > 0) {
        this.audit.record({
          actor: actor.id,
          action: 'token.mint',
          target: label,
          outcome: 'denied',
          detail: {
            reason: 'privilege_escalation_forbidden',
            requestedEscalatedScopes: escalated,
            tokenId: actor.tokenId,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'privilege_escalation_forbidden',
          `Cannot mint scopes not held by caller: ${escalated.join(', ')}`,
          403,
        );
      }

      // 2. Reject minting token:admin from an agent actor (only passkey/local-admin may grant token:admin)
      if (scopes.includes('token:admin')) {
        this.audit.record({
          actor: actor.id,
          action: 'token.mint',
          target: label,
          outcome: 'denied',
          detail: {
            reason: 'token_admin_requires_owner_auth',
            tokenId: actor.tokenId,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'token_admin_requires_owner_auth',
          'Only owner passkey or local-admin actors may mint tokens with the "token:admin" scope',
          403,
        );
      }

      // 3. Child binding_type & binding_value MUST equal parent's binding
      const parentBindVal =
        parentRow.binding_type === 'owner_login'
          ? parentRow.binding_value.toLowerCase()
          : parentRow.binding_value;
      if (bindingType !== parentRow.binding_type || bindingValue !== parentBindVal) {
        this.audit.record({
          actor: actor.id,
          action: 'token.mint',
          target: label,
          outcome: 'denied',
          detail: {
            reason: 'binding_escalation_forbidden',
            parentBinding: `${parentRow.binding_type}=${parentRow.binding_value}`,
            requestedBinding: `${bindingType}=${bindingValue}`,
            tokenId: actor.tokenId,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'binding_escalation_forbidden',
          'Agent-minted child tokens must keep the exact same bindingType and bindingValue as their parent token',
          403,
        );
      }

      // 4. Child expiresAt MUST be non-null and <= parent.expiresAt
      if (expiresAt === null) {
        this.audit.record({
          actor: actor.id,
          action: 'token.mint',
          target: label,
          outcome: 'denied',
          detail: {
            reason: 'expiry_escalation_forbidden',
            parentExpiresAt: parentRow.expires_at,
            requestedExpiresAt: null,
            tokenId: actor.tokenId,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'expiry_escalation_forbidden',
          'Agent-minted child tokens must have a finite expiry (never/null is forbidden)',
          403,
        );
      }
      if (parentRow.expires_at !== null && Date.parse(expiresAt) > Date.parse(parentRow.expires_at)) {
        this.audit.record({
          actor: actor.id,
          action: 'token.mint',
          target: label,
          outcome: 'denied',
          detail: {
            reason: 'expiry_escalation_forbidden',
            parentExpiresAt: parentRow.expires_at,
            requestedExpiresAt: expiresAt,
            tokenId: actor.tokenId,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'expiry_escalation_forbidden',
          `Agent-minted child token expiry (${expiresAt}) cannot exceed parent token expiry (${parentRow.expires_at})`,
          403,
        );
      }
    }

    return { label, bindingType, bindingValue, scopes, expiresAt, parentTokenId };
  }

  public mintToken(
    actor: Actor,
    input: Record<string, unknown>,
  ): { token: string; record: SanitizedAgentTokenDto } {
    const validated = this.validateMintInput(actor, input);
    const id = crypto.randomBytes(8).toString('hex');
    const secret = randomTokenBase64Url(32); // 43 base64url chars
    const salt = crypto.randomBytes(16).toString('hex');
    const secretHash = this.computeSecretHash(salt, id, secret);
    const createdAt = new Date(this.nowFn()).toISOString();

    const row = this.db.insertAgentToken({
      id,
      label: validated.label,
      salt,
      secretHash,
      scopes: validated.scopes,
      bindingType: validated.bindingType,
      bindingValue: validated.bindingValue,
      parentTokenId: validated.parentTokenId,
      createdBy: actor.id,
      createdAt,
      expiresAt: validated.expiresAt,
    });

    const dto = this.db.toAgentTokenDto(row, this.nowFn());
    this.audit.record({
      actor: actor.id,
      action: 'token.mint',
      target: row.id,
      outcome: 'ok',
      detail: {
        label: row.label,
        bindingType: row.binding_type,
        bindingValue: row.binding_value,
        parentTokenId: row.parent_token_id,
        scopes: dto.scopes,
        expiresAt: row.expires_at,
        actorKind: actor.kind,
      },
    });

    return {
      token: `t3h_${id}.${secret}`,
      record: dto,
    };
  }

  public revokeToken(
    actor: Actor,
    idOrLabel: string,
  ): { revoked: boolean; token: SanitizedAgentTokenDto; cascadedRevokedIds: string[] } {
    const existing = this.resolveTokenForActor(actor, idOrLabel);

    const nowIso = new Date(this.nowFn()).toISOString();
    const cascade = this.db.revokeAgentTokenCascade(existing.id, actor.id, nowIso);
    for (const revokedId of [existing.id, ...cascade.cascadedRevokedIds]) {
      this.tokenReadBuckets.delete(revokedId);
      this.tokenWriteBuckets.delete(revokedId);
      this.lastTouchedByToken.delete(revokedId);
    }
    const updated = this.db.getAgentTokenById(existing.id) ?? existing;

    this.audit.record({
      actor: actor.id,
      action: 'token.revoke',
      target: existing.id,
      outcome: 'ok',
      detail: {
        label: existing.label,
        alreadyRevoked: !cascade.rootRevoked,
        cascadedRevokedIds: cascade.cascadedRevokedIds,
        actorKind: actor.kind,
      },
    });

    return {
      revoked: true,
      token: this.db.toAgentTokenDto(updated, this.nowFn()),
      cascadedRevokedIds: cascade.cascadedRevokedIds,
    };
  }

  /**
   * Verifies a Path 1 Bearer `t3h_<id>.<secret>` token against HKDF-HMAC hash,
   * revocation, expiry, mandatory Tailscale WhoIs caller binding, and rate limits.
   *
   * NEVER falls back to cookie or owner WhoIs authentication.
   */
  public verifyBearerToken(
    rawToken: string,
    whois: WhoIsResult,
    isMutating: boolean,
  ): { ok: true; value: VerifiedAgentTokenResult } | { ok: false; failure: AgentTokenAuthFailure } {
    // P1-1: Verify cryptographic token format & HKDF-HMAC FIRST so valid t3h_ tokens
    // are NEVER locked out by failure-bucket exhaustion from other IPs or invalid attempts.
    const match = AGENT_TOKEN_FORMAT_RE.exec(rawToken.trim());
    if (!match?.[1] || !match[2]) {
      // Constant-time dummy work
      const dummy = crypto.createHmac('sha256', this.tokenAuthKey).update('invalid').digest();
      timingSafeEqualBuffers(dummy, DUMMY_HASH);
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 401,
        code: 'invalid_agent_token',
        message: 'Invalid agent token format',
      });
    }

    const [, tokenId, secret] = match;
    const row = this.db.getAgentTokenById(tokenId);
    if (!row) {
      const dummy = crypto.createHmac('sha256', this.tokenAuthKey).update(`missing:${tokenId}`).digest();
      timingSafeEqualBuffers(dummy, DUMMY_HASH);
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 401,
        code: 'invalid_agent_token',
        message: 'Invalid agent token',
      });
    }

    const expectedHashHex = this.computeSecretHash(row.salt, row.id, secret);
    const hashValid = timingSafeEqualBuffers(
      Buffer.from(expectedHashHex, 'hex'),
      Buffer.from(row.secret_hash, 'hex'),
    );
    if (!hashValid) {
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 401,
        code: 'invalid_agent_token',
        message: 'Invalid agent token',
      });
    }

    if (row.revoked_at !== null) {
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 401,
        code: 'token_revoked',
        message: 'Agent token has been revoked',
      });
    }

    // H-34: Defense in depth — verify no ancestor token in parent_token_id chain is revoked
    if (row.parent_token_id !== null && this.db.hasRevokedAncestorAgentToken(row.id)) {
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 401,
        code: 'token_revoked',
        message: 'Agent token ancestor has been revoked',
      });
    }

    const nowMs = this.nowFn();
    if (row.expires_at !== null && Date.parse(row.expires_at) <= nowMs) {
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 401,
        code: 'token_expired',
        message: 'Agent token has expired',
      });
    }

    const dto = this.db.toAgentTokenDto(row, nowMs);
    const scopes = dto.scopes.filter((s): s is AgentScope => VALID_SCOPES.has(s));

    // Mandatory Tailscale WhoIs caller binding verification
    let bindingMatched = false;
    if (row.binding_type === 'stable_id') {
      bindingMatched =
        whois.nodeStableId.length > 0 && whois.nodeStableId === row.binding_value;
    } else if (row.binding_type === 'tag') {
      const workerScopeViolation =
        this.isWorkerTag(row.binding_value, nowMs) && scopes.some((s) => s !== 'read');
      bindingMatched = !workerScopeViolation && whois.nodeTags.includes(row.binding_value);
    } else if (row.binding_type === 'owner_login') {
      bindingMatched =
        whois.nodeTags.length === 0 &&
        whois.userLogin !== null &&
        whois.userLogin.toLowerCase() === row.binding_value.toLowerCase();
    }

    if (!bindingMatched) {
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 403,
        code: 'token_binding_mismatch',
        message: `Caller Tailscale identity does not satisfy token ${row.binding_type} binding`,
      });
    }

    // H-23: Hard worker-tag write invariant across ALL binding types (stable_id, tag, owner_login):
    // deny any non-read scope whenever ANY whois.nodeTags entry matches a worker tag!
    if (
      scopes.some((s) => s !== 'read') &&
      whois.nodeTags.some((tag) => this.isWorkerTag(tag, nowMs))
    ) {
      return this.handleFailedAuthAttempt(whois.peerIp, {
        statusCode: 403,
        code: 'worker_tag_scope_denied',
        message: 'Nodes carrying a worker tag may only use read-only agent tokens',
      });
    }

    // Per-token request rate limit
    const reqLimit = isMutating
      ? this.consumeRateBucket(this.tokenWriteBuckets, row.id, this.writeLimitPerMin)
      : this.consumeRateBucket(this.tokenReadBuckets, row.id, this.readLimitPerMin);
    if (!reqLimit.allowed) {
      return {
        ok: false,
        failure: {
          statusCode: 429,
          code: 'rate_limited',
          message: 'Agent token request rate limit exceeded',
          retryAfterSeconds: reqLimit.retryAfterSeconds,
        },
      };
    }

    // Update last_used_at / last_used_ip immediately on first use or IP change, throttled to 60s otherwise
    const lastTouch = this.lastTouchedByToken.get(row.id);
    if (
      !lastTouch ||
      row.last_used_at === null ||
      lastTouch.ip !== whois.peerIp ||
      nowMs - lastTouch.atMs >= USAGE_TOUCH_INTERVAL_MS
    ) {
      const nowIso = new Date(nowMs).toISOString();
      this.db.touchAgentTokenUsage(row.id, nowIso, whois.peerIp);
      this.lastTouchedByToken.set(row.id, { atMs: nowMs, ip: whois.peerIp });
      dto.lastUsedAt = nowIso;
      dto.lastUsedIp = whois.peerIp;
    }

    const nodeLabel = whois.nodeName || whois.nodeStableId || whois.peerIp;
    const actor: Actor = {
      kind: 'agent-token',
      id: `token:${row.label}@${nodeLabel}`,
      label: row.label,
      tokenId: row.id,
      nodeName: whois.nodeName || whois.nodeStableId,
      nodeStableId: whois.nodeStableId,
      peerIp: whois.peerIp,
      scopes,
    };

    return { ok: true, value: { actor, token: dto } };
  }
}
