import crypto from 'node:crypto';
import type { AuditLogger } from '../audit.ts';
import {
  validateEnvironmentUrl,
  type DnsLookupFn,
  type UrlGuardOptions,
} from '../auth/url-guard.ts';
import { queryTailscaledBackendState, type WhoIsProvider } from '../auth/whois.ts';
import type { HubConfig } from '../config.ts';
import type {
  EnvironmentEndpointRecord,
  EnvironmentRecord,
  HubDatabase,
  MeshEdgeStateRecord,
  PeerAccessLevel,
  PendingActionRecord,
} from '../db.ts';
import { RedactedError, formatShortErrorCode, sanitizeErrorMessage } from '../redact.ts';
import type {
  AuthAccessSnapshot,
  DpopAuthContext,
  PeerLinkSummary,
  T3Client,
} from '../t3/client.ts';
import { importDpopKeyPair } from '../t3/dpop.ts';
import { HUB_VERSION } from '../version.ts';
import { planAndApplyDeviceEnvPolicyLinks } from '../routes/onboard-scope.ts';
import {
  compileEdgeAccess,
  getEdgeOverrideSource,
  isEdgeOverrideUnexpired,
} from './policy-compiler.ts';
import {
  classifyAccessDrift,
  classifyEndpointHealth,
  computeEffectiveEdgeExpiryMs,
  DEFAULT_ROUTE_VERIFY_TTL_MS,
  isEdgeDueForProactiveRenewal,
  isEnvironmentVersionAllowed,
  isRouteAuthVerificationFresh,
  isTrustTierAllowedForTransport,
  isValidPeerAccessLevel,
  parseEnvironmentEgressZones,
  selectControlEndpoint,
  selectPeerEndpoints,
  TRANSPORT_PRIORITY,
} from './policy.ts';

export type HealthcheckFetchFn = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal },
) => Promise<{ ok: boolean; status: number }>;

export type TailscaledStatusFn = () => Promise<string | null>;

export interface ReconcileOptions {
  envId?: string;
  forceRelink?: boolean;
  forceEdges?: Array<{ sourceEnvId: string; targetEnvId: string }>;
  approveUpgrades?: boolean;
  actor?: string;
}

interface MergedReconcileOptions {
  allEnvs: boolean;
  envIds: Set<string>;
  forceRelink: boolean;
  forceEdges: Map<string, { sourceEnvId: string; targetEnvId: string }>;
  approveUpgrades: boolean;
  actor: string;
}

export interface ReconcileCycleResult {
  startedAt: string;
  completedAt: string;
  durationMs: number;
  probedHosts: number;
  onlineHosts: number;
  drainedPendingActions: number;
  renewedHubTokens: number;
  reapedWorkers: string[];
  linkedEdges: number;
  relinkedEdges: number;
  unlinkedEdges: number;
  revokedOrphans: number;
  driftReasons: string[];
  livenessPingSent: boolean;
  driftPingKind: 'none' | 'ok' | 'fail';
}

export interface ReconcilerStatus {
  running: boolean;
  cyclesTotal: number;
  lastDurationMs: number;
  lastCycle: ReconcileCycleResult | null;
  lastLivenessPingAt: string | null;
  lastDriftPingAt: string | null;
  lastDriftStatus: 'ok' | 'fail' | 'unknown';
  driftReasons: string[];
  nextPollMs: number;
}

export interface MeshReconcilerDeps {
  config: HubConfig;
  db: HubDatabase;
  audit: AuditLogger;
  t3Client: T3Client;
  whois?: WhoIsProvider;
  dnsLookup?: DnsLookupFn;
  localIps?: readonly string[];
  pingFetchFn?: HealthcheckFetchFn;
  tailscaledStatusFn?: TailscaledStatusFn;
  nowFn?: () => number;
}

const PROBE_CONCURRENCY = 8;
const ROUTE_PROBE_CONCURRENCY = 4; // H-08: bounded per-env route probe concurrency
const RETENTION_SWEEP_INTERVAL_MS = 24 * 60 * 60 * 1000; // H-37: at most once per 24h
const DEFAULT_MIN_RECONCILE_SPACING_MS = 5_000; // H-40: default 5s spacing between queued reruns
const HUB_DPOP_RENEW_BEFORE_MS = 15 * 60 * 1000; // 15m before 1h expiry
const HUB_DPOP_WINDOW_ALERT_MS = 7 * 24 * 60 * 60 * 1000; // 7d lockout warning
const EDGE_EXPIRY_DRIFT_MS = 5 * 24 * 60 * 60 * 1000; // 5d drift alert
const ALWAYS_ON_OFFLINE_DRIFT_MS = 15 * 60 * 1000; // 15m
const EDGE_ERROR_DRIFT_MS = 30 * 60 * 1000; // 30m
const PENDING_REVOCATION_STUCK_MS = 24 * 60 * 60 * 1000; // 24h
const DEFAULT_CYCLE_DEADLINE_MS = 5 * 60 * 1000; // 5m overall per-cycle deadline (P2-6)
const ORPHAN_GC_GRACE_WINDOW_MS = 120 * 1000; // 120s grace window for Bug 5 timeout vs GC race
const EDGE_BACKOFF_SCHEDULE_MS = [30_000, 60_000, 300_000, 900_000] as const; // 30s -> 60s -> 5m -> 15m

function computeEdgeBackoffMs(attemptCount: number): number {
  const idx = Math.min(Math.max(0, attemptCount - 1), EDGE_BACKOFF_SCHEDULE_MS.length - 1);
  return EDGE_BACKOFF_SCHEDULE_MS[idx]!;
}

type LinkableAccess = Exclude<PeerAccessLevel, 'none'>;

function extractMcpSessionIds(snapshot: AuthAccessSnapshot, hubSessionId: string | null): Set<string> {
  const ids = new Set<string>();
  for (const s of snapshot.clientSessions) {
    const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
    if (!sid || sid === hubSessionId || s['current'] === true) continue;
    const subject = typeof s['subject'] === 'string' ? s['subject'] : '';
    const method = typeof s['method'] === 'string' ? s['method'] : '';
    const client =
      s['client'] && typeof s['client'] === 'object'
        ? (s['client'] as Record<string, unknown>)
        : null;
    const deviceType = typeof client?.['deviceType'] === 'string' ? client['deviceType'] : '';
    if (subject === 'mcp-client' || method === 'bearer-access-token' || deviceType === 'bot') {
      ids.add(sid);
    }
  }
  return ids;
}

function getClientLabel(session: Record<string, unknown>): string {
  const client =
    session['client'] && typeof session['client'] === 'object'
      ? (session['client'] as Record<string, unknown>)
      : null;
  return typeof client?.['label'] === 'string' ? client['label'] : '';
}

function isMcpSessionAttributedToSourceLabel(
  session: Record<string, unknown>,
  sourceLabel: string,
): boolean {
  if (session['subject'] !== 'mcp-client') return false;
  const label = getClientLabel(session);
  return label === `T3 Code · ${sourceLabel}` || label === `Link · ${sourceLabel}`;
}

/**
 * Returns the set of session IDs on `envId` that are legitimately attributed to a LIVE,
 * non-quarantined, non-decommissioning peer source via `mesh_edge_state` or `issued_sessions`.
 * Used by hardened Lockdown (P2-4) so unknown/orphaned/removed-host `mcp-client` tokens
 * are NEVER silently preserved!
 */
export function getAttributedLivePeerSessionIds(db: HubDatabase, envId: string): Set<string> {
  const livePeerIds = new Set(
    db
      .listEnvironments()
      .filter((e) => e.status !== 'quarantined' && e.status !== 'decommissioning')
      .map((e) => e.id),
  );
  const attributed = new Set<string>();

  for (const edge of db.listMeshEdgeStatesByTarget(envId)) {
    if (edge.target_session_id && livePeerIds.has(edge.source_env_id)) {
      attributed.add(edge.target_session_id);
    }
  }
  for (const issued of db.listIssuedSessions({ envId, kind: 'peer-link', onlyActive: true })) {
    if (issued.source_env_id && livePeerIds.has(issued.source_env_id)) {
      attributed.add(issued.session_id);
    }
  }
  return attributed;
}

function isLoopbackUrl(urlStr: string): boolean {
  try {
    const u = new URL(urlStr);
    return u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '::1';
  } catch {
    return false;
  }
}

/**
 * H-19: Normalize URL origin (scheme + host + non-default port, no trailing slash)
 * so benign URL normalization differences never cause spurious relink churn.
 */
export function normalizeOriginForCompare(rawUrl: string): string {
  try {
    return new URL(rawUrl.trim()).origin.toLowerCase();
  } catch {
    return rawUrl.trim().replace(/\/+$/, '').toLowerCase();
  }
}

const EXPLICIT_OAUTH_REAUTH_ERRORS = new Set([
  'invalid_grant',
  'invalid_token',
  'unauthorized_client',
]);

/**
 * H-41: Narrow OAuth reauth classification to explicit `invalid_grant` / `invalid_token` /
 * `unauthorized_client` (plus 401 `invalid_credential`) — NEVER generic HTTP 400!
 */
export function isOAuthReauthError(err: unknown): boolean {
  if (!(err instanceof RedactedError) || err.code !== 'renewal_failed') {
    return false;
  }
  const status = err.upstreamStatus;
  if (status !== undefined && status !== 400 && status !== 401) {
    return false;
  }
  if (typeof err.oauthError === 'string' && err.oauthError.length > 0) {
    const normalized = err.oauthError.toLowerCase();
    if (EXPLICIT_OAUTH_REAUTH_ERRORS.has(normalized)) return true;
    if (status === 401 && normalized === 'invalid_credential') return true;
    return false;
  }
  if (/\b(?:invalid_grant|invalid_token|unauthorized_client)\b/i.test(err.message)) {
    return true;
  }
  if (status === 401 && /\binvalid_credential\b/i.test(err.message)) {
    return true;
  }
  return false;
}

function toMergedOptions(opts: ReconcileOptions): MergedReconcileOptions {
  const forceEdges = new Map<string, { sourceEnvId: string; targetEnvId: string }>();
  for (const e of opts.forceEdges ?? []) {
    forceEdges.set(`${e.sourceEnvId}:${e.targetEnvId}`, e);
  }
  const envIds = new Set<string>();
  if (opts.envId) envIds.add(opts.envId);
  return {
    allEnvs: !opts.envId,
    envIds,
    forceRelink: opts.forceRelink === true,
    forceEdges,
    approveUpgrades: opts.approveUpgrades === true,
    actor: opts.actor ?? 'reconciler',
  };
}

function mergeReconcileOptions(target: MergedReconcileOptions, incoming: ReconcileOptions): void {
  if (!incoming.envId) {
    target.allEnvs = true;
  } else {
    target.envIds.add(incoming.envId);
  }
  if (incoming.forceRelink) {
    target.forceRelink = true;
  }
  if (incoming.approveUpgrades) {
    target.approveUpgrades = true;
  }
  for (const e of incoming.forceEdges ?? []) {
    target.forceEdges.set(`${e.sourceEnvId}:${e.targetEnvId}`, e);
  }
  if (incoming.actor) {
    target.actor = incoming.actor;
  }
}

async function runBounded<T>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  let idx = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (idx < items.length) {
      const current = items[idx++];
      if (current !== undefined) {
        await worker(current);
      }
    }
  });
  await Promise.all(runners);
}

export class MeshReconciler {
  private readonly config: HubConfig;
  private readonly db: HubDatabase;
  private readonly audit: AuditLogger;
  private readonly t3Client: T3Client;
  private readonly whois?: WhoIsProvider;
  private readonly dnsLookup?: DnsLookupFn;
  private readonly localIps?: readonly string[];
  private readonly pingFetchFn: HealthcheckFetchFn;
  private readonly tailscaledStatusFn: TailscaledStatusFn;
  private readonly nowFn: () => number;

  // Per-target single-flight mutex (SPEC P1-5 / P1-6)
  private readonly targetLocks = new Map<string, Promise<void>>();
  // H-32: Per-env single-flight map for hub DPoP token renewal
  private readonly renewalInFlight = new Map<
    string,
    Promise<{ auth: DpopAuthContext; renewed: boolean }>
  >();
  // R-3: Per-endpoint backoff cooldown for routes rejected as mesh.route_rejected_unverified
  private readonly rejectedRouteCooldowns = new Map<
    string,
    { untilMs: number; recordedAtMs: number; attempts: number }
  >();

  private running = false;
  private wasStarted = false;
  private stopping = false;
  private timer: NodeJS.Timeout | null = null;
  private spacingTimer: NodeJS.Timeout | null = null;
  private lastCycleCompletedMs = 0;
  private lastRetentionSweepMs = 0;
  private activeCycle: Promise<ReconcileCycleResult> | null = null;
  private activeCycleAllEnvs = false;
  // Single coalescing slot so concurrent reconcileNow callers never run overlapping cycles (P2-1)
  private pendingRerun: {
    opts: MergedReconcileOptions;
    promise: Promise<ReconcileCycleResult>;
    resolve: (result: ReconcileCycleResult) => void;
    reject: (err: unknown) => void;
  } | null = null;
  private lastCycle: ReconcileCycleResult | null = null;
  private cyclesTotal = 0;
  private lastLivenessPingMs = 0;
  private lastLivenessPingAt: string | null = null;
  private lastDriftPingAt: string | null = null;
  private lastDriftStatus: 'ok' | 'fail' | 'unknown' = 'unknown';
  private lastDriftReasons: string[] = [];

  constructor(deps: MeshReconcilerDeps) {
    this.config = deps.config;
    this.db = deps.db;
    this.audit = deps.audit;
    this.t3Client = deps.t3Client;
    this.whois = deps.whois;
    this.dnsLookup = deps.dnsLookup;
    this.localIps = deps.localIps;
    this.pingFetchFn = deps.pingFetchFn ?? ((url, init) => fetch(url, init));
    this.tailscaledStatusFn =
      deps.tailscaledStatusFn ??
      (() => queryTailscaledBackendState(this.config.tailscaleSockPath));
    this.nowFn = deps.nowFn ?? (() => Date.now());
  }

  private getUrlGuardOptions(): UrlGuardOptions {
    return {
      tailnetDomain: this.config.tailnetDomain,
      allowLoopbackForTests: this.config.allowLoopbackForTests,
      allowedPublicHosts: this.config.allowedPublicHosts,
      allowedLanCidrs: this.config.allowedLanCidrs,
      denyCidrs: this.config.denyCidrs,
      localIps: this.localIps,
      dnsLookup: this.dnsLookup,
    };
  }

  /**
   * Acquires the per-target single-flight mutex keyed by target environment ID.
   * Ensures snapshot-diff + peerLinks.link + orphan revocation + Lost-Host never interleave for target B.
   */
  public async withTargetLock<T>(targetEnvId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.targetLocks.get(targetEnvId) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => current);
    this.targetLocks.set(targetEnvId, chained);

    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.targetLocks.get(targetEnvId) === chained) {
        this.targetLocks.delete(targetEnvId);
      }
    }
  }

  public start(): void {
    if (this.running) return;
    this.stopping = false;
    this.wasStarted = true;
    this.running = true;
    this.scheduleNext(this.getNextPollIntervalMs());
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    this.running = false;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.spacingTimer) {
      clearTimeout(this.spacingTimer);
      this.spacingTimer = null;
    }
    if (this.pendingRerun) {
      const pending = this.pendingRerun;
      this.pendingRerun = null;
      pending.reject(new RedactedError('reconciler_stopping', 'Reconciler is stopping', 503));
    }
    while (this.activeCycle) {
      await this.activeCycle.catch(() => {});
    }
  }

  private getRouteVerifyTtlMs(): number {
    return this.config.routeVerifyTtlMs ?? DEFAULT_ROUTE_VERIFY_TTL_MS;
  }

  private isEndpointInRejectionCooldown(ep: EnvironmentEndpointRecord, nowMs: number): boolean {
    const entry = this.rejectedRouteCooldowns.get(ep.id);
    if (!entry) return false;
    // Clear cooldown immediately if endpoint gained a fresher verification after rejection
    if (
      ep.last_auth_verified_at &&
      isRouteAuthVerificationFresh(ep.last_auth_verified_at, nowMs, this.getRouteVerifyTtlMs()) &&
      Date.parse(ep.last_auth_verified_at) > entry.recordedAtMs
    ) {
      this.rejectedRouteCooldowns.delete(ep.id);
      return false;
    }
    return nowMs < entry.untilMs;
  }

  private recordRejectedUnverifiedRoute(epId: string): { attempts: number; untilIso: string } {
    const nowMs = this.nowFn();
    const prev = this.rejectedRouteCooldowns.get(epId);
    const attempts = (prev?.attempts ?? 0) + 1;
    const untilMs = nowMs + computeEdgeBackoffMs(attempts);
    this.rejectedRouteCooldowns.set(epId, {
      untilMs,
      recordedAtMs: nowMs,
      attempts,
    });
    return { attempts, untilIso: new Date(untilMs).toISOString() };
  }

  /**
   * R-1: Non-forgeable write-through-candidate / read-back-via-control nonce proof.
   * 1. Fails closed when `env.dpop_session_id` is NULL (NEVER falls back to `current === true`!).
   * 2. Generates a random 16-byte hex nonce label `t3hub-id-probe-<nonce>`.
   * 3. Calls `createPairingToken` (minimal read-only scope) through `candidateUrl`.
   * 4. Independently calls `getAuthAccessSnapshot` strictly through `env.primary_url` (control)
   *    and verifies a live `pairingLinks` entry with exact `id === created.id` AND
   *    `label === nonceLabel` exists on the real T3 server!
   * 5. Immediately calls `revokePairingLink(created.id)` via `env.primary_url` in `finally`
   *    so zero probe links leak!
   */
  public async verifyRouteIdentityViaControlNonce(
    env: EnvironmentRecord,
    candidateUrl: string,
    existingAuth?: DpopAuthContext,
  ): Promise<{ matched: true; verifiedAt: string }> {
    if (!env.dpop_session_id) {
      throw new RedactedError(
        'route_dpop_identity_mismatch',
        `Cannot verify route ${candidateUrl} for "${env.label}" without pinned hub DPoP sessionId`,
        403,
      );
    }

    const auth = existingAuth ?? (await this.getValidAuthContext(env)).auth;
    const nonceLabel = `t3hub-id-probe-${crypto.randomBytes(16).toString('hex')}`;
    const created = await this.t3Client.createPairingToken(candidateUrl, auth, {
      label: nonceLabel,
      scopes: ['orchestration:read'],
    });

    try {
      // Strictly read back through the env's verified control primary_url (NEVER candidateUrl!)
      const controlSnap = await this.t3Client.getAuthAccessSnapshot(env.primary_url, auth);
      const matched = controlSnap.pairingLinks.some(
        (p) => p['id'] === created.id && p['label'] === nonceLabel,
      );
      if (!matched) {
        throw new RedactedError(
          'route_dpop_identity_mismatch',
          `Candidate route ${candidateUrl} failed control-plane nonce verification for "${env.label}"`,
          403,
        );
      }
      return { matched: true, verifiedAt: new Date(this.nowFn()).toISOString() };
    } finally {
      try {
        await this.t3Client.revokePairingLink(env.primary_url, auth, created.id);
      } catch {
        // Best-effort cleanup via control route so zero probe links leak
      }
    }
  }

  /**
   * H-08 / R-1 / R-2: Resolves the healthiest verified hub→T3 control URL for an environment
   * without ever rewriting `env.primary_url`.
   */
  public resolveControlUrl(env: EnvironmentRecord): string {
    const endpoints = this.db.listEnvironmentEndpoints(env.id);
    const selected = selectControlEndpoint(env, endpoints, {
      nowMs: this.nowFn(),
      probeStaleTtlMs: this.config.probeStaleTtlMs,
      routeVerifyTtlMs: this.getRouteVerifyTtlMs(),
    });
    return selected?.url ?? env.primary_url;
  }

  /**
   * H-37: Invokes DB retention sweep at most once every 24h (directly callable in tests).
   */
  public runRetentionSweepIfDue(): {
    ran: boolean;
    prunedAuditLogs: number;
    prunedCompletedPendingActions: number;
    prunedWebAuthnSessions: number;
  } {
    const nowMs = this.nowFn();
    if (
      this.lastRetentionSweepMs > 0 &&
      nowMs - this.lastRetentionSweepMs < RETENTION_SWEEP_INTERVAL_MS
    ) {
      return {
        ran: false,
        prunedAuditLogs: 0,
        prunedCompletedPendingActions: 0,
        prunedWebAuthnSessions: 0,
      };
    }
    const result = this.db.runRetentionSweep({ nowIso: new Date(nowMs).toISOString() });
    this.lastRetentionSweepMs = nowMs;
    return { ran: true, ...result };
  }

  private getMinReconcileSpacingMs(): number {
    return this.config.minReconcileSpacingMs ?? DEFAULT_MIN_RECONCILE_SPACING_MS;
  }

  private shouldAbortCycle(cycleDeadlineMs: number): boolean {
    return this.stopping || this.nowFn() >= cycleDeadlineMs;
  }

  public getStatus(): ReconcilerStatus {
    return {
      running: this.running,
      cyclesTotal: this.cyclesTotal,
      lastDurationMs: this.lastCycle?.durationMs ?? 0,
      lastCycle: this.lastCycle,
      lastLivenessPingAt: this.lastLivenessPingAt,
      lastDriftPingAt: this.lastDriftPingAt,
      lastDriftStatus: this.lastDriftStatus,
      driftReasons: [...this.lastDriftReasons],
      nextPollMs: this.getNextPollIntervalMs(),
    };
  }

  public getNextPollIntervalMs(): number {
    const nowMs = this.nowFn();
    const open = this.db.listPendingActions(true);
    const hasDuePending = open.some(
      (a) => a.not_before === null || Date.parse(a.not_before) <= nowMs,
    );
    if (hasDuePending) {
      return this.config.fastPollIntervalMs ?? 15_000;
    }
    return this.config.reconcileIntervalMs ?? 60_000;
  }

  /**
   * Loads valid DPoP credentials for an environment, renewing on-demand if < 15m left or expired.
   * Uses a per-env `renewalInFlight` single-flight map (H-32) so concurrent callers never
   * double-renew with the same token, re-reading the DB row inside and skipping if expiry advanced.
   * Automatically restores status from `needs_reauth` if renewal succeeds (P1-5 / H-05).
   */
  public async getValidAuthContext(
    env: EnvironmentRecord,
    opts: { forceRenewIfExpiring?: boolean; forceRenewNow?: boolean } = {},
  ): Promise<{ auth: DpopAuthContext; renewed: boolean }> {
    const nowMs = this.nowFn();
    const tokenExpMs = Date.parse(env.dpop_token_expires_at);
    const shouldRenew =
      opts.forceRenewNow === true ||
      (opts.forceRenewIfExpiring !== false &&
        (Number.isNaN(tokenExpMs) || tokenExpMs - nowMs < HUB_DPOP_RENEW_BEFORE_MS));

    if (shouldRenew) {
      const existingFlight = this.renewalInFlight.get(env.id);
      if (existingFlight) {
        return existingFlight;
      }

      const flight = (async (): Promise<{ auth: DpopAuthContext; renewed: boolean }> => {
        // Re-read env row inside single-flight so a just-completed renewal is respected
        const freshEnv = this.db.getEnvironmentById(env.id) ?? env;
        const freshSecrets = this.db.getEnvironmentSecrets(freshEnv);
        const freshKeyPair = await importDpopKeyPair(freshSecrets.privateJwk);
        const freshExpMs = Date.parse(freshEnv.dpop_token_expires_at);
        if (
          opts.forceRenewNow !== true &&
          !Number.isNaN(freshExpMs) &&
          freshExpMs - this.nowFn() >= HUB_DPOP_RENEW_BEFORE_MS
        ) {
          return {
            auth: { keyPair: freshKeyPair, accessToken: freshSecrets.accessToken },
            renewed: false,
          };
        }

        const controlUrl = this.resolveControlUrl(freshEnv);
        const renewed = await this.t3Client.renewAccessToken(controlUrl, {
          keyPair: freshKeyPair,
          accessToken: freshSecrets.accessToken,
        });
        // Persist renewed token immediately before any further awaits (H-07)
        this.db.updateEnvironmentTokens(freshEnv.id, {
          accessToken: renewed.accessToken,
          tokenExpiresAt: renewed.tokenExpiresAt,
          windowExpiresAt: renewed.renewalWindowExpiresAt,
          sessionId: renewed.sessionId,
        });

        // H-05: Durable quarantine-safe restore from needs_reauth via shared DB helper
        const latest = this.db.getEnvironmentById(freshEnv.id);
        if (latest && latest.status === 'needs_reauth') {
          this.db.restoreEnvironmentFromNeedsReauth(
            freshEnv.id,
            this.config.allowedT3Versions,
            new Date(this.nowFn()).toISOString(),
          );
        }

        return {
          auth: { keyPair: freshKeyPair, accessToken: renewed.accessToken },
          renewed: true,
        };
      })().finally(() => {
        if (this.renewalInFlight.get(env.id) === flight) {
          this.renewalInFlight.delete(env.id);
        }
      });

      this.renewalInFlight.set(env.id, flight);
      return flight;
    }

    const secrets = this.db.getEnvironmentSecrets(env);
    const keyPair = await importDpopKeyPair(secrets.privateJwk);
    return {
      auth: { keyPair, accessToken: secrets.accessToken },
      renewed: false,
    };
  }

  /**
   * Runs one full reconciliation pass with strict single-flight + single `pendingRerun`
   * coalescing slot (P2-1) and minimum spacing between automatic queued reruns (H-40)
   * so concurrent callers NEVER run overlapping cycles or trigger reconcile storms.
   */
  public reconcileNow(opts: ReconcileOptions = {}): Promise<ReconcileCycleResult> {
    if (this.stopping) {
      return Promise.reject(new RedactedError('reconciler_stopping', 'Reconciler is stopping', 503));
    }

    if (this.activeCycle) {
      const wantsAllEnvs = !opts.envId;
      const needsFollowUp =
        opts.forceRelink === true ||
        Boolean(opts.forceEdges && opts.forceEdges.length > 0) ||
        Boolean(opts.envId) ||
        (wantsAllEnvs && !this.activeCycleAllEnvs);

      if (!needsFollowUp) {
        return this.pendingRerun ? this.pendingRerun.promise : this.activeCycle;
      }

      return this.enqueuePendingRerun(opts);
    }

    // H-40: Enforce minimum spacing between rapid back-to-back cycles (coalescing into pendingRerun)
    const spacingMs = this.getMinReconcileSpacingMs();
    if (this.spacingTimer && this.pendingRerun) {
      mergeReconcileOptions(this.pendingRerun.opts, opts);
      return this.pendingRerun.promise;
    }
    if (spacingMs > 0 && this.lastCycleCompletedMs > 0) {
      const elapsedMs = this.nowFn() - this.lastCycleCompletedMs;
      if (elapsedMs < spacingMs) {
        const promise = this.enqueuePendingRerun(opts);
        this.schedulePendingRerunAfterSpacing(spacingMs - elapsedMs);
        return promise;
      }
    }

    return this.startCycle(toMergedOptions(opts));
  }

  private enqueuePendingRerun(opts: ReconcileOptions): Promise<ReconcileCycleResult> {
    if (!this.pendingRerun) {
      let resolveFn!: (result: ReconcileCycleResult) => void;
      let rejectFn!: (err: unknown) => void;
      const promise = new Promise<ReconcileCycleResult>((resolve, reject) => {
        resolveFn = resolve;
        rejectFn = reject;
      });
      this.pendingRerun = {
        opts: toMergedOptions(opts),
        promise,
        resolve: resolveFn,
        reject: rejectFn,
      };
    } else {
      mergeReconcileOptions(this.pendingRerun.opts, opts);
    }
    return this.pendingRerun.promise;
  }

  private schedulePendingRerunAfterSpacing(delayMs: number): void {
    if (this.spacingTimer) return;
    if (this.stopping || (this.wasStarted && !this.running)) {
      if (this.pendingRerun) {
        const pending = this.pendingRerun;
        this.pendingRerun = null;
        pending.reject(new RedactedError('reconciler_stopping', 'Reconciler is stopping', 503));
      }
      return;
    }
    this.spacingTimer = setTimeout(() => {
      this.spacingTimer = null;
      if (this.stopping || (this.wasStarted && !this.running)) {
        if (this.pendingRerun) {
          const pending = this.pendingRerun;
          this.pendingRerun = null;
          pending.reject(new RedactedError('reconciler_stopping', 'Reconciler is stopping', 503));
        }
        return;
      }
      if (this.activeCycle || !this.pendingRerun) return;
      const next = this.pendingRerun;
      this.pendingRerun = null;
      const nextPromise = this.startCycle(next.opts);
      nextPromise.then(next.resolve, next.reject);
    }, Math.max(1, delayMs));
    this.spacingTimer.unref();
  }

  private startCycle(mergedOpts: MergedReconcileOptions): Promise<ReconcileCycleResult> {
    this.activeCycleAllEnvs = mergedOpts.allEnvs;
    const cyclePromise = this.executeCycle(mergedOpts);
    this.activeCycle = cyclePromise;

    return cyclePromise.then(
      (result) => {
        this.cyclesTotal += 1;
        this.lastCycle = result;
        this.drainPendingRerunOrFinalize(cyclePromise);
        return result;
      },
      (err) => {
        this.drainPendingRerunOrFinalize(cyclePromise);
        throw err;
      },
    );
  }

  private drainPendingRerunOrFinalize(completedPromise: Promise<ReconcileCycleResult>): void {
    if (this.activeCycle !== completedPromise) return;
    this.lastCycleCompletedMs = this.nowFn();

    // H-07: Skip pendingRerun immediately when stopping or stopped after start()
    if (this.stopping || (this.wasStarted && !this.running)) {
      this.activeCycle = null;
      this.activeCycleAllEnvs = false;
      if (this.pendingRerun) {
        const pending = this.pendingRerun;
        this.pendingRerun = null;
        pending.reject(new RedactedError('reconciler_stopping', 'Reconciler is stopping', 503));
      }
      return;
    }

    if (this.pendingRerun) {
      const spacingMs = this.getMinReconcileSpacingMs();
      if (spacingMs > 0) {
        this.activeCycle = null;
        this.activeCycleAllEnvs = false;
        this.schedulePendingRerunAfterSpacing(spacingMs);
        return;
      }
      const next = this.pendingRerun;
      this.pendingRerun = null;
      const nextPromise = this.startCycle(next.opts);
      nextPromise.then(next.resolve, next.reject);
      return;
    }

    this.activeCycle = null;
    this.activeCycleAllEnvs = false;
    if (this.running) {
      this.scheduleNext(this.getNextPollIntervalMs());
    }
  }

  private hasOpenPendingRevocation(
    envId: string,
    actionType: PendingActionRecord['action_type'],
    sessionId: string,
  ): boolean {
    const open = this.db.listPendingActions(true, envId);
    for (const row of open) {
      if (row.action_type !== actionType) continue;
      try {
        const parsed = JSON.parse(row.payload_json) as Record<string, unknown>;
        if (parsed['sessionId'] === sessionId) return true;
      } catch {
        // ignore malformed payload
      }
    }
    return false;
  }

  private enqueueRevokePeerSessionDedup(
    targetEnvId: string,
    sessionId: string,
    sourceEnvId: string,
    actor: string,
  ): boolean {
    if (this.hasOpenPendingRevocation(targetEnvId, 'revoke_peer_session', sessionId)) {
      return false;
    }
    this.db.enqueuePendingAction({
      envId: targetEnvId,
      actionType: 'revoke_peer_session',
      payload: { sessionId, sourceEnvId },
      createdBy: actor,
    });
    return true;
  }

  private enqueueUnlinkPeerDedup(
    peerEnvId: string,
    targetEnvId: string,
    targetT3EnvId: string,
    actor: string,
  ): boolean {
    const open = this.db.listPendingActions(true, peerEnvId);
    for (const row of open) {
      if (row.action_type !== 'unlink_peer') continue;
      try {
        const parsed = JSON.parse(row.payload_json) as Record<string, unknown>;
        if (parsed['targetEnvId'] === targetEnvId || parsed['targetT3EnvId'] === targetT3EnvId) {
          return false;
        }
      } catch {
        // ignore malformed payload
      }
    }
    this.db.enqueuePendingAction({
      envId: peerEnvId,
      actionType: 'unlink_peer',
      payload: {
        targetEnvId,
        targetT3EnvId,
      },
      createdBy: actor,
    });
    return true;
  }

  /**
   * P1-1: Revokes all outbound peer credentials held by `targetEnv` (X) on every surviving peer P
   * AND unlinks all inbound edges `P -> X`, BEFORE calling `deleteEnvironment(X)`.
   * Never loses pending revocations via FK cascade (pending_revocations targets P, not X).
   */
  public async unlinkInboundAndRemoveEnvironment(
    targetEnv: EnvironmentRecord,
    actor: string,
    auditAction: string,
  ): Promise<{
    unlinkedPeers: string[];
    queuedPeers: string[];
    revokedOutboundSessions: Array<{ peerEnvId: string; sessionId: string }>;
    queuedOutboundRevocations: Array<{ peerEnvId: string; sessionId: string }>;
  }> {
    const unlinkedPeers: string[] = [];
    const queuedPeers: string[] = [];
    const revokedOutboundSessions: Array<{ peerEnvId: string; sessionId: string }> = [];
    const queuedOutboundRevocations: Array<{ peerEnvId: string; sessionId: string }> = [];

    // Immediately fence targetEnv so no concurrent linkOrRelinkEdge can link to/from it
    this.db.updateEnvironmentPolicy(targetEnv.id, {
      status: 'decommissioning',
      meshEnabled: false,
    });

    const allEnvs = this.db.listEnvironments().filter((e) => e.id !== targetEnv.id);
    let abortedForStop = false;

    for (const peer of allEnvs) {
      // R-5 / H-07: If stopping mid-decommission, leave env in `decommissioning` (do NOT delete!)
      if (this.stopping) {
        abortedForStop = true;
        break;
      }
      // Acquire peer's lock (never nested inside targetEnv lock -> deadlock-free)
      await this.withTargetLock(peer.id, async () => {
        const peerControlUrl = this.resolveControlUrl(peer);
        // --- 1. P1-1: Revoke OUTBOUND credentials held by targetEnv (X) on peer (P) ---
        const outEdge = this.db.getMeshEdgeState(targetEnv.id, peer.id);
        const trackedOutboundSids = this.db
          .listIssuedSessions({
            envId: peer.id,
            sourceEnvId: targetEnv.id,
            kind: 'peer-link',
            onlyActive: true,
          })
          .map((r) => r.session_id);

        const candidateOutboundSids = new Set<string>(trackedOutboundSids);
        if (outEdge?.target_session_id) {
          candidateOutboundSids.add(outEdge.target_session_id);
        }

        let peerAuth: DpopAuthContext | null = null;
        if (peer.online === 1) {
          try {
            const ctx = await this.getValidAuthContext(peer);
            peerAuth = ctx.auth;
            // Also discover live mcp-client sessions labelled for targetEnv on peer
            try {
              const snap = await this.t3Client.getAuthAccessSnapshot(peerControlUrl, peerAuth);
              for (const s of snap.clientSessions) {
                const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
                if (
                  !sid ||
                  sid === peer.dpop_session_id ||
                  s['current'] === true ||
                  this.db.isProtectedSession(peer.id, sid)
                ) {
                  continue;
                }
                if (isMcpSessionAttributedToSourceLabel(s, targetEnv.label)) {
                  candidateOutboundSids.add(sid);
                }
              }
            } catch {
              // Snapshot unavailable (e.g. observe_only WS mismatch): still revoke all known candidate IDs via HTTP!
            }
          } catch {
            peerAuth = null;
          }
        }

        for (const sid of candidateOutboundSids) {
          if (sid === peer.dpop_session_id || this.db.isProtectedSession(peer.id, sid)) {
            continue;
          }
          if (peerAuth) {
            try {
              await this.t3Client.revokeClientSession(peerControlUrl, peerAuth, sid);
              this.db.markIssuedSessionRevoked(peer.id, sid);
              revokedOutboundSessions.push({ peerEnvId: peer.id, sessionId: sid });
              continue;
            } catch {
              // Fall through to durable pending queue targeting peer P (survives deleteEnvironment(X)!)
            }
          }
          this.enqueueRevokePeerSessionDedup(peer.id, sid, targetEnv.id, actor);
          queuedOutboundRevocations.push({ peerEnvId: peer.id, sessionId: sid });
        }

        // --- 2. Unlink INBOUND edge peer (P) -> targetEnv (X) ---
        const edgeState = this.db.getMeshEdgeState(peer.id, targetEnv.id);
        const hadLink =
          edgeState !== null &&
          (edgeState.observed_access !== null ||
            edgeState.state === 'CONVERGED' ||
            edgeState.state === 'LINKING' ||
            edgeState.state === 'RENEWING' ||
            edgeState.state === 'WAITING_HOST');

        if (peer.online === 1 && peer.status !== 'observe_only' && (hadLink || peer.mesh_enabled === 1)) {
          try {
            const auth = peerAuth ?? (await this.getValidAuthContext(peer)).auth;
            const rpc = await this.t3Client.openRpcSession(peerControlUrl, auth);
            try {
              const res = await rpc.unlinkPeer(targetEnv.environment_id);
              if (res.removed) {
                unlinkedPeers.push(peer.id);
              }
            } finally {
              rpc.close();
            }
          } catch {
            if (hadLink) {
              this.enqueueUnlinkPeerDedup(peer.id, targetEnv.id, targetEnv.environment_id, actor);
              queuedPeers.push(peer.id);
            }
          }
        } else if (hadLink) {
          this.enqueueUnlinkPeerDedup(peer.id, targetEnv.id, targetEnv.environment_id, actor);
          queuedPeers.push(peer.id);
        }
      });
    }

    // R-5: Never delete the environment if SIGTERM (`stopping`) interrupted the peer loop!
    // Leave it fenced in `status = 'decommissioning'` (`mesh_enabled = 0`) so the next
    // startup/reconcile cycle finishes revoking/unlinking all remaining peers before deleting.
    if (abortedForStop) {
      this.audit.record({
        actor,
        action: `${auditAction}.paused_stopping`,
        target: targetEnv.id,
        outcome: 'ok',
        detail: {
          label: targetEnv.label,
          environmentId: targetEnv.environment_id,
          unlinkedPeers,
          queuedPeers,
          revokedOutboundCount: revokedOutboundSessions.length,
          queuedOutboundCount: queuedOutboundRevocations.length,
          remainingStatus: 'decommissioning',
        },
      });
      return {
        unlinkedPeers,
        queuedPeers,
        revokedOutboundSessions,
        queuedOutboundRevocations,
      };
    }

    await this.withTargetLock(targetEnv.id, async () => {
      this.db.deleteEnvironment(targetEnv.id);
    });

    this.audit.record({
      actor,
      action: auditAction,
      target: targetEnv.id,
      outcome: 'ok',
      detail: {
        label: targetEnv.label,
        environmentId: targetEnv.environment_id,
        unlinkedPeers,
        queuedPeers,
        revokedOutboundCount: revokedOutboundSessions.length,
        queuedOutboundCount: queuedOutboundRevocations.length,
      },
    });

    return {
      unlinkedPeers,
      queuedPeers,
      revokedOutboundSessions,
      queuedOutboundRevocations,
    };
  }

  private scheduleNext(delayMs: number): void {
    if (!this.running) return;
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = null;
      if (!this.running) return;
      void this.reconcileNow({ actor: 'reconciler' }).catch(() => {
        if (this.running) {
          this.scheduleNext(this.getNextPollIntervalMs());
        }
      });
    }, delayMs);
    this.timer.unref();
  }

  private async executeCycle(opts: MergedReconcileOptions): Promise<ReconcileCycleResult> {
    const startMs = this.nowFn();
    const startedAt = new Date(startMs).toISOString();
    const cycleDeadlineMs = startMs + (this.config.cycleDeadlineMs ?? DEFAULT_CYCLE_DEADLINE_MS);
    const actor = opts.actor || 'reconciler';

    let drainedPendingActions = 0;
    let renewedHubTokens = 0;
    const reapedWorkers: string[] = [];
    let linkedEdges = 0;
    let relinkedEdges = 0;
    let unlinkedEdges = 0;
    let revokedOrphans = 0;
    let failedProbes = 0;

    // Step 0: Probe environments (H-40: scoped to envIds when targeted; H-08: probe ALL approved non-human routes per env)
    const allInitialEnvs = this.db.listEnvironments();
    const initialEnvs = opts.allEnvs
      ? allInitialEnvs
      : allInitialEnvs.filter((e) => opts.envIds.has(e.id));

    await runBounded(initialEnvs, PROBE_CONCURRENCY, async (env) => {
      if (this.shouldAbortCycle(cycleDeadlineMs)) return;

      const allEndpoints = this.db.listEnvironmentEndpoints(env.id);
      const probeableEndpoints = allEndpoints.filter(
        (ep) => ep.approval_status === 'approved' && ep.purpose !== 'human',
      );

      // Defensive fallback if an environment somehow has no endpoint rows
      if (probeableEndpoints.length === 0) {
        const probeStartMs = this.nowFn();
        try {
          const desc = await this.t3Client.probeWellKnown(env.primary_url);
          const probeLatencyMs = Math.max(0, this.nowFn() - probeStartMs);
          const probedAtIso = new Date(this.nowFn()).toISOString();
          if (desc.environmentId !== env.environment_id) {
            // R-2: Backfill tailscale_stable_id on primary probe when NULL for tailnet envs
          if (env.transport_class === 'tailnet' && !env.tailscale_stable_id && this.whois) {
            try {
              const validatedPrimary = await validateEnvironmentUrl(
                env.primary_url,
                this.getUrlGuardOptions(),
              );
              const whoisRes = await this.whois.lookup(validatedPrimary.pinnedAddress.address);
              if (whoisRes?.nodeStableId) {
                this.db.updateEnvironmentTailscaleStableId(env.id, whoisRes.nodeStableId);
              }
            } catch {
              // Best-effort backfill; tailnet alternates fail closed until captured
            }
          }
          this.db.updateControlEndpointProbeByUrl(env.id, env.primary_url, {
              status: 'error',
              latencyMs: probeLatencyMs,
              probedAt: probedAtIso,
              error: 'environment_id_mismatch',
            });
            this.db.quarantineEnvironmentOnMismatch(env.id, 'environment_id_mismatch', probedAtIso);
            this.audit.record({
              actor,
              action: 'env.identity_mismatch_quarantined',
              target: env.id,
              outcome: 'denied',
              detail: {
                reason: 'environment_id_mismatch',
                label: env.label,
                expectedEnvironmentId: env.environment_id,
                observedEnvironmentId: desc.environmentId,
                primaryUrl: env.primary_url,
              },
            });
            return;
          }
          const versionOk = isEnvironmentVersionAllowed(
            {
              server_version:
                typeof desc.serverVersion === 'string' ? desc.serverVersion : env.server_version,
              orchestration_proto:
                typeof desc.orchestrationProtocolVersion === 'number'
                  ? desc.orchestrationProtocolVersion
                  : env.orchestration_proto,
            },
            this.config.allowedT3Versions,
          );
          let nextStatus = env.status;
          let nextMeshEnabled: boolean | undefined;
          if (env.status === 'active' && !versionOk) {
            nextStatus = 'observe_only';
            nextMeshEnabled = false;
            this.audit.record({
              actor,
              action: 'env.observe_only_version_gate',
              target: env.id,
              outcome: 'ok',
              detail: {
                label: env.label,
                serverVersion: desc.serverVersion ?? null,
                orchestrationProto: desc.orchestrationProtocolVersion ?? null,
              },
            });
          }
          // R-2: Backfill tailscale_stable_id on primary probe when NULL for tailnet envs
          if (env.transport_class === 'tailnet' && !env.tailscale_stable_id && this.whois) {
            try {
              const validatedPrimary = await validateEnvironmentUrl(
                env.primary_url,
                this.getUrlGuardOptions(),
              );
              const whoisRes = await this.whois.lookup(validatedPrimary.pinnedAddress.address);
              if (whoisRes?.nodeStableId) {
                this.db.updateEnvironmentTailscaleStableId(env.id, whoisRes.nodeStableId);
              }
            } catch {
              // Best-effort backfill; tailnet alternates fail closed until captured
            }
          }
          this.db.updateControlEndpointProbeByUrl(env.id, env.primary_url, {
            status: 'ok',
            latencyMs: probeLatencyMs,
            probedAt: probedAtIso,
            error: null,
          });
          this.db.updateEnvironmentProbeOnline(env.id, {
            os: typeof desc.platform?.os === 'string' ? desc.platform.os : null,
            serverVersion: typeof desc.serverVersion === 'string' ? desc.serverVersion : null,
            orchestrationProto:
              typeof desc.orchestrationProtocolVersion === 'number'
                ? desc.orchestrationProtocolVersion
                : null,
            alwaysOn: typeof desc.alwaysOn === 'boolean' ? desc.alwaysOn : null,
            capabilities:
              desc.capabilities && typeof desc.capabilities === 'object'
                ? desc.capabilities
                : undefined,
            status: nextStatus !== env.status ? nextStatus : undefined,
            meshEnabled: nextMeshEnabled,
            nowIso: probedAtIso,
          });
        } catch (err) {
          failedProbes += 1;
          const probeLatencyMs = Math.max(0, this.nowFn() - probeStartMs);
          const probedAtIso = new Date(this.nowFn()).toISOString();
          const shortErr = formatShortErrorCode(err);
          // R-2: Backfill tailscale_stable_id on primary probe when NULL for tailnet envs
          if (env.transport_class === 'tailnet' && !env.tailscale_stable_id && this.whois) {
            try {
              const validatedPrimary = await validateEnvironmentUrl(
                env.primary_url,
                this.getUrlGuardOptions(),
              );
              const whoisRes = await this.whois.lookup(validatedPrimary.pinnedAddress.address);
              if (whoisRes?.nodeStableId) {
                this.db.updateEnvironmentTailscaleStableId(env.id, whoisRes.nodeStableId);
              }
            } catch {
              // Best-effort backfill; tailnet alternates fail closed until captured
            }
          }
          this.db.updateControlEndpointProbeByUrl(env.id, env.primary_url, {
            status: 'error',
            latencyMs: probeLatencyMs,
            probedAt: probedAtIso,
            error: shortErr,
          });
          this.db.updateEnvironmentOffline(env.id, shortErr, probedAtIso);
        }
        return;
      }

      // H-08: Probe ALL approved non-human routes per environment (bounded concurrency 4)
      let controlMismatch = false;
      let lastProbeErr = 'probe_failed';
      const healthyHits: Array<{
        ep: EnvironmentEndpointRecord;
        desc: Awaited<ReturnType<T3Client['probeWellKnown']>>;
        probedAt: string;
      }> = [];

      await runBounded(probeableEndpoints, ROUTE_PROBE_CONCURRENCY, async (ep) => {
        if (this.shouldAbortCycle(cycleDeadlineMs)) return;
        const probeStartMs = this.nowFn();
        try {
          const desc = await this.t3Client.probeWellKnown(ep.url);
          const probeLatencyMs = Math.max(0, this.nowFn() - probeStartMs);
          const probedAtIso = new Date(this.nowFn()).toISOString();

          // Bug 2: Pin environmentId on every probe!
          if (desc.environmentId !== env.environment_id) {
            this.db.updateEnvironmentEndpointProbe(env.id, ep.id, {
              status: 'error',
              latencyMs: probeLatencyMs,
              probedAt: probedAtIso,
              error: 'environment_id_mismatch',
            });
            if (ep.purpose === 'control' || ep.url === env.primary_url) {
              controlMismatch = true;
              this.db.quarantineEnvironmentOnMismatch(
                env.id,
                'environment_id_mismatch',
                probedAtIso,
              );
              this.audit.record({
                actor,
                action: 'env.identity_mismatch_quarantined',
                target: env.id,
                outcome: 'denied',
                detail: {
                  reason: 'environment_id_mismatch',
                  label: env.label,
                  expectedEnvironmentId: env.environment_id,
                  observedEnvironmentId: desc.environmentId,
                  primaryUrl: env.primary_url,
                },
              });
            } else {
              this.audit.record({
                actor,
                action: 'env.route_identity_mismatch',
                target: env.id,
                outcome: 'denied',
                detail: {
                  endpointId: ep.id,
                  url: ep.url,
                  expectedEnvironmentId: env.environment_id,
                  observedEnvironmentId: desc.environmentId,
                },
              });
            }
            return;
          }

          const updatedEp =
            this.db.updateEnvironmentEndpointProbe(env.id, ep.id, {
              status: 'ok',
              latencyMs: probeLatencyMs,
              probedAt: probedAtIso,
              error: null,
            }) ?? ep;
          healthyHits.push({ ep: updatedEp, desc, probedAt: probedAtIso });
        } catch (err) {
          const probeLatencyMs = Math.max(0, this.nowFn() - probeStartMs);
          const probedAtIso = new Date(this.nowFn()).toISOString();
          const shortErr = formatShortErrorCode(err);
          lastProbeErr = shortErr;
          this.db.updateEnvironmentEndpointProbe(env.id, ep.id, {
            status: 'error',
            latencyMs: probeLatencyMs,
            probedAt: probedAtIso,
            error: shortErr,
          });
        }
      });

      if (controlMismatch || this.shouldAbortCycle(cycleDeadlineMs)) {
        return;
      }

      // R-2: Backfill tailscale_stable_id on primary probe when NULL for tailnet envs
      let winningHit =
        healthyHits.find((h) => h.ep.purpose === 'control' || h.ep.url === env.primary_url) ?? null;

      if (winningHit && env.transport_class === 'tailnet' && !env.tailscale_stable_id && this.whois) {
        try {
          const validatedPrimary = await validateEnvironmentUrl(
            env.primary_url,
            this.getUrlGuardOptions(),
          );
          const whoisRes = await this.whois.lookup(validatedPrimary.pinnedAddress.address);
          if (whoisRes?.nodeStableId) {
            this.db.updateEnvironmentTailscaleStableId(env.id, whoisRes.nodeStableId);
          }
        } catch {
          // Best-effort backfill; tailnet alternates remain fail closed until stable ID is captured
        }
      }

      // H-08 / R-1 / R-2: Mark env offline ONLY when ZERO hub-reachable approved verified routes answer.
      // While primary_url is down, NEVER dynamically newly-verify an unverified route!
      // Only routes ALREADY holding fresh `last_auth_verified_at` (within routeVerifyTtlMs) AND
      // `approved_by IS NOT NULL` (and WhoIs match for tailnet routes when tailscale_stable_id is set,
      // unless owner-explicit cross-node approved) may serve as control fallback!
      if (!winningHit && healthyHits.length > 0) {
        const nowMs = this.nowFn();
        const routeVerifyTtlMs = this.getRouteVerifyTtlMs();
        const sortedAlts = [...healthyHits]
          .filter(
            (h) =>
              h.ep.approval_status === 'approved' &&
              h.ep.approved_by !== null &&
              (h.ep.purpose === 'mesh' || h.ep.purpose === 'all') &&
              isRouteAuthVerificationFresh(h.ep.last_auth_verified_at, nowMs, routeVerifyTtlMs) &&
              isTrustTierAllowedForTransport(env.trust_tier, h.ep.transport_class),
          )
          .sort((a, b) => {
            if (a.ep.priority !== b.ep.priority) return a.ep.priority - b.ep.priority;
            const prioDiff =
              TRANSPORT_PRIORITY[a.ep.transport_class] - TRANSPORT_PRIORITY[b.ep.transport_class];
            if (prioDiff !== 0) return prioDiff;
            return a.ep.created_at.localeCompare(b.ep.created_at);
          });

        for (const alt of sortedAlts) {
          if (alt.ep.transport_class === 'tailnet') {
            if (env.transport_class === 'tailnet' && !env.tailscale_stable_id) {
              continue;
            }
            if (env.tailscale_stable_id && this.whois) {
              let whoisMatched = false;
              try {
                const validatedAlt = await validateEnvironmentUrl(
                  alt.ep.url,
                  this.getUrlGuardOptions(),
                );
                const whoisRes = await this.whois.lookup(validatedAlt.pinnedAddress.address);
                whoisMatched = Boolean(
                  whoisRes?.nodeStableId && whoisRes.nodeStableId === env.tailscale_stable_id,
                );
              } catch {
                whoisMatched = false;
              }
              const ownerExplicitCrossNode =
                alt.ep.approved_by !== null &&
                alt.ep.added_by === alt.ep.approved_by &&
                !alt.ep.approved_by.startsWith('token:');
              if (!whoisMatched && !ownerExplicitCrossNode) {
                continue;
              }
            }
          }
          winningHit = alt;
          break;
        }
      }

      if (winningHit) {
        const { desc, probedAt } = winningHit;
        const versionOk = isEnvironmentVersionAllowed(
          {
            server_version:
              typeof desc.serverVersion === 'string' ? desc.serverVersion : env.server_version,
            orchestration_proto:
              typeof desc.orchestrationProtocolVersion === 'number'
                ? desc.orchestrationProtocolVersion
                : env.orchestration_proto,
          },
          this.config.allowedT3Versions,
        );
        let nextStatus = env.status;
        let nextMeshEnabled: boolean | undefined;
        if (env.status === 'active' && !versionOk) {
          nextStatus = 'observe_only';
          nextMeshEnabled = false;
          this.audit.record({
            actor,
            action: 'env.observe_only_version_gate',
            target: env.id,
            outcome: 'ok',
            detail: {
              label: env.label,
              serverVersion: desc.serverVersion ?? null,
              orchestrationProto: desc.orchestrationProtocolVersion ?? null,
            },
          });
        }
        this.db.updateEnvironmentProbeOnline(env.id, {
          os: typeof desc.platform?.os === 'string' ? desc.platform.os : null,
          serverVersion: typeof desc.serverVersion === 'string' ? desc.serverVersion : null,
          orchestrationProto:
            typeof desc.orchestrationProtocolVersion === 'number'
              ? desc.orchestrationProtocolVersion
              : null,
          alwaysOn: typeof desc.alwaysOn === 'boolean' ? desc.alwaysOn : null,
          capabilities:
            desc.capabilities && typeof desc.capabilities === 'object'
              ? desc.capabilities
              : undefined,
          status: nextStatus !== env.status ? nextStatus : undefined,
          meshEnabled: nextMeshEnabled,
          nowIso: probedAt,
        });
      } else {
        failedProbes += 1;
        // Bug 4: Store ONLY structured short reason code + HTTP status (never raw upstream body!)
        this.db.updateEnvironmentOffline(env.id, lastProbeErr, new Date(this.nowFn()).toISOString());
      }
    });

    // Reload fresh environment states post-probe
    let envs = this.db.listEnvironments();
    const onlineEnvs = envs.filter((e) => e.online === 1);

    // =========================================================================
    // PRIORITY 1 (BEFORE MESH WORK): Drain durable pending_revocations queue
    // P1-3: Security revocations ALWAYS drain even on observe_only hosts!
    // H-07 / H-39 / H-40: Honor not_before, cycle deadline, and stopping flag!
    // =========================================================================
    const openPending = this.db.listPendingActions(true);
    if (openPending.length > 0 && !this.shouldAbortCycle(cycleDeadlineMs)) {
      const envById = new Map(envs.map((e) => [e.id, e]));
      for (const action of openPending) {
        if (this.shouldAbortCycle(cycleDeadlineMs)) break;

        // H-39: Skip scheduled actions whose not_before timestamp has not been reached yet
        if (action.not_before !== null) {
          const notBeforeMs = Date.parse(action.not_before);
          if (!Number.isNaN(notBeforeMs) && notBeforeMs > this.nowFn()) {
            continue;
          }
        }

        const targetEnv = envById.get(action.env_id);
        if (!targetEnv || targetEnv.online !== 1) continue;

        const isSecurityRevocation =
          action.action_type === 'revoke_session' ||
          action.action_type === 'revoke_peer_session' ||
          action.action_type === 'revoke_all_non_protected' ||
          action.action_type === 'revoke_pairing_link';
        // Only mesh-creating / RPC mutations are gated by observe_only; revocations ALWAYS drain
        if (targetEnv.status === 'observe_only' && !isSecurityRevocation) continue;

        const drained = await this.drainPendingAction(targetEnv, action, actor);
        if (drained.completed) {
          drainedPendingActions += 1;
        }
        if (drained.renewedToken) {
          renewedHubTokens += 1;
        }
      }
    }

    // =========================================================================
    // PRIORITY 2: Proactive Hub DPoP Token Renewal (< 15m before 1h expiry)
    // H-05: Skip quarantined & decommissioning hosts completely; use CAS on 400/401
    // so concurrent quarantine can NEVER be overwritten and quarantine_reason is preserved.
    // =========================================================================
    envs = this.db.listEnvironments();
    for (const env of envs) {
      if (this.shouldAbortCycle(cycleDeadlineMs)) break;
      if (env.online !== 1 || env.status === 'quarantined' || env.status === 'decommissioning') {
        continue;
      }
      const tokenExpMs = Date.parse(env.dpop_token_expires_at);
      if (Number.isNaN(tokenExpMs) || tokenExpMs - this.nowFn() < HUB_DPOP_RENEW_BEFORE_MS) {
        try {
          const { renewed } = await this.getValidAuthContext(env, { forceRenewIfExpiring: true });
          if (renewed) {
            renewedHubTokens += 1;
            this.audit.record({
              actor,
              action: 'env.dpop_renew',
              target: env.id,
              outcome: 'ok',
              detail: { label: env.label },
            });
          }
        } catch (err) {
          const shortErr = formatShortErrorCode(err);
          const isAuthRejected = isOAuthReauthError(err);
          let transitioned = false;
          if (isAuthRejected) {
            transitioned = this.db.transitionEnvironmentToNeedsReauth(
              env.id,
              env.status,
              new Date(this.nowFn()).toISOString(),
            );
          } else {
            this.db.updateEnvironmentOffline(env.id, shortErr, new Date(this.nowFn()).toISOString());
          }
          this.audit.record({
            actor,
            action: 'env.dpop_renew',
            target: env.id,
            outcome: 'error',
            detail: { label: env.label, error: shortErr, transitionedToNeedsReauth: transitioned },
          });
        }
      }
    }

    // =========================================================================
    // PRIORITY 3: Ephemeral Worker Crash Auto-Reap (with P2-5 Partition Guard + H-08 All-Routes Guard + R-4 Full-Cycle Guard)
    // =========================================================================
    envs = this.db.listEnvironments();
    const nowMsForReap = this.nowFn();
    // R-4: NEVER run fleet auto-reap on targeted `{ envId }` cycles where `totalProbed` is scoped to 1!
    const reapCandidates =
      !opts.allEnvs || this.shouldAbortCycle(cycleDeadlineMs)
        ? []
        : envs.filter((env) => {
          if (env.lifecycle !== 'ephemeral') return false;
          // Never auto-reap non-tailnet hosts (relay/external outages are partitions, not worker death)
          if (env.transport_class !== 'tailnet' && env.transport_class !== 'loopback-test') {
            return false;
          }
          if (env.online === 1) return false;
          // H-08: Ephemeral worker auto-reap MUST require ALL approved routes to be down!
          const approvedEps = this.db
            .listEnvironmentEndpoints(env.id)
            .filter((ep) => ep.approval_status === 'approved' && ep.purpose !== 'human');
          const anyRouteHealthy = approvedEps.some(
            (ep) =>
              classifyEndpointHealth(ep, {
                nowMs: nowMsForReap,
                probeStaleTtlMs: this.config.probeStaleTtlMs,
              }) === 'healthy',
          );
          if (anyRouteHealthy) return false;
          if (!env.offline_since_at) return false;
          const offlineMs = nowMsForReap - Date.parse(env.offline_since_at);
          const reapMinutes = env.reap_after_minutes ?? 15;
          return offlineMs >= reapMinutes * 60 * 1000;
        });

    if (reapCandidates.length > 0 && !this.shouldAbortCycle(cycleDeadlineMs)) {
      const totalProbed = initialEnvs.length;
      const partitionByProbeRate = totalProbed >= 2 && failedProbes / totalProbed >= 0.8;
      let backendState: string | null = null;
      if (!partitionByProbeRate) {
        try {
          backendState = await this.tailscaledStatusFn();
        } catch {
          backendState = null;
        }
      }
      const partitionByTailscale = backendState !== null && backendState !== 'Running';

      if (partitionByProbeRate || partitionByTailscale) {
        this.audit.record({
          actor,
          action: 'worker.auto_reap_skipped_partition',
          outcome: 'ok',
          detail: {
            candidateCount: reapCandidates.length,
            failedProbes,
            totalProbed,
            tailscaleBackendState: backendState,
          },
        });
      } else {
        for (const env of reapCandidates) {
          if (this.shouldAbortCycle(cycleDeadlineMs)) break;
          await this.unlinkInboundAndRemoveEnvironment(env, actor, 'worker.auto_reap');
          reapedWorkers.push(env.id);
        }
      }
    }

    // =========================================================================
    // PRIORITY 3b (R-5): Resume any environments left in `decommissioning` (e.g. after SIGTERM)
    // =========================================================================
    envs = this.db.listEnvironments();
    for (const decomEnv of envs) {
      if (this.shouldAbortCycle(cycleDeadlineMs)) break;
      if (decomEnv.status !== 'decommissioning') continue;
      await this.unlinkInboundAndRemoveEnvironment(decomEnv, actor, 'env.decommission_resume');
    }

    // =========================================================================
    // PRIORITY 4: Desired vs Observed N x N Directed Edge Convergence + Axis 2 Device Links
    // =========================================================================
    envs = this.db.listEnvironments();
    const loadedPolicy = this.db.loadActiveCompiledPolicy();
    const activePolicy = loadedPolicy.ok ? loadedPolicy.policy : null;
    const tagsByEnvId = this.db.getEnvironmentTagsMap();
    if (!loadedPolicy.ok) {
      this.audit.record({
        actor,
        action: 'mesh.policy_compile_error',
        outcome: 'error',
        detail: {
          revision: loadedPolicy.revision?.revision ?? null,
          error: sanitizeErrorMessage(loadedPolicy.error),
          failClosed: true,
        },
      });
    }
    const edgePolicies = new Map<string, ReturnType<HubDatabase['listMeshEdgePolicies']>[number]>();
    const expireIfDue = (
      policy: ReturnType<HubDatabase['listMeshEdgePolicies']>[number] | null,
    ): ReturnType<HubDatabase['listMeshEdgePolicies']>[number] | null => {
      if (!policy || !policy.override_expires_at) return policy;
      const expMs = Date.parse(policy.override_expires_at);
      const nowMs = this.nowFn();
      if (Number.isNaN(expMs) || expMs > nowMs) return policy;
      const previousOverride = policy.access_override;
      const expiredAt = policy.override_expires_at;
      const nowIso = new Date(nowMs).toISOString();
      const cleared = this.db.expireMeshEdgeOverride(
        policy.source_env_id,
        policy.target_env_id,
        expiredAt,
        nowIso,
      );
      if (cleared) {
        this.audit.record({
          actor,
          action: 'mesh.override_expired',
          target: `${policy.source_env_id}->${policy.target_env_id}`,
          outcome: 'ok',
          detail: {
            sourceEnvId: policy.source_env_id,
            targetEnvId: policy.target_env_id,
            previousOverride,
            expiredAt,
          },
        });
      }
      return {
        ...policy,
        access_override: null,
        override_expires_at: null,
        approved_by: null,
        updated_at: nowIso,
      };
    };

    for (const rawPolicy of this.db.listMeshEdgePolicies()) {
      const p = expireIfDue(rawPolicy)!;
      edgePolicies.set(`${p.source_env_id}:${p.target_env_id}`, p);
    }

    // Observe peer links & auto-enable linkedEnvironmentsEnabled on online active hosts
    const observedLinksBySource = new Map<string, Map<string, PeerLinkSummary>>();
    const observedSnapshots = new Map<string, AuthAccessSnapshot>();
    let deadlineExceeded = false;

    for (const env of envs) {
      if (this.stopping) break;
      if (this.nowFn() >= cycleDeadlineMs) {
        deadlineExceeded = true;
        break;
      }
      if (
        env.online !== 1 ||
        env.status === 'needs_reauth' ||
        env.status === 'quarantined' ||
        env.status === 'decommissioning'
      ) {
        continue;
      }
      try {
        const { auth, renewed } = await this.getValidAuthContext(env);
        if (renewed) renewedHubTokens += 1;

        const controlUrl = this.resolveControlUrl(env);
        const rpc = await this.t3Client.openRpcSession(controlUrl, auth);
        try {
          if (env.status === 'active' && env.mesh_enabled === 1) {
            const settings = await rpc.getSettings();
            if (settings['linkedEnvironmentsEnabled'] === false) {
              await rpc.updateSettings({ linkedEnvironmentsEnabled: true });
              this.db.updateEnvironmentLinkedEnabled(env.id, true);
              this.audit.record({
                actor,
                action: 'env.enable_linked_environments',
                target: env.id,
                outcome: 'ok',
                detail: { label: env.label },
              });
            } else if (env.linked_env_enabled !== 1) {
              // On t3 v0.1.17+, linkedEnvironmentsEnabled was graduated to always-on (key omitted)
              this.db.updateEnvironmentLinkedEnabled(env.id, true);
            }
          }

          const listRes = await rpc.listPeerLinks();
          const map = new Map<string, PeerLinkSummary>();
          for (const link of listRes.links) {
            if (typeof link.environmentId === 'string') {
              map.set(link.environmentId, link);
            }
          }
          observedLinksBySource.set(env.id, map);

          const snap = await rpc.getAuthAccessSnapshot();
          observedSnapshots.set(env.id, snap);
        } finally {
          rpc.close();
        }
      } catch (err) {
        this.audit.record({
          actor,
          action: 'mesh.observe_failed',
          target: env.id,
          outcome: 'error',
          detail: { label: env.label, error: sanitizeErrorMessage(err) },
        });
      }
    }

    const filterEnvIds = opts.allEnvs ? null : opts.envIds;
    // R-3: Cache verified peer endpoints per target across all sources in this cycle
    const verifiedEndpointsByTarget = new Map<string, EnvironmentEndpointRecord[]>();

    // Iterate over every ordered pair (A, B) with per-pair try/catch (P2-2) and deadline check (P2-6).
    // Fail-closed: if active policy failed to compile, skip minting/convergence entirely!
    outerPairLoop: for (const source of envs) {
      if (!activePolicy) break outerPairLoop;
      for (const target of envs) {
        if (source.id === target.id) continue;
        if (filterEnvIds && !filterEnvIds.has(source.id) && !filterEnvIds.has(target.id)) continue;

        if (this.stopping) {
          break outerPairLoop;
        }
        if (this.nowFn() >= cycleDeadlineMs) {
          deadlineExceeded = true;
          break outerPairLoop;
        }

        // Re-check peerLinks freeze before every pair so mid-cycle lockdown halts new links immediately
        const peerLinksFrozen = this.db.getReconcileFrozen().peerLinks;

        const policyKey = `${source.id}:${target.id}`;
        const edgePolicy = expireIfDue(edgePolicies.get(policyKey) ?? null);
        if (edgePolicy) {
          edgePolicies.set(policyKey, edgePolicy);
        }
        const compiledEdge = compileEdgeAccess({
          policy: activePolicy,
          source,
          target,
          tagsByEnvId,
          edgePolicy,
          peerLinksFrozen,
          nowMs: this.nowFn(),
        });
        const desired = compiledEdge.desiredAccess;
        const existingState = this.db.getMeshEdgeState(source.id, target.id);
        const observedLink = observedLinksBySource.get(source.id)?.get(target.environment_id) ?? null;
        const observedAccess: PeerAccessLevel | null =
          observedLink && isValidPeerAccessLevel(observedLink.access)
            ? observedLink.access
            : null;
        const observedExpiresIso = observedLink?.expiresAt ?? existingState?.observed_expires_at ?? null;
        const nowIso = new Date(this.nowFn()).toISOString();

        try {
          // Version-allowlist observe-only gate (P1-8) AND needs_reauth mutation freeze (P1-5)
          if (
            source.status === 'observe_only' ||
            target.status === 'observe_only' ||
            source.status === 'needs_reauth' ||
            target.status === 'needs_reauth'
          ) {
            const isReauth = source.status === 'needs_reauth' || target.status === 'needs_reauth';
            this.db.upsertMeshEdgeState({
              sourceEnvId: source.id,
              targetEnvId: target.id,
              desiredAccess: desired,
              observedAccess: observedAccess ?? existingState?.observed_access ?? null,
              targetSessionId: existingState?.target_session_id ?? null,
              state: isReauth ? 'NEEDS_REAUTH' : 'OBSERVE_ONLY',
              observedExpiresAt: observedExpiresIso,
              observedUrls: observedLink?.urls ?? null,
              lastReconciledAt: nowIso,
              lastError: null,
            });
            continue;
          }

          // Case 1: Desired access is 'none' -> ALWAYS revoke on target B directly (P1-2),
          // even while peerLinksFrozen === true!
          if (desired === 'none') {
            const activeTrackedTargetSids = this.db.listIssuedSessions({
              envId: target.id,
              sourceEnvId: source.id,
              kind: 'peer-link',
              onlyActive: true,
            });
            const needsUnlinkOrRevoke =
              observedLink !== null ||
              Boolean(existingState?.target_session_id) ||
              activeTrackedTargetSids.length > 0;

            if (needsUnlinkOrRevoke) {
              const unlinked = await this.unlinkEdge(
                source,
                target,
                observedLink,
                existingState,
                actor,
              );
              if (unlinked) unlinkedEdges += 1;
            } else if (source.online !== 1 && existingState?.observed_access) {
              this.db.upsertMeshEdgeState({
                sourceEnvId: source.id,
                targetEnvId: target.id,
                desiredAccess: 'none',
                observedAccess: existingState.observed_access,
                targetSessionId: null,
                state: 'UNLINKING',
                observedExpiresAt: existingState.observed_expires_at,
                lastReconciledAt: nowIso,
                lastError: null,
              });
            } else if (existingState) {
              // Sparse optimization (P2-2): prune steady-state NONE rows instead of bloating mesh_edge_state
              if (source.status === 'quarantined' || target.status === 'quarantined') {
                this.db.upsertMeshEdgeState({
                  sourceEnvId: source.id,
                  targetEnvId: target.id,
                  desiredAccess: 'none',
                  observedAccess: null,
                  targetSessionId: null,
                  state: 'QUARANTINED',
                  observedExpiresAt: null,
                  lastLinkedUrl: null,
                  lastReconciledAt: nowIso,
                  lastError: null,
                });
              } else {
                this.db.deleteMeshEdgeState(source.id, target.id);
              }
            }
            // P2-2: If desired === 'none' && !existingState && !observedLink -> skip DB write completely!
            continue;
          }

          // Case 2: Desired access !== 'none', check host availability
          if (source.online !== 1 || target.online !== 1) {
            const isCoPresence =
              source.always_on === 0 &&
              target.always_on === 0 &&
              source.lifecycle !== 'ephemeral' &&
              target.lifecycle !== 'ephemeral';
            this.db.upsertMeshEdgeState({
              sourceEnvId: source.id,
              targetEnvId: target.id,
              desiredAccess: desired,
              observedAccess: observedAccess ?? existingState?.observed_access ?? null,
              targetSessionId: existingState?.target_session_id ?? null,
              state: isCoPresence ? 'CO_PRESENCE' : 'WAITING_HOST',
              observedExpiresAt: observedExpiresIso,
              observedUrls: observedLink?.urls ?? null,
              lastReconciledAt: nowIso,
              lastError: null,
            });
            continue;
          }

          // Case 3: Both source & target are online and desired !== 'none'
          // Asymmetric mesh endpoint selection (R-3): filter target endpoints to VERIFIED routes
          // BEFORE selecting primary/alternates so an unverified higher-priority route can NEVER
          // sit at `selected.primary` and cause relink churn!
          const sourceZones = parseEnvironmentEgressZones(source);
          let verifiedTargetEndpoints = verifiedEndpointsByTarget.get(target.id);
          if (!verifiedTargetEndpoints) {
            const targetEndpoints = this.db.listEnvironmentEndpoints(target.id);
            const verifiedList: EnvironmentEndpointRecord[] = [];
            let cachedAuthTarget: DpopAuthContext | null = null;
            const nowMsForFilter = this.nowFn();

            for (const ep of targetEndpoints) {
              if (ep.approval_status !== 'approved' || ep.purpose === 'human') continue;
              if (ep.purpose === 'control' && ep.url === target.primary_url) {
                verifiedList.push(ep);
                continue;
              }
              if (this.isEndpointInRejectionCooldown(ep, nowMsForFilter)) {
                continue;
              }
              if (!cachedAuthTarget) {
                const ctx = await this.getValidAuthContext(target);
                cachedAuthTarget = ctx.auth;
              }
              const ok = await this.isRouteVerifiedForPeerLink(target, ep, cachedAuthTarget);
              if (ok) {
                verifiedList.push(ep);
              } else {
                const backoff = this.recordRejectedUnverifiedRoute(ep.id);
                this.audit.record({
                  actor,
                  action: 'mesh.route_rejected_unverified',
                  target: `${source.id}->${target.id}`,
                  outcome: 'denied',
                  detail: {
                    endpointId: ep.id,
                    url: ep.url,
                    transportClass: ep.transport_class,
                    approvalStatus: ep.approval_status,
                    backoffAttempts: backoff.attempts,
                    retryAfter: backoff.untilIso,
                  },
                });
              }
            }
            verifiedTargetEndpoints = verifiedList;
            verifiedEndpointsByTarget.set(target.id, verifiedList);
          }

          const selectedEndpoint = selectPeerEndpoints(
            sourceZones,
            verifiedTargetEndpoints,
            target.trust_tier,
            {
              nowMs: this.nowFn(),
              probeStaleTtlMs: this.config.probeStaleTtlMs,
            },
          );
          if (!selectedEndpoint.primary) {
            this.db.upsertMeshEdgeState({
              sourceEnvId: source.id,
              targetEnvId: target.id,
              desiredAccess: desired,
              observedAccess: observedAccess ?? existingState?.observed_access ?? null,
              targetSessionId: existingState?.target_session_id ?? null,
              state: 'UNREACHABLE_ZONE',
              observedExpiresAt: observedExpiresIso,
              observedUrls: observedLink?.urls ?? null,
              retryAfter: null,
              attemptCount: 0,
              lastReconciledAt: nowIso,
              lastError: 'no_shared_zone',
            });
            continue;
          }

          const isForced = opts.forceRelink === true || opts.forceEdges.has(policyKey);
          const explicitOverrideApproved =
            opts.approveUpgrades === true ||
            (isEdgeOverrideUnexpired(edgePolicy, this.nowFn()) &&
              getEdgeOverrideSource(edgePolicy) === 'owner' &&
              edgePolicy!.access_override === desired &&
              edgePolicy!.approved_by !== null);

          const drift = classifyAccessDrift(desired, observedAccess, {
            explicitOverrideApproved,
            forceRelink: isForced,
          });

          // P0-1: While peerLinksFrozen === true, NEVER mint a new pairing token on Target B
          // unless Target B STILL has a live unrevoked peer-link session attributed to Source A!
          // If Target B's session was already revoked (e.g. session.lockdown({ includePeerLinks: true })),
          // clean up Source A's stale peer-link via unlinkEdge instead of resurrecting via linkOrRelinkEdge.
          if (peerLinksFrozen) {
            if (drift !== 'downgrade') {
              continue;
            }
            const activeTargetSessions = this.db.listIssuedSessions({
              envId: target.id,
              sourceEnvId: source.id,
              kind: 'peer-link',
              onlyActive: true,
            });
            const targetSnap = observedSnapshots.get(target.id);
            const liveTargetMcpIds = targetSnap
              ? extractMcpSessionIds(targetSnap, target.dpop_session_id)
              : null;
            const hasLiveTargetSession =
              activeTargetSessions.length > 0 &&
              liveTargetMcpIds !== null &&
              activeTargetSessions.some((s) => liveTargetMcpIds.has(s.session_id));
            if (!hasLiveTargetSession) {
              const unlinked = await this.unlinkEdge(
                source,
                target,
                observedLink,
                existingState,
                actor,
              );
              if (unlinked) unlinkedEdges += 1;
              continue;
            }
          }

          if (drift === 'upgrade_wait') {
            this.db.upsertMeshEdgeState({
              sourceEnvId: source.id,
              targetEnvId: target.id,
              desiredAccess: desired,
              observedAccess,
              targetSessionId: existingState?.target_session_id ?? null,
              state: 'DRIFT_UPGRADE_WAIT',
              observedExpiresAt: observedExpiresIso,
              observedUrls: observedLink?.urls ?? null,
              lastReconciledAt: nowIso,
              lastError: null,
            });
            continue;
          }

          const dueForRenewal =
            observedLink !== null && isEdgeDueForProactiveRenewal(observedLink, this.nowFn());
          // H-19 / R-3: Compare normalized origins against `last_linked_url` (falling back to
          // `observedLink.urls[0]`) vs verified `selectedEndpoint.primary.url` to eliminate relink churn!
          const currentLinkedUrl =
            existingState?.last_linked_url ??
            (observedLink && Array.isArray(observedLink.urls) && observedLink.urls.length > 0
              ? observedLink.urls[0]!
              : null);
          const routeFailoverNeeded =
            observedLink !== null &&
            currentLinkedUrl !== null &&
            normalizeOriginForCompare(currentLinkedUrl) !==
              normalizeOriginForCompare(selectedEndpoint.primary.url);

          if (
            drift === 'missing' ||
            drift === 'downgrade' ||
            drift === 'upgrade_approved' ||
            isForced ||
            dueForRenewal ||
            routeFailoverNeeded
          ) {
            // Bug 3: Honor persisted exponential backoff (30s -> 60s -> 5m -> 15m) on BACKOFF_ERROR edges!
            if (
              !isForced &&
              existingState?.state === 'BACKOFF_ERROR' &&
              existingState.retry_after &&
              Date.parse(existingState.retry_after) > this.nowFn()
            ) {
              continue;
            }

            const isRelink = observedLink !== null;
            const res = await this.linkOrRelinkEdge(
              source,
              target,
              desired as LinkableAccess,
              existingState?.target_session_id ?? null,
              isRelink,
              actor,
              selectedEndpoint.primary.url,
              // H-17: Cap alternateUrls passed to peerLinks.link at 4
              selectedEndpoint.alternates.slice(0, 4).map((ep) => ep.url),
              drift === 'downgrade',
            );
            if (!res.aborted) {
              if (isRelink) relinkedEdges += 1;
              else linkedEdges += 1;
              if (res.revokedOrphan) revokedOrphans += 1;
            }
            continue;
          }

          // Edge matches desired and is healthy
          this.db.upsertMeshEdgeState({
            sourceEnvId: source.id,
            targetEnvId: target.id,
            desiredAccess: desired,
            observedAccess,
            targetSessionId: existingState?.target_session_id ?? null,
            state: 'CONVERGED',
            observedExpiresAt:
              observedLink !== null
                ? new Date(
                    computeEffectiveEdgeExpiryMs(observedLink) ?? this.nowFn(),
                  ).toISOString()
                : observedExpiresIso,
            observedUrls: observedLink?.urls ?? null,
            lastLinkedUrl: existingState?.last_linked_url ?? selectedEndpoint.primary.url,
            retryAfter: null,
            attemptCount: 0,
            lastReconciledAt: nowIso,
            lastError: null,
          });
        } catch (err) {
          // P2-2 + Bug 3 + Bug 4: Never abort cycle; persist exponential backoff & sanitized short error code
          const shortErr = formatShortErrorCode(err);
          const nextAttempts = (existingState?.attempt_count ?? 0) + 1;
          const retryAfterIso = new Date(
            this.nowFn() + computeEdgeBackoffMs(nextAttempts),
          ).toISOString();
          this.db.upsertMeshEdgeState({
            sourceEnvId: source.id,
            targetEnvId: target.id,
            desiredAccess: desired,
            observedAccess: observedAccess ?? existingState?.observed_access ?? null,
            targetSessionId: existingState?.target_session_id ?? null,
            state: 'BACKOFF_ERROR',
            observedExpiresAt: observedExpiresIso,
            retryAfter: retryAfterIso,
            attemptCount: nextAttempts,
            lastReconciledAt: nowIso,
            lastError: shortErr,
          });
          this.audit.record({
            actor,
            action: desired === 'none' ? 'mesh.unlink' : observedLink ? 'mesh.relink' : 'mesh.link',
            target: `${source.id}->${target.id}`,
            outcome: 'error',
            detail: {
              sourceLabel: source.label,
              targetLabel: target.label,
              desired,
              attemptCount: nextAttempts,
              retryAfter: retryAfterIso,
              error: shortErr,
            },
          });
        }
      }
    }

    if (deadlineExceeded) {
      this.audit.record({
        actor,
        action: 'mesh.cycle_deadline_exceeded',
        outcome: 'error',
        detail: {
          deadlineMs: this.config.cycleDeadlineMs ?? DEFAULT_CYCLE_DEADLINE_MS,
          elapsedMs: Math.max(0, this.nowFn() - startMs),
        },
      });
    } else if (!this.stopping) {
      // Axis 2: Reconcile device_env_links against active compiled policy (downgrades/removals/offline recovery)
      if (activePolicy) {
        const axis2Plan = planAndApplyDeviceEnvPolicyLinks(this.db, {
          policy: activePolicy,
          approveUpgrades: opts.approveUpgrades,
          nowIso: new Date(this.nowFn()).toISOString(),
        });
        for (const rev of axis2Plan.revocationsNeeded) {
          await this.revokeDeviceEnvSessionsForPolicyDrift(
            rev.deviceId,
            rev.envId,
            actor,
            rev.reason,
          );
        }
      }
      // P2-3 + Bug 5: Safe orphan GC per online active target B with live peerLinks verification & 120s grace window
      revokedOrphans += await this.sweepAttributedOrphans(
        envs,
        observedSnapshots,
        observedLinksBySource,
        actor,
        cycleDeadlineMs,
      );
      // H-37: Periodic 24h DB retention sweep (audit_log > 90d, completed pending_revocations > 30d, expired WebAuthn sessions)
      this.runRetentionSweepIfDue();
    }

    // =========================================================================
    // Observability: Evaluate Drift + Emit Split Healthchecks.io Pings
    // =========================================================================
    const finalEnvs = this.db.listEnvironments();
    const finalEdges = this.db.listMeshEdgeState();
    const finalPending = this.db.listPendingActions(true);
    const driftReasons = this.evaluateDriftReasons(finalEnvs, finalEdges, finalPending);
    this.lastDriftReasons = driftReasons;

    const livenessPingSent = await this.emitLivenessPing(finalEnvs, finalEdges, finalPending);
    const driftPingKind = await this.emitDriftPing(driftReasons);

    const endMs = this.nowFn();
    return {
      startedAt,
      completedAt: new Date(endMs).toISOString(),
      durationMs: Math.max(0, endMs - startMs),
      probedHosts: initialEnvs.length,
      onlineHosts: onlineEnvs.length,
      drainedPendingActions,
      renewedHubTokens,
      reapedWorkers,
      linkedEdges,
      relinkedEdges,
      unlinkedEdges,
      revokedOrphans,
      driftReasons,
      livenessPingSent,
      driftPingKind,
    };
  }

  /**
   * P2-3 + Bug 5: Safe per-target orphan GC.
   * For each online active target B, revokes any `mcp-client` session clearly attributed to a known
   * active source A (`T3 Code · <A>` or `Link · <A>`) that is NOT the current `target_session_id`
   * on any live edge to B, NOT B's hub session / current, NOT protected, NOT within the 120s grace
   * window, and NOT backing an unattributed live peer link confirmed via `source.peerLinks.list()`.
   */
  private async sweepAttributedOrphans(
    envs: EnvironmentRecord[],
    observedSnapshots: Map<string, AuthAccessSnapshot>,
    observedLinksBySource: Map<string, Map<string, PeerLinkSummary>>,
    actor: string,
    cycleDeadlineMs: number,
  ): Promise<number> {
    let revokedCount = 0;
    const activeSources = envs.filter((e) => e.status === 'active' && e.mesh_enabled === 1);
    const nowMs = this.nowFn();

    for (const target of envs) {
      if (this.shouldAbortCycle(cycleDeadlineMs)) break;
      if (target.online !== 1 || target.status !== 'active' || target.mesh_enabled !== 1) continue;
      const snap = observedSnapshots.get(target.id);
      if (!snap) continue;

      const candidateOrphans: Array<{
        sid: string;
        source: EnvironmentRecord;
        issuedAtMs: number | null;
      }> = [];
      const currentTargetSids = new Set(
        this.db
          .listMeshEdgeStatesByTarget(target.id)
          .map((e) => e.target_session_id)
          .filter((sid): sid is string => Boolean(sid)),
      );

      for (const s of snap.clientSessions) {
        const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
        if (
          !sid ||
          sid === target.dpop_session_id ||
          s['current'] === true ||
          this.db.isProtectedSession(target.id, sid) ||
          currentTargetSids.has(sid)
        ) {
          continue;
        }
        const rawIssued =
          typeof s['issuedAt'] === 'string'
            ? s['issuedAt']
            : typeof s['createdAt'] === 'string'
              ? s['createdAt']
              : null;
        const issuedAtMs = rawIssued ? Date.parse(rawIssued) : Number.NaN;

        // Bug 5: Skip sessions minted within the 120s grace window
        if (!Number.isNaN(issuedAtMs) && nowMs - issuedAtMs < ORPHAN_GC_GRACE_WINDOW_MS) {
          continue;
        }

        for (const source of activeSources) {
          if (source.id === target.id) continue;
          if (isMcpSessionAttributedToSourceLabel(s, source.label)) {
            candidateOrphans.push({
              sid,
              source,
              issuedAtMs: Number.isNaN(issuedAtMs) ? null : issuedAtMs,
            });
            break;
          }
        }
      }

      if (candidateOrphans.length === 0) continue;

      // Bug 5: Verify live source.peerLinks.list() for online sources before revoking!
      const liveLinksCache = new Map<string, Map<string, PeerLinkSummary>>();
      const getSourceLiveLinks = async (
        source: EnvironmentRecord,
      ): Promise<Map<string, PeerLinkSummary> | null> => {
        if (source.online !== 1) return null;
        const cached = liveLinksCache.get(source.id);
        if (cached) return cached;
        try {
          const { auth: sourceAuth } = await this.getValidAuthContext(source);
          const rpc = await this.t3Client.openRpcSession(this.resolveControlUrl(source), sourceAuth);
          try {
            const listRes = await rpc.listPeerLinks();
            const map = new Map<string, PeerLinkSummary>();
            for (const link of listRes.links) {
              if (typeof link.environmentId === 'string') {
                map.set(link.environmentId, link);
              }
            }
            liveLinksCache.set(source.id, map);
            return map;
          } finally {
            rpc.close();
          }
        } catch {
          return observedLinksBySource.get(source.id) ?? null;
        }
      };

      try {
        await this.withTargetLock(target.id, async () => {
          const freshCurrentSids = new Set(
            this.db
              .listMeshEdgeStatesByTarget(target.id)
              .map((e) => e.target_session_id)
              .filter((sid): sid is string => Boolean(sid)),
          );
          const { auth } = await this.getValidAuthContext(target);

          for (const { sid, source } of candidateOrphans) {
            if (
              sid === target.dpop_session_id ||
              this.db.isProtectedSession(target.id, sid) ||
              freshCurrentSids.has(sid)
            ) {
              continue;
            }

            // Bug 5: Check edge recency (< 120s on non-converged/unattributed edge) and live peerLinks.list()
            const edge = this.db.getMeshEdgeState(source.id, target.id);
            const edgeUpdatedMs = edge?.last_reconciled_at
              ? Date.parse(edge.last_reconciled_at)
              : Number.NaN;
            if (
              edge &&
              (edge.state === 'BACKOFF_ERROR' || edge.state === 'LINKING' || edge.state === 'RENEWING') &&
              !Number.isNaN(edgeUpdatedMs) &&
              this.nowFn() - edgeUpdatedMs < ORPHAN_GC_GRACE_WINDOW_MS
            ) {
              continue;
            }

            if (source.online === 1) {
              const liveSourceLinks = await getSourceLiveLinks(source);
              const hasActivePeerLink = liveSourceLinks?.has(target.environment_id) === true;
              if (hasActivePeerLink && !edge?.target_session_id) {
                // Active link exists on source A, but hub timed out before recording target_session_id -> DO NOT revoke!
                continue;
              }
            }

            try {
              await this.t3Client.revokeClientSession(this.resolveControlUrl(target), auth, sid);
              this.db.markIssuedSessionRevoked(target.id, sid);
              revokedCount += 1;
              this.audit.record({
                actor,
                action: 'mesh.orphan_gc',
                target: `${source.id}->${target.id}`,
                outcome: 'ok',
                detail: {
                  sourceLabel: source.label,
                  targetLabel: target.label,
                  sessionId: sid,
                },
              });
            } catch {
              // Best-effort GC; will retry next cycle if still present
            }
          }
        });
      } catch {
        // Ignore transient lock/auth errors in GC pass
      }
    }

    return revokedCount;
  }

  private async drainPendingAction(
    env: EnvironmentRecord,
    action: PendingActionRecord,
    actor: string,
  ): Promise<{ completed: boolean; renewedToken: boolean }> {
    let renewedToken = false;
    try {
      const { auth, renewed } = await this.getValidAuthContext(env);
      renewedToken = renewed;
      const controlUrl = this.resolveControlUrl(env);
      const payload = JSON.parse(action.payload_json) as Record<string, unknown>;

      if (action.action_type === 'revoke_pairing_link') {
        // H-39: Durable pairing-link auto-revoke drained after not_before once target is online
        const pairingLinkId =
          typeof payload['pairingLinkId'] === 'string' ? payload['pairingLinkId'] : '';
        if (pairingLinkId) {
          await this.t3Client.revokePairingLink(controlUrl, auth, pairingLinkId);
          this.db.markMintedPairingLinkRevoked(env.id, pairingLinkId);
        }
        this.db.markPendingActionCompleted(action.id);
        this.audit.record({
          actor,
          action: 'onboard.auto_revoke',
          target: `${env.id}:${pairingLinkId}`,
          outcome: 'ok',
          detail: { actionId: action.id, actionType: action.action_type, drained: true },
        });
        return { completed: true, renewedToken };
      }

      if (action.action_type === 'unlink_peer') {
        const targetT3EnvId =
          typeof payload['targetT3EnvId'] === 'string' ? payload['targetT3EnvId'] : '';
        if (targetT3EnvId) {
          const rpc = await this.t3Client.openRpcSession(controlUrl, auth);
          try {
            await rpc.unlinkPeer(targetT3EnvId);
          } finally {
            rpc.close();
          }
        }
        this.db.markPendingActionCompleted(action.id);
        this.audit.record({
          actor,
          action: 'pending_action.drained',
          target: env.id,
          outcome: 'ok',
          detail: { actionId: action.id, actionType: action.action_type },
        });
        return { completed: true, renewedToken };
      }

      if (
        action.action_type === 'revoke_session' ||
        action.action_type === 'revoke_peer_session' ||
        action.action_type === 'revoke_all_non_protected'
      ) {
        const mode = typeof payload['mode'] === 'string' ? payload['mode'] : null;

        if (action.action_type === 'revoke_all_non_protected' || mode === 'lockdown') {
          // P2-4 & P3-8: Hardened Lockdown drain (preserve ONLY hub/current, protected, attributed live peer-links; revoke pairingLinks; per-session try/catch)
          const includePeerLinks = payload['includePeerLinks'] === true;
          const snapshot = await this.t3Client.getAuthAccessSnapshot(controlUrl, auth);
          const attributedPeers = getAttributedLivePeerSessionIds(this.db, env.id);
          const errors: string[] = [];

          for (const s of snapshot.clientSessions) {
            const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
            if (!sid) continue;
            if (sid === env.dpop_session_id || s['current'] === true) continue;
            if (this.db.isProtectedSession(env.id, sid)) continue;
            if (!includePeerLinks && attributedPeers.has(sid)) continue;
            try {
              await this.t3Client.revokeClientSession(controlUrl, auth, sid);
              this.db.markIssuedSessionRevoked(env.id, sid);
            } catch (err) {
              errors.push(`session ${sid}: ${sanitizeErrorMessage(err)}`);
            }
          }

          for (const p of snapshot.pairingLinks) {
            const linkId = typeof p['id'] === 'string' ? p['id'] : null;
            if (!linkId) continue;
            try {
              await this.t3Client.revokePairingLink(controlUrl, auth, linkId);
            } catch (err) {
              errors.push(`pairing ${linkId}: ${sanitizeErrorMessage(err)}`);
            }
          }

          this.db.markPendingActionCompleted(action.id);
          this.audit.record({
            actor,
            action: 'pending_action.drained',
            target: env.id,
            outcome: 'ok',
            detail: {
              actionId: action.id,
              actionType: action.action_type,
              partialErrors: errors.length > 0 ? errors : undefined,
            },
          });
          return { completed: true, renewedToken };
        } else if (typeof payload['sessionId'] === 'string' && payload['sessionId']) {
          const sid = payload['sessionId'];
          if (sid !== env.dpop_session_id && !this.db.isProtectedSession(env.id, sid)) {
            await this.t3Client.revokeClientSession(controlUrl, auth, sid);
            this.db.markIssuedSessionRevoked(env.id, sid);
          }
        } else if (typeof payload['deviceId'] === 'string' && payload['deviceId']) {
          const deviceId = payload['deviceId'].trim().toLowerCase();
          const trackedIds = new Set<string>(
            this.db
              .listIssuedSessions({ envId: env.id, deviceId })
              .map((r) => r.session_id),
          );
          if (Array.isArray(payload['trackedSessionIds'])) {
            for (const rawSid of payload['trackedSessionIds']) {
              if (typeof rawSid === 'string' && rawSid) trackedIds.add(rawSid);
            }
          }

          const toRevoke = new Set<string>();
          for (const sid of trackedIds) {
            if (sid !== env.dpop_session_id && !this.db.isProtectedSession(env.id, sid)) {
              toRevoke.add(sid);
            }
          }

          // Always query live snapshot to catch unscraped sessions matching deviceId label suffix
          // (even when trackedSessionIds is empty!). If WS fails on observe_only host, still complete
          // HTTP revocations for any trackedIds we already have.
          try {
            const snapshot = await this.t3Client.getAuthAccessSnapshot(controlUrl, auth);
            for (const s of snapshot.clientSessions) {
              const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
              if (
                !sid ||
                sid === env.dpop_session_id ||
                s['current'] === true ||
                this.db.isProtectedSession(env.id, sid)
              ) {
                continue;
              }
              const clientLabel = getClientLabel(s);
              const trimmedLabel = clientLabel.trim();
              const dashMatch = /-([0-9a-f]{4})$/i.exec(trimmedLabel);
              const dotMatch = /·\s*([0-9a-f]{4})$/i.exec(trimmedLabel);
              const extractedSuffix = (dashMatch?.[1] ?? dotMatch?.[1] ?? '').toLowerCase();
              if (
                trackedIds.has(sid) ||
                extractedSuffix === deviceId ||
                trimmedLabel.toLowerCase() === deviceId
              ) {
                toRevoke.add(sid);
              }
            }
          } catch (snapErr) {
            if (toRevoke.size === 0) {
              throw snapErr;
            }
          }

          for (const sid of toRevoke) {
            try {
              await this.t3Client.revokeClientSession(controlUrl, auth, sid);
              this.db.markIssuedSessionRevoked(env.id, sid);
            } catch {
              // Continue revoking remaining sessions even if one returns 404/403
            }
          }
        }

        this.db.markPendingActionCompleted(action.id);
        this.audit.record({
          actor,
          action: 'pending_action.drained',
          target: env.id,
          outcome: 'ok',
          detail: { actionId: action.id, actionType: action.action_type },
        });
        return { completed: true, renewedToken };
      }

      this.db.markPendingActionCompleted(action.id);
      return { completed: true, renewedToken };
    } catch (err) {
      this.db.markPendingActionError(action.id, formatShortErrorCode(err));
      return { completed: false, renewedToken };
    }
  }

  /**
   * Links or re-links A -> B strictly under B's per-target single-flight mutex:
   * 1. Re-reads source, target, and edge state from DB inside lock (P1-2, P2-1)
   * 2. Snapshots B's mcp-client session IDs BEFORE linking
   * 3. Mints peer-link pairing token on B
   * 4. Calls peerLinks.link on A (omitting expectedLabel per P3-1)
   * 5. Snapshots B's mcp-client session IDs AFTER linking (no dangerous afterAllIds fallback per P2-3)
   * 6. Explicitly revokes superseded oldTargetSessionId on B (0 orphans!)
   */
  private async linkOrRelinkEdge(
    source: EnvironmentRecord,
    target: EnvironmentRecord,
    desired: LinkableAccess,
    oldTargetSessionId: string | null,
    isRelink: boolean,
    actor: string,
    selectedTargetUrl = target.primary_url,
    alternateUrls: string[] = [],
    allowWhileFrozen = false,
  ): Promise<{ targetSessionId: string | null; revokedOrphan: boolean; aborted?: boolean }> {
    return this.withTargetLock(target.id, async () => {
      // P1-3: Re-check peerLinks freeze inside target mutex before minting or linking
      if (this.db.getReconcileFrozen().peerLinks && !allowWhileFrozen) {
        return { targetSessionId: null, revokedOrphan: false, aborted: true };
      }

      // P1-2: Re-read source & target inside lock to prevent racing Lost-Host / Quarantine / Delete!
      const freshSource = this.db.getEnvironmentById(source.id);
      const freshTarget = this.db.getEnvironmentById(target.id);
      if (
        !freshSource ||
        !freshTarget ||
        freshSource.status !== 'active' ||
        freshSource.mesh_enabled !== 1 ||
        freshTarget.status !== 'active' ||
        freshTarget.mesh_enabled !== 1
      ) {
        return { targetSessionId: null, revokedOrphan: false, aborted: true };
      }

      // P2-1: Re-read edge state inside lock so superseded target_session_id is never stale
      const freshEdgeState = this.db.getMeshEdgeState(freshSource.id, freshTarget.id);
      const effectiveOldTargetSessionId = freshEdgeState?.target_session_id ?? oldTargetSessionId;

      const { auth: authSource } = await this.getValidAuthContext(freshSource);
      const { auth: authTarget } = await this.getValidAuthContext(freshTarget);

      // H-01 & H-17: Re-verify EVERY candidate primary & alternate route BEFORE minting a pairing token!
      // Every route MUST be approval_status === 'approved', non-human, AND verified by either:
      //  - primary control route, OR
      //  - tailnet WhoIs nodeStableId match against freshTarget.tailscale_stable_id, OR
      //  - authenticated DPoP identity verification (last_auth_verified_at or live getAuthAccessSnapshot).
      const freshEndpoints = this.db.listEnvironmentEndpoints(freshTarget.id);
      const candidateUrls = [selectedTargetUrl, ...alternateUrls];
      const verifiedUrls: string[] = [];
      const seenVerified = new Set<string>();

      for (const candidateUrl of candidateUrls) {
        if (seenVerified.has(candidateUrl)) continue;
        const ep = freshEndpoints.find(
          (e) =>
            e.url === candidateUrl &&
            e.approval_status === 'approved' &&
            (e.purpose === 'control' || e.purpose === 'mesh' || e.purpose === 'all'),
        );
        if (!ep) continue;

        const ok = await this.isRouteVerifiedForPeerLink(freshTarget, ep, authTarget);
        if (!ok) {
          const backoff = this.recordRejectedUnverifiedRoute(ep.id);
          this.audit.record({
            actor,
            action: 'mesh.route_rejected_unverified',
            target: `${freshSource.id}->${freshTarget.id}`,
            outcome: 'denied',
            detail: {
              endpointId: ep.id,
              url: ep.url,
              transportClass: ep.transport_class,
              approvalStatus: ep.approval_status,
              backoffAttempts: backoff.attempts,
              retryAfter: backoff.untilIso,
            },
          });
          continue;
        }
        seenVerified.add(candidateUrl);
        verifiedUrls.push(candidateUrl);
        if (verifiedUrls.length >= 5) break; // 1 primary + max 4 alternates (H-17)
      }

      if (verifiedUrls.length === 0) {
        this.db.upsertMeshEdgeState({
          sourceEnvId: freshSource.id,
          targetEnvId: freshTarget.id,
          desiredAccess: desired,
          observedAccess: freshEdgeState?.observed_access ?? null,
          targetSessionId: freshEdgeState?.target_session_id ?? null,
          state: 'BACKOFF_ERROR',
          observedExpiresAt: freshEdgeState?.observed_expires_at ?? null,
          retryAfter: new Date(
            this.nowFn() + computeEdgeBackoffMs((freshEdgeState?.attempt_count ?? 0) + 1),
          ).toISOString(),
          attemptCount: (freshEdgeState?.attempt_count ?? 0) + 1,
          lastReconciledAt: new Date(this.nowFn()).toISOString(),
          lastError: 'route_unverified',
        });
        return { targetSessionId: null, revokedOrphan: false, aborted: true };
      }

      const verifiedPrimaryUrl = verifiedUrls[0]!;
      const verifiedAlternateUrls = verifiedUrls.slice(1, 5);
      const sourceControlUrl = this.resolveControlUrl(freshSource);
      const targetControlUrl = this.resolveControlUrl(freshTarget);

      const beforeSnap = await this.t3Client.getAuthAccessSnapshot(targetControlUrl, authTarget);
      const beforeMcpIds = extractMcpSessionIds(beforeSnap, freshTarget.dpop_session_id);

      // P0-1: Under target mutex, if peerLinks is frozen (even with allowWhileFrozen=true for downgrade),
      // verify Target B STILL holds a live unrevoked peer-link session for Source A right now!
      if (this.db.getReconcileFrozen().peerLinks) {
        if (!allowWhileFrozen) {
          return { targetSessionId: null, revokedOrphan: false, aborted: true };
        }
        const activeTracked = this.db.listIssuedSessions({
          envId: freshTarget.id,
          sourceEnvId: freshSource.id,
          kind: 'peer-link',
          onlyActive: true,
        });
        const liveOnTarget = activeTracked.some((s) => beforeMcpIds.has(s.session_id));
        if (!liveOnTarget) {
          return { targetSessionId: null, revokedOrphan: false, aborted: true };
        }
      }

      const pairing = await this.t3Client.createPairingToken(targetControlUrl, authTarget, {
        purpose: 'peer-link',
        access: desired,
        label: `Link · ${freshSource.label}`,
      });

      // P1-3 + P0-1: Post-mint freeze & target/source eligibility re-check before calling peerLinks.link!
      // If lockdown froze peerLinks (or revoked Target B's active peer session) while createPairingToken
      // was in flight, revoke the orphan link and abort.
      const postFrozenNow = this.db.getReconcileFrozen().peerLinks;
      let postFreeze = false;
      if (postFrozenNow) {
        if (!allowWhileFrozen) {
          postFreeze = true;
        } else {
          const postActiveTracked = this.db.listIssuedSessions({
            envId: freshTarget.id,
            sourceEnvId: freshSource.id,
            kind: 'peer-link',
            onlyActive: true,
          });
          postFreeze = !postActiveTracked.some((s) => beforeMcpIds.has(s.session_id));
        }
      }
      const postSource = this.db.getEnvironmentById(freshSource.id);
      const postTarget = this.db.getEnvironmentById(freshTarget.id);
      if (
        postFreeze ||
        !postSource ||
        !postTarget ||
        postSource.status !== 'active' ||
        postSource.mesh_enabled !== 1 ||
        postTarget.status !== 'active' ||
        postTarget.mesh_enabled !== 1
      ) {
        let revokedOrphan = false;
        try {
          const rev = await this.t3Client.revokePairingLink(targetControlUrl, authTarget, pairing.id);
          revokedOrphan = Boolean(rev.revoked);
        } catch {
          this.db.enqueuePendingAction({
            envId: freshTarget.id,
            actionType: 'revoke_pairing_link',
            payload: { pairingLinkId: pairing.id },
            createdBy: `freeze-abort:${actor}`,
          });
        }
        return { targetSessionId: null, revokedOrphan, aborted: true };
      }

      const omitExpectedEnvId =
        this.config.allowLoopbackForTests && isLoopbackUrl(verifiedPrimaryUrl);

      // Bug 3: If peerLinks.link fails (or opening source RPC fails), immediately attempt best-effort
      // revokePairingLink(B, pairing.id) so unredeemed pairing codes never leak!
      let linkResult: Record<string, unknown>;
      let linkSucceeded = false;
      try {
        const rpcSource = await this.t3Client.openRpcSession(sourceControlUrl, authSource);
        try {
          // P3-1: Omit expectedLabel so hub renames/collision suffixes never break linking
          linkResult = await rpcSource.linkPeer({
            url: verifiedPrimaryUrl,
            ...(verifiedAlternateUrls.length > 0 ? { alternateUrls: verifiedAlternateUrls } : {}),
            pairingCode: pairing.credential,
            access: desired,
            ...(omitExpectedEnvId ? {} : { expectedEnvironmentId: freshTarget.environment_id }),
          });
          linkSucceeded = true;
        } finally {
          rpcSource.close();
        }
      } finally {
        if (!linkSucceeded) {
          try {
            await this.t3Client.revokePairingLink(targetControlUrl, authTarget, pairing.id);
          } catch {
            // Best-effort revocation on link failure
          }
        }
      }

      const afterSnap = await this.t3Client.getAuthAccessSnapshot(targetControlUrl, authTarget);
      const afterMcpIds = extractMcpSessionIds(afterSnap, freshTarget.dpop_session_id);

      // P2-3: Match ONLY mcp-client/bot/bearer sessions (NEVER fall back to arbitrary non-hub human sessions!)
      let newTargetSessionId: string | null = null;
      for (const sid of afterMcpIds) {
        if (!beforeMcpIds.has(sid)) {
          newTargetSessionId = sid;
          break;
        }
      }

      const expiresAt =
        typeof linkResult['expiresAt'] === 'string'
          ? linkResult['expiresAt']
          : new Date(this.nowFn() + 30 * 24 * 60 * 60 * 1000).toISOString();
      const observedUrls = Array.isArray(linkResult['urls'])
        ? (linkResult['urls'] as string[])
        : [verifiedPrimaryUrl, ...verifiedAlternateUrls];

      this.db.upsertMeshEdgeState({
        sourceEnvId: freshSource.id,
        targetEnvId: freshTarget.id,
        desiredAccess: desired,
        observedAccess: desired,
        targetSessionId: newTargetSessionId,
        state: 'CONVERGED',
        observedExpiresAt: expiresAt,
        observedUrls,
        lastLinkedUrl: verifiedPrimaryUrl,
        retryAfter: null,
        attemptCount: 0,
        lastReconciledAt: new Date(this.nowFn()).toISOString(),
        lastError: newTargetSessionId ? null : 'target_session_id_unattributed',
      });

      if (newTargetSessionId) {
        this.db.upsertIssuedSession({
          envId: freshTarget.id,
          sessionId: newTargetSessionId,
          kind: 'peer-link',
          sourceEnvId: freshSource.id,
        });
      }

      // Explicitly revoke superseded target session on B (zero orphans!)
      let revokedOrphan = false;
      if (
        effectiveOldTargetSessionId &&
        effectiveOldTargetSessionId !== newTargetSessionId &&
        effectiveOldTargetSessionId !== freshTarget.dpop_session_id &&
        !this.db.isProtectedSession(freshTarget.id, effectiveOldTargetSessionId)
      ) {
        try {
          await this.t3Client.revokeClientSession(
            targetControlUrl,
            authTarget,
            effectiveOldTargetSessionId,
          );
          this.db.markIssuedSessionRevoked(freshTarget.id, effectiveOldTargetSessionId);
          revokedOrphan = true;
        } catch {
          this.enqueueRevokePeerSessionDedup(
            freshTarget.id,
            effectiveOldTargetSessionId,
            freshSource.id,
            actor,
          );
        }
      }

      this.audit.record({
        actor,
        action: isRelink ? 'mesh.relink' : 'mesh.link',
        target: `${freshSource.id}->${freshTarget.id}`,
        outcome: 'ok',
        detail: {
          sourceLabel: freshSource.label,
          targetLabel: freshTarget.label,
          access: desired,
          url: verifiedPrimaryUrl,
          alternateUrls: verifiedAlternateUrls,
          targetSessionId: newTargetSessionId,
          revokedOrphan,
        },
      });

      return { targetSessionId: newTargetSessionId, revokedOrphan };
    });
  }

  /**
   * H-01 / R-1 / R-2: Verifies that an approved target route is authentically bound to `target`
   * before minting a peer-link pairing credential for it:
   * - Control route (`purpose === 'control' && url === primary_url`): verified by enrollment/pinning.
   * - Non-control routes: MUST have `approval_status === 'approved'` AND `approved_by IS NOT NULL`.
   * - Tailnet routes: fail closed while `tailscale_stable_id IS NULL` on a `tailnet` target;
   *   re-verify live WhoIs on EVERY link when `target.tailscale_stable_id` is set.
   * - Enforce `routeVerifyTtlMs` (default 24h) TTL on `last_auth_verified_at`.
   * - When missing/expired, run non-forgeable write-through-candidate / read-back-via-control nonce proof
   *   (NEVER trust candidate's `getAuthAccessSnapshot` reply or `current === true`!).
   */
  private async isRouteVerifiedForPeerLink(
    target: EnvironmentRecord,
    ep: EnvironmentEndpointRecord,
    authTarget: DpopAuthContext,
  ): Promise<boolean> {
    if (ep.approval_status !== 'approved') return false;
    if (ep.purpose === 'human') return false;

    // Primary control endpoint already verified by environmentId pinning + hub DPoP session
    if (ep.purpose === 'control' && ep.url === target.primary_url) {
      return true;
    }

    // R-2: Fail closed on any non-control route without owner approval provenance
    if (!ep.approved_by) {
      return false;
    }

    // R-1 / R-2: For tailnet routes, fail closed while tailscale_stable_id IS NULL on a tailnet target,
    // and re-verify live WhoIs on EVERY link when tailscale_stable_id is set!
    if (ep.transport_class === 'tailnet') {
      if (target.transport_class === 'tailnet' && !target.tailscale_stable_id) {
        return false;
      }
      if (target.tailscale_stable_id && this.whois) {
        let whoisMatched = false;
        try {
          const validated = await validateEnvironmentUrl(ep.url, this.getUrlGuardOptions());
          const whoisRes = await this.whois.lookup(validated.pinnedAddress.address);
          whoisMatched = Boolean(
            whoisRes?.nodeStableId && whoisRes.nodeStableId === target.tailscale_stable_id,
          );
        } catch {
          whoisMatched = false;
        }
        const ownerExplicitCrossNode =
          ep.added_by === ep.approved_by && !ep.approved_by.startsWith('token:');
        if (!whoisMatched && !ownerExplicitCrossNode) {
          return false;
        }
      }
    }

    // R-1: Enforce 24h TTL (`routeVerifyTtlMs`) on `last_auth_verified_at`
    if (
      isRouteAuthVerificationFresh(
        ep.last_auth_verified_at,
        this.nowFn(),
        this.getRouteVerifyTtlMs(),
      )
    ) {
      return true;
    }

    // Missing or expired `last_auth_verified_at`: run non-forgeable control-plane nonce proof!
    try {
      const verified = await this.verifyRouteIdentityViaControlNonce(target, ep.url, authTarget);
      this.db.markEndpointAuthVerified(target.id, ep.id, verified.verifiedAt);
      this.rejectedRouteCooldowns.delete(ep.id);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * P1-2: Never trusts source's `endedThere: true` on unlink/quarantine.
   * Always revokes candidate peer sessions DIRECTLY on target B under B's lock
   * (or queues `revoke_peer_session` on B if B is offline/fails), even if source A is offline
   * or compromised. Source A's `peerLinks.unlink` is treated as best-effort UI cleanup only.
   */
  private async unlinkEdge(
    source: EnvironmentRecord,
    target: EnvironmentRecord,
    observedLink: PeerLinkSummary | null,
    existingState: MeshEdgeStateRecord | null,
    actor: string,
  ): Promise<boolean> {
    let sourceRemoved = false;
    let sourceError: string | null = null;

    // Step 1: Best-effort UI cleanup on source A (never relied upon for security revocation!)
    if (source.online === 1 && observedLink !== null) {
      try {
        const { auth: authSource } = await this.getValidAuthContext(source);
        const rpc = await this.t3Client.openRpcSession(this.resolveControlUrl(source), authSource);
        try {
          const res = await rpc.unlinkPeer(target.environment_id);
          sourceRemoved = res.removed;
        } finally {
          rpc.close();
        }
      } catch (err) {
        sourceError = formatShortErrorCode(err);
      }
    }

    // Step 2: Authoritative target-side revocation directly on target B under withTargetLock(B)
    const revokedOnTarget: string[] = [];
    const queuedOnTarget: string[] = [];

    await this.withTargetLock(target.id, async () => {
      const targetControlUrl = this.resolveControlUrl(target);
      const freshEdge = this.db.getMeshEdgeState(source.id, target.id);
      const trackedSids = this.db
        .listIssuedSessions({
          envId: target.id,
          sourceEnvId: source.id,
          kind: 'peer-link',
          onlyActive: true,
        })
        .map((r) => r.session_id);

      const candidateSids = new Set<string>(trackedSids);
      if (freshEdge?.target_session_id) candidateSids.add(freshEdge.target_session_id);
      if (existingState?.target_session_id) candidateSids.add(existingState.target_session_id);

      let authTarget: DpopAuthContext | null = null;
      if (target.online === 1) {
        try {
          const ctx = await this.getValidAuthContext(target);
          authTarget = ctx.auth;
          // Also inspect target's live snapshot for any mcp-client sessions attributed to source
          try {
            const snap = await this.t3Client.getAuthAccessSnapshot(targetControlUrl, authTarget);
            for (const s of snap.clientSessions) {
              const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
              if (
                !sid ||
                sid === target.dpop_session_id ||
                s['current'] === true ||
                this.db.isProtectedSession(target.id, sid)
              ) {
                continue;
              }
              if (isMcpSessionAttributedToSourceLabel(s, source.label)) {
                candidateSids.add(sid);
              }
            }
          } catch {
            // Snapshot unavailable: still revoke all known candidate IDs via HTTP
          }
        } catch {
          authTarget = null;
        }
      }

      for (const sid of candidateSids) {
        if (sid === target.dpop_session_id || this.db.isProtectedSession(target.id, sid)) {
          continue;
        }
        if (authTarget) {
          try {
            await this.t3Client.revokeClientSession(targetControlUrl, authTarget, sid);
            this.db.markIssuedSessionRevoked(target.id, sid);
            revokedOnTarget.push(sid);
            continue;
          } catch {
            // Fall through to durable pending queue on B
          }
        }
        this.enqueueRevokePeerSessionDedup(target.id, sid, source.id, actor);
        queuedOnTarget.push(sid);
      }

      const nowIso = new Date(this.nowFn()).toISOString();
      const sourceNeedsCleanupLater =
        (source.online !== 1 && Boolean(existingState?.observed_access)) ||
        (source.online === 1 && observedLink !== null && sourceError !== null);

      this.db.upsertMeshEdgeState({
        sourceEnvId: source.id,
        targetEnvId: target.id,
        desiredAccess: 'none',
        observedAccess: sourceNeedsCleanupLater
          ? (observedLink?.access as PeerAccessLevel | null) ?? existingState?.observed_access ?? null
          : null,
        targetSessionId: null,
        state: sourceNeedsCleanupLater
          ? 'UNLINKING'
          : source.status === 'quarantined' || target.status === 'quarantined'
            ? 'QUARANTINED'
            : 'REMOVED',
        observedExpiresAt: null,
        lastLinkedUrl: null,
        attemptCount: sourceError ? (existingState?.attempt_count ?? 0) + 1 : 0,
        lastReconciledAt: nowIso,
        lastError: sourceError,
      });
    });

    this.audit.record({
      actor,
      action: 'mesh.unlink',
      target: `${source.id}->${target.id}`,
      outcome: 'ok',
      detail: {
        sourceLabel: source.label,
        targetLabel: target.label,
        sourceRemoved,
        sourceError,
        revokedOnTargetCount: revokedOnTarget.length,
        queuedOnTargetCount: queuedOnTarget.length,
      },
    });

    return sourceRemoved || revokedOnTarget.length > 0 || queuedOnTarget.length > 0;
  }

  /**
   * Axis 2 policy scope-drift revocation helper:
   * Immediately revokes all active `issued_sessions` for `(deviceId, envId)` on online hosts
   * and durably enqueues `pending_revocations` (`revoke_session`) for offline/unreachable hosts.
   */
  public async revokeDeviceEnvSessionsForPolicyDrift(
    deviceId: string,
    envId: string,
    actor: string,
    reason: 'removed' | 'downgrade',
  ): Promise<{ revokedOnline: number; queuedOffline: number }> {
    const env = this.db.getEnvironmentById(envId);
    if (!env) return { revokedOnline: 0, queuedOffline: 0 };
    const activeSessions = this.db.listIssuedSessions({
      envId,
      deviceId,
      kind: 'human',
      onlyActive: true,
    });
    if (activeSessions.length === 0) {
      return { revokedOnline: 0, queuedOffline: 0 };
    }

    let revokedOnline = 0;
    let queuedOffline = 0;
    let auth: DpopAuthContext | null = null;
    const controlUrl = this.resolveControlUrl(env);
    if (env.online === 1 && env.status !== 'needs_reauth') {
      try {
        auth = (await this.getValidAuthContext(env)).auth;
      } catch {
        auth = null;
      }
    }

    for (const sess of activeSessions) {
      if (sess.session_id === env.dpop_session_id || this.db.isProtectedSession(env.id, sess.session_id)) {
        continue;
      }
      if (auth) {
        try {
          await this.t3Client.revokeClientSession(controlUrl, auth, sess.session_id);
          this.db.markIssuedSessionRevoked(env.id, sess.session_id);
          revokedOnline += 1;
          continue;
        } catch {
          // Fall through to durable offline pending queue
        }
      }
      this.db.enqueuePendingAction({
        envId: env.id,
        actionType: 'revoke_session',
        payload: { sessionId: sess.session_id, deviceId, reason: `policy_${reason}` },
        createdBy: actor,
      });
      queuedOffline += 1;
    }

    if (revokedOnline > 0 || queuedOffline > 0) {
      this.audit.record({
        actor,
        action: 'device.policy_drift_revoke',
        target: `${deviceId}:${envId}`,
        outcome: 'ok',
        detail: { reason, revokedOnline, queuedOffline },
      });
    }
    return { revokedOnline, queuedOffline };
  }

  private evaluateDriftReasons(
    envs: EnvironmentRecord[],
    edges: ReturnType<HubDatabase['listMeshEdgeState']>,
    openPending: PendingActionRecord[],
  ): string[] {
    const nowMs = this.nowFn();
    const reasons: string[] = [];

    const policyCheck = this.db.loadActiveCompiledPolicy();
    if (!policyCheck.ok) {
      reasons.push('policy_corrupted');
    }

    for (const env of envs) {
      // Sleeping laptops (always_on === 0) NEVER trigger drift /fail alerts!
      if (env.online === 0 && env.always_on === 1 && env.offline_since_at) {
        if (nowMs - Date.parse(env.offline_since_at) > ALWAYS_ON_OFFLINE_DRIFT_MS) {
          reasons.push(`always_on_host_offline:${env.label}`);
        }
      }
      if (env.status === 'needs_reauth') {
        reasons.push(`hub_session_needs_reauth:${env.label}`);
      }
      if (env.status === 'observe_only') {
        reasons.push(`host_observe_only:${env.label}`);
      }
      const winMs = Date.parse(env.dpop_window_expires_at);
      if (!Number.isNaN(winMs) && winMs - nowMs < HUB_DPOP_WINDOW_ALERT_MS) {
        reasons.push(`dpop_window_expiring:${env.label}`);
      }
    }

    for (const edge of edges) {
      if (
        edge.state === 'CO_PRESENCE' ||
        edge.state === 'WAITING_HOST' ||
        edge.state === 'UNREACHABLE_ZONE'
      ) {
        continue;
      }
      if (edge.state === 'BACKOFF_ERROR' || edge.state === 'INCOMPATIBLE') {
        const lastMs = edge.last_reconciled_at ? Date.parse(edge.last_reconciled_at) : nowMs;
        if (edge.attempt_count >= 3 || nowMs - lastMs > EDGE_ERROR_DRIFT_MS) {
          reasons.push(`edge_error:${edge.source_env_id}->${edge.target_env_id}`);
        }
      }
      if (
        edge.state === 'CONVERGED' &&
        edge.observed_expires_at &&
        Date.parse(edge.observed_expires_at) - nowMs < EDGE_EXPIRY_DRIFT_MS
      ) {
        reasons.push(`edge_expiring:${edge.source_env_id}->${edge.target_env_id}`);
      }
    }

    for (const p of openPending) {
      if (nowMs - Date.parse(p.created_at) > PENDING_REVOCATION_STUCK_MS) {
        reasons.push(`pending_revocation_stuck:${p.id}`);
      }
    }

    return reasons;
  }

  private async emitLivenessPing(
    envs: EnvironmentRecord[],
    edges: ReturnType<HubDatabase['listMeshEdgeState']>,
    openPending: PendingActionRecord[],
  ): Promise<boolean> {
    const url = this.config.healthchecksLivenessUrl;
    if (!url) return false;
    const nowMs = this.nowFn();
    const minIntervalMs = this.config.livenessPingIntervalMs ?? 300_000;
    if (this.lastLivenessPingMs > 0 && nowMs - this.lastLivenessPingMs < minIntervalMs) {
      return false;
    }

    const onlineCount = envs.filter((e) => e.online === 1).length;
    const activeEdges = edges.filter((e) => e.desired_access !== 'none');
    const convergedCount = activeEdges.filter((e) => e.state === 'CONVERGED').length;
    const waitingCount = activeEdges.filter(
      (e) => e.state === 'WAITING_HOST' || e.state === 'CO_PRESENCE',
    ).length;

    // Compact allowlist-scrubbed summary (ZERO tokens, URLs, or PII — SPEC §8.1 / A9)
    const body = `hosts=${onlineCount}/${envs.length} online mesh=${convergedCount}/${activeEdges.length} converged (${waitingCount} waiting_host) pending_actions=${openPending.length}`;

    try {
      await this.pingFetchFn(url, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'User-Agent': `t3-hub/${HUB_VERSION}` },
        body,
        signal: AbortSignal.timeout(5000),
      });
      this.lastLivenessPingMs = nowMs;
      this.lastLivenessPingAt = new Date(nowMs).toISOString();
      return true;
    } catch {
      return false;
    }
  }

  private async emitDriftPing(driftReasons: string[]): Promise<'none' | 'ok' | 'fail'> {
    const baseUrl = this.config.healthchecksDriftUrl;
    const isFail = driftReasons.length > 0;
    this.lastDriftStatus = isFail ? 'fail' : 'ok';

    if (!baseUrl) return 'none';

    const targetUrl = isFail ? `${baseUrl.replace(/\/+$/, '')}/fail` : baseUrl;
    const body = isFail ? `drift_count=${driftReasons.length}` : 'drift_count=0';

    try {
      await this.pingFetchFn(targetUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'User-Agent': `t3-hub/${HUB_VERSION}` },
        body,
        signal: AbortSignal.timeout(5000),
      });
      this.lastDriftPingAt = new Date(this.nowFn()).toISOString();
      return isFail ? 'fail' : 'ok';
    } catch {
      return 'none';
    }
  }
}
