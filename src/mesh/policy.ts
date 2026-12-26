import type {
  EgressZone,
  EnvironmentEndpointRecord,
  EnvironmentRecord,
  HubDatabase,
  MeshEdgePolicyRecord,
  PeerAccessLevel,
  TransportClass,
  TrustTier,
} from '../db.ts';
import type { PeerLinkSummary } from '../t3/client.ts';
import { ORCHESTRATION_PROTOCOL_VERSION } from '../t3/dpop.ts';

export const TRUST_TIERS: readonly TrustTier[] = ['core', 'workstation', 'worker', 'sandbox'];
export const EGRESS_ZONES: readonly EgressZone[] = ['tailnet', 'internet', 'lan'];

/**
 * Deterministic transport priority (lower number = higher priority):
 * tailnet > lan-https > public-https > t3-relay
 */
export const TRANSPORT_PRIORITY: Readonly<Record<TransportClass, number>> = {
  tailnet: 10,
  'loopback-test': 10,
  'lan-https': 20,
  'public-https': 30,
  't3-relay': 40,
};

export function isValidEgressZone(value: unknown): value is EgressZone {
  return typeof value === 'string' && (EGRESS_ZONES as readonly string[]).includes(value);
}

/**
 * Option B Trust-Tier cap: `t3-relay` hosts are capped at `workstation` or `sandbox`
 * (NEVER allowed to hold `core` trust tier).
 */
export function isTrustTierAllowedForTransport(
  trustTier: TrustTier,
  transportClass: TransportClass,
): boolean {
  if (transportClass === 't3-relay') {
    return trustTier === 'workstation' || trustTier === 'sandbox';
  }
  return true;
}

export function requiredEgressZoneForTransport(transportClass: TransportClass): EgressZone {
  switch (transportClass) {
    case 'tailnet':
    case 'loopback-test':
      return 'tailnet';
    case 'lan-https':
      return 'lan';
    case 'public-https':
    case 't3-relay':
      return 'internet';
  }
}

export function parseEnvironmentEgressZones(
  env: Pick<EnvironmentRecord, 'egress_zones_json' | 'transport_class'>,
): EgressZone[] {
  try {
    const parsed = JSON.parse(env.egress_zones_json) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter(isValidEgressZone);
    }
  } catch {
    // fallback below
  }
  switch (env.transport_class) {
    case 't3-relay':
    case 'public-https':
      return ['internet'];
    case 'lan-https':
      return ['lan'];
    default:
      return ['tailnet', 'internet'];
  }
}

export const DEFAULT_PROBE_STALE_TTL_MS = 10 * 60 * 1000; // 10 min (H-08)
export const DEFAULT_ROUTE_VERIFY_TTL_MS = 24 * 60 * 60 * 1000; // 24 h (R-1)
export const ROUTE_DEMOTION_FAILURE_THRESHOLD = 3; // H-08 hysteresis

export interface SelectPeerEndpointsOptions {
  nowMs?: number;
  probeStaleTtlMs?: number;
  failureThreshold?: number;
  routeVerifyTtlMs?: number;
  /** R-3: Optional predicate to restrict selection to verified / non-cooled-down endpoints. */
  filterEndpoint?: (ep: EnvironmentEndpointRecord) => boolean;
}

/**
 * R-1: Checks whether `last_auth_verified_at` is present and within `routeVerifyTtlMs` (default 24h).
 */
export function isRouteAuthVerificationFresh(
  lastAuthVerifiedAt: string | null | undefined,
  nowMs = Date.now(),
  routeVerifyTtlMs = DEFAULT_ROUTE_VERIFY_TTL_MS,
): boolean {
  if (!lastAuthVerifiedAt) return false;
  const verifiedMs = Date.parse(lastAuthVerifiedAt);
  if (Number.isNaN(verifiedMs)) return false;
  if (verifiedMs > nowMs + 60_000) return false;
  return nowMs - verifiedMs <= routeVerifyTtlMs;
}

export type EndpointHealthState = 'healthy' | 'unknown' | 'unhealthy';

/**
 * Classifies an endpoint's probe health with TTL expiry and failure hysteresis (H-08):
 * - Missing or stale `last_probed_at` (> `probeStaleTtlMs`, default 10m) -> `'unknown'`
 * - Fresh `'ok'` probe -> `'healthy'`
 * - Fresh `'error'` probe with `consecutive_failures >= failureThreshold` (default 3) -> `'unhealthy'`
 * - Fresh `'error'` probe below threshold -> `'unknown'` (hysteresis prevents single-glitch flapping)
 */
export function classifyEndpointHealth(
  ep: Pick<
    EnvironmentEndpointRecord,
    'last_probe_status' | 'last_probed_at' | 'consecutive_failures'
  >,
  opts: SelectPeerEndpointsOptions = {},
): EndpointHealthState {
  if (!ep.last_probe_status || !ep.last_probed_at) return 'unknown';
  const nowMs = opts.nowMs ?? Date.now();
  const staleTtlMs = opts.probeStaleTtlMs ?? DEFAULT_PROBE_STALE_TTL_MS;
  const threshold = opts.failureThreshold ?? ROUTE_DEMOTION_FAILURE_THRESHOLD;

  const probedMs = Date.parse(ep.last_probed_at);
  if (Number.isNaN(probedMs) || nowMs - probedMs > staleTtlMs) {
    return 'unknown';
  }
  if (ep.last_probe_status === 'ok') {
    return 'healthy';
  }
  const failures =
    typeof ep.consecutive_failures === 'number' && Number.isFinite(ep.consecutive_failures)
      ? ep.consecutive_failures
      : 1;
  return failures >= threshold ? 'unhealthy' : 'unknown';
}

/**
 * Selects mutually reachable endpoint(s) on `target` (`purpose` in `control | mesh | all`,
 * NEVER `human`-only) reachable from `sourceEgressZones`.
 *
 * Ordering (H-08):
 * 1. Non-demoted routes (`healthy` or `unknown` within TTL/hysteresis) BEFORE demoted `unhealthy` routes
 *    (`consecutive_failures >= 3` within `probeStaleTtlMs`)
 * 2. Explicit `priority ASC` (default priorities match `tailnet=10 < lan-https=20 < public-https=30 < t3-relay=40`)
 * 3. `TRANSPORT_PRIORITY` tie-breaker (`tailnet > lan-https > public-https > t3-relay`)
 * 4. `created_at ASC`
 *
 * Deduplicates by URL so `primary.url` never repeats in `alternates`.
 */
export function selectPeerEndpoints(
  sourceEgressZones: readonly EgressZone[],
  targetEndpoints: readonly EnvironmentEndpointRecord[],
  targetTrustTier?: TrustTier,
  opts: SelectPeerEndpointsOptions = {},
): {
  primary: EnvironmentEndpointRecord | null;
  alternates: EnvironmentEndpointRecord[];
} {
  const zoneSet = new Set<EgressZone>(sourceEgressZones);
  const candidates = targetEndpoints.filter((ep) => {
    if (ep.approval_status !== 'approved') return false;
    if (ep.purpose !== 'control' && ep.purpose !== 'mesh' && ep.purpose !== 'all') return false;
    // P1-4 defense in depth: NEVER route peers to a t3-relay endpoint on a core target
    if (targetTrustTier && !isTrustTierAllowedForTransport(targetTrustTier, ep.transport_class)) {
      return false;
    }
    const reqZone = requiredEgressZoneForTransport(ep.transport_class);
    if (!zoneSet.has(reqZone)) return false;
    if (opts.filterEndpoint && !opts.filterEndpoint(ep)) return false;
    return true;
  });

  candidates.sort((a, b) => {
    const aUnhealthy = classifyEndpointHealth(a, opts) === 'unhealthy' ? 1 : 0;
    const bUnhealthy = classifyEndpointHealth(b, opts) === 'unhealthy' ? 1 : 0;
    if (aUnhealthy !== bUnhealthy) return aUnhealthy - bUnhealthy;
    if (a.priority !== b.priority) return a.priority - b.priority;
    const prioDiff = TRANSPORT_PRIORITY[a.transport_class] - TRANSPORT_PRIORITY[b.transport_class];
    if (prioDiff !== 0) return prioDiff;
    return a.created_at.localeCompare(b.created_at);
  });

  const seenUrls = new Set<string>();
  const deduped: EnvironmentEndpointRecord[] = [];
  for (const ep of candidates) {
    if (seenUrls.has(ep.url)) continue;
    seenUrls.add(ep.url);
    deduped.push(ep);
  }

  return {
    primary: deduped[0] ?? null,
    alternates: deduped.slice(1),
  };
}

/**
 * Selects the best hub→T3 control-plane endpoint for an environment WITHOUT rewriting `primary_url` (H-08 / R-1 / R-2):
 * - Prefers the `control` endpoint (`env.primary_url`) whenever it is not freshly errored.
 * - If `primary_url` is down (fresh `last_probe_status === 'error'`), falls back ONLY to the
 *   highest-priority approved, owner-approved (`approved_by IS NOT NULL`), freshly DPoP-verified
 *   (`last_auth_verified_at` within `routeVerifyTtlMs`), freshly healthy non-human (`mesh`/`all`) route.
 * - While `tailscale_stable_id IS NULL` on a `tailnet` env, non-control `tailnet` alternates fail closed.
 */
export function selectControlEndpoint(
  env: Pick<EnvironmentRecord, 'primary_url' | 'trust_tier'> &
    Partial<Pick<EnvironmentRecord, 'transport_class' | 'tailscale_stable_id'>>,
  endpoints: readonly EnvironmentEndpointRecord[],
  opts: SelectPeerEndpointsOptions = {},
): EnvironmentEndpointRecord | null {
  const nowMs = opts.nowMs ?? Date.now();
  const staleTtlMs = opts.probeStaleTtlMs ?? DEFAULT_PROBE_STALE_TTL_MS;
  const routeVerifyTtlMs = opts.routeVerifyTtlMs ?? DEFAULT_ROUTE_VERIFY_TTL_MS;

  const isFreshStatus = (
    ep: EnvironmentEndpointRecord,
    expected: 'ok' | 'error',
  ): boolean => {
    if (ep.last_probe_status !== expected || !ep.last_probed_at) return false;
    const probedMs = Date.parse(ep.last_probed_at);
    return !Number.isNaN(probedMs) && nowMs - probedMs <= staleTtlMs;
  };

  const controlEp =
    endpoints.find((ep) => ep.purpose === 'control' && ep.url === env.primary_url) ?? null;

  if (controlEp && !isFreshStatus(controlEp, 'error')) {
    return controlEp;
  }

  // Primary control route is currently down: look for a healthy, owner-approved, freshly verified mesh/all alternate
  const healthyVerifiedAlternates = endpoints.filter((ep) => {
    if (ep.approval_status !== 'approved') return false;
    if (!ep.approved_by) return false;
    if (ep.purpose !== 'mesh' && ep.purpose !== 'all') return false;
    if (!isRouteAuthVerificationFresh(ep.last_auth_verified_at, nowMs, routeVerifyTtlMs)) {
      return false;
    }
    if (
      ep.transport_class === 'tailnet' &&
      env.transport_class === 'tailnet' &&
      !env.tailscale_stable_id
    ) {
      return false;
    }
    if (!isTrustTierAllowedForTransport(env.trust_tier, ep.transport_class)) return false;
    if (!isFreshStatus(ep, 'ok')) return false;
    if (opts.filterEndpoint && !opts.filterEndpoint(ep)) return false;
    return true;
  });

  if (healthyVerifiedAlternates.length > 0) {
    healthyVerifiedAlternates.sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      const prioDiff = TRANSPORT_PRIORITY[a.transport_class] - TRANSPORT_PRIORITY[b.transport_class];
      if (prioDiff !== 0) return prioDiff;
      return a.created_at.localeCompare(b.created_at);
    });
    return healthyVerifiedAlternates[0]!;
  }

  return controlEp;
}

export const PEER_ACCESS_LEVELS: readonly PeerAccessLevel[] = [
  'none',
  'read-only',
  'approval-required',
  'auto-accept-edits',
  'auto',
  'full-access',
];

export type TierAccessMatrix = Record<TrustTier, Record<TrustTier, PeerAccessLevel>>;

export const ACCESS_RANK: Readonly<Record<PeerAccessLevel, number>> = {
  none: 0,
  'read-only': 1,
  'approval-required': 2,
  'auto-accept-edits': 3,
  auto: 4,
  'full-access': 5,
};

/**
 * Default Trust-Tier Access Matrix (SPEC v2 §4.2):
 * - core -> * = full-access
 * - workstation -> core = approval-required
 * - workstation -> workstation/worker/sandbox = auto
 * - worker -> * = none (strict inbound-only)
 * - sandbox -> core/workstation/worker = none; sandbox -> sandbox = auto
 */
export const DEFAULT_TIER_MATRIX: Readonly<TierAccessMatrix> = {
  core: {
    core: 'full-access',
    workstation: 'full-access',
    worker: 'full-access',
    sandbox: 'full-access',
  },
  workstation: {
    core: 'approval-required',
    workstation: 'auto',
    worker: 'auto',
    sandbox: 'auto',
  },
  worker: {
    core: 'none',
    workstation: 'none',
    worker: 'none',
    sandbox: 'none',
  },
  sandbox: {
    core: 'none',
    workstation: 'none',
    worker: 'none',
    sandbox: 'auto',
  },
};

export const TIER_MATRIX_SETTING_KEY = 'tier_matrix_json';
export const PEER_LINK_DEFAULT_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const PEER_LINK_RENEWAL_THRESHOLD_MS = 7 * 24 * 60 * 60 * 1000;

export function isValidTrustTier(value: unknown): value is TrustTier {
  return typeof value === 'string' && (TRUST_TIERS as readonly string[]).includes(value);
}

export function isValidPeerAccessLevel(value: unknown): value is PeerAccessLevel {
  return typeof value === 'string' && (PEER_ACCESS_LEVELS as readonly string[]).includes(value);
}

export function cloneDefaultTierMatrix(): TierAccessMatrix {
  return {
    core: { ...DEFAULT_TIER_MATRIX.core },
    workstation: { ...DEFAULT_TIER_MATRIX.workstation },
    worker: { ...DEFAULT_TIER_MATRIX.worker },
    sandbox: { ...DEFAULT_TIER_MATRIX.sandbox },
  };
}

export function getEffectiveTierMatrix(db: HubDatabase): TierAccessMatrix {
  const matrix = cloneDefaultTierMatrix();
  const stored = db.getSetting<unknown>(TIER_MATRIX_SETTING_KEY);
  if (!stored || typeof stored !== 'object') return matrix;

  const obj = stored as Record<string, unknown>;
  for (const src of TRUST_TIERS) {
    const row = obj[src];
    if (!row || typeof row !== 'object') continue;
    const rowObj = row as Record<string, unknown>;
    for (const dst of TRUST_TIERS) {
      const val = rowObj[dst];
      if (isValidPeerAccessLevel(val)) {
        matrix[src][dst] = val;
      }
    }
  }
  return matrix;
}

export function validateAndNormalizeTierMatrix(input: unknown): TierAccessMatrix {
  if (!input || typeof input !== 'object') {
    throw new Error('tierMatrix must be an object');
  }
  const matrix = cloneDefaultTierMatrix();
  const obj = input as Record<string, unknown>;
  for (const src of TRUST_TIERS) {
    if (!(src in obj)) continue;
    const row = obj[src];
    if (!row || typeof row !== 'object') {
      throw new Error(`Invalid tierMatrix row for "${src}"`);
    }
    const rowObj = row as Record<string, unknown>;
    for (const dst of TRUST_TIERS) {
      if (!(dst in rowObj)) continue;
      const val = rowObj[dst];
      if (!isValidPeerAccessLevel(val)) {
        throw new Error(`Invalid access level for ${src} -> ${dst}`);
      }
      matrix[src][dst] = val;
    }
  }
  return matrix;
}

/**
 * Checks whether an environment's T3 server version & orchestration protocol are on the
 * verified allowlist (P1-8). Unknown versions MUST drop to observe_only (zero mutations).
 */
export function isEnvironmentVersionAllowed(
  env: Pick<EnvironmentRecord, 'server_version' | 'orchestration_proto'>,
  allowedT3Versions: readonly string[],
): boolean {
  return (
    env.server_version !== null &&
    allowedT3Versions.includes(env.server_version) &&
    env.orchestration_proto === ORCHESTRATION_PROTOCOL_VERSION
  );
}

/**
 * Resolves desired directed peer access from source -> target, combining environment
 * participation state, per-edge overrides, and the trust-tier default matrix.
 */
export function resolveDesiredAccess(
  source: Pick<EnvironmentRecord, 'id' | 'trust_tier' | 'mesh_enabled' | 'status'>,
  target: Pick<EnvironmentRecord, 'id' | 'trust_tier' | 'mesh_enabled' | 'status'>,
  tierMatrix: TierAccessMatrix,
  edgePolicy: Pick<MeshEdgePolicyRecord, 'access_override'> | null | undefined,
): PeerAccessLevel {
  if (source.id === target.id) return 'none';
  if (
    source.status === 'quarantined' ||
    source.status === 'decommissioning' ||
    source.mesh_enabled === 0
  ) {
    return 'none';
  }
  if (
    target.status === 'quarantined' ||
    target.status === 'decommissioning' ||
    target.mesh_enabled === 0
  ) {
    return 'none';
  }
  if (edgePolicy && edgePolicy.access_override !== null) {
    return edgePolicy.access_override;
  }
  return tierMatrix[source.trust_tier][target.trust_tier];
}

export type AccessDriftKind =
  | 'none'
  | 'missing'
  | 'remove'
  | 'match'
  | 'downgrade'
  | 'upgrade_approved'
  | 'upgrade_wait';

/**
 * Classifies drift between desired and observed peer access (P1-7 downgrade-only auto-convergence).
 * - Initial linking (observed === null, desired !== 'none') -> 'missing'
 * - Removal (observed !== null, desired === 'none') -> 'remove'
 * - Downgrade (rank(observed) > rank(desired)) -> 'downgrade' (auto-converged immediately)
 * - Upgrade (rank(observed) < rank(desired)) -> 'upgrade_approved' ONLY if explicitly approved by
 *   owner override or forceRelink, otherwise 'upgrade_wait' (never silently elevates!)
 */
export function classifyAccessDrift(
  desired: PeerAccessLevel,
  observed: PeerAccessLevel | null,
  opts: { explicitOverrideApproved?: boolean; forceRelink?: boolean } = {},
): AccessDriftKind {
  if (desired === 'none') {
    return observed === null || observed === 'none' ? 'none' : 'remove';
  }
  if (observed === null || observed === 'none') {
    return 'missing';
  }
  if (observed === desired) {
    return 'match';
  }
  if (ACCESS_RANK[observed] > ACCESS_RANK[desired]) {
    return 'downgrade';
  }
  if (opts.explicitOverrideApproved || opts.forceRelink) {
    return 'upgrade_approved';
  }
  return 'upgrade_wait';
}

/**
 * Computes effective expiry timestamp (ms) for an observed peer link, safely handling
 * legacy/unfenced rows (`fenced === 0`) where T3 reports `expiresAt === linkedAt`.
 * Without this guard, `expiresAt - now < 7d` would trigger infinite re-link loops.
 */
export function computeEffectiveEdgeExpiryMs(link: PeerLinkSummary): number | null {
  const linkedMs = typeof link.linkedAt === 'string' ? Date.parse(link.linkedAt) : Number.NaN;
  const expiresMs = typeof link.expiresAt === 'string' ? Date.parse(link.expiresAt) : Number.NaN;
  const fencedVal = link['fenced'];
  const isUnfenced = fencedVal === 0 || fencedVal === false;

  if (Number.isNaN(expiresMs)) {
    return Number.isNaN(linkedMs) ? null : linkedMs + PEER_LINK_DEFAULT_TTL_MS;
  }

  // Legacy unfenced row where expiresAt echoes linkedAt: measure 30d window from linkedAt
  if (isUnfenced && !Number.isNaN(linkedMs) && expiresMs <= linkedMs) {
    return linkedMs + PEER_LINK_DEFAULT_TTL_MS;
  }

  return expiresMs;
}

export function isEdgeDueForProactiveRenewal(
  link: PeerLinkSummary,
  nowMs = Date.now(),
  thresholdMs = PEER_LINK_RENEWAL_THRESHOLD_MS,
): boolean {
  const effectiveExpiryMs = computeEffectiveEdgeExpiryMs(link);
  if (effectiveExpiryMs === null) return false;
  return effectiveExpiryMs - nowMs < thresholdMs;
}
