import crypto from 'node:crypto';
import net from 'node:net';
import QRCode from 'qrcode';
import type { AuditLogger } from '../audit.ts';
import { defaultDnsLookup, type DnsLookupFn } from '../auth/url-guard.ts';
import { canonicalizePeerIp } from '../auth/whois.ts';
import type { HubConfig } from '../config.ts';
import {
  computeDeviceBlastRadius,
  type DeviceBlastRadiusEntry,
  type DeviceBlastRadiusReport,
} from '../core/blast-radius.ts';
import { sha256Hex } from '../crypto.ts';
import type {
  DeviceEnvLinkRecord,
  DeviceEnvLinkState,
  DevicePolicyPreset,
  DeviceRecord,
  DeviceRouteLinkRecord,
  DeviceSurface,
  EndpointApprovalStatus,
  EndpointProbeStatus,
  EndpointPurpose,
  EnvironmentEndpointRecord,
  EnvironmentRecord,
  FanoutMode,
  HubDatabase,
  OnboardDefaultPolicy,
  OnboardSessionMode,
  OnboardSessionRecord,
  ReconcileFrozenState,
  ScopeProfile,
} from '../db.ts';
import {
  applyLegacyOnboardPolicyToPolicy,
  canonicalizePolicyJson,
  CLIENT_PROFILE_RANK,
  compileDeviceEnvAccess,
  DEVICE_POLICY_PRESETS,
  extractLegacyOnboardPolicy,
} from '../mesh/policy-compiler.ts';
import {
  getAttributedLivePeerSessionIds,
  type MeshReconciler,
} from '../mesh/reconciler.ts';
import { CoreError, type Actor } from '../ops/types.ts';
import { RedactedError, sanitizeErrorMessage } from '../redact.ts';
import type { AuthAccessSnapshot, T3Client } from '../t3/client.ts';
import {
  buildBlastRadiusDisclosure,
  resolveDeviceFanoutTargets,
  validateOnboardDefaultPolicy,
  type BlastRadiusDisclosure,
} from './onboard-scope.ts';
import { buildPairingLinks } from './pairing-links.ts';

export const AUTH_STANDARD_CLIENT_SCOPES: readonly string[] = [
  'orchestration:read',
  'orchestration:operate',
  'settings:write',
  'providers:manage',
  'environment:maintain',
  'preview:operate',
  'diagnostics:read',
  'terminal:read',
  'terminal:operate',
  'source-control:write',
  'filesystem:read',
  'filesystem:write',
  'relay:read',
  'access:read',
  'access:write',
  'relay:write',
];

export const SCOPE_PROFILES: Readonly<Record<ScopeProfile, readonly string[]>> = {
  full: AUTH_STANDARD_CLIENT_SCOPES,
  operate: [
    'orchestration:read',
    'orchestration:operate',
    'diagnostics:read',
    'filesystem:read',
    'terminal:read',
    'preview:operate',
    'access:read',
  ],
  'read-only': [
    'orchestration:read',
    'diagnostics:read',
    'filesystem:read',
    'terminal:read',
  ],
};

const VALID_SURFACES = new Set<DeviceSurface>(['desktop', 'mobile', 'browser']);
const VALID_PROFILES = new Set<ScopeProfile>(['full', 'operate', 'read-only']);
const VALID_POLICY_PRESETS = new Set<DevicePolicyPreset>(DEVICE_POLICY_PRESETS);
const VALID_FANOUT_MODES = new Set<FanoutMode>(['continuous', 'snapshot', 'manual']);
const VALID_SESSION_MODES = new Set<OnboardSessionMode>(['jit', 'bundle']);
const DEFAULT_AUTO_REVOKE_MS = 120_000; // Hard SPEC §3.2: 2-minute auto-revoke
const DEFAULT_ENROLL_SESSION_TTL_SECONDS = 600;
const MIN_ENROLL_SESSION_TTL_SECONDS = 60;
const MAX_ENROLL_SESSION_TTL_SECONDS = 900;
const MAX_HOST_MINT_ATTEMPTS = 3;
const MAX_ROUTE_MINT_ATTEMPTS = 3;
export const PROBE_STALE_THRESHOLD_MS = 24 * 60 * 60 * 1000;
const ENROLL_TICKET_LOCKOUT_ATTEMPTS = 5;
const ENROLL_TICKET_FAIL_RATE_LIMIT_PER_MIN = 20;
const ENROLL_CLAIM_IP_RATE_LIMIT_PER_MIN = 20;
const ENROLL_CLAIM_SESSION_RATE_LIMIT_PER_MIN = 10;
const ENROLL_MINT_HOST_IP_RATE_LIMIT_PER_MIN = 30;
const ENROLL_MINT_HOST_SESSION_RATE_LIMIT_PER_MIN = 20;
const ENROLL_SESSION_POLL_CACHE_MS = 3_000;

export interface OnboardRoutesDeps {
  config: HubConfig;
  db: HubDatabase;
  audit: AuditLogger;
  t3Client: T3Client;
  reconciler: MeshReconciler;
  dnsLookup?: DnsLookupFn;
  nowFn?: () => number;
}

export type HostMintIntent = 'pair' | 'add-route' | 're-pair';
export type OnboardRouteLinkState = 'UNPAIRED' | 'PENDING_SYNC' | 'LINKED' | 'REVOKED' | 'REMOVED';
export type HostProbeStatus =
  | 'paired_live'
  | 'paired_stale'
  | 'possible_same_node'
  | 'possible_unattributed'
  | 'not_paired'
  | 'unverifiable';
export type HostGuidanceMode =
  | 'add_route'
  | 'paired_all_routes'
  | 'verify_then_choose'
  | 'new_environment';

export interface HostProbeEvidenceItem {
  source:
    | 'live_session'
    | 'cached_db'
    | 'same_tailscale_node'
    | 'unattributed_host_session';
  confidence: 'verified' | 'inferred' | 'unverified';
  stale: boolean;
  sessionId: string | null;
  clientLabel: string | null;
  deviceType: string | null;
  connected: boolean | null;
  endpointId: string | null;
  routeLabel: string | null;
  transportClass: string | null;
  observedAt: string | null;
  summary: string;
}

export interface HostProbeDto {
  status: HostProbeStatus;
  recommendedExperience: HostGuidanceMode;
  appStateVerifiable: false;
  snapshotFresh: boolean;
  snapshotCheckedAt: string;
  freshnessWindowSeconds: number;
  lastSeenAt: string | null;
  stale: boolean;
  activeSessionCount: number;
  pairedRouteCount: number;
  unpairedRouteCount: number;
  totalRouteCount: number;
  evidence: HostProbeEvidenceItem[];
}

export interface OnboardSessionRouteSummary {
  endpointId: string;
  label: string | null;
  url: string;
  transportClass: string;
  purpose: EndpointPurpose;
  priority: number;
  lastProbeStatus: EndpointProbeStatus | null;
  lastProbeLatencyMs: number | null;
  routeState: OnboardRouteLinkState;
  paired: boolean;
  sessionId: string | null;
  linkedAt: string | null;
  lastSeenAt: string | null;
  stale: boolean;
  revokedAt: string | null;
  attempts: number;
  maxAttempts: number;
}

export interface OnboardSessionMintedRoute {
  endpointId: string;
  label: string | null;
  url: string;
  transportClass: string;
  purpose: EndpointPurpose;
  priority: number;
  pairUrl: string;
  deepLink: string;
  mobileDeepLink: string;
  mobileNitroDeepLink: string;
}

export interface OnboardSessionHostStatusDto {
  envId: string;
  label: string;
  trustTier: string;
  status: string;
  linkState: DeviceEnvLinkState;
  desiredProfile: string;
  linkedProfile: ScopeProfile | null;
  attempts: number;
  maxAttempts: number;
  online: boolean;
  pairedRouteCount: number;
  unpairedRouteCount: number;
  totalRouteCount: number;
  probe: HostProbeDto;
  routes: OnboardSessionRouteSummary[];
}

export interface OnboardSessionGetResponse {
  sessionId: string;
  device: DeviceRecord;
  surface: DeviceSurface;
  scopeProfile: ScopeProfile;
  mode: OnboardSessionMode;
  expiresAt: string;
  remainingSeconds: number;
  revokedAt: string | null;
  bound: boolean;
  blastRadiusSummary: BlastRadiusDisclosure;
  allPaired: boolean;
  allRoutesPaired: boolean;
  hosts: OnboardSessionHostStatusDto[];
}

function transportOrderRank(transportClass: string): number {
  switch (transportClass) {
    case 'tailnet':
    case 'loopback-test':
      return 1;
    case 'lan-https':
      return 2;
    case 'public-https':
      return 3;
    case 't3-relay':
      return 4;
    default:
      return 5;
  }
}

function orderApprovedEndpointsForHuman(
  endpoints: readonly EnvironmentEndpointRecord[],
): EnvironmentEndpointRecord[] {
  const approved = endpoints.filter((ep) => ep.approval_status === 'approved');
  approved.sort((a, b) => {
    const rankDiff = transportOrderRank(a.transport_class) - transportOrderRank(b.transport_class);
    if (rankDiff !== 0) return rankDiff;
    if (a.priority !== b.priority) return a.priority - b.priority;
    if (a.purpose === 'control' && b.purpose !== 'control') return -1;
    if (b.purpose === 'control' && a.purpose !== 'control') return 1;
    return a.created_at.localeCompare(b.created_at);
  });
  const seenUrls = new Set<string>();
  const deduped: EnvironmentEndpointRecord[] = [];
  for (const ep of approved) {
    if (seenUrls.has(ep.url)) continue;
    seenUrls.add(ep.url);
    deduped.push(ep);
  }
  return deduped;
}

function constantTimeHexEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export interface MintedHostPairingRoute {
  endpointId: string;
  label: string | null;
  url: string;
  transportClass: string;
  purpose: EndpointPurpose;
  priority: number;
  approvalStatus: EndpointApprovalStatus;
  addedBy: string | null;
  lastProbeStatus: EndpointProbeStatus | null;
  lastProbeLatencyMs: number | null;
  pairingLinkId: string;
  expiresAt: string;
  pairingUrl: string;
  browserPairUrl: string;
  desktopDeepLink: string;
  mobileDeepLink: string;
  mobileNitroDeepLink: string;
  qrSvg: string;
  qrDataUrl: string;
}

export interface MintedHostPairingLink {
  envId: string;
  environmentId: string;
  envLabel: string;
  primaryUrl: string;
  transportClass: string;
  routes: MintedHostPairingRoute[];
  pairingLinkId: string;
  pairingUrl: string;
  browserPairUrl: string;
  desktopDeepLink: string;
  mobileDeepLink: string;
  mobileNitroDeepLink: string;
  qrSvg: string;
  qrDataUrl: string;
  expiresAt: string;
  autoRevokeAt: string;
}

export type SessionClassification =
  | 'hub'
  | 'protected'
  | 'peer-link'
  | 'human'
  | 'unattributed';

export interface ClassifiedSessionDto {
  envId: string;
  envLabel: string;
  sessionId: string;
  classification: SessionClassification;
  subject: string | null;
  method: string | null;
  clientLabel: string | null;
  deviceType: string | null;
  deviceId: string | null;
  sourceEnvId: string | null;
  protectedReason: string | null;
  connected: boolean;
  issuedAt: string | null;
  expiresAt: string | null;
  lastConnectedAt: string | null;
}

function extractDeviceIdFromLabel(label: string | null): string | null {
  if (!label) return null;
  // Matches "<name>-<4hex>" or "<name> · <4hex>"
  const dashMatch = /-([0-9a-f]{4})$/i.exec(label.trim());
  if (dashMatch?.[1]) return dashMatch[1].toLowerCase();
  const dotMatch = /·\s*([0-9a-f]{4})$/i.exec(label.trim());
  if (dotMatch?.[1]) return dotMatch[1].toLowerCase();
  return null;
}

function latestIso(a: string | null | undefined, b: string | null | undefined): string | null {
  if (!a) return b ?? null;
  if (!b) return a;
  const aMs = Date.parse(a);
  const bMs = Date.parse(b);
  if (Number.isNaN(aMs)) return b;
  if (Number.isNaN(bMs)) return a;
  return bMs > aMs ? b : a;
}

function buildRouteTag(
  ep: EnvironmentEndpointRecord,
  allEndpoints: readonly EnvironmentEndpointRecord[],
): string {
  const sameClassCount = allEndpoints.filter(
    (other) => other.transport_class === ep.transport_class,
  ).length;
  if (sameClassCount > 1) {
    return `${ep.transport_class}:${ep.id.slice(0, 4).toLowerCase()}`;
  }
  return ep.transport_class;
}

function formatRoutePairingLabel(
  device: DeviceRecord,
  ep: EnvironmentEndpointRecord,
  allEndpoints: readonly EnvironmentEndpointRecord[],
): string {
  const suffix = `-${device.id}`;
  const rawBase = device.label.toLowerCase().endsWith(suffix.toLowerCase())
    ? device.label.slice(0, device.label.length - suffix.length).trim()
    : device.label.trim();
  const tag = `[${buildRouteTag(ep, allEndpoints)}]`;
  const maxBaseLen = Math.max(4, 60 - tag.length - suffix.length - 1);
  const base = rawBase.slice(0, maxBaseLen).trim() || 'Device';
  return `${base} ${tag}${suffix}`;
}

function matchEndpointFromClientLabel(
  clientLabel: string | null,
  endpoints: readonly EnvironmentEndpointRecord[],
): EnvironmentEndpointRecord | null {
  if (!clientLabel) return null;
  const match = /\[([^\]]+)\](?:-[0-9a-f]{4}|·\s*[0-9a-f]{4})$/i.exec(clientLabel.trim());
  if (!match?.[1]) return null;
  const rawTag = match[1].trim().toLowerCase();
  for (const ep of endpoints) {
    if (buildRouteTag(ep, endpoints).toLowerCase() === rawTag) {
      return ep;
    }
  }
  // Fallback: match transport_class if unique
  const byTransport = endpoints.filter((ep) => ep.transport_class.toLowerCase() === rawTag);
  if (byTransport.length === 1) return byTransport[0]!;
  return null;
}

function doesDeviceTypeMatchSurface(deviceType: string | null, surface: DeviceSurface): boolean {
  if (!deviceType) return true;
  const lower = deviceType.trim().toLowerCase();
  if (!lower) return true;
  if (lower === 'bot' || lower === 'mcp' || lower === 'server') return false;
  if (surface === 'mobile') {
    return (
      lower.includes('mobile') ||
      lower.includes('ios') ||
      lower.includes('android') ||
      lower.includes('phone') ||
      lower.includes('tablet')
    );
  }
  if (surface === 'browser') {
    return (
      lower.includes('browser') ||
      lower.includes('web') ||
      lower.includes('chrome') ||
      lower.includes('safari') ||
      lower.includes('firefox')
    );
  }
  return (
    lower.includes('desktop') ||
    lower.includes('mac') ||
    lower.includes('win') ||
    lower.includes('linux')
  );
}

function normalizeDeviceSurface(raw: unknown): DeviceSurface {
  if (typeof raw !== 'string') return 'desktop';
  const lower = raw.trim().toLowerCase();
  if (VALID_SURFACES.has(lower as DeviceSurface)) return lower as DeviceSurface;
  if (lower.includes('ios') || lower.includes('android') || lower.includes('phone') || lower.includes('tablet')) {
    return 'mobile';
  }
  if (lower.includes('web') || lower.includes('chrome') || lower.includes('safari') || lower.includes('firefox')) {
    return 'browser';
  }
  return 'desktop';
}

export class OnboardRoutes {
  private readonly config: HubConfig;
  private readonly db: HubDatabase;
  private readonly audit: AuditLogger;
  private readonly t3Client: T3Client;
  private readonly reconciler: MeshReconciler;
  private readonly dnsLookup?: DnsLookupFn;
  private readonly nowFn: () => number;
  private readonly autoRevokeTimers = new Map<string, NodeJS.Timeout>();
  private readonly deviceLocks = new Map<string, Promise<void>>();
  private readonly sessionPollCache = new Map<
    string,
    { fetchedAtMs: number; snapshots: Map<string, AuthAccessSnapshot> }
  >();
  private closed = false;

  constructor(deps: OnboardRoutesDeps) {
    this.config = deps.config;
    this.db = deps.db;
    this.audit = deps.audit;
    this.t3Client = deps.t3Client;
    this.reconciler = deps.reconciler;
    this.dnsLookup = deps.dnsLookup;
    this.nowFn = deps.nowFn ?? (() => Date.now());
  }

  public close(): void {
    this.closed = true;
    for (const timer of this.autoRevokeTimers.values()) {
      clearTimeout(timer);
    }
    this.autoRevokeTimers.clear();
    this.sessionPollCache.clear();
  }

  private isEnvStatusEligibleForDevicePair(env: EnvironmentRecord, surface: DeviceSurface): boolean {
    if (
      env.status === 'quarantined' ||
      env.status === 'decommissioning' ||
      env.status === 'needs_reauth'
    ) {
      return false;
    }
    if (env.status === 'observe_only') {
      const policy = this.db.getOnboardDefaultPolicy();
      return Boolean(policy.surfaces[surface]?.includeObserveOnly);
    }
    return true;
  }

  /**
   * Per-device single-flight promise-chain mutex preventing concurrent mint/claim vs
   * panic-revoke/delete races on the same deviceId.
   */
  public async withDeviceLock<T>(deviceId: string, fn: () => Promise<T>): Promise<T> {
    const key = deviceId.trim().toLowerCase();
    const prev = this.deviceLocks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => next);
    this.deviceLocks.set(key, chained);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.deviceLocks.get(key) === chained) {
        this.deviceLocks.delete(key);
      }
    }
  }

  public validateMintInput(
    body: Record<string, unknown>,
    actor?: Actor,
  ): {
    rawName: string;
    existingDevice: DeviceRecord | null;
    surface: DeviceSurface;
    scopeProfile: ScopeProfile;
    selectedEnvs: EnvironmentRecord[];
    autoRevokeMs: number;
  } {
    if (this.db.getReconcileFrozen().deviceFanout) {
      throw new CoreError(
        'FORBIDDEN',
        'device_fanout_frozen',
        'Device onboarding is frozen by incident containment; unfreeze via mesh.unfreeze first',
        403,
      );
    }

    const rawName = typeof body['deviceName'] === 'string' ? body['deviceName'].trim() : '';
    const existingDeviceId =
      typeof body['deviceId'] === 'string' ? body['deviceId'].trim().toLowerCase() : '';
    const surfaceRaw = body['deviceClass'] ?? body['surface'] ?? 'desktop';
    const profileRaw =
      typeof body['scopeProfile'] === 'string' ? body['scopeProfile'].trim() : 'operate';

    if (!VALID_PROFILES.has(profileRaw as ScopeProfile)) {
      throw new RedactedError(
        'invalid_scope_profile',
        'scopeProfile must be one of: full, operate, read-only',
        400,
      );
    }
    const scopeProfile = profileRaw as ScopeProfile;
    const surface = normalizeDeviceSurface(surfaceRaw);

    // H-16: Cap agent-token onboard.mint at read-only profile and non-core hosts ONLY!
    if (actor?.kind === 'agent-token' && scopeProfile !== 'read-only') {
      this.audit.record({
        actor: actor.id,
        action: 'onboard.mint',
        outcome: 'denied',
        detail: {
          reason: 'agent_onboard_scope_restricted',
          requestedScopeProfile: scopeProfile,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'agent_onboard_scope_restricted',
        'Agent tokens may only mint onboarding links with scopeProfile "read-only"',
        403,
      );
    }

    let existingDevice: DeviceRecord | null = null;
    if (existingDeviceId) {
      existingDevice = this.db.getDeviceById(existingDeviceId);
      if (!existingDevice) {
        throw new RedactedError('device_not_found', `Device "${existingDeviceId}" not found`, 404);
      }
      if (existingDevice.revoked_at !== null) {
        throw new CoreError(
          'CONFLICT',
          'device_revoked',
          `Device "${existingDevice.id}" has been permanently revoked and cannot be re-minted`,
          409,
        );
      }
    } else if (!rawName || rawName.length > 60) {
      throw new RedactedError(
        'invalid_device_name',
        'deviceName must be a non-empty string (<= 60 chars)',
        400,
      );
    }

    const envIdsFilter = Array.isArray(body['environmentIds'])
      ? body['environmentIds'].filter((x): x is string => typeof x === 'string' && x.length > 0)
      : null;

    const allEnvs = this.db.listEnvironments();
    const selectedEnvs = envIdsFilter
      ? allEnvs.filter((e) => envIdsFilter.includes(e.id))
      : allEnvs.filter((e) => e.status === 'active' || e.status === 'observe_only');

    if (selectedEnvs.length === 0) {
      throw new RedactedError(
        'no_target_environments',
        'No eligible target environments selected for onboarding',
        400,
      );
    }

    if (actor?.kind === 'agent-token') {
      const coreTargets = selectedEnvs.filter((e) => e.trust_tier === 'core');
      if (coreTargets.length > 0) {
        this.audit.record({
          actor: actor.id,
          action: 'onboard.mint',
          target: coreTargets.map((e) => e.id).join(','),
          outcome: 'denied',
          detail: {
            reason: 'agent_onboard_core_forbidden',
            coreEnvIds: coreTargets.map((e) => e.id),
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'agent_onboard_core_forbidden',
          'Agent tokens cannot mint onboarding links for core trust-tier hosts',
          403,
        );
      }
    }

    let autoRevokeMs = DEFAULT_AUTO_REVOKE_MS;
    if (
      this.config.allowLoopbackForTests &&
      typeof body['autoRevokeMs'] === 'number' &&
      Number.isFinite(body['autoRevokeMs']) &&
      body['autoRevokeMs'] >= 50 &&
      body['autoRevokeMs'] <= DEFAULT_AUTO_REVOKE_MS
    ) {
      autoRevokeMs = Math.floor(body['autoRevokeMs']);
    }

    return { rawName, existingDevice, surface, scopeProfile, selectedEnvs, autoRevokeMs };
  }

  public async handleMint(
    actorOrId: Actor | string,
    body: Record<string, unknown>,
  ): Promise<{
    device: DeviceRecord;
    scopeProfile: ScopeProfile;
    scopes: readonly string[];
    autoRevokeMs: number;
    autoRevokeAt: string;
    links: MintedHostPairingLink[];
    skippedOffline: Array<{ envId: string; label: string; reason: string }>;
  }> {
    const actorObj: Actor | undefined = typeof actorOrId === 'string' ? undefined : actorOrId;
    const actor = typeof actorOrId === 'string' ? actorOrId : actorOrId.id;
    const plan = this.validateMintInput(body, actorObj);
    const { rawName, existingDevice, surface, scopeProfile, selectedEnvs, autoRevokeMs } = plan;

    const runMint = async () => {
      if (this.db.getReconcileFrozen().deviceFanout) {
        throw new CoreError(
          'FORBIDDEN',
          'device_fanout_frozen',
          'Device onboarding is frozen by incident containment; unfreeze via mesh.unfreeze first',
          403,
        );
      }

      // P0-3: Fail closed when active meshing policy is corrupted!
      const initialLoadedPolicy = this.db.loadActiveCompiledPolicy();
      if (!initialLoadedPolicy.ok) {
        throw new CoreError(
          'CONFLICT',
          'policy_corrupted',
          `Active meshing policy failed to compile (fail-closed): ${initialLoadedPolicy.error}`,
          409,
        );
      }

      let device: DeviceRecord;
      if (existingDevice) {
        const fresh = this.db.getDeviceById(existingDevice.id);
        if (!fresh) {
          throw new RedactedError('device_not_found', `Device "${existingDevice.id}" not found`, 404);
        }
        if (fresh.revoked_at !== null) {
          throw new CoreError(
            'CONFLICT',
            'device_revoked',
            `Device "${fresh.id}" has been permanently revoked and cannot be re-minted`,
            409,
          );
        }
        device = fresh;
      } else {
        let deviceId = crypto.randomBytes(2).toString('hex');
        for (let i = 0; i < 8 && this.db.getDeviceById(deviceId); i++) {
          deviceId = crypto.randomBytes(2).toString('hex');
        }
        const cleanName = rawName.replace(/\s+/g, ' ');
        const label = `${cleanName}-${deviceId}`;
        device = this.db.upsertDevice({
          id: deviceId,
          label,
          surface,
          defaultProfile: scopeProfile,
          policyPreset: 'manual',
          fanoutMode: 'manual',
          enrolledByKind: actorObj?.kind === 'agent-token' ? 'agent-token' : 'owner',
        });
      }

      const scopes = [...SCOPE_PROFILES[scopeProfile]];
      const autoRevokeAt = new Date(this.nowFn() + autoRevokeMs).toISOString();
      const links: MintedHostPairingLink[] = [];
      const allMintedPairingLinkIds: string[] = [];
      const mintedForRollback: Array<{ env: EnvironmentRecord; controlUrl: string; pairingLinkId: string }> = [];
      const skippedOffline: Array<{ envId: string; label: string; reason: string }> = [];

      const revokeMintedOnRace = async (
        items: Array<{ env: EnvironmentRecord; controlUrl: string; pairingLinkId: string }>,
      ): Promise<void> => {
        for (const item of items) {
          this.cancelAutoRevoke(item.env.id, item.pairingLinkId);
          try {
            const { auth } = await this.reconciler.getValidAuthContext(item.env);
            await this.t3Client.revokePairingLink(item.controlUrl, auth, item.pairingLinkId);
            this.db.markMintedPairingLinkRevoked(item.env.id, item.pairingLinkId);
            this.db.completePendingPairingLinkRevoke(item.env.id, item.pairingLinkId);
          } catch {
            this.db.enqueuePendingAction({
              envId: item.env.id,
              actionType: 'revoke_pairing_link',
              payload: { pairingLinkId: item.pairingLinkId, deviceId: device.id },
              createdBy: `race-abort:${actor}`,
            });
          }
        }
      };

      for (const env of selectedEnvs) {
        if (
          env.status === 'quarantined' ||
          env.status === 'decommissioning' ||
          env.status === 'needs_reauth'
        ) {
          skippedOffline.push({ envId: env.id, label: env.label, reason: `status_${env.status}` });
          continue;
        }
        if (env.online !== 1) {
          skippedOffline.push({ envId: env.id, label: env.label, reason: 'host_offline' });
          continue;
        }

        try {
          const controlUrl = this.reconciler.resolveControlUrl(env);
          const { auth } = await this.reconciler.getValidAuthContext(env);

          // H-04: Exclude unapproved/pending routes AND mint ONE DISTINCT pairing token per route
          // (each with its own pairingLinkId, DB tracking record, and independent auto-revoke timer)!
          const approvedEndpoints = this.db
            .listEnvironmentEndpoints(env.id)
            .filter((ep) => ep.approval_status === 'approved');

          if (approvedEndpoints.length === 0) {
            skippedOffline.push({ envId: env.id, label: env.label, reason: 'no_approved_routes' });
            continue;
          }

          const routes: MintedHostPairingRoute[] = [];
          const envMintedRollback: Array<{ env: EnvironmentRecord; controlUrl: string; pairingLinkId: string }> = [];
          let envBecameIneligible: string | null = null;

          for (const ep of approvedEndpoints) {
            // Pre-mint re-check of policy integrity, clientConsent, device revocation, freeze state, and host eligibility
            const preLoadedPolicy = this.db.loadActiveCompiledPolicy();
            if (!preLoadedPolicy.ok) {
              await revokeMintedOnRace([...mintedForRollback, ...envMintedRollback]);
              throw new CoreError(
                'CONFLICT',
                'policy_corrupted',
                `Active meshing policy failed to compile (fail-closed): ${preLoadedPolicy.error}`,
                409,
              );
            }
            const preDevice = this.db.getDeviceById(device.id);
            const preEnv = this.db.getEnvironmentById(env.id);
            if (
              !preDevice ||
              preDevice.revoked_at !== null ||
              this.db.getReconcileFrozen().deviceFanout
            ) {
              await revokeMintedOnRace([...mintedForRollback, ...envMintedRollback]);
              throw new CoreError(
                'CONFLICT',
                'device_revoked_or_frozen',
                'Device was revoked or device onboarding was frozen prior to minting',
                409,
              );
            }
            if (
              !preEnv ||
              preEnv.status === 'quarantined' ||
              preEnv.status === 'decommissioning' ||
              preEnv.status === 'needs_reauth' ||
              preEnv.online !== 1
            ) {
              await revokeMintedOnRace(envMintedRollback);
              envBecameIneligible = preEnv ? `status_${preEnv.status}` : 'env_not_found';
              break;
            }

            // P0-2 / P0-3: Enforce compiled host clientConsent & H-16 caps on onboard.mint
            const preMintTrace = compileDeviceEnvAccess({
              policy: preLoadedPolicy.policy,
              device: preDevice,
              env: preEnv,
              tagsByEnvId: this.db.getEnvironmentTagsMap(),
              frozen: this.db.getReconcileFrozen(),
              explicitEnvIds: new Set([preEnv.id]),
              scopeProfileOverride: scopeProfile,
            });
            if (preMintTrace.desiredProfile === 'none') {
              await revokeMintedOnRace(envMintedRollback);
              envBecameIneligible = preMintTrace.skippedReason ?? 'host_client_consent_denied';
              break;
            }
            const mintedProfile = preMintTrace.desiredProfile;
            const envScopes = [...SCOPE_PROFILES[mintedProfile]];

            const pt = await this.t3Client.createPairingToken(controlUrl, auth, {
              label: device.label,
              scopes: envScopes,
            });

            // Post-mint race check: if concurrent revocation/freeze/quarantine/policy-corruption/downgrade fired while
            // createPairingToken was in flight, revoke newly minted links and fail closed (409)!
            const postLoadedPolicy = this.db.loadActiveCompiledPolicy();
            const postDevice = this.db.getDeviceById(device.id);
            const postEnv = this.db.getEnvironmentById(env.id);
            const postFrozen = this.db.getReconcileFrozen().deviceFanout;
            const postEnvIneligible =
              !postEnv ||
              postEnv.status === 'quarantined' ||
              postEnv.status === 'decommissioning' ||
              postEnv.status === 'needs_reauth';
            const postPolicyBlocked =
              !postLoadedPolicy.ok ||
              (postDevice &&
                postEnv &&
                (() => {
                  const postTrace = compileDeviceEnvAccess({
                    policy: postLoadedPolicy.policy,
                    device: postDevice,
                    env: postEnv,
                    tagsByEnvId: this.db.getEnvironmentTagsMap(),
                    frozen: this.db.getReconcileFrozen(),
                    explicitEnvIds: new Set([postEnv.id]),
                    scopeProfileOverride: scopeProfile,
                  });
                  return (
                    postTrace.desiredProfile === 'none' ||
                    CLIENT_PROFILE_RANK[postTrace.desiredProfile] < CLIENT_PROFILE_RANK[mintedProfile]
                  );
                })());

            if (
              !postDevice ||
              postDevice.revoked_at !== null ||
              postFrozen ||
              postEnvIneligible ||
              postPolicyBlocked
            ) {
              const currentItem = { env, controlUrl, pairingLinkId: pt.id };
              if (!postDevice || postDevice.revoked_at !== null || postFrozen || !postLoadedPolicy.ok) {
                await revokeMintedOnRace([...mintedForRollback, ...envMintedRollback, currentItem]);
              } else {
                await revokeMintedOnRace([...envMintedRollback, currentItem]);
              }
              if (!postLoadedPolicy.ok) {
                throw new CoreError(
                  'CONFLICT',
                  'policy_corrupted',
                  `Active meshing policy became corrupted while minting: ${postLoadedPolicy.error}`,
                  409,
                );
              }
              if (postPolicyBlocked && postDevice && postDevice.revoked_at === null && !postFrozen && !postEnvIneligible) {
                throw new CoreError(
                  'CONFLICT',
                  'host_link_denied_or_revoked',
                  `Policy revoked or downgraded access to "${env.label}" while minting pairing token`,
                  409,
                );
              }
              throw new CoreError(
                'CONFLICT',
                postEnvIneligible && postDevice && postDevice.revoked_at === null && !postFrozen
                  ? 'env_not_eligible'
                  : 'device_revoked_or_frozen',
                postEnvIneligible && postDevice && postDevice.revoked_at === null && !postFrozen
                  ? `Environment "${env.label}" became ineligible while minting pairing token`
                  : 'Device was revoked or device onboarding was frozen while minting pairing token',
                409,
              );
            }

            this.db.recordMintedPairingLink({
              envId: env.id,
              pairingLinkId: pt.id,
              endpointId: ep.id,
              deviceId: device.id,
              createdBy: actor,
            });
            // H-39: Persist durable pending_revocations row with not_before so auto-revoke
            // survives hub restarts and offline targets (drained by reconciler once now >= not_before).
            const pendingAction = this.db.enqueuePendingAction({
              envId: env.id,
              actionType: 'revoke_pairing_link',
              payload: { pairingLinkId: pt.id, endpointId: ep.id, deviceId: device.id },
              createdBy: `auto-revoke:${actor}`,
              notBefore: autoRevokeAt,
            });
            this.scheduleAutoRevoke(env.id, pt.id, autoRevokeMs, actor, pendingAction.id);
            allMintedPairingLinkIds.push(pt.id);
            envMintedRollback.push({ env, controlUrl, pairingLinkId: pt.id });

            const builtLinks = buildPairingLinks(ep.url, pt.credential);
            const epPairingUrl = builtLinks.pairUrl;
            const epDesktopDeepLink = builtLinks.desktopDeepLink;
            const epMobileDeepLink = builtLinks.mobileDeepLink;
            const epQrSvg = await QRCode.toString(epDesktopDeepLink, {
              type: 'svg',
              margin: 1,
              width: 220,
            });
            const epQrDataUrl = `data:image/svg+xml;base64,${Buffer.from(epQrSvg, 'utf8').toString('base64')}`;

            routes.push({
              endpointId: ep.id,
              label: ep.label ?? null,
              url: builtLinks.hostUrl,
              transportClass: ep.transport_class,
              purpose: ep.purpose,
              priority: ep.priority,
              approvalStatus: ep.approval_status,
              addedBy: ep.added_by ?? null,
              lastProbeStatus: ep.last_probe_status ?? null,
              lastProbeLatencyMs: ep.last_probe_latency_ms ?? null,
              pairingLinkId: pt.id,
              expiresAt: pt.expiresAt,
              pairingUrl: epPairingUrl,
              browserPairUrl: epPairingUrl,
              desktopDeepLink: epDesktopDeepLink,
              mobileDeepLink: epMobileDeepLink,
              mobileNitroDeepLink: epMobileDeepLink,
              qrSvg: epQrSvg,
              qrDataUrl: epQrDataUrl,
            });
          }

          if (envBecameIneligible || routes.length === 0) {
            skippedOffline.push({
              envId: env.id,
              label: env.label,
              reason: envBecameIneligible ?? 'no_approved_routes',
            });
            continue;
          }

          mintedForRollback.push(...envMintedRollback);

          // Default top-level link fields to the control route (never a lower-priority injected route!)
          const primaryRoute = routes.find((r) => r.purpose === 'control') ?? routes[0]!;

          links.push({
            envId: env.id,
            environmentId: env.environment_id,
            envLabel: env.label,
            primaryUrl: env.primary_url,
            transportClass: env.transport_class,
            routes,
            pairingLinkId: primaryRoute.pairingLinkId,
            pairingUrl: primaryRoute.pairingUrl,
            browserPairUrl: primaryRoute.browserPairUrl,
            desktopDeepLink: primaryRoute.desktopDeepLink,
            mobileDeepLink: primaryRoute.mobileDeepLink,
            mobileNitroDeepLink: primaryRoute.mobileNitroDeepLink,
            qrSvg: primaryRoute.qrSvg,
            qrDataUrl: primaryRoute.qrDataUrl,
            expiresAt: primaryRoute.expiresAt,
            autoRevokeAt,
          });
        } catch (err) {
          if (
            err instanceof CoreError &&
            (err.code === 'device_revoked_or_frozen' || err.code === 'env_not_eligible')
          ) {
            throw err;
          }
          skippedOffline.push({
            envId: env.id,
            label: env.label,
            reason: sanitizeErrorMessage(err),
          });
        }
      }

      this.audit.record({
        actor,
        action: 'onboard.mint',
        target: device.id,
        outcome: 'ok',
        detail: {
          deviceLabel: device.label,
          surface: device.surface,
          scopeProfile,
          mintedHosts: links.map((l) => l.envId),
          pairingLinkIds: allMintedPairingLinkIds,
          skippedCount: skippedOffline.length,
          autoRevokeMs,
        },
      });

      return {
        device,
        scopeProfile,
        scopes,
        autoRevokeMs,
        autoRevokeAt,
        links,
        skippedOffline,
      };
    };

    if (existingDevice) {
      return this.withDeviceLock(existingDevice.id, runMint);
    }
    return runMint();
  }

  public async handleRevokeBatch(
    actorOrId: Actor | string,
    body: Record<string, unknown>,
  ): Promise<{ revokedCount: number; errors: Array<{ envId: string; pairingLinkId: string; error: string }> }> {
    const actorObj: Actor | undefined = typeof actorOrId === 'string' ? undefined : actorOrId;
    const actor = typeof actorOrId === 'string' ? actorOrId : actorOrId.id;
    const rawLinks = Array.isArray(body['links']) ? body['links'] : [];
    const parsedLinks: Array<{ envId: string; pairingLinkId: string }> = [];

    // H-16: Verify EVERY pairingLinkId was minted by this hub (and owned by the calling agent-token!)
    for (const item of rawLinks) {
      if (!item || typeof item !== 'object') continue;
      const obj = item as Record<string, unknown>;
      const envId = typeof obj['envId'] === 'string' ? obj['envId'].trim() : '';
      const pairingLinkId =
        typeof obj['pairingLinkId'] === 'string' ? obj['pairingLinkId'].trim() : '';
      if (!envId || !pairingLinkId) continue;

      const recorded = this.db.getMintedPairingLink(envId, pairingLinkId);
      if (!recorded) {
        this.audit.record({
          actor,
          action: 'onboard.revoke_batch',
          target: `${envId}:${pairingLinkId}`,
          outcome: 'denied',
          detail: { reason: 'pairing_link_not_hub_minted' },
        });
        throw new CoreError(
          'FORBIDDEN',
          'pairing_link_not_hub_minted',
          `Pairing link "${pairingLinkId}" on environment "${envId}" was not minted by this hub`,
          403,
        );
      }

      // H-16 P2: Agent-token callers may only revoke pairing links they themselves minted
      // (owners may revoke any hub-minted link).
      if (actorObj?.kind === 'agent-token') {
        const isTokenMinted = recorded.created_by.startsWith('token:');
        const matchesAgent =
          isTokenMinted &&
          (recorded.created_by === actorObj.id ||
            (Boolean(actorObj.label) &&
              (recorded.created_by === `token:${actorObj.label}` ||
                recorded.created_by.startsWith(`token:${actorObj.label}@`))));
        if (!matchesAgent) {
          this.audit.record({
            actor,
            action: 'onboard.revoke_batch',
            target: `${envId}:${pairingLinkId}`,
            outcome: 'denied',
            detail: {
              reason: 'pairing_link_not_owned_by_actor',
              createdBy: recorded.created_by,
            },
          });
          throw new CoreError(
            'FORBIDDEN',
            'pairing_link_not_owned_by_actor',
            `Agent token may only revoke onboarding pairing links it minted`,
            403,
          );
        }
      }
      parsedLinks.push({ envId, pairingLinkId });
    }

    let revokedCount = 0;
    const errors: Array<{ envId: string; pairingLinkId: string; error: string }> = [];

    for (const { envId, pairingLinkId } of parsedLinks) {
      this.cancelAutoRevoke(envId, pairingLinkId);
      const env = this.db.getEnvironmentById(envId);
      if (!env || env.online !== 1) continue;

      try {
        const { auth } = await this.reconciler.getValidAuthContext(env);
        const res = await this.t3Client.revokePairingLink(
          this.reconciler.resolveControlUrl(env),
          auth,
          pairingLinkId,
        );
        if (res.revoked) {
          this.db.markMintedPairingLinkRevoked(envId, pairingLinkId);
          this.db.completePendingPairingLinkRevoke(envId, pairingLinkId);
          revokedCount += 1;
        }
      } catch (err) {
        errors.push({ envId, pairingLinkId, error: sanitizeErrorMessage(err) });
      }
    }

    this.audit.record({
      actor,
      action: 'onboard.revoke_batch',
      outcome: 'ok',
      detail: { revokedCount, errorCount: errors.length },
    });

    return { revokedCount, errors };
  }

  public async handleListDevices(): Promise<{
    devices: DeviceRecord[];
    hosts: Array<{
      id: string;
      environmentId: string;
      label: string;
      trustTier: string;
      transportClass: string;
      routeCount: number;
      status: string;
      online: boolean;
    }>;
    coverageMatrix: Array<{
      deviceId: string;
      deviceLabel: string;
      surface: DeviceSurface;
      defaultProfile: ScopeProfile;
      pairedCount: number;
      totalEligibleHosts: number;
      missingEnvIds: string[];
      missingRouteCount: number;
      cells: Record<
        string,
        {
          status: 'paired' | 'partial' | 'missing' | 'offline';
          sessionIds: string[];
          pairedRouteCount: number;
          totalRouteCount: number;
          pairedRouteIds: string[];
          missingRouteIds: string[];
          revokedRouteIds: string[];
        }
      >;
    }>;
    sessions: ClassifiedSessionDto[];
    protectedSessions: ReturnType<HubDatabase['listProtectedSessions']>;
    pendingRevocations: ReturnType<HubDatabase['listPendingActions']>;
    deviceEnvLinks: DeviceEnvLinkRecord[];
    deviceRouteLinks: DeviceRouteLinkRecord[];
    reconcileFrozen: ReconcileFrozenState;
    onboardDefaultPolicy: OnboardDefaultPolicy;
  }> {
    const envs = this.db.listEnvironments();
    const devices = this.db.listDevices();
    const deviceById = new Map(devices.map((d) => [d.id, d]));
    const protectedList = this.db.listProtectedSessions();
    const protectedByKey = new Map(protectedList.map((p) => [`${p.env_id}:${p.session_id}`, p]));
    const edgeStates = this.db.listMeshEdgeState();
    const peerTargetMap = new Map<string, string>(); // envId:sessionId -> sourceEnvId
    for (const e of edgeStates) {
      if (e.target_session_id) {
        peerTargetMap.set(`${e.target_env_id}:${e.target_session_id}`, e.source_env_id);
      }
    }
    const issuedList = this.db.listIssuedSessions({ onlyActive: true });
    const issuedByKey = new Map(issuedList.map((i) => [`${i.env_id}:${i.session_id}`, i]));

    const snapshots = await this.fetchLiveSnapshots(envs);
    const sessions: ClassifiedSessionDto[] = [];
    const livePairedByDeviceAndEnv = new Map<string, string[]>(); // `${deviceId}:${envId}` -> sessionIds

    for (const env of envs) {
      const snap = snapshots.get(env.id);
      if (!snap) continue;

      for (const raw of snap.clientSessions) {
        const sid = typeof raw['sessionId'] === 'string' ? raw['sessionId'] : null;
        if (!sid) continue;
        const subject = typeof raw['subject'] === 'string' ? raw['subject'] : null;
        const method = typeof raw['method'] === 'string' ? raw['method'] : null;
        const client =
          raw['client'] && typeof raw['client'] === 'object'
            ? (raw['client'] as Record<string, unknown>)
            : null;
        const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;
        const deviceType = typeof client?.['deviceType'] === 'string' ? client['deviceType'] : null;

        const key = `${env.id}:${sid}`;
        const prot = protectedByKey.get(key) ?? null;
        const issued = issuedByKey.get(key) ?? null;
        const peerSourceId = peerTargetMap.get(key) ?? issued?.source_env_id ?? null;

        let classification: SessionClassification;
        let matchedDeviceId: string | null = issued?.device_id ?? null;

        if (!matchedDeviceId) {
          const parsedSuffix = extractDeviceIdFromLabel(clientLabel);
          if (parsedSuffix && deviceById.has(parsedSuffix)) {
            matchedDeviceId = parsedSuffix;
            // Record newly observed human pairing into issued_sessions
            this.db.upsertIssuedSession({
              envId: env.id,
              sessionId: sid,
              kind: 'human',
              deviceId: matchedDeviceId,
            });
          }
        }

        if (sid === env.dpop_session_id) {
          classification = 'hub';
        } else if (prot) {
          classification = 'protected';
        } else if (subject === 'mcp-client' || peerSourceId !== null || issued?.kind === 'peer-link') {
          classification = 'peer-link';
        } else if (matchedDeviceId !== null || issued?.kind === 'human') {
          classification = 'human';
        } else {
          classification = 'unattributed';
        }

        if (matchedDeviceId && classification === 'human') {
          const k = `${matchedDeviceId}:${env.id}`;
          const arr = livePairedByDeviceAndEnv.get(k) ?? [];
          arr.push(sid);
          livePairedByDeviceAndEnv.set(k, arr);
        }

        sessions.push({
          envId: env.id,
          envLabel: env.label,
          sessionId: sid,
          classification,
          subject,
          method,
          clientLabel,
          deviceType,
          deviceId: matchedDeviceId,
          sourceEnvId: peerSourceId,
          protectedReason: prot?.reason ?? null,
          connected: raw['connected'] === true,
          issuedAt: typeof raw['issuedAt'] === 'string' ? raw['issuedAt'] : null,
          expiresAt: typeof raw['expiresAt'] === 'string' ? raw['expiresAt'] : null,
          lastConnectedAt: typeof raw['lastConnectedAt'] === 'string' ? raw['lastConnectedAt'] : null,
        });
      }
    }

    const eligibleHosts = envs.filter((e) => e.status !== 'decommissioning');
    const allDeviceEnvLinks = this.db.listDeviceEnvLinks();
    const linkByDeviceEnv = new Map<string, DeviceEnvLinkRecord>(
      allDeviceEnvLinks.map((l) => [`${l.device_id}:${l.env_id}`, l]),
    );
    const allDeviceRouteLinks = this.db.listDeviceRouteLinks();
    const routeLinksByDeviceEnv = new Map<string, DeviceRouteLinkRecord[]>();
    for (const rl of allDeviceRouteLinks) {
      const k = `${rl.device_id}:${rl.env_id}`;
      const arr = routeLinksByDeviceEnv.get(k) ?? [];
      arr.push(rl);
      routeLinksByDeviceEnv.set(k, arr);
    }
    const approvedRoutesByEnv = new Map<string, EnvironmentEndpointRecord[]>();
    for (const env of eligibleHosts) {
      approvedRoutesByEnv.set(
        env.id,
        orderApprovedEndpointsForHuman(this.db.listEnvironmentEndpoints(env.id)),
      );
    }

    const coverageMatrix = devices.map((device) => {
      const cells: Record<
        string,
        {
          status: 'paired' | 'partial' | 'missing' | 'offline';
          sessionIds: string[];
          pairedRouteCount: number;
          totalRouteCount: number;
          pairedRouteIds: string[];
          missingRouteIds: string[];
          revokedRouteIds: string[];
        }
      > = {};
      const missingEnvIds: string[] = [];
      let pairedCount = 0;
      let missingRouteCount = 0;

      // Respect device policy_preset (for non-manual presets) and exclude PENDING_APPROVAL/DENIED/REVOKED links
      const policyTargetIds =
        device.revoked_at !== null
          ? new Set<string>()
          : device.policy_preset === 'manual'
            ? new Set(
                eligibleHosts
                  .filter((e) => this.isEnvStatusEligibleForDevicePair(e, device.surface))
                  .map((e) => e.id),
              )
            : new Set(
                resolveDeviceFanoutTargets(this.db, {
                  device,
                  envs: eligibleHosts,
                })
                  .filter((d) => d.desiredProfile !== 'none')
                  .map((d) => d.envId),
              );

      for (const env of eligibleHosts) {
        const approvedEps = approvedRoutesByEnv.get(env.id) ?? [];
        const routeLinks = routeLinksByDeviceEnv.get(`${device.id}:${env.id}`) ?? [];
        const routeLinkByEpId = new Map(routeLinks.map((rl) => [rl.endpoint_id, rl]));
        const liveIds = livePairedByDeviceAndEnv.get(`${device.id}:${env.id}`) ?? [];
        const liveSet = new Set(liveIds);
        const existingLink = linkByDeviceEnv.get(`${device.id}:${env.id}`);
        const blockedByLinkState =
          existingLink !== undefined &&
          (existingLink.state === 'PENDING_APPROVAL' ||
            existingLink.state === 'DENIED' ||
            existingLink.state === 'REVOKED' ||
            existingLink.state === 'REMOVED' ||
            existingLink.approval_status === 'pending' ||
            existingLink.approval_status === 'denied');

        const pairedRouteIds: string[] = [];
        const revokedRouteIds: string[] = [];
        const missingRouteIds: string[] = [];

        if (env.online !== 1 || !snapshots.has(env.id)) {
          const trackedOffline = issuedList
            .filter((i) => i.env_id === env.id && i.device_id === device.id)
            .map((i) => i.session_id);
          for (const ep of approvedEps) {
            const rl = routeLinkByEpId.get(ep.id);
            if (rl?.state === 'LINKED') pairedRouteIds.push(ep.id);
            else if (rl?.state === 'REVOKED' || rl?.state === 'REMOVED') revokedRouteIds.push(ep.id);
            else missingRouteIds.push(ep.id);
          }
          cells[env.id] = {
            status: 'offline',
            sessionIds: trackedOffline,
            pairedRouteCount: pairedRouteIds.length,
            totalRouteCount: approvedEps.length,
            pairedRouteIds,
            missingRouteIds,
            revokedRouteIds,
          };
          continue;
        }

        // Online host with live snapshot: evaluate per-route paired state accurately
        const issuedForDeviceEnv = issuedList.filter(
          (i) => i.env_id === env.id && i.device_id === device.id && liveSet.has(i.session_id),
        );
        const liveAttributedEpIds = new Set<string>();
        for (const isRow of issuedForDeviceEnv) {
          if (isRow.endpoint_id) liveAttributedEpIds.add(isRow.endpoint_id);
        }
        for (const rl of routeLinks) {
          if (
            rl.state === 'LINKED' &&
            (rl.session_id === null || liveSet.has(rl.session_id)) &&
            liveIds.length > 0
          ) {
            liveAttributedEpIds.add(rl.endpoint_id);
          }
        }
        // Single-route host fallback: if the device has a live session and only 1 approved route exists
        if (
          liveIds.length > 0 &&
          approvedEps.length === 1 &&
          routeLinkByEpId.get(approvedEps[0]!.id)?.state !== 'REVOKED'
        ) {
          liveAttributedEpIds.add(approvedEps[0]!.id);
        }

        for (const ep of approvedEps) {
          const rl = routeLinkByEpId.get(ep.id);
          if (rl?.state === 'REVOKED' || rl?.state === 'REMOVED') {
            revokedRouteIds.push(ep.id);
          } else if (liveAttributedEpIds.has(ep.id)) {
            pairedRouteIds.push(ep.id);
          } else {
            missingRouteIds.push(ep.id);
          }
        }

        if (liveIds.length > 0) {
          // Determine whether all non-revoked routes are paired or some backup routes remain unpaired
          const isPartial = approvedEps.length > 1 && missingRouteIds.length > 0;
          cells[env.id] = {
            status: isPartial ? 'partial' : 'paired',
            sessionIds: liveIds,
            pairedRouteCount: pairedRouteIds.length,
            totalRouteCount: approvedEps.length,
            pairedRouteIds,
            missingRouteIds,
            revokedRouteIds,
          };
          pairedCount += 1;
          if (isPartial && !blockedByLinkState && policyTargetIds.has(env.id)) {
            missingEnvIds.push(env.id);
            missingRouteCount += missingRouteIds.length;
          }
        } else {
          cells[env.id] = {
            status: 'missing',
            sessionIds: [],
            pairedRouteCount: 0,
            totalRouteCount: approvedEps.length,
            pairedRouteIds: [],
            missingRouteIds,
            revokedRouteIds,
          };
          if (!blockedByLinkState && policyTargetIds.has(env.id) && missingRouteIds.length > 0) {
            missingEnvIds.push(env.id);
            missingRouteCount += missingRouteIds.length;
          }
        }
      }

      return {
        deviceId: device.id,
        deviceLabel: device.label,
        surface: device.surface,
        defaultProfile: device.default_profile,
        pairedCount,
        totalEligibleHosts: eligibleHosts.length,
        missingEnvIds,
        missingRouteCount,
        cells,
      };
    });

    return {
      devices,
      hosts: eligibleHosts.map((e) => {
        const approvedRoutes = this.db
          .listEnvironmentEndpoints(e.id)
          .filter((ep) => ep.approval_status === 'approved').length;
        return {
          id: e.id,
          environmentId: e.environment_id,
          label: e.label,
          trustTier: e.trust_tier,
          transportClass: e.transport_class,
          routeCount: Math.max(1, approvedRoutes),
          status: e.status,
          online: e.online === 1,
        };
      }),
      coverageMatrix,
      sessions,
      protectedSessions: protectedList,
      pendingRevocations: this.db.listPendingActions(true),
      deviceEnvLinks: allDeviceEnvLinks,
      deviceRouteLinks: allDeviceRouteLinks,
      reconcileFrozen: this.db.getReconcileFrozen(),
      onboardDefaultPolicy: this.db.getOnboardDefaultPolicy(),
    };
  }

  // ---- Enroll-Once Unified Session Lifecycle (Phase 1A) ----

  private checkTicketFailRateLimit(peerKey: string): void {
    const canonicalKey = canonicalizePeerIp(peerKey) ?? peerKey.trim().toLowerCase();
    const bucketKey = `enroll_ticket:fail:ip:${canonicalKey}`;
    const res = this.db.checkAuthRateLimit(
      bucketKey,
      this.nowFn(),
      60_000,
      ENROLL_TICKET_FAIL_RATE_LIMIT_PER_MIN,
    );
    if (res.limited) {
      throw new CoreError(
        'UPSTREAM_ERROR',
        'rate_limit_exceeded',
        'Too many failed enrollment ticket attempts; retry later',
        429,
        undefined,
        res.retryAfterSeconds,
      );
    }
  }

  private recordTicketFailure(peerKey: string): void {
    const canonicalKey = canonicalizePeerIp(peerKey) ?? peerKey.trim().toLowerCase();
    const bucketKey = `enroll_ticket:fail:ip:${canonicalKey}`;
    this.db.recordAuthRateLimitHit(bucketKey, this.nowFn(), 60_000);
  }

  private consumeEnrollActionRateLimit(
    action: 'claim' | 'mint_host',
    sessionId: string,
    peerKey: string,
  ): void {
    const canonicalKey = canonicalizePeerIp(peerKey) ?? peerKey.trim().toLowerCase();
    const nowMs = this.nowFn();
    const ipLimit =
      action === 'claim'
        ? ENROLL_CLAIM_IP_RATE_LIMIT_PER_MIN
        : ENROLL_MINT_HOST_IP_RATE_LIMIT_PER_MIN;
    const sessionLimit =
      action === 'claim'
        ? ENROLL_CLAIM_SESSION_RATE_LIMIT_PER_MIN
        : ENROLL_MINT_HOST_SESSION_RATE_LIMIT_PER_MIN;

    const ipRes = this.db.consumeAuthRateLimit(
      `enroll_${action}:ip:${canonicalKey}`,
      nowMs,
      60_000,
      ipLimit,
    );
    if (!ipRes.allowed) {
      throw new CoreError(
        'UPSTREAM_ERROR',
        'rate_limit_exceeded',
        `Too many enrollment ${action} requests from this peer; retry later`,
        429,
        undefined,
        ipRes.retryAfterSeconds,
      );
    }

    const sessRes = this.db.consumeAuthRateLimit(
      `enroll_${action}:session:${sessionId}`,
      nowMs,
      60_000,
      sessionLimit,
    );
    if (!sessRes.allowed) {
      throw new CoreError(
        'UPSTREAM_ERROR',
        'rate_limit_exceeded',
        `Too many enrollment ${action} requests for this session; retry later`,
        429,
        undefined,
        sessRes.retryAfterSeconds,
      );
    }
  }

  private verifyOnboardSessionTicket(params: {
    sessionId: string;
    ticket: string | null | undefined;
    peerKey: string;
    callerStableId: string | null | undefined;
    action: string;
  }): { session: OnboardSessionRecord; device: DeviceRecord } {
    const { sessionId, ticket, peerKey, callerStableId, action } = params;
    this.checkTicketFailRateLimit(peerKey);

    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const session = this.db.getOnboardSessionById(sessionId);
    const trimmedTicket = typeof ticket === 'string' ? ticket.trim() : '';
    const presentedHash = trimmedTicket.length > 0 ? sha256Hex(trimmedTicket) : '';
    const hashMatched =
      session !== null &&
      presentedHash.length > 0 &&
      constantTimeHexEquals(presentedHash, session.ticket_hash);

    if (!session || !hashMatched) {
      this.recordTicketFailure(peerKey);
      if (session && session.revoked_at === null) {
        const res = this.db.incrementOnboardSessionFailedAttempts(
          session.id,
          nowIso,
          ENROLL_TICKET_LOCKOUT_ATTEMPTS,
        );
        if (res.autoRevoked) {
          this.audit.record({
            actor: callerStableId || peerKey,
            action: 'onboard.session.lockout',
            target: session.id,
            outcome: 'denied',
            detail: {
              reason: 'max_failed_attempts',
              failedAttempts: res.failedAttempts,
              peerKey,
            },
          });
        }
      }
      // Uniform 401 with zero session-ID existence oracle
      throw new CoreError(
        'UNAUTHORIZED',
        'invalid_enroll_ticket',
        'Invalid or expired enrollment ticket',
        401,
      );
    }

    if (session.revoked_at !== null) {
      throw new CoreError(
        'UNAUTHORIZED',
        'enroll_session_revoked',
        'Enrollment session has been revoked',
        401,
      );
    }

    if (Date.parse(session.expires_at) <= nowMs) {
      throw new CoreError(
        'UNAUTHORIZED',
        'enroll_session_expired',
        'Enrollment session has expired',
        401,
      );
    }

    const device = this.db.getDeviceById(session.device_id);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', 'Device not found', 404);
    }
    if (device.revoked_at !== null) {
      throw new CoreError(
        'CONFLICT',
        'device_revoked',
        'Device has been permanently revoked',
        409,
      );
    }

    if (this.db.getReconcileFrozen().deviceFanout) {
      throw new CoreError(
        'FORBIDDEN',
        'device_fanout_frozen',
        'Device onboarding is frozen by incident containment',
        403,
      );
    }

    // Atomic first-call device binding lock (runs on FIRST valid GET, /claim, OR /mint-host)
    const stableId = typeof callerStableId === 'string' ? callerStableId.trim() : '';
    if (!stableId) {
      this.audit.record({
        actor: peerKey,
        action,
        target: session.id,
        outcome: 'denied',
        detail: { reason: 'missing_caller_node_identity', peerKey },
      });
      throw new CoreError(
        'FORBIDDEN',
        'missing_caller_node_identity',
        'Verified Tailscale node identity is required to bind enrollment session',
        403,
      );
    }

    this.db.bindOnboardSessionStableId(session.id, stableId);
    const boundSession = this.db.getOnboardSessionById(session.id);
    if (!boundSession || boundSession.bound_stable_id !== stableId) {
      this.audit.record({
        actor: stableId,
        action: 'onboard.session.bind_mismatch',
        target: session.id,
        outcome: 'denied',
        detail: {
          reason: 'session_bound_to_other_node',
          callerStableId: stableId,
          peerKey,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'session_bound_to_other_node',
        'Enrollment session is already bound to another Tailscale node',
        403,
      );
    }

    return { session: boundSession, device };
  }

  private assertOwnerOnlyActor(actor: Actor, action: string): void {
    if (actor.kind === 'agent-token') {
      this.audit.record({
        actor: actor.id,
        action,
        outcome: 'denied',
        detail: { reason: 'owner_auth_required', actorKind: actor.kind },
      });
      throw new CoreError(
        'FORBIDDEN',
        'owner_auth_required',
        `Operation "${action}" requires owner passkey or local-admin authentication`,
        403,
      );
    }
  }

  private async getSessionPollSnapshots(
    sessionId: string,
    envs: EnvironmentRecord[],
    forceFresh = false,
  ): Promise<Map<string, AuthAccessSnapshot>> {
    const nowMs = this.nowFn();
    const cached = this.sessionPollCache.get(sessionId);
    if (!forceFresh && cached && nowMs - cached.fetchedAtMs < ENROLL_SESSION_POLL_CACHE_MS) {
      return cached.snapshots;
    }
    const snapshots = await this.fetchLiveSnapshots(envs);
    this.sessionPollCache.set(sessionId, { fetchedAtMs: nowMs, snapshots });
    return snapshots;
  }

  private syncSessionHostLiveStates(
    session: OnboardSessionRecord,
    device: DeviceRecord,
    sessionEnvs: EnvironmentRecord[],
    snapshots: Map<string, AuthAccessSnapshot>,
  ): void {
    const nowIso = new Date(this.nowFn()).toISOString();
    const issuedActive = this.db.listIssuedSessions({ deviceId: device.id, onlyActive: true });
    const issuedByEnvSid = new Map(issuedActive.map((r) => [`${r.env_id}:${r.session_id}`, r]));
    const issuedByEnv = new Map<string, Set<string>>();
    for (const row of issuedActive) {
      const set = issuedByEnv.get(row.env_id) ?? new Set<string>();
      set.add(row.session_id);
      issuedByEnv.set(row.env_id, set);
    }

    for (const env of sessionEnvs) {
      const snap = snapshots.get(env.id);
      const approvedEndpoints = orderApprovedEndpointsForHuman(
        this.db.listEnvironmentEndpoints(env.id),
      );
      const approvedEpById = new Map(approvedEndpoints.map((ep) => [ep.id, ep]));
      const existingRouteLinks = this.db.listDeviceRouteLinks({
        deviceId: device.id,
        envId: env.id,
      });
      const routeLinkByEpId = new Map(existingRouteLinks.map((rl) => [rl.endpoint_id, rl]));
      const routeLinkBySid = new Map<string, DeviceRouteLinkRecord>();
      for (const rl of existingRouteLinks) {
        if (rl.session_id) routeLinkBySid.set(rl.session_id, rl);
      }

      const liveSessions: Array<{
        sid: string;
        clientLabel: string | null;
        issuedAt: string | null;
        lastConnectedAt: string | null;
        observedAt: string;
      }> = [];

      if (snap) {
        const trackedSet = issuedByEnv.get(env.id) ?? new Set<string>();
        for (const raw of snap.clientSessions) {
          const sid = typeof raw['sessionId'] === 'string' ? raw['sessionId'] : null;
          if (!sid || sid === env.dpop_session_id || raw['current'] === true) continue;
          const client =
            raw['client'] && typeof raw['client'] === 'object'
              ? (raw['client'] as Record<string, unknown>)
              : null;
          const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;
          const suffix = extractDeviceIdFromLabel(clientLabel);
          if (trackedSet.has(sid) || suffix === device.id) {
            const issuedAt = typeof raw['issuedAt'] === 'string' ? raw['issuedAt'] : null;
            const lastConnectedAt =
              typeof raw['lastConnectedAt'] === 'string' ? raw['lastConnectedAt'] : null;
            const observedAt = latestIso(lastConnectedAt, issuedAt) ?? nowIso;
            liveSessions.push({ sid, clientLabel, issuedAt, lastConnectedAt, observedAt });
          }
        }

        const activeHostPairingIds = new Set<string>();
        for (const pl of snap.pairingLinks) {
          if (typeof pl['id'] === 'string') activeHostPairingIds.add(pl['id']);
        }

        // Track already-attributed endpoints in this live snapshot pass
        const attributedEndpoints = new Set<string>();
        const unattributedSessions: typeof liveSessions = [];

        // Pass 1: Direct attribution via issued_sessions.endpoint_id, device_route_links.session_id, or route-tagged clientLabel
        for (const s of liveSessions) {
          const issuedRow = issuedByEnvSid.get(`${env.id}:${s.sid}`) ?? null;
          let matchedEpId: string | null = null;
          if (issuedRow?.endpoint_id && approvedEpById.has(issuedRow.endpoint_id)) {
            matchedEpId = issuedRow.endpoint_id;
          } else {
            const bySid = routeLinkBySid.get(s.sid);
            if (bySid && approvedEpById.has(bySid.endpoint_id)) {
              matchedEpId = bySid.endpoint_id;
            } else {
              const byLabel = matchEndpointFromClientLabel(s.clientLabel, approvedEndpoints);
              if (byLabel) matchedEpId = byLabel.id;
            }
          }

          if (matchedEpId) {
            const existingRl = routeLinkByEpId.get(matchedEpId);
            // Security: never resurrect an explicitly REVOKED/REMOVED route link!
            if (existingRl?.state !== 'REVOKED' && existingRl?.state !== 'REMOVED') {
              attributedEndpoints.add(matchedEpId);
              this.db.upsertIssuedSession({
                envId: env.id,
                sessionId: s.sid,
                kind: 'human',
                deviceId: device.id,
                endpointId: matchedEpId,
              });
              this.db.upsertDeviceRouteLink({
                deviceId: device.id,
                envId: env.id,
                endpointId: matchedEpId,
                state: 'LINKED',
                sessionId: s.sid,
                linkedAt: existingRl?.linked_at ?? s.issuedAt ?? nowIso,
                lastSeenAt: s.observedAt,
                updatedAt: nowIso,
              });
            }
          } else {
            unattributedSessions.push(s);
          }
        }

        // Pass 2: Correlate newly observed unattributed sessions against redeemed route pairing links
        if (unattributedSessions.length > 0) {
          const sessionRouteRows = this.db
            .listOnboardSessionRoutes(session.id, env.id)
            .filter(
              (r) =>
                r.last_pairing_link_id !== null &&
                !activeHostPairingIds.has(r.last_pairing_link_id) &&
                approvedEpById.has(r.endpoint_id),
            )
            .sort((a, b) => (b.last_minted_at ?? '').localeCompare(a.last_minted_at ?? ''));

          const mintedLinkRows = this.db
            .listMintedPairingLinks({ envId: env.id, deviceId: device.id, onlyActive: true })
            .filter(
              (m) =>
                m.endpoint_id !== null &&
                !activeHostPairingIds.has(m.pairing_link_id) &&
                approvedEpById.has(m.endpoint_id),
            );

          const candidateEpOrder: string[] = [];
          for (const sr of sessionRouteRows) {
            if (!candidateEpOrder.includes(sr.endpoint_id)) candidateEpOrder.push(sr.endpoint_id);
          }
          for (const mr of mintedLinkRows) {
            if (mr.endpoint_id && !candidateEpOrder.includes(mr.endpoint_id)) {
              candidateEpOrder.push(mr.endpoint_id);
            }
          }

          for (const s of unattributedSessions) {
            let matchedEpId: string | null = null;
            for (const candEpId of candidateEpOrder) {
              if (attributedEndpoints.has(candEpId)) continue;
              const existingRl = routeLinkByEpId.get(candEpId);
              if (existingRl?.state === 'REVOKED' || existingRl?.state === 'REMOVED') continue;
              matchedEpId = candEpId;
              break;
            }
            // Pass 3: Single-route host fallback (unambiguous!)
            if (!matchedEpId && approvedEndpoints.length === 1) {
              const soleEp = approvedEndpoints[0]!;
              const existingRl = routeLinkByEpId.get(soleEp.id);
              if (existingRl?.state !== 'REVOKED' && existingRl?.state !== 'REMOVED') {
                matchedEpId = soleEp.id;
              }
            }

            this.db.upsertIssuedSession({
              envId: env.id,
              sessionId: s.sid,
              kind: 'human',
              deviceId: device.id,
              endpointId: matchedEpId,
            });
            if (matchedEpId) {
              attributedEndpoints.add(matchedEpId);
              const existingRl = routeLinkByEpId.get(matchedEpId);
              this.db.upsertDeviceRouteLink({
                deviceId: device.id,
                envId: env.id,
                endpointId: matchedEpId,
                state: 'LINKED',
                sessionId: s.sid,
                linkedAt: existingRl?.linked_at ?? s.issuedAt ?? nowIso,
                lastSeenAt: s.observedAt,
                updatedAt: nowIso,
              });
            }
          }
        }

        // Reconcile vanished live sessions: if a LINKED route's tracked session disappeared from the host,
        // return it to PENDING_SYNC so the user can re-pair (never touch REVOKED/REMOVED).
        const liveSidSet = new Set(liveSessions.map((s) => s.sid));
        let vanishedTrackedSession = false;
        for (const rl of existingRouteLinks) {
          if (rl.state !== 'LINKED') continue;
          if (attributedEndpoints.has(rl.endpoint_id)) continue;
          if (rl.session_id && !liveSidSet.has(rl.session_id)) {
            vanishedTrackedSession = true;
            this.db.upsertDeviceRouteLink({
              deviceId: device.id,
              envId: env.id,
              endpointId: rl.endpoint_id,
              state: 'PENDING_SYNC',
              sessionId: null,
              updatedAt: nowIso,
            });
          }
        }
        const envIssuedSet = issuedByEnv.get(env.id);
        if (!vanishedTrackedSession && envIssuedSet && envIssuedSet.size > 0 && liveSessions.length === 0) {
          vanishedTrackedSession = true;
        }
        if (vanishedTrackedSession && liveSessions.length === 0) {
          const curLink = this.db.getDeviceEnvLink(device.id, env.id);
          if (curLink?.state === 'LINKED') {
            this.db.upsertDeviceEnvLink({
              deviceId: device.id,
              envId: env.id,
              desiredProfile: curLink.desired_profile,
              linkedProfile: null,
              state: env.online === 1 ? 'PENDING_SYNC' : 'OFFLINE_WAIT',
              approvalStatus: curLink.approval_status,
              updatedAt: nowIso,
            });
          }
        }
      }

      const existingLink = this.db.getDeviceEnvLink(device.id, env.id);
      const liveMatched = liveSessions.length > 0;
      const linkForbiddenForResurrection =
        existingLink !== null &&
        (existingLink.state === 'REVOKED' ||
          existingLink.state === 'DENIED' ||
          existingLink.state === 'REMOVED');

      if (liveMatched && !linkForbiddenForResurrection) {
        this.db.upsertDeviceEnvLink({
          deviceId: device.id,
          envId: env.id,
          desiredProfile:
            existingLink && existingLink.desired_profile !== 'none'
              ? existingLink.desired_profile
              : session.scope_profile,
          linkedProfile: session.scope_profile,
          state: 'LINKED',
          approvalStatus: 'approved',
          lastSyncedAt: nowIso,
          updatedAt: nowIso,
        });
      } else if (
        existingLink &&
        existingLink.approval_status === 'approved' &&
        (existingLink.state === 'PENDING_SYNC' || existingLink.state === 'OFFLINE_WAIT')
      ) {
        const nextState: DeviceEnvLinkState = env.online === 1 ? 'PENDING_SYNC' : 'OFFLINE_WAIT';
        if (nextState !== existingLink.state) {
          this.db.upsertDeviceEnvLink({
            deviceId: device.id,
            envId: env.id,
            desiredProfile: existingLink.desired_profile,
            state: nextState,
            approvalStatus: 'approved',
            updatedAt: nowIso,
          });
        }
      }
    }
  }

  private buildHostProbe(params: {
    session: OnboardSessionRecord;
    device: DeviceRecord;
    env: EnvironmentRecord;
    approvedEndpoints: readonly EnvironmentEndpointRecord[];
    routeStatuses: readonly OnboardSessionRouteSummary[];
    snap: AuthAccessSnapshot | undefined;
    callerStableId: string | null;
  }): HostProbeDto {
    const { session, device, env, approvedEndpoints, routeStatuses, snap, callerStableId } = params;
    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const epById = new Map(approvedEndpoints.map((ep) => [ep.id, ep]));
    const evidence: HostProbeEvidenceItem[] = [];

    const issuedForDevice = this.db.listIssuedSessions({
      envId: env.id,
      deviceId: device.id,
      onlyActive: true,
    });
    const issuedBySid = new Map(issuedForDevice.map((r) => [r.session_id, r]));
    const routeLinks = this.db.listDeviceRouteLinks({ deviceId: device.id, envId: env.id });
    const routeLinkBySid = new Map<string, DeviceRouteLinkRecord>();
    for (const rl of routeLinks) {
      if (rl.session_id) routeLinkBySid.set(rl.session_id, rl);
    }

    const isTimestampStale = (iso: string | null, connected: boolean | null): boolean => {
      if (connected === true) return false;
      if (!iso) return true;
      const ms = Date.parse(iso);
      if (Number.isNaN(ms)) return true;
      return nowMs - ms > PROBE_STALE_THRESHOLD_MS;
    };

    let thisDeviceLiveCount = 0;
    let thisDeviceFreshLiveCount = 0;
    let latestSeenAt: string | null = null;

    // 1. Live host snapshot signals for THIS device
    const seenSessionIds = new Set<string>();
    if (snap) {
      for (const raw of snap.clientSessions) {
        const sid = typeof raw['sessionId'] === 'string' ? raw['sessionId'] : null;
        if (!sid || sid === env.dpop_session_id || raw['current'] === true) continue;
        const client =
          raw['client'] && typeof raw['client'] === 'object'
            ? (raw['client'] as Record<string, unknown>)
            : null;
        const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;
        const deviceType = typeof client?.['deviceType'] === 'string' ? client['deviceType'] : null;
        const connected = typeof raw['connected'] === 'boolean' ? raw['connected'] : null;
        const issuedAt = typeof raw['issuedAt'] === 'string' ? raw['issuedAt'] : null;
        const lastConnectedAt =
          typeof raw['lastConnectedAt'] === 'string' ? raw['lastConnectedAt'] : null;

        const issuedRow = issuedBySid.get(sid) ?? null;
        const suffix = extractDeviceIdFromLabel(clientLabel);
        if (issuedRow !== null || suffix === device.id) {
          seenSessionIds.add(sid);
          thisDeviceLiveCount += 1;
          const hostObservedAt = latestIso(lastConnectedAt, issuedAt);
          const effectiveObservedAt = hostObservedAt ?? issuedRow?.created_at ?? null;
          const stale = isTimestampStale(effectiveObservedAt, connected);
          if (!stale) thisDeviceFreshLiveCount += 1;
          latestSeenAt = latestIso(latestSeenAt, effectiveObservedAt);

          const matchedEpId =
            issuedRow?.endpoint_id ??
            routeLinkBySid.get(sid)?.endpoint_id ??
            matchEndpointFromClientLabel(clientLabel, approvedEndpoints)?.id ??
            (approvedEndpoints.length === 1 ? approvedEndpoints[0]!.id : null);
          const matchedEp = matchedEpId ? epById.get(matchedEpId) ?? null : null;
          const routeDesc = matchedEp
            ? matchedEp.label
              ? `${matchedEp.label} (${matchedEp.transport_class})`
              : matchedEp.transport_class
            : 'route unknown';

          evidence.push({
            source: 'live_session',
            confidence: 'verified',
            stale,
            sessionId: sid,
            clientLabel,
            deviceType,
            connected,
            endpointId: matchedEp?.id ?? null,
            routeLabel: matchedEp ? matchedEp.label ?? matchedEp.transport_class : null,
            transportClass: matchedEp?.transport_class ?? null,
            observedAt: effectiveObservedAt,
            summary: stale
              ? `Live session on host (${routeDesc}) has stale last-seen timestamp`
              : connected === true
                ? `Live connected session on host (${routeDesc})`
                : `Active session verified on host (${routeDesc})`,
          });
        }
      }
    } else {
      // Host offline/unreachable: surface cached DB evidence honestly as STALE / INFERRED
      const envLink = this.db.getDeviceEnvLink(device.id, env.id);
      if (envLink?.state === 'LINKED' || issuedForDevice.length > 0) {
        for (const rl of routeLinks) {
          if (rl.state !== 'LINKED') continue;
          const ep = epById.get(rl.endpoint_id) ?? null;
          const obs = latestIso(rl.last_seen_at, rl.linked_at);
          latestSeenAt = latestIso(latestSeenAt, obs);
          evidence.push({
            source: 'cached_db',
            confidence: 'inferred',
            stale: true,
            sessionId: rl.session_id,
            clientLabel: device.label,
            deviceType: device.surface,
            connected: null,
            endpointId: rl.endpoint_id,
            routeLabel: ep ? ep.label ?? ep.transport_class : null,
            transportClass: ep?.transport_class ?? null,
            observedAt: obs,
            summary: `Cached hub record for ${ep ? ep.label ?? ep.transport_class : rl.endpoint_id} (host offline — cannot verify live)`,
          });
        }
        if (evidence.length === 0) {
          const obs = latestIso(envLink?.last_synced_at, issuedForDevice[0]?.created_at ?? null);
          latestSeenAt = latestIso(latestSeenAt, obs);
          evidence.push({
            source: 'cached_db',
            confidence: 'inferred',
            stale: true,
            sessionId: issuedForDevice[0]?.session_id ?? null,
            clientLabel: device.label,
            deviceType: device.surface,
            connected: null,
            endpointId: null,
            routeLabel: null,
            transportClass: null,
            observedAt: obs,
            summary: 'Cached hub pairing record (host offline — cannot verify live)',
          });
        }
      }
    }

    // 2. Same Tailscale node (bound_stable_id) prior devices
    const effectiveStableId = session.bound_stable_id ?? callerStableId;
    const sameNodeDeviceIds = new Set<string>();
    if (effectiveStableId) {
      for (const priorSess of this.db.listOnboardSessionsByBoundStableId(effectiveStableId)) {
        if (priorSess.device_id !== device.id) {
          sameNodeDeviceIds.add(priorSess.device_id);
        }
      }
    }
    let hasSameNodeEvidence = false;
    if (sameNodeDeviceIds.size > 0) {
      for (const otherDevId of sameNodeDeviceIds) {
        const otherDev = this.db.getDeviceById(otherDevId);
        if (!otherDev || otherDev.revoked_at !== null) continue;
        const otherIssued = this.db.listIssuedSessions({
          envId: env.id,
          deviceId: otherDevId,
          onlyActive: true,
        });
        const otherIssuedBySid = new Map(otherIssued.map((r) => [r.session_id, r]));

        if (snap) {
          for (const raw of snap.clientSessions) {
            const sid = typeof raw['sessionId'] === 'string' ? raw['sessionId'] : null;
            if (!sid || sid === env.dpop_session_id || seenSessionIds.has(sid)) continue;
            const client =
              raw['client'] && typeof raw['client'] === 'object'
                ? (raw['client'] as Record<string, unknown>)
                : null;
            const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;
            const deviceType =
              typeof client?.['deviceType'] === 'string' ? client['deviceType'] : null;
            const connected = typeof raw['connected'] === 'boolean' ? raw['connected'] : null;
            const suffix = extractDeviceIdFromLabel(clientLabel);
            if (otherIssuedBySid.has(sid) || suffix === otherDevId) {
              seenSessionIds.add(sid);
              hasSameNodeEvidence = true;
              const obs = latestIso(
                typeof raw['lastConnectedAt'] === 'string' ? raw['lastConnectedAt'] : null,
                typeof raw['issuedAt'] === 'string' ? raw['issuedAt'] : otherIssuedBySid.get(sid)?.created_at ?? null,
              );
              const stale = isTimestampStale(obs, connected);
              latestSeenAt = latestIso(latestSeenAt, obs);
              const epId = otherIssuedBySid.get(sid)?.endpoint_id ?? null;
              const ep = epId ? epById.get(epId) ?? null : null;
              evidence.push({
                source: 'same_tailscale_node',
                confidence: 'inferred',
                stale,
                sessionId: sid,
                clientLabel: clientLabel ?? otherDev.label,
                deviceType: deviceType ?? otherDev.surface,
                connected,
                endpointId: ep?.id ?? null,
                routeLabel: ep ? ep.label ?? ep.transport_class : null,
                transportClass: ep?.transport_class ?? null,
                observedAt: obs,
                summary: `Same Tailscale node previously paired as "${otherDev.label}"`,
              });
            }
          }
        }
      }
    }

    // 3. Unattributed surface-matching human sessions on host (honestly marked UNVERIFIED)
    let hasUnattributedEvidence = false;
    if (snap && thisDeviceLiveCount === 0 && !hasSameNodeEvidence) {
      const knownDevicesById = new Map(this.db.listDevices().map((d) => [d.id, d]));
      const allActiveIssued = this.db.listIssuedSessions({ envId: env.id, onlyActive: true });
      const issuedBySidAll = new Map(allActiveIssued.map((r) => [r.session_id, r]));
      for (const raw of snap.clientSessions) {
        const sid = typeof raw['sessionId'] === 'string' ? raw['sessionId'] : null;
        if (!sid || sid === env.dpop_session_id || raw['current'] === true || seenSessionIds.has(sid)) {
          continue;
        }
        const subject = typeof raw['subject'] === 'string' ? raw['subject'] : null;
        const issuedAny = issuedBySidAll.get(sid) ?? null;
        if (subject === 'mcp-client' || issuedAny?.kind === 'peer-link') continue;
        const client =
          raw['client'] && typeof raw['client'] === 'object'
            ? (raw['client'] as Record<string, unknown>)
            : null;
        const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;
        const deviceType = typeof client?.['deviceType'] === 'string' ? client['deviceType'] : null;
        const suffix = extractDeviceIdFromLabel(clientLabel);
        // Skip sessions already attributed to another registered hub device on a different node
        if (issuedAny?.device_id && knownDevicesById.has(issuedAny.device_id)) continue;
        if (suffix && knownDevicesById.has(suffix)) continue;
        if (!doesDeviceTypeMatchSurface(deviceType, session.surface)) continue;

        const connected = typeof raw['connected'] === 'boolean' ? raw['connected'] : null;
        const obs = latestIso(
          typeof raw['lastConnectedAt'] === 'string' ? raw['lastConnectedAt'] : null,
          typeof raw['issuedAt'] === 'string' ? raw['issuedAt'] : null,
        );
        const stale = isTimestampStale(obs, connected);
        hasUnattributedEvidence = true;
        latestSeenAt = latestIso(latestSeenAt, obs);
        evidence.push({
          source: 'unattributed_host_session',
          confidence: 'unverified',
          stale,
          sessionId: sid,
          clientLabel,
          deviceType,
          connected,
          endpointId: null,
          routeLabel: null,
          transportClass: null,
          observedAt: obs,
          summary: `Unattributed ${deviceType || session.surface} session observed on host (${clientLabel || sid}) — cannot verify if it is this device`,
        });
      }
    }

    const pairedRouteCount = routeStatuses.filter((r) => r.paired).length;
    const unpairedRouteCount = routeStatuses.filter(
      (r) => !r.paired && r.routeState !== 'REVOKED' && r.routeState !== 'REMOVED',
    ).length;
    const totalRouteCount = routeStatuses.length;

    let status: HostProbeStatus;
    let recommendedExperience: HostGuidanceMode;
    let overallStale = false;

    if (thisDeviceFreshLiveCount > 0) {
      status = 'paired_live';
      recommendedExperience = unpairedRouteCount > 0 ? 'add_route' : 'paired_all_routes';
      overallStale = false;
    } else if (thisDeviceLiveCount > 0 || evidence.some((e) => e.source === 'cached_db')) {
      status = 'paired_stale';
      recommendedExperience = 'verify_then_choose';
      overallStale = true;
    } else if (hasSameNodeEvidence) {
      status = 'possible_same_node';
      recommendedExperience = 'verify_then_choose';
      overallStale = evidence.every((e) => e.stale);
    } else if (hasUnattributedEvidence) {
      status = 'possible_unattributed';
      recommendedExperience = 'verify_then_choose';
      overallStale = evidence.every((e) => e.stale);
    } else if (snap !== undefined) {
      status = 'not_paired';
      recommendedExperience = 'new_environment';
      overallStale = false;
    } else {
      status = 'unverifiable';
      recommendedExperience = 'new_environment';
      overallStale = true;
    }

    return {
      status,
      recommendedExperience,
      appStateVerifiable: false,
      snapshotFresh: snap !== undefined,
      snapshotCheckedAt: nowIso,
      freshnessWindowSeconds: Math.floor(PROBE_STALE_THRESHOLD_MS / 1000),
      lastSeenAt: latestSeenAt,
      stale: overallStale,
      activeSessionCount: thisDeviceLiveCount,
      pairedRouteCount,
      unpairedRouteCount,
      totalRouteCount,
      evidence,
    };
  }

  private buildSessionHostStatuses(
    session: OnboardSessionRecord,
    device: DeviceRecord,
    snapshots?: Map<string, AuthAccessSnapshot>,
    callerStableId: string | null = null,
  ): {
    hosts: OnboardSessionHostStatusDto[];
    sessionEnvs: EnvironmentRecord[];
    allPaired: boolean;
    allRoutesPaired: boolean;
  } {
    const nowMs = this.nowFn();
    const hostRows = this.db.listOnboardSessionHosts(session.id);
    const hosts: OnboardSessionHostStatusDto[] = [];
    const sessionEnvs: EnvironmentRecord[] = [];

    for (const hostRow of hostRows) {
      const env = this.db.getEnvironmentById(hostRow.env_id);
      if (!env) continue;
      sessionEnvs.push(env);
      const link = this.db.getDeviceEnvLink(device.id, env.id);
      const orderedEndpoints = orderApprovedEndpointsForHuman(
        this.db.listEnvironmentEndpoints(env.id),
      );
      const linkState: DeviceEnvLinkState =
        link?.state ?? (env.online === 1 ? 'PENDING_SYNC' : 'OFFLINE_WAIT');

      const routeLinkByEpId = new Map(
        this.db
          .listDeviceRouteLinks({ deviceId: device.id, envId: env.id })
          .map((rl) => [rl.endpoint_id, rl]),
      );
      const sessionRouteByEpId = new Map(
        this.db
          .listOnboardSessionRoutes(session.id, env.id)
          .map((sr) => [sr.endpoint_id, sr]),
      );
      const snap = snapshots?.get(env.id);
      const liveConnectedBySid = new Map<string, { connected: boolean | null; lastSeenAt: string | null }>();
      if (snap) {
        for (const raw of snap.clientSessions) {
          const sid = typeof raw['sessionId'] === 'string' ? raw['sessionId'] : null;
          if (!sid) continue;
          const connected = typeof raw['connected'] === 'boolean' ? raw['connected'] : null;
          const lastSeenAt = latestIso(
            typeof raw['lastConnectedAt'] === 'string' ? raw['lastConnectedAt'] : null,
            typeof raw['issuedAt'] === 'string' ? raw['issuedAt'] : null,
          );
          liveConnectedBySid.set(sid, { connected, lastSeenAt });
        }
      }

      const routes: OnboardSessionRouteSummary[] = orderedEndpoints.map((ep) => {
        const rl = routeLinkByEpId.get(ep.id) ?? null;
        const sr = sessionRouteByEpId.get(ep.id) ?? null;
        const routeState: OnboardRouteLinkState = rl?.state ?? 'UNPAIRED';
        const paired = routeState === 'LINKED';
        const liveMeta = rl?.session_id ? liveConnectedBySid.get(rl.session_id) ?? null : null;
        const lastSeenAt = latestIso(liveMeta?.lastSeenAt, latestIso(rl?.last_seen_at, rl?.linked_at));
        const stale =
          paired &&
          (snap === undefined
            ? true
            : liveMeta?.connected === true
              ? false
              : lastSeenAt
                ? nowMs - Date.parse(lastSeenAt) > PROBE_STALE_THRESHOLD_MS
                : true);

        return {
          endpointId: ep.id,
          label: ep.label ?? null,
          url: ep.url,
          transportClass: ep.transport_class,
          purpose: ep.purpose,
          priority: ep.priority,
          lastProbeStatus: ep.last_probe_status ?? null,
          lastProbeLatencyMs: ep.last_probe_latency_ms ?? null,
          routeState,
          paired,
          sessionId: paired ? rl?.session_id ?? null : null,
          linkedAt: rl?.linked_at ?? null,
          lastSeenAt,
          stale,
          revokedAt: rl?.revoked_at ?? null,
          attempts: sr?.attempts ?? 0,
          maxAttempts: MAX_ROUTE_MINT_ATTEMPTS,
        };
      });

      const probe = this.buildHostProbe({
        session,
        device,
        env,
        approvedEndpoints: orderedEndpoints,
        routeStatuses: routes,
        snap,
        callerStableId,
      });

      hosts.push({
        envId: env.id,
        label: env.label,
        trustTier: env.trust_tier,
        status: env.status,
        linkState,
        desiredProfile: link?.desired_profile ?? session.scope_profile,
        linkedProfile: link?.linked_profile ?? null,
        attempts: hostRow.attempts,
        maxAttempts: MAX_HOST_MINT_ATTEMPTS,
        online: env.online === 1,
        pairedRouteCount: probe.pairedRouteCount,
        unpairedRouteCount: probe.unpairedRouteCount,
        totalRouteCount: probe.totalRouteCount,
        probe,
        routes,
      });
    }

    const allPaired = hosts.length > 0 && hosts.every((h) => h.linkState === 'LINKED');
    const allRoutesPaired =
      hosts.length > 0 &&
      hosts.every(
        (h) =>
          h.linkState === 'LINKED' &&
          h.routes.length > 0 &&
          h.routes.every((r) => r.paired || r.routeState === 'REVOKED' || r.routeState === 'REMOVED'),
      );
    return { hosts, sessionEnvs, allPaired, allRoutesPaired };
  }

  public planCreateOnboardSession(actor: Actor, body: Record<string, unknown>) {
    this.assertOwnerOnlyActor(actor, 'onboard.session.create');

    if (this.db.getReconcileFrozen().deviceFanout) {
      throw new CoreError(
        'FORBIDDEN',
        'device_fanout_frozen',
        'Device onboarding is frozen by incident containment; unfreeze via mesh.unfreeze first',
        403,
      );
    }

    const existingDeviceId =
      typeof body['deviceId'] === 'string' ? body['deviceId'].trim().toLowerCase() : '';
    const rawLabel =
      typeof body['label'] === 'string' && body['label'].trim()
        ? body['label'].trim()
        : typeof body['deviceName'] === 'string'
          ? body['deviceName'].trim()
          : '';

    let existingDevice: DeviceRecord | null = null;
    if (existingDeviceId) {
      existingDevice = this.db.getDeviceById(existingDeviceId);
      if (!existingDevice) {
        throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${existingDeviceId}" not found`, 404);
      }
      if (existingDevice.revoked_at !== null) {
        throw new CoreError(
          'CONFLICT',
          'device_revoked',
          `Device "${existingDevice.id}" has been permanently revoked`,
          409,
        );
      }
    } else if (!rawLabel || rawLabel.length > 60) {
      throw new CoreError(
        'VALIDATION',
        'invalid_device_name',
        'label (or deviceId) must be a non-empty string (<= 60 chars)',
        400,
      );
    }

    const loadedPolicy = this.db.loadActiveCompiledPolicy();
    if (!loadedPolicy.ok) {
      throw new CoreError(
        'CONFLICT',
        'policy_corrupted',
        `Active meshing policy failed to compile (fail-closed): ${loadedPolicy.error}`,
        409,
      );
    }
    const policy = extractLegacyOnboardPolicy(loadedPolicy.policy);
    const policyDevCfg = existingDevice
      ? loadedPolicy.policy.devices[existingDevice.id.toLowerCase()]
      : undefined;
    const surface: DeviceSurface =
      body['surface'] !== undefined || body['deviceClass'] !== undefined
        ? normalizeDeviceSurface(body['surface'] ?? body['deviceClass'])
        : existingDevice?.surface ?? 'mobile';
    const surfacePolicy = policy.surfaces[surface];

    // P1-4: Read policy.devices[id].* ahead of stale devices.* columns when caller omits overrides!
    const hasExplicitScopeProfile =
      typeof body['scopeProfile'] === 'string' && body['scopeProfile'].trim().length > 0;
    const scopeProfileRaw = hasExplicitScopeProfile
      ? String(body['scopeProfile']).trim()
      : policyDevCfg?.scopeProfile ?? existingDevice?.default_profile ?? surfacePolicy.scopeProfile;
    if (!VALID_PROFILES.has(scopeProfileRaw as ScopeProfile)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_scope_profile',
        'scopeProfile must be one of: read-only, operate, full',
        400,
      );
    }
    const scopeProfile = scopeProfileRaw as ScopeProfile;

    const explicitEnvIds = Array.isArray(body['environmentIds'])
      ? body['environmentIds'].filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
      : null;

    const presetRaw =
      typeof body['policyPreset'] === 'string' && body['policyPreset'].trim()
        ? body['policyPreset'].trim()
        : policyDevCfg?.preset ??
          existingDevice?.policy_preset ??
          (explicitEnvIds && explicitEnvIds.length > 0 ? 'manual' : surfacePolicy.preset);
    if (!VALID_POLICY_PRESETS.has(presetRaw as DevicePolicyPreset)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_policy_preset',
        `policyPreset must be one of: ${DEVICE_POLICY_PRESETS.join(', ')}`,
        400,
      );
    }
    const policyPreset = presetRaw as DevicePolicyPreset;

    const fanoutRaw =
      typeof body['fanoutMode'] === 'string' && body['fanoutMode'].trim()
        ? body['fanoutMode'].trim()
        : policyDevCfg?.fanoutMode ??
          existingDevice?.fanout_mode ??
          (policyPreset === 'manual' ? 'manual' : policy.fanoutMode);
    if (!VALID_FANOUT_MODES.has(fanoutRaw as FanoutMode)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_fanout_mode',
        'fanoutMode must be one of: continuous, snapshot, manual',
        400,
      );
    }
    const fanoutMode = fanoutRaw as FanoutMode;

    const modeRaw =
      typeof body['mode'] === 'string' && body['mode'].trim() ? body['mode'].trim() : 'jit';
    if (!VALID_SESSION_MODES.has(modeRaw as OnboardSessionMode)) {
      throw new CoreError('VALIDATION', 'invalid_session_mode', 'mode must be "jit" or "bundle"', 400);
    }
    const mode = modeRaw as OnboardSessionMode;

    let ttlSeconds = DEFAULT_ENROLL_SESSION_TTL_SECONDS;
    if (body['ttlSeconds'] !== undefined) {
      if (
        typeof body['ttlSeconds'] !== 'number' ||
        !Number.isFinite(body['ttlSeconds']) ||
        body['ttlSeconds'] < MIN_ENROLL_SESSION_TTL_SECONDS ||
        body['ttlSeconds'] > MAX_ENROLL_SESSION_TTL_SECONDS
      ) {
        throw new CoreError(
          'VALIDATION',
          'invalid_ttl_seconds',
          `ttlSeconds must be between ${MIN_ENROLL_SESSION_TTL_SECONDS} and ${MAX_ENROLL_SESSION_TTL_SECONDS}`,
          400,
        );
      }
      ttlSeconds = Math.floor(body['ttlSeconds']);
    }

    const allEnvs = this.db.listEnvironments();
    const virtualDevice: DeviceRecord = existingDevice
      ? {
          ...existingDevice,
          surface,
          default_profile: scopeProfile,
          policy_preset: policyPreset,
          fanout_mode: fanoutMode,
        }
      : {
          id: 'preview',
          label: rawLabel,
          surface,
          default_profile: scopeProfile,
          policy_preset: policyPreset,
          fanout_mode: fanoutMode,
          enrolled_by_kind: 'owner',
          revoked_at: null,
          created_at: new Date(this.nowFn()).toISOString(),
        };

    const overrideDenied = body['overrideDenied'] === true;
    const overrideRevokedRoutes = body['overrideRevokedRoutes'] === true;
    const rawDecisions = resolveDeviceFanoutTargets(this.db, {
      device: virtualDevice,
      explicitEnvIds,
      ...(hasExplicitScopeProfile ? { scopeProfileOverride: scopeProfile } : {}),
      compiledPolicyOverride: loadedPolicy.policy,
      envs: allEnvs,
    });
    const decisions = rawDecisions.map((d) => {
      if (d.desiredProfile === 'none' || !existingDevice) return d;
      const existingLink = this.db.getDeviceEnvLink(existingDevice.id, d.envId);
      if (existingLink?.state === 'DENIED' && !overrideDenied) {
        return {
          ...d,
          desiredProfile: 'none' as const,
          requiresApproval: false,
          skippedReason: 'link_denied',
          explain: 'Device link is DENIED; pass overrideDenied: true to override',
        };
      }
      if (existingLink?.state === 'PENDING_APPROVAL') {
        return {
          ...d,
          requiresApproval: true,
          explain: `${d.explain}; existing link remains PENDING_APPROVAL`,
        };
      }
      return d;
    });
    const blastRadiusSummary = buildBlastRadiusDisclosure(
      decisions,
      allEnvs,
      scopeProfile,
      fanoutMode,
      policyPreset,
    );

    if (blastRadiusSummary.matchedHostCount === 0) {
      throw new CoreError(
        'VALIDATION',
        'no_target_environments',
        'No eligible target environments matched for this enrollment session',
        400,
      );
    }

    return {
      existingDevice,
      rawLabel,
      surface,
      scopeProfile,
      policyPreset,
      fanoutMode,
      mode,
      ttlSeconds,
      explicitEnvIds,
      overrideDenied,
      overrideRevokedRoutes,
      allEnvs,
      decisions,
      blastRadiusSummary,
    };
  }

  public async handleCreateOnboardSession(actor: Actor, body: Record<string, unknown>) {
    const plan = this.planCreateOnboardSession(actor, body);
    const {
      existingDevice,
      rawLabel,
      surface,
      scopeProfile,
      policyPreset,
      fanoutMode,
      mode,
      ttlSeconds,
      overrideDenied,
      overrideRevokedRoutes,
      allEnvs,
      decisions,
      blastRadiusSummary,
    } = plan;

    const executeCreate = async () => {
      if (this.db.getReconcileFrozen().deviceFanout) {
        throw new CoreError(
          'FORBIDDEN',
          'device_fanout_frozen',
          'Device onboarding is frozen by incident containment',
          403,
        );
      }

      let device: DeviceRecord;
      if (existingDevice) {
        const fresh = this.db.getDeviceById(existingDevice.id);
        if (!fresh) {
          throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${existingDevice.id}" not found`, 404);
        }
        if (fresh.revoked_at !== null) {
          throw new CoreError(
            'CONFLICT',
            'device_revoked',
            `Device "${fresh.id}" has been permanently revoked`,
            409,
          );
        }
        device = fresh;
      } else {
        let deviceId = crypto.randomBytes(2).toString('hex');
        for (let i = 0; i < 8 && this.db.getDeviceById(deviceId); i++) {
          deviceId = crypto.randomBytes(2).toString('hex');
        }
        const cleanName = rawLabel.replace(/\s+/g, ' ');
        const label = `${cleanName}-${deviceId}`;
        device = this.db.upsertDevice({
          id: deviceId,
          label,
          surface,
          defaultProfile: scopeProfile,
          policyPreset,
          fanoutMode,
          enrolledByKind: 'owner',
        });
      }

      const nowMs = this.nowFn();
      const createdAt = new Date(nowMs).toISOString();
      const expiresAt = new Date(nowMs + ttlSeconds * 1000).toISOString();
      const sessionId = crypto.randomUUID();
      const rawTicket = crypto.randomBytes(32).toString('base64url');
      const ticketHash = sha256Hex(rawTicket);

      const envById = new Map(allEnvs.map((e) => [e.id, e]));
      const matchedEnvIds: string[] = [];
      const overriddenDeniedTargets: Array<{ envId: string; envLabel: string }> = [];
      const overriddenRevokedRoutes: Array<{ envId: string; envLabel: string; endpointId: string }> = [];

      const session = this.db.transaction(() => {
        const created = this.db.insertOnboardSession({
          id: sessionId,
          deviceId: device.id,
          ticketHash,
          scopeProfile,
          surface,
          mode,
          createdBy: actor.id,
          createdAt,
          expiresAt,
        });

        for (const d of decisions) {
          if (d.desiredProfile === 'none') continue;
          const env = envById.get(d.envId);
          if (!env) continue;

          const existingLink = this.db.getDeviceEnvLink(device.id, env.id);
          if (existingLink?.state === 'DENIED') {
            if (!overrideDenied) {
              continue;
            }
            overriddenDeniedTargets.push({ envId: env.id, envLabel: env.label });
          }

          matchedEnvIds.push(env.id);

          if (existingLink?.state === 'PENDING_APPROVAL') {
            // Preserve PENDING_APPROVAL — never silently auto-approve via session creation!
            this.db.upsertDeviceEnvLink({
              deviceId: device.id,
              envId: env.id,
              desiredProfile: d.desiredProfile,
              state: 'PENDING_APPROVAL',
              approvalStatus: 'pending',
              approvedBy: null,
              matchedRuleJson:
                existingLink.matched_rule_json ??
                JSON.stringify({
                  preset: policyPreset,
                  fanoutMode,
                  explain: d.explain,
                }),
              updatedAt: createdAt,
            });
          } else if (!existingLink || existingLink.state !== 'LINKED') {
            const nextState: DeviceEnvLinkState = d.requiresApproval
              ? 'PENDING_APPROVAL'
              : env.online === 1
                ? 'PENDING_SYNC'
                : 'OFFLINE_WAIT';
            this.db.upsertDeviceEnvLink({
              deviceId: device.id,
              envId: env.id,
              desiredProfile: d.desiredProfile,
              state: nextState,
              approvalStatus: d.requiresApproval ? 'pending' : 'approved',
              approvedBy: d.requiresApproval ? null : actor.id,
              matchedRuleJson: JSON.stringify({
                preset: policyPreset,
                fanoutMode,
                explain: d.explain,
              }),
              updatedAt: createdAt,
            });
          }
          if (overrideRevokedRoutes && existingDevice) {
            const revokedRoutes = this.db.listDeviceRouteLinks({
              deviceId: device.id,
              envId: env.id,
              state: 'REVOKED',
            });
            for (const rr of revokedRoutes) {
              this.db.upsertDeviceRouteLink({
                deviceId: device.id,
                envId: env.id,
                endpointId: rr.endpoint_id,
                state: 'PENDING_SYNC',
                sessionId: null,
                revokedAt: null,
                updatedAt: createdAt,
              });
              overriddenRevokedRoutes.push({
                envId: env.id,
                envLabel: env.label,
                endpointId: rr.endpoint_id,
              });
            }
          }
          this.db.insertOnboardSessionHost(sessionId, env.id);
        }

        if (matchedEnvIds.length === 0) {
          throw new CoreError(
            'VALIDATION',
            'no_target_environments',
            'No eligible target environments matched for this enrollment session',
            400,
          );
        }

        return created;
      });

      for (const overridden of overriddenDeniedTargets) {
        this.audit.record({
          actor: actor.id,
          action: 'device.link.denied_override',
          target: `${device.id}:${overridden.envId}`,
          outcome: 'ok',
          detail: {
            sessionId,
            deviceLabel: device.label,
            envLabel: overridden.envLabel,
          },
        });
      }
      for (const overriddenRoute of overriddenRevokedRoutes) {
        this.audit.record({
          actor: actor.id,
          action: 'device.route.revoked_override',
          target: `${device.id}:${overriddenRoute.envId}:${overriddenRoute.endpointId}`,
          outcome: 'ok',
          detail: {
            sessionId,
            deviceLabel: device.label,
            envLabel: overriddenRoute.envLabel,
            endpointId: overriddenRoute.endpointId,
          },
        });
      }

      const baseUrl = this.config.origin.replace(/\/+$/, '');
      const enrollUrl = `${baseUrl}/hub/enroll?s=${encodeURIComponent(sessionId)}#t=${encodeURIComponent(rawTicket)}`;
      const qrSvg = await QRCode.toString(enrollUrl, {
        type: 'svg',
        margin: 1,
        width: 240,
      });
      const qrDataUrl = `data:image/svg+xml;base64,${Buffer.from(qrSvg, 'utf8').toString('base64')}`;

      const { hosts } = this.buildSessionHostStatuses(session, device);

      // Audit with ZERO plaintext ticket or enrollUrl fragment
      this.audit.record({
        actor: actor.id,
        action: 'onboard.session.create',
        target: sessionId,
        outcome: 'ok',
        detail: {
          deviceId: device.id,
          deviceLabel: device.label,
          surface,
          scopeProfile,
          policyPreset,
          fanoutMode,
          mode,
          matchedHostIds: matchedEnvIds,
          ttlSeconds,
          expiresAt,
        },
      });

      return {
        sessionId,
        device,
        surface,
        scopeProfile,
        policyPreset,
        fanoutMode,
        mode,
        createdAt,
        expiresAt,
        ttlSeconds,
        enrollUrl,
        qrSvg,
        qrDataUrl,
        blastRadiusSummary,
        hosts,
      };
    };

    if (existingDevice) {
      return this.withDeviceLock(existingDevice.id, executeCreate);
    }
    return executeCreate();
  }

  public async handleGetOnboardSession(
    sessionId: string,
    opts:
      | { authMode: 'owner'; actor: Actor }
      | {
          authMode: 'ticket';
          ticket: string | null | undefined;
          peerKey: string;
          callerStableId: string | null | undefined;
        },
  ): Promise<OnboardSessionGetResponse> {
    let session: OnboardSessionRecord;
    let device: DeviceRecord;

    if (opts.authMode === 'ticket') {
      const verified = this.verifyOnboardSessionTicket({
        sessionId,
        ticket: opts.ticket,
        peerKey: opts.peerKey,
        callerStableId: opts.callerStableId,
        action: 'onboard.session.get',
      });
      session = verified.session;
      device = verified.device;
    } else {
      this.assertOwnerOnlyActor(opts.actor, 'onboard.session.get');
      const found = this.db.getOnboardSessionById(sessionId);
      if (!found) {
        throw new CoreError('NOT_FOUND', 'session_not_found', 'Enrollment session not found', 404);
      }
      const foundDev = this.db.getDeviceById(found.device_id);
      if (!foundDev) {
        throw new CoreError('NOT_FOUND', 'device_not_found', 'Device not found', 404);
      }
      session = found;
      device = foundDev;
    }

    const hostRows = this.db.listOnboardSessionHosts(session.id);
    const sessionEnvs = hostRows
      .map((r) => this.db.getEnvironmentById(r.env_id))
      .filter((e): e is EnvironmentRecord => e !== null);

    const snapshots = await this.getSessionPollSnapshots(session.id, sessionEnvs, false);
    this.syncSessionHostLiveStates(session, device, sessionEnvs, snapshots);

    const callerStableId =
      opts.authMode === 'ticket' ? opts.callerStableId ?? null : session.bound_stable_id;
    const { hosts, allPaired, allRoutesPaired } = this.buildSessionHostStatuses(
      session,
      device,
      snapshots,
      callerStableId,
    );
    const decisions = resolveDeviceFanoutTargets(this.db, {
      device,
      explicitEnvIds: sessionEnvs.map((e) => e.id),
      scopeProfileOverride: session.scope_profile,
      envs: sessionEnvs,
    });
    const blastRadiusSummary = buildBlastRadiusDisclosure(
      decisions,
      sessionEnvs,
      session.scope_profile,
      device.fanout_mode,
      device.policy_preset,
    );
    const nowMs = this.nowFn();
    const remainingSeconds = Math.max(0, Math.floor((Date.parse(session.expires_at) - nowMs) / 1000));

    return {
      sessionId: session.id,
      device,
      surface: session.surface,
      scopeProfile: session.scope_profile,
      mode: session.mode,
      expiresAt: session.expires_at,
      remainingSeconds,
      revokedAt: session.revoked_at,
      bound: session.bound_stable_id !== null,
      blastRadiusSummary,
      allPaired,
      allRoutesPaired,
      hosts,
    };
  }

  private async mintSingleHostForSessionUnlocked(params: {
    session: OnboardSessionRecord;
    device: DeviceRecord;
    env: EnvironmentRecord;
    actorId: string;
    endpointId?: string;
    intent?: HostMintIntent;
  }): Promise<{
    envId: string;
    endpointId: string | null;
    intent: HostMintIntent;
    label: string;
    trustTier: string;
    pairingCode: string;
    pairingLinkId: string;
    expiresAt: string;
    autoRevokeAt: string;
    attempts: number;
    maxAttempts: number;
    route: OnboardSessionMintedRoute;
    routes: OnboardSessionMintedRoute[];
  }> {
    const { session, device, env, actorId, endpointId } = params;
    const intent: HostMintIntent = params.intent ?? 'pair';
    const hostRow = this.db.getOnboardSessionHost(session.id, env.id);
    if (!hostRow) {
      throw new CoreError('NOT_FOUND', 'host_not_in_session', 'Environment is not part of this enrollment session', 404);
    }

    const allEnvEndpoints = this.db.listEnvironmentEndpoints(env.id);
    const orderedEndpoints = orderApprovedEndpointsForHuman(allEnvEndpoints);
    if (orderedEndpoints.length === 0) {
      throw new CoreError('CONFLICT', 'no_approved_routes', `No approved routes for "${env.label}"`, 409);
    }

    let targetEndpoint: EnvironmentEndpointRecord | null = null;
    if (endpointId) {
      const rawMatch = allEnvEndpoints.find((ep) => ep.id === endpointId) ?? null;
      if (!rawMatch) {
        throw new CoreError(
          'NOT_FOUND',
          'route_not_found',
          `Route "${endpointId}" was not found on "${env.label}"`,
          404,
        );
      }
      if (rawMatch.approval_status !== 'approved') {
        throw new CoreError(
          'FORBIDDEN',
          'route_not_approved',
          `Route "${endpointId}" on "${env.label}" is not approved for human onboarding`,
          403,
        );
      }
      targetEndpoint = orderedEndpoints.find((ep) => ep.id === endpointId) ?? rawMatch;
    }

    const controlUrl = this.reconciler.resolveControlUrl(env);
    const { auth } = await this.reconciler.getValidAuthContext(env);

    // Best-effort revoke prior pairing link on retry before minting a fresh token
    const priorRouteRow = targetEndpoint
      ? this.db.getOnboardSessionRoute(session.id, env.id, targetEndpoint.id)
      : null;
    const priorId = targetEndpoint
      ? priorRouteRow?.last_pairing_link_id ?? null
      : hostRow.last_pairing_link_id;
    if (priorId) {
      this.cancelAutoRevoke(env.id, priorId);
      try {
        await this.t3Client.revokePairingLink(controlUrl, auth, priorId);
        this.db.markMintedPairingLinkRevoked(env.id, priorId);
        this.db.completePendingPairingLinkRevoke(env.id, priorId);
      } catch {
        // Best-effort prior link cleanup
      }
    }

    // Pre-mint revocation, freeze, host/route link & env eligibility re-check immediately before calling createPairingToken
    const preSession = this.db.getOnboardSessionById(session.id);
    const preDevice = this.db.getDeviceById(device.id);
    const preEnv = this.db.getEnvironmentById(env.id);
    const preEnvLink = this.db.getDeviceEnvLink(device.id, env.id);
    const preRouteLink = targetEndpoint
      ? this.db.getDeviceRouteLink(device.id, env.id, targetEndpoint.id)
      : null;
    if (
      !preSession ||
      preSession.revoked_at !== null ||
      Date.parse(preSession.expires_at) <= this.nowFn() ||
      !preDevice ||
      preDevice.revoked_at !== null ||
      this.db.getReconcileFrozen().deviceFanout
    ) {
      throw new CoreError(
        'CONFLICT',
        'session_or_device_revoked',
        'Enrollment session or device was revoked prior to minting',
        409,
      );
    }
    if (!preEnv || !this.isEnvStatusEligibleForDevicePair(preEnv, preSession.surface)) {
      throw new CoreError(
        'CONFLICT',
        'env_not_eligible',
        `Environment "${env.label}" (status: ${preEnv?.status ?? 'missing'}) is not eligible for pairing`,
        409,
      );
    }
    if (
      preEnvLink &&
      (preEnvLink.state === 'DENIED' ||
        preEnvLink.state === 'REVOKED' ||
        preEnvLink.state === 'REMOVED')
    ) {
      throw new CoreError(
        'CONFLICT',
        'host_link_denied_or_revoked',
        `Link to "${env.label}" is ${preEnvLink.state}`,
        409,
      );
    }
    if (preRouteLink && (preRouteLink.state === 'REVOKED' || preRouteLink.state === 'REMOVED')) {
      throw new CoreError(
        'CONFLICT',
        'route_link_revoked',
        `Route "${targetEndpoint?.label || targetEndpoint?.transport_class || endpointId}" on "${env.label}" is ${preRouteLink.state}`,
        409,
      );
    }

    // P0-3 & P0-2: Re-validate active compiled policy & host clientConsent pre-mint under withDeviceLock!
    const preLoadedPolicy = this.db.loadActiveCompiledPolicy();
    if (!preLoadedPolicy.ok) {
      throw new CoreError(
        'CONFLICT',
        'policy_corrupted',
        `Active meshing policy failed to compile (fail-closed): ${preLoadedPolicy.error}`,
        409,
      );
    }
    const preTrace = compileDeviceEnvAccess({
      policy: preLoadedPolicy.policy,
      device: preDevice,
      env: preEnv,
      tagsByEnvId: this.db.getEnvironmentTagsMap(),
      frozen: this.db.getReconcileFrozen(),
      explicitEnvIds: new Set([preEnv.id]),
      scopeProfileOverride: preSession.scope_profile,
    });
    if (preTrace.desiredProfile === 'none') {
      throw new CoreError(
        'CONFLICT',
        'host_link_denied_or_revoked',
        `Policy denies device "${preDevice.label}" access to "${preEnv.label}" (${preTrace.skippedReason ?? 'denied'})`,
        409,
      );
    }
    if (preTrace.requiresApproval && preEnvLink?.approval_status !== 'approved') {
      throw new CoreError(
        'FORBIDDEN',
        'host_pending_approval',
        `Host "${preEnv.label}" requires owner approval before pairing`,
        403,
      );
    }

    const mintedProfile = preTrace.desiredProfile;
    const scopes = [...SCOPE_PROFILES[mintedProfile]];
    const pairingLabel = targetEndpoint
      ? formatRoutePairingLabel(device, targetEndpoint, orderedEndpoints)
      : device.label;
    const pt = await this.t3Client.createPairingToken(controlUrl, auth, {
      label: pairingLabel,
      scopes,
    });

    // Post-mint race check: if concurrent revocation/freeze/quarantine/policy-corruption/downgrade fired while
    // createPairingToken was in flight, immediately revoke the newly minted pairing link best-effort and fail closed!
    const postLoadedPolicy = this.db.loadActiveCompiledPolicy();
    const postSession = this.db.getOnboardSessionById(session.id);
    const postDevice = this.db.getDeviceById(device.id);
    const postEnv = this.db.getEnvironmentById(env.id);
    const postEnvLink = this.db.getDeviceEnvLink(device.id, env.id);
    const postRouteLink = targetEndpoint
      ? this.db.getDeviceRouteLink(device.id, env.id, targetEndpoint.id)
      : null;
    const postRevokedOrFrozen =
      !postSession ||
      postSession.revoked_at !== null ||
      Date.parse(postSession.expires_at) <= this.nowFn() ||
      !postDevice ||
      postDevice.revoked_at !== null ||
      this.db.getReconcileFrozen().deviceFanout;
    const postEnvIneligible =
      !postEnv || !this.isEnvStatusEligibleForDevicePair(postEnv, session.surface);
    const postLinkRevoked =
      (postEnvLink !== null &&
        (postEnvLink.state === 'DENIED' ||
          postEnvLink.state === 'REVOKED' ||
          postEnvLink.state === 'REMOVED')) ||
      (postRouteLink !== null &&
        (postRouteLink.state === 'REVOKED' || postRouteLink.state === 'REMOVED'));
    let postPolicyCorrupt = !postLoadedPolicy.ok;
    let postPolicyDenied = false;
    let postApprovalNeeded = false;
    if (postLoadedPolicy.ok && postDevice && postEnv) {
      const postTrace = compileDeviceEnvAccess({
        policy: postLoadedPolicy.policy,
        device: postDevice,
        env: postEnv,
        tagsByEnvId: this.db.getEnvironmentTagsMap(),
        frozen: this.db.getReconcileFrozen(),
        explicitEnvIds: new Set([postEnv.id]),
        scopeProfileOverride: postSession?.scope_profile ?? session.scope_profile,
      });
      if (
        postTrace.desiredProfile === 'none' ||
        CLIENT_PROFILE_RANK[postTrace.desiredProfile] < CLIENT_PROFILE_RANK[mintedProfile]
      ) {
        postPolicyDenied = true;
      } else if (postTrace.requiresApproval && postEnvLink?.approval_status !== 'approved') {
        postApprovalNeeded = true;
      }
    }

    if (
      postRevokedOrFrozen ||
      postEnvIneligible ||
      postLinkRevoked ||
      postPolicyCorrupt ||
      postPolicyDenied ||
      postApprovalNeeded
    ) {
      try {
        await this.t3Client.revokePairingLink(controlUrl, auth, pt.id);
      } catch {
        this.db.enqueuePendingAction({
          envId: env.id,
          actionType: 'revoke_pairing_link',
          payload: {
            pairingLinkId: pt.id,
            deviceId: device.id,
            ...(targetEndpoint ? { endpointId: targetEndpoint.id } : {}),
          },
          createdBy: `race-abort:${actorId}`,
        });
      }
      if (postPolicyCorrupt) {
        throw new CoreError(
          'CONFLICT',
          'policy_corrupted',
          `Active meshing policy became corrupted while minting pairing token`,
          409,
        );
      }
      if (!postRevokedOrFrozen && postApprovalNeeded) {
        throw new CoreError(
          'FORBIDDEN',
          'host_pending_approval',
          `Host "${env.label}" now requires owner approval`,
          403,
        );
      }
      if (!postRevokedOrFrozen && (postLinkRevoked || postPolicyDenied)) {
        throw new CoreError(
          'CONFLICT',
          postRouteLink && (postRouteLink.state === 'REVOKED' || postRouteLink.state === 'REMOVED')
            ? 'route_link_revoked'
            : 'host_link_denied_or_revoked',
          `Route or host link on "${env.label}" was revoked or downgraded while minting pairing token`,
          409,
        );
      }
      if (!postRevokedOrFrozen && postEnvIneligible) {
        throw new CoreError(
          'CONFLICT',
          'env_not_eligible',
          `Environment "${env.label}" became ineligible while minting pairing token`,
          409,
        );
      }
      throw new CoreError(
        'CONFLICT',
        'session_or_device_revoked',
        'Enrollment session or device was revoked while minting pairing token',
        409,
      );
    }

    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const autoRevokeAt = new Date(nowMs + DEFAULT_AUTO_REVOKE_MS).toISOString();
    const recordedEndpoint = targetEndpoint ?? orderedEndpoints[0]!;

    this.db.recordMintedPairingLink({
      envId: env.id,
      pairingLinkId: pt.id,
      endpointId: recordedEndpoint.id,
      deviceId: device.id,
      createdBy: actorId,
      createdAt: nowIso,
    });
    const pendingAction = this.db.enqueuePendingAction({
      envId: env.id,
      actionType: 'revoke_pairing_link',
      payload: {
        pairingLinkId: pt.id,
        endpointId: recordedEndpoint.id,
        deviceId: device.id,
        sessionId: session.id,
      },
      createdBy: `auto-revoke:${actorId}`,
      notBefore: autoRevokeAt,
    });
    this.scheduleAutoRevoke(env.id, pt.id, DEFAULT_AUTO_REVOKE_MS, actorId, pendingAction.id);

    let effectiveAttempts: number;
    let effectiveMaxAttempts: number;
    if (targetEndpoint) {
      const updatedRouteRow = this.db.recordOnboardSessionRouteMint(
        session.id,
        env.id,
        targetEndpoint.id,
        pt.id,
        nowIso,
      );
      effectiveAttempts = updatedRouteRow.attempts;
      effectiveMaxAttempts = MAX_ROUTE_MINT_ATTEMPTS;
      // Record last_pairing_link_id on device_route_links without clobbering LINKED state during re-pair
      const existingRl = this.db.getDeviceRouteLink(device.id, env.id, targetEndpoint.id);
      this.db.upsertDeviceRouteLink({
        deviceId: device.id,
        envId: env.id,
        endpointId: targetEndpoint.id,
        state: existingRl?.state === 'LINKED' ? 'LINKED' : 'PENDING_SYNC',
        lastPairingLinkId: pt.id,
        updatedAt: nowIso,
      });
    } else {
      const updatedHostRow = this.db.recordOnboardSessionHostMint(session.id, env.id, pt.id, nowIso);
      effectiveAttempts = updatedHostRow?.attempts ?? hostRow.attempts + 1;
      effectiveMaxAttempts = MAX_HOST_MINT_ATTEMPTS;
    }

    const responseEndpoints = targetEndpoint
      ? [targetEndpoint, ...orderedEndpoints.filter((ep) => ep.id !== targetEndpoint.id)]
      : orderedEndpoints;
    const routes: OnboardSessionMintedRoute[] = responseEndpoints.map((ep) => {
      const builtLinks = buildPairingLinks(ep.url, pt.credential);
      return {
        endpointId: ep.id,
        label: ep.label ?? null,
        url: builtLinks.hostUrl,
        transportClass: ep.transport_class,
        purpose: ep.purpose,
        priority: ep.priority,
        pairUrl: builtLinks.pairUrl,
        deepLink: builtLinks.desktopDeepLink,
        mobileDeepLink: builtLinks.mobileDeepLink,
        mobileNitroDeepLink: builtLinks.mobileDeepLink,
      };
    });

    return {
      envId: env.id,
      endpointId: targetEndpoint?.id ?? null,
      intent,
      label: env.label,
      trustTier: env.trust_tier,
      pairingCode: pt.credential,
      pairingLinkId: pt.id,
      expiresAt: pt.expiresAt,
      autoRevokeAt,
      attempts: effectiveAttempts,
      maxAttempts: effectiveMaxAttempts,
      route: routes[0]!,
      routes,
    };
  }

  public async handleClaimOnboardSession(
    sessionId: string,
    ctx: {
      ticket: string | null | undefined;
      peerKey: string;
      callerStableId: string | null | undefined;
      actorId?: string;
    },
  ) {
    const { session, device } = this.verifyOnboardSessionTicket({
      sessionId,
      ticket: ctx.ticket,
      peerKey: ctx.peerKey,
      callerStableId: ctx.callerStableId,
      action: 'onboard.session.claim',
    });
    this.consumeEnrollActionRateLimit('claim', session.id, ctx.peerKey);

    return this.withDeviceLock(device.id, async () => {
      const freshSession = this.db.getOnboardSessionById(session.id);
      const freshDevice = this.db.getDeviceById(device.id);
      if (
        !freshSession ||
        freshSession.revoked_at !== null ||
        Date.parse(freshSession.expires_at) <= this.nowFn() ||
        !freshDevice ||
        freshDevice.revoked_at !== null ||
        this.db.getReconcileFrozen().deviceFanout
      ) {
        throw new CoreError(
          'CONFLICT',
          'session_or_device_revoked',
          'Enrollment session or device is revoked or frozen',
          409,
        );
      }

      // P0-3: Fail closed before claiming any host if active DB policy is corrupted!
      const claimPolicyCheck = this.db.loadActiveCompiledPolicy();
      if (!claimPolicyCheck.ok) {
        throw new CoreError(
          'CONFLICT',
          'policy_corrupted',
          `Active meshing policy failed to compile (fail-closed): ${claimPolicyCheck.error}`,
          409,
        );
      }

      const hostRows = this.db.listOnboardSessionHosts(freshSession.id);
      const sessionEnvs = hostRows
        .map((r) => this.db.getEnvironmentById(r.env_id))
        .filter((e): e is EnvironmentRecord => e !== null);
      const snapshots = await this.getSessionPollSnapshots(freshSession.id, sessionEnvs, false);
      this.syncSessionHostLiveStates(freshSession, freshDevice, sessionEnvs, snapshots);

      const minted: Array<{
        envId: string;
        label: string;
        trustTier: string;
        pairingCode: string;
        pairingLinkId: string;
        expiresAt: string;
        autoRevokeAt: string;
        attempts: number;
        maxAttempts: number;
        routes: OnboardSessionMintedRoute[];
      }> = [];
      const alreadyLinked: Array<{ envId: string; label: string }> = [];
      const pendingApproval: Array<{ envId: string; label: string }> = [];
      const failed: Array<{ envId: string; label: string; reason: string }> = [];

      const actorId = ctx.actorId || ctx.callerStableId || ctx.peerKey;

      for (const hostRow of hostRows) {
        const env = this.db.getEnvironmentById(hostRow.env_id);
        if (!env) {
          failed.push({ envId: hostRow.env_id, label: hostRow.env_id, reason: 'env_not_found' });
          continue;
        }
        const link = this.db.getDeviceEnvLink(freshDevice.id, env.id);
        if (link?.state === 'LINKED') {
          alreadyLinked.push({ envId: env.id, label: env.label });
          continue;
        }
        if (link?.state === 'PENDING_APPROVAL' || link?.approval_status === 'pending') {
          pendingApproval.push({ envId: env.id, label: env.label });
          continue;
        }
        if (link && (link.state === 'DENIED' || link.state === 'REVOKED' || link.state === 'REMOVED')) {
          failed.push({ envId: env.id, label: env.label, reason: `link_${link.state.toLowerCase()}` });
          continue;
        }
        if (!this.isEnvStatusEligibleForDevicePair(env, freshSession.surface)) {
          failed.push({ envId: env.id, label: env.label, reason: `status_${env.status}` });
          continue;
        }
        if (env.online !== 1) {
          failed.push({ envId: env.id, label: env.label, reason: 'host_offline' });
          continue;
        }
        if (hostRow.attempts >= MAX_HOST_MINT_ATTEMPTS) {
          failed.push({ envId: env.id, label: env.label, reason: 'retry_limit_exceeded' });
          continue;
        }

        try {
          const res = await this.mintSingleHostForSessionUnlocked({
            session: freshSession,
            device: freshDevice,
            env,
            actorId,
          });
          minted.push(res);
        } catch (err) {
          if (
            err instanceof CoreError &&
            (err.code === 'session_or_device_revoked' || err.code === 'policy_corrupted')
          ) {
            throw err;
          }
          failed.push({
            envId: env.id,
            label: env.label,
            reason: sanitizeErrorMessage(err),
          });
        }
      }

      if (minted.length > 0) {
        this.sessionPollCache.delete(freshSession.id);
      }

      this.audit.record({
        actor: actorId,
        action: 'onboard.session.claim',
        target: freshSession.id,
        outcome: 'ok',
        detail: {
          deviceId: freshDevice.id,
          mintedEnvIds: minted.map((m) => m.envId),
          alreadyLinkedCount: alreadyLinked.length,
          pendingApprovalCount: pendingApproval.length,
          failedCount: failed.length,
        },
      });

      return {
        sessionId: freshSession.id,
        device: freshDevice,
        minted,
        alreadyLinked,
        pendingApproval,
        failed,
      };
    });
  }

  public async handleMintOnboardSessionHost(
    sessionId: string,
    envId: string,
    ctx: {
      ticket: string | null | undefined;
      peerKey: string;
      callerStableId: string | null | undefined;
      actorId?: string;
      endpointId?: string;
      intent?: HostMintIntent;
    },
  ) {
    const cleanEnvId = envId.trim();
    if (!cleanEnvId) {
      throw new CoreError('VALIDATION', 'invalid_payload', 'envId is required', 400);
    }
    const cleanEndpointId =
      typeof ctx.endpointId === 'string' && ctx.endpointId.trim() ? ctx.endpointId.trim() : undefined;
    const intent: HostMintIntent =
      ctx.intent ?? (cleanEndpointId ? 'add-route' : 'pair');

    const { session, device } = this.verifyOnboardSessionTicket({
      sessionId,
      ticket: ctx.ticket,
      peerKey: ctx.peerKey,
      callerStableId: ctx.callerStableId,
      action: 'onboard.session.mint_host',
    });
    this.consumeEnrollActionRateLimit('mint_host', session.id, ctx.peerKey);

    return this.withDeviceLock(device.id, async () => {
      const freshSession = this.db.getOnboardSessionById(session.id);
      const freshDevice = this.db.getDeviceById(device.id);
      if (
        !freshSession ||
        freshSession.revoked_at !== null ||
        Date.parse(freshSession.expires_at) <= this.nowFn() ||
        !freshDevice ||
        freshDevice.revoked_at !== null ||
        this.db.getReconcileFrozen().deviceFanout
      ) {
        throw new CoreError(
          'CONFLICT',
          'session_or_device_revoked',
          'Enrollment session or device is revoked or frozen',
          409,
        );
      }

      const hostRow = this.db.getOnboardSessionHost(freshSession.id, cleanEnvId);
      if (!hostRow) {
        throw new CoreError(
          'NOT_FOUND',
          'host_not_in_session',
          `Environment "${cleanEnvId}" is not part of this enrollment session`,
          404,
        );
      }
      const env = this.db.getEnvironmentById(cleanEnvId);
      if (!env) {
        throw new CoreError('NOT_FOUND', 'env_not_found', 'Environment not found', 404);
      }
      if (!this.isEnvStatusEligibleForDevicePair(env, freshSession.surface)) {
        throw new CoreError(
          'CONFLICT',
          'env_not_eligible',
          `Environment "${env.label}" (status: ${env.status}) is not eligible for pairing`,
          409,
        );
      }

      // Check live snapshot for this single host to sync per-route and host state
      const snapshots = await this.fetchLiveSnapshots([env]);
      this.syncSessionHostLiveStates(freshSession, freshDevice, [env], snapshots);

      const link = this.db.getDeviceEnvLink(freshDevice.id, env.id);
      if (link?.state === 'PENDING_APPROVAL' || link?.approval_status === 'pending') {
        throw new CoreError(
          'FORBIDDEN',
          'host_pending_approval',
          `Environment "${env.label}" requires owner approval before pairing`,
          403,
        );
      }
      if (link && (link.state === 'DENIED' || link.state === 'REVOKED' || link.state === 'REMOVED')) {
        throw new CoreError(
          'CONFLICT',
          'host_link_denied_or_revoked',
          `Link to "${env.label}" is ${link.state}`,
          409,
        );
      }

      if (cleanEndpointId) {
        // Per-route minting (pair / add-route / re-pair): enforce endpoint approval, non-revoked route state, and per-route retry limit
        const allEps = this.db.listEnvironmentEndpoints(env.id);
        const epMatch = allEps.find((e) => e.id === cleanEndpointId) ?? null;
        if (!epMatch) {
          throw new CoreError(
            'NOT_FOUND',
            'route_not_found',
            `Route "${cleanEndpointId}" was not found on "${env.label}"`,
            404,
          );
        }
        if (epMatch.approval_status !== 'approved') {
          throw new CoreError(
            'FORBIDDEN',
            'route_not_approved',
            `Route "${cleanEndpointId}" on "${env.label}" is not approved for human onboarding`,
            403,
          );
        }
        const routeLink = this.db.getDeviceRouteLink(freshDevice.id, env.id, cleanEndpointId);
        if (routeLink && (routeLink.state === 'REVOKED' || routeLink.state === 'REMOVED')) {
          throw new CoreError(
            'CONFLICT',
            'route_link_revoked',
            `Route "${epMatch.label || epMatch.transport_class}" on "${env.label}" is ${routeLink.state}; owner override required`,
            409,
          );
        }
        const sessionRouteRow = this.db.getOnboardSessionRoute(
          freshSession.id,
          env.id,
          cleanEndpointId,
        );
        if ((sessionRouteRow?.attempts ?? 0) >= MAX_ROUTE_MINT_ATTEMPTS) {
          throw new CoreError(
            'UPSTREAM_ERROR',
            'route_retry_limit_exceeded',
            `Maximum of ${MAX_ROUTE_MINT_ATTEMPTS} mint attempts reached for route "${epMatch.label || epMatch.transport_class}" on "${env.label}"`,
            429,
          );
        }
      } else {
        // Legacy host-level minting without endpointId preserves alreadyLinked short-circuit when intent === 'pair'
        if (link?.state === 'LINKED' && intent === 'pair') {
          return {
            sessionId: freshSession.id,
            alreadyLinked: true,
            envId: env.id,
            label: env.label,
          };
        }
        if (hostRow.attempts >= MAX_HOST_MINT_ATTEMPTS) {
          throw new CoreError(
            'UPSTREAM_ERROR',
            'host_retry_limit_exceeded',
            `Maximum of ${MAX_HOST_MINT_ATTEMPTS} mint attempts reached for "${env.label}"`,
            429,
          );
        }
      }

      if (env.online !== 1) {
        throw new CoreError(
          'CONFLICT',
          'host_offline',
          `Environment "${env.label}" is currently offline`,
          409,
        );
      }

      const actorId = ctx.actorId || ctx.callerStableId || ctx.peerKey;
      const effectiveIntent: HostMintIntent =
        ctx.intent ??
        (cleanEndpointId
          ? link?.state === 'LINKED'
            ? this.db.getDeviceRouteLink(freshDevice.id, env.id, cleanEndpointId)?.state === 'LINKED'
              ? 're-pair'
              : 'add-route'
            : 'pair'
          : 'pair');

      const minted = await this.mintSingleHostForSessionUnlocked({
        session: freshSession,
        device: freshDevice,
        env,
        actorId,
        endpointId: cleanEndpointId,
        intent: effectiveIntent,
      });

      this.sessionPollCache.delete(freshSession.id);

      this.audit.record({
        actor: actorId,
        action: cleanEndpointId ? 'onboard.session.mint_route' : 'onboard.session.mint_host',
        target: cleanEndpointId
          ? `${freshSession.id}:${env.id}:${cleanEndpointId}`
          : `${freshSession.id}:${env.id}`,
        outcome: 'ok',
        detail: {
          deviceId: freshDevice.id,
          envId: env.id,
          envLabel: env.label,
          endpointId: cleanEndpointId ?? null,
          routeUrl: minted.route.url,
          transportClass: minted.route.transportClass,
          intent: effectiveIntent,
          attempts: minted.attempts,
          pairingLinkId: minted.pairingLinkId,
        },
      });

      return {
        sessionId: freshSession.id,
        alreadyLinked: false,
        ...minted,
      };
    });
  }

  public async handleRevokeOnboardSession(actor: Actor, sessionId: string) {
    this.assertOwnerOnlyActor(actor, 'onboard.session.revoke');
    const session = this.db.getOnboardSessionById(sessionId);
    if (!session) {
      throw new CoreError('NOT_FOUND', 'session_not_found', 'Enrollment session not found', 404);
    }

    // Synchronously mark revoked BEFORE awaiting device lock so any in-flight slow mint sees it immediately
    const nowIso = new Date(this.nowFn()).toISOString();
    this.db.revokeOnboardSession(session.id, nowIso);

    return this.withDeviceLock(session.device_id, async () => {
      const hostRows = this.db.listOnboardSessionHosts(session.id);
      const routeRows = this.db.listOnboardSessionRoutes(session.id);
      const linksByEnv = new Map<string, Set<string>>();
      for (const hr of hostRows) {
        if (!hr.last_pairing_link_id) continue;
        const set = linksByEnv.get(hr.env_id) ?? new Set<string>();
        set.add(hr.last_pairing_link_id);
        linksByEnv.set(hr.env_id, set);
      }
      for (const rr of routeRows) {
        if (!rr.last_pairing_link_id) continue;
        const set = linksByEnv.get(rr.env_id) ?? new Set<string>();
        set.add(rr.last_pairing_link_id);
        linksByEnv.set(rr.env_id, set);
      }

      let revokedPairingLinkCount = 0;

      for (const [envId, plIds] of linksByEnv.entries()) {
        const env = this.db.getEnvironmentById(envId);
        if (!env) continue;
        for (const plId of plIds) {
          this.cancelAutoRevoke(envId, plId);
          if (env.online === 1) {
            try {
              const { auth } = await this.reconciler.getValidAuthContext(env);
              await this.t3Client.revokePairingLink(this.reconciler.resolveControlUrl(env), auth, plId);
              this.db.markMintedPairingLinkRevoked(env.id, plId);
              this.db.completePendingPairingLinkRevoke(env.id, plId);
              revokedPairingLinkCount += 1;
            } catch {
              this.db.expeditePendingPairingLinkRevokesForDevice(env.id, session.device_id);
            }
          } else {
            this.db.expeditePendingPairingLinkRevokesForDevice(env.id, session.device_id);
          }
        }
      }

      this.audit.record({
        actor: actor.id,
        action: 'onboard.session.revoke',
        target: session.id,
        outcome: 'ok',
        detail: {
          deviceId: session.device_id,
          revokedPairingLinkCount,
        },
      });

      return {
        sessionId: session.id,
        deviceId: session.device_id,
        revoked: true,
        revokedPairingLinkCount,
      };
    });
  }

  // ---- Onboard Policy, Device Links & Mesh Freeze Controls ----

  public handleGetOnboardPolicy(): {
    policy: OnboardDefaultPolicy;
    frozen: ReconcileFrozenState;
    activePolicyRevision?: number | null;
  } {
    const loaded = this.db.loadActiveCompiledPolicy();
    const policy = loaded.ok
      ? extractLegacyOnboardPolicy(loaded.policy)
      : this.db.getOnboardDefaultPolicy();
    return {
      policy,
      frozen: this.db.getReconcileFrozen(),
      activePolicyRevision: loaded.revision?.revision ?? null,
    };
  }

  public handleSetOnboardPolicy(actor: Actor, body: Record<string, unknown>) {
    this.assertOwnerOnlyActor(actor, 'onboard.policy.set');
    const candidate =
      body['policy'] && typeof body['policy'] === 'object' ? body['policy'] : body;
    const validated = validateOnboardDefaultPolicy(candidate);
    const expectedEtag =
      typeof body['expectedEtag'] === 'string' && body['expectedEtag'].trim().length > 0
        ? body['expectedEtag'].trim()
        : typeof body['ifMatch'] === 'string' && body['ifMatch'].trim().length > 0
          ? body['ifMatch'].trim()
          : null;
    const rev = this.db.transaction(() => {
      // P1-5: Fail closed on corrupted active policy instead of silently wiping nodes/devices/grants/denies!
      const loaded = this.db.loadActiveCompiledPolicy();
      if (!loaded.ok) {
        throw new CoreError(
          'CONFLICT',
          'policy_corrupted',
          `Cannot update onboarding policy while active policy is corrupted: ${loaded.error}`,
          409,
        );
      }
      const nextDoc = applyLegacyOnboardPolicyToPolicy(loaded.policy, validated);
      const canonicalJson = canonicalizePolicyJson(nextDoc);
      const rawSource = `${JSON.stringify(nextDoc, null, 2)}\n`;
      const created = this.db.commitPolicyRevision({
        rawSource,
        canonicalJson,
        summary: `Legacy onboard.policy.set (fanoutMode=${validated.fanoutMode})`,
        createdBy: actor.id,
        expectedEtag,
      });
      this.db.setOnboardDefaultPolicy(validated);
      return created;
    });
    this.audit.record({
      actor: actor.id,
      action: 'onboard.policy.set',
      target: `rev:${rev.revision}`,
      outcome: 'ok',
      detail: {
        revision: rev.revision,
        etag: rev.etag,
        fanoutMode: validated.fanoutMode,
        requireApprovalForCore: validated.requireApprovalForCore,
      },
    });
    return { policy: validated, revision: rev.revision, etag: rev.etag };
  }

  public handleListDeviceLinks(rawDeviceId: string) {
    const clean = rawDeviceId.trim();
    const device = this.db.getDeviceById(clean.toLowerCase()) ?? this.db.getDeviceByLabel(clean);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${rawDeviceId}" not found`, 404);
    }
    const envById = new Map(this.db.listEnvironments().map((e) => [e.id, e]));
    const routeLinksByEnv = new Map<string, Map<string, DeviceRouteLinkRecord>>();
    for (const rl of this.db.listDeviceRouteLinks({ deviceId: device.id })) {
      let map = routeLinksByEnv.get(rl.env_id);
      if (!map) {
        map = new Map();
        routeLinksByEnv.set(rl.env_id, map);
      }
      map.set(rl.endpoint_id, rl);
    }

    const links = this.db.listDeviceEnvLinks({ deviceId: device.id }).map((link) => {
      const env = envById.get(link.env_id);
      const approvedEndpoints = env
        ? orderApprovedEndpointsForHuman(this.db.listEnvironmentEndpoints(env.id))
        : [];
      const rlMap = routeLinksByEnv.get(link.env_id) ?? new Map<string, DeviceRouteLinkRecord>();
      return {
        deviceId: link.device_id,
        envId: link.env_id,
        envLabel: env?.label ?? link.env_id,
        trustTier: env?.trust_tier ?? null,
        envStatus: env?.status ?? null,
        online: env ? env.online === 1 : false,
        desiredProfile: link.desired_profile,
        linkedProfile: link.linked_profile,
        state: link.state,
        approvalStatus: link.approval_status,
        approvedBy: link.approved_by,
        lastSyncedAt: link.last_synced_at,
        updatedAt: link.updated_at,
        routes: approvedEndpoints.map((ep) => {
          const rl = rlMap.get(ep.id) ?? null;
          return {
            endpointId: ep.id,
            label: ep.label ?? null,
            url: ep.url,
            transportClass: ep.transport_class,
            purpose: ep.purpose,
            state: rl?.state ?? 'UNPAIRED',
            paired: rl?.state === 'LINKED',
            sessionId: rl?.state === 'LINKED' ? rl.session_id : null,
            linkedAt: rl?.linked_at ?? null,
            lastSeenAt: rl?.last_seen_at ?? null,
            revokedAt: rl?.revoked_at ?? null,
          };
        }),
      };
    });
    return { device, links };
  }

  public planRevokeDeviceRoute(
    actor: Actor,
    rawDeviceId: string,
    rawEnvId: string,
    rawEndpointId: string,
  ): {
    device: DeviceRecord;
    env: EnvironmentRecord;
    endpoint: EnvironmentEndpointRecord;
    existing: DeviceRouteLinkRecord | null;
  } {
    this.assertOwnerOnlyActor(actor, 'device.route.revoke');
    const cleanDevice = rawDeviceId.trim();
    const cleanEnv = rawEnvId.trim();
    const cleanEndpoint = rawEndpointId.trim();
    if (!cleanDevice || !cleanEnv || !cleanEndpoint) {
      throw new CoreError(
        'VALIDATION',
        'invalid_payload',
        'device id, envId, and endpointId are required',
        400,
      );
    }
    const device =
      this.db.getDeviceById(cleanDevice.toLowerCase()) ?? this.db.getDeviceByLabel(cleanDevice);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${rawDeviceId}" not found`, 404);
    }
    const env =
      this.db.getEnvironmentById(cleanEnv) ?? this.db.getEnvironmentByLabel(cleanEnv);
    if (!env) {
      throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${rawEnvId}" not found`, 404);
    }
    const endpoint =
      this.db.listEnvironmentEndpoints(env.id).find((ep) => ep.id === cleanEndpoint) ?? null;
    if (!endpoint) {
      throw new CoreError(
        'NOT_FOUND',
        'route_not_found',
        `Route "${cleanEndpoint}" not found on "${env.label}"`,
        404,
      );
    }
    const existing = this.db.getDeviceRouteLink(device.id, env.id, endpoint.id);
    if (existing?.session_id && this.db.isProtectedSession(env.id, existing.session_id)) {
      throw new CoreError(
        'CONFLICT',
        'session_protected',
        `Session ${existing.session_id} on "${env.label}" is protected; unprotect it before revoking this route`,
        409,
      );
    }
    return { device, env, endpoint, existing };
  }

  public async handleRevokeDeviceRoute(
    actor: Actor,
    rawDeviceId: string,
    rawEnvId: string,
    rawEndpointId: string,
  ): Promise<{
    deviceId: string;
    envId: string;
    endpointId: string;
    routeLink: DeviceRouteLinkRecord;
    revokedSessionIds: string[];
    revokedPairingLinkIds: string[];
    queuedOffline: boolean;
    remainingPairedRouteCount: number;
  }> {
    const initial = this.planRevokeDeviceRoute(actor, rawDeviceId, rawEnvId, rawEndpointId);
    const nowIso = new Date(this.nowFn()).toISOString();

    // Synchronously tombstone this route BEFORE awaiting device lock so concurrent route mint fails closed!
    this.db.markDeviceRouteLinkRevoked(
      initial.device.id,
      initial.env.id,
      initial.endpoint.id,
      nowIso,
    );

    return this.withDeviceLock(initial.device.id, async () => {
      const { device, env, endpoint } = this.planRevokeDeviceRoute(
        actor,
        initial.device.id,
        initial.env.id,
        initial.endpoint.id,
      );
      const lockedNowIso = new Date(this.nowFn()).toISOString();

      // Gather session IDs attributed specifically to this (device, env, endpoint)
      const sessionIds = new Set<string>();
      if (initial.existing?.session_id) {
        sessionIds.add(initial.existing.session_id);
      }
      for (const isRow of this.db.listIssuedSessions({
        envId: env.id,
        deviceId: device.id,
        onlyActive: true,
      })) {
        if (isRow.endpoint_id === endpoint.id) {
          sessionIds.add(isRow.session_id);
        }
      }

      // Gather unredeemed pairing links for this (device, env, endpoint)
      const pairingLinkIds = new Set<string>();
      if (initial.existing?.last_pairing_link_id) {
        pairingLinkIds.add(initial.existing.last_pairing_link_id);
      }
      for (const sess of this.db.listOnboardSessions({ deviceId: device.id })) {
        const sr = this.db.getOnboardSessionRoute(sess.id, env.id, endpoint.id);
        if (sr?.last_pairing_link_id) pairingLinkIds.add(sr.last_pairing_link_id);
        this.sessionPollCache.delete(sess.id);
      }
      for (const ml of this.db.listMintedPairingLinks({
        envId: env.id,
        deviceId: device.id,
        endpointId: endpoint.id,
        onlyActive: true,
      })) {
        pairingLinkIds.add(ml.pairing_link_id);
      }

      // Verify none of the targeted sessions are protected before revoking
      for (const sid of sessionIds) {
        if (this.db.isProtectedSession(env.id, sid)) {
          throw new CoreError(
            'CONFLICT',
            'session_protected',
            `Session ${sid} on "${env.label}" is protected; unprotect it before revoking this route`,
            409,
          );
        }
      }

      const routeLink = this.db.markDeviceRouteLinkRevoked(
        device.id,
        env.id,
        endpoint.id,
        lockedNowIso,
      );

      const revokedPairingLinkIds: string[] = [];
      const revokedSessionIds: string[] = [];
      let queuedOffline = false;

      if (env.online === 1) {
        try {
          const controlUrl = this.reconciler.resolveControlUrl(env);
          const { auth } = await this.reconciler.getValidAuthContext(env);

          // Revoke any unredeemed pairing links for this specific route
          for (const plId of pairingLinkIds) {
            this.cancelAutoRevoke(env.id, plId);
            try {
              await this.t3Client.revokePairingLink(controlUrl, auth, plId);
              this.db.markMintedPairingLinkRevoked(env.id, plId);
              this.db.completePendingPairingLinkRevoke(env.id, plId);
              revokedPairingLinkIds.push(plId);
            } catch {
              this.db.enqueuePendingAction({
                envId: env.id,
                actionType: 'revoke_pairing_link',
                payload: { pairingLinkId: plId, deviceId: device.id, endpointId: endpoint.id },
                createdBy: `route-revoke:${actor.id}`,
              });
              queuedOffline = true;
            }
          }

          // Also discover any live route-tagged session on host matching this endpoint for this device
          const approvedEndpoints = orderApprovedEndpointsForHuman(
            this.db.listEnvironmentEndpoints(env.id),
          );
          try {
            const snap = await this.t3Client.getAuthAccessSnapshot(env.primary_url, auth);
            for (const s of snap.clientSessions) {
              const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
              if (
                !sid ||
                sid === env.dpop_session_id ||
                s['current'] === true ||
                this.db.isProtectedSession(env.id, sid)
              ) {
                continue;
              }
              const client =
                s['client'] && typeof s['client'] === 'object'
                  ? (s['client'] as Record<string, unknown>)
                  : null;
              const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;
              if (extractDeviceIdFromLabel(clientLabel) === device.id) {
                const labelEp = matchEndpointFromClientLabel(clientLabel, approvedEndpoints);
                if (labelEp && labelEp.id === endpoint.id) {
                  sessionIds.add(sid);
                }
              }
            }
          } catch {
            // Proceed with tracked sessionIds
          }

          for (const sid of sessionIds) {
            if (sid === env.dpop_session_id || this.db.isProtectedSession(env.id, sid)) continue;
            try {
              await this.t3Client.revokeClientSession(env.primary_url, auth, sid);
              this.db.markIssuedSessionRevoked(env.id, sid);
              revokedSessionIds.push(sid);
            } catch {
              this.enqueueOrMergeRevokeSession(env.id, device.id, [sid], actor.id, {
                deviceLabel: device.label,
              });
              queuedOffline = true;
            }
          }
        } catch {
          for (const plId of pairingLinkIds) {
            this.cancelAutoRevoke(env.id, plId);
            this.db.enqueuePendingAction({
              envId: env.id,
              actionType: 'revoke_pairing_link',
              payload: { pairingLinkId: plId, deviceId: device.id, endpointId: endpoint.id },
              createdBy: `route-revoke:${actor.id}`,
            });
          }
          if (sessionIds.size > 0) {
            this.enqueueOrMergeRevokeSession(env.id, device.id, sessionIds, actor.id, {
              deviceLabel: device.label,
            });
          }
          queuedOffline = true;
        }
      } else {
        for (const plId of pairingLinkIds) {
          this.cancelAutoRevoke(env.id, plId);
          this.db.enqueuePendingAction({
            envId: env.id,
            actionType: 'revoke_pairing_link',
            payload: { pairingLinkId: plId, deviceId: device.id, endpointId: endpoint.id },
            createdBy: `route-revoke:${actor.id}`,
          });
        }
        if (sessionIds.size > 0) {
          this.enqueueOrMergeRevokeSession(env.id, device.id, sessionIds, actor.id, {
            deviceLabel: device.label,
          });
        }
        queuedOffline = true;
      }

      // Check remaining paired routes for (device, env): if none remain linked, step device_env_links out of LINKED
      const remainingLinkedRoutes = this.db
        .listDeviceRouteLinks({ deviceId: device.id, envId: env.id, state: 'LINKED' });
      const remainingActiveIssued = this.db
        .listIssuedSessions({ envId: env.id, deviceId: device.id, onlyActive: true })
        .filter((s) => !revokedSessionIds.includes(s.session_id) && s.endpoint_id !== endpoint.id);
      const existingEnvLink = this.db.getDeviceEnvLink(device.id, env.id);
      if (
        existingEnvLink?.state === 'LINKED' &&
        remainingLinkedRoutes.length === 0 &&
        remainingActiveIssued.length === 0
      ) {
        this.db.upsertDeviceEnvLink({
          deviceId: device.id,
          envId: env.id,
          desiredProfile: existingEnvLink.desired_profile,
          linkedProfile: null,
          state: env.online === 1 ? 'PENDING_SYNC' : 'OFFLINE_WAIT',
          approvalStatus: existingEnvLink.approval_status,
          updatedAt: lockedNowIso,
        });
      }

      this.audit.record({
        actor: actor.id,
        action: 'device.route.revoke',
        target: `${device.id}:${env.id}:${endpoint.id}`,
        outcome: 'ok',
        detail: {
          deviceId: device.id,
          deviceLabel: device.label,
          envId: env.id,
          envLabel: env.label,
          endpointId: endpoint.id,
          routeUrl: endpoint.url,
          transportClass: endpoint.transport_class,
          revokedSessionIds,
          revokedPairingLinkIds,
          queuedOffline,
          remainingPairedRouteCount: remainingLinkedRoutes.length,
        },
      });

      return {
        deviceId: device.id,
        envId: env.id,
        endpointId: endpoint.id,
        routeLink,
        revokedSessionIds,
        revokedPairingLinkIds,
        queuedOffline,
        remainingPairedRouteCount: remainingLinkedRoutes.length,
      };
    });
  }

  public planApproveDeviceLink(
    actor: Actor,
    rawDeviceId: string,
    envId: string,
  ): { device: DeviceRecord; env: EnvironmentRecord; existing: DeviceEnvLinkRecord } {
    this.assertOwnerOnlyActor(actor, 'device.link.approve');
    if (this.db.getReconcileFrozen().deviceFanout) {
      throw new CoreError(
        'FORBIDDEN',
        'device_fanout_frozen',
        'Device fan-out is frozen by incident containment; unfreeze via mesh.unfreeze first',
        403,
      );
    }
    const clean = rawDeviceId.trim();
    if (!clean) {
      throw new CoreError('VALIDATION', 'invalid_device_id', 'device id is required', 400);
    }
    const device = this.db.getDeviceById(clean.toLowerCase()) ?? this.db.getDeviceByLabel(clean);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${rawDeviceId}" not found`, 404);
    }
    if (device.revoked_at !== null) {
      throw new CoreError('CONFLICT', 'device_revoked', 'Cannot approve link for revoked device', 409);
    }
    const cleanEnv = envId.trim();
    if (!cleanEnv) {
      throw new CoreError('VALIDATION', 'invalid_payload', 'envId is required', 400);
    }
    const env = this.db.getEnvironmentById(cleanEnv) ?? this.db.getEnvironmentByLabel(cleanEnv);
    if (!env) {
      throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${envId}" not found`, 404);
    }
    if (
      env.status === 'quarantined' ||
      env.status === 'decommissioning' ||
      env.status === 'needs_reauth'
    ) {
      throw new CoreError(
        'CONFLICT',
        'env_not_eligible',
        `Environment "${env.label}" (status: ${env.status}) is not eligible for device link approval`,
        409,
      );
    }
    const existing = this.db.getDeviceEnvLink(device.id, env.id);
    if (!existing) {
      throw new CoreError(
        'NOT_FOUND',
        'device_link_not_found',
        `No device link found for ${device.id} -> ${env.id}`,
        404,
      );
    }
    if (existing.state !== 'PENDING_APPROVAL') {
      throw new CoreError(
        'CONFLICT',
        'invalid_link_state',
        `Cannot approve link in state "${existing.state}"; link must be in PENDING_APPROVAL`,
        409,
      );
    }
    return { device, env, existing };
  }

  public async handleApproveDeviceLink(actor: Actor, rawDeviceId: string, envId: string) {
    const initial = this.planApproveDeviceLink(actor, rawDeviceId, envId);
    return this.withDeviceLock(initial.device.id, async () => {
      const { device, env, existing } = this.planApproveDeviceLink(actor, initial.device.id, initial.env.id);
      const nowIso = new Date(this.nowFn()).toISOString();
      const nextState: DeviceEnvLinkState = env.online === 1 ? 'PENDING_SYNC' : 'OFFLINE_WAIT';
      const updated = this.db.upsertDeviceEnvLink({
        deviceId: device.id,
        envId: env.id,
        desiredProfile:
          existing.desired_profile === 'none' ? device.default_profile : existing.desired_profile,
        state: nextState,
        approvalStatus: 'approved',
        approvedBy: actor.id,
        updatedAt: nowIso,
      });
      this.audit.record({
        actor: actor.id,
        action: 'device.link.approve',
        target: `${device.id}:${env.id}`,
        outcome: 'ok',
        detail: { state: updated.state, desiredProfile: updated.desired_profile },
      });
      return { link: updated };
    });
  }

  public planDenyDeviceLink(
    actor: Actor,
    rawDeviceId: string,
    envId: string,
  ): { device: DeviceRecord; env: EnvironmentRecord; existing: DeviceEnvLinkRecord } {
    this.assertOwnerOnlyActor(actor, 'device.link.deny');
    const clean = rawDeviceId.trim();
    if (!clean) {
      throw new CoreError('VALIDATION', 'invalid_device_id', 'device id is required', 400);
    }
    const device = this.db.getDeviceById(clean.toLowerCase()) ?? this.db.getDeviceByLabel(clean);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${rawDeviceId}" not found`, 404);
    }
    const cleanEnv = envId.trim();
    if (!cleanEnv) {
      throw new CoreError('VALIDATION', 'invalid_payload', 'envId is required', 400);
    }
    const env = this.db.getEnvironmentById(cleanEnv) ?? this.db.getEnvironmentByLabel(cleanEnv);
    if (!env) {
      throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${envId}" not found`, 404);
    }
    const existing = this.db.getDeviceEnvLink(device.id, env.id);
    if (!existing) {
      throw new CoreError(
        'NOT_FOUND',
        'device_link_not_found',
        `No device link found for ${device.id} -> ${env.id}`,
        404,
      );
    }
    if (existing.state !== 'PENDING_APPROVAL') {
      throw new CoreError(
        'CONFLICT',
        'invalid_link_state',
        `Cannot deny link in state "${existing.state}"; link must be in PENDING_APPROVAL`,
        409,
      );
    }
    return { device, env, existing };
  }

  public async handleDenyDeviceLink(actor: Actor, rawDeviceId: string, envId: string) {
    const initial = this.planDenyDeviceLink(actor, rawDeviceId, envId);
    return this.withDeviceLock(initial.device.id, async () => {
      const { device, env } = this.planDenyDeviceLink(actor, initial.device.id, initial.env.id);
      const nowIso = new Date(this.nowFn()).toISOString();
      const updated = this.db.upsertDeviceEnvLink({
        deviceId: device.id,
        envId: env.id,
        desiredProfile: 'none',
        state: 'DENIED',
        approvalStatus: 'denied',
        approvedBy: actor.id,
        updatedAt: nowIso,
      });
      this.audit.record({
        actor: actor.id,
        action: 'device.link.deny',
        target: `${device.id}:${env.id}`,
        outcome: 'ok',
        detail: { state: updated.state },
      });
      return { link: updated };
    });
  }

  public handleUnfreezeMesh(actor: Actor, body: Record<string, unknown> = {}) {
    this.assertOwnerOnlyActor(actor, 'mesh.unfreeze');
    const current = this.db.getReconcileFrozen();
    const unfreezeDeviceFanout =
      body['deviceFanout'] === undefined ? true : body['deviceFanout'] === true;
    const unfreezePeerLinks =
      body['peerLinks'] === undefined ? true : body['peerLinks'] === true;

    const nextDeviceFanout = unfreezeDeviceFanout ? false : current.deviceFanout;
    const nextPeerLinks = unfreezePeerLinks ? false : current.peerLinks;
    const nextState: ReconcileFrozenState = {
      deviceFanout: nextDeviceFanout,
      peerLinks: nextPeerLinks,
      frozenAt: nextDeviceFanout || nextPeerLinks ? current.frozenAt : null,
      frozenBy: nextDeviceFanout || nextPeerLinks ? current.frozenBy : null,
    };
    this.db.setReconcileFrozen(nextState);
    this.audit.record({
      actor: actor.id,
      action: 'mesh.unfreeze',
      outcome: 'ok',
      detail: {
        previous: current,
        frozen: nextState,
      },
    });
    return { frozen: nextState };
  }

  public async handleDeviceBlastRadius(deviceFilter?: string): Promise<DeviceBlastRadiusReport> {
    return computeDeviceBlastRadius(
      {
        db: this.db,
        fetchLiveSnapshots: (envs) => this.fetchLiveSnapshots(envs),
      },
      deviceFilter,
    );
  }

  private async panicRevokeUnlocked(
    actor: string,
    rawId: string,
    cleanId: string,
    effectiveMeta: { deviceLabel?: string; deletedDevice?: boolean },
  ): Promise<{
    deviceId: string;
    revokedOnline: Array<{ envId: string; sessionId: string }>;
    queuedOfflineHosts: string[];
  }> {
    const envs = this.db.listEnvironments();
    const revokedOnline: Array<{ envId: string; sessionId: string }> = [];
    const queuedOfflineHosts: string[] = [];

    // Also collect any unredeemed pairing link IDs tracked on onboard_session_hosts & onboard_session_routes for this device
    const sessionPairingLinksByEnv = new Map<string, Set<string>>();
    for (const sess of this.db.listOnboardSessions({ deviceId: cleanId })) {
      for (const hr of this.db.listOnboardSessionHosts(sess.id)) {
        if (!hr.last_pairing_link_id) continue;
        const set = sessionPairingLinksByEnv.get(hr.env_id) ?? new Set<string>();
        set.add(hr.last_pairing_link_id);
        sessionPairingLinksByEnv.set(hr.env_id, set);
      }
      for (const rr of this.db.listOnboardSessionRoutes(sess.id)) {
        if (!rr.last_pairing_link_id) continue;
        const set = sessionPairingLinksByEnv.get(rr.env_id) ?? new Set<string>();
        set.add(rr.last_pairing_link_id);
        sessionPairingLinksByEnv.set(rr.env_id, set);
      }
    }

    for (const env of envs) {
      const trackedIds = new Set(
        this.db.listIssuedSessions({ envId: env.id, deviceId: cleanId }).map((r) => r.session_id),
      );

      if (env.online !== 1) {
        this.db.expeditePendingPairingLinkRevokesForDevice(env.id, cleanId);
        this.enqueueOrMergeRevokeSession(env.id, cleanId, trackedIds, actor, effectiveMeta);
        queuedOfflineHosts.push(env.id);
        continue;
      }

      // Immediately revoke any unredeemed pairing links for this panic-revoked device on online host
      const revokedLinkIds = new Set<string>();
      for (const openAction of this.db.listPendingActions(true, env.id)) {
        if (openAction.action_type !== 'revoke_pairing_link') continue;
        try {
          const p = JSON.parse(openAction.payload_json) as Record<string, unknown>;
          if (p['deviceId'] !== cleanId || typeof p['pairingLinkId'] !== 'string') continue;
          const plId = p['pairingLinkId'];
          revokedLinkIds.add(plId);
          this.cancelAutoRevoke(env.id, plId);
          const { auth } = await this.reconciler.getValidAuthContext(env);
          await this.t3Client.revokePairingLink(this.reconciler.resolveControlUrl(env), auth, plId);
          this.db.markMintedPairingLinkRevoked(env.id, plId);
          this.db.markPendingActionCompleted(openAction.id);
        } catch {
          this.db.expeditePendingPairingLinkRevokesForDevice(env.id, cleanId);
        }
      }
      for (const plId of sessionPairingLinksByEnv.get(env.id) ?? []) {
        if (revokedLinkIds.has(plId)) continue;
        this.cancelAutoRevoke(env.id, plId);
        try {
          const { auth } = await this.reconciler.getValidAuthContext(env);
          await this.t3Client.revokePairingLink(this.reconciler.resolveControlUrl(env), auth, plId);
          this.db.markMintedPairingLinkRevoked(env.id, plId);
        } catch {
          // Best-effort cleanup of session pairing link
        }
      }

      try {
        const { auth } = await this.reconciler.getValidAuthContext(env);
        const snap = await this.t3Client.getAuthAccessSnapshot(env.primary_url, auth);
        const toRevoke = new Set<string>();

        for (const s of snap.clientSessions) {
          const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
          if (
            !sid ||
            sid === env.dpop_session_id ||
            s['current'] === true ||
            this.db.isProtectedSession(env.id, sid)
          ) {
            continue;
          }
          const client =
            s['client'] && typeof s['client'] === 'object'
              ? (s['client'] as Record<string, unknown>)
              : null;
          const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;
          const suffix = extractDeviceIdFromLabel(clientLabel);
          if (
            trackedIds.has(sid) ||
            suffix === cleanId ||
            sid === rawId ||
            (clientLabel !== null && clientLabel.trim().toLowerCase() === cleanId)
          ) {
            toRevoke.add(sid);
          }
        }

        for (const sid of toRevoke) {
          try {
            await this.t3Client.revokeClientSession(env.primary_url, auth, sid);
            this.db.markIssuedSessionRevoked(env.id, sid);
            revokedOnline.push({ envId: env.id, sessionId: sid });
          } catch {
            // Queue failed individual revoke instead of aborting remaining sessions
            this.enqueueOrMergeRevokeSession(env.id, cleanId, [sid], actor, effectiveMeta);
            if (!queuedOfflineHosts.includes(env.id)) {
              queuedOfflineHosts.push(env.id);
            }
          }
        }
      } catch {
        // Host went offline mid-revoke: queue durably
        this.enqueueOrMergeRevokeSession(env.id, cleanId, trackedIds, actor, effectiveMeta);
        if (!queuedOfflineHosts.includes(env.id)) {
          queuedOfflineHosts.push(env.id);
        }
      }
    }

    this.audit.record({
      actor,
      action: 'security.panic_revoke',
      target: cleanId,
      outcome: 'ok',
      detail: {
        revokedOnlineCount: revokedOnline.length,
        queuedOfflineHosts,
      },
    });

    return { deviceId: cleanId, revokedOnline, queuedOfflineHosts };
  }

  public async handlePanicRevoke(
    actor: string,
    deviceId: string,
    meta?: { deviceLabel?: string; deletedDevice?: boolean },
  ): Promise<{
    deviceId: string;
    revokedOnline: Array<{ envId: string; sessionId: string }>;
    queuedOfflineHosts: string[];
  }> {
    const rawId = deviceId.trim();
    if (!rawId) {
      throw new RedactedError('invalid_device_id', 'deviceId is required', 400);
    }
    const matchedByLabel = this.db.getDeviceByLabel(rawId);
    const cleanId = (matchedByLabel?.id ?? rawId).toLowerCase();
    const deviceRecord = matchedByLabel ?? this.db.getDeviceById(cleanId);
    const effectiveMeta: { deviceLabel?: string; deletedDevice?: boolean } = {
      ...(meta?.deviceLabel || deviceRecord?.label
        ? { deviceLabel: meta?.deviceLabel ?? deviceRecord?.label }
        : {}),
      ...(meta?.deletedDevice ? { deletedDevice: true } : {}),
    };

    // Synchronously tombstone device, revoke open onboard_sessions, and mark device_env_links
    // REVOKED BEFORE awaiting withDeviceLock so any in-flight slow mint sees revocation immediately!
    const nowIso = new Date(this.nowFn()).toISOString();
    this.db.transaction(() => {
      if (deviceRecord) {
        this.db.markDeviceRevoked(cleanId, nowIso);
      }
      this.db.revokeOpenOnboardSessionsForDevice(cleanId, nowIso);
      this.db.markDeviceEnvLinksRevoked(cleanId, nowIso);
      this.db.markDeviceRouteLinksRevoked(cleanId, nowIso);
    });

    return this.withDeviceLock(cleanId, () =>
      this.panicRevokeUnlocked(actor, rawId, cleanId, effectiveMeta),
    );
  }

  public async planDeleteDevice(
    rawDeviceId: string,
    opts?: { revokeSessions?: boolean; unprotectProtectedSessions?: boolean },
  ): Promise<{
    device: DeviceRecord;
    blastEntry: DeviceBlastRadiusEntry | null;
    activeSessionCount: number;
    hasActiveSessions: boolean;
    hasOpenRevokeSessionPending: boolean;
    unreachableOnlineEnvIds: string[];
    offlineEnvIds: string[];
    revokeSessions: boolean;
    unprotectProtectedSessions: boolean;
    blockedReason:
      | 'device_has_protected_sessions'
      | 'device_host_unreachable'
      | 'device_has_active_sessions'
      | null;
  }> {
    const raw = rawDeviceId.trim();
    if (!raw) {
      throw new CoreError('VALIDATION', 'invalid_device_id', 'device id is required', 400);
    }
    const device = this.db.getDeviceById(raw.toLowerCase()) ?? this.db.getDeviceByLabel(raw);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${raw}" not found`, 404);
    }

    const envs = this.db.listEnvironments();
    const { snapshots, unreachableOnlineEnvIds } = await this.fetchLiveSnapshotsWithErrors(envs);
    const report = await computeDeviceBlastRadius(
      {
        db: this.db,
        fetchLiveSnapshots: async () => snapshots,
      },
      device.id,
    );
    const blastEntry = report.devices.find((d) => d.deviceId === device.id) ?? null;

    const activeSessionCount = blastEntry?.sessionIds.length ?? 0;
    const hasActiveSessions = activeSessionCount > 0;
    const hasOpenRevokeSessionPending = this.db.listPendingActions(true).some((action) => {
      if (action.action_type !== 'revoke_session') return false;
      try {
        const p = JSON.parse(action.payload_json) as Record<string, unknown>;
        return typeof p['deviceId'] === 'string' && p['deviceId'].trim().toLowerCase() === device.id;
      } catch {
        return false;
      }
    });
    const offlineEnvIds = envs
      .filter((e) => e.status !== 'decommissioning' && e.online !== 1)
      .map((e) => e.id);
    const revokeSessions = Boolean(opts?.revokeSessions);
    const unprotectProtectedSessions = Boolean(opts?.unprotectProtectedSessions);

    let blockedReason:
      | 'device_has_protected_sessions'
      | 'device_host_unreachable'
      | 'device_has_active_sessions'
      | null = null;
    if (blastEntry?.protected && !unprotectProtectedSessions) {
      blockedReason = 'device_has_protected_sessions';
    } else if (blastEntry?.protected && unprotectProtectedSessions && !revokeSessions) {
      blockedReason = 'device_has_active_sessions';
    } else if (!revokeSessions && unreachableOnlineEnvIds.length > 0) {
      blockedReason = 'device_host_unreachable';
    } else if (!revokeSessions && hasActiveSessions) {
      blockedReason = 'device_has_active_sessions';
    }

    return {
      device,
      blastEntry,
      activeSessionCount,
      hasActiveSessions,
      hasOpenRevokeSessionPending,
      unreachableOnlineEnvIds,
      offlineEnvIds,
      revokeSessions,
      unprotectProtectedSessions,
      blockedReason,
    };
  }

  public async handleDeleteDevice(
    actor: string,
    rawDeviceId: string,
    opts?: { revokeSessions?: boolean; unprotectProtectedSessions?: boolean },
  ): Promise<{
    deleted: true;
    device: {
      id: string;
      label: string;
      surface: DeviceSurface;
      defaultProfile: ScopeProfile;
    };
    revokedOnline: Array<{ envId: string; sessionId: string }>;
    queuedOfflineHosts: string[];
  }> {
    const plan = await this.planDeleteDevice(rawDeviceId, opts);
    const { device, blastEntry } = plan;

    if (plan.blockedReason === 'device_has_protected_sessions') {
      throw new CoreError(
        'CONFLICT',
        'device_has_protected_sessions',
        'Device holds protected session(s); unprotect them before removing this device',
        409,
      );
    }

    if (plan.blockedReason === 'device_host_unreachable') {
      throw new CoreError(
        'CONFLICT',
        'device_host_unreachable',
        'Cannot verify 0 active sessions while online host(s) are unreachable; retry when reachable or pass revokeSessions: true',
        409,
      );
    }

    if (plan.blockedReason === 'device_has_active_sessions') {
      throw new CoreError(
        'CONFLICT',
        'device_has_active_sessions',
        'Device still has active session(s) on fleet hosts; pass revokeSessions: true to revoke sessions and remove, or run device.panic_revoke first',
        409,
      );
    }

    // Revoke open onboard_sessions immediately before acquiring lock so concurrent mint aborts
    const nowIso = new Date(this.nowFn()).toISOString();
    this.db.revokeOpenOnboardSessionsForDevice(device.id, nowIso);

    return this.withDeviceLock(device.id, async () => {
      // P2-3: Re-verify active sessions / protected state inside the device mutex to close
      // any race window where a pairing completed between the outer plan and acquiring the lock.
      const lockedPlan = await this.planDeleteDevice(device.id, opts);
      if (lockedPlan.blockedReason === 'device_has_protected_sessions') {
        throw new CoreError(
          'CONFLICT',
          'device_has_protected_sessions',
          'Device holds protected session(s); unprotect them before removing this device',
          409,
        );
      }
      if (lockedPlan.blockedReason === 'device_host_unreachable') {
        throw new CoreError(
          'CONFLICT',
          'device_host_unreachable',
          'Cannot verify 0 active sessions while online host(s) are unreachable; retry when reachable or pass revokeSessions: true',
          409,
        );
      }
      if (lockedPlan.blockedReason === 'device_has_active_sessions') {
        throw new CoreError(
          'CONFLICT',
          'device_has_active_sessions',
          'Device still has active session(s) on fleet hosts; pass revokeSessions: true to revoke sessions and remove, or run device.panic_revoke first',
          409,
        );
      }
      const lockedBlastEntry = lockedPlan.blastEntry ?? blastEntry;
      if (lockedBlastEntry?.protected && lockedPlan.unprotectProtectedSessions && lockedPlan.revokeSessions) {
        for (const envRow of lockedBlastEntry.environments) {
          for (const sid of envRow.protectedSessionIds) {
            this.handleRemoveProtectedSession(actor, envRow.envId, sid);
          }
        }
      }

      let revokedOnline: Array<{ envId: string; sessionId: string }> = [];
      let queuedOfflineHosts: string[] = [];

      if (plan.revokeSessions && this.db.listEnvironments().length > 0) {
        this.db.transaction(() => {
          this.db.markDeviceRevoked(device.id, nowIso);
          this.db.revokeOpenOnboardSessionsForDevice(device.id, nowIso);
          this.db.markDeviceEnvLinksRevoked(device.id, nowIso);
          this.db.markDeviceRouteLinksRevoked(device.id, nowIso);
        });
        const panicRes = await this.panicRevokeUnlocked(actor, device.id, device.id, {
          deviceLabel: device.label,
          deletedDevice: true,
        });
        revokedOnline = panicRes.revokedOnline;
        queuedOfflineHosts = panicRes.queuedOfflineHosts;
      }

      // Always clean up any open revoke_pairing_link pending actions and local auto-revoke timers
      // so a removed device's unredeemed QR code cannot be redeemed afterward.
      for (const env of this.db.listEnvironments()) {
        const openActions = this.db.listPendingActions(true, env.id);
        for (const openAction of openActions) {
          if (openAction.action_type !== 'revoke_pairing_link') continue;
          let pairingLinkId: string | null = null;
          try {
            const p = JSON.parse(openAction.payload_json) as Record<string, unknown>;
            if (
              typeof p['deviceId'] === 'string' &&
              p['deviceId'].trim().toLowerCase() === device.id &&
              typeof p['pairingLinkId'] === 'string' &&
              p['pairingLinkId'].trim() !== ''
            ) {
              pairingLinkId = p['pairingLinkId'].trim();
            }
          } catch {
            pairingLinkId = null;
          }
          if (!pairingLinkId) continue;

          this.cancelAutoRevoke(env.id, pairingLinkId);
          if (env.online === 1) {
            try {
              const { auth } = await this.reconciler.getValidAuthContext(env);
              await this.t3Client.revokePairingLink(
                this.reconciler.resolveControlUrl(env),
                auth,
                pairingLinkId,
              );
              this.db.markMintedPairingLinkRevoked(env.id, pairingLinkId);
              this.db.markPendingActionCompleted(openAction.id);
            } catch {
              this.db.expeditePendingPairingLinkRevokesForDevice(env.id, device.id);
            }
          } else {
            this.db.expeditePendingPairingLinkRevokesForDevice(env.id, device.id);
          }
        }
      }

      // Annotate any remaining open revoke_session or revoke_pairing_link actions for this device
      // before deleting the devices row so Blast Radius never synthesizes raw-hex ghost rows.
      for (const openAction of this.db.listPendingActions(true)) {
        if (
          openAction.action_type !== 'revoke_session' &&
          openAction.action_type !== 'revoke_pairing_link'
        ) {
          continue;
        }
        let existingPayload: Record<string, unknown> | null = null;
        try {
          const parsed = JSON.parse(openAction.payload_json) as unknown;
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            existingPayload = parsed as Record<string, unknown>;
          }
        } catch {
          existingPayload = null;
        }
        if (!existingPayload) continue;
        const payloadDeviceId =
          typeof existingPayload['deviceId'] === 'string'
            ? existingPayload['deviceId'].trim().toLowerCase()
            : '';
        if (payloadDeviceId !== device.id) continue;

        if (openAction.action_type === 'revoke_session') {
          this.db.updatePendingActionPayload(openAction.id, {
            ...existingPayload,
            deviceLabel: device.label,
            deletedDevice: true,
          });
        } else {
          this.db.updatePendingActionPayload(openAction.id, {
            ...existingPayload,
            deletedDevice: true,
          });
        }
      }

      this.db.deleteDevice(device.id);

      this.audit.record({
        actor,
        action: 'device.delete',
        target: device.id,
        outcome: 'ok',
        detail: {
          label: device.label,
          surface: device.surface,
          revokeSessions: plan.revokeSessions,
          unprotectProtectedSessions: plan.unprotectProtectedSessions,
          revokedOnlineCount: revokedOnline.length,
          queuedOfflineHosts,
        },
      });

      return {
        deleted: true as const,
        device: {
          id: device.id,
          label: device.label,
          surface: device.surface,
          defaultProfile: device.default_profile,
        },
        revokedOnline,
        queuedOfflineHosts,
      };
    });
  }

  /**
   * Safe Fleet Lockdown (SPEC P1-1, hardened per P2-4 & P3-8):
   * NEVER calls /api/auth/clients/revoke-others.
   * Preserves ONLY: hub `sid` / `current === true`, `protected_sessions`, and attributed live
   * peer-link sessions (never arbitrary unknown `mcp-client` tokens).
   * Also revokes unredeemed `pairingLinks[].id` in the snapshot, and wraps each revoke in its
   * own try/catch so one 404/403 never stalls the rest of the host!
   */
  public async handleLockdown(
    actor: string,
    body: Record<string, unknown>,
  ): Promise<{
    dryRun: boolean;
    includePeerLinks: boolean;
    revoked: Array<{ envId: string; envLabel: string; sessionId: string; clientLabel: string | null }>;
    revokedPairingLinks: Array<{ envId: string; envLabel: string; pairingLinkId: string }>;
    revokedOnboardSessionCount: number;
    reconcileFrozen: ReconcileFrozenState;
    preserved: Array<{ envId: string; envLabel: string; sessionId: string; reason: string }>;
    errors: Array<{ envId: string; targetId: string; kind: 'session' | 'pairing_link'; error: string }>;
    queuedOfflineHosts: string[];
  }> {
    const dryRun = body['dryRun'] === true;
    const includePeerLinks = body['includePeerLinks'] === true;
    const envs = this.db.listEnvironments();
    const nowIso = new Date(this.nowFn()).toISOString();

    let revokedOnboardSessionCount = this.db.countOpenOnboardSessions(nowIso);
    let reconcileFrozen = this.db.getReconcileFrozen();

    if (!dryRun) {
      // Build set of protected (device_id:env_id) keys to preserve in device_env_links
      const protectedDeviceEnvKeys = new Set<string>();
      const protectedRows = this.db.listProtectedSessions();
      if (protectedRows.length > 0) {
        const issued = this.db.listIssuedSessions({ onlyActive: true });
        const issuedByEnvSid = new Map(issued.map((r) => [`${r.env_id}:${r.session_id}`, r]));
        for (const p of protectedRows) {
          const match = issuedByEnvSid.get(`${p.env_id}:${p.session_id}`);
          if (match?.device_id) {
            protectedDeviceEnvKeys.add(`${match.device_id}:${p.env_id}`);
          }
        }
      }

      this.db.transaction(() => {
        const existingFrozen = this.db.getReconcileFrozen();
        reconcileFrozen = {
          deviceFanout: true,
          peerLinks: includePeerLinks ? true : existingFrozen.peerLinks,
          frozenAt: nowIso,
          frozenBy: actor,
        };
        this.db.setReconcileFrozen(reconcileFrozen);
        revokedOnboardSessionCount = this.db.revokeAllOpenOnboardSessions(nowIso);
        this.db.markAllDeviceEnvLinksRevoked(nowIso, protectedDeviceEnvKeys);
        this.db.markAllDeviceRouteLinksRevoked(nowIso, protectedDeviceEnvKeys);
      });
    }

    const revoked: Array<{
      envId: string;
      envLabel: string;
      sessionId: string;
      clientLabel: string | null;
    }> = [];
    const revokedPairingLinks: Array<{
      envId: string;
      envLabel: string;
      pairingLinkId: string;
    }> = [];
    const preserved: Array<{
      envId: string;
      envLabel: string;
      sessionId: string;
      reason: string;
    }> = [];
    const errors: Array<{
      envId: string;
      targetId: string;
      kind: 'session' | 'pairing_link';
      error: string;
    }> = [];
    const queuedOfflineHosts: string[] = [];

    for (const env of envs) {
      if (env.online !== 1) {
        if (!dryRun) {
          this.db.enqueuePendingAction({
            envId: env.id,
            actionType: 'revoke_all_non_protected',
            payload: { mode: 'lockdown', includePeerLinks },
            createdBy: actor,
          });
        }
        queuedOfflineHosts.push(env.id);
        continue;
      }

      try {
        const { auth } = await this.reconciler.getValidAuthContext(env);
        const snap = await this.t3Client.getAuthAccessSnapshot(env.primary_url, auth);
        const attributedPeers = getAttributedLivePeerSessionIds(this.db, env.id);

        for (const s of snap.clientSessions) {
          const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
          if (!sid) continue;
          const client =
            s['client'] && typeof s['client'] === 'object'
              ? (s['client'] as Record<string, unknown>)
              : null;
          const clientLabel = typeof client?.['label'] === 'string' ? client['label'] : null;

          if (sid === env.dpop_session_id || s['current'] === true) {
            preserved.push({ envId: env.id, envLabel: env.label, sessionId: sid, reason: 'hub_session' });
            continue;
          }
          if (this.db.isProtectedSession(env.id, sid)) {
            preserved.push({
              envId: env.id,
              envLabel: env.label,
              sessionId: sid,
              reason: 'protected_session',
            });
            continue;
          }
          if (!includePeerLinks && attributedPeers.has(sid)) {
            preserved.push({
              envId: env.id,
              envLabel: env.label,
              sessionId: sid,
              reason: 'peer_link',
            });
            continue;
          }

          if (!dryRun) {
            try {
              await this.t3Client.revokeClientSession(env.primary_url, auth, sid);
              this.db.markIssuedSessionRevoked(env.id, sid);
              revoked.push({ envId: env.id, envLabel: env.label, sessionId: sid, clientLabel });
            } catch (err) {
              errors.push({
                envId: env.id,
                targetId: sid,
                kind: 'session',
                error: sanitizeErrorMessage(err),
              });
            }
          } else {
            revoked.push({ envId: env.id, envLabel: env.label, sessionId: sid, clientLabel });
          }
        }

        // Also revoke all unredeemed pairingLinks in the snapshot (P2-4)
        for (const p of snap.pairingLinks) {
          const linkId = typeof p['id'] === 'string' ? p['id'] : null;
          if (!linkId) continue;
          if (!dryRun) {
            try {
              await this.t3Client.revokePairingLink(env.primary_url, auth, linkId);
              revokedPairingLinks.push({ envId: env.id, envLabel: env.label, pairingLinkId: linkId });
            } catch (err) {
              errors.push({
                envId: env.id,
                targetId: linkId,
                kind: 'pairing_link',
                error: sanitizeErrorMessage(err),
              });
            }
          } else {
            revokedPairingLinks.push({ envId: env.id, envLabel: env.label, pairingLinkId: linkId });
          }
        }
      } catch {
        if (!dryRun) {
          this.db.enqueuePendingAction({
            envId: env.id,
            actionType: 'revoke_all_non_protected',
            payload: { mode: 'lockdown', includePeerLinks },
            createdBy: actor,
          });
        }
        queuedOfflineHosts.push(env.id);
      }
    }

    if (!dryRun) {
      this.audit.record({
        actor,
        action: 'security.lockdown',
        outcome: 'ok',
        detail: {
          includePeerLinks,
          revokedCount: revoked.length,
          revokedPairingLinkCount: revokedPairingLinks.length,
          revokedOnboardSessionCount,
          reconcileFrozen,
          preservedCount: preserved.length,
          errorCount: errors.length,
          queuedOfflineHosts,
        },
      });
    }

    return {
      dryRun,
      includePeerLinks,
      revoked,
      revokedPairingLinks,
      revokedOnboardSessionCount,
      reconcileFrozen,
      preserved,
      errors,
      queuedOfflineHosts,
    };
  }

  public handleListProtectedSessions(envId?: string) {
    return { protectedSessions: this.db.listProtectedSessions(envId) };
  }

  public handleAddProtectedSession(actor: string, body: Record<string, unknown>) {
    const envId = typeof body['envId'] === 'string' ? body['envId'].trim() : '';
    const sessionId = typeof body['sessionId'] === 'string' ? body['sessionId'].trim() : '';
    const reason =
      typeof body['reason'] === 'string' && body['reason'].trim().length > 0
        ? body['reason'].trim().slice(0, 160)
        : 'Protected service session';

    if (!envId || !sessionId) {
      throw new RedactedError('invalid_payload', 'envId and sessionId are required', 400);
    }
    if (!this.db.getEnvironmentById(envId)) {
      throw new RedactedError('env_not_found', 'Environment not found', 404);
    }

    const record = this.db.addProtectedSession({
      envId,
      sessionId,
      reason,
      createdBy: actor,
    });

    this.audit.record({
      actor,
      action: 'protected_session.add',
      target: `${envId}:${sessionId}`,
      outcome: 'ok',
      detail: { reason },
    });

    return { protectedSession: record };
  }

  public handleRemoveProtectedSession(
    actor: string,
    envId: string,
    sessionId: string,
  ): { removed: boolean } {
    if (!envId || !sessionId) {
      throw new RedactedError('invalid_payload', 'envId and sessionId are required', 400);
    }
    const removed = this.db.removeProtectedSession(envId, sessionId);
    this.audit.record({
      actor,
      action: 'protected_session.remove',
      target: `${envId}:${sessionId}`,
      outcome: 'ok',
      detail: { removed },
    });
    return { removed };
  }

  /**
   * Lost Host action (SPEC P1-7):
   * 1. Quarantines host (status='quarantined', mesh_enabled=0)
   * 2. Revokes all outbound plk: 1 peer sessions held by the lost host across all other hosts
   *    (immediately on online peers, queued in pending_revocations for offline peers)
   * 3. Unlinks inbound edges pointing to the lost host on other peers
   * 4. Revokes human sessions attributed to the lost host (and non-hub/non-protected human
   *    sessions on the lost host itself)
   */
  public async handleLostHost(
    actor: string,
    envId: string,
    body: Record<string, unknown> = {},
  ): Promise<{
    envId: string;
    quarantined: boolean;
    revokedPeerSessions: Array<{ peerEnvId: string; sessionId: string }>;
    unlinkedPeers: string[];
    revokedHumanSessions: Array<{ envId: string; sessionId: string }>;
    revokedAgentTokens: string[];
    queuedPendingActions: number;
  }> {
    const lostEnv = this.db.getEnvironmentById(envId);
    if (!lostEnv) {
      throw new RedactedError('env_not_found', 'Environment not found', 404);
    }

    // Step 1: Quarantine lost host immediately with sticky 'lost_host' quarantine_reason (P1-1),
    // revoke all device_env_links targeting lostEnv, and purge onboard_session_hosts rows (P0-2).
    const lostNowIso = new Date(this.nowFn()).toISOString();
    const affectedSessionHostRows = this.db.listOnboardSessionHostsByEnv(lostEnv.id);
    const affectedSessionRouteRows = this.db.listOnboardSessionRoutesByEnv(lostEnv.id);
    this.db.transaction(() => {
      this.db.updateEnvironmentPolicy(lostEnv.id, {
        status: 'quarantined',
        meshEnabled: false,
        quarantineReason: 'lost_host',
      });
      this.db.markDeviceEnvLinksRevokedForEnv(lostEnv.id, lostNowIso);
      this.db.markDeviceRouteLinksRevokedForEnv(lostEnv.id, lostNowIso);
      this.db.deleteOnboardSessionHostsForEnv(lostEnv.id);
      this.db.deleteOnboardSessionRoutesForEnv(lostEnv.id);
    });
    for (const hr of affectedSessionHostRows) {
      this.sessionPollCache.delete(hr.session_id);
    }
    for (const rr of affectedSessionRouteRows) {
      this.sessionPollCache.delete(rr.session_id);
    }

    // Best-effort revoke any unredeemed pairing links recorded in onboard_session_hosts & onboard_session_routes for lostEnv
    const lostControlUrl = this.reconciler.resolveControlUrl(lostEnv);
    const lostSessionPairingLinkIds = new Set<string>();
    for (const hr of affectedSessionHostRows) {
      if (hr.last_pairing_link_id) {
        lostSessionPairingLinkIds.add(hr.last_pairing_link_id);
      }
    }
    for (const rr of affectedSessionRouteRows) {
      if (rr.last_pairing_link_id) {
        lostSessionPairingLinkIds.add(rr.last_pairing_link_id);
      }
    }
    let lostEnvQueuedPairingRevokes = 0;
    if (lostSessionPairingLinkIds.size > 0) {
      if (lostEnv.online === 1) {
        try {
          const { auth } = await this.reconciler.getValidAuthContext(lostEnv);
          for (const plId of lostSessionPairingLinkIds) {
            this.cancelAutoRevoke(lostEnv.id, plId);
            try {
              await this.t3Client.revokePairingLink(lostControlUrl, auth, plId);
              this.db.markMintedPairingLinkRevoked(lostEnv.id, plId);
              this.db.completePendingPairingLinkRevoke(lostEnv.id, plId);
            } catch {
              this.db.enqueuePendingAction({
                envId: lostEnv.id,
                actionType: 'revoke_pairing_link',
                payload: { pairingLinkId: plId },
                createdBy: `lost-host:${actor}`,
              });
              lostEnvQueuedPairingRevokes += 1;
            }
          }
        } catch {
          for (const plId of lostSessionPairingLinkIds) {
            this.cancelAutoRevoke(lostEnv.id, plId);
            this.db.enqueuePendingAction({
              envId: lostEnv.id,
              actionType: 'revoke_pairing_link',
              payload: { pairingLinkId: plId },
              createdBy: `lost-host:${actor}`,
            });
            lostEnvQueuedPairingRevokes += 1;
          }
        }
      } else {
        for (const plId of lostSessionPairingLinkIds) {
          this.cancelAutoRevoke(lostEnv.id, plId);
          this.db.enqueuePendingAction({
            envId: lostEnv.id,
            actionType: 'revoke_pairing_link',
            payload: { pairingLinkId: plId },
            createdBy: `lost-host:${actor}`,
          });
          lostEnvQueuedPairingRevokes += 1;
        }
      }
    }

    // Step 1b (P1-1): Revoke any active agent_tokens bound to lostEnv's tailscale_stable_id
    // OR whose last_used_ip matches lostEnv's resolved tailnet IP (with cascade revocation!)
    const resolvedIps = new Set<string>();
    const urlsToCheck = [
      lostEnv.primary_url,
      ...this.db.listEnvironmentEndpoints(lostEnv.id).map((ep) => ep.url),
    ];
    const lookupFn = this.dnsLookup ?? defaultDnsLookup;
    for (const rawUrl of new Set(urlsToCheck)) {
      try {
        const u = new URL(rawUrl);
        const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
        if (!host) continue;
        if (net.isIP(host) !== 0) {
          resolvedIps.add(host);
        } else {
          const addrs = await lookupFn(host);
          for (const rec of addrs) {
            if (rec.address) resolvedIps.add(rec.address.toLowerCase());
          }
        }
      } catch {
        // Best-effort IP resolution; never abort Lost Host if DNS is offline
      }
    }

    const revokedAgentTokenSet = new Set<string>();
    const nowIso = new Date().toISOString();
    const nowMs = Date.parse(nowIso);
    const activeTokens = this.db.listAgentTokens(false);
    for (const tok of activeTokens) {
      if (tok.expires_at !== null && Date.parse(tok.expires_at) <= nowMs) continue;
      const matchesStableId =
        lostEnv.tailscale_stable_id !== null &&
        tok.binding_type === 'stable_id' &&
        tok.binding_value === lostEnv.tailscale_stable_id;
      const matchesIp =
        tok.last_used_ip !== null && resolvedIps.has(tok.last_used_ip.toLowerCase());
      if (matchesStableId || matchesIp) {
        const cascade = this.db.revokeAgentTokenCascade(tok.id, actor, nowIso);
        for (const revokedId of cascade.allRevokedIds) {
          revokedAgentTokenSet.add(revokedId);
        }
      }
    }
    const revokedAgentTokens = [...revokedAgentTokenSet];

    const revokedPeerSessions: Array<{ peerEnvId: string; sessionId: string }> = [];
    const unlinkedPeers: string[] = [];
    const revokedHumanSessions: Array<{ envId: string; sessionId: string }> = [];
    let queuedPendingActions = lostEnvQueuedPairingRevokes;

    const otherEnvs = this.db.listEnvironments().filter((e) => e.id !== lostEnv.id);

    // Step 2 & 3: Revoke lostHost -> peer outbound plk:1 sessions AND unlink peer -> lostHost
    // P1-2: Strictly serialize per peer under reconciler.withTargetLock(peer.id) so an in-flight
    // reconciler cycle can NEVER mint a fresh session for lostEnv after this sweep!
    for (const peer of otherEnvs) {
      await this.reconciler.withTargetLock(peer.id, async () => {
        const outEdge = this.db.getMeshEdgeState(lostEnv.id, peer.id);
        const inEdge = this.db.getMeshEdgeState(peer.id, lostEnv.id);
        const trackedPeerSessions = this.db
          .listIssuedSessions({ envId: peer.id, sourceEnvId: lostEnv.id, kind: 'peer-link' })
          .map((r) => r.session_id);

        const candidatePeerSids = new Set<string>(trackedPeerSessions);
        if (outEdge?.target_session_id) candidatePeerSids.add(outEdge.target_session_id);

        if (peer.online === 1) {
          try {
            const { auth } = await this.reconciler.getValidAuthContext(peer);

            // Also discover any live mcp-client session labeled for lostEnv on peer
            try {
              const snap = await this.t3Client.getAuthAccessSnapshot(peer.primary_url, auth);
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
                const client =
                  s['client'] && typeof s['client'] === 'object'
                    ? (s['client'] as Record<string, unknown>)
                    : null;
                const label = typeof client?.['label'] === 'string' ? client['label'] : '';
                if (
                  s['subject'] === 'mcp-client' &&
                  (label === `T3 Code · ${lostEnv.label}` || label === `Link · ${lostEnv.label}`)
                ) {
                  candidatePeerSids.add(sid);
                }
              }
            } catch {
              // Snapshot failed: still revoke all tracked candidate IDs via HTTP
            }

            for (const sid of candidatePeerSids) {
              if (sid === peer.dpop_session_id || this.db.isProtectedSession(peer.id, sid)) continue;
              try {
                await this.t3Client.revokeClientSession(peer.primary_url, auth, sid);
                this.db.markIssuedSessionRevoked(peer.id, sid);
                revokedPeerSessions.push({ peerEnvId: peer.id, sessionId: sid });
              } catch {
                this.db.enqueuePendingAction({
                  envId: peer.id,
                  actionType: 'revoke_peer_session',
                  payload: { sessionId: sid, sourceEnvId: lostEnv.id },
                  createdBy: actor,
                });
                queuedPendingActions += 1;
              }
            }

            // Unlink inbound edge peer -> lostEnv
            if (inEdge && (inEdge.observed_access !== null || inEdge.state === 'CONVERGED')) {
              try {
                const rpc = await this.t3Client.openRpcSession(peer.primary_url, auth);
                try {
                  const unlinkRes = await rpc.unlinkPeer(lostEnv.environment_id);
                  if (unlinkRes.removed) unlinkedPeers.push(peer.id);
                } finally {
                  rpc.close();
                }
              } catch {
                this.db.enqueuePendingAction({
                  envId: peer.id,
                  actionType: 'unlink_peer',
                  payload: { targetEnvId: lostEnv.id, targetT3EnvId: lostEnv.environment_id },
                  createdBy: actor,
                });
                queuedPendingActions += 1;
              }
            }
          } catch {
            for (const sid of candidatePeerSids) {
              this.db.enqueuePendingAction({
                envId: peer.id,
                actionType: 'revoke_peer_session',
                payload: { sessionId: sid, sourceEnvId: lostEnv.id },
                createdBy: actor,
              });
              queuedPendingActions += 1;
            }
            if (inEdge && inEdge.observed_access !== null) {
              this.db.enqueuePendingAction({
                envId: peer.id,
                actionType: 'unlink_peer',
                payload: { targetEnvId: lostEnv.id, targetT3EnvId: lostEnv.environment_id },
                createdBy: actor,
              });
              queuedPendingActions += 1;
            }
          }
        } else {
          for (const sid of candidatePeerSids) {
            this.db.enqueuePendingAction({
              envId: peer.id,
              actionType: 'revoke_peer_session',
              payload: { sessionId: sid, sourceEnvId: lostEnv.id },
              createdBy: actor,
            });
            queuedPendingActions += 1;
          }
          if (inEdge && inEdge.observed_access !== null) {
            this.db.enqueuePendingAction({
              envId: peer.id,
              actionType: 'unlink_peer',
              payload: { targetEnvId: lostEnv.id, targetT3EnvId: lostEnv.environment_id },
              createdBy: actor,
            });
            queuedPendingActions += 1;
          }
        }

        if (outEdge) {
          this.db.upsertMeshEdgeState({
            sourceEnvId: lostEnv.id,
            targetEnvId: peer.id,
            desiredAccess: 'none',
            observedAccess: null,
            targetSessionId: null,
            state: 'QUARANTINED',
            observedExpiresAt: null,
          });
        }
        if (inEdge) {
          this.db.upsertMeshEdgeState({
            sourceEnvId: peer.id,
            targetEnvId: lostEnv.id,
            desiredAccess: 'none',
            observedAccess: null,
            targetSessionId: null,
            state: 'QUARANTINED',
            observedExpiresAt: null,
          });
        }
      });
    }

    // Step 4a: If a deviceId is provided (or matches lostEnv label), panic-revoke that device fleet-wide
    const explicitDeviceId =
      typeof body['deviceId'] === 'string' && body['deviceId'].trim()
        ? body['deviceId'].trim().toLowerCase()
        : null;
    if (explicitDeviceId) {
      const panicRes = await this.handlePanicRevoke(actor, explicitDeviceId);
      for (const r of panicRes.revokedOnline) {
        revokedHumanSessions.push(r);
      }
      queuedPendingActions += panicRes.queuedOfflineHosts.length;
    }

    // Step 4b: Revoke human sessions on the lost host itself (immediately if reachable, else queued)
    if (lostEnv.online === 1) {
      try {
        const { auth } = await this.reconciler.getValidAuthContext(lostEnv);
        const snap = await this.t3Client.getAuthAccessSnapshot(lostEnv.primary_url, auth);
        for (const s of snap.clientSessions) {
          const sid = typeof s['sessionId'] === 'string' ? s['sessionId'] : null;
          if (
            !sid ||
            sid === lostEnv.dpop_session_id ||
            s['current'] === true ||
            this.db.isProtectedSession(lostEnv.id, sid)
          ) {
            continue;
          }
          if (s['subject'] === 'mcp-client') continue;
          try {
            await this.t3Client.revokeClientSession(lostEnv.primary_url, auth, sid);
            this.db.markIssuedSessionRevoked(lostEnv.id, sid);
            revokedHumanSessions.push({ envId: lostEnv.id, sessionId: sid });
          } catch {
            // Continue revoking remaining sessions
          }
        }
      } catch {
        this.db.enqueuePendingAction({
          envId: lostEnv.id,
          actionType: 'revoke_session',
          payload: { mode: 'lockdown', includePeerLinks: false },
          createdBy: actor,
        });
        queuedPendingActions += 1;
      }
    } else {
      this.db.enqueuePendingAction({
        envId: lostEnv.id,
        actionType: 'revoke_session',
        payload: { mode: 'lockdown', includePeerLinks: false },
        createdBy: actor,
      });
      queuedPendingActions += 1;
    }

    this.audit.record({
      actor,
      action: 'security.lost_host',
      target: lostEnv.id,
      outcome: 'ok',
      detail: {
        label: lostEnv.label,
        quarantineReason: 'lost_host',
        revokedPeerSessionCount: revokedPeerSessions.length,
        unlinkedPeers,
        revokedHumanSessionCount: revokedHumanSessions.length,
        revokedAgentTokenIds: revokedAgentTokens,
        queuedPendingActions,
      },
    });

    return {
      envId: lostEnv.id,
      quarantined: true,
      revokedPeerSessions,
      unlinkedPeers,
      revokedHumanSessions,
      revokedAgentTokens,
      queuedPendingActions,
    };
  }

  private enqueueOrMergeRevokeSession(
    envId: string,
    cleanId: string,
    trackedIds: Iterable<string>,
    actor: string,
    meta?: { deviceLabel?: string; deletedDevice?: boolean },
  ): void {
    const incomingTracked = new Set<string>();
    for (const sid of trackedIds) {
      if (typeof sid === 'string' && sid.trim() !== '') {
        incomingTracked.add(sid.trim());
      }
    }

    const openForEnv = this.db.listPendingActions(true, envId);
    const existing = openForEnv.find((action) => {
      if (action.action_type !== 'revoke_session') return false;
      try {
        const p = JSON.parse(action.payload_json) as Record<string, unknown>;
        return typeof p['deviceId'] === 'string' && p['deviceId'].trim().toLowerCase() === cleanId;
      } catch {
        return false;
      }
    });

    if (existing) {
      let existingPayload: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(existing.payload_json) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          existingPayload = parsed as Record<string, unknown>;
        }
      } catch {
        existingPayload = {};
      }
      const mergedSet = new Set<string>();
      if (Array.isArray(existingPayload['trackedSessionIds'])) {
        for (const s of existingPayload['trackedSessionIds']) {
          if (typeof s === 'string' && s.trim() !== '') mergedSet.add(s.trim());
        }
      }
      if (
        typeof existingPayload['sessionId'] === 'string' &&
        existingPayload['sessionId'].trim() !== ''
      ) {
        mergedSet.add(existingPayload['sessionId'].trim());
      }
      for (const s of incomingTracked) {
        mergedSet.add(s);
      }

      const merged: Record<string, unknown> = {
        ...existingPayload,
        deviceId: cleanId,
        trackedSessionIds: [...mergedSet].sort(),
      };
      delete merged['sessionId'];
      if (meta?.deviceLabel) merged['deviceLabel'] = meta.deviceLabel;
      if (meta?.deletedDevice) merged['deletedDevice'] = true;
      this.db.updatePendingActionPayload(existing.id, merged);
      return;
    }

    const payload: Record<string, unknown> = {
      deviceId: cleanId,
      trackedSessionIds: [...incomingTracked].sort(),
      ...(meta?.deviceLabel ? { deviceLabel: meta.deviceLabel } : {}),
      ...(meta?.deletedDevice ? { deletedDevice: true } : {}),
    };
    this.db.enqueuePendingAction({
      envId,
      actionType: 'revoke_session',
      payload,
      createdBy: actor,
    });
  }

  private async fetchLiveSnapshotsWithErrors(
    envs: EnvironmentRecord[],
  ): Promise<{ snapshots: Map<string, AuthAccessSnapshot>; unreachableOnlineEnvIds: string[] }> {
    const snapshots = new Map<string, AuthAccessSnapshot>();
    const unreachableOnlineEnvIds: string[] = [];
    await Promise.all(
      envs
        .filter((e) => e.online === 1)
        .map(async (env) => {
          try {
            const { auth } = await this.reconciler.getValidAuthContext(env);
            const snap = await this.t3Client.getAuthAccessSnapshot(env.primary_url, auth);
            snapshots.set(env.id, snap);
          } catch {
            unreachableOnlineEnvIds.push(env.id);
          }
        }),
    );
    unreachableOnlineEnvIds.sort();
    return { snapshots, unreachableOnlineEnvIds };
  }

  private async fetchLiveSnapshots(
    envs: EnvironmentRecord[],
  ): Promise<Map<string, AuthAccessSnapshot>> {
    return (await this.fetchLiveSnapshotsWithErrors(envs)).snapshots;
  }

  private scheduleAutoRevoke(
    envId: string,
    pairingLinkId: string,
    delayMs: number,
    actor: string,
    pendingActionId?: string,
  ): void {
    const key = `${envId}:${pairingLinkId}`;
    this.cancelAutoRevoke(envId, pairingLinkId);

    const timer = setTimeout(() => {
      this.autoRevokeTimers.delete(key);
      if (this.closed || this.db.isClosed()) return;
      void (async () => {
        if (this.closed || this.db.isClosed()) return;
        let env: EnvironmentRecord | null = null;
        try {
          env = this.db.getEnvironmentById(envId);
        } catch {
          return;
        }
        if (!env || env.online !== 1) return;
        try {
          const { auth } = await this.reconciler.getValidAuthContext(env);
          const targetUrl = this.reconciler.resolveControlUrl(env);
          const res = await this.t3Client.revokePairingLink(targetUrl, auth, pairingLinkId);
          if (this.closed || this.db.isClosed()) return;
          try {
            if (res.revoked) {
              this.db.markMintedPairingLinkRevoked(envId, pairingLinkId);
            }
            if (pendingActionId) {
              this.db.markPendingActionCompleted(pendingActionId);
            } else {
              this.db.completePendingPairingLinkRevoke(envId, pairingLinkId);
            }
            this.audit.record({
              actor: `auto-revoke:${actor}`,
              action: 'onboard.auto_revoke',
              target: `${envId}:${pairingLinkId}`,
              outcome: 'ok',
              detail: { revoked: res.revoked },
            });
          } catch {
            // Guarded against post-db.close() race (H-39)
          }
        } catch (err) {
          if (this.closed || this.db.isClosed()) return;
          try {
            if (pendingActionId) {
              this.db.markPendingActionError(pendingActionId, sanitizeErrorMessage(err));
            }
            this.audit.record({
              actor: `auto-revoke:${actor}`,
              action: 'onboard.auto_revoke',
              target: `${envId}:${pairingLinkId}`,
              outcome: 'error',
              detail: { error: sanitizeErrorMessage(err) },
            });
          } catch {
            // Guarded against post-db.close() race (H-39)
          }
        }
      })();
    }, delayMs);

    timer.unref();
    this.autoRevokeTimers.set(key, timer);
  }

  private cancelAutoRevoke(envId: string, pairingLinkId: string): void {
    const key = `${envId}:${pairingLinkId}`;
    const existing = this.autoRevokeTimers.get(key);
    if (existing) {
      clearTimeout(existing);
      this.autoRevokeTimers.delete(key);
    }
  }
}
