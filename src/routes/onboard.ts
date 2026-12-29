import crypto from 'node:crypto';
import net from 'node:net';
import QRCode from 'qrcode';
import type { AuditLogger } from '../audit.ts';
import { defaultDnsLookup, type DnsLookupFn } from '../auth/url-guard.ts';
import type { HubConfig } from '../config.ts';
import {
  computeDeviceBlastRadius,
  type DeviceBlastRadiusEntry,
  type DeviceBlastRadiusReport,
} from '../core/blast-radius.ts';
import type {
  DeviceRecord,
  DeviceSurface,
  EndpointApprovalStatus,
  EndpointProbeStatus,
  EndpointPurpose,
  EnvironmentRecord,
  HubDatabase,
  ScopeProfile,
} from '../db.ts';
import {
  getAttributedLivePeerSessionIds,
  type MeshReconciler,
} from '../mesh/reconciler.ts';
import { CoreError, type Actor } from '../ops/types.ts';
import { RedactedError, sanitizeErrorMessage } from '../redact.ts';
import type { AuthAccessSnapshot, T3Client } from '../t3/client.ts';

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
const DEFAULT_AUTO_REVOKE_MS = 120_000; // Hard SPEC §3.2: 2-minute auto-revoke

export interface OnboardRoutesDeps {
  config: HubConfig;
  db: HubDatabase;
  audit: AuditLogger;
  t3Client: T3Client;
  reconciler: MeshReconciler;
  dnsLookup?: DnsLookupFn;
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
  private readonly autoRevokeTimers = new Map<string, NodeJS.Timeout>();
  private closed = false;

  constructor(deps: OnboardRoutesDeps) {
    this.config = deps.config;
    this.db = deps.db;
    this.audit = deps.audit;
    this.t3Client = deps.t3Client;
    this.reconciler = deps.reconciler;
    this.dnsLookup = deps.dnsLookup;
  }

  public close(): void {
    this.closed = true;
    for (const timer of this.autoRevokeTimers.values()) {
      clearTimeout(timer);
    }
    this.autoRevokeTimers.clear();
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

    let device: DeviceRecord;
    if (existingDevice) {
      device = existingDevice;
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
      });
    }

    const scopes = [...SCOPE_PROFILES[scopeProfile]];
    const autoRevokeAt = new Date(Date.now() + autoRevokeMs).toISOString();
    const links: MintedHostPairingLink[] = [];
    const allMintedPairingLinkIds: string[] = [];
    const skippedOffline: Array<{ envId: string; label: string; reason: string }> = [];

    for (const env of selectedEnvs) {
      if (env.status === 'quarantined' || env.status === 'decommissioning') {
        skippedOffline.push({ envId: env.id, label: env.label, reason: `status_${env.status}` });
        continue;
      }
      if (env.online !== 1) {
        skippedOffline.push({ envId: env.id, label: env.label, reason: 'host_offline' });
        continue;
      }

      try {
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
        for (const ep of approvedEndpoints) {
          const pt = await this.t3Client.createPairingToken(env.primary_url, auth, {
            label: device.label,
            scopes,
          });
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

          const epPairingUrl = `${ep.url}/pair#token=${encodeURIComponent(pt.credential)}`;
          const epDesktopDeepLink = `t3code://pair?pairingUrl=${encodeURIComponent(epPairingUrl)}`;
          const epMobileNitroDeepLink = `t3code://connections/new?pairingUrl=${encodeURIComponent(epPairingUrl)}`;
          const epQrSvg = await QRCode.toString(epDesktopDeepLink, {
            type: 'svg',
            margin: 1,
            width: 220,
          });
          const epQrDataUrl = `data:image/svg+xml;base64,${Buffer.from(epQrSvg, 'utf8').toString('base64')}`;

          routes.push({
            endpointId: ep.id,
            label: ep.label ?? null,
            url: ep.url,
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
            mobileNitroDeepLink: epMobileNitroDeepLink,
            qrSvg: epQrSvg,
            qrDataUrl: epQrDataUrl,
          });
        }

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
          mobileNitroDeepLink: primaryRoute.mobileNitroDeepLink,
          qrSvg: primaryRoute.qrSvg,
          qrDataUrl: primaryRoute.qrDataUrl,
          expiresAt: primaryRoute.expiresAt,
          autoRevokeAt,
        });
      } catch (err) {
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
        const res = await this.t3Client.revokePairingLink(env.primary_url, auth, pairingLinkId);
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
      cells: Record<
        string,
        { status: 'paired' | 'missing' | 'offline'; sessionIds: string[] }
      >;
    }>;
    sessions: ClassifiedSessionDto[];
    protectedSessions: ReturnType<HubDatabase['listProtectedSessions']>;
    pendingRevocations: ReturnType<HubDatabase['listPendingActions']>;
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
    const coverageMatrix = devices.map((device) => {
      const cells: Record<string, { status: 'paired' | 'missing' | 'offline'; sessionIds: string[] }> = {};
      const missingEnvIds: string[] = [];
      let pairedCount = 0;

      for (const env of eligibleHosts) {
        const liveIds = livePairedByDeviceAndEnv.get(`${device.id}:${env.id}`) ?? [];
        if (liveIds.length > 0) {
          cells[env.id] = { status: 'paired', sessionIds: liveIds };
          pairedCount += 1;
        } else if (env.online !== 1 || !snapshots.has(env.id)) {
          const trackedOffline = issuedList
            .filter((i) => i.env_id === env.id && i.device_id === device.id)
            .map((i) => i.session_id);
          cells[env.id] = { status: 'offline', sessionIds: trackedOffline };
        } else {
          cells[env.id] = { status: 'missing', sessionIds: [] };
          missingEnvIds.push(env.id);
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
    };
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

    const envs = this.db.listEnvironments();
    const revokedOnline: Array<{ envId: string; sessionId: string }> = [];
    const queuedOfflineHosts: string[] = [];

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
      for (const openAction of this.db.listPendingActions(true, env.id)) {
        if (openAction.action_type !== 'revoke_pairing_link') continue;
        try {
          const p = JSON.parse(openAction.payload_json) as Record<string, unknown>;
          if (p['deviceId'] !== cleanId || typeof p['pairingLinkId'] !== 'string') continue;
          const plId = p['pairingLinkId'];
          this.cancelAutoRevoke(env.id, plId);
          const { auth } = await this.reconciler.getValidAuthContext(env);
          await this.t3Client.revokePairingLink(this.reconciler.resolveControlUrl(env), auth, plId);
          this.db.markMintedPairingLinkRevoked(env.id, plId);
          this.db.markPendingActionCompleted(openAction.id);
        } catch {
          this.db.expeditePendingPairingLinkRevokesForDevice(env.id, cleanId);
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

    if (blastEntry?.protected && plan.unprotectProtectedSessions && plan.revokeSessions) {
      for (const envRow of blastEntry.environments) {
        for (const sid of envRow.protectedSessionIds) {
          this.handleRemoveProtectedSession(actor, envRow.envId, sid);
        }
      }
    }

    let revokedOnline: Array<{ envId: string; sessionId: string }> = [];
    let queuedOfflineHosts: string[] = [];

    if (plan.revokeSessions && this.db.listEnvironments().length > 0) {
      const panicRes = await this.handlePanicRevoke(actor, device.id, {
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
      deleted: true,
      device: {
        id: device.id,
        label: device.label,
        surface: device.surface,
        defaultProfile: device.default_profile,
      },
      revokedOnline,
      queuedOfflineHosts,
    };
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
    preserved: Array<{ envId: string; envLabel: string; sessionId: string; reason: string }>;
    errors: Array<{ envId: string; targetId: string; kind: 'session' | 'pairing_link'; error: string }>;
    queuedOfflineHosts: string[];
  }> {
    const dryRun = body['dryRun'] === true;
    const includePeerLinks = body['includePeerLinks'] === true;
    const envs = this.db.listEnvironments();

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
          preservedCount: preserved.length,
          errorCount: errors.length,
          queuedOfflineHosts,
        },
      });
    }

    return { dryRun, includePeerLinks, revoked, revokedPairingLinks, preserved, errors, queuedOfflineHosts };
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

    // Step 1: Quarantine lost host immediately with sticky 'lost_host' quarantine_reason (P1-1)
    this.db.updateEnvironmentPolicy(lostEnv.id, {
      status: 'quarantined',
      meshEnabled: false,
      quarantineReason: 'lost_host',
    });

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
    let queuedPendingActions = 0;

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
