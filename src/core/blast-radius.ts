import type {
  DeviceSurface,
  EnvironmentRecord,
  EnvironmentStatus,
  HubDatabase,
  ScopeProfile,
  TrustTier,
} from '../db.ts';
import type { AuthAccessSnapshot } from '../t3/client.ts';

export type DeviceBlastRole = 'owner' | 'client' | 'mcp-client';

export interface DeviceBlastRadiusEnvEntry {
  envId: string;
  envLabel: string;
  trustTier: TrustTier;
  status: EnvironmentStatus;
  online: boolean;
  source: 'live' | 'cached' | 'pending_only';
  role: DeviceBlastRole;
  roles: DeviceBlastRole[];
  protected: boolean;
  protectedSessionIds: string[];
  protectedReasons: string[];
  sessionIds: string[];
  lastSeenAt: string | null;
  pendingRevocationCount: number;
}

export interface DeviceBlastRadiusEntry {
  deviceKey: string;
  deviceId: string | null;
  label: string;
  surface: DeviceSurface | null;
  defaultProfile: ScopeProfile | null;
  role: DeviceBlastRole;
  roles: DeviceBlastRole[];
  protected: boolean;
  protectedSessionIds: string[];
  highestAccessTier: TrustTier | null;
  hostCount: number;
  onlineHostCount: number;
  offlineHostCount: number;
  sessionIds: string[];
  lastSeenAt: string | null;
  offlinePendingCount: number;
  environments: DeviceBlastRadiusEnvEntry[];
}

export interface DeviceBlastRadiusReport {
  generatedAt: string;
  filter: string | null;
  totalDevices: number;
  devices: DeviceBlastRadiusEntry[];
  device?: DeviceBlastRadiusEntry | null;
}

export interface ComputeDeviceBlastRadiusDeps {
  db: HubDatabase;
  fetchLiveSnapshots: (envs: EnvironmentRecord[]) => Promise<Map<string, AuthAccessSnapshot>>;
  nowFn?: () => number;
}

const TRUST_TIER_RANK: Readonly<Record<TrustTier, number>> = {
  core: 4,
  workstation: 3,
  worker: 2,
  sandbox: 1,
};

const ROLE_RANK: Readonly<Record<DeviceBlastRole, number>> = {
  owner: 3,
  'mcp-client': 2,
  client: 1,
};

function tierRank(tier: TrustTier | null): number {
  return tier ? (TRUST_TIER_RANK[tier] ?? 0) : 0;
}

function highestTier(a: TrustTier | null, b: TrustTier): TrustTier {
  if (!a) return b;
  return tierRank(b) > tierRank(a) ? b : a;
}

function highestRole(roles: Iterable<DeviceBlastRole>): DeviceBlastRole {
  let best: DeviceBlastRole = 'client';
  let bestRank = 0;
  for (const r of roles) {
    const rank = ROLE_RANK[r] ?? 0;
    if (rank > bestRank) {
      best = r;
      bestRank = rank;
    }
  }
  return best;
}

function latestIso(a: string | null, b: string | null): string | null {
  if (!a) return b;
  if (!b) return a;
  const aMs = Date.parse(a);
  const bMs = Date.parse(b);
  if (Number.isNaN(aMs)) return b;
  if (Number.isNaN(bMs)) return a;
  return bMs > aMs ? b : a;
}

function extractDeviceIdSuffix(label: string | null): string | null {
  if (!label) return null;
  const dashMatch = /-([0-9a-f]{4})$/i.exec(label.trim());
  if (dashMatch?.[1]) return dashMatch[1].toLowerCase();
  const dotMatch = /·\s*([0-9a-f]{4})$/i.exec(label.trim());
  if (dotMatch?.[1]) return dotMatch[1].toLowerCase();
  return null;
}

function normalizeLiveSessionRole(
  raw: Record<string, unknown>,
  subject: string | null,
  isPeerLink: boolean,
): DeviceBlastRole {
  const rawRole = typeof raw['role'] === 'string' ? raw['role'].trim().toLowerCase() : '';
  if (rawRole === 'owner' || subject === 'owner') return 'owner';
  if (rawRole === 'mcp-client' || subject === 'mcp-client' || isPeerLink) return 'mcp-client';
  if (rawRole === 'client' || subject === 'client') return 'client';
  return 'client';
}

interface EnvAccumulator {
  env: EnvironmentRecord;
  hasLive: boolean;
  hasCached: boolean;
  roles: Set<DeviceBlastRole>;
  sessionIds: Set<string>;
  protectedSessionIds: Set<string>;
  protectedReasons: Set<string>;
  lastSeenAt: string | null;
  pendingRevocationCount: number;
}

interface DeviceAccumulator {
  deviceKey: string;
  deviceId: string | null;
  label: string;
  surface: DeviceSurface | null;
  defaultProfile: ScopeProfile | null;
  lastSeenAt: string | null;
  offlinePendingCount: number;
  envs: Map<string, EnvAccumulator>;
}

/**
 * Layer 1 Per-Device Incident & Blast-Radius aggregator.
 * Combines live online host snapshots with cached issued_sessions, protected_sessions,
 * and durable pending_revocations without ever blocking on offline hosts.
 */
export async function computeDeviceBlastRadius(
  deps: ComputeDeviceBlastRadiusDeps,
  filterRaw?: string,
): Promise<DeviceBlastRadiusReport> {
  const nowIso = new Date((deps.nowFn ?? Date.now)()).toISOString();
  const filter = typeof filterRaw === 'string' && filterRaw.trim() !== '' ? filterRaw.trim() : null;

  const envs = deps.db.listEnvironments();
  const envById = new Map(envs.map((e) => [e.id, e]));
  const knownDevices = deps.db.listDevices();
  const knownDeviceById = new Map(knownDevices.map((d) => [d.id, d]));
  const issuedActive = deps.db.listIssuedSessions({ onlyActive: true });
  const issuedByKey = new Map(issuedActive.map((i) => [`${i.env_id}:${i.session_id}`, i]));
  const protectedList = deps.db.listProtectedSessions();
  const protectedByKey = new Map(protectedList.map((p) => [`${p.env_id}:${p.session_id}`, p]));
  const edgeStates = deps.db.listMeshEdgeState();
  const peerTargetMap = new Map<string, string>();
  for (const edge of edgeStates) {
    if (edge.target_session_id) {
      peerTargetMap.set(`${edge.target_env_id}:${edge.target_session_id}`, edge.source_env_id);
    }
  }
  const openPending = deps.db.listPendingActions(true);

  // Pre-scan open pending_revocations to identify sessions belonging to already-deleted devices
  // so Step 2 does not materialize duplicate standalone `session:<sid>` orphan entries.
  const deletedPendingSessionKeys = new Set<string>();
  for (const action of openPending) {
    if (action.action_type !== 'revoke_session') continue;
    let payload: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(action.payload_json) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        payload = parsed as Record<string, unknown>;
      }
    } catch {
      payload = {};
    }
    const payloadDeviceId =
      typeof payload['deviceId'] === 'string' && payload['deviceId'].trim() !== ''
        ? payload['deviceId'].trim().toLowerCase()
        : null;
    const isDeletedDevice =
      payload['deletedDevice'] === true ||
      (payloadDeviceId !== null && !knownDeviceById.has(payloadDeviceId));
    if (!isDeletedDevice) continue;

    if (typeof payload['sessionId'] === 'string' && payload['sessionId'].trim() !== '') {
      deletedPendingSessionKeys.add(`${action.env_id}:${payload['sessionId'].trim()}`);
    }
    if (Array.isArray(payload['trackedSessionIds'])) {
      for (const sid of payload['trackedSessionIds']) {
        if (typeof sid === 'string' && sid.trim() !== '') {
          deletedPendingSessionKeys.add(`${action.env_id}:${sid.trim()}`);
        }
      }
    }
  }

  const snapshots = await deps.fetchLiveSnapshots(envs);

  const accByKey = new Map<string, DeviceAccumulator>();
  const sessionToDeviceKey = new Map<string, string>(); // `${envId}:${sessionId}` -> deviceKey

  const ensureDevice = (init: {
    deviceKey: string;
    deviceId: string | null;
    label: string;
    surface?: DeviceSurface | null;
    defaultProfile?: ScopeProfile | null;
    lastSeenAt?: string | null;
  }): DeviceAccumulator => {
    const existing = accByKey.get(init.deviceKey);
    if (existing) {
      if (!existing.deviceId && init.deviceId) existing.deviceId = init.deviceId;
      if (!existing.surface && init.surface) existing.surface = init.surface;
      if (!existing.defaultProfile && init.defaultProfile) existing.defaultProfile = init.defaultProfile;
      if (init.lastSeenAt) existing.lastSeenAt = latestIso(existing.lastSeenAt, init.lastSeenAt);
      return existing;
    }
    const created: DeviceAccumulator = {
      deviceKey: init.deviceKey,
      deviceId: init.deviceId,
      label: init.label,
      surface: init.surface ?? null,
      defaultProfile: init.defaultProfile ?? null,
      lastSeenAt: init.lastSeenAt ?? null,
      offlinePendingCount: 0,
      envs: new Map(),
    };
    accByKey.set(init.deviceKey, created);
    return created;
  };

  const ensureEnvEntry = (dev: DeviceAccumulator, env: EnvironmentRecord): EnvAccumulator => {
    const existing = dev.envs.get(env.id);
    if (existing) return existing;
    const created: EnvAccumulator = {
      env,
      hasLive: false,
      hasCached: false,
      roles: new Set(),
      sessionIds: new Set(),
      protectedSessionIds: new Set(),
      protectedReasons: new Set(),
      lastSeenAt: null,
      pendingRevocationCount: 0,
    };
    dev.envs.set(env.id, created);
    return created;
  };

  // Seed known onboarded human devices so they appear even if currently unpaired or pending-only
  for (const d of knownDevices) {
    ensureDevice({
      deviceKey: d.id,
      deviceId: d.id,
      label: d.label,
      surface: d.surface,
      defaultProfile: d.default_profile,
      lastSeenAt: d.created_at,
    });
  }

  // 1. Live snapshots for online hosts
  for (const env of envs) {
    const snap = snapshots.get(env.id);
    if (!snap) continue;

    for (const raw of snap.clientSessions) {
      const sid = typeof raw['sessionId'] === 'string' ? raw['sessionId'] : null;
      if (!sid) continue;
      // Exclude t3-hub's own DPoP control session
      if (sid === env.dpop_session_id || raw['current'] === true) continue;

      const subject = typeof raw['subject'] === 'string' ? raw['subject'] : null;
      const client =
        raw['client'] && typeof raw['client'] === 'object'
          ? (raw['client'] as Record<string, unknown>)
          : null;
      const clientLabel =
        typeof client?.['label'] === 'string' && client['label'].trim() !== ''
          ? client['label'].trim()
          : null;

      const key = `${env.id}:${sid}`;
      const prot = protectedByKey.get(key) ?? null;
      const issued = issuedByKey.get(key) ?? null;
      const isPeerLink =
        subject === 'mcp-client' || peerTargetMap.has(key) || issued?.kind === 'peer-link';

      let matchedDeviceId: string | null = issued?.device_id ?? null;
      if (!matchedDeviceId) {
        const suffix = extractDeviceIdSuffix(clientLabel);
        if (suffix && knownDeviceById.has(suffix)) {
          matchedDeviceId = suffix;
        }
      }

      const knownDev = matchedDeviceId ? knownDeviceById.get(matchedDeviceId) ?? null : null;
      const deviceKey = knownDev
        ? knownDev.id
        : matchedDeviceId
          ? matchedDeviceId
          : clientLabel
            ? `label:${clientLabel.toLowerCase()}`
            : `session:${sid}`;
      const label = knownDev?.label ?? clientLabel ?? sid;

      const role = normalizeLiveSessionRole(raw, subject, isPeerLink);
      const lastConnectedAt = typeof raw['lastConnectedAt'] === 'string' ? raw['lastConnectedAt'] : null;
      const issuedAt = typeof raw['issuedAt'] === 'string' ? raw['issuedAt'] : null;
      const sessionSeenAt = latestIso(lastConnectedAt, latestIso(issuedAt, issued?.created_at ?? null));

      const devAcc = ensureDevice({
        deviceKey,
        deviceId: matchedDeviceId,
        label,
        surface: knownDev?.surface ?? null,
        defaultProfile: knownDev?.default_profile ?? null,
        lastSeenAt: sessionSeenAt,
      });

      const envAcc = ensureEnvEntry(devAcc, env);
      envAcc.hasLive = true;
      envAcc.roles.add(role);
      envAcc.sessionIds.add(sid);
      if (prot) {
        envAcc.protectedSessionIds.add(sid);
        if (prot.reason) envAcc.protectedReasons.add(prot.reason);
      }
      envAcc.lastSeenAt = latestIso(envAcc.lastSeenAt, sessionSeenAt ?? env.last_seen_at);
      devAcc.lastSeenAt = latestIso(devAcc.lastSeenAt, envAcc.lastSeenAt);
      sessionToDeviceKey.set(key, deviceKey);
    }
  }

  // 2. Cached issued_sessions for hosts without a live snapshot (offline or unreachable)
  for (const issued of issuedActive) {
    const env = envById.get(issued.env_id);
    if (!env) continue;
    // Skip if this host already provided a live snapshot (live snapshot is authoritative)
    if (snapshots.has(env.id)) continue;
    if (issued.session_id === env.dpop_session_id) continue;

    const key = `${env.id}:${issued.session_id}`;
    if (issued.device_id === null && deletedPendingSessionKeys.has(key)) {
      continue;
    }
    const prot = protectedByKey.get(key) ?? null;
    const knownDev = issued.device_id ? knownDeviceById.get(issued.device_id) ?? null : null;

    let deviceKey: string;
    let label: string;
    let role: DeviceBlastRole;

    if (knownDev) {
      deviceKey = knownDev.id;
      label = knownDev.label;
      role =
        issued.kind === 'peer-link'
          ? 'mcp-client'
          : knownDev.default_profile === 'full'
            ? 'owner'
            : 'client';
    } else if (issued.device_id) {
      deviceKey = issued.device_id;
      label = issued.device_id;
      role = issued.kind === 'peer-link' ? 'mcp-client' : 'client';
    } else if (issued.kind === 'peer-link' && issued.source_env_id) {
      const srcEnv = envById.get(issued.source_env_id);
      const peerLabel = srcEnv ? `T3 Code · ${srcEnv.label}` : `peer:${issued.source_env_id}`;
      deviceKey = `label:${peerLabel.toLowerCase()}`;
      label = peerLabel;
      role = 'mcp-client';
    } else {
      deviceKey = `session:${issued.session_id}`;
      label = issued.session_id;
      role = issued.kind === 'peer-link' ? 'mcp-client' : 'client';
    }

    const devAcc = ensureDevice({
      deviceKey,
      deviceId: issued.device_id ?? null,
      label,
      surface: knownDev?.surface ?? null,
      defaultProfile: knownDev?.default_profile ?? null,
      lastSeenAt: latestIso(issued.created_at, env.last_seen_at),
    });

    const envAcc = ensureEnvEntry(devAcc, env);
    envAcc.hasCached = true;
    envAcc.roles.add(role);
    envAcc.sessionIds.add(issued.session_id);
    if (prot) {
      envAcc.protectedSessionIds.add(issued.session_id);
      if (prot.reason) envAcc.protectedReasons.add(prot.reason);
    }
    envAcc.lastSeenAt = latestIso(envAcc.lastSeenAt, latestIso(issued.created_at, env.last_seen_at));
    devAcc.lastSeenAt = latestIso(devAcc.lastSeenAt, envAcc.lastSeenAt);
    sessionToDeviceKey.set(key, deviceKey);
  }

  // 3. Protected sessions that exist on offline hosts even if not in issued_sessions
  for (const prot of protectedList) {
    const env = envById.get(prot.env_id);
    if (!env) continue;
    const key = `${env.id}:${prot.session_id}`;
    if (sessionToDeviceKey.has(key)) continue;
    if (snapshots.has(env.id)) continue;

    const devAcc = ensureDevice({
      deviceKey: `session:${prot.session_id}`,
      deviceId: null,
      label: prot.reason ? `${prot.reason} (${prot.session_id})` : prot.session_id,
      lastSeenAt: prot.created_at,
    });
    const envAcc = ensureEnvEntry(devAcc, env);
    envAcc.hasCached = true;
    envAcc.roles.add('client');
    envAcc.sessionIds.add(prot.session_id);
    envAcc.protectedSessionIds.add(prot.session_id);
    if (prot.reason) envAcc.protectedReasons.add(prot.reason);
    envAcc.lastSeenAt = latestIso(envAcc.lastSeenAt, prot.created_at);
    sessionToDeviceKey.set(key, devAcc.deviceKey);
  }

  // 4. Open pending revocations (durable offline revocation queue)
  for (const action of openPending) {
    if (
      action.action_type !== 'revoke_session' &&
      action.action_type !== 'revoke_peer_session' &&
      action.action_type !== 'revoke_pairing_link'
    ) {
      continue;
    }
    const env = envById.get(action.env_id);
    if (!env) continue;

    let payload: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(action.payload_json) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        payload = parsed as Record<string, unknown>;
      }
    } catch {
      payload = {};
    }

    const payloadDeviceId =
      typeof payload['deviceId'] === 'string' && payload['deviceId'].trim() !== ''
        ? payload['deviceId'].trim().toLowerCase()
        : null;
    const payloadDeviceLabel =
      typeof payload['deviceLabel'] === 'string' && payload['deviceLabel'].trim() !== ''
        ? payload['deviceLabel'].trim()
        : null;
    const payloadSessionId =
      typeof payload['sessionId'] === 'string' && payload['sessionId'].trim() !== ''
        ? payload['sessionId'].trim()
        : null;
    const trackedIds = Array.isArray(payload['trackedSessionIds'])
      ? payload['trackedSessionIds'].filter((s): s is string => typeof s === 'string' && s.trim() !== '')
      : [];

    if (
      action.action_type === 'revoke_pairing_link' &&
      (payload['deletedDevice'] === true ||
        (payloadDeviceId !== null &&
          !knownDeviceById.has(payloadDeviceId) &&
          !accByKey.has(payloadDeviceId)))
    ) {
      continue;
    }

    let targetKey: string | null = null;
    if (payloadDeviceId && (accByKey.has(payloadDeviceId) || knownDeviceById.has(payloadDeviceId))) {
      targetKey = payloadDeviceId;
    } else if (payloadSessionId) {
      targetKey = sessionToDeviceKey.get(`${env.id}:${payloadSessionId}`) ?? null;
    }
    if (!targetKey && trackedIds.length > 0) {
      for (const sid of trackedIds) {
        const found = sessionToDeviceKey.get(`${env.id}:${sid}`);
        if (found) {
          targetKey = found;
          break;
        }
      }
    }

    const isDeletedRevokeSession =
      action.action_type === 'revoke_session' &&
      (payload['deletedDevice'] === true ||
        (payloadDeviceId !== null && !knownDeviceById.has(payloadDeviceId)));

    if (isDeletedRevokeSession) {
      if (trackedIds.length === 0 && !payloadSessionId && (!targetKey || !accByKey.has(targetKey))) {
        continue;
      }
      if (!targetKey) {
        const removedId = payloadDeviceId || payloadSessionId!;
        const created = ensureDevice({
          deviceKey: `removed:${removedId}`,
          deviceId: null,
          label: `${payloadDeviceLabel || removedId} (removed · pending offline revoke)`,
          lastSeenAt: action.created_at,
        });
        targetKey = created.deviceKey;
      }
    } else if (!targetKey && payloadDeviceId) {
      const known = knownDeviceById.get(payloadDeviceId) ?? null;
      const created = ensureDevice({
        deviceKey: payloadDeviceId,
        deviceId: payloadDeviceId,
        label: known?.label ?? payloadDeviceId,
        surface: known?.surface ?? null,
        defaultProfile: known?.default_profile ?? null,
        lastSeenAt: action.created_at,
      });
      targetKey = created.deviceKey;
    } else if (!targetKey && payloadSessionId) {
      const created = ensureDevice({
        deviceKey: `session:${payloadSessionId}`,
        deviceId: null,
        label: payloadSessionId,
        lastSeenAt: action.created_at,
      });
      targetKey = created.deviceKey;
    }

    if (!targetKey) continue;
    const devAcc = accByKey.get(targetKey);
    if (!devAcc) continue;

    devAcc.offlinePendingCount += 1;
    const envAcc = ensureEnvEntry(devAcc, env);
    envAcc.pendingRevocationCount += 1;
    if (payloadSessionId) envAcc.sessionIds.add(payloadSessionId);
    for (const sid of trackedIds) envAcc.sessionIds.add(sid);
    if (envAcc.roles.size === 0) {
      envAcc.roles.add(action.action_type === 'revoke_peer_session' ? 'mcp-client' : 'client');
    }
    envAcc.lastSeenAt = latestIso(envAcc.lastSeenAt, action.created_at);
    devAcc.lastSeenAt = latestIso(devAcc.lastSeenAt, action.created_at);
  }

  // 5. Materialize entries and sort by blast radius (core first, then hostCount desc)
  const materialized: DeviceBlastRadiusEntry[] = [];

  for (const dev of accByKey.values()) {
    const envEntries: DeviceBlastRadiusEnvEntry[] = [];
    const allRoles = new Set<DeviceBlastRole>();
    const allSessionIds = new Set<string>();
    const allProtectedSessionIds = new Set<string>();
    let maxTier: TrustTier | null = null;
    let onlineHostCount = 0;
    let offlineHostCount = 0;

    for (const envAcc of dev.envs.values()) {
      const rolesArr = [...envAcc.roles].sort((a, b) => (ROLE_RANK[b] ?? 0) - (ROLE_RANK[a] ?? 0));
      const envRole = highestRole(rolesArr);
      for (const r of rolesArr) allRoles.add(r);

      const envSessions = [...envAcc.sessionIds].sort();
      const envProtSessions = [...envAcc.protectedSessionIds].sort();
      for (const s of envSessions) allSessionIds.add(s);
      for (const s of envProtSessions) allProtectedSessionIds.add(s);

      maxTier = highestTier(maxTier, envAcc.env.trust_tier);
      const isOnline = envAcc.env.online === 1;
      if (isOnline) onlineHostCount += 1;
      else offlineHostCount += 1;

      const source: DeviceBlastRadiusEnvEntry['source'] = envAcc.hasLive
        ? 'live'
        : envAcc.hasCached
          ? 'cached'
          : 'pending_only';

      envEntries.push({
        envId: envAcc.env.id,
        envLabel: envAcc.env.label,
        trustTier: envAcc.env.trust_tier,
        status: envAcc.env.status,
        online: isOnline,
        source,
        role: envRole,
        roles: rolesArr.length > 0 ? rolesArr : ['client'],
        protected: envProtSessions.length > 0,
        protectedSessionIds: envProtSessions,
        protectedReasons: [...envAcc.protectedReasons].sort(),
        sessionIds: envSessions,
        lastSeenAt: envAcc.lastSeenAt,
        pendingRevocationCount: envAcc.pendingRevocationCount,
      });
    }

    envEntries.sort(
      (a, b) =>
        tierRank(b.trustTier) - tierRank(a.trustTier) ||
        Number(b.online) - Number(a.online) ||
        a.envLabel.localeCompare(b.envLabel),
    );

    const rolesArr = [...allRoles].sort((a, b) => (ROLE_RANK[b] ?? 0) - (ROLE_RANK[a] ?? 0));
    const defaultRole: DeviceBlastRole =
      rolesArr.length > 0
        ? highestRole(rolesArr)
        : dev.defaultProfile === 'full'
          ? 'owner'
          : 'client';

    materialized.push({
      deviceKey: dev.deviceKey,
      deviceId: dev.deviceId,
      label: dev.label,
      surface: dev.surface,
      defaultProfile: dev.defaultProfile,
      role: defaultRole,
      roles: rolesArr.length > 0 ? rolesArr : [defaultRole],
      protected: allProtectedSessionIds.size > 0,
      protectedSessionIds: [...allProtectedSessionIds].sort(),
      highestAccessTier: maxTier,
      hostCount: envEntries.length,
      onlineHostCount,
      offlineHostCount,
      sessionIds: [...allSessionIds].sort(),
      lastSeenAt: dev.lastSeenAt,
      offlinePendingCount: dev.offlinePendingCount,
      environments: envEntries,
    });
  }

  materialized.sort(
    (a, b) =>
      tierRank(b.highestAccessTier) - tierRank(a.highestAccessTier) ||
      b.hostCount - a.hostCount ||
      b.offlinePendingCount - a.offlinePendingCount ||
      b.sessionIds.length - a.sessionIds.length ||
      a.label.localeCompare(b.label),
  );

  if (!filter) {
    return {
      generatedAt: nowIso,
      filter: null,
      totalDevices: materialized.length,
      devices: materialized,
    };
  }

  const q = filter.toLowerCase();
  const exactMatches = materialized.filter(
    (d) =>
      d.deviceKey.toLowerCase() === q ||
      (d.deviceId !== null && d.deviceId.toLowerCase() === q) ||
      d.label.toLowerCase() === q ||
      d.sessionIds.some((sid) => sid.toLowerCase() === q),
  );

  const matched =
    exactMatches.length > 0
      ? exactMatches
      : materialized.filter(
          (d) =>
            d.label.toLowerCase().includes(q) || d.deviceKey.toLowerCase().includes(q),
        );

  return {
    generatedAt: nowIso,
    filter,
    totalDevices: matched.length,
    devices: matched,
    device: matched.length === 1 ? matched[0]! : null,
  };
}
