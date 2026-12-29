import {
  DEFAULT_ONBOARD_POLICY,
  DEFAULT_RECONCILE_FROZEN,
  type DevicePolicyPreset,
  type DeviceRecord,
  type DeviceSurface,
  type EnvironmentRecord,
  type FanoutMode,
  type HubDatabase,
  type OnboardDefaultPolicy,
  type OnboardSurfacePolicy,
  type ReconcileFrozenState,
  type ScopeProfile,
  type TrustTier,
} from '../db.ts';
import {
  CLIENT_PROFILE_RANK,
  compileDeviceEnvAccess,
  DEVICE_POLICY_PRESETS,
  synthesizeInitialPolicyDocument,
  type MeshPolicyDocument,
} from '../mesh/policy-compiler.ts';
import { cloneDefaultTierMatrix } from '../mesh/policy.ts';
import { CoreError, type ActorKind } from '../ops/types.ts';

export {
  DEFAULT_ONBOARD_POLICY,
  DEFAULT_RECONCILE_FROZEN,
  type DevicePolicyPreset,
  type FanoutMode,
  type OnboardDefaultPolicy,
  type OnboardSurfacePolicy,
  type ReconcileFrozenState,
};

export interface DeviceFanoutDecision {
  envId: string;
  desiredProfile: ScopeProfile | 'none';
  requiresApproval: boolean;
  skippedReason: string | null;
  explain: string;
}

export interface BlastRadiusDisclosureHost {
  envId: string;
  label: string;
  trustTier: TrustTier;
  online: boolean;
  status: string;
  desiredProfile: ScopeProfile;
  requiresApproval: boolean;
}

export interface BlastRadiusDisclosure {
  scopeProfile: ScopeProfile;
  fanoutMode: FanoutMode;
  policyPreset: DevicePolicyPreset;
  matchedHostCount: number;
  approvalRequiredCount: number;
  skippedHostCount: number;
  highestTrustTier: TrustTier | null;
  shellEquivalent: boolean;
  warning: string;
  fanoutDisclosure: string;
  matchedHosts: BlastRadiusDisclosureHost[];
}

const TRUST_TIER_RANK: Readonly<Record<TrustTier, number>> = {
  core: 4,
  workstation: 3,
  worker: 2,
  sandbox: 1,
};

const VALID_PRESETS = new Set<DevicePolicyPreset>(DEVICE_POLICY_PRESETS);
const VALID_FANOUT_MODES = new Set<FanoutMode>(['continuous', 'snapshot', 'manual']);
const VALID_TIERS = new Set<TrustTier>(['core', 'workstation', 'worker', 'sandbox']);
const VALID_PROFILES = new Set<ScopeProfile>(['read-only', 'operate', 'full']);
const VALID_SURFACES: readonly DeviceSurface[] = ['mobile', 'desktop', 'browser'];

export function validateOnboardDefaultPolicy(raw: unknown): OnboardDefaultPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new CoreError('VALIDATION', 'invalid_onboard_policy', 'Policy body must be an object', 400);
  }
  const obj = raw as Record<string, unknown>;
  const fanoutMode = obj['fanoutMode'] ?? DEFAULT_ONBOARD_POLICY.fanoutMode;
  if (typeof fanoutMode !== 'string' || !VALID_FANOUT_MODES.has(fanoutMode as FanoutMode)) {
    throw new CoreError(
      'VALIDATION',
      'invalid_fanout_mode',
      'fanoutMode must be one of: continuous, snapshot, manual',
      400,
    );
  }
  const requireApprovalForCore =
    obj['requireApprovalForCore'] === undefined
      ? DEFAULT_ONBOARD_POLICY.requireApprovalForCore
      : Boolean(obj['requireApprovalForCore']);

  const rawSurfaces =
    obj['surfaces'] && typeof obj['surfaces'] === 'object' && !Array.isArray(obj['surfaces'])
      ? (obj['surfaces'] as Record<string, unknown>)
      : {};

  const surfaces = {} as Record<DeviceSurface, OnboardSurfacePolicy>;
  for (const surface of VALID_SURFACES) {
    const def = DEFAULT_ONBOARD_POLICY.surfaces[surface];
    const incoming =
      rawSurfaces[surface] &&
      typeof rawSurfaces[surface] === 'object' &&
      !Array.isArray(rawSurfaces[surface])
        ? (rawSurfaces[surface] as Record<string, unknown>)
        : {};

    const preset = incoming['preset'] ?? def.preset;
    if (typeof preset !== 'string' || !VALID_PRESETS.has(preset as DevicePolicyPreset)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_policy_preset',
        `surfaces.${surface}.preset must be one of: ${DEVICE_POLICY_PRESETS.join(', ')}`,
        400,
      );
    }

    const scopeProfile = incoming['scopeProfile'] ?? def.scopeProfile;
    if (typeof scopeProfile !== 'string' || !VALID_PROFILES.has(scopeProfile as ScopeProfile)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_scope_profile',
        `surfaces.${surface}.scopeProfile must be one of: read-only, operate, full`,
        400,
      );
    }

    const rawTiers = incoming['tiers'] ?? def.tiers;
    if (!Array.isArray(rawTiers) || rawTiers.length === 0) {
      throw new CoreError(
        'VALIDATION',
        'invalid_tiers',
        `surfaces.${surface}.tiers must be a non-empty array of trust tiers`,
        400,
      );
    }
    const tiers: TrustTier[] = [];
    for (const t of rawTiers) {
      if (typeof t !== 'string' || !VALID_TIERS.has(t as TrustTier)) {
        throw new CoreError(
          'VALIDATION',
          'invalid_tiers',
          `surfaces.${surface}.tiers contains invalid trust tier "${String(t)}"`,
          400,
        );
      }
      if (!tiers.includes(t as TrustTier)) {
        tiers.push(t as TrustTier);
      }
    }

    const includeObserveOnly =
      incoming['includeObserveOnly'] === undefined
        ? def.includeObserveOnly
        : Boolean(incoming['includeObserveOnly']);

    surfaces[surface] = {
      preset: preset as DevicePolicyPreset,
      tiers,
      scopeProfile: scopeProfile as ScopeProfile,
      includeObserveOnly,
    };
  }

  return {
    schemaVersion: 1,
    fanoutMode: fanoutMode as FanoutMode,
    requireApprovalForCore,
    surfaces,
  };
}

export interface ResolveDeviceFanoutInput {
  device: Pick<
    DeviceRecord,
    | 'id'
    | 'label'
    | 'surface'
    | 'default_profile'
    | 'policy_preset'
    | 'fanout_mode'
    | 'enrolled_by_kind'
    | 'revoked_at'
  >;
  explicitEnvIds?: readonly string[] | null;
  existingLinkedEnvIds?: ReadonlySet<string> | null;
  scopeProfileOverride?: ScopeProfile;
  activatedByActorKind?: ActorKind;
  policyOverride?: OnboardDefaultPolicy;
  compiledPolicyOverride?: MeshPolicyDocument;
  tagsByEnvId?: ReadonlyMap<string, readonly string[]>;
  envs?: readonly EnvironmentRecord[];
  isContinuousFanout?: boolean;
}

/**
 * Layer 1 pure policy resolver for Enroll-Once device -> environment fan-out.
 * Powered by the unified Policy v1A compiler (`compileDeviceEnvAccess`).
 * Fails closed (`desiredProfile = 'none'`) if the active policy revision is corrupted.
 */
export function resolveDeviceFanoutTargets(
  db: HubDatabase,
  input: ResolveDeviceFanoutInput,
): DeviceFanoutDecision[] {
  const { device } = input;
  const envs = input.envs ?? db.listEnvironments();
  const frozen = db.getReconcileFrozen();
  const tagsByEnvId = input.tagsByEnvId ?? db.getEnvironmentTagsMap();

  let activePolicy: MeshPolicyDocument | null = null;
  let compileError: string | null = null;

  if (input.compiledPolicyOverride) {
    activePolicy = input.compiledPolicyOverride;
  } else if (input.policyOverride) {
    activePolicy = synthesizeInitialPolicyDocument(cloneDefaultTierMatrix(), input.policyOverride);
  } else {
    const loaded = db.loadActiveCompiledPolicy();
    if (loaded.ok) {
      activePolicy = loaded.policy;
    } else {
      compileError = loaded.error;
    }
  }

  // Fail closed when active policy JSON fails to parse/compile (zero new links/syncs minted!)
  if (!activePolicy) {
    return envs.map((env) => ({
      envId: env.id,
      desiredProfile: 'none',
      requiresApproval: false,
      skippedReason: 'policy_compile_error',
      explain: `Active policy failed to compile (fail-closed): ${compileError ?? 'unknown error'}`,
    }));
  }

  const explicitSet =
    input.explicitEnvIds && input.explicitEnvIds.length > 0
      ? new Set(input.explicitEnvIds)
      : null;

  const decisions: DeviceFanoutDecision[] = [];
  for (const env of envs) {
    const trace = compileDeviceEnvAccess({
      policy: activePolicy,
      device,
      env,
      tagsByEnvId,
      frozen,
      explicitEnvIds: explicitSet,
      existingLinkedEnvIds: input.existingLinkedEnvIds ?? null,
      scopeProfileOverride: input.scopeProfileOverride,
      activatedByActorKind: input.activatedByActorKind,
      isContinuousFanout: input.isContinuousFanout,
    });
    decisions.push({
      envId: env.id,
      desiredProfile: trace.desiredProfile,
      requiresApproval: trace.requiresApproval,
      skippedReason: trace.skippedReason,
      explain: trace.summary,
    });
  }

  return decisions;
}

/**
 * Reconciles `device_env_links` for a single newly activated environment across all
 * non-revoked `continuous` devices matching the policy compiler.
 */
export function reconcileDeviceFanoutForEnv(
  db: HubDatabase,
  env: EnvironmentRecord,
  activatedByActorKind?: ActorKind,
): {
  createdOrUpdated: number;
  pendingSyncCount: number;
  pendingApprovalCount: number;
  offlineWaitCount: number;
  skippedFrozen: boolean;
} {
  const frozen = db.getReconcileFrozen();
  if (frozen.deviceFanout) {
    return {
      createdOrUpdated: 0,
      pendingSyncCount: 0,
      pendingApprovalCount: 0,
      offlineWaitCount: 0,
      skippedFrozen: true,
    };
  }

  const loaded = db.loadActiveCompiledPolicy();
  if (!loaded.ok) {
    return {
      createdOrUpdated: 0,
      pendingSyncCount: 0,
      pendingApprovalCount: 0,
      offlineWaitCount: 0,
      skippedFrozen: false,
    };
  }

  const tagsByEnvId = db.getEnvironmentTagsMap();
  const devices = db.listDevices();
  let createdOrUpdated = 0;
  let pendingSyncCount = 0;
  let pendingApprovalCount = 0;
  let offlineWaitCount = 0;

  for (const device of devices) {
    if (device.revoked_at !== null) continue;
    if (device.enrolled_by_kind === 'agent-token') continue;
    const devCfg = loaded.policy.devices[device.id.toLowerCase()];
    const effectiveFanoutMode =
      devCfg?.fanoutMode ?? device.fanout_mode ?? loaded.policy.defaults.clientDevice.fanoutMode;
    if (effectiveFanoutMode !== 'continuous') continue;

    const [decision] = resolveDeviceFanoutTargets(db, {
      device,
      envs: [env],
      compiledPolicyOverride: loaded.policy,
      tagsByEnvId,
      activatedByActorKind,
      isContinuousFanout: true,
    });
    if (!decision || decision.desiredProfile === 'none') continue;

    const existing = db.getDeviceEnvLink(device.id, env.id);
    if (
      existing &&
      (existing.state === 'LINKED' ||
        existing.state === 'DENIED' ||
        existing.state === 'REMOVED' ||
        existing.state === 'REVOKED')
    ) {
      continue;
    }

    const state = decision.requiresApproval
      ? 'PENDING_APPROVAL'
      : env.online === 1
        ? 'PENDING_SYNC'
        : 'OFFLINE_WAIT';
    const approvalStatus = decision.requiresApproval ? 'pending' : 'approved';

    db.upsertDeviceEnvLink({
      deviceId: device.id,
      envId: env.id,
      desiredProfile: decision.desiredProfile,
      state,
      approvalStatus,
      approvedBy: decision.requiresApproval ? null : 'policy:continuous',
      matchedRuleJson: JSON.stringify({
        preset: devCfg?.preset ?? device.policy_preset,
        fanoutMode: effectiveFanoutMode,
        explain: decision.explain,
        activatedByActorKind: activatedByActorKind ?? env.activated_by_kind ?? 'unknown',
      }),
    });
    createdOrUpdated += 1;
    if (state === 'PENDING_APPROVAL') pendingApprovalCount += 1;
    else if (state === 'PENDING_SYNC') pendingSyncCount += 1;
    else offlineWaitCount += 1;
  }

  return {
    createdOrUpdated,
    pendingSyncCount,
    pendingApprovalCount,
    offlineWaitCount,
    skippedFrozen: false,
  };
}

export interface DevicePolicyDriftAction {
  deviceId: string;
  envId: string;
  action: 'revoke_removed' | 'revoke_downgrade' | 'upgrade_pending_approval' | 'upgrade_approved' | 'new_queued' | 'offline_promoted';
  desiredProfile: ScopeProfile | 'none';
  previousLinkedProfile: ScopeProfile | null;
  newState: string;
}

/**
 * Reconciles `device_env_links` across all devices and environments against the active compiled policy.
 * - Never resurrects permanently revoked devices (`revoked_at !== null`) or `REVOKED`/`DENIED` rows.
 * - Honors `reconcile_frozen.deviceFanout` (blocks new links/upgrades; revocations & downgrades still execute!).
 * - Returns drift actions including `revoke_removed` / `revoke_downgrade` pairs whose active `issued_sessions`
 *   must be revoked online or queued via `pending_revocations`.
 */
export function planAndApplyDeviceEnvPolicyLinks(
  db: HubDatabase,
  opts: {
    policy?: MeshPolicyDocument;
    approveUpgrades?: boolean;
    nowIso?: string;
  } = {},
): {
  actions: DevicePolicyDriftAction[];
  revocationsNeeded: Array<{ deviceId: string; envId: string; reason: 'removed' | 'downgrade' }>;
  compileError: string | null;
} {
  let policy = opts.policy ?? null;
  if (!policy) {
    const loaded = db.loadActiveCompiledPolicy();
    if (!loaded.ok) {
      return { actions: [], revocationsNeeded: [], compileError: loaded.error };
    }
    policy = loaded.policy;
  }

  const nowIso = opts.nowIso ?? new Date().toISOString();
  const frozen = db.getReconcileFrozen();
  const tagsByEnvId = db.getEnvironmentTagsMap();
  const envs = db.listEnvironments();
  const devices = db.listDevices();
  const allLinks = db.listDeviceEnvLinks();
  const linkByKey = new Map(allLinks.map((l) => [`${l.device_id}:${l.env_id}`, l]));
  const existingLinkedByDevice = new Map<string, Set<string>>();
  for (const l of allLinks) {
    if (l.state === 'LINKED' || l.state === 'PENDING_SYNC' || l.state === 'OFFLINE_WAIT') {
      let s = existingLinkedByDevice.get(l.device_id);
      if (!s) {
        s = new Set<string>();
        existingLinkedByDevice.set(l.device_id, s);
      }
      s.add(l.env_id);
    }
  }

  const actions: DevicePolicyDriftAction[] = [];
  const revocationsNeeded: Array<{ deviceId: string; envId: string; reason: 'removed' | 'downgrade' }> = [];

  for (const device of devices) {
    // Hard invariant: NEVER resurrect permanently revoked devices
    if (device.revoked_at !== null) continue;

    const devCfg = policy.devices[device.id.toLowerCase()];
    const effectiveFanoutMode =
      devCfg?.fanoutMode ?? device.fanout_mode ?? policy.defaults.clientDevice.fanoutMode;
    const linkedSet = existingLinkedByDevice.get(device.id) ?? null;

    for (const env of envs) {
      const existing = linkByKey.get(`${device.id}:${env.id}`) ?? null;
      // Never resurrect REVOKED or DENIED links via policy edits
      if (existing && (existing.state === 'REVOKED' || existing.state === 'DENIED')) {
        continue;
      }

      const trace = compileDeviceEnvAccess({
        policy,
        device,
        env,
        tagsByEnvId,
        // Evaluate desired profile independent of deviceFanout freeze so revocations/downgrades STILL drain!
        frozen: { ...frozen, deviceFanout: false },
        existingLinkedEnvIds: linkedSet,
        isContinuousFanout: !existing && effectiveFanoutMode === 'continuous',
      });

      const desired = trace.desiredProfile;

      // Case A: Existing LINKED row — check scope-drift (removal, downgrade, or upgrade)
      if (existing && existing.state === 'LINKED' && existing.linked_profile !== null) {
        if (desired === 'none') {
          db.upsertDeviceEnvLink({
            deviceId: device.id,
            envId: env.id,
            desiredProfile: 'none',
            linkedProfile: null,
            state: 'REMOVED',
            approvalStatus: existing.approval_status,
            approvedBy: existing.approved_by,
            matchedRuleJson: JSON.stringify({ explain: trace.summary }),
            updatedAt: nowIso,
          });
          revocationsNeeded.push({ deviceId: device.id, envId: env.id, reason: 'removed' });
          actions.push({
            deviceId: device.id,
            envId: env.id,
            action: 'revoke_removed',
            desiredProfile: 'none',
            previousLinkedProfile: existing.linked_profile,
            newState: 'REMOVED',
          });
          continue;
        }

        if (CLIENT_PROFILE_RANK[existing.linked_profile] > CLIENT_PROFILE_RANK[desired]) {
          const nextState = frozen.deviceFanout
            ? 'OFFLINE_WAIT'
            : env.online === 1
              ? 'PENDING_SYNC'
              : 'OFFLINE_WAIT';
          db.upsertDeviceEnvLink({
            deviceId: device.id,
            envId: env.id,
            desiredProfile: desired,
            linkedProfile: null,
            state: nextState,
            approvalStatus: 'approved',
            approvedBy: existing.approved_by ?? 'policy:downgrade',
            matchedRuleJson: JSON.stringify({ explain: trace.summary }),
            updatedAt: nowIso,
          });
          revocationsNeeded.push({ deviceId: device.id, envId: env.id, reason: 'downgrade' });
          actions.push({
            deviceId: device.id,
            envId: env.id,
            action: 'revoke_downgrade',
            desiredProfile: desired,
            previousLinkedProfile: existing.linked_profile,
            newState: nextState,
          });
          continue;
        }

        if (CLIENT_PROFILE_RANK[existing.linked_profile] < CLIENT_PROFILE_RANK[desired]) {
          if (frozen.deviceFanout) continue;
          if (opts.approveUpgrades === true && !trace.requiresApproval) {
            const nextState = env.online === 1 ? 'PENDING_SYNC' : 'OFFLINE_WAIT';
            db.upsertDeviceEnvLink({
              deviceId: device.id,
              envId: env.id,
              desiredProfile: desired,
              state: nextState,
              approvalStatus: 'approved',
              approvedBy: 'policy:upgrade_approved',
              matchedRuleJson: JSON.stringify({ explain: trace.summary }),
              updatedAt: nowIso,
            });
            actions.push({
              deviceId: device.id,
              envId: env.id,
              action: 'upgrade_approved',
              desiredProfile: desired,
              previousLinkedProfile: existing.linked_profile,
              newState: nextState,
            });
          } else {
            db.upsertDeviceEnvLink({
              deviceId: device.id,
              envId: env.id,
              desiredProfile: desired,
              state: 'PENDING_APPROVAL',
              approvalStatus: 'pending',
              approvedBy: null,
              matchedRuleJson: JSON.stringify({ explain: trace.summary, upgradeWait: true }),
              updatedAt: nowIso,
            });
            actions.push({
              deviceId: device.id,
              envId: env.id,
              action: 'upgrade_pending_approval',
              desiredProfile: desired,
              previousLinkedProfile: existing.linked_profile,
              newState: 'PENDING_APPROVAL',
            });
          }
          continue;
        }
        continue;
      }

      // Case B: Existing PENDING_SYNC / OFFLINE_WAIT / PENDING_APPROVAL row
      if (existing && existing.state !== 'REMOVED') {
        if (desired === 'none') {
          db.upsertDeviceEnvLink({
            deviceId: device.id,
            envId: env.id,
            desiredProfile: 'none',
            linkedProfile: null,
            state: 'REMOVED',
            approvalStatus: existing.approval_status,
            approvedBy: existing.approved_by,
            matchedRuleJson: JSON.stringify({ explain: trace.summary }),
            updatedAt: nowIso,
          });
          revocationsNeeded.push({ deviceId: device.id, envId: env.id, reason: 'removed' });
          actions.push({
            deviceId: device.id,
            envId: env.id,
            action: 'revoke_removed',
            desiredProfile: 'none',
            previousLinkedProfile: existing.linked_profile,
            newState: 'REMOVED',
          });
          continue;
        }

        const isUpgrade =
          CLIENT_PROFILE_RANK[desired] > CLIENT_PROFILE_RANK[existing.desired_profile];

        // P1-2: Upgrading a queued PENDING_SYNC / OFFLINE_WAIT link MUST gate behind PENDING_APPROVAL
        // whenever approveUpgrades !== true OR trace.requiresApproval is true!
        if (!frozen.deviceFanout && isUpgrade && (opts.approveUpgrades !== true || trace.requiresApproval)) {
          db.upsertDeviceEnvLink({
            deviceId: device.id,
            envId: env.id,
            desiredProfile: desired,
            state: 'PENDING_APPROVAL',
            approvalStatus: 'pending',
            approvedBy: null,
            matchedRuleJson: JSON.stringify({ explain: trace.summary, upgradeWait: true }),
            updatedAt: nowIso,
          });
          actions.push({
            deviceId: device.id,
            envId: env.id,
            action: 'upgrade_pending_approval',
            desiredProfile: desired,
            previousLinkedProfile: existing.linked_profile,
            newState: 'PENDING_APPROVAL',
          });
          continue;
        }

        // Promote OFFLINE_WAIT -> PENDING_SYNC when host comes back online (unless frozen)
        if (!frozen.deviceFanout && existing.state === 'OFFLINE_WAIT' && env.online === 1) {
          const needsApproval =
            trace.requiresApproval && (existing.approval_status !== 'approved' || isUpgrade);
          const nextState = needsApproval ? 'PENDING_APPROVAL' : 'PENDING_SYNC';
          db.upsertDeviceEnvLink({
            deviceId: device.id,
            envId: env.id,
            desiredProfile: desired,
            state: nextState,
            approvalStatus: nextState === 'PENDING_APPROVAL' ? 'pending' : existing.approval_status,
            approvedBy: nextState === 'PENDING_APPROVAL' ? null : existing.approved_by,
            matchedRuleJson: JSON.stringify({ explain: trace.summary }),
            updatedAt: nowIso,
          });
          actions.push({
            deviceId: device.id,
            envId: env.id,
            action: 'offline_promoted',
            desiredProfile: desired,
            previousLinkedProfile: existing.linked_profile,
            newState: nextState,
          });
          continue;
        }

        // Keep desiredProfile aligned on queued rows (safe for downgrades, same-rank, or approved upgrades)
        if (existing.desired_profile !== desired && !frozen.deviceFanout) {
          const needsApproval = trace.requiresApproval && existing.approval_status !== 'approved';
          db.upsertDeviceEnvLink({
            deviceId: device.id,
            envId: env.id,
            desiredProfile: desired,
            state: needsApproval ? 'PENDING_APPROVAL' : existing.state,
            approvalStatus: needsApproval ? 'pending' : existing.approval_status,
            approvedBy: needsApproval ? null : existing.approved_by,
            matchedRuleJson: JSON.stringify({ explain: trace.summary }),
            updatedAt: nowIso,
          });
        }
        continue;
      }

      // Case C: No active link yet (or policy-REMOVED row on rollback) — only continuous
      // non-agent-enrolled devices auto-queue new hosts.
      // P1-6: Allow re-queueing policy-REMOVED rows when approval_status !== 'denied' (permanent
      // incident tombstones strictly use REVOKED, DENIED, and devices.revoked_at !== null!).
      if (frozen.deviceFanout) continue;
      if (effectiveFanoutMode !== 'continuous') continue;
      if (device.enrolled_by_kind === 'agent-token') continue;
      if (desired === 'none') continue;
      if (existing?.state === 'REMOVED' && existing.approval_status === 'denied') continue;

      const nextState = trace.requiresApproval
        ? 'PENDING_APPROVAL'
        : env.online === 1
          ? 'PENDING_SYNC'
          : 'OFFLINE_WAIT';
      db.upsertDeviceEnvLink({
        deviceId: device.id,
        envId: env.id,
        desiredProfile: desired,
        state: nextState,
        approvalStatus: trace.requiresApproval ? 'pending' : 'approved',
        approvedBy: trace.requiresApproval ? null : 'policy:continuous',
        matchedRuleJson: JSON.stringify({
          preset: devCfg?.preset ?? device.policy_preset,
          fanoutMode: effectiveFanoutMode,
          explain: trace.summary,
        }),
        updatedAt: nowIso,
      });
      actions.push({
        deviceId: device.id,
        envId: env.id,
        action: 'new_queued',
        desiredProfile: desired,
        previousLinkedProfile: null,
        newState: nextState,
      });
    }
  }

  return { actions, revocationsNeeded, compileError: null };
}

/**
 * Builds the structured pre-create blast-radius disclosure shown to operators before
 * generating an Enroll-Once QR / session.
 */
export function buildBlastRadiusDisclosure(
  decisions: readonly DeviceFanoutDecision[],
  envs: readonly EnvironmentRecord[],
  scopeProfile: ScopeProfile,
  fanoutMode: FanoutMode,
  policyPreset: DevicePolicyPreset = 'all-enrolled',
): BlastRadiusDisclosure {
  const envById = new Map(envs.map((e) => [e.id, e]));
  const matchedHosts: BlastRadiusDisclosureHost[] = [];
  let approvalRequiredCount = 0;
  let skippedHostCount = 0;
  let highestTrustTier: TrustTier | null = null;
  let highestRank = 0;

  for (const d of decisions) {
    if (d.desiredProfile === 'none') {
      skippedHostCount += 1;
      continue;
    }
    const env = envById.get(d.envId);
    if (!env) continue;
    if (d.requiresApproval) approvalRequiredCount += 1;
    const rank = TRUST_TIER_RANK[env.trust_tier] ?? 0;
    if (rank > highestRank) {
      highestRank = rank;
      highestTrustTier = env.trust_tier;
    }
    matchedHosts.push({
      envId: env.id,
      label: env.label,
      trustTier: env.trust_tier,
      online: env.online === 1,
      status: env.status,
      desiredProfile: d.desiredProfile,
      requiresApproval: d.requiresApproval,
    });
  }

  const shellEquivalent = scopeProfile === 'operate' || scopeProfile === 'full';
  const tierSuffix = highestTrustTier ? ` (highest tier: ${highestTrustTier.toUpperCase()})` : '';
  const warning =
    scopeProfile === 'full'
      ? `FULL profile grants host-admin and shell-equivalent access across ${matchedHosts.length} matched host(s)${tierSuffix}.`
      : scopeProfile === 'operate'
        ? `OPERATE profile is shell-equivalent on full-access hosts across ${matchedHosts.length} matched host(s)${tierSuffix}.`
        : `READ-ONLY profile restricts access to inspection/read scopes across ${matchedHosts.length} matched host(s)${tierSuffix}.`;

  const fanoutDisclosure =
    fanoutMode === 'continuous'
      ? 'Continuous fan-out enabled: future active matching hosts will automatically queue for this device.'
      : fanoutMode === 'snapshot'
        ? 'Snapshot mode: only currently matched hosts are targeted; future hosts will not auto-link.'
        : 'Manual mode: only explicitly selected hosts are targeted.';

  return {
    scopeProfile,
    fanoutMode,
    policyPreset,
    matchedHostCount: matchedHosts.length,
    approvalRequiredCount,
    skippedHostCount,
    highestTrustTier,
    shellEquivalent,
    warning,
    fanoutDisclosure,
    matchedHosts,
  };
}
