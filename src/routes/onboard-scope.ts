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

const VALID_PRESETS = new Set<DevicePolicyPreset>(['all-enrolled', 'core-only', 'manual']);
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
        `surfaces.${surface}.preset must be one of: all-enrolled, core-only, manual`,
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
  scopeProfileOverride?: ScopeProfile;
  activatedByActorKind?: ActorKind;
  policyOverride?: OnboardDefaultPolicy;
  envs?: readonly EnvironmentRecord[];
  isContinuousFanout?: boolean;
}

/**
 * Layer 1 pure policy resolver for Enroll-Once device -> environment fan-out.
 * Enforces hard safety gates before evaluating presets and approval requirements.
 */
export function resolveDeviceFanoutTargets(
  db: HubDatabase,
  input: ResolveDeviceFanoutInput,
): DeviceFanoutDecision[] {
  const { device } = input;
  const envs = input.envs ?? db.listEnvironments();
  const policy = input.policyOverride ?? db.getOnboardDefaultPolicy();
  const frozen = db.getReconcileFrozen();
  const surfacePolicy = policy.surfaces[device.surface] ?? DEFAULT_ONBOARD_POLICY.surfaces.desktop;

  const explicitSet =
    input.explicitEnvIds && input.explicitEnvIds.length > 0
      ? new Set(input.explicitEnvIds)
      : null;

  const requestedProfile: ScopeProfile = input.scopeProfileOverride ?? device.default_profile;
  const effectiveProfile: ScopeProfile =
    device.enrolled_by_kind === 'agent-token' ? 'read-only' : requestedProfile;

  const decisions: DeviceFanoutDecision[] = [];

  for (const env of envs) {
    // Hard Safety Gate 1: Permanent revocation tombstone on device
    if (device.revoked_at !== null) {
      decisions.push({
        envId: env.id,
        desiredProfile: 'none',
        requiresApproval: false,
        skippedReason: 'device_revoked',
        explain: 'Device is permanently revoked (revoked_at tombstone set)',
      });
      continue;
    }

    // Hard Safety Gate 2: Fleet deviceFanout reconciliation freeze
    if (frozen.deviceFanout) {
      decisions.push({
        envId: env.id,
        desiredProfile: 'none',
        requiresApproval: false,
        skippedReason: 'device_fanout_frozen',
        explain: 'Device fan-out is frozen by incident containment (reconcile_frozen.deviceFanout)',
      });
      continue;
    }

    // Hard Safety Gate 3: Environment status gate
    if (
      env.status === 'quarantined' ||
      env.status === 'decommissioning' ||
      env.status === 'needs_reauth' ||
      (env.status === 'observe_only' && !surfacePolicy.includeObserveOnly)
    ) {
      decisions.push({
        envId: env.id,
        desiredProfile: 'none',
        requiresApproval: false,
        skippedReason: `env_status_${env.status}`,
        explain: `Environment "${env.label}" status "${env.status}" is excluded from device fan-out`,
      });
      continue;
    }

    // Hard Safety Gate 4 (H-16): Agent-enrolled device caps
    if (device.enrolled_by_kind === 'agent-token') {
      if (env.trust_tier === 'core') {
        decisions.push({
          envId: env.id,
          desiredProfile: 'none',
          requiresApproval: false,
          skippedReason: 'agent_enrolled_core_forbidden',
          explain: 'H-16: Agent-enrolled devices cannot target core trust-tier environments',
        });
        continue;
      }
      if (device.fanout_mode === 'continuous' || input.isContinuousFanout) {
        decisions.push({
          envId: env.id,
          desiredProfile: 'none',
          requiresApproval: false,
          skippedReason: 'agent_enrolled_continuous_forbidden',
          explain: 'H-16: Agent-enrolled devices cannot use continuous fan-out',
        });
        continue;
      }
    }

    // Preset matching
    const preset: DevicePolicyPreset = device.policy_preset;
    let matched = false;
    let skippedReason: string | null = null;
    let explain = '';

    if (preset === 'manual') {
      if (explicitSet && explicitSet.has(env.id)) {
        matched = true;
        explain = `Matched explicit manual host selection (${env.label})`;
      } else {
        skippedReason = 'manual_preset_unselected';
        explain = 'Device preset is manual and environment was not explicitly selected';
      }
    } else if (preset === 'core-only') {
      if (env.lifecycle === 'ephemeral') {
        skippedReason = 'ephemeral_excluded';
        explain = 'Ephemeral environments are excluded from core-only preset';
      } else if (env.trust_tier !== 'core') {
        skippedReason = 'tier_excluded';
        explain = `Environment tier "${env.trust_tier}" does not match core-only preset`;
      } else if (explicitSet && !explicitSet.has(env.id)) {
        skippedReason = 'explicit_filter_excluded';
        explain = 'Environment excluded by explicit host filter';
      } else {
        matched = true;
        explain = `Matched core-only preset (${env.label})`;
      }
    } else {
      // 'all-enrolled'
      if (env.lifecycle === 'ephemeral') {
        skippedReason = 'ephemeral_excluded';
        explain = 'Ephemeral environments are excluded from all-enrolled preset';
      } else if (!surfacePolicy.tiers.includes(env.trust_tier)) {
        skippedReason = 'tier_excluded';
        explain = `Environment tier "${env.trust_tier}" is not in surface tiers [${surfacePolicy.tiers.join(', ')}]`;
      } else if (explicitSet && !explicitSet.has(env.id)) {
        skippedReason = 'explicit_filter_excluded';
        explain = 'Environment excluded by explicit host filter';
      } else {
        matched = true;
        explain = `Matched all-enrolled preset for ${device.surface} (${env.trust_tier})`;
      }
    }

    if (!matched) {
      decisions.push({
        envId: env.id,
        desiredProfile: 'none',
        requiresApproval: false,
        skippedReason,
        explain,
      });
      continue;
    }

    // Approval gating:
    // - Agent-token activation of a lane1_pending host ALWAYS requires owner approval before fan-out!
    // - Policy requireApprovalForCore gates core hosts behind PENDING_APPROVAL.
    let requiresApproval = false;
    const approvalReasons: string[] = [];
    if (input.activatedByActorKind === 'agent-token') {
      requiresApproval = true;
      approvalReasons.push('agent_activated_host');
    }
    if (policy.requireApprovalForCore && env.trust_tier === 'core') {
      requiresApproval = true;
      approvalReasons.push('policy_require_approval_for_core');
    }

    decisions.push({
      envId: env.id,
      desiredProfile: effectiveProfile,
      requiresApproval,
      skippedReason: null,
      explain:
        approvalReasons.length > 0
          ? `${explain}; requires owner approval (${approvalReasons.join(', ')})`
          : explain,
    });
  }

  return decisions;
}

/**
 * Reconciles `device_env_links` for a single newly activated environment across all
 * non-revoked `continuous` devices matching the scope resolver.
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

  const devices = db.listDevices();
  let createdOrUpdated = 0;
  let pendingSyncCount = 0;
  let pendingApprovalCount = 0;
  let offlineWaitCount = 0;

  for (const device of devices) {
    if (device.revoked_at !== null) continue;
    if (device.fanout_mode !== 'continuous') continue;
    if (device.enrolled_by_kind === 'agent-token') continue;

    const [decision] = resolveDeviceFanoutTargets(db, {
      device,
      envs: [env],
      activatedByActorKind,
      isContinuousFanout: true,
    });
    if (!decision || decision.desiredProfile === 'none') continue;

    const existing = db.getDeviceEnvLink(device.id, env.id);
    if (existing && (existing.state === 'LINKED' || existing.state === 'DENIED' || existing.state === 'REMOVED')) {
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
        preset: device.policy_preset,
        fanoutMode: device.fanout_mode,
        explain: decision.explain,
        activatedByActorKind: activatedByActorKind ?? 'unknown',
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
