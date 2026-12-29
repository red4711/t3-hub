import type { AuditLogger } from '../audit.ts';
import type {
  EnvironmentRecord,
  HubDatabase,
  MeshEdgeOverrideSource,
  PeerAccessLevel,
} from '../db.ts';
import {
  applyLegacyTierMatrixToPolicy,
  canonicalizePolicyJson,
  compileDeviceEnvAccess,
  compileEdgeAccess,
  DEVICE_PRESET_DEFINITIONS,
  ENV_PRESET_DEFINITIONS,
  extractLegacyOnboardPolicy,
  getEdgeOverrideSource,
  isEdgeOverrideUnexpired,
  parseAndValidatePolicySource,
  PolicyValidationError,
  previewPolicyDocument,
  validateAndNormalizePolicyObject,
  validateEnvTagsList,
  type MeshPolicyDocument,
} from '../mesh/policy-compiler.ts';
import {
  ACCESS_RANK,
  getEffectiveTierMatrix,
  isValidPeerAccessLevel,
  TIER_MATRIX_SETTING_KEY,
  validateAndNormalizeTierMatrix,
  type TierAccessMatrix,
} from '../mesh/policy.ts';
import type { MeshReconciler } from '../mesh/reconciler.ts';
import { CoreError, type Actor } from '../ops/types.ts';
import { validateOverrideExpiryInput } from '../ops/validate.ts';
import { RedactedError } from '../redact.ts';
import { planAndApplyDeviceEnvPolicyLinks } from './onboard-scope.ts';

function normalizeActor(actor: Actor | string): Actor {
  return typeof actor === 'string' ? { kind: 'local-admin', id: actor } : actor;
}

function isOwnerActor(actor: Actor): boolean {
  return actor.kind === 'passkey' || actor.kind === 'local-admin';
}

function assertOwnerActor(actor: Actor, opId: string): void {
  if (!isOwnerActor(actor)) {
    throw new CoreError(
      'FORBIDDEN',
      'owner_auth_required',
      `Operation "${opId}" requires owner passkey or local-admin authentication`,
      403,
    );
  }
}

function toValidationCoreError(err: unknown): CoreError {
  if (err instanceof CoreError) return err;
  if (err instanceof PolicyValidationError) {
    return new CoreError('VALIDATION', err.code, err.message, 400, undefined, undefined, {
      issues: err.issues,
    });
  }
  return new CoreError(
    'VALIDATION',
    'invalid_policy',
    err instanceof Error ? err.message : 'Invalid policy document',
    400,
  );
}

export function sanitizeMeshRouteUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    parsed.username = '';
    parsed.password = '';
    parsed.search = '';
    parsed.hash = '';
    return parsed.pathname === '/' ? parsed.origin : `${parsed.origin}${parsed.pathname}`;
  } catch {
    return null;
  }
}

function parseObservedUrls(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of parsed) {
      const clean = sanitizeMeshRouteUrl(item);
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        out.push(clean);
      }
    }
    return out;
  } catch {
    return [];
  }
}

export interface PlannedEdgeOverride {
  actor: Actor;
  source: EnvironmentRecord;
  target: EnvironmentRecord;
  action: 'clear' | 'set';
  accessOverride: PeerAccessLevel | null;
  overrideExpiresAt: string | null;
  approvedBy: string | null;
  overrideSource: MeshEdgeOverrideSource;
}

export interface PlannedMeshPolicy {
  actor: Actor;
  tierMatrix: TierAccessMatrix | null;
  edgeOverride: PlannedEdgeOverride | null;
}

export interface MeshRoutesDeps {
  db: HubDatabase;
  audit: AuditLogger;
  reconciler: MeshReconciler;
  withDeviceLock?: <T>(deviceId: string, fn: () => Promise<T>) => Promise<T>;
  nowFn?: () => number;
}

export class MeshRoutes {
  private readonly db: HubDatabase;
  private readonly audit: AuditLogger;
  private readonly reconciler: MeshReconciler;
  private readonly withDeviceLockFn?: <T>(deviceId: string, fn: () => Promise<T>) => Promise<T>;
  private readonly nowFn: () => number;

  constructor(deps: MeshRoutesDeps) {
    this.db = deps.db;
    this.audit = deps.audit;
    this.reconciler = deps.reconciler;
    this.withDeviceLockFn = deps.withDeviceLock;
    this.nowFn = deps.nowFn ?? (() => Date.now());
  }

  private resolveEnv(idOrLabel: string): EnvironmentRecord | null {
    const clean = idOrLabel.trim();
    if (!clean) return null;
    return (
      this.db.getEnvironmentById(clean) ??
      this.db.getEnvironmentByLabel(clean) ??
      this.db.getEnvironmentByT3Id(clean)
    );
  }

  private resolveDevice(idOrLabel: string) {
    const clean = idOrLabel.trim();
    if (!clean) return null;
    return this.db.getDeviceById(clean.toLowerCase()) ?? this.db.getDeviceByLabel(clean);
  }

  private extractCandidateSource(body: Record<string, unknown>): string {
    if (typeof body['rawSource'] === 'string') {
      return body['rawSource'];
    }
    if (typeof body['source'] === 'string') {
      return body['source'];
    }
    if (body['policy'] && typeof body['policy'] === 'object' && !Array.isArray(body['policy'])) {
      return `${JSON.stringify(body['policy'], null, 2)}\n`;
    }
    if (body['document'] && typeof body['document'] === 'object' && !Array.isArray(body['document'])) {
      return `${JSON.stringify(body['document'], null, 2)}\n`;
    }
    throw new CoreError(
      'VALIDATION',
      'missing_policy_source',
      'Request must provide rawSource (HuJSON/JSON string) or policy (JSON object)',
      400,
    );
  }

  private syncLegacySettingsFromPolicy(policy: MeshPolicyDocument): void {
    this.db.setSetting(TIER_MATRIX_SETTING_KEY, policy.defaults.environment.tierMatrix);
    this.db.setOnboardDefaultPolicy(extractLegacyOnboardPolicy(policy));
  }

  private async applyPolicyEffects(
    policy: MeshPolicyDocument,
    actorId: string,
    approveUpgrades: boolean,
  ): Promise<{
    deviceDriftActions: number;
    deviceRevocationsOnline: number;
    deviceRevocationsQueued: number;
  }> {
    const nowIso = new Date(this.nowFn()).toISOString();
    const axis2 = planAndApplyDeviceEnvPolicyLinks(this.db, {
      policy,
      approveUpgrades,
      nowIso,
    });
    let deviceRevocationsOnline = 0;
    let deviceRevocationsQueued = 0;
    for (const rev of axis2.revocationsNeeded) {
      const res = await this.reconciler.revokeDeviceEnvSessionsForPolicyDrift(
        rev.deviceId,
        rev.envId,
        actorId,
        rev.reason,
      );
      deviceRevocationsOnline += res.revokedOnline;
      deviceRevocationsQueued += res.queuedOffline;
    }
    return {
      deviceDriftActions: axis2.actions.length,
      deviceRevocationsOnline,
      deviceRevocationsQueued,
    };
  }

  public handleGetMesh(actor?: Actor, opts: { includeNone?: boolean } = {}) {
    const isOwner = !actor || actor.kind !== 'agent-token';
    const includeNone = opts.includeNone !== false;
    const envs = this.db.listEnvironments();
    const tagsByEnvId = this.db.getEnvironmentTagsMap();
    const loadedPolicy = this.db.loadActiveCompiledPolicy();
    const activePolicy = loadedPolicy.ok ? loadedPolicy.policy : null;
    const tierMatrix = activePolicy
      ? activePolicy.defaults.environment.tierMatrix
      : getEffectiveTierMatrix(this.db);
    const policies = this.db.listMeshEdgePolicies();
    const policyByKey = new Map(policies.map((p) => [`${p.source_env_id}:${p.target_env_id}`, p]));
    const states = this.db.listMeshEdgeState();
    const stateByKey = new Map(states.map((s) => [`${s.source_env_id}:${s.target_env_id}`, s]));
    const nowMs = this.nowFn();

    // P1-1: For non-owner callers (e.g. agent-token), build per-target allowlists of visible
    // sanitized URLs matching toSanitizedEnvironmentDto (exclude human-only and unapproved routes).
    const allowedUrlsByEnvId = new Map<string, Set<string>>();
    if (!isOwner) {
      for (const env of envs) {
        const endpoints = this.db.listEnvironmentEndpoints(env.id);
        const allowed = new Set<string>();
        for (const ep of endpoints) {
          const cleanEp = sanitizeMeshRouteUrl(ep.url);
          if (cleanEp && ep.purpose !== 'human' && ep.approval_status === 'approved') {
            allowed.add(cleanEp);
          }
        }
        const cleanPrimary = sanitizeMeshRouteUrl(env.primary_url);
        if (cleanPrimary) {
          const primaryEps = endpoints.filter(
            (ep) => sanitizeMeshRouteUrl(ep.url) === cleanPrimary,
          );
          const primaryIsHumanOnly =
            primaryEps.length > 0 && primaryEps.every((ep) => ep.purpose === 'human');
          if (!primaryIsHumanOnly) {
            allowed.add(cleanPrimary);
          }
        }
        allowedUrlsByEnvId.set(env.id, allowed);
      }
    }

    const edges: Array<{
      sourceEnvId: string;
      sourceLabel: string;
      sourceTier: string;
      targetEnvId: string;
      targetLabel: string;
      targetTier: string;
      desiredAccess: PeerAccessLevel;
      observedAccess: PeerAccessLevel | null;
      accessOverride: PeerAccessLevel | null;
      overrideExpiresAt: string | null;
      approvedBy: string | null;
      overrideSource: MeshEdgeOverrideSource | null;
      state: string;
      targetSessionId: string | null;
      observedExpiresAt: string | null;
      lastLinkedUrl: string | null;
      observedUrls: string[];
      retryAfter: string | null;
      attemptCount: number;
      lastReconciledAt: string | null;
      lastError: string | null;
    }> = [];

    for (const source of envs) {
      for (const target of envs) {
        if (source.id === target.id) continue;
        const key = `${source.id}:${target.id}`;
        const policy = policyByKey.get(key) ?? null;
        const st = stateByKey.get(key) ?? null;
        const desiredAccess: PeerAccessLevel = activePolicy
          ? compileEdgeAccess({
              policy: activePolicy,
              source,
              target,
              tagsByEnvId,
              edgePolicy: policy,
              nowMs,
            }).desiredAccess
          : 'none';
        const stateStr =
          st?.state ??
          (desiredAccess === 'none'
            ? source.status === 'quarantined' || target.status === 'quarantined'
              ? 'QUARANTINED'
              : 'NONE'
            : 'PENDING');

        if (
          !includeNone &&
          desiredAccess === 'none' &&
          !st?.observed_access &&
          (stateStr === 'NONE' || stateStr === 'REMOVED' || stateStr === 'UNLINKED')
        ) {
          continue;
        }

        let lastLinkedUrl = sanitizeMeshRouteUrl(st?.last_linked_url);
        let observedUrls = parseObservedUrls(st?.observed_urls_json);
        if (!isOwner) {
          const allowed = allowedUrlsByEnvId.get(target.id);
          if (lastLinkedUrl && (!allowed || !allowed.has(lastLinkedUrl))) {
            lastLinkedUrl = null;
          }
          observedUrls = allowed ? observedUrls.filter((u) => allowed.has(u)) : [];
        }

        edges.push({
          sourceEnvId: source.id,
          sourceLabel: source.label,
          sourceTier: source.trust_tier,
          targetEnvId: target.id,
          targetLabel: target.label,
          targetTier: target.trust_tier,
          desiredAccess,
          observedAccess: st?.observed_access ?? null,
          accessOverride: policy?.access_override ?? null,
          overrideExpiresAt: policy?.override_expires_at ?? null,
          approvedBy: policy?.approved_by ?? null,
          overrideSource: policy ? getEdgeOverrideSource(policy) : null,
          state: stateStr,
          targetSessionId: st?.target_session_id ?? null,
          observedExpiresAt: st?.observed_expires_at ?? null,
          lastLinkedUrl,
          observedUrls,
          retryAfter: st?.retry_after ?? null,
          attemptCount: st?.attempt_count ?? 0,
          lastReconciledAt: st?.last_reconciled_at ?? null,
          lastError: st?.last_error ?? null,
        });
      }
    }

    return {
      environments: envs.map((e) =>
        this.db.toEnvironmentDto(e, { includeHumanUrls: isOwner, isOwner }),
      ),
      tierMatrix,
      policyMeta: {
        revision: loadedPolicy.revision?.revision ?? null,
        etag: loadedPolicy.revision?.etag ?? null,
        compileError: loadedPolicy.ok ? null : loadedPolicy.error,
        defaultEnvPreset: activePolicy?.defaults.environment.preset ?? null,
      },
      overrides: policies.map((p) => ({
        sourceEnvId: p.source_env_id,
        targetEnvId: p.target_env_id,
        accessOverride: p.access_override,
        overrideExpiresAt: p.override_expires_at ?? null,
        approvedBy: p.approved_by,
        overrideSource: getEdgeOverrideSource(p),
        updatedAt: p.updated_at,
      })),
      edges,
      reconcilerStatus: this.reconciler.getStatus(),
    };
  }

  // ---- Policy v1A Canonical Operations ----

  public handleGetPolicy() {
    const loaded = this.db.loadActiveCompiledPolicy();
    const lkg = loaded.ok
      ? null
      : this.db.findLastKnownGoodPolicyRevision(loaded.revision?.revision);

    return {
      revision: loaded.revision?.revision ?? null,
      etag: loaded.revision?.etag ?? null,
      schemaVersion: loaded.revision?.schema_version ?? 1,
      rawSource: loaded.revision?.raw_source ?? '',
      canonical: loaded.ok ? loaded.policy : null,
      compileError: loaded.ok ? null : loaded.error,
      lastKnownGoodRevision: lkg
        ? {
            revision: lkg.revision,
            etag: lkg.etag,
            summary: lkg.summary,
            createdBy: lkg.created_by,
            createdAt: lkg.created_at,
          }
        : null,
      summary: loaded.revision?.summary ?? null,
      createdBy: loaded.revision?.created_by ?? null,
      createdAt: loaded.revision?.created_at ?? null,
      rolledBackFrom: loaded.revision?.rolled_back_from ?? null,
      presets: {
        environment: Object.values(ENV_PRESET_DEFINITIONS),
        device: Object.values(DEVICE_PRESET_DEFINITIONS),
      },
    };
  }

  public handlePreviewPolicy(body: Record<string, unknown>) {
    const rawSource = this.extractCandidateSource(body);
    let parsed: ReturnType<typeof parseAndValidatePolicySource>;
    try {
      parsed = parseAndValidatePolicySource(rawSource);
    } catch (err) {
      throw toValidationCoreError(err);
    }

    const loaded = this.db.loadActiveCompiledPolicy();
    const preview = previewPolicyDocument({
      candidate: parsed.canonical,
      currentPolicy: loaded.ok ? loaded.policy : null,
      ruleCount: parsed.ruleCount,
      baseWarnings: parsed.warnings,
      envs: this.db.listEnvironments(),
      tagsByEnvId: this.db.getEnvironmentTagsMap(),
      edgePolicies: this.db.listMeshEdgePolicies(),
      edgeStates: this.db.listMeshEdgeState(),
      devices: this.db.listDevices(),
      deviceLinks: this.db.listDeviceEnvLinks(),
      frozen: this.db.getReconcileFrozen(),
      nowMs: this.nowFn(),
    });

    return {
      activeRevision: loaded.revision?.revision ?? null,
      activeEtag: loaded.revision?.etag ?? null,
      ...preview,
    };
  }

  public async handleApplyPolicy(rawActor: Actor | string, body: Record<string, unknown>) {
    const actor = normalizeActor(rawActor);
    assertOwnerActor(actor, 'mesh.policy.apply');

    const rawSource = this.extractCandidateSource(body);
    let parsed: ReturnType<typeof parseAndValidatePolicySource>;
    try {
      parsed = parseAndValidatePolicySource(rawSource);
    } catch (err) {
      throw toValidationCoreError(err);
    }

    const expectedEtag =
      typeof body['expectedEtag'] === 'string' && body['expectedEtag'].trim().length > 0
        ? body['expectedEtag'].trim()
        : typeof body['ifMatch'] === 'string' && body['ifMatch'].trim().length > 0
          ? body['ifMatch'].trim()
          : null;

    if (!expectedEtag) {
      throw new CoreError(
        'VALIDATION',
        'expected_etag_required',
        'mesh.policy.apply requires expectedEtag (or If-Match header) for optimistic concurrency control',
        400,
      );
    }

    const summary =
      typeof body['summary'] === 'string' && body['summary'].trim().length > 0
        ? body['summary'].trim().slice(0, 280)
        : 'Policy updated';
    const approveUpgrades = body['approveUpgrades'] === true;

    const loadedBefore = this.db.loadActiveCompiledPolicy();
    const preview = previewPolicyDocument({
      candidate: parsed.canonical,
      currentPolicy: loadedBefore.ok ? loadedBefore.policy : null,
      ruleCount: parsed.ruleCount,
      baseWarnings: parsed.warnings,
      envs: this.db.listEnvironments(),
      tagsByEnvId: this.db.getEnvironmentTagsMap(),
      edgePolicies: this.db.listMeshEdgePolicies(),
      edgeStates: this.db.listMeshEdgeState(),
      devices: this.db.listDevices(),
      deviceLinks: this.db.listDeviceEnvLinks(),
      frozen: this.db.getReconcileFrozen(),
      nowMs: this.nowFn(),
    });

    const rev = this.db.transaction(() => {
      const created = this.db.commitPolicyRevision({
        rawSource: parsed.rawSource,
        canonicalJson: parsed.canonicalJson,
        schemaVersion: 1,
        summary,
        createdBy: actor.id,
        expectedEtag,
        nowIso: new Date(this.nowFn()).toISOString(),
      });
      this.syncLegacySettingsFromPolicy(parsed.canonical);
      return created;
    });

    const effects = await this.applyPolicyEffects(parsed.canonical, actor.id, approveUpgrades);

    this.audit.record({
      actor: actor.id,
      action: 'mesh.policy.apply',
      target: `rev:${rev.revision}`,
      outcome: 'ok',
      detail: {
        revision: rev.revision,
        etag: rev.etag,
        summary,
        approveUpgrades,
        axis1Summary: preview.axis1.summary,
        axis2Summary: preview.axis2.summary,
        effects,
      },
    });

    if (body['reconcileNow'] === true || approveUpgrades) {
      void this.reconciler
        .reconcileNow({ actor: actor.id, approveUpgrades })
        .catch(() => {});
    }

    return {
      revision: rev.revision,
      etag: rev.etag,
      summary: rev.summary,
      createdBy: rev.created_by,
      createdAt: rev.created_at,
      approveUpgrades,
      canonical: parsed.canonical,
      warnings: preview.warnings,
      axis1: preview.axis1.summary,
      axis2: preview.axis2.summary,
      effects,
    };
  }

  public handlePolicyHistory(limit?: number) {
    const activeRev = this.db.getActivePolicyRevisionNumber();
    const revisions = this.db.listPolicyRevisions(limit ?? 50).map((r) => ({
      revision: r.revision,
      etag: r.etag,
      schemaVersion: r.schema_version,
      summary: r.summary,
      createdBy: r.created_by,
      createdAt: r.created_at,
      rolledBackFrom: r.rolled_back_from,
      active: r.revision === activeRev,
    }));
    return { activeRevision: activeRev, revisions };
  }

  public async handleRollbackPolicy(rawActor: Actor | string, body: Record<string, unknown>) {
    const actor = normalizeActor(rawActor);
    assertOwnerActor(actor, 'mesh.policy.rollback');

    const targetRevNum =
      typeof body['targetRevision'] === 'number'
        ? Math.floor(body['targetRevision'])
        : typeof body['revision'] === 'number'
          ? Math.floor(body['revision'])
          : Number.NaN;
    if (!Number.isInteger(targetRevNum) || targetRevNum < 1) {
      throw new CoreError(
        'VALIDATION',
        'invalid_target_revision',
        'targetRevision must be a positive integer',
        400,
      );
    }

    const targetRev = this.db.getPolicyRevision(targetRevNum);
    if (!targetRev) {
      throw new CoreError(
        'NOT_FOUND',
        'policy_revision_not_found',
        `Policy revision #${targetRevNum} not found`,
        404,
      );
    }

    let parsed: ReturnType<typeof parseAndValidatePolicySource>;
    try {
      parsed = parseAndValidatePolicySource(targetRev.raw_source);
    } catch (err) {
      throw toValidationCoreError(err);
    }

    const expectedEtag =
      typeof body['expectedEtag'] === 'string' && body['expectedEtag'].trim().length > 0
        ? body['expectedEtag'].trim()
        : typeof body['ifMatch'] === 'string' && body['ifMatch'].trim().length > 0
          ? body['ifMatch'].trim()
          : null;

    // Rollback defaults approveUpgrades to true on explicit owner rollback
    const approveUpgrades = body['approveUpgrades'] === undefined ? true : body['approveUpgrades'] === true;

    const loadedBefore = this.db.loadActiveCompiledPolicy();
    const preview = previewPolicyDocument({
      candidate: parsed.canonical,
      currentPolicy: loadedBefore.ok ? loadedBefore.policy : null,
      ruleCount: parsed.ruleCount,
      baseWarnings: parsed.warnings,
      envs: this.db.listEnvironments(),
      tagsByEnvId: this.db.getEnvironmentTagsMap(),
      edgePolicies: this.db.listMeshEdgePolicies(),
      edgeStates: this.db.listMeshEdgeState(),
      devices: this.db.listDevices(),
      deviceLinks: this.db.listDeviceEnvLinks(),
      frozen: this.db.getReconcileFrozen(),
      nowMs: this.nowFn(),
    });

    if (body['dryRun'] === true) {
      return {
        dryRun: true,
        operationId: 'mesh.policy.rollback',
        valid: true,
        target: `rev:${targetRevNum}`,
        targetRevision: targetRevNum,
        approveUpgrades,
        warnings: preview.warnings,
        axis1: preview.axis1,
        axis2: preview.axis2,
        graph: preview.graph,
        plan: {
          summary: `Rollback policy to Rev #${targetRevNum} (${preview.axis1.summary.added}+/${preview.axis1.summary.removed}- edges)`,
          warnings: preview.warnings,
        },
      };
    }

    const summary =
      typeof body['summary'] === 'string' && body['summary'].trim().length > 0
        ? body['summary'].trim().slice(0, 280)
        : `Rollback to revision #${targetRevNum}`;

    const rev = this.db.transaction(() => {
      const created = this.db.commitPolicyRevision({
        rawSource: targetRev.raw_source,
        canonicalJson: parsed.canonicalJson,
        schemaVersion: 1,
        summary,
        createdBy: actor.id,
        rolledBackFrom: targetRevNum,
        expectedEtag,
        nowIso: new Date(this.nowFn()).toISOString(),
      });
      this.syncLegacySettingsFromPolicy(parsed.canonical);
      return created;
    });

    const effects = await this.applyPolicyEffects(parsed.canonical, actor.id, approveUpgrades);

    this.audit.record({
      actor: actor.id,
      action: 'mesh.policy.rollback',
      target: `rev:${rev.revision}`,
      outcome: 'ok',
      detail: {
        revision: rev.revision,
        etag: rev.etag,
        rolledBackFrom: targetRevNum,
        approveUpgrades,
        warnings: preview.warnings,
        effects,
      },
    });

    // P1-6: Propagate approveUpgrades to Axis 1 peer-link reconciliation on rollback
    if (body['reconcileNow'] !== false) {
      void this.reconciler
        .reconcileNow({ actor: actor.id, approveUpgrades })
        .catch(() => {});
    }

    return {
      revision: rev.revision,
      etag: rev.etag,
      rolledBackFrom: targetRevNum,
      summary: rev.summary,
      createdBy: rev.created_by,
      createdAt: rev.created_at,
      approveUpgrades,
      canonical: parsed.canonical,
      warnings: preview.warnings,
      axis1: preview.axis1.summary,
      axis2: preview.axis2.summary,
      effects,
    };
  }

  public handleExplainEdge(sourceEnvIdOrLabel: string, targetEnvIdOrLabel: string) {
    const source = this.resolveEnv(sourceEnvIdOrLabel);
    const target = this.resolveEnv(targetEnvIdOrLabel);
    if (!source || !target) {
      throw new CoreError('NOT_FOUND', 'env_not_found', 'Source or target environment not found', 404);
    }

    const loaded = this.db.loadActiveCompiledPolicy();
    const edgePolicy = this.db.getMeshEdgePolicy(source.id, target.id);
    const edgeState = this.db.getMeshEdgeState(source.id, target.id);

    if (!loaded.ok) {
      return {
        revision: loaded.revision?.revision ?? null,
        compileError: loaded.error,
        sourceEnvId: source.id,
        sourceLabel: source.label,
        targetEnvId: target.id,
        targetLabel: target.label,
        desiredAccess: 'none' as PeerAccessLevel,
        actual: {
          observedAccess: edgeState?.observed_access ?? null,
          state: edgeState?.state ?? 'NONE',
          targetSessionId: edgeState?.target_session_id ?? null,
        },
        summary: `Active policy failed to compile (fail-closed): ${loaded.error}`,
      };
    }

    const trace = compileEdgeAccess({
      policy: loaded.policy,
      source,
      target,
      tagsByEnvId: this.db.getEnvironmentTagsMap(),
      edgePolicy,
      peerLinksFrozen: this.db.getReconcileFrozen().peerLinks,
      nowMs: this.nowFn(),
    });

    return {
      revision: loaded.revision.revision,
      etag: loaded.revision.etag,
      ...trace,
      actual: {
        observedAccess: edgeState?.observed_access ?? null,
        state: edgeState?.state ?? (trace.desiredAccess === 'none' ? 'NONE' : 'PENDING'),
        targetSessionId: edgeState?.target_session_id ?? null,
        lastLinkedUrl: sanitizeMeshRouteUrl(edgeState?.last_linked_url),
        lastReconciledAt: edgeState?.last_reconciled_at ?? null,
      },
    };
  }

  public handleExplainDevice(deviceIdOrLabel: string, envIdOrLabel: string) {
    const device = this.resolveDevice(deviceIdOrLabel);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${deviceIdOrLabel}" not found`, 404);
    }
    const env = this.resolveEnv(envIdOrLabel);
    if (!env) {
      throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${envIdOrLabel}" not found`, 404);
    }

    const loaded = this.db.loadActiveCompiledPolicy();
    const existingLink = this.db.getDeviceEnvLink(device.id, env.id);
    const existingLinkedSet = new Set(
      this.db
        .listDeviceEnvLinks({ deviceId: device.id })
        .filter((l) => l.state === 'LINKED' || l.state === 'PENDING_SYNC' || l.state === 'OFFLINE_WAIT')
        .map((l) => l.env_id),
    );

    if (!loaded.ok) {
      return {
        revision: loaded.revision?.revision ?? null,
        compileError: loaded.error,
        deviceId: device.id,
        deviceLabel: device.label,
        envId: env.id,
        envLabel: env.label,
        desiredProfile: 'none',
        actual: existingLink
          ? {
              state: existingLink.state,
              linkedProfile: existingLink.linked_profile,
              desiredProfile: existingLink.desired_profile,
              approvalStatus: existingLink.approval_status,
            }
          : null,
        summary: `Active policy failed to compile (fail-closed): ${loaded.error}`,
      };
    }

    const trace = compileDeviceEnvAccess({
      policy: loaded.policy,
      device,
      env,
      tagsByEnvId: this.db.getEnvironmentTagsMap(),
      frozen: this.db.getReconcileFrozen(),
      existingLinkedEnvIds: existingLinkedSet,
    });

    return {
      revision: loaded.revision.revision,
      etag: loaded.revision.etag,
      ...trace,
      actual: existingLink
        ? {
            state: existingLink.state,
            linkedProfile: existingLink.linked_profile,
            desiredProfile: existingLink.desired_profile,
            approvalStatus: existingLink.approval_status,
            approvedBy: existingLink.approved_by,
            lastSyncedAt: existingLink.last_synced_at,
          }
        : null,
    };
  }

  public handleSetEnvTags(
    rawActor: Actor | string,
    envIdOrLabel: string,
    body: Record<string, unknown>,
  ) {
    const actor = normalizeActor(rawActor);
    assertOwnerActor(actor, 'env.tags.set');
    const env = this.resolveEnv(envIdOrLabel);
    if (!env) {
      throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${envIdOrLabel}" not found`, 404);
    }

    let tags: string[];
    try {
      tags = validateEnvTagsList(body['tags']);
    } catch (err) {
      throw toValidationCoreError(err);
    }

    const previousTags = this.db.listEnvironmentTagNames(env.id);
    if (body['dryRun'] === true) {
      return {
        dryRun: true,
        operationId: 'env.tags.set',
        valid: true,
        target: env.id,
        plan: {
          summary: `Set tags on "${env.label}" to [${tags.join(', ')}]`,
          changes: { previousTags, tags },
          warnings: [],
        },
      };
    }

    const records = this.db.setEnvironmentTags(
      env.id,
      tags,
      actor.id,
      'owner',
      new Date(this.nowFn()).toISOString(),
    );
    this.audit.record({
      actor: actor.id,
      action: 'env.tags.set',
      target: env.id,
      outcome: 'ok',
      detail: { label: env.label, previousTags, tags },
    });

    const freshEnv = this.db.getEnvironmentById(env.id) ?? env;
    return {
      envId: env.id,
      label: env.label,
      tags: records.map((r) => r.tag),
      records,
      environment: this.db.toEnvironmentDto(freshEnv, { includeHumanUrls: true, isOwner: true }),
    };
  }

  public async handleSetEnvPolicy(
    rawActor: Actor | string,
    envIdOrLabel: string,
    body: Record<string, unknown>,
  ) {
    const actor = normalizeActor(rawActor);
    assertOwnerActor(actor, 'env.policy.set');
    const env = this.resolveEnv(envIdOrLabel);
    if (!env) {
      throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${envIdOrLabel}" not found`, 404);
    }

    const loaded = this.db.loadActiveCompiledPolicy();
    if (!loaded.ok) {
      throw new CoreError(
        'CONFLICT',
        'policy_corrupted',
        `Cannot update node policy while active policy is corrupted: ${loaded.error}`,
        409,
      );
    }

    const nextDoc: MeshPolicyDocument = JSON.parse(loaded.revision.canonical_json) as MeshPolicyDocument;
    if (body['clear'] === true) {
      delete nextDoc.nodes[env.id];
    } else {
      const nodePatch: Record<string, unknown> = {};
      for (const k of [
        'preset',
        'allowGlobalGrants',
        'outbound',
        'inbound',
        'extraOutbound',
        'extraInbound',
        'clientConsent',
      ]) {
        if (body[k] !== undefined) nodePatch[k] = body[k];
      }
      if (Object.keys(nodePatch).length === 0) {
        throw new CoreError(
          'VALIDATION',
          'empty_node_policy',
          'Provide at least one node policy field (preset, outbound, inbound, extraOutbound, extraInbound, clientConsent, allowGlobalGrants) or clear: true',
          400,
        );
      }
      nextDoc.nodes[env.id] = nodePatch as MeshPolicyDocument['nodes'][string];
    }

    let validated: ReturnType<typeof validateAndNormalizePolicyObject>;
    try {
      validated = validateAndNormalizePolicyObject(nextDoc);
    } catch (err) {
      throw toValidationCoreError(err);
    }

    if (body['dryRun'] === true) {
      return {
        dryRun: true,
        operationId: 'env.policy.set',
        valid: true,
        target: env.id,
        plan: {
          summary: `Update node policy for "${env.label}"`,
          changes: { nodePolicy: validated.canonical.nodes[env.id] ?? null },
          warnings: validated.warnings,
        },
      };
    }

    const rawSource = `${JSON.stringify(validated.canonical, null, 2)}\n`;
    const approveUpgrades = body['approveUpgrades'] === true;
    // P1-3: Honor both expectedEtag and HTTP If-Match header (forwarded as ifMatch)
    const expectedEtag =
      typeof body['expectedEtag'] === 'string' && body['expectedEtag'].trim().length > 0
        ? body['expectedEtag'].trim()
        : typeof body['ifMatch'] === 'string' && body['ifMatch'].trim().length > 0
          ? body['ifMatch'].trim()
          : null;

    const rev = this.db.transaction(() => {
      const created = this.db.commitPolicyRevision({
        rawSource,
        canonicalJson: validated.canonicalJson,
        schemaVersion: 1,
        summary: `Update node policy for ${env.label}`,
        createdBy: actor.id,
        expectedEtag,
        nowIso: new Date(this.nowFn()).toISOString(),
      });
      this.syncLegacySettingsFromPolicy(validated.canonical);
      return created;
    });

    const effects = await this.applyPolicyEffects(validated.canonical, actor.id, approveUpgrades);

    this.audit.record({
      actor: actor.id,
      action: 'env.policy.set',
      target: env.id,
      outcome: 'ok',
      detail: {
        label: env.label,
        revision: rev.revision,
        etag: rev.etag,
        nodePolicy: validated.canonical.nodes[env.id] ?? null,
        effects,
      },
    });

    return {
      envId: env.id,
      label: env.label,
      nodePolicy: validated.canonical.nodes[env.id] ?? null,
      revision: rev.revision,
      etag: rev.etag,
      effects,
    };
  }

  public async handleSetDevicePolicy(
    rawActor: Actor | string,
    deviceIdOrLabel: string,
    body: Record<string, unknown>,
  ) {
    const actor = normalizeActor(rawActor);
    assertOwnerActor(actor, 'device.policy.set');
    const device = this.resolveDevice(deviceIdOrLabel);
    if (!device) {
      throw new CoreError('NOT_FOUND', 'device_not_found', `Device "${deviceIdOrLabel}" not found`, 404);
    }

    const loaded = this.db.loadActiveCompiledPolicy();
    if (!loaded.ok) {
      throw new CoreError(
        'CONFLICT',
        'policy_corrupted',
        `Cannot update device policy while active policy is corrupted: ${loaded.error}`,
        409,
      );
    }

    const nextDoc: MeshPolicyDocument = JSON.parse(loaded.revision.canonical_json) as MeshPolicyDocument;
    const devKey = device.id.toLowerCase();
    if (body['clear'] === true) {
      delete nextDoc.devices[devKey];
    } else {
      const devPatch: Record<string, unknown> = { ...(nextDoc.devices[devKey] ?? {}) };
      for (const k of [
        'preset',
        'targets',
        'scopeProfile',
        'fanoutMode',
        'requireApproval',
        'requireApprovalForFull',
      ]) {
        if (body[k] !== undefined) devPatch[k] = body[k];
      }
      if (Object.keys(devPatch).length === 0) {
        throw new CoreError(
          'VALIDATION',
          'empty_device_policy',
          'Provide at least one device policy field (preset, targets, scopeProfile, fanoutMode, requireApproval, requireApprovalForFull) or clear: true',
          400,
        );
      }
      nextDoc.devices[devKey] = devPatch as MeshPolicyDocument['devices'][string];
    }

    let validated: ReturnType<typeof validateAndNormalizePolicyObject>;
    try {
      validated = validateAndNormalizePolicyObject(nextDoc);
    } catch (err) {
      throw toValidationCoreError(err);
    }

    if (body['dryRun'] === true) {
      return {
        dryRun: true,
        operationId: 'device.policy.set',
        valid: true,
        target: device.id,
        plan: {
          summary: `Update device policy for "${device.label}"`,
          changes: { devicePolicy: validated.canonical.devices[devKey] ?? null },
          warnings: validated.warnings,
        },
      };
    }

    const rawSource = `${JSON.stringify(validated.canonical, null, 2)}\n`;
    const approveUpgrades = body['approveUpgrades'] === true;
    // P1-3: Honor both expectedEtag and HTTP If-Match header (forwarded as ifMatch)
    const expectedEtag =
      typeof body['expectedEtag'] === 'string' && body['expectedEtag'].trim().length > 0
        ? body['expectedEtag'].trim()
        : typeof body['ifMatch'] === 'string' && body['ifMatch'].trim().length > 0
          ? body['ifMatch'].trim()
          : null;

    const devPolicy = validated.canonical.devices[devKey];
    const runCommitAndEffects = async () => {
      const rev = this.db.transaction(() => {
        const created = this.db.commitPolicyRevision({
          rawSource,
          canonicalJson: validated.canonicalJson,
          schemaVersion: 1,
          summary: `Update device policy for ${device.label}`,
          createdBy: actor.id,
          expectedEtag,
          nowIso: new Date(this.nowFn()).toISOString(),
        });
        this.syncLegacySettingsFromPolicy(validated.canonical);
        // P2-7: Mirror preset/fanout/profile on devices row under device lock (never touching revoked_at!)
        const latestDev = this.db.getDeviceById(device.id);
        if (devPolicy && latestDev && latestDev.revoked_at === null) {
          this.db.upsertDevice({
            id: latestDev.id,
            label: latestDev.label,
            surface: latestDev.surface,
            defaultProfile: devPolicy.scopeProfile ?? latestDev.default_profile,
            policyPreset: devPolicy.preset ?? latestDev.policy_preset,
            fanoutMode: devPolicy.fanoutMode ?? latestDev.fanout_mode,
          });
        }
        return created;
      });
      const effects = await this.applyPolicyEffects(validated.canonical, actor.id, approveUpgrades);
      return { rev, effects };
    };

    const { rev, effects } = this.withDeviceLockFn
      ? await this.withDeviceLockFn(device.id, runCommitAndEffects)
      : await runCommitAndEffects();

    this.audit.record({
      actor: actor.id,
      action: 'device.policy.set',
      target: device.id,
      outcome: 'ok',
      detail: {
        label: device.label,
        revision: rev.revision,
        etag: rev.etag,
        devicePolicy: devPolicy ?? null,
        effects,
      },
    });

    return {
      deviceId: device.id,
      label: device.label,
      devicePolicy: devPolicy ?? null,
      revision: rev.revision,
      etag: rev.etag,
      effects,
    };
  }

  // ---- Per-Edge Override & Legacy Mesh Policy Compatibility ----

  public planEdgeOverride(
    rawActor: Actor | string,
    sourceEnvId: string,
    targetEnvId: string,
    body: Record<string, unknown>,
  ): PlannedEdgeOverride {
    const actor = normalizeActor(rawActor);
    if (sourceEnvId === targetEnvId) {
      throw new RedactedError('invalid_edge', 'Source and target environments must be distinct', 400);
    }
    const source = this.db.getEnvironmentById(sourceEnvId);
    const target = this.db.getEnvironmentById(targetEnvId);
    if (!source || !target) {
      throw new RedactedError('env_not_found', 'Source or target environment not found', 404);
    }

    const rawOverride = body['accessOverride'] ?? body['access'];
    // Compare agent-token overrides against COMPILED policy (not raw tierMatrix[src][dst]!)
    const loadedPolicy = this.db.loadActiveCompiledPolicy();
    const compiledBaseline: PeerAccessLevel = loadedPolicy.ok
      ? compileEdgeAccess({
          policy: loadedPolicy.policy,
          source,
          target,
          tagsByEnvId: this.db.getEnvironmentTagsMap(),
          edgePolicy: null,
          nowMs: this.nowFn(),
        }).compiledAccess
      : 'none';

    const overrideSource: MeshEdgeOverrideSource = isOwnerActor(actor) ? 'owner' : 'agent';
    const existingPolicy = this.db.getMeshEdgePolicy(sourceEnvId, targetEnvId);
    const existingActive = isEdgeOverrideUnexpired(existingPolicy, this.nowFn());
    const existingSource = existingActive ? getEdgeOverrideSource(existingPolicy) : null;
    const existingEffective: PeerAccessLevel = existingActive
      ? existingSource === 'owner'
        ? existingPolicy!.access_override!
        : ACCESS_RANK[compiledBaseline] <= ACCESS_RANK[existingPolicy!.access_override!]
          ? compiledBaseline
          : existingPolicy!.access_override!
      : compiledBaseline;

    if (rawOverride === null || rawOverride === undefined || rawOverride === '') {
      const expiryCheck = validateOverrideExpiryInput({
        hasAccessOverride: false,
        expiresIn: body['expiresIn'],
        expiresAt: body['expiresAt'],
        nowMs: this.nowFn(),
      });
      if (!expiryCheck.ok) {
        throw new CoreError('VALIDATION', expiryCheck.code, expiryCheck.message, 400);
      }
      if (actor.kind === 'agent-token') {
        const isSourceNonTailnet =
          source.transport_class !== 'tailnet' && source.transport_class !== 'loopback-test';
        const wouldUpgrade = ACCESS_RANK[compiledBaseline] > ACCESS_RANK[existingEffective];
        if (isSourceNonTailnet || target.trust_tier === 'core' || wouldUpgrade) {
          this.audit.record({
            actor: actor.id,
            action: 'mesh.edge_override_clear',
            target: `${sourceEnvId}->${targetEnvId}`,
            outcome: 'denied',
            detail: {
              reason: wouldUpgrade
                ? 'agent_upgrade_override_forbidden'
                : 'agent_edge_override_forbidden',
              sourceTransport: source.transport_class,
              targetTier: target.trust_tier,
            },
          });
          throw new CoreError(
            'FORBIDDEN',
            wouldUpgrade ? 'agent_upgrade_override_forbidden' : 'agent_edge_override_forbidden',
            'Agent tokens cannot clear an edge override that increases access, involves a non-tailnet source, or targets a core host',
            403,
          );
        }
      }
      return {
        actor,
        source,
        target,
        action: 'clear',
        accessOverride: null,
        overrideExpiresAt: null,
        approvedBy: null,
        overrideSource,
      };
    }

    if (!isValidPeerAccessLevel(rawOverride)) {
      throw new RedactedError(
        'invalid_access_level',
        'accessOverride must be one of: none, read-only, approval-required, auto-accept-edits, auto, full-access',
        400,
      );
    }

    const expiryCheck = validateOverrideExpiryInput({
      hasAccessOverride: true,
      expiresIn: body['expiresIn'],
      expiresAt: body['expiresAt'],
      nowMs: this.nowFn(),
    });
    if (!expiryCheck.ok) {
      throw new CoreError('VALIDATION', expiryCheck.code, expiryCheck.message, 400);
    }

    // P1-2 + P0-2: Agent tokens may ONLY apply downgrades (rank <= compiledBaseline),
    // NEVER override edges from a non-tailnet source or into a core target,
    // and NEVER self-approve (`approved_by` is ONLY set for passkey/local-admin; overrideSource = 'agent'!).
    if (actor.kind === 'agent-token') {
      const isSourceNonTailnet =
        source.transport_class !== 'tailnet' && source.transport_class !== 'loopback-test';
      if (isSourceNonTailnet) {
        this.audit.record({
          actor: actor.id,
          action: 'mesh.edge_override_set',
          target: `${sourceEnvId}->${targetEnvId}`,
          outcome: 'denied',
          detail: {
            reason: 'agent_non_tailnet_edge_override_forbidden',
            sourceTransport: source.transport_class,
            accessOverride: rawOverride,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'agent_non_tailnet_edge_override_forbidden',
          `Agent tokens cannot set mesh edge overrides for non-tailnet source "${source.label}" (${source.transport_class})`,
          403,
        );
      }

      if (target.trust_tier === 'core') {
        this.audit.record({
          actor: actor.id,
          action: 'mesh.edge_override_set',
          target: `${sourceEnvId}->${targetEnvId}`,
          outcome: 'denied',
          detail: {
            reason: 'agent_core_target_override_forbidden',
            targetTier: target.trust_tier,
            accessOverride: rawOverride,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'agent_core_target_override_forbidden',
          `Agent tokens cannot set mesh edge overrides targeting core host "${target.label}"`,
          403,
        );
      }

      // P0-4: Agent tokens may NEVER raise effective access above compiledBaseline OR above
      // an existing restrictive override (worker_token / owner / agent), nor replace an active
      // owner/worker_token cap at the same rank (must strictly downgrade if overwriting non-agent cap).
      const exceedsBaseline = ACCESS_RANK[rawOverride] > ACCESS_RANK[compiledBaseline];
      const exceedsExisting = ACCESS_RANK[rawOverride] > ACCESS_RANK[existingEffective];
      const overwritesNonAgentAtSameRank =
        existingActive &&
        (existingSource === 'owner' || existingSource === 'worker_token') &&
        ACCESS_RANK[rawOverride] >= ACCESS_RANK[existingEffective];

      if (exceedsBaseline || exceedsExisting || overwritesNonAgentAtSameRank) {
        this.audit.record({
          actor: actor.id,
          action: 'mesh.edge_override_set',
          target: `${sourceEnvId}->${targetEnvId}`,
          outcome: 'denied',
          detail: {
            reason: 'agent_upgrade_override_forbidden',
            compiledBaseline,
            existingEffective,
            existingSource,
            requestedOverride: rawOverride,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'agent_upgrade_override_forbidden',
          `Agent tokens may only set downgrade overrides (requested "${rawOverride}" cannot exceed compiled "${compiledBaseline}" or existing "${existingEffective}")`,
          403,
        );
      }
    }

    return {
      actor,
      source,
      target,
      action: 'set',
      accessOverride: rawOverride,
      overrideExpiresAt: expiryCheck.overrideExpiresAt,
      approvedBy: isOwnerActor(actor) ? actor.id : null,
      overrideSource,
    };
  }

  public handlePatchEdgeOverride(
    rawActor: Actor | string,
    sourceEnvId: string,
    targetEnvId: string,
    body: Record<string, unknown>,
  ) {
    const plan = this.planEdgeOverride(rawActor, sourceEnvId, targetEnvId, body);
    const { actor, source, target } = plan;

    if (plan.action === 'clear') {
      this.db.deleteMeshEdgePolicy(sourceEnvId, targetEnvId);
      this.audit.record({
        actor: actor.id,
        action: 'mesh.edge_override_clear',
        target: `${sourceEnvId}->${targetEnvId}`,
        outcome: 'ok',
        detail: { sourceLabel: source.label, targetLabel: target.label },
      });
      return {
        sourceEnvId,
        targetEnvId,
        accessOverride: null,
        overrideExpiresAt: null,
        approvedBy: null,
        overrideSource: null,
      };
    }

    const row = this.db.upsertMeshEdgePolicy({
      sourceEnvId,
      targetEnvId,
      accessOverride: plan.accessOverride,
      overrideExpiresAt: plan.overrideExpiresAt,
      approvedBy: plan.approvedBy,
      overrideSource: plan.overrideSource,
    });

    this.audit.record({
      actor: actor.id,
      action: 'mesh.edge_override_set',
      target: `${sourceEnvId}->${targetEnvId}`,
      outcome: 'ok',
      detail: {
        sourceLabel: source.label,
        targetLabel: target.label,
        accessOverride: row.access_override,
        overrideExpiresAt: row.override_expires_at ?? null,
        approvedBy: row.approved_by,
        overrideSource: row.override_source,
      },
    });

    return {
      sourceEnvId: row.source_env_id,
      targetEnvId: row.target_env_id,
      accessOverride: row.access_override,
      overrideExpiresAt: row.override_expires_at ?? null,
      approvedBy: row.approved_by,
      overrideSource: row.override_source,
      updatedAt: row.updated_at,
    };
  }

  public planMeshPolicy(
    rawActor: Actor | string,
    body: Record<string, unknown>,
  ): PlannedMeshPolicy {
    const actor = normalizeActor(rawActor);

    // P1-2: tierMatrix changes strictly require passkey or local-admin authentication
    if (body['tierMatrix'] !== undefined && !isOwnerActor(actor)) {
      this.audit.record({
        actor: actor.id,
        action: 'mesh.tier_matrix_update',
        outcome: 'denied',
        detail: { reason: 'tier_matrix_requires_owner_auth', actorKind: actor.kind },
      });
      throw new CoreError(
        'FORBIDDEN',
        'tier_matrix_requires_owner_auth',
        'Updating mesh tierMatrix requires owner passkey or local-admin authentication',
        403,
      );
    }

    let tierMatrix: TierAccessMatrix | null = null;
    if (body['tierMatrix'] !== undefined) {
      try {
        tierMatrix = validateAndNormalizeTierMatrix(body['tierMatrix']);
      } catch (err) {
        throw new RedactedError(
          'invalid_tier_matrix',
          err instanceof Error ? err.message : 'Invalid tierMatrix',
          400,
        );
      }
    }

    let edgeOverride: PlannedEdgeOverride | null = null;
    if (body['edgeOverride'] !== undefined) {
      if (!body['edgeOverride'] || typeof body['edgeOverride'] !== 'object' || Array.isArray(body['edgeOverride'])) {
        throw new RedactedError(
          'invalid_edge_override',
          'edgeOverride must be an object with sourceEnvId and targetEnvId',
          400,
        );
      }
      const eo = body['edgeOverride'] as Record<string, unknown>;
      const src = typeof eo['sourceEnvId'] === 'string' ? eo['sourceEnvId'] : '';
      const dst = typeof eo['targetEnvId'] === 'string' ? eo['targetEnvId'] : '';
      if (!src || !dst) {
        throw new RedactedError(
          'invalid_edge_override',
          'edgeOverride requires sourceEnvId and targetEnvId',
          400,
        );
      }
      edgeOverride = this.planEdgeOverride(actor, src, dst, eo);
    } else if (!isOwnerActor(actor)) {
      // Agent tokens calling mesh.policy.set without an edgeOverride (e.g. empty/dryRun) require owner auth
      this.audit.record({
        actor: actor.id,
        action: 'mesh.tier_matrix_update',
        outcome: 'denied',
        detail: { reason: 'tier_matrix_requires_owner_auth', actorKind: actor.kind },
      });
      throw new CoreError(
        'FORBIDDEN',
        'tier_matrix_requires_owner_auth',
        'mesh.policy.set requires owner passkey or local-admin authentication',
        403,
      );
    }

    return { actor, tierMatrix, edgeOverride };
  }

  public handlePostMeshPolicy(rawActor: Actor | string, body: Record<string, unknown>) {
    const plan = this.planMeshPolicy(rawActor, body);
    const { actor } = plan;
    let updatedTierMatrix = getEffectiveTierMatrix(this.db);
    let committedRevision: number | null = null;
    let committedEtag: string | null = null;

    if (plan.tierMatrix !== null) {
      updatedTierMatrix = plan.tierMatrix;
      const expectedEtag =
        typeof body['expectedEtag'] === 'string' && body['expectedEtag'].trim().length > 0
          ? body['expectedEtag'].trim()
          : typeof body['ifMatch'] === 'string' && body['ifMatch'].trim().length > 0
            ? body['ifMatch'].trim()
            : null;
      const rev = this.db.transaction(() => {
        // P1-5: Fail closed on corrupted active policy instead of wiping custom nodes/devices/grants/denies!
        const loaded = this.db.loadActiveCompiledPolicy();
        if (!loaded.ok) {
          throw new CoreError(
            'CONFLICT',
            'policy_corrupted',
            `Cannot update mesh tierMatrix while active policy is corrupted: ${loaded.error}`,
            409,
          );
        }
        const nextDoc = applyLegacyTierMatrixToPolicy(loaded.policy, updatedTierMatrix);
        const canonicalJson = canonicalizePolicyJson(nextDoc);
        const rawSource = `${JSON.stringify(nextDoc, null, 2)}\n`;
        const created = this.db.commitPolicyRevision({
          rawSource,
          canonicalJson,
          summary: 'Legacy mesh.policy.set (tierMatrix update)',
          createdBy: actor.id,
          expectedEtag,
          nowIso: new Date(this.nowFn()).toISOString(),
        });
        this.db.setSetting(TIER_MATRIX_SETTING_KEY, updatedTierMatrix);
        return created;
      });
      committedRevision = rev.revision;
      committedEtag = rev.etag;
      this.audit.record({
        actor: actor.id,
        action: 'mesh.tier_matrix_update',
        target: `rev:${rev.revision}`,
        outcome: 'ok',
        detail: { tierMatrix: updatedTierMatrix, revision: rev.revision, etag: rev.etag },
      });
    }

    let edgeOverrideResult: unknown = null;
    if (plan.edgeOverride !== null) {
      const eo = body['edgeOverride'] as Record<string, unknown>;
      edgeOverrideResult = this.handlePatchEdgeOverride(
        actor,
        plan.edgeOverride.source.id,
        plan.edgeOverride.target.id,
        eo,
      );
    }

    return {
      tierMatrix: updatedTierMatrix,
      edgeOverride: edgeOverrideResult,
      ...(committedRevision !== null ? { revision: committedRevision, etag: committedEtag } : {}),
    };
  }

  public async handleReconcile(
    rawActor: Actor | string,
    body: Record<string, unknown>,
    envId?: string,
  ) {
    const actor = normalizeActor(rawActor);
    if (envId && !this.db.getEnvironmentById(envId)) {
      throw new RedactedError('env_not_found', 'Environment not found', 404);
    }

    const forceRelink = body['forceRelink'] === true;
    const forceEdges = Array.isArray(body['forceEdges'])
      ? body['forceEdges']
          .filter(
            (e): e is { sourceEnvId: string; targetEnvId: string } =>
              Boolean(e) &&
              typeof e === 'object' &&
              typeof (e as Record<string, unknown>)['sourceEnvId'] === 'string' &&
              typeof (e as Record<string, unknown>)['targetEnvId'] === 'string',
          )
      : undefined;

    // Force-relink overrides DRIFT_UPGRADE_WAIT (actively elevating peer access) and rotates
    // peer-link sessions, so require fresh passkey step-up for human sessions when force flags are used.
    const hasForceFlags = forceRelink || Boolean(forceEdges && forceEdges.length > 0);
    if (
      hasForceFlags &&
      actor.kind === 'passkey' &&
      actor.authenticated !== false &&
      actor.isElevated === false &&
      body['dryRun'] !== true
    ) {
      throw new CoreError(
        'FORBIDDEN',
        'step_up_required',
        'Force re-linking mesh edges requires fresh passkey verification (step-up)',
        403,
      );
    }

    const result = await this.reconciler.reconcileNow({
      envId,
      forceRelink,
      forceEdges,
      actor: actor.id,
    });

    return { result };
  }
}
