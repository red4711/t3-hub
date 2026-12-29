import type { AuditLogger } from '../audit.ts';
import type {
  EnvironmentRecord,
  HubDatabase,
  PeerAccessLevel,
} from '../db.ts';
import {
  ACCESS_RANK,
  TIER_MATRIX_SETTING_KEY,
  getEffectiveTierMatrix,
  isValidPeerAccessLevel,
  resolveDesiredAccess,
  validateAndNormalizeTierMatrix,
  type TierAccessMatrix,
} from '../mesh/policy.ts';
import type { MeshReconciler } from '../mesh/reconciler.ts';
import { CoreError, type Actor } from '../ops/types.ts';
import { validateOverrideExpiryInput } from '../ops/validate.ts';
import { RedactedError } from '../redact.ts';

function normalizeActor(actor: Actor | string): Actor {
  return typeof actor === 'string' ? { kind: 'local-admin', id: actor } : actor;
}

function isOwnerActor(actor: Actor): boolean {
  return actor.kind === 'passkey' || actor.kind === 'local-admin';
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
  nowFn?: () => number;
}

export class MeshRoutes {
  private readonly db: HubDatabase;
  private readonly audit: AuditLogger;
  private readonly reconciler: MeshReconciler;
  private readonly nowFn: () => number;

  constructor(deps: MeshRoutesDeps) {
    this.db = deps.db;
    this.audit = deps.audit;
    this.reconciler = deps.reconciler;
    this.nowFn = deps.nowFn ?? (() => Date.now());
  }

  public handleGetMesh(actor?: Actor) {
    const isOwner = !actor || actor.kind !== 'agent-token';
    const envs = this.db.listEnvironments();
    const tierMatrix = getEffectiveTierMatrix(this.db);
    const policies = this.db.listMeshEdgePolicies();
    const policyByKey = new Map(policies.map((p) => [`${p.source_env_id}:${p.target_env_id}`, p]));
    const states = this.db.listMeshEdgeState();
    const stateByKey = new Map(states.map((s) => [`${s.source_env_id}:${s.target_env_id}`, s]));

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
        const desiredAccess = resolveDesiredAccess(source, target, tierMatrix, policy);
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
          state:
            st?.state ??
            (desiredAccess === 'none'
              ? source.status === 'quarantined' || target.status === 'quarantined'
                ? 'QUARANTINED'
                : 'NONE'
              : 'PENDING'),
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
      overrides: policies.map((p) => ({
        sourceEnvId: p.source_env_id,
        targetEnvId: p.target_env_id,
        accessOverride: p.access_override,
        overrideExpiresAt: p.override_expires_at ?? null,
        approvedBy: p.approved_by,
        updatedAt: p.updated_at,
      })),
      edges,
      reconcilerStatus: this.reconciler.getStatus(),
    };
  }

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
    const tierMatrix = getEffectiveTierMatrix(this.db);
    const tierDefault = tierMatrix[source.trust_tier][target.trust_tier];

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
        const existingPolicy = this.db.getMeshEdgePolicy(sourceEnvId, targetEnvId);
        const wouldUpgrade =
          existingPolicy !== null &&
          existingPolicy.access_override !== null &&
          ACCESS_RANK[tierDefault] > ACCESS_RANK[existingPolicy.access_override];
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

    // P1-2: Agent tokens may ONLY apply downgrades (rank <= tierDefault),
    // NEVER override edges from a non-tailnet source or into a core target,
    // and NEVER self-approve (`approved_by` is ONLY set for passkey/local-admin!).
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

      if (ACCESS_RANK[rawOverride] > ACCESS_RANK[tierDefault]) {
        this.audit.record({
          actor: actor.id,
          action: 'mesh.edge_override_set',
          target: `${sourceEnvId}->${targetEnvId}`,
          outcome: 'denied',
          detail: {
            reason: 'agent_upgrade_override_forbidden',
            tierDefault,
            requestedOverride: rawOverride,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'agent_upgrade_override_forbidden',
          `Agent tokens may only set downgrade overrides (requested "${rawOverride}" exceeds tier default "${tierDefault}")`,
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
      };
    }

    const row = this.db.upsertMeshEdgePolicy({
      sourceEnvId,
      targetEnvId,
      accessOverride: plan.accessOverride,
      overrideExpiresAt: plan.overrideExpiresAt,
      approvedBy: plan.approvedBy,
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
      },
    });

    return {
      sourceEnvId: row.source_env_id,
      targetEnvId: row.target_env_id,
      accessOverride: row.access_override,
      overrideExpiresAt: row.override_expires_at ?? null,
      approvedBy: row.approved_by,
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

    if (plan.tierMatrix !== null) {
      updatedTierMatrix = plan.tierMatrix;
      this.db.setSetting(TIER_MATRIX_SETTING_KEY, updatedTierMatrix);
      this.audit.record({
        actor: actor.id,
        action: 'mesh.tier_matrix_update',
        outcome: 'ok',
        detail: { tierMatrix: updatedTierMatrix },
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
