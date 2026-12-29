import type { AuditLogger } from '../audit.ts';
import {
  toWorkerPoolDto,
  toWorkspaceRecipeDto,
  type HubDatabase,
  type WorkerPoolDto,
  type WorkerPoolRecord,
  type WorkspaceRecipeDto,
  type WorkspaceRecipeRecord,
  type WorkspaceRecipeTrustTier,
} from '../db.ts';
import { CoreError, type Actor } from '../ops/types.ts';

export const ALLOWED_RECIPE_PROVIDERS = [
  'antigravity',
  'muse',
  'claudeAgent',
  'codex',
  'opencode',
] as const;

export type AllowedRecipeProvider = (typeof ALLOWED_RECIPE_PROVIDERS)[number];

const ALLOWED_PROVIDER_SET = new Set<string>(ALLOWED_RECIPE_PROVIDERS);
const ALLOWED_RECIPE_TRUST_TIERS = new Set<WorkspaceRecipeTrustTier>(['worker', 'sandbox']);

export const MAX_POOL_TOTAL = 64;
export const MIN_RECIPE_TTL_SECONDS = 60;
export const MAX_RECIPE_TTL_SECONDS = 86_400;
export const DEFAULT_RECIPE_TTL_SECONDS = 3600;
export const POOL_HEARTBEAT_STALE_MS = 5 * 60 * 1000; // 5 minutes

const SLUG_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export type PoolScaleAction = 'scale_up' | 'scale_down' | 'hold';

export interface PoolScaleIntent {
  desiredDelta: number;
  action: PoolScaleAction;
  targetTotal: number;
  reason: string;
}

export interface PoolScaleInput {
  enabled: boolean | number;
  minIdle?: number;
  maxTotal?: number;
  observedRunning?: number;
  observedIdle?: number;
  min_idle?: number;
  max_total?: number;
  observed_running?: number;
  observed_idle?: number;
}

export interface WorkerPoolWithIntentDto extends WorkerPoolDto {
  recipe: WorkspaceRecipeDto | null;
  scaleIntent: PoolScaleIntent;
}

/**
 * Pure Layer 1 declarative scale-intent computation (zero Docker/SSH/HTTP side effects).
 * Strictly bounded by [0, maxTotal] and enabled === 1.
 */
export function computePoolScaleIntent(pool: PoolScaleInput): PoolScaleIntent {
  const enabled = typeof pool.enabled === 'number' ? pool.enabled === 1 : Boolean(pool.enabled);
  const rawMax = pool.maxTotal ?? pool.max_total ?? 0;
  const rawMinIdle = pool.minIdle ?? pool.min_idle ?? 0;
  const rawRunning = pool.observedRunning ?? pool.observed_running ?? 0;
  const rawIdle = pool.observedIdle ?? pool.observed_idle ?? 0;

  const maxTotal = Math.max(0, Math.min(MAX_POOL_TOTAL, Math.floor(Number.isFinite(rawMax) ? rawMax : 0)));
  const minIdle = Math.max(
    0,
    Math.min(maxTotal, Math.floor(Number.isFinite(rawMinIdle) ? rawMinIdle : 0)),
  );
  const observedRunning = Math.max(0, Math.floor(Number.isFinite(rawRunning) ? rawRunning : 0));
  const observedIdle = Math.max(
    0,
    Math.min(observedRunning, Math.floor(Number.isFinite(rawIdle) ? rawIdle : 0)),
  );

  if (!enabled) {
    const desiredDelta = observedRunning > 0 ? -observedRunning : 0;
    return {
      desiredDelta,
      action: desiredDelta < 0 ? 'scale_down' : 'hold',
      targetTotal: 0,
      reason: observedRunning > 0 ? 'pool_disabled_drain' : 'pool_disabled',
    };
  }

  const busy = Math.max(0, observedRunning - observedIdle);
  const uncappedTarget = busy + minIdle;
  const targetTotal = Math.max(0, Math.min(maxTotal, uncappedTarget));
  const desiredDelta = targetTotal - observedRunning;

  if (desiredDelta > 0) {
    return {
      desiredDelta,
      action: 'scale_up',
      targetTotal,
      reason: 'below_min_idle',
    };
  }
  if (desiredDelta < 0) {
    return {
      desiredDelta,
      action: 'scale_down',
      targetTotal,
      reason: observedRunning > maxTotal ? 'above_max_total' : 'excess_idle_workers',
    };
  }
  return {
    desiredDelta: 0,
    action: 'hold',
    targetTotal,
    reason: uncappedTarget > maxTotal && observedIdle < minIdle ? 'capped_at_max_total' : 'at_desired_capacity',
  };
}

function assertValidSlugName(raw: unknown, field: string): string {
  if (typeof raw !== 'string') {
    throw new CoreError('VALIDATION', 'invalid_name', `${field} must be a non-empty string`, 400);
  }
  const trimmed = raw.trim();
  if (!SLUG_NAME_RE.test(trimmed)) {
    throw new CoreError(
      'VALIDATION',
      'invalid_name',
      `${field} must be 1-64 chars matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
      400,
    );
  }
  return trimmed;
}

function assertValidHttpsRepoUrl(raw: unknown): string {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new CoreError(
      'VALIDATION',
      'invalid_repo_url',
      'Each repo entry must be a non-empty HTTPS URL string',
      400,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length > 512 || /[\s\r\n]/.test(trimmed)) {
    throw new CoreError(
      'VALIDATION',
      'invalid_repo_url',
      'Repo URL must not contain whitespace and must be <= 512 chars',
      400,
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new CoreError(
      'VALIDATION',
      'invalid_repo_url',
      `Invalid repo URL "${trimmed}" (HTTPS URLs only)`,
      400,
    );
  }
  if (parsed.protocol !== 'https:') {
    throw new CoreError(
      'VALIDATION',
      'non_https_repo_url',
      `Repo URL "${trimmed}" must use https:// (got ${parsed.protocol})`,
      400,
    );
  }
  if (!parsed.hostname) {
    throw new CoreError('VALIDATION', 'invalid_repo_url', 'Repo URL must include a hostname', 400);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new CoreError(
      'VALIDATION',
      'repo_url_credentials_forbidden',
      'Repo URLs must not embed credentials (username/password)',
      400,
    );
  }
  return parsed.toString();
}

export interface ValidatedCreateRecipeInput {
  name: string;
  description: string | null;
  trustTier: WorkspaceRecipeTrustTier;
  ephemeral: boolean;
  providers: AllowedRecipeProvider[];
  repos: string[];
  ttlSeconds: number;
}

export function validateCreateRecipeInput(input: Record<string, unknown>): ValidatedCreateRecipeInput {
  const name = assertValidSlugName(input['name'], 'name');

  let description: string | null = null;
  if (input['description'] !== undefined && input['description'] !== null) {
    if (typeof input['description'] !== 'string') {
      throw new CoreError('VALIDATION', 'invalid_description', 'description must be a string', 400);
    }
    const d = input['description'].trim();
    if (d.length > 280) {
      throw new CoreError(
        'VALIDATION',
        'invalid_description',
        'description must be <= 280 characters',
        400,
      );
    }
    description = d.length > 0 ? d : null;
  }

  const rawTier = typeof input['trustTier'] === 'string' ? input['trustTier'].trim() : 'worker';
  if (!ALLOWED_RECIPE_TRUST_TIERS.has(rawTier as WorkspaceRecipeTrustTier)) {
    throw new CoreError(
      'VALIDATION',
      'invalid_trust_tier',
      `trustTier must be one of: worker, sandbox (got "${rawTier}")`,
      400,
    );
  }
  const trustTier = rawTier as WorkspaceRecipeTrustTier;

  const ephemeral = input['ephemeral'] === undefined ? true : Boolean(input['ephemeral']);

  const providers: AllowedRecipeProvider[] = [];
  if (input['providers'] !== undefined) {
    if (!Array.isArray(input['providers'])) {
      throw new CoreError('VALIDATION', 'invalid_providers', 'providers must be an array', 400);
    }
    const seen = new Set<string>();
    for (const rawProv of input['providers']) {
      if (typeof rawProv !== 'string' || !ALLOWED_PROVIDER_SET.has(rawProv.trim())) {
        throw new CoreError(
          'VALIDATION',
          'invalid_provider',
          `Provider "${String(rawProv)}" is not in allowlist [${ALLOWED_RECIPE_PROVIDERS.join(', ')}]`,
          400,
        );
      }
      const p = rawProv.trim() as AllowedRecipeProvider;
      if (!seen.has(p)) {
        seen.add(p);
        providers.push(p);
      }
    }
  }

  const repos: string[] = [];
  if (input['repos'] !== undefined) {
    if (!Array.isArray(input['repos'])) {
      throw new CoreError('VALIDATION', 'invalid_repos', 'repos must be an array', 400);
    }
    if (input['repos'].length > 32) {
      throw new CoreError('VALIDATION', 'too_many_repos', 'At most 32 repos may be configured per recipe', 400);
    }
    const seen = new Set<string>();
    for (const rawRepo of input['repos']) {
      const normalized = assertValidHttpsRepoUrl(rawRepo);
      if (!seen.has(normalized)) {
        seen.add(normalized);
        repos.push(normalized);
      }
    }
  }

  let ttlSeconds = DEFAULT_RECIPE_TTL_SECONDS;
  if (input['ttlSeconds'] !== undefined) {
    const n = Number(input['ttlSeconds']);
    if (!Number.isInteger(n) || n < MIN_RECIPE_TTL_SECONDS || n > MAX_RECIPE_TTL_SECONDS) {
      throw new CoreError(
        'VALIDATION',
        'invalid_ttl_seconds',
        `ttlSeconds must be an integer between ${MIN_RECIPE_TTL_SECONDS} and ${MAX_RECIPE_TTL_SECONDS}`,
        400,
      );
    }
    ttlSeconds = n;
  }

  return {
    name,
    description,
    trustTier,
    ephemeral,
    providers,
    repos,
    ttlSeconds,
  };
}

function assertValidPoolBounds(minIdle: number, maxTotal: number): void {
  if (!Number.isInteger(minIdle) || !Number.isInteger(maxTotal)) {
    throw new CoreError('VALIDATION', 'invalid_pool_bounds', 'minIdle and maxTotal must be integers', 400);
  }
  if (minIdle < 0 || maxTotal < 0 || maxTotal > MAX_POOL_TOTAL || minIdle > maxTotal) {
    throw new CoreError(
      'VALIDATION',
      'invalid_pool_bounds',
      `Pool bounds must satisfy 0 <= minIdle (${minIdle}) <= maxTotal (${maxTotal}) <= ${MAX_POOL_TOTAL}`,
      400,
    );
  }
}

export interface PoolServiceDeps {
  db: HubDatabase;
  audit: AuditLogger;
  nowFn?: () => number;
}

/**
 * Layer 1 declarative Workspace Recipes & Worker Pools controller.
 * Strictly zero Docker/SSH/HTTP/UI dependencies: external pool agents report observed
 * counts via `pool.heartbeat` and receive declarative `scaleIntent` + `recipe`.
 */
export class PoolService {
  private readonly db: HubDatabase;
  private readonly audit: AuditLogger;
  private readonly nowFn: () => number;

  constructor(deps: PoolServiceDeps) {
    this.db = deps.db;
    this.audit = deps.audit;
    this.nowFn = deps.nowFn ?? (() => Date.now());
  }

  public resolveRecipe(idOrName: string): WorkspaceRecipeRecord | null {
    const q = idOrName.trim();
    if (!q) return null;
    return this.db.getWorkspaceRecipeById(q) ?? this.db.getWorkspaceRecipeByName(q);
  }

  public resolvePool(idOrName: string): WorkerPoolRecord | null {
    const q = idOrName.trim();
    if (!q) return null;
    return this.db.getWorkerPoolById(q) ?? this.db.getWorkerPoolByName(q);
  }

  private toPoolWithIntent(
    row: WorkerPoolRecord,
    recipeMap?: ReadonlyMap<string, WorkspaceRecipeRecord>,
  ): WorkerPoolWithIntentDto {
    const recipeRow = recipeMap
      ? recipeMap.get(row.recipe_id) ?? null
      : this.db.getWorkspaceRecipeById(row.recipe_id);
    const dto = toWorkerPoolDto(row);
    return {
      ...dto,
      recipe: recipeRow ? toWorkspaceRecipeDto(recipeRow) : null,
      scaleIntent: computePoolScaleIntent(dto),
    };
  }

  // ---- Recipes ----

  public listRecipes(): { recipes: WorkspaceRecipeDto[] } {
    const rows = this.db.listWorkspaceRecipes();
    return { recipes: rows.map(toWorkspaceRecipeDto) };
  }

  public planCreateRecipe(actor: Actor, input: Record<string, unknown>): ValidatedCreateRecipeInput {
    if (actor.kind === 'agent-token') {
      throw new CoreError(
        'FORBIDDEN',
        'owner_auth_required',
        'recipe.create requires owner passkey or local-admin authentication',
        403,
      );
    }
    const validated = validateCreateRecipeInput(input);
    if (this.db.getWorkspaceRecipeByName(validated.name)) {
      throw new CoreError(
        'CONFLICT',
        'recipe_name_exists',
        `Workspace recipe "${validated.name}" already exists`,
        409,
      );
    }
    return validated;
  }

  public createRecipe(actor: Actor, input: Record<string, unknown>): { recipe: WorkspaceRecipeDto } {
    const validated = this.planCreateRecipe(actor, input);
    const nowIso = new Date(this.nowFn()).toISOString();
    const row = this.db.insertWorkspaceRecipe({
      name: validated.name,
      description: validated.description,
      trustTier: validated.trustTier,
      ephemeral: validated.ephemeral,
      providers: validated.providers,
      repos: validated.repos,
      ttlSeconds: validated.ttlSeconds,
      createdBy: actor.id,
      nowIso,
    });
    this.audit.record({
      actor: actor.id,
      action: 'recipe.create',
      target: row.id,
      outcome: 'ok',
      detail: {
        name: row.name,
        trustTier: row.trust_tier,
        ephemeral: row.ephemeral === 1,
        providers: validated.providers,
        repoCount: validated.repos.length,
        ttlSeconds: row.ttl_seconds,
      },
    });
    return { recipe: toWorkspaceRecipeDto(row) };
  }

  public planDeleteRecipe(actor: Actor, idOrName: string): WorkspaceRecipeRecord {
    if (actor.kind === 'agent-token') {
      throw new CoreError(
        'FORBIDDEN',
        'owner_auth_required',
        'recipe.delete requires owner passkey or local-admin authentication',
        403,
      );
    }
    const existing = this.resolveRecipe(idOrName);
    if (!existing) {
      throw new CoreError(
        'NOT_FOUND',
        'recipe_not_found',
        `Workspace recipe "${idOrName}" not found`,
        404,
      );
    }
    const refCount = this.db.countWorkerPoolsByRecipeId(existing.id);
    if (refCount > 0) {
      throw new CoreError(
        'CONFLICT',
        'recipe_in_use',
        `Workspace recipe "${existing.name}" is referenced by ${refCount} worker pool(s) and cannot be deleted`,
        409,
      );
    }
    return existing;
  }

  public deleteRecipe(actor: Actor, idOrName: string): { deleted: true; id: string; name: string } {
    const existing = this.planDeleteRecipe(actor, idOrName);
    this.db.deleteWorkspaceRecipe(existing.id);
    this.audit.record({
      actor: actor.id,
      action: 'recipe.delete',
      target: existing.id,
      outcome: 'ok',
      detail: { name: existing.name },
    });
    return { deleted: true, id: existing.id, name: existing.name };
  }

  // ---- Worker Pools ----

  public listPools(): { pools: WorkerPoolWithIntentDto[] } {
    const recipes = this.db.listWorkspaceRecipes();
    const recipeMap = new Map<string, WorkspaceRecipeRecord>(recipes.map((r) => [r.id, r]));
    const pools = this.db.listWorkerPools();
    return {
      pools: pools.map((p) => this.toPoolWithIntent(p, recipeMap)),
    };
  }

  public planCreatePool(actor: Actor, input: Record<string, unknown>) {
    if (actor.kind === 'agent-token') {
      throw new CoreError(
        'FORBIDDEN',
        'owner_auth_required',
        'pool.create requires owner passkey or local-admin authentication',
        403,
      );
    }
    const name = assertValidSlugName(input['name'], 'name');
    if (this.db.getWorkerPoolByName(name)) {
      throw new CoreError(
        'CONFLICT',
        'pool_name_exists',
        `Worker pool "${name}" already exists`,
        409,
      );
    }
    const recipeRef =
      typeof input['recipeId'] === 'string' && input['recipeId'].trim()
        ? input['recipeId'].trim()
        : typeof input['recipe'] === 'string' && input['recipe'].trim()
          ? input['recipe'].trim()
          : '';
    if (!recipeRef) {
      throw new CoreError('VALIDATION', 'invalid_recipe_id', 'recipeId is required', 400);
    }
    const recipe = this.resolveRecipe(recipeRef);
    if (!recipe) {
      throw new CoreError(
        'NOT_FOUND',
        'recipe_not_found',
        `Workspace recipe "${recipeRef}" not found`,
        404,
      );
    }
    const minIdle = input['minIdle'] === undefined ? 0 : Number(input['minIdle']);
    const maxTotal = input['maxTotal'] === undefined ? 4 : Number(input['maxTotal']);
    assertValidPoolBounds(minIdle, maxTotal);

    const enabled = input['enabled'] === undefined ? true : Boolean(input['enabled']);
    return { name, recipe, minIdle, maxTotal, enabled };
  }

  public createPool(actor: Actor, input: Record<string, unknown>): { pool: WorkerPoolWithIntentDto } {
    const plan = this.planCreatePool(actor, input);
    const nowIso = new Date(this.nowFn()).toISOString();
    const row = this.db.insertWorkerPool({
      name: plan.name,
      recipeId: plan.recipe.id,
      minIdle: plan.minIdle,
      maxTotal: plan.maxTotal,
      enabled: plan.enabled,
      createdBy: actor.id,
      nowIso,
    });
    this.audit.record({
      actor: actor.id,
      action: 'pool.create',
      target: row.id,
      outcome: 'ok',
      detail: {
        name: row.name,
        recipeId: row.recipe_id,
        recipeName: plan.recipe.name,
        minIdle: row.min_idle,
        maxTotal: row.max_total,
        enabled: row.enabled === 1,
      },
    });
    return { pool: this.toPoolWithIntent(row) };
  }

  public planScalePool(actor: Actor, input: Record<string, unknown>) {
    const idOrName = typeof input['id'] === 'string' ? input['id'].trim() : '';
    if (!idOrName) {
      throw new CoreError('VALIDATION', 'invalid_pool_id', 'Pool id is required', 400);
    }
    const existing = this.resolvePool(idOrName);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'pool_not_found', `Worker pool "${idOrName}" not found`, 404);
    }

    const hasMinIdle = input['minIdle'] !== undefined;
    const hasMaxTotal = input['maxTotal'] !== undefined;
    const hasEnabled = input['enabled'] !== undefined;
    if (!hasMinIdle && !hasMaxTotal && !hasEnabled) {
      throw new CoreError(
        'VALIDATION',
        'empty_scale_patch',
        'At least one of minIdle, maxTotal, or enabled must be provided',
        400,
      );
    }

    const nextMinIdle = hasMinIdle ? Number(input['minIdle']) : existing.min_idle;
    const nextMaxTotal = hasMaxTotal ? Number(input['maxTotal']) : existing.max_total;
    const nextEnabled = hasEnabled ? Boolean(input['enabled']) : existing.enabled === 1;

    // Owner-only guard for raising maxTotal beyond current cap
    if (hasMaxTotal && Number.isInteger(nextMaxTotal) && nextMaxTotal > existing.max_total) {
      if (actor.kind === 'agent-token') {
        this.audit.record({
          actor: actor.id,
          action: 'pool.scale',
          target: existing.id,
          outcome: 'denied',
          detail: {
            reason: 'max_total_raise_requires_owner_auth',
            currentMaxTotal: existing.max_total,
            requestedMaxTotal: nextMaxTotal,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'max_total_raise_requires_owner_auth',
          'Raising pool maxTotal requires owner passkey or local-admin authentication',
          403,
        );
      }
      if (
        actor.kind === 'passkey' &&
        actor.isElevated === false &&
        input['dryRun'] !== true
      ) {
        throw new CoreError(
          'FORBIDDEN',
          'step_up_required',
          'Raising pool maxTotal requires fresh passkey verification (step-up)',
          403,
        );
      }
    }

    assertValidPoolBounds(nextMinIdle, nextMaxTotal);
    return { existing, nextMinIdle, nextMaxTotal, nextEnabled };
  }

  public scalePool(actor: Actor, input: Record<string, unknown>): { pool: WorkerPoolWithIntentDto } {
    const { existing, nextMinIdle, nextMaxTotal, nextEnabled } = this.planScalePool(actor, input);
    const nowIso = new Date(this.nowFn()).toISOString();
    const updated = this.db.updateWorkerPoolScale(existing.id, {
      minIdle: nextMinIdle,
      maxTotal: nextMaxTotal,
      enabled: nextEnabled,
      updatedAt: nowIso,
    });
    const poolDto = this.toPoolWithIntent(updated);
    this.audit.record({
      actor: actor.id,
      action: 'pool.scale',
      target: updated.id,
      outcome: 'ok',
      detail: {
        name: updated.name,
        minIdle: updated.min_idle,
        maxTotal: updated.max_total,
        enabled: updated.enabled === 1,
        scaleIntent: poolDto.scaleIntent,
      },
    });
    return { pool: poolDto };
  }

  public heartbeatPool(
    actor: Actor,
    input: Record<string, unknown>,
  ): {
    pool: WorkerPoolWithIntentDto;
    scaleIntent: PoolScaleIntent;
    recipe: WorkspaceRecipeDto | null;
  } {
    const idOrName = typeof input['id'] === 'string' ? input['id'].trim() : '';
    if (!idOrName) {
      throw new CoreError('VALIDATION', 'invalid_pool_id', 'Pool id is required', 400);
    }
    const existing = this.resolvePool(idOrName);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'pool_not_found', `Worker pool "${idOrName}" not found`, 404);
    }

    const observedRunning = Number(input['observedRunning']);
    const observedIdle = Number(input['observedIdle']);
    if (!Number.isInteger(observedRunning) || observedRunning < 0 || observedRunning > 1024) {
      throw new CoreError(
        'VALIDATION',
        'invalid_observed_running',
        'observedRunning must be an integer between 0 and 1024',
        400,
      );
    }
    if (!Number.isInteger(observedIdle) || observedIdle < 0 || observedIdle > observedRunning) {
      throw new CoreError(
        'VALIDATION',
        'invalid_observed_idle',
        'observedIdle must be an integer between 0 and observedRunning',
        400,
      );
    }

    const rawAgentNode =
      typeof input['agentNode'] === 'string' && input['agentNode'].trim()
        ? input['agentNode'].trim().slice(0, 128)
        : actor.nodeName || actor.label || actor.id;

    const nowIso = new Date(this.nowFn()).toISOString();
    const updated = this.db.recordWorkerPoolHeartbeat(existing.id, {
      observedRunning,
      observedIdle,
      agentNode: rawAgentNode,
      heartbeatAt: nowIso,
    });
    const poolDto = this.toPoolWithIntent(updated);
    this.audit.record({
      actor: actor.id,
      action: 'pool.heartbeat',
      target: updated.id,
      outcome: 'ok',
      detail: {
        name: updated.name,
        observedRunning,
        observedIdle,
        agentNode: rawAgentNode,
        scaleIntent: poolDto.scaleIntent,
      },
    });
    return {
      pool: poolDto,
      scaleIntent: poolDto.scaleIntent,
      recipe: poolDto.recipe,
    };
  }

  public planDeletePool(actor: Actor, idOrName: string): WorkerPoolRecord {
    if (actor.kind === 'agent-token') {
      throw new CoreError(
        'FORBIDDEN',
        'owner_auth_required',
        'pool.delete requires owner passkey or local-admin authentication',
        403,
      );
    }
    const existing = this.resolvePool(idOrName);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'pool_not_found', `Worker pool "${idOrName}" not found`, 404);
    }
    return existing;
  }

  public deletePool(actor: Actor, idOrName: string): { deleted: true; id: string; name: string } {
    const existing = this.planDeletePool(actor, idOrName);
    this.db.deleteWorkerPool(existing.id);
    this.audit.record({
      actor: actor.id,
      action: 'pool.delete',
      target: existing.id,
      outcome: 'ok',
      detail: { name: existing.name },
    });
    return { deleted: true, id: existing.id, name: existing.name };
  }
}
