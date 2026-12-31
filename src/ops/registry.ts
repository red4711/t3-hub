import { HUB_VERSION } from '../version.ts';
import { OPERATION_CATALOG } from './catalog.ts';
import {
  AGENT_SCOPES,
  CoreError,
  SCOPE_PRESETS,
  toCoreError,
  type Actor,
  type AgentScope,
  type CatalogDocument,
  type OperationDescriptor,
  type OperationSpec,
} from './types.ts';
import { validateInput } from './validate.ts';

function resolveActorScopes(actor: Actor): readonly AgentScope[] {
  if (actor.kind === 'local-admin') {
    return actor.scopes ?? AGENT_SCOPES;
  }
  if (actor.kind === 'passkey') {
    if (actor.authenticated === false) {
      return [];
    }
    return actor.scopes ?? AGENT_SCOPES;
  }
  return actor.scopes ?? [];
}

export class OperationRegistry {
  private readonly specs = new Map<string, OperationSpec>();

  public register<TResult = unknown>(spec: OperationSpec<TResult>): void {
    this.specs.set(spec.descriptor.id, spec as OperationSpec);
  }

  public has(opName: string): boolean {
    return this.specs.has(opName);
  }

  public getDescriptor(opName: string): OperationDescriptor | null {
    return this.specs.get(opName)?.descriptor ?? null;
  }

  public listDescriptors(): OperationDescriptor[] {
    return [...this.specs.values()].map((s) => s.descriptor);
  }

  public getSchemaDocument(): CatalogDocument {
    return {
      schemaVersion: '1.0.0',
      hubVersion: HUB_VERSION,
      auth: {
        scopes: AGENT_SCOPES,
        presets: SCOPE_PRESETS,
      },
      operations: OPERATION_CATALOG,
    };
  }

  public async execute<TResult = unknown>(
    opName: string,
    actor: Actor,
    input: Record<string, unknown> = {},
  ): Promise<{ dryRunExecuted: boolean; data: TResult }> {
    const spec = this.specs.get(opName);
    if (!spec) {
      throw new CoreError('NOT_FOUND', 'unknown_operation', `Unknown operation "${opName}"`, 404);
    }

    const { descriptor } = spec;

    // 0. Owner-only enforcement (never accessible to agent-tokens regardless of scopes)
    if (descriptor.ownerOnly && actor.kind === 'agent-token') {
      const code =
        descriptor.id === 'backup.create'
          ? 'backup_requires_owner_auth'
          : descriptor.id === 'mesh.policy.set'
            ? 'tier_matrix_requires_owner_auth'
            : 'owner_auth_required';
      throw new CoreError(
        'FORBIDDEN',
        code,
        `Operation "${opName}" requires owner passkey or local-admin authentication`,
        403,
      );
    }

    // 1. Scope & authentication enforcement
    if (descriptor.scope !== 'public') {
      const granted = resolveActorScopes(actor);
      if (!granted.includes(descriptor.scope)) {
        if (actor.kind === 'passkey' && actor.authenticated === false) {
          throw new CoreError(
            'UNAUTHORIZED',
            'session_required',
            'Authenticated passkey session required',
            401,
          );
        }
        throw new CoreError(
          'FORBIDDEN',
          'insufficient_scope',
          `Operation "${opName}" requires scope "${descriptor.scope}"`,
          403,
        );
      }
    }

    // 2. Input schema validation (with optional preValidate for domain-specific field error codes)
    const safeInput =
      input && typeof input === 'object' && !Array.isArray(input) ? input : {};

    // 1b. Fresh passkey step-up enforcement for sensitive/destructive human session mutations
    // (dryRun previews are non-mutating and allowed without step-up; local-admin and scoped agent tokens
    // are separate non-human lanes gated by admin.sock / agent scopes + ownerOnly).
    if (
      descriptor.stepUpRequired &&
      actor.kind === 'passkey' &&
      actor.authenticated !== false &&
      actor.isElevated === false &&
      safeInput['dryRun'] !== true
    ) {
      throw new CoreError(
        'FORBIDDEN',
        'step_up_required',
        `Operation "${opName}" requires fresh passkey verification (step-up)`,
        403,
      );
    }
    if (spec.preValidate) {
      try {
        spec.preValidate(safeInput);
      } catch (err) {
        throw toCoreError(err);
      }
    }
    const valid = validateInput(descriptor.inputSchema, safeInput);
    if (!valid.ok) {
      throw new CoreError('VALIDATION', 'invalid_payload', valid.message, 400);
    }

    // H-14: Never accept dryRun: true when the operation does not support dry-run
    if (safeInput['dryRun'] === true && !descriptor.supportsDryRun) {
      throw new CoreError(
        'VALIDATION',
        'dry_run_not_supported',
        `Operation "${opName}" does not support dryRun`,
        400,
      );
    }

    // 3. Universal dryRun handling for mutating ops
    if (
      descriptor.mutating &&
      descriptor.supportsDryRun &&
      safeInput['dryRun'] === true &&
      spec.dryRunHandler
    ) {
      try {
        const data = (await spec.dryRunHandler(actor, safeInput)) as TResult;
        return { dryRunExecuted: true, data };
      } catch (err) {
        throw toCoreError(err);
      }
    }

    // 4. Execute canonical handler
    try {
      const data = (await spec.handler(actor, safeInput)) as TResult;
      const nativeDryRunExecuted =
        descriptor.supportsDryRun &&
        safeInput['dryRun'] === true &&
        data !== null &&
        typeof data === 'object' &&
        (data as Record<string, unknown>)['dryRun'] === true;
      return { dryRunExecuted: nativeDryRunExecuted, data };
    } catch (err) {
      throw toCoreError(err);
    }
  }
}
