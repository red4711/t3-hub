import crypto from 'node:crypto';
import { AuditLogger, type AuditSubscriber } from '../audit.ts';
import { AgentTokenService } from '../auth/agent-tokens.ts';
import {
  classifyEnvironmentUrlTransport,
  defaultEgressZonesForTransport,
  validateEnvironmentUrl,
  type DnsLookupFn,
  type UrlGuardOptions,
  type ValidatedEnvironmentUrl,
} from '../auth/url-guard.ts';
import {
  TailscaleLocalApiWhoIs,
  queryTailscaledBackendState,
  type WhoIsProvider,
} from '../auth/whois.ts';
import type { HubConfig } from '../config.ts';
import { HUB_VERSION } from '../version.ts';
import { assertValidBackupPassphrase, createBackupEnvelope } from './backup.ts';
import { runCanary, type CanaryReport } from './canary.ts';
import { runDoctor } from './doctor.ts';
import { PROMETHEUS_CONTENT_TYPE, renderPrometheusMetrics } from './metrics.ts';
import { PoolService, computePoolScaleIntent } from './pools.ts';
import {
  HubDatabase,
  defaultPriorityForTransport,
  toEndpointDto,
  type AuditLogRecord,
  type EgressZone,
  type EndpointApprovalStatus,
  type EndpointProbeStatus,
  type EndpointPurpose,
  type EnvironmentEndpointRecord,
  type EnvironmentLifecycle,
  type EnvironmentRecord,
  type EnvironmentStatus,
  type SanitizedEnvironmentDto,
  type TrustTier,
} from '../db.ts';
import { formatShortErrorCode } from '../redact.ts';
import {
  isTrustTierAllowedForTransport,
  isValidEgressZone,
} from '../mesh/policy.ts';
import {
  MeshReconciler,
  type HealthcheckFetchFn,
  type TailscaledStatusFn,
} from '../mesh/reconciler.ts';
import { OPERATION_DESCRIPTORS_BY_ID } from '../ops/catalog.ts';
import { OperationRegistry } from '../ops/registry.ts';
import {
  AGENT_SCOPES,
  CoreError,
  type Actor,
  type CatalogDocument,
  type OperationDescriptor,
} from '../ops/types.ts';
import { MeshRoutes } from '../routes/mesh.ts';
import { OnboardRoutes } from '../routes/onboard.ts';
import {
  reconcileDeviceFanoutForEnv,
  validateOnboardDefaultPolicy,
} from '../routes/onboard-scope.ts';
import { WorkerRoutes, type WorkerUrlResolverFn } from '../routes/workers.ts';
import { T3Client } from '../t3/client.ts';
import {
  ORCHESTRATION_PROTOCOL_VERSION,
  generateDpopKeyPair,
  importDpopKeyPair,
} from '../t3/dpop.ts';

const VALID_TRUST_TIERS = new Set<TrustTier>(['core', 'workstation', 'worker', 'sandbox']);
const VALID_LIFECYCLES = new Set<EnvironmentLifecycle>(['persistent', 'ephemeral']);
const VALID_PATCH_STATUSES = new Set<EnvironmentStatus>([
  'quarantined',
  'active',
  'observe_only',
  'decommissioning',
]);
const PAIRING_CODE_RE = /^[A-Za-z0-9._:/=#+?-]{4,256}$/;

function assertValidPairingCode(rawCode: string): string {
  if (rawCode.length > 256 || /[\s\r\n]/.test(rawCode) || !PAIRING_CODE_RE.test(rawCode)) {
    throw new CoreError(
      'VALIDATION',
      'invalid_pairing_code',
      'pairingCode must be 4-256 characters matching [A-Za-z0-9._:/=#+?-] with no whitespace or newlines',
      400,
    );
  }
  return rawCode;
}

export interface HubCoreDependencies {
  config: HubConfig;
  db?: HubDatabase;
  audit?: AuditLogger;
  whois?: WhoIsProvider;
  t3Client?: T3Client;
  reconciler?: MeshReconciler;
  dnsLookup?: DnsLookupFn;
  fetchFn?: typeof fetch;
  pingFetchFn?: HealthcheckFetchFn;
  tailscaledStatusFn?: TailscaledStatusFn;
  workerUrlResolver?: WorkerUrlResolverFn;
  localIps?: readonly string[];
  nowFn?: () => number;
}

/**
 * Layer 1 — Durable Headless Core Runtime (`HubCore`).
 *
 * Owns all durable state, encrypted secrets, transport-profile URL guard, DPoP/WS T3 client,
 * autonomous background reconciler, proactive token renewal, durable offline revocation drain,
 * ephemeral worker auto-reaper, healthchecks.io pings, off-box audit streaming, and the
 * canonical Operation Registry.
 *
 * Strictly decoupled from HTTP, UI, CLI, and MCP adapters.
 */
export class HubCore {
  public readonly config: HubConfig;
  public readonly db: HubDatabase;
  public readonly audit: AuditLogger;
  public readonly whois: WhoIsProvider;
  public readonly t3Client: T3Client;
  public readonly reconciler: MeshReconciler;
  public readonly onboardRoutes: OnboardRoutes;
  public readonly meshRoutes: MeshRoutes;
  public readonly workerRoutes: WorkerRoutes;
  public readonly poolService: PoolService;
  public readonly agentTokens: AgentTokenService;
  public readonly registry: OperationRegistry;

  private readonly dnsLookup?: DnsLookupFn;
  private readonly localIps?: readonly string[];
  private readonly tailscaledStatusFn: TailscaledStatusFn;
  private readonly nowFn: () => number;
  private readonly ownsDb: boolean;
  private readonly activeProbes = new Map<string, Promise<unknown>>();
  private readonly lastProbeAtMs = new Map<string, number>();
  private readonly activeCanaries = new Map<string, Promise<CanaryReport>>();
  private readonly lastCanaryAtMs = new Map<string, number>();

  constructor(deps: HubCoreDependencies) {
    this.config = deps.config;
    this.ownsDb = !deps.db;
    this.nowFn = deps.nowFn ?? (() => Date.now());
    this.db =
      deps.db ??
      new HubDatabase(deps.config.dbPath, deps.config.masterKey, {
        maxAuthRateLimitBuckets: deps.config.maxAuthRateLimitBuckets,
      });
    this.audit =
      deps.audit ??
      new AuditLogger(this.db, {
        webhookUrl: deps.config.auditWebhookUrl,
      });
    this.whois = deps.whois ?? new TailscaleLocalApiWhoIs(deps.config.tailscaleSockPath);
    this.dnsLookup = deps.dnsLookup;
    this.localIps = deps.localIps;
    this.tailscaledStatusFn =
      deps.tailscaledStatusFn ??
      (() => queryTailscaledBackendState(this.config.tailscaleSockPath));
    this.t3Client =
      deps.t3Client ??
      new T3Client({
        tailnetDomain: deps.config.tailnetDomain,
        allowLoopbackForTests: deps.config.allowLoopbackForTests,
        allowedPublicHosts: deps.config.allowedPublicHosts,
        allowedLanCidrs: deps.config.allowedLanCidrs,
        denyCidrs: deps.config.denyCidrs,
        localIps: deps.localIps,
        dnsLookup: deps.dnsLookup,
        fetchFn: deps.fetchFn,
      });
    this.reconciler =
      deps.reconciler ??
      new MeshReconciler({
        config: this.config,
        db: this.db,
        audit: this.audit,
        t3Client: this.t3Client,
        whois: this.whois,
        dnsLookup: this.dnsLookup,
        localIps: this.localIps,
        pingFetchFn: deps.pingFetchFn,
        tailscaledStatusFn: deps.tailscaledStatusFn,
        nowFn: this.nowFn,
      });

    this.onboardRoutes = new OnboardRoutes({
      config: this.config,
      db: this.db,
      audit: this.audit,
      t3Client: this.t3Client,
      reconciler: this.reconciler,
      dnsLookup: this.dnsLookup,
      nowFn: this.nowFn,
    });
    this.meshRoutes = new MeshRoutes({
      db: this.db,
      audit: this.audit,
      reconciler: this.reconciler,
      withDeviceLock: (deviceId, fn) => this.onboardRoutes.withDeviceLock(deviceId, fn),
      nowFn: this.nowFn,
    });
    this.workerRoutes = new WorkerRoutes({
      config: this.config,
      db: this.db,
      audit: this.audit,
      whois: this.whois,
      t3Client: this.t3Client,
      reconciler: this.reconciler,
      dnsLookup: this.dnsLookup,
      workerUrlResolver: deps.workerUrlResolver,
    });
    this.poolService = new PoolService({
      db: this.db,
      audit: this.audit,
      nowFn: this.nowFn,
    });
    this.agentTokens = new AgentTokenService({
      config: this.config,
      db: this.db,
      audit: this.audit,
      nowFn: deps.nowFn,
    });

    this.registry = new OperationRegistry();
    this.registerCanonicalOperations();
  }

  public start(): void {
    this.reconciler.start();
  }

  public startReconciler(): void {
    this.reconciler.start();
  }

  public async close(): Promise<void> {
    this.onboardRoutes.close();
    this.agentTokens.close();
    await this.reconciler.stop();
    await this.audit.flushPending();
    if (this.ownsDb) {
      this.db.close();
    }
  }

  public async execute<TResult = unknown>(
    opName: string,
    actor: Actor,
    input: Record<string, unknown> = {},
  ): Promise<TResult> {
    const { data } = await this.registry.execute<TResult>(opName, actor, input);
    return data;
  }

  public executeWithMeta<TResult = unknown>(
    opName: string,
    actor: Actor,
    input: Record<string, unknown> = {},
  ): Promise<{ dryRunExecuted: boolean; data: TResult }> {
    return this.registry.execute<TResult>(opName, actor, input);
  }

  public getSchemaDocument(): CatalogDocument {
    return this.registry.getSchemaDocument();
  }

  public subscribeAudit(listener: AuditSubscriber): () => void {
    return this.audit.subscribe(listener);
  }

  public listAuditSince(sinceId: number, limit = 200): AuditLogRecord[] {
    return this.audit.listSince(sinceId, limit);
  }

  public renderPrometheusMetrics(): string {
    return renderPrometheusMetrics({
      db: this.db,
      reconciler: this.reconciler,
      nowFn: this.nowFn,
    });
  }

  public getUrlGuardOptions(): UrlGuardOptions {
    return {
      tailnetDomain: this.config.tailnetDomain,
      allowLoopbackForTests: this.config.allowLoopbackForTests,
      allowedPublicHosts: this.config.allowedPublicHosts,
      allowedLanCidrs: this.config.allowedLanCidrs,
      denyCidrs: this.config.denyCidrs,
      localIps: this.localIps,
      dnsLookup: this.dnsLookup,
    };
  }

  public handleWorkerJoin(peerIp: string, body: Record<string, unknown>) {
    return this.workerRoutes.handleWorkerJoin(peerIp, body);
  }

  public handleWorkerLeave(peerIp: string, workerId: string, leaveToken?: string | null) {
    return this.workerRoutes.handleWorkerLeave(peerIp, workerId, leaveToken);
  }

  public resolveEnvironment(idOrLabel: string): EnvironmentRecord | null {
    return this.db.getEnvironmentById(idOrLabel) ?? this.db.getEnvironmentByLabel(idOrLabel);
  }

  /**
   * Renews an enrolled host's DPoP token after pinning `environmentId` on probe (Bug 2).
   * If `environmentId` mismatches, immediately quarantines and refuses to send tokens!
   */
  public async renewEnvironmentDpopToken(
    envIdOrLabel: string,
    actorId = 'system',
    actorKind?: Actor['kind'],
  ): Promise<SanitizedEnvironmentDto> {
    const env = this.resolveEnvironment(envIdOrLabel);
    if (!env) {
      throw new CoreError('NOT_FOUND', 'env_not_found', 'Environment not found', 404);
    }

    // H-08: Use healthiest verified control URL (without rewriting primary_url)
    const controlUrl = this.reconciler.resolveControlUrl(env);
    // Bug 2: Verify environmentId identity pinning before sending DPoP tokens
    const desc = await this.t3Client.probeWellKnown(controlUrl);
    if (desc.environmentId !== env.environment_id) {
      this.db.quarantineEnvironmentOnMismatch(env.id, 'environment_id_mismatch');
      this.audit.record({
        actor: actorId,
        action: 'env.identity_mismatch_quarantined',
        target: env.id,
        outcome: 'denied',
        detail: {
          reason: 'environment_id_mismatch',
          label: env.label,
          expectedEnvironmentId: env.environment_id,
          observedEnvironmentId: desc.environmentId,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'environment_id_mismatch',
        `Environment identity mismatch for "${env.label}"; quarantined and refused token renewal`,
        403,
      );
    }

    // H-32: Route renewal through per-env single-flight in reconciler
    await this.reconciler.getValidAuthContext(env, { forceRenewNow: true });
    const updated = this.db.getEnvironmentById(env.id);
    if (!updated) {
      throw new CoreError('NOT_FOUND', 'env_not_found', 'Environment disappeared after renewal', 500);
    }
    const isOwner = actorKind !== 'agent-token';
    return this.db.toEnvironmentDto(updated, { includeHumanUrls: isOwner, isOwner });
  }

  private getRequiredDescriptor(id: string): OperationDescriptor {
    const d = OPERATION_DESCRIPTORS_BY_ID.get(id);
    if (!d) throw new Error(`Missing catalog descriptor for operation "${id}"`);
    return d;
  }

  private assertOwnerAuthForNonTailnet(
    actor: Actor,
    transportClass: string,
    action: string,
    target: string,
  ): void {
    const isTailnetOrTest = transportClass === 'tailnet' || transportClass === 'loopback-test';
    if (isTailnetOrTest) return;

    if (actor.kind === 'agent-token') {
      this.audit.record({
        actor: actor.id,
        action,
        target,
        outcome: 'denied',
        detail: {
          reason: 'non_tailnet_requires_owner_auth',
          transportClass,
          actorKind: actor.kind,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'non_tailnet_requires_owner_auth',
        `Non-tailnet transport "${transportClass}" requires owner passkey or local-admin authentication`,
        403,
      );
    }
  }

  private registerCanonicalOperations(): void {
    this.registry.register({
      descriptor: this.getRequiredDescriptor('system.health'),
      handler: () => ({
        status: 'ok',
        version: HUB_VERSION,
        uptimeSeconds: Math.floor(process.uptime()),
      }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('auth.status'),
      handler: (actor) => {
        const scopes =
          actor.kind === 'local-admin'
            ? [...(actor.scopes ?? AGENT_SCOPES)]
            : actor.kind === 'passkey'
              ? actor.authenticated === false
                ? []
                : [...(actor.scopes ?? AGENT_SCOPES)]
              : [...(actor.scopes ?? [])];
        const authenticated =
          actor.kind === 'local-admin' ||
          actor.kind === 'agent-token' ||
          actor.authenticated === true;
        return {
          authenticated,
          authKind: actor.kind,
          actor: authenticated ? actor.id : null,
          scopes,
          tokenId: actor.tokenId ?? null,
          tokenLabel: actor.label ?? null,
          nodeName: authenticated ? (actor.nodeName ?? null) : null,
          sessionId: actor.sessionId ?? null,
          sessionKind: actor.sessionKind ?? null,
          elevatedUntil: actor.elevatedUntil ?? null,
          isElevated: actor.kind === 'passkey' ? actor.isElevated === true : null,
          ownerLogin:
            actor.kind === 'agent-token' || !authenticated ? null : this.config.ownerLogin,
          hasPasskeys: this.db.listWebAuthnCredentials().length > 0,
          sessionExpiresAt: null,
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('schema.get'),
      handler: () => this.getSchemaDocument(),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('overview.get'),
      handler: () => {
        const envs = this.db.listEnvironments();
        const edges = this.db.listMeshEdgeState();
        const pendingActions = this.db.listPendingActions(true);
        const recStatus = this.reconciler.getStatus();
        const now = Date.now();
        const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;

        const activeEdges = edges.filter((e) => e.desired_access !== 'none');
        const expiringLinks = activeEdges.filter(
          (e) =>
            e.observed_expires_at !== null &&
            Date.parse(e.observed_expires_at) - now < sevenDaysMs,
        ).length;

        return {
          totalHosts: envs.length,
          onlineHosts: envs.filter((e) => e.online === 1).length,
          activeHosts: envs.filter((e) => e.status === 'active').length,
          quarantinedHosts: envs.filter((e) => e.status === 'quarantined').length,
          observeOnlyHosts: envs.filter((e) => e.status === 'observe_only').length,
          ephemeralWorkers: envs.filter((e) => e.lifecycle === 'ephemeral').length,
          meshEdgesTotal: activeEdges.length,
          meshEdgesConverged: activeEdges.filter((e) => e.state === 'CONVERGED').length,
          expiringLinks,
          pendingActions: pendingActions.length,
          allowedT3Versions: this.config.allowedT3Versions,
          driftStatus: recStatus.lastDriftStatus,
          driftReasons: recStatus.driftReasons,
          lastLivenessPingAt: recStatus.lastLivenessPingAt,
          reconcilerRunning: recStatus.running,
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.list'),
      handler: (actor) => {
        const isOwner = actor.kind !== 'agent-token';
        return {
          environments: this.db
            .listEnvironments()
            .map((e) => this.db.toEnvironmentDto(e, { includeHumanUrls: isOwner, isOwner })),
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.get'),
      handler: (actor, input) => {
        const row = this.resolveEnvironment(String(input['id']));
        if (!row) {
          throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
        }
        const isOwner = actor.kind !== 'agent-token';
        return {
          environment: this.db.toEnvironmentDto(row, {
            includeHumanUrls: isOwner,
            isOwner,
          }),
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.enroll'),
      handler: async (actor, input) => {
        const dto = await this.handleLane1Enroll(actor, input);
        return { environment: dto };
      },
      dryRunHandler: async (actor, input) => {
        const plan = await this.planLane1Enroll(actor, input, { requirePairingCode: false });
        return {
          dryRun: true,
          operationId: 'env.enroll',
          valid: true,
          target: plan.validated.origin,
          plan: {
            summary: `Enroll ${plan.validated.origin} (${plan.validated.transportClass}) into quarantined sandbox state`,
            changes: {
              url: plan.validated.origin,
              transportClass: plan.validated.transportClass,
              lifecycle: plan.lifecycle,
              egressZones: plan.egressZones,
              status: 'quarantined',
              quarantineReason: 'lane1_pending',
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.update'),
      preValidate: (input) => {
        if (
          Object.hasOwn(input, 'primaryUrl') ||
          Object.hasOwn(input, 'primary_url') ||
          Object.hasOwn(input, 'environmentId') ||
          Object.hasOwn(input, 'environment_id')
        ) {
          throw new CoreError(
            'VALIDATION',
            'immutable_field',
            'primaryUrl and environmentId are immutable; decommission and re-enroll to change origin',
            400,
          );
        }
      },
      handler: (actor, input) => {
        const dto = this.handleEnvironmentPatch(actor, String(input['id']), input);
        return { environment: dto };
      },
      dryRunHandler: (actor, input) => {
        const plan = this.planEnvironmentPatch(actor, String(input['id']), input);
        const changes: Record<string, unknown> = {};
        if (plan.nextLabel !== undefined) changes['label'] = [plan.existing.label, plan.nextLabel];
        if (plan.nextTrustTier !== undefined) {
          changes['trustTier'] = [plan.existing.trust_tier, plan.nextTrustTier];
        }
        if (plan.nextStatus !== undefined) changes['status'] = [plan.existing.status, plan.nextStatus];
        if (plan.nextMeshEnabled !== undefined) {
          changes['meshEnabled'] = [plan.existing.mesh_enabled === 1, plan.nextMeshEnabled];
        }
        if (plan.nextAlwaysOn !== undefined) {
          changes['alwaysOn'] = [
            plan.existing.always_on === null ? null : plan.existing.always_on === 1,
            plan.nextAlwaysOn,
          ];
        }
        if (plan.nextReapMinutes !== undefined) {
          changes['reapAfterMinutes'] = [plan.existing.reap_after_minutes, plan.nextReapMinutes];
        }
        if (plan.nextEgressZones !== undefined) changes['egressZones'] = plan.nextEgressZones;
        return {
          dryRun: true,
          operationId: 'env.update',
          valid: true,
          target: plan.existing.id,
          plan: {
            summary: `Update policy for ${plan.existing.label}`,
            changes,
            warnings: plan.warnings,
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.delete'),
      handler: async (actor, input) => {
        const existing = this.resolveEnvironment(String(input['id']));
        if (!existing) {
          throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
        }
        await this.reconciler.unlinkInboundAndRemoveEnvironment(existing, actor.id, 'env.delete');
        return { deleted: true, id: existing.id };
      },
      dryRunHandler: (_actor, input) => {
        const existing = this.resolveEnvironment(String(input['id']));
        if (!existing) {
          throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
        }
        return {
          dryRun: true,
          operationId: 'env.delete',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Decommission, revoke outbound peer credentials, unlink inbound peers, and delete ${existing.label}`,
            warnings: ['Destructive operation: removes environment and unlinks all mesh peers'],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.renew'),
      handler: async (actor, input) => {
        const dto = await this.renewEnvironmentDpopToken(String(input['id']), actor.id, actor.kind);
        return { environment: dto };
      },
      dryRunHandler: (_actor, input) => {
        const existing = this.resolveEnvironment(String(input['id']));
        if (!existing) {
          throw new CoreError('NOT_FOUND', 'env_not_found', 'Environment not found', 404);
        }
        return {
          dryRun: true,
          operationId: 'env.renew',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Verify environmentId and rotate DPoP access token for ${existing.label}`,
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.endpoint.add'),
      handler: async (actor, input) => this.handleAddEndpoint(actor, String(input['id']), input),
      dryRunHandler: async (actor, input) => {
        const plan = await this.planAddEndpoint(actor, String(input['id']), input);
        return {
          dryRun: true,
          operationId: 'env.endpoint.add',
          valid: true,
          target: plan.existing.id,
          plan: {
            summary: `Add ${plan.purpose} endpoint ${plan.validated.origin} (${plan.validated.transportClass}) to ${plan.existing.label}`,
            changes: {
              url: plan.validated.origin,
              label: plan.label ?? null,
              purpose: plan.purpose,
              transportClass: plan.validated.transportClass,
              priority: plan.priority ?? null,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.endpoint.probe'),
      handler: async (actor, input) => this.handleProbeEndpoints(actor, String(input['id']), input),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.endpoint.approve'),
      handler: async (actor, input) =>
        this.handleApproveEndpoint(actor, String(input['id']), String(input['endpointId'])),
      dryRunHandler: (actor, input) => {
        const { existing, ep } = this.planApproveEndpoint(
          actor,
          String(input['id']),
          String(input['endpointId']),
        );
        return {
          dryRun: true,
          operationId: 'env.endpoint.approve',
          valid: true,
          target: ep.id,
          plan: {
            summary: `Verify and approve ${ep.purpose} route ${ep.url} on ${existing.label}`,
            changes: {
              endpointId: ep.id,
              url: ep.url,
              purpose: ep.purpose,
              approvalStatus: [ep.approval_status, 'approved'],
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.endpoint.promote'),
      handler: async (actor, input) =>
        this.handlePromoteEndpoint(actor, String(input['id']), String(input['endpointId'])),
      dryRunHandler: (actor, input) => {
        const { existing, ep } = this.planPromoteEndpoint(
          actor,
          String(input['id']),
          String(input['endpointId']),
        );
        return {
          dryRun: true,
          operationId: 'env.endpoint.promote',
          valid: true,
          target: ep.id,
          plan: {
            summary: `Probe ${ep.url} for environmentId match and promote it to primary control route on ${existing.label} (replacing ${existing.primary_url})`,
            changes: {
              previousPrimaryUrl: existing.primary_url,
              nextPrimaryUrl: ep.url,
              nextTransportClass: ep.transport_class,
              endpointId: ep.id,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.endpoint.remove'),
      handler: (actor, input) =>
        this.handleRemoveEndpoint(actor, String(input['id']), String(input['endpointId'])),
      dryRunHandler: (actor, input) => {
        const { existing, ep } = this.planRemoveEndpoint(
          actor,
          String(input['id']),
          String(input['endpointId']),
        );
        return {
          dryRun: true,
          operationId: 'env.endpoint.remove',
          valid: true,
          target: ep.id,
          plan: {
            summary: `Remove ${ep.purpose} endpoint ${ep.url} from ${existing.label}`,
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.reconcile'),
      handler: async (actor, input) => {
        const resolved = this.resolveEnvironment(String(input['id']));
        return this.meshRoutes.handleReconcile(actor, input, resolved?.id ?? String(input['id']));
      },
      dryRunHandler: (_actor, input) => {
        const existing = this.resolveEnvironment(String(input['id']));
        if (!existing) {
          throw new CoreError('NOT_FOUND', 'env_not_found', 'Environment not found', 404);
        }
        return {
          dryRun: true,
          operationId: 'env.reconcile',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Run mesh reconciliation scoped to ${existing.label}`,
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.lost_host'),
      handler: async (actor, input) => {
        const resolved = this.resolveEnvironment(String(input['id']));
        return this.onboardRoutes.handleLostHost(actor.id, resolved?.id ?? String(input['id']), input);
      },
      dryRunHandler: (_actor, input) => {
        const existing = this.resolveEnvironment(String(input['id']));
        if (!existing) {
          throw new CoreError('NOT_FOUND', 'env_not_found', 'Environment not found', 404);
        }
        return {
          dryRun: true,
          operationId: 'env.lost_host',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Quarantine ${existing.label}, revoke outbound peer sessions across fleet, unlink inbound peers, and revoke human sessions`,
            warnings: ['Destructive incident-response operation'],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.get'),
      handler: (actor, input) =>
        this.meshRoutes.handleGetMesh(actor, {
          includeNone: input['includeNone'] === false ? false : true,
        }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.policy.get'),
      handler: () => this.meshRoutes.handleGetPolicy(),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.policy.preview'),
      handler: (_actor, input) => this.meshRoutes.handlePreviewPolicy(input),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.policy.apply'),
      handler: (actor, input) => this.meshRoutes.handleApplyPolicy(actor, input),
      dryRunHandler: (_actor, input) => {
        const preview = this.meshRoutes.handlePreviewPolicy(input);
        return {
          ...preview,
          dryRun: true,
          operationId: 'mesh.policy.apply',
          target: 'mesh_policy',
          plan: {
            summary: `Preview policy update (${preview.axis1.summary.added}+/${preview.axis1.summary.removed}- edges, ${preview.axis2.summary.added}+/${preview.axis2.summary.removed}- device links)`,
            warnings: preview.warnings,
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.policy.history'),
      handler: (_actor, input) =>
        this.meshRoutes.handlePolicyHistory(
          typeof input['limit'] === 'number' ? input['limit'] : undefined,
        ),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.policy.rollback'),
      handler: (actor, input) => this.meshRoutes.handleRollbackPolicy(actor, input),
      dryRunHandler: (actor, input) =>
        this.meshRoutes.handleRollbackPolicy(actor, { ...input, dryRun: true }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.explain'),
      handler: (_actor, input) =>
        this.meshRoutes.handleExplainEdge(
          String(input['sourceEnvId']),
          String(input['targetEnvId']),
        ),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.tags.set'),
      handler: (actor, input) =>
        this.meshRoutes.handleSetEnvTags(actor, String(input['id']), input),
      dryRunHandler: (actor, input) =>
        this.meshRoutes.handleSetEnvTags(actor, String(input['id']), { ...input, dryRun: true }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('env.policy.set'),
      handler: (actor, input) =>
        this.meshRoutes.handleSetEnvPolicy(actor, String(input['id']), input),
      dryRunHandler: (actor, input) =>
        this.meshRoutes.handleSetEnvPolicy(actor, String(input['id']), { ...input, dryRun: true }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.policy.set'),
      handler: (actor, input) => this.meshRoutes.handlePostMeshPolicy(actor, input),
      dryRunHandler: (actor, input) => {
        const plan = this.meshRoutes.planMeshPolicy(actor, input);
        return {
          dryRun: true,
          operationId: 'mesh.policy.set',
          valid: true,
          target: plan.edgeOverride
            ? `${plan.edgeOverride.source.id}->${plan.edgeOverride.target.id}`
            : null,
          plan: {
            summary: 'Update mesh tier matrix and/or edge override policy',
            changes: {
              tierMatrixUpdated: plan.tierMatrix !== null,
              edgeOverride: plan.edgeOverride
                ? {
                    sourceEnvId: plan.edgeOverride.source.id,
                    targetEnvId: plan.edgeOverride.target.id,
                    action: plan.edgeOverride.action,
                    accessOverride: plan.edgeOverride.accessOverride,
                    approvedBy: plan.edgeOverride.approvedBy,
                  }
                : null,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.edge.set'),
      handler: (actor, input) => {
        const src = this.resolveEnvironment(String(input['src']))?.id ?? String(input['src']);
        const dst = this.resolveEnvironment(String(input['dst']))?.id ?? String(input['dst']);
        return this.meshRoutes.handlePatchEdgeOverride(actor, src, dst, input);
      },
      dryRunHandler: (actor, input) => {
        const src = this.resolveEnvironment(String(input['src']))?.id ?? String(input['src']);
        const dst = this.resolveEnvironment(String(input['dst']))?.id ?? String(input['dst']);
        const plan = this.meshRoutes.planEdgeOverride(actor, src, dst, input);
        return {
          dryRun: true,
          operationId: 'mesh.edge.set',
          valid: true,
          target: `${plan.source.id}->${plan.target.id}`,
          plan: {
            summary:
              plan.action === 'clear'
                ? `Clear edge override ${plan.source.label} -> ${plan.target.label}`
                : `Set edge override ${plan.source.label} -> ${plan.target.label} to ${String(plan.accessOverride)}`,
            changes: {
              action: plan.action,
              accessOverride: plan.accessOverride,
              overrideExpiresAt: plan.overrideExpiresAt,
              approvedBy: plan.approvedBy,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.reconcile'),
      handler: (actor, input) => this.meshRoutes.handleReconcile(actor, input),
      dryRunHandler: () => ({
        dryRun: true,
        operationId: 'mesh.reconcile',
        valid: true,
        target: null,
        plan: { summary: 'Trigger full N x N mesh reconciliation cycle', warnings: [] },
      }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('mesh.unfreeze'),
      handler: (actor, input) => this.onboardRoutes.handleUnfreezeMesh(actor, input),
      dryRunHandler: (_actor, input) => {
        const current = this.db.getReconcileFrozen();
        const nextDeviceFanout =
          input['deviceFanout'] === undefined || input['deviceFanout'] === true
            ? false
            : current.deviceFanout;
        const nextPeerLinks =
          input['peerLinks'] === undefined || input['peerLinks'] === true
            ? false
            : current.peerLinks;
        return {
          dryRun: true,
          operationId: 'mesh.unfreeze',
          valid: true,
          target: 'reconcile_frozen',
          plan: {
            summary: 'Clear reconciliation freeze flags',
            changes: {
              previous: current,
              deviceFanout: nextDeviceFanout,
              peerLinks: nextPeerLinks,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('onboard.session.create'),
      handler: (actor, input) => this.onboardRoutes.handleCreateOnboardSession(actor, input),
      dryRunHandler: (actor, input) => {
        const plan = this.onboardRoutes.planCreateOnboardSession(actor, input);
        return {
          dryRun: true,
          operationId: 'onboard.session.create',
          valid: true,
          target: plan.existingDevice?.id ?? plan.rawLabel,
          surface: plan.surface,
          scopeProfile: plan.scopeProfile,
          policyPreset: plan.policyPreset,
          fanoutMode: plan.fanoutMode,
          mode: plan.mode,
          ttlSeconds: plan.ttlSeconds,
          blastRadiusSummary: plan.blastRadiusSummary,
          decisions: plan.decisions,
          plan: {
            summary: `Create Enroll-Once session for ${plan.existingDevice?.label ?? plan.rawLabel} (${plan.blastRadiusSummary.matchedHostCount} matched host(s))`,
            changes: {
              surface: plan.surface,
              scopeProfile: plan.scopeProfile,
              policyPreset: plan.policyPreset,
              fanoutMode: plan.fanoutMode,
              matchedHostCount: plan.blastRadiusSummary.matchedHostCount,
              highestTrustTier: plan.blastRadiusSummary.highestTrustTier,
            },
            warnings: [plan.blastRadiusSummary.warning, plan.blastRadiusSummary.fanoutDisclosure],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('onboard.session.get'),
      handler: (actor, input) =>
        this.onboardRoutes.handleGetOnboardSession(String(input['id']), {
          authMode: 'owner',
          actor,
        }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('onboard.session.revoke'),
      handler: (actor, input) =>
        this.onboardRoutes.handleRevokeOnboardSession(actor, String(input['id'])),
      dryRunHandler: (_actor, input) => {
        const id = String(input['id']);
        const existing = this.db.getOnboardSessionById(id);
        if (!existing) {
          throw new CoreError('NOT_FOUND', 'session_not_found', 'Enrollment session not found', 404);
        }
        return {
          dryRun: true,
          operationId: 'onboard.session.revoke',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Revoke enrollment session ${existing.id} and unredeemed pairing links`,
            warnings: ['Destructive operation: immediately invalidates enrollment ticket and links'],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('onboard.policy.get'),
      handler: () => this.onboardRoutes.handleGetOnboardPolicy(),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('onboard.policy.set'),
      handler: (actor, input) => this.onboardRoutes.handleSetOnboardPolicy(actor, input),
      dryRunHandler: (_actor, input) => {
        const candidate =
          input['policy'] && typeof input['policy'] === 'object' ? input['policy'] : input;
        const validated = validateOnboardDefaultPolicy(candidate);
        return {
          dryRun: true,
          operationId: 'onboard.policy.set',
          valid: true,
          target: 'onboard_default_policy_json',
          plan: {
            summary: `Update default Enroll-Once policy (fanoutMode=${validated.fanoutMode})`,
            changes: validated as unknown as Record<string, unknown>,
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('onboard.mint'),
      handler: (actor, input) => this.onboardRoutes.handleMint(actor, input),
      dryRunHandler: (actor, input) => {
        const plan = this.onboardRoutes.validateMintInput(input, actor);
        return {
          dryRun: true,
          operationId: 'onboard.mint',
          valid: true,
          target: plan.existingDevice?.id ?? plan.rawName,
          plan: {
            summary: `Mint 2-minute auto-revoking human device pairing links across ${plan.selectedEnvs.length} environment(s)`,
            changes: {
              scopeProfile: plan.scopeProfile,
              surface: plan.surface,
              environmentIds: plan.selectedEnvs.map((e) => e.id),
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('onboard.revoke_batch'),
      handler: (actor, input) => this.onboardRoutes.handleRevokeBatch(actor, input),
      dryRunHandler: (_actor, input) => {
        if (!Array.isArray(input['links'])) {
          throw new CoreError('VALIDATION', 'invalid_payload', 'links array is required', 400);
        }
        return {
          dryRun: true,
          operationId: 'onboard.revoke_batch',
          valid: true,
          target: null,
          plan: {
            summary: `Revoke batch of ${input['links'].length} unredeemed onboarding pairing link(s)`,
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.list'),
      handler: () => this.onboardRoutes.handleListDevices(),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.blast_radius'),
      handler: (_actor, input) =>
        this.onboardRoutes.handleDeviceBlastRadius(
          typeof input['device'] === 'string' ? input['device'] : undefined,
        ),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.panic_revoke'),
      handler: (actor, input) => {
        const deviceId =
          typeof input['id'] === 'string' && input['id']
            ? input['id']
            : typeof input['deviceId'] === 'string'
              ? input['deviceId']
              : '';
        return this.onboardRoutes.handlePanicRevoke(actor.id, deviceId);
      },
      dryRunHandler: (_actor, input) => {
        const deviceId = (
          typeof input['id'] === 'string' && input['id'].trim()
            ? input['id']
            : typeof input['deviceId'] === 'string'
              ? input['deviceId']
              : ''
        ).trim();
        if (!deviceId) {
          throw new CoreError('VALIDATION', 'invalid_device_id', 'deviceId is required', 400);
        }
        return {
          dryRun: true,
          operationId: 'device.panic_revoke',
          valid: true,
          target: deviceId,
          plan: {
            summary: `Panic-revoke device ${deviceId} across all hosts`,
            warnings: ['Destructive operation: revokes device sessions fleet-wide'],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.delete'),
      handler: (actor, input) => {
        const id = typeof input['id'] === 'string' ? input['id'] : '';
        const revokeSessions = input['revokeSessions'] === true;
        const unprotectProtectedSessions = input['unprotectProtectedSessions'] === true;
        return this.onboardRoutes.handleDeleteDevice(actor.id, id, {
          revokeSessions,
          unprotectProtectedSessions,
        });
      },
      dryRunHandler: async (_actor, input) => {
        const id = typeof input['id'] === 'string' ? input['id'] : '';
        const revokeSessions = input['revokeSessions'] === true;
        const unprotectProtectedSessions = input['unprotectProtectedSessions'] === true;
        const plan = await this.onboardRoutes.planDeleteDevice(id, {
          revokeSessions,
          unprotectProtectedSessions,
        });
        const affectedHosts = (plan.blastEntry?.environments ?? []).map((e) => ({
          envId: e.envId,
          envLabel: e.envLabel,
          trustTier: e.trustTier,
          online: e.online,
          sessionCount: e.sessionIds.length,
          protected: e.protected,
        }));
        const warnings: string[] = [];
        if (plan.blockedReason === 'device_has_protected_sessions') {
          warnings.push(
            'Blocked: device holds protected session(s); unprotect them or pass unprotectProtectedSessions: true with revokeSessions: true.',
          );
        } else if (plan.blockedReason === 'device_host_unreachable') {
          warnings.push(
            `Blocked: cannot verify 0 active sessions while online host(s) are unreachable (${plan.unreachableOnlineEnvIds.join(', ')}); retry when reachable or pass revokeSessions: true.`,
          );
        } else if (plan.blockedReason === 'device_has_active_sessions') {
          warnings.push(
            'Blocked unless revokeSessions is true: device still has active session(s) on fleet hosts.',
          );
        } else if (revokeSessions) {
          warnings.push(
            plan.hasActiveSessions
              ? `Destructive operation: will revoke ${plan.activeSessionCount} active session(s) across ${affectedHosts.length} host(s) and remove device from inventory.`
              : 'Destructive operation: will run fleet-wide session revocation sweep (including offline/unreachable hosts) and remove device from inventory.',
          );
        } else {
          warnings.push(
            'Removes device from hub inventory and revokes any unredeemed pairing links (0 active sessions).',
          );
        }
        if (plan.hasOpenRevokeSessionPending) {
          warnings.push(
            'Offline revocation action(s) are already queued for this device and will be preserved for drain when offline host(s) reconnect.',
          );
        }
        return {
          dryRun: true,
          operationId: 'device.delete',
          valid: plan.blockedReason === null,
          target: plan.device.id,
          plan: {
            summary: `Remove device ${plan.device.label} (${plan.device.id}) from hub inventory`,
            changes: {
              deviceId: plan.device.id,
              label: plan.device.label,
              activeSessionCount: plan.activeSessionCount,
              affectedHosts,
              protected: Boolean(plan.blastEntry?.protected),
              revokeSessions,
              unprotectProtectedSessions,
              blockedReason: plan.blockedReason,
              unreachableOnlineEnvIds: plan.unreachableOnlineEnvIds,
              hasOpenRevokeSessionPending: plan.hasOpenRevokeSessionPending,
            },
            warnings,
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.link.list'),
      handler: (_actor, input) => this.onboardRoutes.handleListDeviceLinks(String(input['id'])),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.link.approve'),
      handler: (actor, input) =>
        this.onboardRoutes.handleApproveDeviceLink(
          actor,
          String(input['id']),
          String(input['envId']),
        ),
      dryRunHandler: (actor, input) => {
        const plan = this.onboardRoutes.planApproveDeviceLink(
          actor,
          String(input['id']),
          String(input['envId']),
        );
        return {
          dryRun: true,
          operationId: 'device.link.approve',
          valid: true,
          target: `${plan.device.id}:${plan.env.id}`,
          plan: {
            summary: `Approve device link ${plan.device.label} -> ${plan.env.label}`,
            changes: {
              deviceId: plan.device.id,
              envId: plan.env.id,
              previousState: plan.existing.state,
              nextState: plan.env.online === 1 ? 'PENDING_SYNC' : 'OFFLINE_WAIT',
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.link.deny'),
      handler: (actor, input) =>
        this.onboardRoutes.handleDenyDeviceLink(
          actor,
          String(input['id']),
          String(input['envId']),
        ),
      dryRunHandler: (actor, input) => {
        const plan = this.onboardRoutes.planDenyDeviceLink(
          actor,
          String(input['id']),
          String(input['envId']),
        );
        return {
          dryRun: true,
          operationId: 'device.link.deny',
          valid: true,
          target: `${plan.device.id}:${plan.env.id}`,
          plan: {
            summary: `Deny device link ${plan.device.label} -> ${plan.env.label}`,
            changes: {
              deviceId: plan.device.id,
              envId: plan.env.id,
              previousState: plan.existing.state,
              nextState: 'DENIED',
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.route.revoke'),
      handler: (actor, input) =>
        this.onboardRoutes.handleRevokeDeviceRoute(
          actor,
          String(input['id']),
          String(input['envId']),
          String(input['endpointId']),
        ),
      dryRunHandler: (actor, input) => {
        const plan = this.onboardRoutes.planRevokeDeviceRoute(
          actor,
          String(input['id']),
          String(input['envId']),
          String(input['endpointId']),
        );
        return {
          dryRun: true,
          operationId: 'device.route.revoke',
          valid: true,
          target: `${plan.device.id}:${plan.env.id}:${plan.endpoint.id}`,
          plan: {
            summary: `Revoke route ${plan.endpoint.label || plan.endpoint.transport_class} (${plan.endpoint.url}) for ${plan.device.label} on ${plan.env.label}`,
            changes: {
              deviceId: plan.device.id,
              envId: plan.env.id,
              endpointId: plan.endpoint.id,
              previousState: plan.existing?.state ?? 'UNPAIRED',
              nextState: 'REVOKED',
              sessionId: plan.existing?.session_id ?? null,
            },
            warnings: [
              'Destructive operation: revokes route session(s) and blocks launchpad resurrection until owner overrides',
            ],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.explain'),
      handler: (_actor, input) =>
        this.meshRoutes.handleExplainDevice(String(input['id']), String(input['envId'])),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('device.policy.set'),
      handler: (actor, input) =>
        this.meshRoutes.handleSetDevicePolicy(actor, String(input['id']), input),
      dryRunHandler: (actor, input) =>
        this.meshRoutes.handleSetDevicePolicy(actor, String(input['id']), {
          ...input,
          dryRun: true,
        }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('session.protected.list'),
      handler: (_actor, input) =>
        this.onboardRoutes.handleListProtectedSessions(
          typeof input['envId'] === 'string' ? input['envId'] : undefined,
        ),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('session.protected.add'),
      handler: (actor, input) => this.onboardRoutes.handleAddProtectedSession(actor.id, input),
      dryRunHandler: (_actor, input) => {
        const envId = typeof input['envId'] === 'string' ? input['envId'].trim() : '';
        const sessionId = typeof input['sessionId'] === 'string' ? input['sessionId'].trim() : '';
        if (!envId || !sessionId) {
          throw new CoreError('VALIDATION', 'invalid_payload', 'envId and sessionId are required', 400);
        }
        if (!this.db.getEnvironmentById(envId)) {
          throw new CoreError('NOT_FOUND', 'env_not_found', 'Environment not found', 404);
        }
        return {
          dryRun: true,
          operationId: 'session.protected.add',
          valid: true,
          target: `${envId}:${sessionId}`,
          plan: { summary: 'Add session to Safe Lockdown preservation allowlist', warnings: [] },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('session.protected.remove'),
      handler: (actor, input) =>
        this.onboardRoutes.handleRemoveProtectedSession(
          actor.id,
          typeof input['envId'] === 'string' ? input['envId'] : '',
          typeof input['sessionId'] === 'string' ? input['sessionId'] : '',
        ),
      dryRunHandler: (_actor, input) => {
        const envId = typeof input['envId'] === 'string' ? input['envId'].trim() : '';
        const sessionId = typeof input['sessionId'] === 'string' ? input['sessionId'].trim() : '';
        if (!envId || !sessionId) {
          throw new CoreError('VALIDATION', 'invalid_payload', 'envId and sessionId are required', 400);
        }
        return {
          dryRun: true,
          operationId: 'session.protected.remove',
          valid: true,
          target: `${envId}:${sessionId}`,
          plan: { summary: 'Remove session from Safe Lockdown preservation allowlist', warnings: [] },
        };
      },
    });

    // session.lockdown handles dryRun: true natively via live-probe preview
    this.registry.register({
      descriptor: this.getRequiredDescriptor('session.lockdown'),
      handler: (actor, input) => this.onboardRoutes.handleLockdown(actor.id, input),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('worker.token.list'),
      handler: (actor) => this.workerRoutes.handleListTokens(actor),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('worker.token.mint'),
      handler: (actor, input) => this.workerRoutes.handleMintToken(actor.id, input),
      dryRunHandler: (_actor, input) => {
        const validated = this.workerRoutes.validateMintTokenInput(input);
        return {
          dryRun: true,
          operationId: 'worker.token.mint',
          valid: true,
          target: validated.allowedTag,
          plan: {
            summary: `Mint Lane 2 worker join token for ${validated.allowedTag} (${validated.trustTier}/${validated.lifecycle})`,
            changes: validated,
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('worker.token.revoke'),
      handler: (actor, input) => this.workerRoutes.handleDeleteToken(actor.id, String(input['id'])),
      dryRunHandler: (_actor, input) => {
        const tokenId = String(input['id']);
        const existing = this.db.getWorkerJoinTokenById(tokenId);
        if (!existing) {
          throw new CoreError('NOT_FOUND', 'token_not_found', 'Worker join token not found', 404);
        }
        return {
          dryRun: true,
          operationId: 'worker.token.revoke',
          valid: true,
          target: existing.id,
          plan: { summary: `Revoke worker join token ${existing.id}`, warnings: [] },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('recipe.list'),
      handler: () => this.poolService.listRecipes(),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('recipe.create'),
      handler: (actor, input) => this.poolService.createRecipe(actor, input),
      dryRunHandler: (actor, input) => {
        const validated = this.poolService.planCreateRecipe(actor, input);
        return {
          dryRun: true,
          operationId: 'recipe.create',
          valid: true,
          target: validated.name,
          plan: {
            summary: `Create workspace recipe "${validated.name}" (${validated.trustTier})`,
            changes: validated as unknown as Record<string, unknown>,
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('recipe.delete'),
      handler: (actor, input) => this.poolService.deleteRecipe(actor, String(input['id'])),
      dryRunHandler: (actor, input) => {
        const existing = this.poolService.planDeleteRecipe(actor, String(input['id']));
        return {
          dryRun: true,
          operationId: 'recipe.delete',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Delete workspace recipe "${existing.name}" (${existing.id})`,
            warnings: ['Destructive operation: permanently removes this workspace recipe'],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('pool.list'),
      handler: () => this.poolService.listPools(),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('pool.create'),
      handler: (actor, input) => this.poolService.createPool(actor, input),
      dryRunHandler: (actor, input) => {
        const plan = this.poolService.planCreatePool(actor, input);
        return {
          dryRun: true,
          operationId: 'pool.create',
          valid: true,
          target: plan.name,
          plan: {
            summary: `Create worker pool "${plan.name}" using recipe "${plan.recipe.name}" (minIdle=${plan.minIdle}, maxTotal=${plan.maxTotal})`,
            changes: {
              name: plan.name,
              recipeId: plan.recipe.id,
              minIdle: plan.minIdle,
              maxTotal: plan.maxTotal,
              enabled: plan.enabled,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('pool.scale'),
      handler: (actor, input) => this.poolService.scalePool(actor, input),
      dryRunHandler: (actor, input) => {
        const plan = this.poolService.planScalePool(actor, input);
        const nextIntent = computePoolScaleIntent({
          enabled: plan.nextEnabled,
          minIdle: plan.nextMinIdle,
          maxTotal: plan.nextMaxTotal,
          observedRunning: plan.existing.observed_running,
          observedIdle: plan.existing.observed_idle,
        });
        return {
          dryRun: true,
          operationId: 'pool.scale',
          valid: true,
          target: plan.existing.id,
          plan: {
            summary: `Update pool "${plan.existing.name}" (minIdle=${plan.nextMinIdle}, maxTotal=${plan.nextMaxTotal}, enabled=${plan.nextEnabled})`,
            changes: {
              minIdle: plan.nextMinIdle,
              maxTotal: plan.nextMaxTotal,
              enabled: plan.nextEnabled,
              scaleIntent: nextIntent,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('pool.heartbeat'),
      handler: (actor, input) => this.poolService.heartbeatPool(actor, input),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('pool.delete'),
      handler: (actor, input) => this.poolService.deletePool(actor, String(input['id'])),
      dryRunHandler: (actor, input) => {
        const existing = this.poolService.planDeletePool(actor, String(input['id']));
        return {
          dryRun: true,
          operationId: 'pool.delete',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Delete worker pool "${existing.name}" (${existing.id})`,
            warnings: ['Destructive operation: removes pool definition from hub'],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('token.list'),
      handler: (actor, input) => {
        const includeRevoked = input['includeRevoked'] !== false;
        return this.agentTokens.listTokens(includeRevoked, actor);
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('token.mint'),
      handler: (actor, input) => this.agentTokens.mintToken(actor, input),
      dryRunHandler: (actor, input) => {
        const validated = this.agentTokens.validateMintInput(actor, input);
        return {
          dryRun: true,
          operationId: 'token.mint',
          valid: true,
          target: validated.label,
          plan: {
            summary: `Mint agent token "${validated.label}" bound to ${validated.bindingType}=${validated.bindingValue} with scopes [${validated.scopes.join(', ')}]`,
            changes: {
              label: validated.label,
              bindingType: validated.bindingType,
              bindingValue: validated.bindingValue,
              scopes: validated.scopes,
              expiresAt: validated.expiresAt,
            },
            warnings: [],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('token.revoke'),
      handler: (actor, input) => this.agentTokens.revokeToken(actor, String(input['id'])),
      dryRunHandler: (actor, input) => {
        const existing = this.agentTokens.resolveTokenForActor(actor, String(input['id']));
        return {
          dryRun: true,
          operationId: 'token.revoke',
          valid: true,
          target: existing.id,
          plan: {
            summary: `Revoke agent token "${existing.label}" (${existing.id})`,
            warnings: ['Destructive operation: immediately invalidates this agent token'],
          },
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('hub.doctor'),
      handler: (actor, input) =>
        runDoctor(
          {
            config: this.config,
            db: this.db,
            tailscaledStatusFn: this.tailscaledStatusFn,
            nowFn: this.nowFn,
          },
          {
            envId: typeof input['envId'] === 'string' ? input['envId'] : undefined,
            actor,
          },
        ),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('hub.metrics'),
      handler: () => ({
        contentType: PROMETHEUS_CONTENT_TYPE,
        metrics: this.renderPrometheusMetrics(),
      }),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('canary.run'),
      handler: (actor, input) =>
        runCanary(
          {
            config: this.config,
            db: this.db,
            audit: this.audit,
            t3Client: this.t3Client,
            reconciler: this.reconciler,
            activeCanaries: this.activeCanaries,
            lastCanaryAtMs: this.lastCanaryAtMs,
            nowFn: this.nowFn,
          },
          {
            envId: String(input['envId']),
            actor,
          },
        ),
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('backup.create'),
      preValidate: (input) => {
        assertValidBackupPassphrase(input['passphrase']);
      },
      handler: (actor, input) => {
        if (actor.kind === 'agent-token') {
          this.audit.record({
            actor: actor.id,
            action: 'backup.create',
            outcome: 'denied',
            detail: { reason: 'backup_requires_owner_auth', actorKind: actor.kind },
          });
          throw new CoreError(
            'FORBIDDEN',
            'backup_requires_owner_auth',
            'backup.create requires owner passkey or local-admin authentication',
            403,
          );
        }
        const passphrase = assertValidBackupPassphrase(input['passphrase']);
        const result = createBackupEnvelope({
          db: this.db,
          masterKey: this.config.masterKey,
          passphrase,
          nowFn: this.nowFn,
        });
        this.audit.record({
          actor: actor.id,
          action: 'backup.create',
          target: result.filename,
          outcome: 'ok',
          detail: {
            dbSha256: result.header.dbSha256,
            counts: result.header.counts,
          },
        });
        return {
          filename: result.filename,
          envelopeJson: result.envelopeJson,
          header: result.header,
        };
      },
    });

    this.registry.register({
      descriptor: this.getRequiredDescriptor('audit.list'),
      handler: (_actor, input) => {
        const limit = typeof input['limit'] === 'number' ? input['limit'] : 50;
        const beforeId = typeof input['beforeId'] === 'number' ? input['beforeId'] : undefined;
        return {
          entries: this.audit.list({ limit, beforeId }),
        };
      },
    });
  }

  private async planLane1Enroll(
    actor: Actor,
    body: Record<string, unknown>,
    { requirePairingCode }: { requirePairingCode: boolean },
  ): Promise<{
    validated: ValidatedEnvironmentUrl;
    pairingCode: string;
    requestedLabel: string;
    lifecycle: EnvironmentLifecycle;
    alwaysOnRaw: boolean | undefined;
    egressZones: EgressZone[];
  }> {
    const rawUrl = typeof body['url'] === 'string' ? body['url'].trim() : '';
    const rawPairingCode = typeof body['pairingCode'] === 'string' ? body['pairingCode'] : '';
    const trimmedPairingCode = rawPairingCode.trim();
    const requestedLabel = typeof body['label'] === 'string' ? body['label'].trim() : '';
    const lifecycleRaw = typeof body['lifecycle'] === 'string' ? body['lifecycle'] : 'persistent';
    const alwaysOnRaw = typeof body['alwaysOn'] === 'boolean' ? body['alwaysOn'] : undefined;

    if (!rawUrl || (requirePairingCode && !trimmedPairingCode)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_payload',
        requirePairingCode ? 'url and pairingCode are required' : 'url is required',
        400,
      );
    }

    // P1-5: Validate pairingCode charset/length/whitespace on enroll (and when provided in dry-run)
    let pairingCode = '';
    if (trimmedPairingCode || rawPairingCode.length > 0) {
      pairingCode = assertValidPairingCode(rawPairingCode.trim());
    }

    if (!VALID_LIFECYCLES.has(lifecycleRaw as EnvironmentLifecycle)) {
      throw new CoreError(
        'VALIDATION',
        'invalid_lifecycle',
        'lifecycle must be persistent or ephemeral',
        400,
      );
    }

    let explicitEgressZones: EgressZone[] | undefined;
    if (body['egressZones'] !== undefined) {
      if (!Array.isArray(body['egressZones']) || !body['egressZones'].every(isValidEgressZone)) {
        throw new CoreError(
          'VALIDATION',
          'invalid_egress_zones',
          'egressZones must be an array of: tailnet, internet, lan',
          400,
        );
      }
      explicitEgressZones = [...new Set(body['egressZones'])];
    }

    // P2-2: Classify transport syntactically FIRST (ZERO DNS / ZERO CIDR oracle) and enforce
    // owner-auth gate BEFORE validateEnvironmentUrl performs DNS resolution or CIDR checks!
    const precheck = classifyEnvironmentUrlTransport(rawUrl, this.getUrlGuardOptions());
    this.assertOwnerAuthForNonTailnet(
      actor,
      precheck.transportClass,
      'env.enroll',
      precheck.origin,
    );

    // Strict SSRF + Option B HTTPS-only transport profile + DNS validation
    const validated = await validateEnvironmentUrl(rawUrl, this.getUrlGuardOptions());

    // Defense in depth: re-check after full URL normalization
    this.assertOwnerAuthForNonTailnet(
      actor,
      validated.transportClass,
      'env.enroll',
      validated.origin,
    );

    if (requestedLabel && this.db.getEnvironmentByLabel(requestedLabel)) {
      throw new CoreError(
        'CONFLICT',
        'label_conflict',
        `Environment label "${requestedLabel}" is already in use; supply a unique label`,
        409,
      );
    }

    const egressZones =
      explicitEgressZones ?? defaultEgressZonesForTransport(validated.transportClass);

    return {
      validated,
      pairingCode,
      requestedLabel,
      lifecycle: lifecycleRaw as EnvironmentLifecycle,
      alwaysOnRaw,
      egressZones,
    };
  }

  private async handleLane1Enroll(
    actor: Actor,
    body: Record<string, unknown>,
  ): Promise<SanitizedEnvironmentDto> {
    const plan = await this.planLane1Enroll(actor, body, { requirePairingCode: true });
    const { validated, pairingCode, requestedLabel, lifecycle, alwaysOnRaw, egressZones } = plan;

    // Probe /.well-known/t3/environment
    const descriptor = await this.t3Client.probeWellKnown(validated.origin);

    // Prevent silent takeover on environmentId collision
    if (this.db.getEnvironmentByT3Id(descriptor.environmentId)) {
      throw new CoreError(
        'CONFLICT',
        'environment_already_enrolled',
        `Environment ${descriptor.environmentId} is already enrolled`,
        409,
      );
    }

    const label = requestedLabel || descriptor.label || validated.hostname;
    if (this.db.getEnvironmentByLabel(label)) {
      throw new CoreError(
        'CONFLICT',
        'label_conflict',
        `Environment label "${label}" is already in use; supply a unique label`,
        409,
      );
    }

    // Exchange one-time bootstrap pairing code for a fresh ES256 DPoP session
    const keyPair = await generateDpopKeyPair();
    const tokenRes = await this.t3Client.exchangeBootstrap(validated.origin, {
      pairingCode,
      keyPair,
      clientLabel: 't3-hub',
    });

    // Fetch verified session details & scopes via DPoP
    const authSession = await this.t3Client.getAuthSession(validated.origin, {
      keyPair,
      accessToken: tokenRes.accessToken,
    });
    if (!authSession.authenticated) {
      throw new CoreError(
        'UPSTREAM_ERROR',
        'bootstrap_session_unauthenticated',
        'Exchanged DPoP session failed /api/auth/session verification',
        502,
      );
    }

    // P3-8: Reject enrollment without a valid sessionId (protects Lockdown hub-sid guard)
    const dpopSessionId = authSession.sessionId ?? tokenRes.sessionId;
    if (!dpopSessionId) {
      throw new CoreError(
        'UPSTREAM_ERROR',
        'missing_session_id',
        'Exchanged DPoP session response did not include a valid sessionId',
        502,
      );
    }

    const id = crypto.randomUUID();
    const hubScopes = Array.isArray(authSession.permissions)
      ? authSession.permissions
      : Array.isArray(authSession.scopes)
        ? authSession.scopes
        : [];

    // H-01: Capture tailscale_stable_id at Lane-1 enrollment via WhoIs of pinned primary IP
    let tailscaleStableId: string | null = null;
    if (validated.transportClass === 'tailnet') {
      try {
        const whoisRes = await this.whois.lookup(validated.pinnedAddress.address);
        if (whoisRes?.nodeStableId) {
          tailscaleStableId = whoisRes.nodeStableId;
        }
      } catch {
        // Best-effort WhoIs lookup during Lane-1 enrollment
      }
    }

    // Lane 1 ALWAYS lands quarantined (trust_tier=sandbox, mesh_enabled=0, quarantine_reason=lane1_pending)
    let record: EnvironmentRecord;
    try {
      record = this.db.insertEnvironment({
        id,
        environmentId: descriptor.environmentId,
        label,
        primaryUrl: validated.origin,
        transportClass: validated.transportClass,
        egressZones,
        tailscaleStableId,
        os: typeof descriptor.platform?.os === 'string' ? descriptor.platform.os : null,
        serverVersion: typeof descriptor.serverVersion === 'string' ? descriptor.serverVersion : null,
        orchestrationProto:
          typeof descriptor.orchestrationProtocolVersion === 'number'
            ? descriptor.orchestrationProtocolVersion
            : null,
        alwaysOn:
          alwaysOnRaw !== undefined
            ? alwaysOnRaw
            : typeof descriptor.alwaysOn === 'boolean'
              ? descriptor.alwaysOn
              : null,
        lifecycle,
        trustTier: 'sandbox',
        meshEnabled: false,
        status: 'quarantined',
        quarantineReason: 'lane1_pending',
        capabilities:
          descriptor.capabilities && typeof descriptor.capabilities === 'object'
            ? descriptor.capabilities
            : {},
        hubScopes,
        dpopThumbprint: keyPair.jkt,
        dpopSessionId,
        dpopPrivateJwk: keyPair.privateJwk as unknown as Record<string, unknown>,
        dpopAccessToken: tokenRes.accessToken,
        dpopTokenExpiresAt: tokenRes.tokenExpiresAt,
        dpopWindowExpiresAt: tokenRes.renewalWindowExpiresAt,
        online: true,
      });
    } catch (err) {
      // H-35: Best-effort revoke freshly minted DPoP session if DB insert fails after bootstrap
      try {
        await this.t3Client.revokeClientSession(
          validated.origin,
          { keyPair, accessToken: tokenRes.accessToken },
          dpopSessionId,
        );
      } catch {
        // Best-effort cleanup
      }
      throw err;
    }

    this.audit.record({
      actor: actor.id,
      action: 'env.enroll',
      target: record.id,
      outcome: 'ok',
      detail: {
        label: record.label,
        environmentId: record.environment_id,
        primaryUrl: record.primary_url,
        transportClass: record.transport_class,
        egressZones,
        serverVersion: record.server_version,
        status: record.status,
        quarantineReason: record.quarantine_reason,
      },
    });

    const isOwner = actor.kind !== 'agent-token';
    return this.db.toEnvironmentDto(record, { includeHumanUrls: isOwner, isOwner });
  }

  private planEnvironmentPatch(
    actor: Actor,
    envIdOrLabel: string,
    body: Record<string, unknown>,
  ): {
    existing: EnvironmentRecord;
    nextLabel?: string;
    nextTrustTier?: TrustTier;
    nextStatus?: EnvironmentStatus;
    nextMeshEnabled?: boolean;
    nextAlwaysOn?: boolean | null;
    nextReapMinutes?: number | null;
    nextEgressZones?: EgressZone[];
    warnings: string[];
  } {
    const existing = this.resolveEnvironment(envIdOrLabel);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
    }

    // P1-4 (Stage 6): primary_url and environment_id are strictly immutable after enrollment
    if (
      Object.hasOwn(body, 'primaryUrl') ||
      Object.hasOwn(body, 'primary_url') ||
      Object.hasOwn(body, 'environmentId') ||
      Object.hasOwn(body, 'environment_id')
    ) {
      throw new CoreError(
        'VALIDATION',
        'immutable_field',
        'primaryUrl and environmentId are immutable; decommission and re-enroll to change origin',
        400,
      );
    }

    let nextLabel: string | undefined;
    if (body['label'] !== undefined) {
      if (typeof body['label'] !== 'string' || body['label'].trim().length === 0) {
        throw new CoreError('VALIDATION', 'invalid_label', 'label must be a non-empty string', 400);
      }
      nextLabel = body['label'].trim();
      const collision = this.db.getEnvironmentByLabel(nextLabel);
      if (collision && collision.id !== existing.id) {
        throw new CoreError('CONFLICT', 'label_conflict', `Label "${nextLabel}" is already in use`, 409);
      }
    }

    let nextTrustTier: TrustTier | undefined;
    if (body['trustTier'] !== undefined) {
      if (
        typeof body['trustTier'] !== 'string' ||
        !VALID_TRUST_TIERS.has(body['trustTier'] as TrustTier)
      ) {
        throw new CoreError('VALIDATION', 'invalid_trust_tier', 'Invalid trustTier value', 400);
      }
      nextTrustTier = body['trustTier'] as TrustTier;

      // P1-1 + Policy v1A P0-1: Agent tokens may NEVER promote trustTier upward
      // (neither to core nor sandbox/worker -> workstation); only owner passkey/local-admin may promote trustTier!
      if (actor.kind === 'agent-token' && nextTrustTier === 'core') {
        this.audit.record({
          actor: actor.id,
          action: 'env.update',
          target: existing.id,
          outcome: 'denied',
          detail: {
            reason: 'core_tier_requires_owner_auth',
            requestedTrustTier: nextTrustTier,
            actorKind: actor.kind,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'core_tier_requires_owner_auth',
          'Agent tokens cannot assign trustTier "core"; owner passkey or local-admin authentication is required',
          403,
        );
      }

      const tierRank: Record<TrustTier, number> = {
        sandbox: 1,
        worker: 2,
        workstation: 3,
        core: 4,
      };
      if (
        actor.kind === 'agent-token' &&
        tierRank[nextTrustTier] > tierRank[existing.trust_tier]
      ) {
        this.audit.record({
          actor: actor.id,
          action: 'env.update',
          target: existing.id,
          outcome: 'denied',
          detail: {
            reason: 'trust_tier_promotion_requires_owner_auth',
            currentTrustTier: existing.trust_tier,
            requestedTrustTier: nextTrustTier,
            actorKind: actor.kind,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'trust_tier_promotion_requires_owner_auth',
          `Agent tokens cannot promote trustTier upward (${existing.trust_tier} -> ${nextTrustTier}); owner passkey or local-admin authentication is required`,
          403,
        );
      }

      // P1-4: Validate nextTrustTier against primary transport AND EVERY existing control/mesh endpoint!
      if (!isTrustTierAllowedForTransport(nextTrustTier, existing.transport_class)) {
        throw new CoreError(
          'VALIDATION',
          'trust_tier_not_allowed_for_transport',
          `Transport profile "${existing.transport_class}" does not allow trust tier "${nextTrustTier}" (capped at workstation or sandbox)`,
          400,
        );
      }
      const endpoints = this.db.listEnvironmentEndpoints(existing.id);
      for (const ep of endpoints) {
        if (ep.purpose !== 'control' && ep.purpose !== 'mesh' && ep.purpose !== 'all') continue;
        if (!isTrustTierAllowedForTransport(nextTrustTier, ep.transport_class)) {
          throw new CoreError(
            'VALIDATION',
            'trust_tier_not_allowed_for_transport',
            `Endpoint "${ep.url}" (${ep.purpose}/${ep.transport_class}) does not allow trust tier "${nextTrustTier}" (t3-relay is capped at workstation or sandbox)`,
            400,
          );
        }
      }
    }

    let nextStatus: EnvironmentStatus | undefined;
    if (body['status'] !== undefined) {
      if (
        typeof body['status'] !== 'string' ||
        !VALID_PATCH_STATUSES.has(body['status'] as EnvironmentStatus)
      ) {
        throw new CoreError('VALIDATION', 'invalid_status', 'Invalid status value', 400);
      }
      nextStatus = body['status'] as EnvironmentStatus;

      // P1-1 + H-05: Sticky quarantine immunity — agent-tokens may ONLY leave quarantined when
      // quarantine_reason === 'lane1_pending' (NEVER lost_host, environment_id_mismatch, or null!),
      // AND a needs_reauth env with pre_reauth_quarantine_reason / quarantine_reason / pre_reauth_status='quarantined'
      // CANNOT be patched out of quarantine by an agent token!
      const isStickyQuarantined =
        existing.status === 'quarantined' && existing.quarantine_reason !== 'lane1_pending';
      const isNeedsReauthFromQuarantine =
        existing.status === 'needs_reauth' &&
        (existing.pre_reauth_status === 'quarantined' ||
          existing.pre_reauth_quarantine_reason !== null ||
          existing.quarantine_reason !== null);

      if (
        actor.kind === 'agent-token' &&
        nextStatus !== 'quarantined' &&
        (isStickyQuarantined || isNeedsReauthFromQuarantine)
      ) {
        this.audit.record({
          actor: actor.id,
          action: 'env.update',
          target: existing.id,
          outcome: 'denied',
          detail: {
            reason: 'quarantine_requires_owner_auth',
            status: existing.status,
            quarantineReason: existing.quarantine_reason,
            preReauthStatus: existing.pre_reauth_status,
            preReauthQuarantineReason: existing.pre_reauth_quarantine_reason,
            requestedStatus: nextStatus,
            actorKind: actor.kind,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'quarantine_requires_owner_auth',
          `Environment "${existing.label}" is quarantined (${existing.quarantine_reason ?? existing.pre_reauth_quarantine_reason ?? 'owner_required'}) and can only be un-quarantined by an owner passkey or local-admin`,
          403,
        );
      }
    }

    let nextMeshEnabled: boolean | undefined;
    if (body['meshEnabled'] !== undefined) {
      if (typeof body['meshEnabled'] !== 'boolean') {
        throw new CoreError('VALIDATION', 'invalid_mesh_enabled', 'meshEnabled must be a boolean', 400);
      }
      nextMeshEnabled = body['meshEnabled'];
    }

    let nextAlwaysOn: boolean | null | undefined;
    if (body['alwaysOn'] !== undefined) {
      if (body['alwaysOn'] !== null && typeof body['alwaysOn'] !== 'boolean') {
        throw new CoreError('VALIDATION', 'invalid_always_on', 'alwaysOn must be a boolean or null', 400);
      }
      nextAlwaysOn = body['alwaysOn'];
    }

    let nextReapMinutes: number | null | undefined;
    if (body['reapAfterMinutes'] !== undefined) {
      if (
        body['reapAfterMinutes'] !== null &&
        (typeof body['reapAfterMinutes'] !== 'number' ||
          !Number.isFinite(body['reapAfterMinutes']) ||
          body['reapAfterMinutes'] < 0)
      ) {
        throw new CoreError(
          'VALIDATION',
          'invalid_reap_after_minutes',
          'reapAfterMinutes must be a non-negative number or null',
          400,
        );
      }
      nextReapMinutes = body['reapAfterMinutes'];
    }

    let nextEgressZones: EgressZone[] | undefined;
    if (body['egressZones'] !== undefined) {
      if (!Array.isArray(body['egressZones']) || !body['egressZones'].every(isValidEgressZone)) {
        throw new CoreError(
          'VALIDATION',
          'invalid_egress_zones',
          'egressZones must be an array of: tailnet, internet, lan',
          400,
        );
      }
      nextEgressZones = [...new Set(body['egressZones'])];
    }

    // P1-3: Require fresh passkey step-up for human sessions mutating any security-boundary
    // environment policy field (trustTier, status, meshEnabled, or egressZones).
    if (
      actor.kind === 'passkey' &&
      actor.authenticated !== false &&
      actor.isElevated === false &&
      body['dryRun'] !== true
    ) {
      let existingZones: string[] = [];
      try {
        const parsed = JSON.parse(existing.egress_zones_json || '[]') as unknown;
        if (Array.isArray(parsed)) {
          existingZones = parsed.filter((z): z is string => typeof z === 'string');
        }
      } catch {
        existingZones = [];
      }
      const zonesChanged =
        nextEgressZones !== undefined &&
        (nextEgressZones.length !== existingZones.length ||
          nextEgressZones.some((z) => !existingZones.includes(z)));
      const trustBoundaryChanged =
        (nextTrustTier !== undefined && nextTrustTier !== existing.trust_tier) ||
        (nextStatus !== undefined && nextStatus !== existing.status) ||
        (nextMeshEnabled !== undefined && nextMeshEnabled !== (existing.mesh_enabled === 1)) ||
        zonesChanged;
      if (trustBoundaryChanged) {
        throw new CoreError(
          'FORBIDDEN',
          'step_up_required',
          'Updating environment trustTier, status, meshEnabled, or egressZones requires fresh passkey verification (step-up)',
          403,
        );
      }
    }

    const warnings: string[] = [];

    // P1-8: Version allowlist safety gate — unknown T3 version cannot be promoted to active
    const effectiveStatus = nextStatus ?? existing.status;
    if (effectiveStatus === 'active') {
      const versionAllowed =
        existing.server_version !== null &&
        this.config.allowedT3Versions.includes(existing.server_version);
      const protoAllowed = existing.orchestration_proto === ORCHESTRATION_PROTOCOL_VERSION;
      if (!versionAllowed || !protoAllowed) {
        nextStatus = 'observe_only';
        nextMeshEnabled = false;
        warnings.push(
          `Server version ${existing.server_version ?? 'unknown'} / protocol ${String(existing.orchestration_proto ?? 'unknown')} is not on the allowlist; status will be downgraded to observe_only with meshEnabled=false`,
        );
      }
    }

    // Quarantined or observe_only hosts never participate in mutating mesh convergence
    const finalStatus = nextStatus ?? existing.status;
    if (finalStatus === 'quarantined' || finalStatus === 'observe_only') {
      nextMeshEnabled = false;
    }

    return {
      existing,
      nextLabel,
      nextTrustTier,
      nextStatus,
      nextMeshEnabled,
      nextAlwaysOn,
      nextReapMinutes,
      nextEgressZones,
      warnings,
    };
  }

  private handleEnvironmentPatch(
    actor: Actor,
    envIdOrLabel: string,
    body: Record<string, unknown>,
  ): SanitizedEnvironmentDto {
    const plan = this.planEnvironmentPatch(actor, envIdOrLabel, body);
    const {
      existing,
      nextLabel,
      nextTrustTier,
      nextStatus,
      nextMeshEnabled,
      nextAlwaysOn,
      nextReapMinutes,
      nextEgressZones,
    } = plan;

    const willTransitionToActive =
      (existing.status === 'quarantined' || existing.status === 'observe_only') &&
      (nextStatus ?? existing.status) === 'active';
    const tierRankForActivation: Record<TrustTier, number> = {
      sandbox: 1,
      worker: 2,
      workstation: 3,
      core: 4,
    };
    const ownerPromotedActiveTier =
      actor.kind !== 'agent-token' &&
      (nextStatus ?? existing.status) === 'active' &&
      nextTrustTier !== undefined &&
      tierRankForActivation[nextTrustTier] > tierRankForActivation[existing.trust_tier];
    const ownerExplicitlyApproved =
      actor.kind !== 'agent-token' && body['approveActivation'] === true;

    // P1-1: NEVER silently clear activated_by_kind='agent-token' on unrelated owner metadata edits
    // (label, alwaysOn, reapAfterMinutes, egressZones) or quarantine! Only flip to 'owner' on explicit
    // owner activation, explicit approveActivation, or active trustTier promotion.
    const nextActivatedByKind = willTransitionToActive
      ? actor.kind === 'agent-token'
        ? 'agent-token'
        : 'owner'
      : (ownerPromotedActiveTier || ownerExplicitlyApproved) &&
          existing.activated_by_kind === 'agent-token'
        ? 'owner'
        : undefined;

    const updated = this.db.updateEnvironmentPolicy(existing.id, {
      label: nextLabel,
      trustTier: nextTrustTier,
      meshEnabled: nextMeshEnabled,
      status: nextStatus,
      activatedByKind: nextActivatedByKind,
      alwaysOn: nextAlwaysOn,
      reapAfterMinutes: nextReapMinutes,
      egressZones: nextEgressZones,
    });

    if (!updated) {
      throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
    }

    this.audit.record({
      actor: actor.id,
      action: 'env.update',
      target: updated.id,
      outcome: 'ok',
      detail: {
        previousStatus: existing.status,
        status: updated.status,
        trustTier: updated.trust_tier,
        meshEnabled: updated.mesh_enabled === 1,
        egressZones: nextEgressZones,
      },
    });

    // Phase 1A continuous device fan-out seam (P1-4):
    // Trigger whenever an environment transitions to active from quarantined OR observe_only,
    // OR when an already-active environment's trust_tier changes (passing actor.kind so
    // agent-initiated upgrades still gate behind PENDING_APPROVAL!).
    const transitionedToActive =
      (existing.status === 'quarantined' || existing.status === 'observe_only') &&
      updated.status === 'active';
    const activeTierChanged =
      updated.status === 'active' && existing.trust_tier !== updated.trust_tier;
    if (transitionedToActive || activeTierChanged) {
      const fanout = reconcileDeviceFanoutForEnv(this.db, updated, actor.kind);
      if (fanout.createdOrUpdated > 0) {
        this.audit.record({
          actor: actor.id,
          action: 'device.fanout.reconciled',
          target: updated.id,
          outcome: 'ok',
          detail: {
            envLabel: updated.label,
            activatedByActorKind: actor.kind,
            trigger: transitionedToActive ? 'status_activated' : 'trust_tier_changed',
            createdOrUpdated: fanout.createdOrUpdated,
            pendingSyncCount: fanout.pendingSyncCount,
            pendingApprovalCount: fanout.pendingApprovalCount,
            offlineWaitCount: fanout.offlineWaitCount,
          },
        });
      }
    }

    const isOwner = actor.kind !== 'agent-token';
    return this.db.toEnvironmentDto(updated, { includeHumanUrls: isOwner, isOwner });
  }

  /**
   * R-1: Non-forgeable write-through-candidate / read-back-via-control nonce proof.
   * Delegates to `reconciler.verifyRouteIdentityViaControlNonce` which fails closed when
   * `env.dpop_session_id` is NULL, mints a short-lived read-only nonce pairing link through
   * `candidateUrl`, verifies its exact id + label via `env.primary_url` (control), and
   * revokes it via `env.primary_url` in `finally`.
   */
  private async verifyRouteDpopIdentity(
    env: EnvironmentRecord,
    candidateUrl: string,
  ): Promise<{ matched: true; verifiedAt: string }> {
    try {
      return await this.reconciler.verifyRouteIdentityViaControlNonce(env, candidateUrl);
    } catch (err) {
      if (err instanceof CoreError) throw err;
      if (
        err &&
        typeof err === 'object' &&
        'code' in err &&
        (err as { code?: unknown }).code === 'route_dpop_identity_mismatch'
      ) {
        throw new CoreError(
          'FORBIDDEN',
          'route_dpop_identity_mismatch',
          err instanceof Error
            ? err.message
            : `Candidate route ${candidateUrl} failed control-plane nonce verification for "${env.label}"`,
          403,
        );
      }
      throw err;
    }
  }

  private async planAddEndpoint(
    actor: Actor,
    envIdOrLabel: string,
    body: Record<string, unknown>,
  ): Promise<{
    existing: EnvironmentRecord;
    validated: ValidatedEnvironmentUrl;
    label: string | null;
    purpose: 'mesh' | 'human' | 'all';
    priority: number | undefined;
    approvalStatus: EndpointApprovalStatus;
    approvedBy: string | null;
    addedBy: string;
  }> {
    const existing = this.resolveEnvironment(envIdOrLabel);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
    }

    const rawUrl = typeof body['url'] === 'string' ? body['url'].trim() : '';
    const purpose = body['purpose'];
    if (!rawUrl) {
      throw new CoreError('VALIDATION', 'invalid_payload', 'url is required', 400);
    }
    if (purpose !== 'mesh' && purpose !== 'human' && purpose !== 'all') {
      throw new CoreError(
        'VALIDATION',
        'invalid_endpoint_purpose',
        'Endpoint purpose must be "mesh", "human", or "all" (use env.endpoint.promote to change primary control route)',
        400,
      );
    }

    // H-17: Cap endpoints per environment (default 8)
    const maxEndpoints = this.config.maxEndpointsPerEnv ?? 8;
    const existingEndpoints = this.db.listEnvironmentEndpoints(existing.id);
    if (existingEndpoints.length >= maxEndpoints) {
      throw new CoreError(
        'VALIDATION',
        'too_many_endpoints',
        `Environment "${existing.label}" already has the maximum of ${maxEndpoints} endpoints`,
        400,
      );
    }

    let label: string | null = null;
    if (body['label'] !== undefined && body['label'] !== null) {
      if (typeof body['label'] !== 'string') {
        throw new CoreError('VALIDATION', 'invalid_label', 'label must be a string', 400);
      }
      const trimmed = body['label'].trim();
      if (trimmed.length > 80) {
        throw new CoreError('VALIDATION', 'invalid_label', 'label must be at most 80 characters', 400);
      }
      label = trimmed.length > 0 ? trimmed : null;
    }

    // P2-2: Syntactically classify transport & enforce owner-auth BEFORE DNS/CIDR checks
    const precheck = classifyEnvironmentUrlTransport(rawUrl, this.getUrlGuardOptions());
    this.assertOwnerAuthForNonTailnet(
      actor,
      precheck.transportClass,
      'env.endpoint.add',
      existing.id,
    );

    const validated = await validateEnvironmentUrl(rawUrl, this.getUrlGuardOptions());

    // Defense in depth: re-check after full URL normalization
    this.assertOwnerAuthForNonTailnet(
      actor,
      validated.transportClass,
      'env.endpoint.add',
      existing.id,
    );

    // P1-4: Enforce relay core cap for control/mesh/all endpoints
    if (
      (purpose === 'mesh' || purpose === 'all' || purpose === ('control' as string)) &&
      !isTrustTierAllowedForTransport(existing.trust_tier, validated.transportClass)
    ) {
      throw new CoreError(
        'VALIDATION',
        'trust_tier_not_allowed_for_transport',
        `Cannot add "${validated.transportClass}" ${purpose} endpoint to "${existing.label}" with trust tier "${existing.trust_tier}" (t3-relay is capped at workstation or sandbox)`,
        400,
      );
    }

    // H-01: Tailnet node binding for agent-token callers
    if (actor.kind === 'agent-token' && validated.transportClass === 'tailnet') {
      let whoisRes: Awaited<ReturnType<WhoIsProvider['lookup']>> = null;
      try {
        whoisRes = await this.whois.lookup(validated.pinnedAddress.address);
      } catch {
        whoisRes = null;
      }
      const resolvedStableId = whoisRes?.nodeStableId || null;
      if (
        !resolvedStableId ||
        !existing.tailscale_stable_id ||
        resolvedStableId !== existing.tailscale_stable_id
      ) {
        this.audit.record({
          actor: actor.id,
          action: 'env.endpoint.add',
          target: existing.id,
          outcome: 'denied',
          detail: {
            reason: 'route_node_mismatch',
            url: validated.origin,
            expectedNodeStableId: existing.tailscale_stable_id,
            observedNodeStableId: resolvedStableId,
            actorKind: actor.kind,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'route_node_mismatch',
          `Tailnet route ${validated.origin} does not match target environment's Tailscale node identity (only owner passkey or local-admin may add cross-node routes)`,
          403,
        );
      }
    }

    let priority =
      typeof body['priority'] === 'number' && Number.isInteger(body['priority'])
        ? body['priority']
        : undefined;

    const actorLabel = actor.label ?? actor.id;
    const canApproveRoute =
      actor.kind === 'local-admin' ||
      (actor.kind === 'passkey' && actor.authenticated !== false && actor.isElevated === true);
    let approvalStatus: EndpointApprovalStatus;
    let approvedBy: string | null;

    if (actor.kind === 'agent-token') {
      // H-01: Agent-added routes ALWAYS start pending and can NEVER outrank the control endpoint!
      const controlEp = existingEndpoints.find((ep) => ep.purpose === 'control');
      const controlPriority =
        controlEp?.priority ?? defaultPriorityForTransport(existing.transport_class);
      const minAgentPriority = Math.min(1000, controlPriority + 1);
      const requestedOrDefault = priority ?? defaultPriorityForTransport(validated.transportClass);
      priority = Math.max(requestedOrDefault, minAgentPriority);
      approvalStatus = 'pending';
      approvedBy = null;
    } else if (canApproveRoute) {
      approvalStatus = 'approved';
      approvedBy = actorLabel;
    } else {
      // Defense in depth: un-elevated passkey sessions cannot directly insert approved routes
      approvalStatus = 'pending';
      approvedBy = null;
    }

    return {
      existing,
      validated,
      label,
      purpose,
      priority,
      approvalStatus,
      approvedBy,
      addedBy: actorLabel,
    };
  }

  private async handleAddEndpoint(
    actor: Actor,
    envIdOrLabel: string,
    body: Record<string, unknown>,
  ) {
    const {
      existing,
      validated,
      label,
      purpose,
      priority,
      approvalStatus,
      approvedBy,
      addedBy,
    } = await this.planAddEndpoint(actor, envIdOrLabel, body);

    // H-01: For approved mesh/all routes on online hosts, verify authenticated DPoP identity
    // (never probe human-only routes, pending routes, or offline hosts!).
    let lastAuthVerifiedAt: string | null = null;
    if (
      approvalStatus === 'approved' &&
      existing.online === 1 &&
      (purpose === 'mesh' || purpose === 'all')
    ) {
      try {
        const verified = await this.verifyRouteDpopIdentity(existing, validated.origin);
        lastAuthVerifiedAt = verified.verifiedAt;
      } catch (err) {
        if (err instanceof CoreError && err.code === 'route_dpop_identity_mismatch') {
          this.audit.record({
            actor: actor.id,
            action: 'env.endpoint.add',
            target: existing.id,
            outcome: 'denied',
            detail: {
              reason: 'route_dpop_identity_mismatch',
              url: validated.origin,
              purpose,
            },
          });
          throw err;
        }
        // Route currently unreachable (DNS/network/502): save without lastAuthVerifiedAt;
        // reconciler will live-verify DPoP identity before ever minting a pairing token.
      }
    }

    let endpointRow;
    try {
      endpointRow = this.db.insertEnvironmentEndpoint({
        envId: existing.id,
        url: validated.origin,
        label,
        transportClass: validated.transportClass,
        purpose: purpose as EndpointPurpose,
        priority,
        approvalStatus,
        approvedBy,
        addedBy,
        lastAuthVerifiedAt,
      });
    } catch {
      throw new CoreError(
        'CONFLICT',
        'endpoint_conflict',
        `Endpoint ${validated.origin} (${purpose}) already exists on ${existing.label}`,
        409,
      );
    }

    this.audit.record({
      actor: actor.id,
      action: 'env.endpoint.add',
      target: existing.id,
      outcome: 'ok',
      detail: {
        endpointId: endpointRow.id,
        url: endpointRow.url,
        label: endpointRow.label,
        transportClass: endpointRow.transport_class,
        purpose: endpointRow.purpose,
        priority: endpointRow.priority,
        approvalStatus: endpointRow.approval_status,
        approvedBy: endpointRow.approved_by,
        addedBy: endpointRow.added_by,
        authVerified: endpointRow.last_auth_verified_at !== null,
      },
    });

    const refreshed = this.db.getEnvironmentById(existing.id) ?? existing;
    const isOwner = actor.kind !== 'agent-token';
    return {
      endpoint: toEndpointDto(endpointRow),
      environment: this.db.toEnvironmentDto(refreshed, {
        includeHumanUrls: isOwner,
        isOwner,
      }),
    };
  }

  private planApproveEndpoint(actor: Actor, envIdOrLabel: string, endpointId: string) {
    if (actor.kind === 'agent-token') {
      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.approve',
        target: `${envIdOrLabel}:${endpointId}`,
        outcome: 'denied',
        detail: { reason: 'endpoint_approve_requires_owner_auth', actorKind: actor.kind },
      });
      throw new CoreError(
        'FORBIDDEN',
        'endpoint_approve_requires_owner_auth',
        'Approving a pending route requires owner passkey or local-admin authentication',
        403,
      );
    }
    if (actor.kind === 'passkey' && actor.authenticated === false) {
      throw new CoreError(
        'UNAUTHORIZED',
        'webauthn_required',
        'Active WebAuthn passkey session required to approve routes',
        401,
      );
    }

    const existing = this.resolveEnvironment(envIdOrLabel);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
    }
    if (existing.status === 'quarantined' || existing.status === 'decommissioning') {
      throw new CoreError(
        'CONFLICT',
        'env_not_approvable',
        `Cannot approve route while environment "${existing.label}" is "${existing.status}"`,
        409,
      );
    }
    const ep = this.db.getEnvironmentEndpointById(endpointId);
    if (!ep || ep.env_id !== existing.id) {
      throw new CoreError('NOT_FOUND', 'endpoint_not_found', 'Endpoint not found', 404);
    }
    return { existing, ep };
  }

  private async handleApproveEndpoint(actor: Actor, envIdOrLabel: string, endpointId: string) {
    const { existing, ep } = this.planApproveEndpoint(actor, envIdOrLabel, endpointId);

    // H-01: Verify authenticated DPoP identity on mesh/all routes before approving
    // (human-only routes are approved explicitly by owner without hub fetching them).
    let lastAuthVerifiedAt: string | null = ep.last_auth_verified_at;
    if (ep.purpose === 'mesh' || ep.purpose === 'all') {
      try {
        const verified = await this.verifyRouteDpopIdentity(existing, ep.url);
        lastAuthVerifiedAt = verified.verifiedAt;
      } catch (err) {
        this.audit.record({
          actor: actor.id,
          action: 'env.endpoint.approve',
          target: `${existing.id}:${ep.id}`,
          outcome: 'denied',
          detail: {
            url: ep.url,
            purpose: ep.purpose,
            reason: err instanceof CoreError ? err.code : formatShortErrorCode(err),
          },
        });
        if (err instanceof CoreError) throw err;
        throw new CoreError(
          'UPSTREAM_ERROR',
          'route_dpop_verify_failed',
          `Authenticated DPoP identity verification failed on ${ep.url} (${formatShortErrorCode(err)})`,
          502,
        );
      }
    }

    const approvedBy = actor.label ?? actor.id;
    const updatedEp = this.db.approveEnvironmentEndpoint(existing.id, ep.id, {
      approvedBy,
      lastAuthVerifiedAt,
    });
    if (!updatedEp) {
      throw new CoreError('NOT_FOUND', 'endpoint_not_found', 'Endpoint not found', 404);
    }

    this.audit.record({
      actor: actor.id,
      action: 'env.endpoint.approve',
      target: existing.id,
      outcome: 'ok',
      detail: {
        endpointId: updatedEp.id,
        url: updatedEp.url,
        purpose: updatedEp.purpose,
        approvedBy,
        lastAuthVerifiedAt: updatedEp.last_auth_verified_at,
      },
    });

    const refreshed = this.db.getEnvironmentById(existing.id) ?? existing;
    return {
      approved: true,
      endpoint: toEndpointDto(updatedEp),
      environment: this.db.toEnvironmentDto(refreshed, { includeHumanUrls: true }),
    };
  }

  private assertOwnerAuthForHumanEndpointProbe(
    actor: Actor,
    envId: string,
    endpointId?: string,
  ): void {
    if (actor.kind === 'agent-token') {
      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.probe',
        target: endpointId ? `${envId}:${endpointId}` : envId,
        outcome: 'denied',
        detail: {
          reason: 'human_endpoint_probe_forbidden',
          actorKind: actor.kind,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'human_endpoint_probe_forbidden',
        'Human-only routes can only be probed when explicitly requested by an owner passkey or local-admin actor',
        403,
      );
    }
    if (actor.kind === 'passkey' && actor.authenticated === false) {
      throw new CoreError(
        'UNAUTHORIZED',
        'webauthn_required',
        'Active WebAuthn passkey session required to probe human-only routes',
        401,
      );
    }
  }

  private async handleProbeEndpoints(
    actor: Actor,
    envIdOrLabel: string,
    body: Record<string, unknown>,
  ) {
    const existing = this.resolveEnvironment(envIdOrLabel);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
    }

    const endpointId =
      typeof body['endpointId'] === 'string' && body['endpointId'].trim()
        ? body['endpointId'].trim()
        : undefined;
    const includeHuman = body['includeHuman'] === true;

    const allEndpoints = this.db.listEnvironmentEndpoints(existing.id);
    let targets: EnvironmentEndpointRecord[];
    const skipped: Array<{
      endpointId: string;
      url: string;
      label: string | null;
      purpose: EndpointPurpose;
      reason: string;
    }> = [];

    if (endpointId) {
      const target = allEndpoints.find((ep) => ep.id === endpointId);
      if (!target) {
        throw new CoreError('NOT_FOUND', 'endpoint_not_found', 'Endpoint not found', 404);
      }
      if (target.purpose === 'human') {
        this.assertOwnerAuthForHumanEndpointProbe(actor, existing.id, target.id);
      }
      targets = [target];
    } else {
      if (includeHuman) {
        this.assertOwnerAuthForHumanEndpointProbe(actor, existing.id);
        targets = allEndpoints;
      } else {
        targets = [];
        for (const ep of allEndpoints) {
          if (ep.purpose === 'human') {
            skipped.push({
              endpointId: ep.id,
              url: ep.url,
              label: ep.label ?? null,
              purpose: ep.purpose,
              reason: 'human_only_route',
            });
          } else {
            targets.push(ep);
          }
        }
      }
    }

    // H-13 (Stage 18 P2): Single-flight and cooldown keys strictly per envId (never separate keys per endpointId)
    const isOwner = actor.kind !== 'agent-token';
    const flightKey = existing.id;
    const inFlight = this.activeProbes.get(flightKey);
    if (inFlight) {
      const coalesced = (await inFlight) as {
        envId: string;
        environmentId: string;
        results: Array<{ purpose: EndpointPurpose; [k: string]: unknown }>;
        skipped: unknown[];
        environment: SanitizedEnvironmentDto;
      };
      if (!isOwner) {
        const latestEnv = this.db.getEnvironmentById(existing.id) ?? existing;
        return {
          ...coalesced,
          results: coalesced.results.filter((r) => r.purpose !== 'human'),
          environment: this.db.toEnvironmentDto(latestEnv, {
            includeHumanUrls: false,
            isOwner: false,
          }),
        };
      }
      return coalesced;
    }

    const cooldownMs = this.config.probeCooldownMs ?? 10_000;
    const cooldownKey = existing.id;
    const lastAt = this.lastProbeAtMs.get(cooldownKey);
    const nowMs = this.nowFn();
    if (cooldownMs > 0 && lastAt !== undefined && nowMs - lastAt < cooldownMs) {
      throw new CoreError(
        'VALIDATION',
        'probe_cooldown_active',
        `Route probe cooldown active (${Math.ceil((cooldownMs - (nowMs - lastAt)) / 1000)}s remaining)`,
        429,
      );
    }

    const runProbe = async () => {
      type ProbeItemResult = {
        endpointId: string;
        url: string;
        label: string | null;
        transportClass: string;
        purpose: EndpointPurpose;
        priority: number;
        ok: boolean;
        status: EndpointProbeStatus;
        environmentIdMatch: boolean | null;
        latencyMs: number;
        probedAt: string;
        error: string | null;
      };

      const results = new Array<ProbeItemResult>(targets.length);
      const PROBE_CONCURRENCY = 4;
      let nextIdx = 0;

      const worker = async () => {
        while (nextIdx < targets.length) {
          const idx = nextIdx++;
          const ep = targets[idx];
          if (!ep) continue;

          const startedAt = this.nowFn();
          try {
            const desc = await this.t3Client.probeWellKnown(ep.url);
            const latencyMs = Math.max(0, this.nowFn() - startedAt);
            const probedAt = new Date(this.nowFn()).toISOString();

            if (desc.environmentId !== existing.environment_id) {
              this.db.updateEnvironmentEndpointProbe(existing.id, ep.id, {
                status: 'error',
                latencyMs,
                probedAt,
                error: 'environment_id_mismatch',
              });
              // H-13: NEVER trigger sticky quarantine from an agent-token probe!
              if (ep.purpose === 'control' && actor.kind !== 'agent-token') {
                this.db.quarantineEnvironmentOnMismatch(
                  existing.id,
                  'environment_id_mismatch',
                  probedAt,
                );
              }
              this.audit.record({
                actor: actor.id,
                action: 'env.endpoint.probe',
                target: `${existing.id}:${ep.id}`,
                outcome: 'denied',
                detail: {
                  url: ep.url,
                  purpose: ep.purpose,
                  reason: 'environment_id_mismatch',
                  expectedEnvironmentId: existing.environment_id,
                  observedEnvironmentId: desc.environmentId,
                  quarantined: ep.purpose === 'control' && actor.kind !== 'agent-token',
                  latencyMs,
                },
              });
              results[idx] = {
                endpointId: ep.id,
                url: ep.url,
                label: ep.label ?? null,
                transportClass: ep.transport_class,
                purpose: ep.purpose,
                priority: ep.priority,
                ok: false,
                status: 'error',
                environmentIdMatch: false,
                latencyMs,
                probedAt,
                error: 'environment_id_mismatch',
              };
              continue;
            }

            this.db.updateEnvironmentEndpointProbe(existing.id, ep.id, {
              status: 'ok',
              latencyMs,
              probedAt,
              error: null,
            });
            // R-2: Backfill tailscale_stable_id on successful primary control probe if NULL
            if (
              (ep.purpose === 'control' || ep.url === existing.primary_url) &&
              existing.transport_class === 'tailnet' &&
              !existing.tailscale_stable_id
            ) {
              try {
                const validatedPrimary = await validateEnvironmentUrl(
                  existing.primary_url,
                  this.getUrlGuardOptions(),
                );
                const whoisRes = await this.whois.lookup(validatedPrimary.pinnedAddress.address);
                if (whoisRes?.nodeStableId) {
                  this.db.updateEnvironmentTailscaleStableId(existing.id, whoisRes.nodeStableId);
                }
              } catch {
                // Best-effort backfill
              }
            }
            results[idx] = {
              endpointId: ep.id,
              url: ep.url,
              label: ep.label ?? null,
              transportClass: ep.transport_class,
              purpose: ep.purpose,
              priority: ep.priority,
              ok: true,
              status: 'ok',
              environmentIdMatch: true,
              latencyMs,
              probedAt,
              error: null,
            };
          } catch (err) {
            const latencyMs = Math.max(0, this.nowFn() - startedAt);
            const probedAt = new Date(this.nowFn()).toISOString();
            const shortErr = formatShortErrorCode(err);
            this.db.updateEnvironmentEndpointProbe(existing.id, ep.id, {
              status: 'error',
              latencyMs,
              probedAt,
              error: shortErr,
            });
            results[idx] = {
              endpointId: ep.id,
              url: ep.url,
              label: ep.label ?? null,
              transportClass: ep.transport_class,
              purpose: ep.purpose,
              priority: ep.priority,
              ok: false,
              status: 'error',
              environmentIdMatch: null,
              latencyMs,
              probedAt,
              error: shortErr,
            };
          }
        }
      };

      await Promise.all(
        Array.from({ length: Math.min(PROBE_CONCURRENCY, Math.max(1, targets.length)) }, worker),
      );

      this.lastProbeAtMs.set(cooldownKey, this.nowFn());

      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.probe',
        target: existing.id,
        outcome: 'ok',
        detail: {
          probedCount: results.length,
          okCount: results.filter((r) => r.ok).length,
          skippedCount: skipped.length,
        },
      });

      const refreshed = this.db.getEnvironmentById(existing.id) ?? existing;
      return {
        envId: refreshed.id,
        environmentId: refreshed.environment_id,
        results,
        skipped,
        environment: this.db.toEnvironmentDto(refreshed, {
          includeHumanUrls: isOwner,
          isOwner,
        }),
      };
    };

    const probePromise = runProbe().finally(() => {
      if (this.activeProbes.get(flightKey) === probePromise) {
        this.activeProbes.delete(flightKey);
      }
    });
    this.activeProbes.set(flightKey, probePromise);
    return probePromise;
  }

  private planPromoteEndpoint(actor: Actor, envIdOrLabel: string, endpointId: string) {
    // H-02: env.endpoint.promote is strictly owner-only (passkey / local-admin) for ALL transports,
    // including dryRun: true!
    if (actor.kind === 'agent-token') {
      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.promote',
        target: `${envIdOrLabel}:${endpointId}`,
        outcome: 'denied',
        detail: {
          reason: 'promote_requires_owner_auth',
          actorKind: actor.kind,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'promote_requires_owner_auth',
        'Promoting a route to primary control requires owner passkey or local-admin authentication',
        403,
      );
    }
    if (actor.kind === 'passkey' && actor.authenticated === false) {
      throw new CoreError(
        'UNAUTHORIZED',
        'webauthn_required',
        'Active WebAuthn passkey session required to promote routes',
        401,
      );
    }

    const existing = this.resolveEnvironment(envIdOrLabel);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
    }
    if (existing.status === 'quarantined' || existing.status === 'decommissioning') {
      throw new CoreError(
        'CONFLICT',
        'env_not_promotable',
        `Cannot promote route while environment "${existing.label}" is "${existing.status}"`,
        409,
      );
    }

    const ep = this.db.getEnvironmentEndpointById(endpointId);
    if (!ep || ep.env_id !== existing.id) {
      throw new CoreError('NOT_FOUND', 'endpoint_not_found', 'Endpoint not found', 404);
    }
    if (ep.purpose === 'control') {
      throw new CoreError(
        'VALIDATION',
        'already_control_endpoint',
        'Endpoint is already the primary control route',
        400,
      );
    }
    // H-03: Refuse promoting human-only routes (owners must add as mesh/all instead)
    if (ep.purpose === 'human') {
      throw new CoreError(
        'VALIDATION',
        'human_endpoint_cannot_promote',
        'Human-only routes cannot be promoted to primary control; add a mesh or all route instead',
        400,
      );
    }
    if (ep.approval_status !== 'approved') {
      throw new CoreError(
        'FORBIDDEN',
        'endpoint_not_approved',
        'Pending route must be approved before promotion',
        403,
      );
    }

    if (!isTrustTierAllowedForTransport(existing.trust_tier, ep.transport_class)) {
      throw new CoreError(
        'VALIDATION',
        'trust_tier_not_allowed_for_transport',
        `Cannot promote "${ep.transport_class}" route to primary control on "${existing.label}" with trust tier "${existing.trust_tier}" (t3-relay is capped at workstation or sandbox)`,
        400,
      );
    }

    return { existing, ep };
  }

  private async handlePromoteEndpoint(actor: Actor, envIdOrLabel: string, endpointId: string) {
    const { existing, ep } = this.planPromoteEndpoint(actor, envIdOrLabel, endpointId);

    const startedAt = this.nowFn();
    let desc;
    try {
      desc = await this.t3Client.probeWellKnown(ep.url);
    } catch (err) {
      const latencyMs = Math.max(0, this.nowFn() - startedAt);
      const probedAt = new Date(this.nowFn()).toISOString();
      const shortErr = formatShortErrorCode(err);
      this.db.updateEnvironmentEndpointProbe(existing.id, ep.id, {
        status: 'error',
        latencyMs,
        probedAt,
        error: shortErr,
      });
      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.promote',
        target: `${existing.id}:${ep.id}`,
        outcome: 'error',
        detail: {
          url: ep.url,
          reason: shortErr,
          latencyMs,
        },
      });
      throw new CoreError(
        'UPSTREAM_ERROR',
        'promote_probe_failed',
        `Target route probe failed (${shortErr}); refused to promote`,
        502,
      );
    }

    const latencyMs = Math.max(0, this.nowFn() - startedAt);
    const probedAt = new Date(this.nowFn()).toISOString();

    if (desc.environmentId !== existing.environment_id) {
      this.db.updateEnvironmentEndpointProbe(existing.id, ep.id, {
        status: 'error',
        latencyMs,
        probedAt,
        error: 'environment_id_mismatch',
      });
      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.promote',
        target: `${existing.id}:${ep.id}`,
        outcome: 'denied',
        detail: {
          url: ep.url,
          reason: 'environment_id_mismatch',
          expectedEnvironmentId: existing.environment_id,
          observedEnvironmentId: desc.environmentId,
          latencyMs,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'environment_id_mismatch',
        `Target route advertised unexpected environmentId; refused to promote`,
        403,
      );
    }

    // R-1: Re-verify live Tailscale WhoIs node binding before promoting a tailnet route!
    if (ep.transport_class === 'tailnet') {
      if (existing.transport_class === 'tailnet' && !existing.tailscale_stable_id) {
        this.audit.record({
          actor: actor.id,
          action: 'env.endpoint.promote',
          target: `${existing.id}:${ep.id}`,
          outcome: 'denied',
          detail: {
            url: ep.url,
            reason: 'route_node_mismatch',
            expectedNodeStableId: null,
            observedNodeStableId: null,
          },
        });
        throw new CoreError(
          'FORBIDDEN',
          'route_node_mismatch',
          `Cannot promote tailnet route ${ep.url} while target environment's Tailscale node identity is unknown`,
          403,
        );
      }
      if (existing.tailscale_stable_id) {
        let resolvedStableId: string | null = null;
        try {
          const validatedPromote = await validateEnvironmentUrl(ep.url, this.getUrlGuardOptions());
          const whoisRes = await this.whois.lookup(validatedPromote.pinnedAddress.address);
          resolvedStableId = whoisRes?.nodeStableId || null;
        } catch {
          resolvedStableId = null;
        }
        if (!resolvedStableId || resolvedStableId !== existing.tailscale_stable_id) {
          this.audit.record({
            actor: actor.id,
            action: 'env.endpoint.promote',
            target: `${existing.id}:${ep.id}`,
            outcome: 'denied',
            detail: {
              url: ep.url,
              reason: 'route_node_mismatch',
              expectedNodeStableId: existing.tailscale_stable_id,
              observedNodeStableId: resolvedStableId,
            },
          });
          throw new CoreError(
            'FORBIDDEN',
            'route_node_mismatch',
            `Tailnet route ${ep.url} does not match target environment's Tailscale node identity; refused to promote`,
            403,
          );
        }
      }
    }

    // H-02 / R-1: Non-forgeable control-plane nonce identity proof before DB swap
    let authVerifiedAt: string;
    try {
      const verified = await this.verifyRouteDpopIdentity(existing, ep.url);
      authVerifiedAt = verified.verifiedAt;
    } catch (err) {
      const shortErr = err instanceof CoreError ? err.code : formatShortErrorCode(err);
      this.db.updateEnvironmentEndpointProbe(existing.id, ep.id, {
        status: 'error',
        latencyMs,
        probedAt,
        error: shortErr,
      });
      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.promote',
        target: `${existing.id}:${ep.id}`,
        outcome: 'denied',
        detail: {
          url: ep.url,
          reason: shortErr,
          latencyMs,
        },
      });
      if (err instanceof CoreError) throw err;
      throw new CoreError(
        'FORBIDDEN',
        'route_dpop_identity_mismatch',
        `Target route failed authenticated DPoP identity verification (${shortErr}); refused to promote`,
        403,
      );
    }

    // H-15 & H-20: Atomic BEGIN IMMEDIATE transaction with TOCTOU re-checks inside DB
    const promoted = this.db.promoteEnvironmentEndpoint(
      existing.id,
      ep.id,
      {
        status: 'ok',
        latencyMs,
        probedAt,
        error: null,
      },
      {
        expectedUrl: ep.url,
        authVerifiedAt,
      },
    );

    this.audit.record({
      actor: actor.id,
      action: 'env.endpoint.promote',
      target: existing.id,
      outcome: 'ok',
      detail: {
        endpointId: promoted.promotedEndpoint.id,
        previousPrimaryUrl: existing.primary_url,
        primaryUrl: promoted.environment.primary_url,
        transportClass: promoted.environment.transport_class,
        latencyMs,
      },
    });

    return {
      promoted: true,
      previousPrimaryUrl: existing.primary_url,
      probeLatencyMs: latencyMs,
      endpoint: toEndpointDto(promoted.promotedEndpoint),
      environment: this.db.toEnvironmentDto(promoted.environment, { includeHumanUrls: true }),
    };
  }

  private planRemoveEndpoint(actor: Actor, envIdOrLabel: string, endpointId: string) {
    const existing = this.resolveEnvironment(envIdOrLabel);
    if (!existing) {
      throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
    }
    const ep = this.db.getEnvironmentEndpointById(endpointId);
    if (!ep || ep.env_id !== existing.id) {
      throw new CoreError('NOT_FOUND', 'endpoint_not_found', 'Endpoint not found', 404);
    }
    if (ep.purpose === 'control') {
      throw new CoreError(
        'VALIDATION',
        'cannot_remove_control_endpoint',
        'Primary control endpoint cannot be removed',
        400,
      );
    }

    this.assertOwnerAuthForNonTailnet(
      actor,
      ep.transport_class,
      'env.endpoint.remove',
      existing.id,
    );

    // Stage 18 P2: Block agent-token callers from removing owner-approved/owner-added routes (failover DoS)
    if (actor.kind === 'agent-token' && ep.approved_by !== null) {
      this.audit.record({
        actor: actor.id,
        action: 'env.endpoint.remove',
        target: `${existing.id}:${ep.id}`,
        outcome: 'denied',
        detail: {
          reason: 'owner_route_remove_forbidden',
          url: ep.url,
          approvedBy: ep.approved_by,
        },
      });
      throw new CoreError(
        'FORBIDDEN',
        'owner_route_remove_forbidden',
        'Agent tokens cannot remove owner-approved routes',
        403,
      );
    }

    return { existing, ep };
  }

  private handleRemoveEndpoint(actor: Actor, envIdOrLabel: string, endpointId: string) {
    const { existing, ep } = this.planRemoveEndpoint(actor, envIdOrLabel, endpointId);

    this.db.deleteEnvironmentEndpoint(existing.id, ep.id);

    this.audit.record({
      actor: actor.id,
      action: 'env.endpoint.remove',
      target: existing.id,
      outcome: 'ok',
      detail: {
        endpointId: ep.id,
        url: ep.url,
        transportClass: ep.transport_class,
        purpose: ep.purpose,
      },
    });

    const refreshed = this.db.getEnvironmentById(existing.id) ?? existing;
    const isOwner = actor.kind !== 'agent-token';
    return {
      deleted: true,
      endpointId: ep.id,
      environment: this.db.toEnvironmentDto(refreshed, {
        includeHumanUrls: isOwner,
        isOwner,
      }),
    };
  }
}
