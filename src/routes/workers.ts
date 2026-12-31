import crypto from 'node:crypto';
import type { AuditLogger } from '../audit.ts';
import { validateEnvironmentUrl, type DnsLookupFn } from '../auth/url-guard.ts';
import { authorizeWorkerWhoIs, type WhoIsProvider } from '../auth/whois.ts';
import type { HubConfig } from '../config.ts';
import { randomTokenBase64Url, sha256Hex, timingSafeEqualStrings } from '../crypto.ts';
import {
  toSanitizedEnvironmentDto,
  type EnvironmentLifecycle,
  type HubDatabase,
  type PeerAccessLevel,
  type WorkerInboundCoreAccess,
  type WorkerJoinTokenRecord,
  type WorkerOutboundAccess,
  type WorkerTrustTier,
} from '../db.ts';
import { isEnvironmentVersionAllowed, isValidPeerAccessLevel } from '../mesh/policy.ts';
import type { MeshReconciler } from '../mesh/reconciler.ts';
import { RedactedError } from '../redact.ts';
import { reconcileDeviceFanoutForEnv } from './onboard-scope.ts';
import type { T3Client } from '../t3/client.ts';
import { generateDpopKeyPair } from '../t3/dpop.ts';

const VALID_WORKER_TIERS = new Set<WorkerTrustTier>(['worker', 'sandbox']);
const VALID_LIFECYCLES = new Set<EnvironmentLifecycle>(['ephemeral', 'persistent']);
const VALID_OUTBOUND = new Set<WorkerOutboundAccess>(['none', 'read-only']);
const VALID_INBOUND_CORE = new Set<WorkerInboundCoreAccess>([
  'read-only',
  'approval-required',
  'auto-accept-edits',
  'auto',
  'full-access',
]);
const WORKER_LABEL_RE = /^[a-z0-9][a-z0-9-]{0,59}$/;

function normalizeWorkerShortName(cleanNodeName: string): string {
  const short = (cleanNodeName.split('.')[0] || cleanNodeName)
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return WORKER_LABEL_RE.test(short) ? short : 't3-worker';
}

const WORKER_LEAVE_HKDF_SALT = Buffer.from('t3-hub:hkdf-sha256:worker-leave:v1', 'utf8');
const WORKER_LEAVE_HKDF_INFO = Buffer.from('t3-hub:v1:worker:leave-token-hmac', 'utf8');
const WORKER_LEAVE_TOKEN_PREFIX = 't3wl_';

export type WorkerUrlResolverFn = (whoisNodeName: string) => string;

export interface WorkerRoutesDeps {
  config: HubConfig;
  db: HubDatabase;
  audit: AuditLogger;
  whois: WhoIsProvider;
  t3Client: T3Client;
  reconciler: MeshReconciler;
  dnsLookup?: DnsLookupFn;
  workerUrlResolver?: WorkerUrlResolverFn;
}

export interface SanitizedWorkerTokenDto {
  id: string;
  allowedTag: string;
  trustTier: WorkerTrustTier;
  lifecycle: EnvironmentLifecycle;
  outboundAccess: WorkerOutboundAccess;
  inboundFromCore: WorkerInboundCoreAccess;
  inboundFromWs: PeerAccessLevel;
  reapAfterMinutes: number;
  maxUses: number;
  usesCount: number;
  createdBy: string;
  expiresAt: string;
  revokedAt: string | null;
  active: boolean;
}

function toTokenDto(row: WorkerJoinTokenRecord): SanitizedWorkerTokenDto {
  const active =
    row.revoked_at === null &&
    row.uses_count < row.max_uses &&
    Date.parse(row.expires_at) > Date.now();
  return {
    id: row.id,
    allowedTag: row.allowed_tag,
    trustTier: row.trust_tier,
    lifecycle: row.lifecycle,
    outboundAccess: row.outbound_access,
    inboundFromCore: row.inbound_from_core,
    inboundFromWs: row.inbound_from_ws,
    reapAfterMinutes: row.reap_after_minutes,
    maxUses: row.max_uses,
    usesCount: row.uses_count,
    createdBy: row.created_by,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    active,
  };
}

export class WorkerRoutes {
  private readonly config: HubConfig;
  private readonly db: HubDatabase;
  private readonly audit: AuditLogger;
  private readonly whois: WhoIsProvider;
  private readonly t3Client: T3Client;
  private readonly reconciler: MeshReconciler;
  private readonly dnsLookup?: DnsLookupFn;
  private readonly workerUrlResolver?: WorkerUrlResolverFn;

  constructor(deps: WorkerRoutesDeps) {
    this.config = deps.config;
    this.db = deps.db;
    this.audit = deps.audit;
    this.whois = deps.whois;
    this.t3Client = deps.t3Client;
    this.reconciler = deps.reconciler;
    this.dnsLookup = deps.dnsLookup;
    this.workerUrlResolver = deps.workerUrlResolver;
  }

  public handleListTokens(actor?: { kind: string }) {
    const isOwner = !actor || actor.kind !== 'agent-token';
    const tokens = this.db.listWorkerJoinTokens().map(toTokenDto);
    const workers = this.db
      .listEnvironments()
      .filter((e) => e.trust_tier === 'worker' || e.lifecycle === 'ephemeral')
      .map((e) => this.db.toEnvironmentDto(e, { includeHumanUrls: isOwner, isOwner }));
    return { tokens, workers };
  }

  public validateMintTokenInput(body: Record<string, unknown>): {
    trustTier: WorkerTrustTier;
    lifecycle: EnvironmentLifecycle;
    outboundAccess: WorkerOutboundAccess;
    inboundFromCore: WorkerInboundCoreAccess;
    inboundFromWs: PeerAccessLevel;
    allowedTag: string;
    ttlMinutes: number;
    maxUses: number;
    reapAfterMinutes: number;
  } {
    // Hard security rule: worker join tokens may NEVER grant core or workstation tier!
    const rawTier = typeof body['trustTier'] === 'string' ? body['trustTier'].trim() : 'worker';
    if (!VALID_WORKER_TIERS.has(rawTier as WorkerTrustTier)) {
      throw new RedactedError(
        'invalid_worker_tier',
        'Worker join tokens only allow trustTier "worker" or "sandbox" (never core or workstation)',
        400,
      );
    }
    const trustTier = rawTier as WorkerTrustTier;

    const rawLifecycle =
      typeof body['lifecycle'] === 'string' ? body['lifecycle'].trim() : 'ephemeral';
    if (!VALID_LIFECYCLES.has(rawLifecycle as EnvironmentLifecycle)) {
      throw new RedactedError(
        'invalid_lifecycle',
        'lifecycle must be "ephemeral" or "persistent"',
        400,
      );
    }
    const lifecycle = rawLifecycle as EnvironmentLifecycle;

    const rawOutbound =
      typeof body['outboundAccess'] === 'string' ? body['outboundAccess'].trim() : 'none';
    if (!VALID_OUTBOUND.has(rawOutbound as WorkerOutboundAccess)) {
      throw new RedactedError(
        'invalid_outbound_access',
        'Worker outboundAccess must be "none" or "read-only"',
        400,
      );
    }
    const outboundAccess = rawOutbound as WorkerOutboundAccess;

    const inboundObj =
      body['inboundAccess'] && typeof body['inboundAccess'] === 'object'
        ? (body['inboundAccess'] as Record<string, unknown>)
        : null;
    const rawInboundCore =
      typeof body['inboundFromCore'] === 'string'
        ? body['inboundFromCore'].trim()
        : typeof inboundObj?.['core'] === 'string'
          ? String(inboundObj['core']).trim()
          : 'full-access';
    if (!VALID_INBOUND_CORE.has(rawInboundCore as WorkerInboundCoreAccess)) {
      throw new RedactedError('invalid_inbound_core', 'Invalid inboundFromCore access level', 400);
    }
    const inboundFromCore = rawInboundCore as WorkerInboundCoreAccess;

    const rawInboundWs =
      typeof body['inboundFromWs'] === 'string'
        ? body['inboundFromWs'].trim()
        : typeof inboundObj?.['workstation'] === 'string'
          ? String(inboundObj['workstation']).trim()
          : 'auto';
    if (!isValidPeerAccessLevel(rawInboundWs)) {
      throw new RedactedError('invalid_inbound_ws', 'Invalid inboundFromWs access level', 400);
    }
    const inboundFromWs = rawInboundWs as PeerAccessLevel;

    const allowedTag =
      typeof body['allowedTag'] === 'string' && body['allowedTag'].trim()
        ? body['allowedTag'].trim()
        : 'tag:t3-worker';
    if (!/^tag:[a-z0-9][a-z0-9-]{0,62}$/.test(allowedTag)) {
      throw new RedactedError(
        'invalid_allowed_tag',
        'allowedTag must be a valid Tailscale tag (e.g. tag:t3-worker)',
        400,
      );
    }

    const ttlMinutes =
      typeof body['ttlMinutes'] === 'number' && Number.isFinite(body['ttlMinutes'])
        ? Math.floor(body['ttlMinutes'])
        : 60;
    if (ttlMinutes < 1 || ttlMinutes > 1440) {
      throw new RedactedError('invalid_ttl', 'ttlMinutes must be between 1 and 1440', 400);
    }

    const maxUses =
      typeof body['maxUses'] === 'number' && Number.isFinite(body['maxUses'])
        ? Math.floor(body['maxUses'])
        : 1;
    if (maxUses < 1 || maxUses > 100) {
      throw new RedactedError('invalid_max_uses', 'maxUses must be between 1 and 100', 400);
    }

    const reapAfterMinutes =
      typeof body['reapAfterMinutes'] === 'number' && Number.isFinite(body['reapAfterMinutes'])
        ? Math.floor(body['reapAfterMinutes'])
        : 15;
    if (reapAfterMinutes < 0 || reapAfterMinutes > 1440) {
      throw new RedactedError(
        'invalid_reap_minutes',
        'reapAfterMinutes must be between 0 and 1440',
        400,
      );
    }

    return {
      trustTier,
      lifecycle,
      outboundAccess,
      inboundFromCore,
      inboundFromWs,
      allowedTag,
      ttlMinutes,
      maxUses,
      reapAfterMinutes,
    };
  }

  public handleMintToken(actor: string, body: Record<string, unknown>) {
    const {
      trustTier,
      lifecycle,
      outboundAccess,
      inboundFromCore,
      inboundFromWs,
      allowedTag,
      ttlMinutes,
      maxUses,
      reapAfterMinutes,
    } = this.validateMintTokenInput(body);

    const id = crypto.randomUUID();
    const rawToken = `t3w_${randomTokenBase64Url(32)}`;
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000).toISOString();

    const row = this.db.insertWorkerJoinToken({
      id,
      tokenHash,
      allowedTag,
      trustTier,
      lifecycle,
      outboundAccess,
      inboundFromCore,
      inboundFromWs,
      reapAfterMinutes,
      maxUses,
      createdBy: actor,
      expiresAt,
    });

    const dockerComposeEnv = [
      `# Save join token into a 0600 secret file readable by UID 1000 (do NOT pass as env var!):`,
      `printf '%s' '${rawToken}' > ./t3_hub_join_token.secret && chmod 0600 ./t3_hub_join_token.secret`,
      ``,
      `# .env configuration:`,
      `T3_HUB_URL=${this.config.origin}`,
      `T3_HUB_JOIN_TOKEN_SECRET_FILE=./t3_hub_join_token.secret`,
      `T3_WORKER_LIFECYCLE=${lifecycle}`,
      `TS_EXTRA_ARGS=--advertise-tags=${allowedTag}${lifecycle === 'ephemeral' ? ' --ephemeral' : ''}`,
    ].join('\n');

    this.audit.record({
      actor,
      action: 'worker.token_mint',
      target: row.id,
      outcome: 'ok',
      detail: {
        allowedTag,
        trustTier,
        lifecycle,
        inboundFromCore,
        inboundFromWs,
        outboundAccess,
        maxUses,
        reapAfterMinutes,
        expiresAt,
      },
    });

    return {
      token: rawToken,
      tokenInfo: toTokenDto(row),
      dockerComposeEnv,
    };
  }

  public handleDeleteToken(actor: string, tokenId: string) {
    const existing = this.db.getWorkerJoinTokenById(tokenId);
    if (!existing) {
      throw new RedactedError('token_not_found', 'Worker join token not found', 404);
    }
    this.db.revokeWorkerJoinToken(tokenId);
    this.audit.record({
      actor,
      action: 'worker.token_revoke',
      target: tokenId,
      outcome: 'ok',
    });
    return { revoked: true, id: tokenId };
  }

  /**
   * Lane 2 Worker Join (`POST /hub/api/v1/workers/join`):
   * - Authenticated via Tailscale WhoIs (requires token's allowed_tag, default tag:t3-worker)
   * - Derives worker URL EXCLUSIVELY from WhoIs Node.Name as `https://<Node.Name>:7443`,
   *   completely ignoring any caller-supplied `url` / `primaryUrl` (kills SSRF & spoofing!)
   * - Registers worker with mesh_enabled=1 and inbound-only edges (`core -> worker`, `ws -> worker`, `worker -> * = none`)
   * - Triggers immediate mesh reconciliation!
   */
  public async handleWorkerJoin(peerIp: string, body: Record<string, unknown>) {
    const whoisRes = await this.whois.lookup(peerIp);

    const joinToken = typeof body['joinToken'] === 'string' ? body['joinToken'].trim() : '';
    const pairingCode = typeof body['pairingCode'] === 'string' ? body['pairingCode'].trim() : '';
    const requestedLabel = typeof body['label'] === 'string' ? body['label'].trim() : '';
    const callerSuppliedUrl = 'url' in body || 'primaryUrl' in body;

    if (!joinToken || !pairingCode) {
      throw new RedactedError('invalid_payload', 'joinToken and pairingCode are required', 400);
    }

    const tokenRow = this.db.getWorkerJoinTokenByHash(sha256Hex(joinToken));
    if (!tokenRow) {
      this.audit.record({
        actor: whoisRes?.nodeName ?? peerIp,
        action: 'worker.join.denied',
        outcome: 'denied',
        detail: { reason: 'invalid_join_token', peerIp },
      });
      throw new RedactedError('invalid_join_token', 'Invalid worker join token', 401);
    }

    // Verify Tailscale WhoIs tag BEFORE revealing token exhaustion or proceeding
    const authz = authorizeWorkerWhoIs(whoisRes, tokenRow.allowed_tag);
    if (!authz.authorized || !authz.nodeName || !authz.nodeStableId) {
      this.audit.record({
        actor: whoisRes?.nodeName || whoisRes?.userLogin || peerIp,
        action: 'worker.join.denied',
        target: tokenRow.id,
        outcome: 'denied',
        detail: {
          reason: authz.reason ?? 'whois_worker_denied',
          requiredTag: tokenRow.allowed_tag,
          peerIp,
        },
      });
      throw new RedactedError(
        'worker_whois_forbidden',
        `Worker join requires Tailscale WhoIs tag ${tokenRow.allowed_tag} (${authz.reason ?? 'denied'})`,
        403,
      );
    }

    if (tokenRow.revoked_at !== null) {
      throw new RedactedError('join_token_revoked', 'Worker join token has been revoked', 401);
    }
    if (Date.parse(tokenRow.expires_at) <= Date.now()) {
      throw new RedactedError('join_token_expired', 'Worker join token has expired', 401);
    }

    // CRITICAL SSRF DEFENSE (SPEC P0-3 / D2):
    // Derive worker URL exclusively from WhoIs Node.Name; NEVER trust caller-supplied url/primaryUrl!
    const cleanNodeName = authz.nodeName.toLowerCase().replace(/\.$/, '');
    const derivedCanonicalUrl = `https://${cleanNodeName}:7443`;
    const connectUrl =
      this.config.allowLoopbackForTests && this.workerUrlResolver
        ? this.workerUrlResolver(cleanNodeName)
        : derivedCanonicalUrl;

    const validated = await validateEnvironmentUrl(connectUrl, {
      tailnetDomain: this.config.tailnetDomain,
      allowLoopbackForTests: this.config.allowLoopbackForTests,
      allowedPublicHosts: this.config.allowedPublicHosts,
      allowedLanCidrs: this.config.allowedLanCidrs,
      denyCidrs: this.config.denyCidrs,
      dnsLookup: this.dnsLookup,
    });

    // Probe /.well-known/t3/environment on the WhoIs-derived URL
    const descriptor = await this.t3Client.probeWellKnown(validated.origin);

    // P1-4: Idempotent worker join — if already enrolled AND WhoIs StableID matches,
    // return 200 with existing environment without burning the join token again!
    const existingEnv = this.db.getEnvironmentByT3Id(descriptor.environmentId);
    if (existingEnv) {
      if (
        existingEnv.tailscale_stable_id &&
        existingEnv.tailscale_stable_id === authz.nodeStableId
      ) {
        if (existingEnv.status === 'decommissioning') {
          throw new RedactedError(
            'environment_decommissioning',
            `Environment ${descriptor.environmentId} is currently decommissioning`,
            409,
          );
        }
        void this.reconciler
          .reconcileNow({
            envId: existingEnv.id,
            actor: `worker:${cleanNodeName}`,
          })
          .catch(() => {});
        return {
          alreadyEnrolled: true,
          environment: this.db.toEnvironmentDto(existingEnv, { isOwner: false }),
          derivedUrl: derivedCanonicalUrl,
          leaveToken: this.computeWorkerLeaveToken(existingEnv.id, existingEnv.dpop_thumbprint),
          reconcileQueued: true,
        };
      }
      throw new RedactedError(
        'environment_already_enrolled',
        `Environment ${descriptor.environmentId} is already enrolled`,
        409,
      );
    }

    if (tokenRow.uses_count >= tokenRow.max_uses) {
      throw new RedactedError('join_token_exhausted', 'Worker join token max uses exceeded', 401);
    }

    // P3-2: Validate worker label against ^[a-z0-9][a-z0-9-]{0,59}$, fallback to WhoIs short name
    const normalizedRequested = requestedLabel.toLowerCase();
    const normalizedDescriptor = typeof descriptor.label === 'string' ? descriptor.label.trim().toLowerCase() : '';
    let label = WORKER_LABEL_RE.test(normalizedRequested)
      ? normalizedRequested
      : WORKER_LABEL_RE.test(normalizedDescriptor)
        ? normalizedDescriptor
        : normalizeWorkerShortName(cleanNodeName);
    if (this.db.getEnvironmentByLabel(label)) {
      const base = label.slice(0, 55).replace(/-+$/, '') || 'worker';
      label = `${base}-${crypto.randomBytes(2).toString('hex')}`;
    }

    // P3-7: Atomically consume 1 token use (with expires_at > now) BEFORE pairing exchange,
    // and refund cleanly on failure so no untracked worker session is leaked on exhausted token!
    const consumed = this.db.incrementWorkerJoinTokenUse(tokenRow.id, new Date().toISOString());
    if (!consumed) {
      throw new RedactedError('join_token_exhausted', 'Worker join token max uses exceeded or expired', 401);
    }

    let record: ReturnType<HubDatabase['insertEnvironment']>;
    let exchangedAuth: { keyPair: Awaited<ReturnType<typeof generateDpopKeyPair>>; accessToken: string; dpopSessionId: string } | null = null;
    try {
      // Exchange worker's pairing code for ES256 DPoP session
      const keyPair = await generateDpopKeyPair();
      const tokenRes = await this.t3Client.exchangeBootstrap(validated.origin, {
        pairingCode,
        keyPair,
        clientLabel: 't3-hub',
      });

      const authSession = await this.t3Client.getAuthSession(validated.origin, {
        keyPair,
        accessToken: tokenRes.accessToken,
      });
      if (!authSession.authenticated) {
        throw new RedactedError(
          'bootstrap_session_unauthenticated',
          'Worker DPoP session failed /api/auth/session verification',
          502,
        );
      }

      // P3-8: Reject enrollment without a valid sessionId (protects Lockdown hub-sid guard)
      const dpopSessionId = authSession.sessionId ?? tokenRes.sessionId;
      if (!dpopSessionId) {
        throw new RedactedError(
          'missing_session_id',
          'Worker DPoP session response did not include a valid sessionId',
          502,
        );
      }
      exchangedAuth = { keyPair, accessToken: tokenRes.accessToken, dpopSessionId };

      const serverVersion =
        typeof descriptor.serverVersion === 'string' ? descriptor.serverVersion : null;
      const orchestrationProto =
        typeof descriptor.orchestrationProtocolVersion === 'number'
          ? descriptor.orchestrationProtocolVersion
          : null;
      const versionOk = isEnvironmentVersionAllowed(
        { server_version: serverVersion, orchestration_proto: orchestrationProto },
        this.config.allowedT3Versions,
      );
      const status = versionOk ? 'active' : 'observe_only';
      const meshEnabled = status === 'active';

      const hubScopes = Array.isArray(authSession.permissions)
        ? authSession.permissions
        : Array.isArray(authSession.scopes)
          ? authSession.scopes
          : [];

      const id = crypto.randomUUID();

      // H-06: Atomically insert environment, control endpoint, AND all token-baked mesh edge
      // policies inside ONE SQLite transaction so a mid-join failure can NEVER enroll a worker
      // with missing restrictive overrides (privilege expansion)!
      const tokenActorKind = tokenRow.created_by.startsWith('token:') ? 'agent-token' : 'owner';
      record = this.db.transaction(() => {
        const inserted = this.db.insertEnvironment({
          id,
          environmentId: descriptor.environmentId,
          label,
          primaryUrl: validated.origin,
          transportClass: validated.transportClass,
          tailscaleStableId: authz.nodeStableId,
          os: typeof descriptor.platform?.os === 'string' ? descriptor.platform.os : null,
          serverVersion,
          orchestrationProto,
          alwaysOn: tokenRow.lifecycle === 'persistent',
          lifecycle: tokenRow.lifecycle,
          reapAfterMinutes: tokenRow.reap_after_minutes,
          trustTier: tokenRow.trust_tier,
          meshEnabled,
          status,
          activatedByKind: tokenActorKind,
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

        // Apply token-baked inbound-only edge policies against existing hosts atomically.
        // P0-2: Strictly mark overrideSource = 'worker_token' so these rows NEVER trigger
        // Step 2 owner break-glass override and only act as min_rank() caps!
        const existingOthers = this.db.listEnvironments().filter((e) => e.id !== inserted.id);
        for (const peer of existingOthers) {
          if (peer.trust_tier === 'core') {
            this.db.upsertMeshEdgePolicy({
              sourceEnvId: peer.id,
              targetEnvId: inserted.id,
              accessOverride: tokenRow.inbound_from_core,
              approvedBy: `worker-token:${tokenRow.id}`,
              overrideSource: 'worker_token',
            });
          } else if (peer.trust_tier === 'workstation') {
            this.db.upsertMeshEdgePolicy({
              sourceEnvId: peer.id,
              targetEnvId: inserted.id,
              accessOverride: tokenRow.inbound_from_ws,
              approvedBy: `worker-token:${tokenRow.id}`,
              overrideSource: 'worker_token',
            });
          }
          // Explicitly bake outbound access policy (default 'none' -> inbound-only!)
          this.db.upsertMeshEdgePolicy({
            sourceEnvId: inserted.id,
            targetEnvId: peer.id,
            accessOverride: tokenRow.outbound_access,
            approvedBy: `worker-token:${tokenRow.id}`,
            overrideSource: 'worker_token',
          });
        }
        return inserted;
      });
    } catch (err) {
      this.db.decrementWorkerJoinTokenUse(tokenRow.id);
      // H-06: Best-effort revoke freshly minted DPoP session if DB insert failed after bootstrap
      if (exchangedAuth) {
        try {
          await this.t3Client.revokeClientSession(
            validated.origin,
            { keyPair: exchangedAuth.keyPair, accessToken: exchangedAuth.accessToken },
            exchangedAuth.dpopSessionId,
          );
        } catch {
          // Best-effort orphan session cleanup
        }
      }
      throw err;
    }

    this.audit.record({
      actor: `worker:${cleanNodeName}`,
      action: 'worker.join',
      target: record.id,
      outcome: 'ok',
      detail: {
        tokenId: tokenRow.id,
        label: record.label,
        nodeStableId: authz.nodeStableId,
        derivedUrl: derivedCanonicalUrl,
        ignoredCallerUrl: callerSuppliedUrl,
        trustTier: record.trust_tier,
        lifecycle: record.lifecycle,
        outboundAccess: tokenRow.outbound_access,
      },
    });

    // P1-4: Trigger continuous device fan-out when a persistent worker finishes joining as active.
    // Pass actor kind based on who minted the join token so agent-minted tokens gate behind PENDING_APPROVAL.
    if (record.lifecycle === 'persistent' && record.status === 'active') {
      const tokenActorKind = tokenRow.created_by.startsWith('token:') ? 'agent-token' : 'passkey';
      const fanout = reconcileDeviceFanoutForEnv(this.db, record, tokenActorKind);
      if (fanout.createdOrUpdated > 0) {
        this.audit.record({
          actor: `worker:${cleanNodeName}`,
          action: 'device.fanout.reconciled',
          target: record.id,
          outcome: 'ok',
          detail: {
            envLabel: record.label,
            activatedByActorKind: tokenActorKind,
            trigger: 'worker_persistent_join',
            createdOrUpdated: fanout.createdOrUpdated,
            pendingSyncCount: fanout.pendingSyncCount,
            pendingApprovalCount: fanout.pendingApprovalCount,
            offlineWaitCount: fanout.offlineWaitCount,
          },
        });
      }
    }

    // P1-4: Fire convergence asynchronously and return 201 immediately so worker curl never times out!
    void this.reconciler
      .reconcileNow({
        envId: record.id,
        actor: `worker:${cleanNodeName}`,
      })
      .catch(() => {});

    const refreshed = this.db.getEnvironmentById(record.id) ?? record;
    return {
      alreadyEnrolled: false,
      environment: this.db.toEnvironmentDto(refreshed, { isOwner: false }),
      derivedUrl: derivedCanonicalUrl,
      leaveToken: this.computeWorkerLeaveToken(refreshed.id, refreshed.dpop_thumbprint),
      reconcileQueued: true,
    };
  }

  public computeWorkerLeaveToken(envId: string, dpopThumbprint: string): string {
    const key = Buffer.from(
      crypto.hkdfSync(
        'sha256',
        this.config.masterKey,
        WORKER_LEAVE_HKDF_SALT,
        WORKER_LEAVE_HKDF_INFO,
        32,
      ),
    );
    try {
      const mac = crypto
        .createHmac('sha256', key)
        .update(`${envId}:${dpopThumbprint}`, 'utf8')
        .digest('base64url');
      return `${WORKER_LEAVE_TOKEN_PREFIX}${mac}`;
    } finally {
      key.fill(0);
    }
  }

  /**
   * Lane 2 Worker Leave (`POST /hub/api/v1/workers/:id/leave`):
   * - Cryptographically authenticated via per-worker HKDF-HMAC `leaveToken` (`t3wl_...`)
   *   AND defense-in-depth Tailscale WhoIs (`Node.StableID === tailscale_stable_id`).
   * - Uniform 403 on missing worker, WhoIs mismatch, or invalid leaveToken (zero existence oracle
   *   and zero WhoIs-only auth under public exposure).
   * - Immediately unlinks all inbound edges pointing to this worker on surviving hosts
   * - Removes worker row from hub inventory
   */
  public async handleWorkerLeave(peerIp: string, workerId: string, leaveToken?: string | null) {
    const whoisRes = await this.whois.lookup(peerIp);
    const env =
      this.db.getEnvironmentById(workerId) ?? this.db.getEnvironmentByT3Id(workerId);

    const candidateToken = typeof leaveToken === 'string' ? leaveToken.trim() : '';
    const whoisOk = Boolean(
      env &&
        whoisRes &&
        whoisRes.nodeStableId &&
        env.tailscale_stable_id &&
        whoisRes.nodeStableId === env.tailscale_stable_id,
    );
    const expectedToken = env
      ? this.computeWorkerLeaveToken(env.id, env.dpop_thumbprint)
      : `${WORKER_LEAVE_TOKEN_PREFIX}${'0'.repeat(43)}`;
    const tokenOk =
      Boolean(env) &&
      candidateToken.length > 0 &&
      timingSafeEqualStrings(candidateToken, expectedToken);

    if (!env || !whoisRes || !whoisOk || !tokenOk) {
      this.audit.record({
        actor: whoisRes?.nodeName || peerIp,
        action: 'worker.leave.denied',
        target: env?.id ?? workerId,
        outcome: 'denied',
        detail: {
          reason: !env ? 'worker_not_found' : !tokenOk ? 'invalid_leave_token' : 'stable_id_mismatch',
          peerIp,
        },
      });
      throw new RedactedError(
        'worker_leave_forbidden',
        'Worker leave denied',
        403,
      );
    }

    const unlinkRes = await this.reconciler.unlinkInboundAndRemoveEnvironment(
      env,
      `worker:${whoisRes.nodeName || whoisRes.nodeStableId}`,
      'worker.leave',
    );

    return {
      left: true,
      removed: true,
      id: env.id,
      unlinkedPeers: unlinkRes.unlinkedPeers,
      queuedPeers: unlinkRes.queuedPeers,
    };
  }
}
