import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { isPublicUnicastIp, validateEnvironmentUrl, type DnsLookupFn } from '../src/auth/url-guard.ts';
import { WebAuthnService } from '../src/auth/webauthn.ts';
import { runCli } from '../src/cli.ts';
import {
  HubApiClient,
  HubClientError,
  resolveClientTransport,
} from '../src/client.ts';
import { loadConfig } from '../src/config.ts';
import { HubCore } from '../src/core/hub-core.ts';
import { CURRENT_SCHEMA_VERSION, HubDatabase } from '../src/db.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import {
  classifyEndpointHealth,
  selectControlEndpoint,
  selectPeerEndpoints,
} from '../src/mesh/policy.ts';
import { isOAuthReauthError } from '../src/mesh/reconciler.ts';
import { CoreError, type Actor } from '../src/ops/types.ts';
import { RedactedError } from '../src/redact.ts';
import { HubServer } from '../src/server.ts';
import {
  T3Client,
  type AuthAccessSnapshot,
  type CreatePairingTokenInput,
  type DpopAuthContext,
  type ExecutionEnvironmentDescriptor,
  type PairingTokenResult,
  type PeerLinkSummary,
  type T3RpcSession,
  type TokenExchangeResult,
} from '../src/t3/client.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import { makeMockWhoIs, makeTempDir, makeTestConfig } from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OWNER_ACTOR: Actor = { kind: 'passkey', id: 'owner@example.com', authenticated: true, isElevated: true };

interface SimHost {
  url: string;
  environmentId: string;
  label: string;
  serverVersion: string;
  probeError: Error | null;
  probeDelayMs: number;
  probedUrls: string[];
  dpopSessionId: string;
  peerLinks: PeerLinkSummary[];
  clientSessions: Array<Record<string, unknown>>;
  pairingLinks: Array<Record<string, unknown>>;
  revokedPairingIds: string[];
  revokedSessionIds: string[];
  linkPeerCalls: Array<Record<string, unknown>>;
  renewCalls: number;
  rpcUrlsUsed: string[];
  onProbe?: (url: string) => Promise<void> | void;
  onRenew?: (url: string) => Promise<TokenExchangeResult>;
}

class Wave2SimClient extends T3Client {
  public readonly hostsByUrl = new Map<string, SimHost>();
  public readonly routeOverrideError = new Map<string, Error | null>();
  public readonly probedUrls: string[] = [];

  constructor() {
    super({ tailnetDomain: 'example.ts.net', allowLoopbackForTests: true });
  }

  public addHost(opts: {
    url: string;
    environmentId: string;
    label: string;
    dpopSessionId?: string;
    serverVersion?: string;
  }): SimHost {
    const dpopSessionId = opts.dpopSessionId ?? `hub-sid-${opts.label}`;
    const host: SimHost = {
      url: opts.url,
      environmentId: opts.environmentId,
      label: opts.label,
      serverVersion: opts.serverVersion ?? '0.1.17',
      probeError: null,
      probeDelayMs: 0,
      probedUrls: [],
      dpopSessionId,
      peerLinks: [],
      clientSessions: [{ sessionId: dpopSessionId, subject: 'hub-control', current: true }],
      pairingLinks: [],
      revokedPairingIds: [],
      revokedSessionIds: [],
      linkPeerCalls: [],
      renewCalls: 0,
      rpcUrlsUsed: [],
    };
    this.hostsByUrl.set(opts.url, host);
    return host;
  }

  public bindAlternateRoute(url: string, host: SimHost): void {
    this.hostsByUrl.set(url, host);
  }

  public override async probeWellKnown(baseUrl: string): Promise<ExecutionEnvironmentDescriptor> {
    this.probedUrls.push(baseUrl);
    const host = this.hostsByUrl.get(baseUrl);
    if (!host) throw new RedactedError('probe_failed', `Unknown host ${baseUrl}`, 502, 502);
    host.probedUrls.push(baseUrl);
    if (host.onProbe) await host.onProbe(baseUrl);
    if (host.probeDelayMs > 0) {
      await new Promise((r) => setTimeout(r, host.probeDelayMs));
    }
    const routeErr = this.routeOverrideError.get(baseUrl);
    if (routeErr) throw routeErr;
    if (host.probeError) throw host.probeError;
    return {
      environmentId: host.environmentId,
      label: host.label,
      platform: { os: 'linux', arch: 'x64' },
      serverVersion: host.serverVersion,
      orchestrationProtocolVersion: 2,
      alwaysOn: true,
    };
  }

  public override async renewAccessToken(
    baseUrl: string,
    _auth: DpopAuthContext,
  ): Promise<TokenExchangeResult> {
    const host = this.hostsByUrl.get(baseUrl);
    if (!host) throw new RedactedError('renewal_failed', 'Unknown host', 502, 502);
    host.renewCalls += 1;
    if (host.onRenew) return host.onRenew(baseUrl);
    return {
      accessToken: `renewed-tok-${host.label}-${host.renewCalls}`,
      tokenType: 'DPoP',
      expiresIn: 3600,
      sessionId: host.dpopSessionId,
      claims: { sid: host.dpopSessionId },
      tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
      renewalWindowExpiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
    };
  }

  public override async getAuthAccessSnapshot(
    baseUrl: string,
    _auth: DpopAuthContext,
  ): Promise<AuthAccessSnapshot> {
    const host = this.hostsByUrl.get(baseUrl);
    if (!host) throw new RedactedError('ws_upgrade_failed', 'Unknown host', 502, 502);
    const routeErr = this.routeOverrideError.get(baseUrl);
    if (routeErr) throw routeErr;
    host.rpcUrlsUsed.push(baseUrl);
    return {
      pairingLinks: [...host.pairingLinks],
      clientSessions: [...host.clientSessions],
      connectDevices: [],
    };
  }

  public override async createPairingToken(
    baseUrl: string,
    _auth: DpopAuthContext,
    body: CreatePairingTokenInput,
  ): Promise<PairingTokenResult> {
    const host = this.hostsByUrl.get(baseUrl);
    if (!host) throw new RedactedError('pairing_create_failed', 'Unknown host', 502, 502);
    const routeErr = this.routeOverrideError.get(baseUrl);
    if (routeErr) throw routeErr;
    host.rpcUrlsUsed.push(baseUrl);
    const id = `pl-${crypto.randomBytes(4).toString('hex')}`;
    const cred = `cred-${crypto.randomBytes(6).toString('hex')}`;
    host.pairingLinks.push({ id, label: body.label ?? 'link' });
    return {
      id,
      credential: cred,
      label: body.label,
      expiresAt: new Date(Date.now() + 120_000).toISOString(),
      purpose: body.purpose,
      access: body.access,
    };
  }

  public override async revokePairingLink(
    baseUrl: string,
    _auth: DpopAuthContext,
    id: string,
  ): Promise<{ revoked: boolean }> {
    const host = this.hostsByUrl.get(baseUrl);
    if (!host) throw new RedactedError('pairing_revoke_failed', 'Unknown host', 502, 502);
    const routeErr = this.routeOverrideError.get(baseUrl);
    if (routeErr) throw routeErr;
    host.rpcUrlsUsed.push(baseUrl);
    host.revokedPairingIds.push(id);
    host.pairingLinks = host.pairingLinks.filter((p) => p['id'] !== id);
    return { revoked: true };
  }

  public override async revokeClientSession(
    baseUrl: string,
    _auth: DpopAuthContext,
    sessionId: string,
  ): Promise<{ revoked: boolean }> {
    const host = this.hostsByUrl.get(baseUrl);
    if (!host) throw new RedactedError('client_revoke_failed', 'Unknown host', 502, 502);
    const routeErr = this.routeOverrideError.get(baseUrl);
    if (routeErr) throw routeErr;
    host.rpcUrlsUsed.push(baseUrl);
    host.revokedSessionIds.push(sessionId);
    host.clientSessions = host.clientSessions.filter((s) => s['sessionId'] !== sessionId);
    return { revoked: true };
  }

  public override async openRpcSession(
    baseUrl: string,
    _auth: DpopAuthContext,
  ): Promise<T3RpcSession> {
    const host = this.hostsByUrl.get(baseUrl);
    if (!host) throw new RedactedError('ws_upgrade_failed', 'Unknown host', 502, 502);
    const routeErr = this.routeOverrideError.get(baseUrl);
    if (routeErr) throw routeErr;
    host.rpcUrlsUsed.push(baseUrl);
    const client = this;
    return {
      transportMode: 'direct-dpop',
      serverProbe: async () => ({ serverTime: new Date().toISOString() }),
      getSettings: async () => ({ linkedEnvironmentsEnabled: true }),
      updateSettings: async () => ({ ok: true }),
      listPeerLinks: async () => ({ links: [...host.peerLinks] }),
      linkPeer: async (params: {
        url: string;
        alternateUrls?: string[];
        pairingCode: string;
        access: string;
        expectedEnvironmentId?: string;
      }) => {
        host.linkPeerCalls.push(params as Record<string, unknown>);
        const target = client.hostsByUrl.get(params.url);
        const sid = `mcp-${crypto.randomBytes(4).toString('hex')}`;
        if (target) {
          target.clientSessions.push({
            sessionId: sid,
            subject: 'mcp-client',
            client: { label: `Link · ${host.label}`, deviceType: 'bot' },
          });
        }
        const urls = [params.url, ...(params.alternateUrls ?? [])];
        const summary: PeerLinkSummary = {
          environmentId: params.expectedEnvironmentId ?? target?.environmentId ?? 'unknown',
          label: target?.label ?? 'target',
          urls,
          access: params.access,
          linkedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
        };
        host.peerLinks = [
          ...host.peerLinks.filter((l) => l.environmentId !== summary.environmentId),
          summary,
        ];
        return { urls, expiresAt: summary.expiresAt };
      },
      unlinkPeer: async (envId: string) => {
        const before = host.peerLinks.length;
        host.peerLinks = host.peerLinks.filter((l) => l.environmentId !== envId);
        return { removed: host.peerLinks.length < before, endedThere: false };
      },
      getAuthAccessSnapshot: async () => ({
        pairingLinks: [...host.pairingLinks],
        clientSessions: [...host.clientSessions],
        connectDevices: [],
      }),
      close: () => {},
    } as unknown as T3RpcSession;
  }
}

async function seedEnv(
  core: HubCore,
  host: SimHost,
  opts: {
    id: string;
    trustTier?: 'core' | 'workstation' | 'worker' | 'sandbox';
    lifecycle?: 'persistent' | 'ephemeral';
    transportClass?: 'tailnet' | 't3-relay' | 'public-https' | 'lan-https' | 'loopback-test';
    egressZones?: Array<'tailnet' | 'internet' | 'lan'>;
    status?: 'active' | 'quarantined' | 'observe_only' | 'needs_reauth';
    meshEnabled?: boolean;
    tokenExpiresAt?: string;
    reapAfterMinutes?: number | null;
    online?: boolean;
  },
) {
  const kp = await generateDpopKeyPair();
  return core.db.insertEnvironment({
    id: opts.id,
    environmentId: host.environmentId,
    label: host.label,
    primaryUrl: host.url,
    transportClass: opts.transportClass ?? 'tailnet',
    egressZones: opts.egressZones ?? ['tailnet', 'internet'],
    serverVersion: host.serverVersion,
    orchestrationProto: 2,
    alwaysOn: true,
    lifecycle: opts.lifecycle ?? 'persistent',
    reapAfterMinutes: opts.reapAfterMinutes ?? null,
    trustTier: opts.trustTier ?? 'workstation',
    meshEnabled: opts.meshEnabled ?? true,
    status: opts.status ?? 'active',
    dpopThumbprint: kp.jkt,
    dpopSessionId: host.dpopSessionId,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: `tok-${host.label}`,
    dpopTokenExpiresAt: opts.tokenExpiresAt ?? new Date(Date.now() + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
    online: opts.online ?? true,
  });
}

describe('Stage 17B Wave 2 Durability, Multi-Route Failover & Supply-Chain Hardening', () => {
  it('H-07 + H-39: stopping flag aborts cycles, skips pendingRerun, survives restart for durable pairing-link auto-revoke, and src/index.ts enforces bounded shutdown & error hygiene', async () => {
    const tmpDir = makeTempDir('t3-hub-w2-h07-');
    let nowMs = Date.parse('2026-12-25T12:00:00.000Z');
    const fleet = new Wave2SimClient();
    const hostA = fleet.addHost({
      url: 'https://host-a.example.ts.net',
      environmentId: 't3-a',
      label: 'host-a',
    });

    let releaseProbe!: () => void;
    let probeCount = 0;
    const firstProbeEntered = new Promise<void>((resolve) => {
      hostA.onProbe = async () => {
        probeCount += 1;
        if (probeCount === 1) {
          resolve();
          await new Promise<void>((r) => {
            releaseProbe = r;
          });
        }
      };
    });

    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const core = new HubCore({ config, t3Client: fleet, nowFn: () => nowMs });
    try {
      const envA = await seedEnv(core, hostA, { id: 'env-a' });

      // Start reconciler, trigger active cycle, queue a pendingRerun, then call stop() -> pendingRerun MUST be skipped!
      core.reconciler.start();
      const c1 = core.reconciler.reconcileNow({ actor: 'cycle-1' });
      await firstProbeEntered;
      const queued = core.reconciler.reconcileNow({ envId: envA.id, forceRelink: true, actor: 'queued' });

      const stopPromise = core.reconciler.stop();
      releaseProbe();
      await c1;
      await stopPromise;
      await assert.rejects(
        () => queued,
        (err: unknown) => err instanceof RedactedError && err.code === 'reconciler_stopping',
      );
      assert.equal(probeCount, 1, 'pendingRerun MUST NOT run after stop()');

      // H-39: Durable pairing-link auto-revoke persists as pending_revocations with not_before and survives restart!
      hostA.onProbe = undefined;
      const mint = await core.execute<{
        links: Array<{ pairingLinkId: string; autoRevokeAt: string }>;
      }>('onboard.mint', OWNER_ACTOR, {
        deviceName: 'PhoneH39',
        scopeProfile: 'operate',
        environmentIds: [envA.id],
      });
      assert.equal(mint.links.length, 1);
      const mintedLinkId = mint.links[0]!.pairingLinkId;
      const openRevokes = core.db
        .listPendingActions(true, envA.id)
        .filter((a) => a.action_type === 'revoke_pairing_link');
      assert.equal(openRevokes.length, 1, 'Mint must persist durable revoke_pairing_link pending action');
      assert.ok(openRevokes[0]!.not_before, 'revoke_pairing_link must set not_before');

      // Simulate hub shutdown/restart BEFORE timer fires (clears in-memory timers cleanly without throwing)
      await core.close();

      // Reopen a fresh HubCore on the exact same DB
      const core2 = new HubCore({ config, t3Client: fleet, nowFn: () => nowMs });
      try {
        // Before not_before: reconciler MUST NOT revoke yet
        await core2.reconciler.reconcileNow({ actor: 'before-not-before' });
        assert.equal(
          hostA.revokedPairingIds.includes(mintedLinkId),
          false,
          'Must NOT drain revoke_pairing_link before not_before',
        );

        // Advance clock past not_before (2m + 5s) while host is OFFLINE -> stays queued
        nowMs = Date.parse(openRevokes[0]!.not_before!) + 5_000;
        hostA.probeError = new RedactedError('probe_failed', 'offline', 502, 502);
        await core2.reconciler.reconcileNow({ actor: 'offline-after-not-before' });
        assert.equal(hostA.revokedPairingIds.includes(mintedLinkId), false);
        assert.equal(core2.db.listPendingActions(true, envA.id).length, 1);

        // Host comes back online -> reconciler drains durable revoke_pairing_link!
        hostA.probeError = null;
        const drainRes = await core2.reconciler.reconcileNow({ actor: 'online-drain-h39' });
        assert.equal(drainRes.drainedPendingActions, 1);
        assert.ok(
          hostA.revokedPairingIds.includes(mintedLinkId),
          'Durable revoke_pairing_link must drain after restart and host recovery',
        );
        assert.equal(core2.db.listPendingActions(true, envA.id).length, 0);
      } finally {
        await core2.close();
      }

      // Verify src/index.ts implements bounded 10s parallel shutdown, second-signal force exit, and sanitized process error handlers
      const indexSrc = fs.readFileSync(path.join(REPO_ROOT, 'src', 'index.ts'), 'utf8');
      assert.ok(indexSrc.includes("process.on('unhandledRejection'"));
      assert.ok(indexSrc.includes("process.on('uncaughtException'"));
      assert.ok(indexSrc.includes('sanitizeErrorMessage(err)'));
      assert.ok(indexSrc.includes('Promise.allSettled([server.close(), daemon.stop()])'));
      assert.ok(indexSrc.includes('server.closeAllConnections()'));
      assert.ok(indexSrc.includes('forcing immediate exit'));
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-08: probes all approved non-human routes, enforces TTL & 3-failure hysteresis, fails over control RPCs without rewriting primary_url, and spares workers with a healthy secondary route', async () => {
    const tmpDir = makeTempDir('t3-hub-w2-h08-');
    let nowMs = Date.parse('2026-12-25T14:00:00.000Z');
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h.endsWith('.example.ts.net')) return [{ address: '100.88.20.10', family: 4 }];
      if (h.endsWith('.example.dev')) return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };
    const config = makeTestConfig(tmpDir, {
      allowedPublicHosts: ['alt-a.example.dev', 'alt-w.example.dev'],
      probeStaleTtlMs: 600_000, // 10m
    });
    const fleet = new Wave2SimClient();
    const hostA = fleet.addHost({
      url: 'https://host-a.example.ts.net',
      environmentId: 't3-a',
      label: 'host-a',
    });
    const hostB = fleet.addHost({
      url: 'https://host-b.example.ts.net',
      environmentId: 't3-b',
      label: 'host-b',
    });
    const worker = fleet.addHost({
      url: 'https://worker-1.example.ts.net',
      environmentId: 't3-w1',
      label: 'worker-1',
    });

    fleet.bindAlternateRoute('https://alt-a.example.dev', hostA);
    fleet.bindAlternateRoute('https://alt-w.example.dev', worker);

    const core = new HubCore({ config, t3Client: fleet, dnsLookup, nowFn: () => nowMs });
    try {
      const envA = await seedEnv(core, hostA, { id: 'env-a', trustTier: 'workstation' });
      const envB = await seedEnv(core, hostB, { id: 'env-b', trustTier: 'workstation' });
      const envW = await seedEnv(core, worker, {
        id: 'env-w1',
        trustTier: 'worker',
        lifecycle: 'ephemeral',
        reapAfterMinutes: 5,
      });

      const altA = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envA.id,
          url: 'https://alt-a.example.dev',
          purpose: 'all',
          priority: 25,
        })
      ).endpoint;
      const altW = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envW.id,
          url: 'https://alt-w.example.dev',
          purpose: 'mesh',
          priority: 25,
        })
      ).endpoint;

      // Cycle 1: probes BOTH primary and alt routes, and links edges
      await core.reconciler.reconcileNow({ actor: 'h08-cycle-1' });
      assert.ok(fleet.probedUrls.includes('https://host-a.example.ts.net'));
      assert.ok(fleet.probedUrls.includes('https://alt-a.example.dev'));
      assert.ok(fleet.probedUrls.includes('https://alt-w.example.dev'));

      // Verify hysteresis: 1 and 2 failures on alt-a do NOT demote; 3rd failure demotes; 1 ok recovers!
      const ctrlA = core.db.listEnvironmentEndpoints(envA.id).find((e) => e.purpose === 'control')!;
      core.db.updateEnvironmentEndpointProbe(envA.id, ctrlA.id, {
        status: 'error',
        latencyMs: 5,
        probedAt: new Date(nowMs).toISOString(),
        error: 'timeout',
      });
      let epsA = core.db.listEnvironmentEndpoints(envA.id);
      let ctrlNow = epsA.find((e) => e.id === ctrlA.id)!;
      assert.equal(ctrlNow.consecutive_failures, 1);
      assert.equal(classifyEndpointHealth(ctrlNow, { nowMs }), 'unknown');
      assert.equal(
        selectPeerEndpoints(['tailnet', 'internet'], epsA, 'workstation', { nowMs }).primary?.id,
        ctrlA.id,
        '1 transient failure must NOT demote route (hysteresis)',
      );

      core.db.updateEnvironmentEndpointProbe(envA.id, ctrlA.id, {
        status: 'error',
        latencyMs: 5,
        probedAt: new Date(nowMs).toISOString(),
        error: 'timeout',
      });
      epsA = core.db.listEnvironmentEndpoints(envA.id);
      ctrlNow = epsA.find((e) => e.id === ctrlA.id)!;
      assert.equal(ctrlNow.consecutive_failures, 2);
      assert.equal(
        selectPeerEndpoints(['tailnet', 'internet'], epsA, 'workstation', { nowMs }).primary?.id,
        ctrlA.id,
        '2 transient failures must NOT demote route (hysteresis)',
      );

      core.db.updateEnvironmentEndpointProbe(envA.id, ctrlA.id, {
        status: 'error',
        latencyMs: 5,
        probedAt: new Date(nowMs).toISOString(),
        error: 'timeout',
      });
      epsA = core.db.listEnvironmentEndpoints(envA.id);
      ctrlNow = epsA.find((e) => e.id === ctrlA.id)!;
      assert.equal(ctrlNow.consecutive_failures, 3);
      assert.equal(classifyEndpointHealth(ctrlNow, { nowMs }), 'unhealthy');
      assert.equal(
        selectPeerEndpoints(['tailnet', 'internet'], epsA, 'workstation', { nowMs }).primary?.id,
        altA.id,
        '3 consecutive failures MUST demote route below healthy alternate',
      );

      // TTL expiry (> 10 min): stale unhealthy probe reverts to 'unknown' (not permanently sticky!)
      assert.equal(
        classifyEndpointHealth(ctrlNow, { nowMs: nowMs + 601_000, probeStaleTtlMs: 600_000 }),
        'unknown',
        'Probe older than probeStaleTtlMs must be treated as unknown',
      );

      // 1 clean probe immediately recovers consecutive_failures = 0
      core.db.updateEnvironmentEndpointProbe(envA.id, ctrlA.id, {
        status: 'ok',
        latencyMs: 3,
        probedAt: new Date(nowMs).toISOString(),
        error: null,
      });
      const recovered = core.db.getEnvironmentEndpointById(ctrlA.id)!;
      assert.equal(recovered.consecutive_failures, 0);
      assert.equal(classifyEndpointHealth(recovered, { nowMs }), 'healthy');

      // Control-route failover: primary_url of hostA AND worker go DOWN, alternates stay UP!
      fleet.routeOverrideError.set(
        'https://host-a.example.ts.net',
        new RedactedError('probe_failed', 'primary down', 502, 502),
      );
      fleet.routeOverrideError.set(
        'https://worker-1.example.ts.net',
        new RedactedError('probe_failed', 'worker primary down', 502, 502),
      );
      hostA.rpcUrlsUsed.length = 0;

      // Advance time by 20 minutes (> reapAfterMinutes = 5) and run reconcile
      nowMs += 20 * 60_000;
      const failCycle = await core.reconciler.reconcileNow({ actor: 'h08-control-failover' });

      // hostA MUST stay online, primary_url MUST NOT be rewritten, and hub→T3 RPCs fall back to alt-a!
      const freshA = core.db.getEnvironmentById(envA.id)!;
      assert.equal(freshA.online, 1, 'Host with healthy verified alternate MUST stay online');
      assert.equal(
        freshA.primary_url,
        'https://host-a.example.ts.net',
        'primary_url MUST NOT be rewritten during control-route failover',
      );
      assert.ok(
        hostA.rpcUrlsUsed.includes('https://alt-a.example.dev'),
        'Hub->T3 RPC calls must fall back to healthiest verified alternate route',
      );
      assert.equal(
        selectControlEndpoint(freshA, core.db.listEnvironmentEndpoints(envA.id), { nowMs })?.url,
        'https://alt-a.example.dev',
      );

      // Ephemeral worker MUST NOT be reaped while its secondary route is healthy!
      assert.equal(
        failCycle.reapedWorkers.includes(envW.id),
        false,
        'Ephemeral worker with healthy secondary route must NEVER be reaped',
      );
      assert.ok(core.db.getEnvironmentById(envW.id), 'Worker row must remain intact');

      // Now bring BOTH worker routes down -> worker goes offline, then after >5m gets reaped!
      fleet.routeOverrideError.set(
        'https://alt-w.example.dev',
        new RedactedError('probe_failed', 'worker alt down', 502, 502),
      );
      await core.reconciler.reconcileNow({ actor: 'h08-worker-all-down-1' });
      assert.equal(core.db.getEnvironmentById(envW.id)?.online, 0);

      nowMs += 6 * 60_000;
      const reapCycle = await core.reconciler.reconcileNow({ actor: 'h08-worker-all-down-reap' });
      assert.ok(
        reapCycle.reapedWorkers.includes(envW.id),
        'Ephemeral worker must be reaped once ALL approved routes are down past reap_after_minutes',
      );
      // Avoid unused warning on envB
      assert.ok(core.db.getEnvironmentById(envB.id));
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-36 + H-37 + H-42: PRAGMA synchronous=FULL, user_version tracked, partial open index exists, retention sweep prunes aged rows, and legacy schema migrates cleanly', async () => {
    const tmpDir = makeTempDir('t3-hub-w2-db-');
    const dbPath = path.join(tmpDir, 'hub.db');
    const masterKey = crypto.randomBytes(32);

    // 1. Seed a legacy pre-Wave-2 DB (no not_before, no consecutive_failures, old action_type CHECK)
    const rawLegacy = new DatabaseSync(dbPath);
    rawLegacy.exec(`
      CREATE TABLE environments (
        id TEXT PRIMARY KEY,
        environment_id TEXT UNIQUE NOT NULL,
        label TEXT UNIQUE NOT NULL,
        primary_url TEXT NOT NULL,
        alternate_urls_json TEXT NOT NULL DEFAULT '[]',
        lifecycle TEXT NOT NULL DEFAULT 'persistent',
        trust_tier TEXT NOT NULL DEFAULT 'workstation',
        mesh_enabled INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'active',
        capabilities_json TEXT NOT NULL DEFAULT '{}',
        hub_scopes_json TEXT NOT NULL DEFAULT '[]',
        dpop_thumbprint TEXT NOT NULL,
        dpop_private_jwk_enc BLOB NOT NULL,
        dpop_access_token_enc BLOB NOT NULL,
        dpop_token_expires_at TEXT NOT NULL,
        dpop_window_expires_at TEXT NOT NULL,
        online INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE pending_revocations (
        id TEXT PRIMARY KEY,
        env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        action_type TEXT NOT NULL CHECK (action_type IN ('revoke_session','unlink_peer','revoke_peer_session','revoke_all_non_protected')),
        payload_json TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        completed_at TEXT,
        last_error TEXT
      );
      INSERT INTO environments (
        id, environment_id, label, primary_url, dpop_thumbprint,
        dpop_private_jwk_enc, dpop_access_token_enc, dpop_token_expires_at, dpop_window_expires_at,
        created_at, updated_at
      ) VALUES (
        'legacy-env-1', 't3-leg-1', 'legacy-host', 'https://leg.example.ts.net', 'jkt1',
        X'00', X'00', '2026-12-26T00:00:00.000Z', '2027-01-25T00:00:00.000Z',
        '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
      );
      INSERT INTO pending_revocations (id, env_id, action_type, payload_json, created_by, created_at)
      VALUES ('legacy-pr-1', 'legacy-env-1', 'revoke_session', '{"sessionId":"s1"}', 'owner', '2026-01-01T00:00:00.000Z');
    `);
    rawLegacy.close();

    // 2. Open with HubDatabase -> idempotent migration upgrades schema, preserves rows, sets FULL & user_version!
    const db = new HubDatabase(dbPath, masterKey);
    try {
      const syncRow = db.db.prepare('PRAGMA synchronous').get() as unknown as { synchronous: number };
      assert.equal(syncRow.synchronous, 2, 'PRAGMA synchronous MUST be FULL (2)');

      assert.equal(
        db.getSchemaVersion(),
        CURRENT_SCHEMA_VERSION,
        'PRAGMA user_version must match CURRENT_SCHEMA_VERSION',
      );

      // Partial index on open pending_revocations
      const idxRow = db.db
        .prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_pending_revocations_open'")
        .get() as unknown as { sql?: string } | undefined;
      assert.ok(idxRow?.sql?.includes('WHERE completed_at IS NULL'), 'Partial open index must exist');

      // Legacy rows preserved AND new revoke_pairing_link + not_before + consecutive_failures work!
      assert.equal(db.listPendingActions(true, 'legacy-env-1').length, 1);
      const newAct = db.enqueuePendingAction({
        envId: 'legacy-env-1',
        actionType: 'revoke_pairing_link',
        payload: { pairingLinkId: 'pl-1' },
        createdBy: 'test',
        notBefore: '2026-12-26T00:00:00.000Z',
      });
      assert.equal(newAct.not_before, '2026-12-26T00:00:00.000Z');

      const eps = db.listEnvironmentEndpoints('legacy-env-1');
      assert.equal(eps.length, 1);
      assert.equal(eps[0]!.consecutive_failures, 0);

      // H-37: Retention sweep prunes >90d audit, >30d completed pending_revocations, and expired WebAuthn sessions
      const nowIso = '2026-12-25T12:00:00.000Z';
      db.appendAuditLog({
        ts: '2026-06-01T00:00:00.000Z', // > 90d old
        actor: 'old',
        action: 'old.event',
        outcome: 'ok',
        detailJson: '{}',
      });
      db.appendAuditLog({
        ts: '2026-12-20T00:00:00.000Z', // recent
        actor: 'new',
        action: 'new.event',
        outcome: 'ok',
        detailJson: '{}',
      });
      db.db
        .prepare(`
          INSERT INTO pending_revocations (id, env_id, action_type, payload_json, created_by, created_at, completed_at)
          VALUES ('old-done', 'legacy-env-1', 'revoke_session', '{}', 'owner', '2026-10-01T00:00:00.000Z', '2026-10-02T00:00:00.000Z')
        `)
        .run();
      db.db
        .prepare(`
          INSERT INTO pending_revocations (id, env_id, action_type, payload_json, created_by, created_at, completed_at)
          VALUES ('recent-done', 'legacy-env-1', 'revoke_session', '{}', 'owner', '2026-12-20T00:00:00.000Z', '2026-12-21T00:00:00.000Z')
        `)
        .run();

      db.insertWebAuthnCredential({
        id: 'cred-1',
        ownerLogin: 'owner@example.com',
        label: 'key',
        publicKeyCose: new Uint8Array([1, 2, 3]),
        counter: 0,
        transports: [],
      });
      db.insertWebAuthnSession({
        id: 'sess-expired',
        tokenHash: 'hash-exp',
        ownerLogin: 'owner@example.com',
        credentialId: 'cred-1',
        expiresAt: '2026-12-24T00:00:00.000Z',
      });
      db.insertWebAuthnSession({
        id: 'sess-live',
        tokenHash: 'hash-live',
        ownerLogin: 'owner@example.com',
        credentialId: 'cred-1',
        expiresAt: '2026-12-25T12:10:00.000Z',
      });

      const swept = db.runRetentionSweep({ nowIso });
      assert.equal(swept.prunedAuditLogs, 1);
      assert.equal(swept.prunedCompletedPendingActions, 1);
      assert.equal(swept.prunedWebAuthnSessions, 1);
      assert.equal(db.listAuditLog({ limit: 50 }).length, 1);
      assert.equal(db.listAuditLog({ limit: 50 })[0]!.action, 'new.event');
      assert.equal(db.listPendingActions(false, 'legacy-env-1').some((p) => p.id === 'old-done'), false);
      assert.equal(db.listPendingActions(false, 'legacy-env-1').some((p) => p.id === 'recent-done'), true);
      assert.ok(db.getActiveWebAuthnSessionByHash('hash-live', nowIso));
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-32 + H-40 + H-41: single-flight renewal coalesces concurrent callers, DPoP nonce retry & claims.rnw work, narrow OAuth reauth excludes generic 400, and reconcile storm spacing + scoped Step 0 hold', async () => {
    const tmpDir = makeTempDir('t3-hub-w2-h32-');
    const fleet = new Wave2SimClient();
    const hostA = fleet.addHost({
      url: 'https://host-a.example.ts.net',
      environmentId: 't3-a',
      label: 'host-a',
    });
    const hostB = fleet.addHost({
      url: 'https://host-b.example.ts.net',
      environmentId: 't3-b',
      label: 'host-b',
    });

    const config = makeTestConfig(tmpDir, {
      minReconcileSpacingMs: 120,
    });
    const core = new HubCore({ config, t3Client: fleet });
    try {
      const expiring = new Date(Date.now() + 60_000).toISOString();
      const envA = await seedEnv(core, hostA, { id: 'env-a', tokenExpiresAt: expiring });
      const envB = await seedEnv(core, hostB, { id: 'env-b' });

      // H-32: 4 concurrent getValidAuthContext calls -> EXACTLY 1 renewAccessToken call!
      hostA.onRenew = async () => {
        await new Promise((r) => setTimeout(r, 40));
        return {
          accessToken: 'tok-single-flight-1',
          tokenType: 'DPoP',
          expiresIn: 3600,
          sessionId: hostA.dpopSessionId,
          claims: { sid: hostA.dpopSessionId },
          tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
          renewalWindowExpiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
        };
      };
      const results = await Promise.all([
        core.reconciler.getValidAuthContext(envA),
        core.reconciler.getValidAuthContext(envA),
        core.reconciler.getValidAuthContext(envA),
        core.reconciler.getValidAuthContext(envA),
      ]);
      assert.equal(hostA.renewCalls, 1, 'Concurrent renewals must coalesce into 1 upstream call');
      for (const r of results) {
        assert.equal(r.auth.accessToken, 'tok-single-flight-1');
      }

      // H-32: Calling again with stale env snapshot re-reads DB row and skips redundant renewal!
      const afterAlreadyFresh = await core.reconciler.getValidAuthContext(envA);
      assert.equal(afterAlreadyFresh.renewed, false);
      assert.equal(hostA.renewCalls, 1);

      // H-40: Targeted reconcile scopes Step 0 probing ONLY to envId!
      fleet.probedUrls.length = 0;
      await core.reconciler.reconcileNow({ envId: envA.id, actor: 'scoped-test' });
      assert.deepEqual(fleet.probedUrls, ['https://host-a.example.ts.net']);
      assert.equal(fleet.probedUrls.includes('https://host-b.example.ts.net'), false);

      // H-40: 10 rapid reconcileNow calls within spacing window coalesce into <= 2 cycles!
      fleet.probedUrls.length = 0;
      const burst: Array<Promise<unknown>> = [];
      for (let i = 0; i < 10; i++) {
        burst.push(core.reconciler.reconcileNow({ envId: envB.id, actor: `burst-${i}` }));
      }
      await Promise.all(burst);
      assert.ok(
        fleet.probedUrls.length <= 2,
        `10 rapid reconcile calls must coalesce into <= 2 cycles (got ${fleet.probedUrls.length})`,
      );

      // H-41: T3Client use_dpop_nonce one-shot retry + claims.rnw parsing
      const kp = await generateDpopKeyPair();
      const targetRnwEpochSec = Math.floor(Date.parse('2027-02-01T00:00:00.000Z') / 1000);
      const tokenPayloadB64 = Buffer.from(
        JSON.stringify({ sid: 'sid-nonce-1', rnw: targetRnwEpochSec }),
        'utf8',
      ).toString('base64url');
      const fakeAccessTok = `${tokenPayloadB64}.fakesig`;

      const seenNonces: Array<string | null> = [];
      const mockFetch: typeof fetch = async (_url, init) => {
        const headersObj = (init?.headers ?? {}) as Record<string, string>;
        const dpopJwt = headersObj['DPoP'] ?? headersObj['dpop'] ?? '';
        const payloadJson = JSON.parse(
          Buffer.from(dpopJwt.split('.')[1]!, 'base64url').toString('utf8'),
        ) as Record<string, unknown>;
        const nonce = typeof payloadJson['nonce'] === 'string' ? payloadJson['nonce'] : null;
        seenNonces.push(nonce);

        if (!nonce) {
          return new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
            status: 400,
            headers: {
              'content-type': 'application/json',
              'dpop-nonce': 'server-nonce-xyz',
            },
          });
        }
        return new Response(
          JSON.stringify({
            access_token: fakeAccessTok,
            token_type: 'DPoP',
            expires_in: 3600,
          }),
          {
            status: 200,
            headers: { 'content-type': 'application/json' },
          },
        );
      };

      const nonceClient = new T3Client({
        tailnetDomain: 'example.ts.net',
        allowLoopbackForTests: true,
        fetchFn: mockFetch,
      });
      const renewed = await nonceClient.renewAccessToken('http://127.0.0.1:45123', {
        keyPair: kp,
        accessToken: 'old-tok',
      });
      assert.deepEqual(seenNonces, [null, 'server-nonce-xyz'], 'Must retry once with DPoP-Nonce');
      assert.equal(renewed.accessToken, fakeAccessTok);
      assert.equal(
        renewed.renewalWindowExpiresAt,
        '2027-02-01T00:00:00.000Z',
        'Must honor claims.rnw epoch timestamp',
      );

      // H-41: isOAuthReauthError narrows to explicit invalid_grant/invalid_token/unauthorized_client (NOT generic HTTP 400!)
      assert.equal(
        isOAuthReauthError(new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 400', 502, 400)),
        false,
      );
      assert.equal(
        isOAuthReauthError(
          new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 400: invalid_request', 502, 400, 'invalid_request'),
        ),
        false,
      );
      assert.equal(
        isOAuthReauthError(
          new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 400: use_dpop_nonce', 502, 400, 'use_dpop_nonce'),
        ),
        false,
      );
      assert.equal(
        isOAuthReauthError(
          new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 400: invalid_grant', 502, 400, 'invalid_grant'),
        ),
        true,
      );
      assert.equal(
        isOAuthReauthError(
          new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 401: invalid_token', 502, 401, 'invalid_token'),
        ),
        true,
      );
      assert.equal(
        isOAuthReauthError(
          new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 400: unauthorized_client', 502, 400, 'unauthorized_client'),
        ),
        true,
      );
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-21 + H-22 + H-23: token:admin ancestry bounds list/revoke, 16-hex labels rejected (400), and worker-tag write invariant enforced across all binding types', async () => {
    const tmpDir = makeTempDir('t3-hub-w2-auth-');
    const config = makeTestConfig(tmpDir);
    const core = new HubCore({ config });

    try {
      // H-22: Reject 16-hex token labels on mint (400)
      assert.throws(
        () =>
          core.agentTokens.mintToken(OWNER_ACTOR, {
            label: '0123456789abcdef',
            bindingType: 'stable_id',
            bindingValue: 'n-1',
            scopes: ['read'],
          }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 400 && err.code === 'invalid_label_hex_id',
      );
      assert.throws(
        () =>
          core.agentTokens.mintToken(OWNER_ACTOR, {
            label: 'ABCDEF0123456789',
            bindingType: 'stable_id',
            bindingValue: 'n-1',
            scopes: ['read'],
          }),
        (err: unknown) => err instanceof CoreError && err.statusCode === 400,
      );

      // H-21: Owner mints agentA (token:admin) and ownerB (unrelated)
      const agentA = core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'agent-a',
        bindingType: 'stable_id',
        bindingValue: 'n-agent-a',
        scopes: ['read', 'env:write', 'token:admin'],
        ttl: '30d',
      });
      const ownerB = core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'owner-incident-token',
        bindingType: 'owner_login',
        bindingValue: 'owner@example.com',
        scopes: ['read', 'security:lockdown'],
        ttl: '30d',
      });

      const agentAActor: Actor = {
        kind: 'agent-token',
        id: `token:${agentA.record.label}@n-agent-a`,
        tokenId: agentA.record.id,
        scopes: ['read', 'env:write', 'token:admin'],
      };

      // Agent A mints childC
      const childC = core.agentTokens.mintToken(agentAActor, {
        label: 'child-c',
        bindingType: 'stable_id',
        bindingValue: 'n-agent-a',
        scopes: ['read'],
        ttl: '7d',
      });

      // Agent A lists ONLY itself and childC (NEVER ownerB); owner sees all 3!
      const agentList = await core.execute<{ tokens: Array<{ id: string }> }>(
        'token.list',
        agentAActor,
        {},
      );
      assert.deepEqual(
        agentList.tokens.map((t) => t.id).sort(),
        [agentA.record.id, childC.record.id].sort(),
      );
      const ownerList = await core.execute<{ tokens: Array<{ id: string }> }>(
        'token.list',
        OWNER_ACTOR,
        {},
      );
      assert.equal(ownerList.tokens.length, 3);

      // Agent A CANNOT revoke ownerB -> 403!
      await assert.rejects(
        () => core.execute('token.revoke', agentAActor, { id: ownerB.record.id }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'token_revoke_out_of_scope',
      );
      // Agent A CAN revoke its own childC!
      const revokedChild = await core.execute<{ revoked: boolean }>('token.revoke', agentAActor, {
        id: childC.record.id,
      });
      assert.equal(revokedChild.revoked, true);

      // H-23: Worker-tag write invariant denies non-read scopes for ANY binding type when nodeTags has a worker tag!
      const stableWriteTok = core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'stable-write',
        bindingType: 'stable_id',
        bindingValue: 'n-multi-tag',
        scopes: ['read', 'env:write'],
      });
      const tagWriteTok = core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'hermes-tag-write',
        bindingType: 'tag',
        bindingValue: 'tag:hermes',
        scopes: ['read', 'env:write'],
      });
      const stableReadTok = core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'stable-read',
        bindingType: 'stable_id',
        bindingValue: 'n-multi-tag',
        scopes: ['read'],
      });

      const multiTagWhois = {
        peerIp: '100.64.55.99',
        nodeStableId: 'n-multi-tag',
        nodeName: 'dual.example.ts.net',
        nodeTags: ['tag:hermes', 'tag:t3-worker'],
        userLogin: null,
        capMap: {},
      };

      const v1 = core.agentTokens.verifyBearerToken(stableWriteTok.token, multiTagWhois, false);
      assert.equal(v1.ok, false);
      if (!v1.ok) {
        assert.equal(v1.failure.statusCode, 403);
        assert.equal(v1.failure.code, 'worker_tag_scope_denied');
      }

      const v2 = core.agentTokens.verifyBearerToken(tagWriteTok.token, multiTagWhois, false);
      assert.equal(v2.ok, false);
      if (!v2.ok) {
        assert.equal(v2.failure.statusCode, 403);
        assert.equal(v2.failure.code, 'worker_tag_scope_denied');
      }

      const v3 = core.agentTokens.verifyBearerToken(stableReadTok.token, multiTagWhois, false);
      assert.equal(v3.ok, true, 'Read-only token must still be permitted on worker-tagged node');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-24 + H-25 + H-26 + H-27 + H-28 + H-29 + H-30: CLI out-file ordering, config/key/socket perms, single-instance guard, MCP/client/server caps, WebAuthn challenge cap, and special CIDRs', async () => {
    const tmpDir = makeTempDir('t3-hub-w2-guards-');
    try {
      // H-24: CLI --out-file collision refuses BEFORE sending mint HTTP request (0 server requests!)
      let mockHits = 0;
      const mockSrv = http.createServer((_req, res) => {
        mockHits += 1;
        res.statusCode = 200;
        res.end(JSON.stringify({ token: 't3h_should_never_mint' }));
      });
      await new Promise<void>((resolve) => mockSrv.listen(0, '127.0.0.1', resolve));
      const addr = mockSrv.address();
      assert.ok(addr && typeof addr !== 'string');
      const existingOutFile = path.join(tmpDir, 'already-exists.token');
      fs.writeFileSync(existingOutFile, 'existing-content\n', { mode: 0o600 });

      try {
        await assert.rejects(
          () =>
            runCli([
              '--url',
              `http://127.0.0.1:${addr.port}`,
              'token',
              'create',
              '--label',
              'w2-test-tok',
              '--bind-stable-id',
              'n-1',
              '--out-file',
              existingOutFile,
            ]),
          (err: unknown) => err instanceof HubClientError && err.errorCode === 'out_file_exists',
        );
        assert.equal(mockHits, 0, 'Pre-existing --out-file must send ZERO HTTP requests');
      } finally {
        await new Promise<void>((resolve) => mockSrv.close(() => resolve()));
      }

      // H-25: CLI config.json rejects 0666 permissions, symlinks, and 0777 parent dir with insecure_cli_config
      const homePerm = path.join(tmpDir, 'home-perm');
      const cfgDirPerm = path.join(homePerm, '.config', 't3-hub');
      fs.mkdirSync(cfgDirPerm, { recursive: true, mode: 0o700 });
      const cfgPermPath = path.join(cfgDirPerm, 'config.json');
      fs.writeFileSync(cfgPermPath, JSON.stringify({ url: 'https://hub.example.ts.net' }), {
        mode: 0o600,
      });
      fs.chmodSync(cfgPermPath, 0o666);
      assert.throws(
        () => resolveClientTransport({ env: { HOME: homePerm }, allowAutoAdminSocket: false }),
        (err: unknown) => err instanceof HubClientError && err.errorCode === 'insecure_cli_config',
      );
      fs.chmodSync(cfgPermPath, 0o600);
      fs.chmodSync(cfgDirPerm, 0o777);
      assert.throws(
        () => resolveClientTransport({ env: { HOME: homePerm }, allowAutoAdminSocket: false }),
        (err: unknown) => err instanceof HubClientError && err.errorCode === 'insecure_cli_config',
      );
      fs.chmodSync(cfgDirPerm, 0o700);

      const homeSym = path.join(tmpDir, 'home-sym');
      const cfgDirSym = path.join(homeSym, '.config', 't3-hub');
      fs.mkdirSync(cfgDirSym, { recursive: true, mode: 0o700 });
      const targetCfg = path.join(tmpDir, 'real-cfg.json');
      fs.writeFileSync(targetCfg, JSON.stringify({ url: 'https://hub.example.ts.net' }), {
        mode: 0o600,
      });
      fs.symlinkSync(targetCfg, path.join(cfgDirSym, 'config.json'));
      assert.throws(
        () => resolveClientTransport({ env: { HOME: homeSym }, allowAutoAdminSocket: false }),
        (err: unknown) => err instanceof HubClientError && err.errorCode === 'insecure_cli_config',
      );

      // H-26: World-writable socket dir rejected; second live listener on same socket rejected with already_running
      const badSockDir = path.join(tmpDir, 'world-writable-sock');
      fs.mkdirSync(badSockDir, { mode: 0o700 });
      fs.chmodSync(badSockDir, 0o777);
      const srvBadDir = new HubServer({ config: makeTestConfig(tmpDir) });
      try {
        await assert.rejects(
          () => srvBadDir.listenUnix(path.join(badSockDir, 'hub.sock')),
          /insecure_socket_dir/,
        );
      } finally {
        await srvBadDir.close();
        fs.chmodSync(badSockDir, 0o700);
      }

      const liveSockCfg = makeTestConfig(tmpDir);
      const s2Dir = path.join(tmpDir, 's2');
      fs.mkdirSync(s2Dir, { mode: 0o700 });
      const srv1 = new HubServer({ config: liveSockCfg });
      const srv2 = new HubServer({ config: makeTestConfig(s2Dir) });
      try {
        await srv1.listenUnix(liveSockCfg.socketPath);
        await assert.rejects(
          () => srv2.listenUnix(liveSockCfg.socketPath),
          /already_running/,
        );

        // H-27: Explicit requestTimeout=15000 and headersTimeout=10000 on HTTP servers
        const internalSrv = srv1 as unknown as {
          httpServer: http.Server;
          adminHttpServer: http.Server;
        };
        assert.equal(internalSrv.httpServer.requestTimeout, 15_000);
        assert.equal(internalSrv.httpServer.headersTimeout, 10_000);
        assert.equal(internalSrv.adminHttpServer.requestTimeout, 15_000);
        assert.equal(internalSrv.adminHttpServer.headersTimeout, 10_000);
      } finally {
        await srv2.close();
        await srv1.close();
      }

      // H-27: MCP caps stdio lines at 1 MiB (returns -32600 error frame and survives!)
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const dummyClient = new HubApiClient({ kind: 'http', baseUrl: 'http://127.0.0.1:1' });
      const mcp = new HubMcpStdioServer({ client: dummyClient, stdin, stdout, stderr });
      const mcpDone = mcp.start();

      let outText = '';
      stdout.on('data', (chunk: Buffer) => {
        outText += chunk.toString('utf8');
      });

      // Send a 1.5 MiB line followed by a valid ping request
      stdin.write(`${'x'.repeat(1536 * 1024)}\n`);
      stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 42, method: 'ping' })}\n`);
      stdin.end();
      await mcpDone;

      const frames = outText
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      assert.equal(frames.length, 2);
      assert.equal((frames[0]!['error'] as Record<string, unknown>)['code'], -32600);
      assert.equal(frames[1]!['id'], 42);
      assert.deepEqual(frames[1]!['result'], {});

      // H-27: HubApiClient caps HTTP responses at 8 MiB
      const bigRespSrv = http.createServer((_req, res) => {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        const chunk = Buffer.alloc(1024 * 1024, 0x61);
        for (let i = 0; i < 10; i++) {
          res.write(chunk);
        }
        res.end();
      });
      await new Promise<void>((resolve) => bigRespSrv.listen(0, '127.0.0.1', resolve));
      const bigAddr = bigRespSrv.address();
      assert.ok(bigAddr && typeof bigAddr !== 'string');
      try {
        const bigClient = new HubApiClient({
          kind: 'http',
          baseUrl: `http://127.0.0.1:${bigAddr.port}`,
        });
        await assert.rejects(
          () => bigClient.request({ method: 'GET', path: '/big' }),
          (err: unknown) => err instanceof HubClientError && err.errorCode === 'response_too_large',
        );
      } finally {
        await new Promise<void>((resolve) => bigRespSrv.close(() => resolve()));
      }

      // H-28: WebAuthn in-memory challenge map capped at 100 entries (evicting oldest)
      const waCfg = makeTestConfig(tmpDir);
      const waDb = new HubDatabase(path.join(tmpDir, 'wa.db'), waCfg.masterKey);
      try {
        waDb.insertWebAuthnCredential({
          id: 'wa-cred-1',
          ownerLogin: waCfg.ownerLogin,
          label: 'Passkey',
          publicKeyCose: new Uint8Array([1, 2, 3]),
          counter: 0,
          transports: [],
        });
        const wa = new WebAuthnService(waDb, waCfg);
        for (let i = 0; i < 130; i++) {
          await wa.startAuthentication(waCfg.ownerLogin);
        }
        assert.equal(wa.getPendingChallengeCount(), 100, 'Challenge map must be capped at 100');
      } finally {
        waDb.close();
      }

      // H-29: T3_HUB_MASTER_KEY_FILE rejects 0644 perms unless under $CREDENTIALS_DIRECTORY
      const keyFile = path.join(tmpDir, 'master-0644.key');
      fs.writeFileSync(keyFile, 'b'.repeat(64), { mode: 0o644 });
      fs.chmodSync(keyFile, 0o644);
      const baseEnv = {
        T3_HUB_TAILNET_DOMAIN: 'example.ts.net',
        T3_HUB_OWNER_LOGIN: 'owner@example.com',
        T3_HUB_MASTER_KEY_FILE: keyFile,
      };
      assert.throws(() => loadConfig(baseEnv), /insecure_master_key_file/);
      // Under $CREDENTIALS_DIRECTORY -> allowed
      const credDir = path.join(tmpDir, 'credstore');
      fs.mkdirSync(credDir, { mode: 0o700 });
      const credKeyFile = path.join(credDir, 'custom-master.key');
      fs.writeFileSync(credKeyFile, 'c'.repeat(64), { mode: 0o644 });
      fs.chmodSync(credKeyFile, 0o644);
      assert.doesNotThrow(() =>
        loadConfig({
          ...baseEnv,
          CREDENTIALS_DIRECTORY: credDir,
          T3_HUB_MASTER_KEY_FILE: credKeyFile,
        }),
      );

      // H-30: Special-purpose ranges blocked in NON_PUBLIC_CIDRS
      const nonPublicSamples = [
        'fec0::1', // fec0::/10 deprecated site-local
        '192.88.99.1', // 192.88.99.0/24 6to4 relay anycast
        '2001:2::1', // 2001:2::/48 benchmarking
        '2001:10::1', // 2001:10::/28 ORCHID
        '3fff::1', // 3fff::/20 RFC 9637 documentation
      ];
      for (const ip of nonPublicSamples) {
        assert.equal(isPublicUnicastIp(ip, []), false, `Expected ${ip} to be non-public`);
        await assert.rejects(
          () =>
            validateEnvironmentUrl('https://relay-test.t3coderelay.com', {
              tailnetDomain: 'example.ts.net',
              dnsLookup: async () => [{ address: ip, family: ip.includes(':') ? 6 : 4 }],
              localIps: [],
            }),
          /not a public unicast IP/,
        );
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-10 + H-11 + H-38 + H-42 + H-49: systemd bootstrap drop-in & StartLimit, staged install-lxc.sh & REVERT.md, Docker digest/CLI pins, and package.json hygiene', () => {
    // H-10 + H-42: t3-hub.service uses StartLimit + never enables fatal LoadCredentialEncrypted=bootstrap.token
    const unitSrc = fs.readFileSync(path.join(REPO_ROOT, 'deploy', 'lxc', 't3-hub.service'), 'utf8');
    assert.ok(unitSrc.includes('StartLimitIntervalSec=300'));
    assert.ok(unitSrc.includes('StartLimitBurst=5'));
    assert.equal(
      /^LoadCredentialEncrypted=bootstrap\.token:/m.test(unitSrc),
      false,
      'Main systemd unit must NOT have active LoadCredentialEncrypted=bootstrap.token (H-10)',
    );
    assert.ok(unitSrc.includes('/etc/systemd/system/t3-hub.service.d/bootstrap.conf'));

    // H-10 + H-38: install-lxc.sh syntax, drop-in management, staged upgrade, backup pruning, unsafe --app-dir rejection
    const installPath = path.join(REPO_ROOT, 'deploy', 'lxc', 'install-lxc.sh');
    execFileSync('bash', ['-n', installPath]);
    const installSrc = fs.readFileSync(installPath, 'utf8');
    assert.ok(installSrc.includes('t3-hub.service.d'));
    assert.ok(installSrc.includes('bootstrap.conf'));
    assert.ok(installSrc.includes('DB_BACKUP_RETENTION=5'));
    assert.ok(installSrc.includes('STAGE_DIR="${APP_DIR}.new"'));
    assert.ok(installSrc.includes('PREV_DIR="${APP_DIR}.prev"'));

    const dryOut = execFileSync('bash', [installPath, '--dry-run'], { encoding: 'utf8' });
    assert.ok(dryOut.includes('bootstrap.conf'));
    assert.ok(dryOut.includes('prune'));

    // Unsafe --app-dir / rejected with exit code 2
    assert.throws(
      () => execFileSync('bash', [installPath, '--dry-run', '--app-dir', '/'], { stdio: 'pipe' }),
      (err: unknown) =>
        typeof err === 'object' &&
        err !== null &&
        'status' in err &&
        (err as { status?: number }).status === 2,
    );

    // H-38: REVERT.md uses VACUUM INTO and documents stop -> copy -> chown/chmod -> start restore
    const revertSrc = fs.readFileSync(path.join(REPO_ROOT, 'deploy', 'lxc', 'REVERT.md'), 'utf8');
    assert.ok(revertSrc.includes('VACUUM INTO'));
    assert.ok(revertSrc.includes('chown t3hub:t3hub /var/lib/t3-hub/hub.db'));
    assert.ok(revertSrc.includes('chmod 0600 /var/lib/t3-hub/hub.db'));

    // H-11: Dockerfile pins base image ARGs, requires pinned T3 SHA256 unless T3_ALLOW_UNPINNED=1, and pins provider CLIs with --ignore-scripts
    const dockerfileSrc = fs.readFileSync(
      path.join(REPO_ROOT, 'docker', 't3-worker', 'Dockerfile'),
      'utf8',
    );
    assert.ok(dockerfileSrc.includes('ARG BASE_NODE_IMAGE='));
    assert.ok(dockerfileSrc.includes('ARG BASE_DEBIAN_IMAGE='));
    assert.ok(dockerfileSrc.includes('FROM ${BASE_NODE_IMAGE} AS node-runtime'));
    assert.ok(dockerfileSrc.includes('FROM ${BASE_DEBIAN_IMAGE}'));
    assert.ok(dockerfileSrc.includes('ARG T3_ALLOW_UNPINNED=0'));
    assert.ok(dockerfileSrc.includes('if [ "${T3_ALLOW_UNPINNED}" != "1" ]'));
    assert.ok(dockerfileSrc.includes('ARG CLAUDE_CODE_VERSION='));
    assert.ok(dockerfileSrc.includes('ARG CODEX_VERSION='));
    assert.ok(dockerfileSrc.includes('ARG OPENCODE_VERSION='));
    assert.ok(
      dockerfileSrc.includes('npm install -g --ignore-scripts "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}"'),
    );
    assert.ok(
      dockerfileSrc.includes('npm install -g --ignore-scripts "@openai/codex@${CODEX_VERSION}"'),
    );
    assert.ok(
      dockerfileSrc.includes('npm install -g --ignore-scripts "opencode-ai@${OPENCODE_VERSION}"'),
    );

    for (const composeName of [
      'docker-compose.ephemeral.yml',
      'docker-compose.persistent.yml',
    ]) {
      const composeSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'docker', 't3-worker', composeName),
        'utf8',
      );
      assert.ok(composeSrc.includes('TAILSCALE_IMAGE'), `${composeName} must support TAILSCALE_IMAGE`);
      assert.ok(composeSrc.includes('BASE_NODE_IMAGE'), `${composeName} must pass BASE_NODE_IMAGE`);
      assert.ok(composeSrc.includes('BASE_DEBIAN_IMAGE'), `${composeName} must pass BASE_DEBIAN_IMAGE`);
      assert.ok(composeSrc.includes('@sha256:'), `${composeName} must document digest pinning`);
    }

    // H-49: package.json sets private: true and strict files whitelist; bin/t3-hub uses process.exitCode
    const pkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'),
    ) as Record<string, unknown>;
    assert.equal(pkg['private'], true);
    assert.deepEqual(pkg['files'], ['src/', 'bin/', 'LICENSE', 'README.md']);

    const binSrc = fs.readFileSync(path.join(REPO_ROOT, 'bin', 't3-hub'), 'utf8');
    assert.equal(binSrc.includes('process.exit('), false, 'bin/t3-hub must use process.exitCode');
    assert.ok(binSrc.includes('process.exitCode'));
  });
});
