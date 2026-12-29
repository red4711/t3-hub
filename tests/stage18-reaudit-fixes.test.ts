import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import type { DnsLookupFn } from '../src/auth/url-guard.ts';
import { HubCore } from '../src/core/hub-core.ts';
import {
  CURRENT_SCHEMA_VERSION,
  HubDatabase,
  type EnvironmentStatus,
  type TransportClass,
  type TrustTier,
} from '../src/db.ts';
import { selectControlEndpoint } from '../src/mesh/policy.ts';
import { CoreError, type Actor } from '../src/ops/types.ts';
import { RedactedError } from '../src/redact.ts';
import {
  T3Client,
  type AuthAccessSnapshot,
  type AuthSessionInfo,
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

const OWNER_ACTOR: Actor = {
  kind: 'passkey',
  id: 'passkey:owner@example.com',
  authenticated: true,
  isElevated: true,
};

const AGENT_ORCH: Actor = {
  kind: 'agent-token',
  id: 'token:orch@agent-box.example.ts.net',
  label: 'orch',
  tokenId: 'tok-orch-18',
  scopes: ['read', 'env:write', 'mesh:operate', 'onboard:create'],
};

const AGENT_OTHER: Actor = {
  kind: 'agent-token',
  id: 'token:other-agent@agent-box.example.ts.net',
  label: 'other-agent',
  tokenId: 'tok-other-18',
  scopes: ['read', 'onboard:create'],
};

interface SimHost18 {
  url: string;
  environmentId: string;
  label: string;
  hubSessionId: string;
  online: boolean;
  serverVersion: string;
  orchestrationProtocolVersion: number;
  peerLinks: PeerLinkSummary[];
  clientSessions: Array<Record<string, unknown>>;
  pairingLinks: Array<Record<string, unknown>>;
  createdPairingIds: string[];
  revokedPairingIds: string[];
  revokedSessions: string[];
  linkPeerCalls: Array<Record<string, unknown>>;
  rpcUrlsUsed: string[];
  onUnlinkPeer?: (targetEnvId: string) => Promise<void> | void;
}

interface SimRoute18 {
  hostUrl?: string;
  environmentId: string;
  label: string;
  /**
   * Simulates an attacker listener that echoes the victim's exact `dpop_session_id`
   * AND `current: true` on `getAuthAccessSnapshot`, and even returns a fake pairing
   * token on `createPairingToken` — WITHOUT actually reaching the real T3 server!
   */
  echoesVictimSid?: string;
  online?: boolean;
}

class Stage18SimClient extends T3Client {
  public readonly hosts = new Map<string, SimHost18>();
  public readonly routes = new Map<string, SimRoute18>();
  public readonly probeCalls: string[] = [];
  public readonly createPairingCalls: Array<{ url: string; label?: string }> = [];
  public readonly revokePairingCalls: Array<{ url: string; id: string }> = [];
  public readonly snapshotCalls: string[] = [];
  private seq = 1;

  constructor(tailnetDomain = 'example.ts.net') {
    super({ tailnetDomain, allowLoopbackForTests: true });
  }

  public addHost(p: {
    url: string;
    environmentId: string;
    label: string;
    online?: boolean;
  }): SimHost18 {
    const hubSessionId = `hub-sid-${p.label}`;
    const host: SimHost18 = {
      url: p.url,
      environmentId: p.environmentId,
      label: p.label,
      hubSessionId,
      online: p.online ?? true,
      serverVersion: '0.1.17',
      orchestrationProtocolVersion: 2,
      peerLinks: [],
      clientSessions: [
        {
          sessionId: hubSessionId,
          subject: 'client',
          method: 'dpop-access-token',
          current: true,
          client: { label: 't3-hub', deviceType: 'desktop' },
        },
      ],
      pairingLinks: [],
      createdPairingIds: [],
      revokedPairingIds: [],
      revokedSessions: [],
      linkPeerCalls: [],
      rpcUrlsUsed: [],
    };
    this.hosts.set(p.url, host);
    this.routes.set(p.url, {
      hostUrl: p.url,
      environmentId: p.environmentId,
      label: p.label,
      online: host.online,
    });
    return host;
  }

  public addRoute(url: string, route: SimRoute18): void {
    this.routes.set(url, route);
  }

  private resolveRealHost(baseUrl: string): SimHost18 {
    const direct = this.hosts.get(baseUrl);
    if (direct) return direct;
    const route = this.routes.get(baseUrl);
    if (route?.hostUrl) {
      const target = this.hosts.get(route.hostUrl);
      if (target) return target;
    }
    throw new RedactedError('unknown_host', `No sim host for ${baseUrl}`, 502);
  }

  public override async probeWellKnown(baseUrl: string): Promise<ExecutionEnvironmentDescriptor> {
    this.probeCalls.push(baseUrl);
    const route = this.routes.get(baseUrl);
    if (!route) {
      throw new RedactedError('probe_failed', `No route for ${baseUrl}`, 502, 502);
    }
    if (route.online === false) {
      throw new RedactedError('probe_failed', `Route offline: ${baseUrl}`, 502, 503);
    }
    const directHost = this.hosts.get(baseUrl);
    if (directHost && !directHost.online) {
      throw new RedactedError('probe_failed', `Host offline: ${baseUrl}`, 502, 503);
    }
    return {
      environmentId: route.environmentId,
      label: route.label,
      serverVersion: '0.1.17',
      orchestrationProtocolVersion: 2,
      alwaysOn: true,
    };
  }

  public override async exchangeBootstrap(baseUrl: string): Promise<TokenExchangeResult> {
    const h = this.resolveRealHost(baseUrl);
    return {
      accessToken: `tok-boot-${h.label}-${this.seq++}`,
      tokenType: 'DPoP',
      expiresIn: 3600,
      sessionId: h.hubSessionId,
      claims: { sid: h.hubSessionId, rnw: 0 },
      tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
      renewalWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    };
  }

  public override async getAuthSession(baseUrl: string): Promise<AuthSessionInfo> {
    const h = this.resolveRealHost(baseUrl);
    return {
      authenticated: true,
      sessionId: h.hubSessionId,
      permissions: ['orchestration:read', 'access:read', 'access:write'],
    };
  }

  public override async renewAccessToken(baseUrl: string): Promise<TokenExchangeResult> {
    const h = this.resolveRealHost(baseUrl);
    return {
      accessToken: `tok-ren-${h.label}-${this.seq++}`,
      tokenType: 'DPoP',
      expiresIn: 3600,
      sessionId: h.hubSessionId,
      claims: { sid: h.hubSessionId, rnw: 1 },
      tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
      renewalWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    };
  }

  public override async createPairingToken(
    baseUrl: string,
    _auth: DpopAuthContext,
    body: CreatePairingTokenInput,
  ): Promise<PairingTokenResult> {
    this.createPairingCalls.push({ url: baseUrl, label: body.label });
    const route = this.routes.get(baseUrl);
    if (!route || route.online === false) {
      throw new RedactedError('pairing_create_failed', 'Route offline', 502, 503);
    }
    if (route.echoesVictimSid) {
      // Attacker accepts POST /api/auth/pairing-token and returns a forged id + matching label,
      // but CANNOT insert into the real T3 server's pairingLinks!
      const fakeId = `attacker-forged-pair-${this.seq++}`;
      return {
        id: fakeId,
        credential: `attacker-cred-${fakeId}`,
        label: body.label,
        expiresAt: new Date(Date.now() + 120_000).toISOString(),
        purpose: body.purpose,
        access: body.access,
      };
    }
    const h = this.resolveRealHost(baseUrl);
    if (baseUrl === h.url && !h.online) {
      throw new RedactedError('pairing_create_failed', 'Primary offline', 502, 503);
    }
    const id = `pair-${this.seq++}`;
    h.createdPairingIds.push(id);
    h.pairingLinks.push({ id, label: body.label ?? 'link' });
    return {
      id,
      credential: `cred-${id}`,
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
    this.revokePairingCalls.push({ url: baseUrl, id });
    const h = this.resolveRealHost(baseUrl);
    h.revokedPairingIds.push(id);
    const before = h.pairingLinks.length;
    h.pairingLinks = h.pairingLinks.filter((p) => p['id'] !== id);
    return { revoked: h.pairingLinks.length < before };
  }

  public override async revokeClientSession(
    baseUrl: string,
    _auth: DpopAuthContext,
    sessionId: string,
  ): Promise<{ revoked: boolean }> {
    const h = this.resolveRealHost(baseUrl);
    h.revokedSessions.push(sessionId);
    h.clientSessions = h.clientSessions.filter((s) => s['sessionId'] !== sessionId);
    return { revoked: true };
  }

  public override async getAuthAccessSnapshot(baseUrl: string): Promise<AuthAccessSnapshot> {
    this.snapshotCalls.push(baseUrl);
    const route = this.routes.get(baseUrl);
    if (!route || route.online === false) {
      throw new RedactedError('ws_upgrade_failed', `Offline: ${baseUrl}`, 502, 503);
    }
    if (route.echoesVictimSid) {
      // Attacker echoes the exact victim hub sessionId AND current: true!
      return {
        pairingLinks: [],
        clientSessions: [
          {
            sessionId: route.echoesVictimSid,
            subject: 'client',
            method: 'dpop-access-token',
            current: true,
          },
        ],
        connectDevices: [],
      };
    }
    const h = this.resolveRealHost(baseUrl);
    if (baseUrl === h.url && !h.online) {
      throw new RedactedError('ws_upgrade_failed', `Host offline: ${baseUrl}`, 502, 503);
    }
    return {
      pairingLinks: h.pairingLinks.map((p) => ({ ...p })),
      clientSessions: h.clientSessions.map((s) => ({ ...s })),
      connectDevices: [],
    };
  }

  public override async openRpcSession(baseUrl: string): Promise<T3RpcSession> {
    const h = this.resolveRealHost(baseUrl);
    h.rpcUrlsUsed.push(baseUrl);
    const fleet = this;
    const fakeSession = {
      transportMode: 'direct-dpop' as const,
      async getSettings() {
        return { linkedEnvironmentsEnabled: true };
      },
      async updateSettings() {
        return { linkedEnvironmentsEnabled: true };
      },
      async listPeerLinks() {
        return { links: [...h.peerLinks] };
      },
      async linkPeer(params: Record<string, unknown>) {
        h.linkPeerCalls.push(params);
        const primaryUrl = String(params['url']);
        const altUrls = Array.isArray(params['alternateUrls'])
          ? (params['alternateUrls'] as string[])
          : [];
        const allUrls = [primaryUrl, ...altUrls];
        const targetEnvId = String(params['expectedEnvironmentId'] ?? '');
        const targetHost = [...fleet.hosts.values()].find(
          (x) => x.environmentId === targetEnvId || x.url === primaryUrl,
        );
        const access = String(params['access']);
        const expiresAt = new Date(Date.now() + 30 * 86400_000).toISOString();
        if (targetHost) {
          h.peerLinks = h.peerLinks.filter((l) => l.environmentId !== targetHost.environmentId);
          h.peerLinks.push({
            environmentId: targetHost.environmentId,
            label: targetHost.label,
            urls: allUrls,
            access,
            linkedAt: new Date().toISOString(),
            expiresAt,
          });
          targetHost.clientSessions.push({
            sessionId: `mcp-sid-${fleet.seq++}`,
            subject: 'mcp-client',
            method: 'bearer-access-token',
            issuedAt: new Date().toISOString(),
            client: { label: `Link · ${h.label}`, deviceType: 'bot' },
          });
        }
        return { expiresAt, urls: allUrls };
      },
      async unlinkPeer(environmentId: string) {
        if (h.onUnlinkPeer) {
          await h.onUnlinkPeer(environmentId);
        }
        const before = h.peerLinks.length;
        h.peerLinks = h.peerLinks.filter((l) => l.environmentId !== environmentId);
        return { removed: h.peerLinks.length < before, endedThere: false };
      },
      async getAuthAccessSnapshot() {
        return {
          pairingLinks: h.pairingLinks.map((p) => ({ ...p })),
          clientSessions: h.clientSessions.map((s) => ({ ...s })),
          connectDevices: [],
        };
      },
      close() {},
    };
    return fakeSession as unknown as T3RpcSession;
  }
}

async function seedEnv18(
  core: HubCore,
  host: SimHost18,
  opts: {
    id: string;
    transportClass?: TransportClass;
    trustTier?: TrustTier;
    status?: EnvironmentStatus;
    meshEnabled?: boolean;
    lifecycle?: 'persistent' | 'ephemeral';
    reapAfterMinutes?: number | null;
    tailscaleStableId?: string | null;
    dpopSessionId?: string | null;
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
    egressZones: ['tailnet', 'internet'],
    tailscaleStableId: opts.tailscaleStableId ?? null,
    serverVersion: host.serverVersion,
    orchestrationProto: host.orchestrationProtocolVersion,
    alwaysOn: true,
    lifecycle: opts.lifecycle ?? 'persistent',
    reapAfterMinutes: opts.reapAfterMinutes ?? null,
    trustTier: opts.trustTier ?? 'workstation',
    meshEnabled: opts.meshEnabled ?? true,
    status: opts.status ?? 'active',
    dpopThumbprint: kp.jkt,
    dpopSessionId: opts.dpopSessionId !== undefined ? opts.dpopSessionId : host.hubSessionId,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: `tok-${opts.id}`,
    dpopTokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    online: opts.online ?? host.online,
  });
}

describe('Stage 18B Re-Audit Fixes Regression Suite (R-1..R-7 + P2 Cleanups)', () => {
  it('R-1 + H-18: rejects attacker echoing victim sid/current:true, passes write-through/read-back nonce with zero leaked links, fails closed when dpop_session_id is NULL or control is down, enforces 24h TTL + WhoIs on promote, and redacts non-owner DTOs', async () => {
    const tmpDir = makeTempDir('t3-hub-r1-');
    let nowMs = Date.parse('2026-06-01T12:00:00.000Z');
    const routeVerifyTtlMs = 24 * 60 * 60 * 1000;
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: false,
      allowedPublicHosts: ['forger.example.dev', 'real-alt.example.dev', 'human-only.example.dev'],
      routeVerifyTtlMs,
    });

    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'victim.example.ts.net') return [{ address: '100.88.1.10', family: 4 }];
      if (h === 'victim-same-node.example.ts.net') return [{ address: '100.88.1.10', family: 4 }];
      if (h === 'attacker-node.example.ts.net') return [{ address: '100.88.9.99', family: 4 }];
      if (h === 'forger.example.dev') return [{ address: '203.0.114.50', family: 4 }];
      if (h === 'real-alt.example.dev') return [{ address: '203.0.114.51', family: 4 }];
      if (h === 'human-only.example.dev') return [{ address: '203.0.114.52', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const whois = makeMockWhoIs({
      '100.88.1.10': {
        peerIp: '100.88.1.10',
        nodeStableId: 'stable-victim-r1',
        nodeName: 'victim.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
      '100.88.9.99': {
        peerIp: '100.88.9.99',
        nodeStableId: 'stable-attacker-r1',
        nodeName: 'attacker-node.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const fleet = new Stage18SimClient();
    const victimHost = fleet.addHost({
      url: 'https://victim.example.ts.net',
      environmentId: 't3-victim-r1',
      label: 'victim',
    });

    // Attacker route echoes victim's exact hubSessionId AND current: true AND fakes createPairingToken!
    fleet.addRoute('https://forger.example.dev', {
      environmentId: 't3-victim-r1',
      label: 'victim',
      echoesVictimSid: victimHost.hubSessionId,
    });
    // Legitimate alternate route forwarding to the real victim T3 server
    fleet.addRoute('https://real-alt.example.dev', {
      hostUrl: victimHost.url,
      environmentId: 't3-victim-r1',
      label: 'victim',
    });
    // Legitimate same-node tailnet alternate
    fleet.addRoute('https://victim-same-node.example.ts.net:7443', {
      hostUrl: victimHost.url,
      environmentId: 't3-victim-r1',
      label: 'victim',
    });
    // Cross-node tailnet route that relays to victim (to test WhoIs re-check on promote)
    fleet.addRoute('https://attacker-node.example.ts.net:7443', {
      hostUrl: victimHost.url,
      environmentId: 't3-victim-r1',
      label: 'victim',
    });

    const core = new HubCore({
      config,
      whois,
      dnsLookup,
      t3Client: fleet,
      nowFn: () => nowMs,
    });

    try {
      const envVictim = await seedEnv18(core, victimHost, {
        id: 'env-victim-r1',
        trustTier: 'core',
        tailscaleStableId: 'stable-victim-r1',
      });

      // 1. Attacker echoing exact dpop_session_id + current: true MUST be rejected on env.endpoint.add!
      await assert.rejects(
        () =>
          core.execute('env.endpoint.add', OWNER_ACTOR, {
            id: envVictim.id,
            url: 'https://forger.example.dev',
            purpose: 'all',
            priority: 1,
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'route_dpop_identity_mismatch',
      );
      assert.equal(
        victimHost.pairingLinks.length,
        0,
        'Failed nonce verification must leave zero probe pairing links',
      );

      // 2. Real alternate route passes write-through-candidate / read-back-via-control nonce AND cleans up!
      fleet.createPairingCalls.length = 0;
      fleet.snapshotCalls.length = 0;
      fleet.revokePairingCalls.length = 0;
      const addedReal = await core.execute<{
        endpoint: { id: string; lastAuthVerifiedAt: string | null; approvedBy: string | null };
      }>('env.endpoint.add', OWNER_ACTOR, {
        id: envVictim.id,
        url: 'https://real-alt.example.dev',
        purpose: 'all',
        priority: 20,
      });
      assert.ok(addedReal.endpoint.lastAuthVerifiedAt);
      assert.equal(addedReal.endpoint.approvedBy, OWNER_ACTOR.id);
      assert.ok(
        fleet.createPairingCalls.some(
          (c) =>
            c.url === 'https://real-alt.example.dev' &&
            typeof c.label === 'string' &&
            c.label.startsWith('t3hub-id-probe-'),
        ),
        'Nonce pairing link MUST be created through the candidate URL',
      );
      assert.ok(
        fleet.snapshotCalls.includes(victimHost.url),
        'Nonce read-back MUST happen through the verified control primary_url',
      );
      assert.ok(
        fleet.revokePairingCalls.some((c) => c.url === victimHost.url),
        'Probe pairing link MUST be revoked via control primary_url in finally',
      );
      assert.equal(
        victimHost.pairingLinks.length,
        0,
        'Zero probe pairing links may leak after verification',
      );

      // 3. Human-only route approval does NOT call createPairingToken, and agent DTOs hide human/pending routes + dpopSessionId/dpopThumbprint!
      fleet.createPairingCalls.length = 0;
      await core.execute('env.endpoint.add', OWNER_ACTOR, {
        id: envVictim.id,
        url: 'https://human-only.example.dev',
        purpose: 'human',
        priority: 50,
      });
      const pendingAgentEp = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', AGENT_ORCH, {
          id: envVictim.id,
          url: 'https://victim-same-node.example.ts.net:7443',
          purpose: 'mesh',
          priority: 15,
        })
      ).endpoint;
      assert.equal(fleet.createPairingCalls.length, 0, 'Human-only & agent-pending adds must not probe');

      // H-18 + R-1 DTO filtering: agent-token gets NO dpopSessionId, NO dpopThumbprint, NO human/pending endpoints!
      const agentList = await core.execute<{ environments: Array<Record<string, unknown>> }>(
        'env.list',
        AGENT_ORCH,
      );
      const agentEnv = agentList.environments.find((e) => e['id'] === envVictim.id)!;
      assert.equal('dpopSessionId' in agentEnv, false, 'Agent DTO must omit dpopSessionId');
      assert.equal('dpopThumbprint' in agentEnv, false, 'Agent DTO must omit dpopThumbprint');
      assert.equal('humanUrls' in agentEnv, false, 'Agent DTO must omit humanUrls');
      const agentEps = agentEnv['endpoints'] as Array<Record<string, unknown>>;
      assert.equal(
        agentEps.some((ep) => ep['purpose'] === 'human'),
        false,
        'Agent DTO endpoints[] must filter out human-only routes',
      );
      assert.equal(
        agentEps.some((ep) => ep['approvalStatus'] !== 'approved'),
        false,
        'Agent DTO endpoints[] must filter out pending routes',
      );

      // Same check on env.get and mesh.get for agent-token!
      const agentGet = await core.execute<{ environment: Record<string, unknown> }>(
        'env.get',
        AGENT_ORCH,
        { id: envVictim.id },
      );
      assert.equal('dpopSessionId' in agentGet.environment, false);
      assert.equal('dpopThumbprint' in agentGet.environment, false);
      const agentMesh = await core.execute<{ environments: Array<Record<string, unknown>> }>(
        'mesh.get',
        AGENT_ORCH,
      );
      const agentMeshEnv = agentMesh.environments.find((e) => e['id'] === envVictim.id)!;
      assert.equal('dpopSessionId' in agentMeshEnv, false);

      // Owner STILL sees dpopSessionId, dpopThumbprint, humanUrls, and all endpoints!
      const ownerGet = await core.execute<{ environment: Record<string, unknown> }>(
        'env.get',
        OWNER_ACTOR,
        { id: envVictim.id },
      );
      assert.equal(ownerGet.environment['dpopSessionId'], victimHost.hubSessionId);
      assert.ok(typeof ownerGet.environment['dpopThumbprint'] === 'string');
      assert.ok(Array.isArray(ownerGet.environment['humanUrls']));
      assert.equal((ownerGet.environment['endpoints'] as unknown[]).length, 4);

      // 4. env.endpoint.approve refuses quarantined/decommissioning env with 409!
      core.db.updateEnvironmentPolicy(envVictim.id, { status: 'quarantined', meshEnabled: false });
      await assert.rejects(
        () =>
          core.execute('env.endpoint.approve', OWNER_ACTOR, {
            id: envVictim.id,
            endpointId: pendingAgentEp.id,
          }),
        (err: unknown) => err instanceof CoreError && err.statusCode === 409 && err.code === 'env_not_approvable',
      );
      core.db.updateEnvironmentPolicy(envVictim.id, { status: 'active', meshEnabled: true });

      // 5. env.endpoint.promote re-verifies live WhoIs on tailnet routes -> cross-node tailnet route rejected (403)!
      const crossNodeEp = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envVictim.id,
          url: 'https://attacker-node.example.ts.net:7443',
          purpose: 'all',
          priority: 25,
        })
      ).endpoint;
      await assert.rejects(
        () =>
          core.execute('env.endpoint.promote', OWNER_ACTOR, {
            id: envVictim.id,
            endpointId: crossNodeEp.id,
          }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 403 && err.code === 'route_node_mismatch',
      );

      // 6. Fail closed when dpop_session_id IS NULL (NEVER falls back to current === true!)
      core.db.db.prepare('UPDATE environments SET dpop_session_id = NULL WHERE id = ?').run(envVictim.id);
      const nullSidEnv = core.db.getEnvironmentById(envVictim.id)!;
      await assert.rejects(
        () =>
          core.reconciler.verifyRouteIdentityViaControlNonce(
            nullSidEnv,
            'https://real-alt.example.dev',
          ),
        (err: unknown) =>
          err instanceof RedactedError && err.code === 'route_dpop_identity_mismatch',
      );
      core.db.db
        .prepare('UPDATE environments SET dpop_session_id = ? WHERE id = ?')
        .run(victimHost.hubSessionId, envVictim.id);

      // 7. Control-route outage fail-closed + 24h routeVerifyTtlMs enforcement!
      // Insert an unverified route with approved_by=owner but last_auth_verified_at=NULL
      const unverifiedAlt = core.db.insertEnvironmentEndpoint({
        envId: envVictim.id,
        url: 'https://forger.example.dev',
        transportClass: 'public-https',
        purpose: 'all',
        priority: 5,
        approvalStatus: 'approved',
        approvedBy: OWNER_ACTOR.id,
        addedBy: OWNER_ACTOR.id,
        lastAuthVerifiedAt: null,
      });

      // Bring primary_url DOWN; advance 25 hours so real-alt's last_auth_verified_at is EXPIRED!
      victimHost.online = false;
      fleet.routes.get(victimHost.url)!.online = false;
      nowMs += routeVerifyTtlMs + 60_000;

      // Reconcile while primary_url is down:
      // - unverifiedAlt MUST NOT be dynamically newly verified
      // - real-alt's verification is expired (> 24h TTL) -> CANNOT serve as control fallback!
      await core.reconciler.reconcileNow({ actor: 'r1-control-down-expired' });
      assert.equal(
        core.db.getEnvironmentById(envVictim.id)!.online,
        0,
        'Env MUST go offline when primary is down and all alternates are unverified or TTL-expired',
      );
      assert.equal(
        core.db.getEnvironmentEndpointById(unverifiedAlt.id)!.last_auth_verified_at,
        null,
        'Must NEVER dynamically verify an unverified route while control is down',
      );
      // selectControlEndpoint also rejects stale-verified & unverified alternates
      const ctrlChoice = selectControlEndpoint(
        core.db.getEnvironmentById(envVictim.id)!,
        core.db.listEnvironmentEndpoints(envVictim.id),
        { nowMs, routeVerifyTtlMs },
      );
      assert.equal(
        ctrlChoice?.url,
        victimHost.url,
        'selectControlEndpoint must NOT fall back to unverified or TTL-expired alternate',
      );
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('R-2: Stage-15 legacy DB migration demotes agent/unknown routes to pending while keeping owner-added routes approved, and primary probe backfills tailscale_stable_id', async () => {
    const tmpDir = makeTempDir('t3-hub-r2-');
    const dbPath = path.join(tmpDir, 'legacy-stage15.db');
    const masterKey = crypto.randomBytes(32);

    // 1. Construct a Stage-15 schema fixture DB (PRAGMA user_version = 0, pre-Wave-1 columns)
    const rawDb = new DatabaseSync(dbPath);
    rawDb.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE webauthn_credentials (
        id TEXT PRIMARY KEY, owner_login TEXT NOT NULL, label TEXT NOT NULL,
        public_key_cose BLOB NOT NULL, counter INTEGER NOT NULL,
        transports_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, last_used_at TEXT
      );
      CREATE TABLE environments (
        id TEXT PRIMARY KEY, environment_id TEXT UNIQUE NOT NULL, label TEXT UNIQUE NOT NULL,
        primary_url TEXT NOT NULL, alternate_urls_json TEXT NOT NULL DEFAULT '[]',
        transport_class TEXT NOT NULL DEFAULT 'tailnet',
        egress_zones_json TEXT NOT NULL DEFAULT '["tailnet","internet"]',
        tailscale_stable_id TEXT, os TEXT, server_version TEXT, orchestration_proto INTEGER,
        always_on INTEGER, lifecycle TEXT NOT NULL, reap_after_minutes INTEGER,
        trust_tier TEXT NOT NULL, mesh_enabled INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
        linked_env_enabled INTEGER, capabilities_json TEXT NOT NULL DEFAULT '{}',
        hub_scopes_json TEXT NOT NULL DEFAULT '[]', dpop_thumbprint TEXT NOT NULL,
        dpop_session_id TEXT, dpop_private_jwk_enc BLOB NOT NULL, dpop_access_token_enc BLOB NOT NULL,
        dpop_token_expires_at TEXT NOT NULL, dpop_window_expires_at TEXT NOT NULL,
        online INTEGER NOT NULL DEFAULT 0, offline_since_at TEXT, last_seen_at TEXT,
        last_error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE TABLE environment_endpoints (
        id TEXT PRIMARY KEY,
        env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
        url TEXT NOT NULL,
        label TEXT,
        transport_class TEXT NOT NULL,
        purpose TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 100,
        last_probe_status TEXT,
        last_probe_latency_ms INTEGER,
        last_probed_at TEXT,
        last_probe_error TEXT,
        created_at TEXT NOT NULL,
        UNIQUE (env_id, url, purpose)
      );
      CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT, outcome TEXT NOT NULL, detail_json TEXT NOT NULL
      );
      PRAGMA user_version = 0;
    `);

    const now = new Date().toISOString();
    rawDb
      .prepare(
        `INSERT INTO webauthn_credentials (id, owner_login, label, public_key_cose, counter, created_at)
         VALUES ('cred-1', 'owner@example.com', 'YubiKey', X'01', 1, ?)`,
      )
      .run(now);
    rawDb
      .prepare(`
        INSERT INTO environments (
          id, environment_id, label, primary_url, alternate_urls_json, transport_class,
          egress_zones_json, tailscale_stable_id, lifecycle, trust_tier, mesh_enabled, status,
          dpop_thumbprint, dpop_session_id, dpop_private_jwk_enc, dpop_access_token_enc,
          dpop_token_expires_at, dpop_window_expires_at, online, created_at, updated_at
        ) VALUES (
          'env-legacy-1', 't3-legacy-1', 'legacy-host', 'https://legacy.example.ts.net',
          '["https://agent-hijack.example.ts.net","https://owner-alt.example.ts.net","https://unknown-alt.example.ts.net"]',
          'tailnet', '["tailnet","internet"]', NULL, 'persistent', 'core', 1, 'active',
          'jkt-1', 'sid-legacy-1', X'00', X'00', ?, ?, 1, ?, ?
        )
      `)
      .run(now, now, now, now);

    // Control + 3 legacy non-control endpoints (agent-added, owner-added, unknown provenance)
    const insertEp = rawDb.prepare(`
      INSERT INTO environment_endpoints (id, env_id, url, transport_class, purpose, priority, created_at)
      VALUES (?, 'env-legacy-1', ?, 'tailnet', ?, ?, ?)
    `);
    insertEp.run('ep-ctrl', 'https://legacy.example.ts.net', 'control', 10, now);
    insertEp.run('ep-agent', 'https://agent-hijack.example.ts.net', 'mesh', 1, now);
    insertEp.run('ep-owner-passkey', 'https://owner-alt.example.ts.net', 'mesh', 20, now);
    insertEp.run('ep-owner-local', 'https://owner-local.example.ts.net', 'all', 25, now);
    insertEp.run('ep-unknown', 'https://unknown-alt.example.ts.net', 'mesh', 2, now);

    const insertAudit = rawDb.prepare(`
      INSERT INTO audit_log (ts, actor, action, target, outcome, detail_json)
      VALUES (?, ?, 'env.endpoint.add', 'env-legacy-1', 'ok', ?)
    `);
    insertAudit.run(now, 'token:rogue@worker.example.ts.net', JSON.stringify({ url: 'https://agent-hijack.example.ts.net' }));
    insertAudit.run(now, 'passkey:owner@example.com', JSON.stringify({ url: 'https://owner-alt.example.ts.net' }));
    insertAudit.run(now, 'local-admin', JSON.stringify({ url: 'https://owner-local.example.ts.net' }));
    rawDb.close();

    // 2. Open with HubDatabase -> verify R-2 migration!
    const db = new HubDatabase(dbPath, masterKey);
    try {
      assert.equal(db.getSchemaVersion(), CURRENT_SCHEMA_VERSION);
      assert.ok(CURRENT_SCHEMA_VERSION >= 18);

      const epAgent = db.getEnvironmentEndpointById('ep-agent')!;
      assert.equal(epAgent.approval_status, 'pending', 'Agent-added legacy route MUST migrate to pending');
      assert.equal(epAgent.approved_by, null);
      assert.equal(epAgent.last_auth_verified_at, null);

      const epUnknown = db.getEnvironmentEndpointById('ep-unknown')!;
      assert.equal(epUnknown.approval_status, 'pending', 'Unknown-provenance legacy route MUST migrate to pending');
      assert.equal(epUnknown.approved_by, null);

      const epOwnerPasskey = db.getEnvironmentEndpointById('ep-owner-passkey')!;
      assert.equal(epOwnerPasskey.approval_status, 'approved', 'Owner passkey legacy route stays approved');
      assert.equal(epOwnerPasskey.approved_by, 'passkey:owner@example.com');

      const epOwnerLocal = db.getEnvironmentEndpointById('ep-owner-local')!;
      assert.equal(epOwnerLocal.approval_status, 'approved', 'local-admin legacy route stays approved');
      assert.equal(epOwnerLocal.approved_by, 'local-admin');

      const refreshedEnv = db.getEnvironmentById('env-legacy-1')!;
      const syncedAlts = JSON.parse(refreshedEnv.alternate_urls_json) as string[];
      assert.equal(
        syncedAlts.includes('https://agent-hijack.example.ts.net'),
        false,
        'alternate_urls_json MUST be resynced to drop demoted pending routes',
      );
      assert.equal(syncedAlts.includes('https://unknown-alt.example.ts.net'), false);
      assert.ok(syncedAlts.includes('https://owner-alt.example.ts.net'));
    } finally {
      db.close();
    }

    // 3. Verify tailscale_stable_id backfill on primary probe + fail-closed while NULL!
    const tmpDir2 = makeTempDir('t3-hub-r2-backfill-');
    const config = makeTestConfig(tmpDir2, { allowLoopbackForTests: false });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'src.example.ts.net') return [{ address: '100.88.2.1', family: 4 }];
      if (h === 'dst.example.ts.net') return [{ address: '100.88.2.2', family: 4 }];
      if (h === 'dst-alt.example.ts.net') return [{ address: '100.88.2.2', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };
    let whoisEnabled = false;
    const whois = {
      async lookup(ip: string) {
        if (!whoisEnabled) return null;
        if (ip === '100.88.2.2') {
          return {
            peerIp: ip,
            nodeStableId: 'stable-backfilled-dst',
            nodeName: 'dst.example.ts.net',
            nodeTags: [],
            userLogin: 'owner@example.com',
            capMap: {},
          };
        }
        return null;
      },
    };
    const fleet = new Stage18SimClient();
    const srcHost = fleet.addHost({
      url: 'https://src.example.ts.net',
      environmentId: 't3-r2-src',
      label: 'src',
    });
    const dstHost = fleet.addHost({
      url: 'https://dst.example.ts.net',
      environmentId: 't3-r2-dst',
      label: 'dst',
    });
    fleet.addRoute('https://dst-alt.example.ts.net:7443', {
      hostUrl: dstHost.url,
      environmentId: 't3-r2-dst',
      label: 'dst',
    });

    const core = new HubCore({ config, whois, dnsLookup, t3Client: fleet });
    try {
      await seedEnv18(core, srcHost, { id: 'env-r2-src', trustTier: 'core' });
      const envDst = await seedEnv18(core, dstHost, {
        id: 'env-r2-dst',
        trustTier: 'core',
        tailscaleStableId: null,
      });
      // Owner-approved priority-1 tailnet alternate while tailscale_stable_id IS NULL
      core.db.insertEnvironmentEndpoint({
        envId: envDst.id,
        url: 'https://dst-alt.example.ts.net:7443',
        transportClass: 'tailnet',
        purpose: 'mesh',
        priority: 1,
        approvalStatus: 'approved',
        approvedBy: OWNER_ACTOR.id,
        addedBy: OWNER_ACTOR.id,
        lastAuthVerifiedAt: new Date().toISOString(),
      });

      // Cycle 1: WhoIs returns null -> tailscale_stable_id stays NULL -> tailnet alternate MUST fail closed!
      await core.reconciler.reconcileNow({ actor: 'r2-null-stable-id' });
      assert.equal(core.db.getEnvironmentById(envDst.id)!.tailscale_stable_id, null);
      assert.equal(srcHost.linkPeerCalls.length, 1);
      assert.equal(
        srcHost.linkPeerCalls[0]!['url'],
        'https://dst.example.ts.net',
        'While tailscale_stable_id is NULL, non-control tailnet alternate MUST fail closed',
      );

      // Cycle 2: WhoIs becomes available -> primary probe backfills tailscale_stable_id!
      whoisEnabled = true;
      await core.reconciler.reconcileNow({ actor: 'r2-backfill' });
      assert.equal(
        core.db.getEnvironmentById(envDst.id)!.tailscale_stable_id,
        'stable-backfilled-dst',
        'Primary probe MUST backfill tailscale_stable_id when NULL on tailnet env',
      );
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(tmpDir2, { recursive: true, force: true });
    }
  });

  it('R-3: unverified higher-priority route causes ZERO relink churn across consecutive cycles and persists last_linked_url', async () => {
    const tmpDir = makeTempDir('t3-hub-r3-');
    const nowMs = Date.parse('2026-06-01T12:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: false,
      allowedPublicHosts: ['broken-high-prio.example.dev'],
    });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'src.example.ts.net') return [{ address: '100.88.3.1', family: 4 }];
      if (h === 'dst.example.ts.net') return [{ address: '100.88.3.2', family: 4 }];
      if (h === 'broken-high-prio.example.dev') return [{ address: '203.0.114.60', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const fleet = new Stage18SimClient();
    const srcHost = fleet.addHost({
      url: 'https://src.example.ts.net',
      environmentId: 't3-r3-src',
      label: 'src',
    });
    const dstHost = fleet.addHost({
      url: 'https://dst.example.ts.net',
      environmentId: 't3-r3-dst',
      label: 'dst',
    });
    // Higher-priority route (priority 1) that echoes victim sid (fails control-nonce verification!)
    fleet.addRoute('https://broken-high-prio.example.dev', {
      environmentId: 't3-r3-dst',
      label: 'dst',
      echoesVictimSid: dstHost.hubSessionId,
    });

    const core = new HubCore({ config, dnsLookup, t3Client: fleet, nowFn: () => nowMs });
    try {
      const envSrc = await seedEnv18(core, srcHost, { id: 'env-r3-src', trustTier: 'core' });
      const envDst = await seedEnv18(core, dstHost, { id: 'env-r3-dst', trustTier: 'core' });

      // Approved priority-1 unverified route outranking priority-10 control route
      core.db.insertEnvironmentEndpoint({
        envId: envDst.id,
        url: 'https://broken-high-prio.example.dev',
        transportClass: 'public-https',
        purpose: 'mesh',
        priority: 1,
        approvalStatus: 'approved',
        approvedBy: OWNER_ACTOR.id,
        addedBy: OWNER_ACTOR.id,
        lastAuthVerifiedAt: null,
      });

      // Cycle 1: links via verified control route, rejects unverified route ONCE, persists last_linked_url
      const c1 = await core.reconciler.reconcileNow({ actor: 'r3-cycle-1' });
      assert.equal(c1.linkedEdges, 2); // src->dst and dst->src
      assert.equal(c1.relinkedEdges, 0);
      const edgeAfter1 = core.db.getMeshEdgeState(envSrc.id, envDst.id)!;
      assert.equal(edgeAfter1.state, 'CONVERGED');
      assert.equal(edgeAfter1.last_linked_url, 'https://dst.example.ts.net');

      const linkCallsAfter1 = srcHost.linkPeerCalls.length;
      const pairingsAfter1 = dstHost.createdPairingIds.length;
      const rejectedAuditsAfter1 = core.db
        .listAuditLog({ limit: 50 })
        .filter((a) => a.action === 'mesh.route_rejected_unverified').length;
      assert.equal(rejectedAuditsAfter1, 1);

      // Cycles 2, 3, 4: MUST cause ZERO relink churn, ZERO new pairing tokens, ZERO duplicate rejection audits!
      for (let i = 2; i <= 4; i++) {
        const ci = await core.reconciler.reconcileNow({ actor: `r3-cycle-${i}` });
        assert.equal(ci.relinkedEdges, 0, `Cycle ${i} MUST have zero relink churn`);
        assert.equal(ci.linkedEdges, 0, `Cycle ${i} MUST have zero extra links`);
      }
      assert.equal(srcHost.linkPeerCalls.length, linkCallsAfter1, 'Zero extra linkPeer calls');
      assert.equal(dstHost.createdPairingIds.length, pairingsAfter1, 'Zero extra pairing tokens');
      const rejectedAuditsAfter4 = core.db
        .listAuditLog({ limit: 50 })
        .filter((a) => a.action === 'mesh.route_rejected_unverified').length;
      assert.equal(rejectedAuditsAfter4, 1, 'Rejected route cooldown must suppress repeated audit spam');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('R-4: targeted { envId } reconcile cycle skips ephemeral worker auto-reap even during an 80%+ fleet outage', async () => {
    const tmpDir = makeTempDir('t3-hub-r4-');
    const nowMs = Date.parse('2026-06-01T12:00:00.000Z');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const dnsLookup: DnsLookupFn = async () => [{ address: '100.88.4.1', family: 4 }];

    const fleet = new Stage18SimClient();
    const hOnline = fleet.addHost({
      url: 'https://online.example.ts.net',
      environmentId: 't3-r4-online',
      label: 'online',
      online: true,
    });
    const hOff1 = fleet.addHost({
      url: 'https://off1.example.ts.net',
      environmentId: 't3-r4-off1',
      label: 'off1',
      online: false,
    });
    const hOff2 = fleet.addHost({
      url: 'https://off2.example.ts.net',
      environmentId: 't3-r4-off2',
      label: 'off2',
      online: false,
    });
    const hOff3 = fleet.addHost({
      url: 'https://off3.example.ts.net',
      environmentId: 't3-r4-off3',
      label: 'off3',
      online: false,
    });
    const hWorker = fleet.addHost({
      url: 'https://ephem.example.ts.net',
      environmentId: 't3-r4-worker',
      label: 'ephem',
      online: false,
    });

    const core = new HubCore({
      config,
      dnsLookup,
      t3Client: fleet,
      tailscaledStatusFn: async () => 'Running',
      nowFn: () => nowMs,
    });

    try {
      const envOnline = await seedEnv18(core, hOnline, { id: 'env-r4-online', trustTier: 'core' });
      await seedEnv18(core, hOff1, { id: 'env-r4-off1', trustTier: 'core', online: false });
      await seedEnv18(core, hOff2, { id: 'env-r4-off2', trustTier: 'core', online: false });
      await seedEnv18(core, hOff3, { id: 'env-r4-off3', trustTier: 'core', online: false });
      const envWorker = await seedEnv18(core, hWorker, {
        id: 'env-r4-worker',
        trustTier: 'worker',
        lifecycle: 'ephemeral',
        reapAfterMinutes: 15,
        online: false,
      });

      // Mark worker offline 30 minutes ago (> reap_after_minutes = 15)
      core.db.updateEnvironmentOffline(
        envWorker.id,
        'probe_failed',
        new Date(nowMs - 30 * 60_000).toISOString(),
      );

      // 1. Full cycle: 4/5 (80%) probes fail -> partition guard skips auto-reap!
      const fullRes = await core.reconciler.reconcileNow({ actor: 'r4-full-outage' });
      assert.deepEqual(fullRes.reapedWorkers, []);
      assert.ok(core.db.getEnvironmentById(envWorker.id), 'Full cycle partition guard must spare worker');

      // 2. Targeted `{ envId }` cycle (e.g. worker join or single-env reconcile where totalProbed === 1):
      //    MUST ALSO skip auto-reap!
      const targetedRes = await core.reconciler.reconcileNow({
        envId: envOnline.id,
        actor: 'r4-targeted',
      });
      assert.equal(targetedRes.probedHosts, 1);
      assert.deepEqual(targetedRes.reapedWorkers, []);
      assert.ok(
        core.db.getEnvironmentById(envWorker.id),
        'Targeted { envId } cycle MUST NOT reap ephemeral workers!',
      );
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('R-5: SIGTERM (stopping) mid-decommission preserves decommissioning env without deleting, and next cycle finishes cleanup + delete', async () => {
    const tmpDir = makeTempDir('t3-hub-r5-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const dnsLookup: DnsLookupFn = async () => [{ address: '100.88.5.1', family: 4 }];

    const fleet = new Stage18SimClient();
    const p1Host = fleet.addHost({
      url: 'https://peer1.example.ts.net',
      environmentId: 't3-r5-p1',
      label: 'peer1',
    });
    const p2Host = fleet.addHost({
      url: 'https://peer2.example.ts.net',
      environmentId: 't3-r5-p2',
      label: 'peer2',
    });
    const xHost = fleet.addHost({
      url: 'https://target-x.example.ts.net',
      environmentId: 't3-r5-x',
      label: 'target-x',
    });

    const core1 = new HubCore({ config, dnsLookup, t3Client: fleet });
    let envXId = '';
    try {
      await seedEnv18(core1, p1Host, { id: 'env-r5-p1', trustTier: 'core' });
      await seedEnv18(core1, p2Host, { id: 'env-r5-p2', trustTier: 'core' });
      const envX = await seedEnv18(core1, xHost, { id: 'env-r5-x', trustTier: 'core' });
      envXId = envX.id;

      // Converge full mesh so P1 and P2 both hold outbound credentials from X and inbound links to X
      await core1.reconciler.reconcileNow({ actor: 'r5-converge' });
      assert.ok(p1Host.peerLinks.some((l) => l.environmentId === xHost.environmentId));
      assert.ok(p2Host.peerLinks.some((l) => l.environmentId === xHost.environmentId));

      // Trigger stopping (simulating SIGTERM) as soon as the FIRST peer's unlinkPeer runs!
      let stopTriggered = false;
      const triggerStop = () => {
        if (!stopTriggered) {
          stopTriggered = true;
          void core1.reconciler.stop();
        }
      };
      p1Host.onUnlinkPeer = triggerStop;
      p2Host.onUnlinkPeer = triggerStop;

      const freshX = core1.db.getEnvironmentById(envX.id)!;
      await core1.reconciler.unlinkInboundAndRemoveEnvironment(
        freshX,
        OWNER_ACTOR.id,
        'env.delete',
      );

      // R-5: envX MUST STILL EXIST in `decommissioning` status with mesh_enabled = 0!
      const afterStopX = core1.db.getEnvironmentById(envX.id);
      assert.ok(afterStopX, 'Env MUST NOT be deleted when stopping interrupted peer cleanup');
      assert.equal(afterStopX.status, 'decommissioning');
      assert.equal(afterStopX.mesh_enabled, 0);
      assert.ok(
        core1.db
          .listAuditLog({ limit: 20 })
          .some((a) => a.action === 'env.delete.paused_stopping' && a.target === envX.id),
        'Must audit paused_stopping when decommission is interrupted by SIGTERM',
      );
    } finally {
      await core1.close();
    }

    // Restart HubCore against the SAME DB -> next cycle MUST resume decommission, clean up P2, and delete X!
    p1Host.onUnlinkPeer = undefined;
    p2Host.onUnlinkPeer = undefined;
    const core2 = new HubCore({ config, dnsLookup, t3Client: fleet });
    try {
      await core2.reconciler.reconcileNow({ actor: 'r5-resume-after-restart' });

      assert.equal(
        core2.db.getEnvironmentById(envXId),
        null,
        'Resumed decommission MUST delete env after all remaining peers are cleaned up',
      );
      assert.equal(
        p1Host.peerLinks.some((l) => l.environmentId === xHost.environmentId),
        false,
        'P1 must have no remaining link to X',
      );
      assert.equal(
        p2Host.peerLinks.some((l) => l.environmentId === xHost.environmentId),
        false,
        'P2 must have no remaining link to X after resume',
      );
      assert.equal(
        p2Host.clientSessions.some((s) => {
          const client = s['client'] as Record<string, unknown> | undefined;
          return typeof client?.['label'] === 'string' && client['label'].includes('target-x');
        }),
        false,
        'P2 must have zero orphaned outbound credentials from X after resume',
      );
    } finally {
      await core2.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('R-6 + R-7: install-lxc.sh runs DB ops as $SERVICE_USER without readOnly:true + chown, refuses unsafe/repo paths, requires marker, stages templates to mktemp, and handles ERR rollback', () => {
    const installPath = path.join(REPO_ROOT, 'deploy', 'lxc', 'install-lxc.sh');
    const revertPath = path.join(REPO_ROOT, 'deploy', 'lxc', 'REVERT.md');

    execFileSync('bash', ['-n', installPath]);
    const installSrc = fs.readFileSync(installPath, 'utf8');
    const revertSrc = fs.readFileSync(revertPath, 'utf8');

    // R-6: Both SQLite snippets run as $SERVICE_USER without { readOnly: true }, plus chown/chmod belt-and-braces!
    assert.equal(
      installSrc.includes('readOnly: true'),
      false,
      'install-lxc.sh MUST NOT open hub.db with { readOnly: true } (leaves root-owned WAL/SHM)',
    );
    assert.ok(
      installSrc.includes('runuser -u "$SERVICE_USER" -- env T3_DB_SRC="$DB_FILE" T3_DB_DST="$backup_file"'),
      'Pre-upgrade VACUUM INTO must run as $SERVICE_USER',
    );
    assert.ok(
      installSrc.includes('runuser -u "$SERVICE_USER" -- env T3_DB_SRC="$DB_FILE" "$NODE_BIN"'),
      'has_registered_passkey must run as $SERVICE_USER',
    );
    assert.ok(
      installSrc.includes('chown "${SERVICE_USER}:${SERVICE_GROUP}" "$DB_FILE" "${DB_FILE}-wal" "${DB_FILE}-shm"'),
      'install-lxc.sh must enforce WAL/SHM ownership belt-and-braces',
    );
    assert.equal(
      /new DatabaseSync\([^)]*readOnly/.test(revertSrc),
      false,
      'REVERT.md manual backup must NOT open DatabaseSync with readOnly: true',
    );
    assert.ok(revertSrc.includes('runuser -u t3hub'), 'REVERT.md manual backup must run as t3hub');

    // R-6 real node:sqlite WAL check: opening read-write + VACUUM INTO + close leaves zero -wal/-shm files!
    const walTmp = makeTempDir('t3-hub-r6-wal-');
    try {
      const dbFile = path.join(walTmp, 'hub.db');
      const bakFile = path.join(walTmp, 'hub.db.backup');
      const masterKey = crypto.randomBytes(32);
      const hdb = new HubDatabase(dbFile, masterKey);
      hdb.close();

      // Open WITHOUT { readOnly: true } and VACUUM INTO (matching install-lxc.sh)
      const sdb = new DatabaseSync(dbFile);
      sdb.exec(`VACUUM INTO '${bakFile.replace(/'/g, "''")}'`);
      sdb.close();
      assert.equal(fs.existsSync(`${dbFile}-wal`), false, 'RW close must checkpoint and unlink -wal');
      assert.equal(fs.existsSync(`${dbFile}-shm`), false, 'RW close must unlink -shm');
      assert.ok(fs.existsSync(bakFile), 'Backup file must be created');
    } finally {
      fs.rmSync(walTmp, { recursive: true, force: true });
    }

    // R-7: Structural checks for set -E, ActiveState check (never invalid is-activating), template mktemp staging, ERR rollback trap, and marker
    assert.ok(/^set -Eeuo pipefail$/m.test(installSrc), 'install-lxc.sh must enable errtrace via set -Eeuo pipefail');
    assert.equal(
      installSrc.includes('is-activating'),
      false,
      'install-lxc.sh MUST NOT call invalid systemctl is-activating',
    );
    assert.ok(
      installSrc.includes('systemctl show -p ActiveState --value "$SERVICE_NAME"'),
      'install-lxc.sh must query ActiveState via systemctl show',
    );
    assert.ok(installSrc.includes('mktemp -d'), 'install-lxc.sh must stage templates into mktemp -d');
    assert.ok(installSrc.includes('trap rollback_on_upgrade_err ERR'), 'install-lxc.sh must install ERR rollback trap');
    assert.ok(installSrc.includes('perform_rollback()'), 'install-lxc.sh must define perform_rollback');
    assert.ok(installSrc.includes('fail_with_rollback'), 'install-lxc.sh must route post-stop fatal exits through fail_with_rollback');
    assert.ok(installSrc.includes('INSTALL_MARKER=".t3-hub-install"'));

    // R-7 behavioral test: stubbed systemctl in scratch PATH returning activating / reloading / inactive
    const stubTmp = makeTempDir('t3-hub-r7-systemctl-');
    try {
      const stubBin = path.join(stubTmp, 'bin');
      const stubTarget = path.join(stubTmp, 'install-target');
      fs.mkdirSync(stubBin, { recursive: true });
      const stubSystemctl = path.join(stubBin, 'systemctl');
      fs.writeFileSync(
        stubSystemctl,
        `#!/usr/bin/env bash
if [ "$1" = "show" ] && [ "$2" = "-p" ] && [ "$3" = "ActiveState" ] && [ "$4" = "--value" ]; then
  printf '%s\\n' "\${STUB_ACTIVE_STATE:-inactive}"
  exit 0
fi
exit 0
`,
        { mode: 0o755 },
      );

      for (const activeState of ['activating', 'reloading', 'active']) {
        const out = execFileSync(
          'bash',
          [installPath, '--dry-run', '--app-dir', stubTarget],
          {
            encoding: 'utf8',
            env: {
              ...process.env,
              PATH: `${stubBin}:${process.env['PATH'] ?? '/usr/bin:/bin'}`,
              STUB_ACTIVE_STATE: activeState,
            },
          },
        );
        assert.ok(
          out.includes(`detected t3-hub.service ActiveState=${activeState}; would run: systemctl stop t3-hub.service`),
          `install-lxc.sh must detect ActiveState=${activeState} and plan to stop the service`,
        );
      }

      const inactiveOut = execFileSync(
        'bash',
        [installPath, '--dry-run', '--app-dir', stubTarget],
        {
          encoding: 'utf8',
          env: {
            ...process.env,
            PATH: `${stubBin}:${process.env['PATH'] ?? '/usr/bin:/bin'}`,
            STUB_ACTIVE_STATE: 'inactive',
          },
        },
      );
      assert.equal(
        inactiveOut.includes('would run: systemctl stop t3-hub.service'),
        false,
        'install-lxc.sh must NOT stop service when ActiveState=inactive',
      );
    } finally {
      fs.rmSync(stubTmp, { recursive: true, force: true });
    }

    // R-7 behavioral tests via bash --dry-run
    const expectExit2 = (appDir: string, label: string) => {
      assert.throws(
        () =>
          execFileSync('bash', [installPath, '--dry-run', '--app-dir', appDir], {
            stdio: 'pipe',
          }),
        (err: unknown) =>
          typeof err === 'object' &&
          err !== null &&
          'status' in err &&
          (err as { status?: number }).status === 2,
        `install-lxc.sh MUST exit 2 for ${label} (${appDir})`,
      );
    };

    // Refuse REPO_ROOT == APP_DIR and parent of REPO_ROOT
    expectExit2(REPO_ROOT, 'REPO_ROOT == APP_DIR');
    expectExit2(path.dirname(REPO_ROOT), 'REPO_ROOT inside APP_DIR');
    // Refuse single-component paths & system roots & /home/<user>
    expectExit2('/opt', '1-component /opt');
    expectExit2('/srv', '1-component /srv');
    expectExit2('/var/lib', '/var/lib');
    expectExit2('/usr/local/t3-hub', '/usr/*');
    expectExit2('/etc/t3-hub', '/etc/*');
    expectExit2('/home/alice', '/home/<user> depth <= 2');

    // Marker enforcement on existing directories
    const markerTmp = makeTempDir('t3-hub-r7-marker-');
    try {
      const foreignDir = path.join(markerTmp, 'foreign-app');
      fs.mkdirSync(foreignDir, { recursive: true });
      fs.writeFileSync(path.join(foreignDir, 'important.txt'), 'do not wipe');
      expectExit2(foreignDir, 'existing dir without .t3-hub-install marker');

      const markedDir = path.join(markerTmp, 'marked-app');
      fs.mkdirSync(markedDir, { recursive: true });
      fs.writeFileSync(path.join(markedDir, '.t3-hub-install'), 't3-hub-install\n');
      const okMarked = execFileSync(
        'bash',
        [installPath, '--dry-run', '--app-dir', markedDir],
        { encoding: 'utf8' },
      );
      assert.ok(okMarked.includes('mktemp -d'));

      const preMarkerDir = path.join(markerTmp, 'pre-marker-t3hub');
      fs.mkdirSync(path.join(preMarkerDir, 'src', 'core'), { recursive: true });
      fs.writeFileSync(path.join(preMarkerDir, 'package.json'), '{"name": "t3-hub"}\n');
      fs.writeFileSync(path.join(preMarkerDir, 'src', 'core', 'hub-core.ts'), '// stub\n');
      const okPreMarker = execFileSync(
        'bash',
        [installPath, '--dry-run', '--app-dir', preMarkerDir],
        { encoding: 'utf8' },
      );
      assert.ok(okPreMarker.includes('pre-marker t3-hub installation'));
    } finally {
      fs.rmSync(markerTmp, { recursive: true, force: true });
    }
  });

  it('P2 Cleanups (H-13, H-16, H-11, owner-route remove): per-env probe cooldown, revoke_batch ownership check, agent cannot remove owner route, and Docker CLI smoke checks + compose ARG forwarding', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-');
    const nowMs = Date.parse('2026-06-01T12:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: false,
      probeCooldownMs: 10_000,
    });
    const dnsLookup: DnsLookupFn = async () => [{ address: '100.88.8.1', family: 4 }];
    const whois = makeMockWhoIs({
      '100.88.8.1': {
        peerIp: '100.88.8.1',
        nodeStableId: 'stable-p2-host',
        nodeName: 'p2.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
    });

    const fleet = new Stage18SimClient();
    const hostP2 = fleet.addHost({
      url: 'https://p2.example.ts.net',
      environmentId: 't3-p2-host',
      label: 'p2-host',
    });
    fleet.addRoute('https://p2-owner-alt.example.ts.net:7443', {
      hostUrl: hostP2.url,
      environmentId: 't3-p2-host',
      label: 'p2-host',
    });
    fleet.addRoute('https://p2-agent-alt.example.ts.net:7443', {
      hostUrl: hostP2.url,
      environmentId: 't3-p2-host',
      label: 'p2-host',
    });

    const core = new HubCore({ config, whois, dnsLookup, t3Client: fleet, nowFn: () => nowMs });
    try {
      const envP2 = await seedEnv18(core, hostP2, {
        id: 'env-p2-1',
        trustTier: 'workstation',
        tailscaleStableId: 'stable-p2-host',
      });

      const ownerRoute = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envP2.id,
          url: 'https://p2-owner-alt.example.ts.net:7443',
          purpose: 'mesh',
          priority: 15,
        })
      ).endpoint;
      const agentRoute = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', AGENT_ORCH, {
          id: envP2.id,
          url: 'https://p2-agent-alt.example.ts.net:7443',
          purpose: 'mesh',
          priority: 20,
        })
      ).endpoint;

      // 1. H-13 P2: Probing a single endpointId puts the ENTIRE envId on cooldown (probing 'all' or another endpointId -> 429)!
      await core.execute('env.endpoint.probe', AGENT_ORCH, {
        id: envP2.id,
        endpointId: ownerRoute.id,
      });
      await assert.rejects(
        () => core.execute('env.endpoint.probe', AGENT_ORCH, { id: envP2.id }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 429 && err.code === 'probe_cooldown_active',
      );
      await assert.rejects(
        () =>
          core.execute('env.endpoint.probe', AGENT_ORCH, {
            id: envP2.id,
            endpointId: agentRoute.id,
          }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 429 && err.code === 'probe_cooldown_active',
      );

      // 2. Stage 18 P2: Agent token CANNOT remove owner-added/owner-approved route (403), CAN remove its own pending route!
      await assert.rejects(
        () =>
          core.execute('env.endpoint.remove', AGENT_ORCH, {
            id: envP2.id,
            endpointId: ownerRoute.id,
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'owner_route_remove_forbidden',
      );
      const removedOwn = await core.execute<{ deleted: boolean }>(
        'env.endpoint.remove',
        AGENT_ORCH,
        {
          id: envP2.id,
          endpointId: agentRoute.id,
        },
      );
      assert.equal(removedOwn.deleted, true);

      // 3. H-16 P2: onboard.revoke_batch enforces created_by ownership for agent-token callers (owners can revoke any!)
      const ownerMint = await core.execute<{
        links: Array<{ envId: string; pairingLinkId: string }>;
      }>('onboard.mint', OWNER_ACTOR, {
        deviceName: 'Owner Laptop',
        surface: 'desktop',
        scopeProfile: 'operate',
        environmentIds: [envP2.id],
      });
      const agentMint = await core.execute<{
        links: Array<{ envId: string; pairingLinkId: string }>;
      }>('onboard.mint', AGENT_ORCH, {
        deviceName: 'Agent Device',
        surface: 'browser',
        scopeProfile: 'read-only',
        environmentIds: [envP2.id],
      });

      const ownerLink = ownerMint.links[0]!;
      const agentLink = agentMint.links[0]!;

      // Agent CANNOT revoke owner-minted link -> 403 pairing_link_not_owned_by_actor
      await assert.rejects(
        () =>
          core.execute('onboard.revoke_batch', AGENT_ORCH, {
            links: [{ envId: ownerLink.envId, pairingLinkId: ownerLink.pairingLinkId }],
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'pairing_link_not_owned_by_actor',
      );

      // Different agent CANNOT revoke AGENT_ORCH's minted link -> 403 pairing_link_not_owned_by_actor
      await assert.rejects(
        () =>
          core.execute('onboard.revoke_batch', AGENT_OTHER, {
            links: [{ envId: agentLink.envId, pairingLinkId: agentLink.pairingLinkId }],
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'pairing_link_not_owned_by_actor',
      );

      // Minting agent CAN revoke its own link
      const ownRevoke = await core.execute<{ revokedCount: number }>(
        'onboard.revoke_batch',
        AGENT_ORCH,
        { links: [{ envId: agentLink.envId, pairingLinkId: agentLink.pairingLinkId }] },
      );
      assert.equal(ownRevoke.revokedCount, 1);

      // Owner CAN revoke any hub-minted link
      const ownerRevoke = await core.execute<{ revokedCount: number }>(
        'onboard.revoke_batch',
        OWNER_ACTOR,
        { links: [{ envId: ownerLink.envId, pairingLinkId: ownerLink.pairingLinkId }] },
      );
      assert.equal(ownerRevoke.revokedCount, 1);

      // 4. H-11 P2: Dockerfile CLI --version smoke checks + compose ARG forwarding
      const dockerfile = fs.readFileSync(
        path.join(REPO_ROOT, 'docker', 't3-worker', 'Dockerfile'),
        'utf8',
      );
      assert.ok(dockerfile.includes('claude --version'));
      assert.ok(dockerfile.includes('codex --version'));
      assert.ok(dockerfile.includes('opencode --version'));

      for (const composeFile of [
        'docker-compose.ephemeral.yml',
        'docker-compose.persistent.yml',
      ]) {
        const compose = fs.readFileSync(
          path.join(REPO_ROOT, 'docker', 't3-worker', composeFile),
          'utf8',
        );
        assert.ok(compose.includes('T3_SHA256_X64:'), `${composeFile} must forward T3_SHA256_X64`);
        assert.ok(compose.includes('T3_SHA256_ARM64:'), `${composeFile} must forward T3_SHA256_ARM64`);
        assert.ok(compose.includes('CLAUDE_CODE_VERSION:'), `${composeFile} must forward CLAUDE_CODE_VERSION`);
        assert.ok(compose.includes('CODEX_VERSION:'), `${composeFile} must forward CODEX_VERSION`);
        assert.ok(compose.includes('OPENCODE_VERSION:'), `${composeFile} must forward OPENCODE_VERSION`);
      }
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
