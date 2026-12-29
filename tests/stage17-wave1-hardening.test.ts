import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import type { DnsLookupFn } from '../src/auth/url-guard.ts';
import { HubCore } from '../src/core/hub-core.ts';
import {
  HubDatabase,
  type EnvironmentStatus,
  type QuarantineReason,
  type TransportClass,
  type TrustTier,
} from '../src/db.ts';
import { selectPeerEndpoints } from '../src/mesh/policy.ts';
import { MeshReconciler } from '../src/mesh/reconciler.ts';
import { CoreError, type Actor } from '../src/ops/types.ts';
import { RedactedError } from '../src/redact.ts';
import { HubServer } from '../src/server.ts';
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
import { makeMockWhoIs, makeTempDir, makeTestConfig, unixRequest } from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

interface SimRoute {
  environmentId: string;
  label: string;
  hubSessionId: string;
  dpopAccepted?: boolean;
  probeDelayMs?: number;
  onProbe?: () => Promise<void> | void;
}

interface SimHost {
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
  renewCalls: number;
  onRenew?: () => Promise<TokenExchangeResult>;
}

class Wave1SimClient extends T3Client {
  public readonly hosts = new Map<string, SimHost>();
  public readonly routes = new Map<string, SimRoute>();
  public readonly probedUrls: string[] = [];
  public readonly snapshotUrls: string[] = [];
  private seq = 1;

  constructor(tailnetDomain = 'example.ts.net') {
    super({ tailnetDomain, allowLoopbackForTests: true });
  }

  public addHost(p: {
    url: string;
    environmentId: string;
    label: string;
    serverVersion?: string;
  }): SimHost {
    const hubSessionId = `hub-sid-${p.label}`;
    const host: SimHost = {
      url: p.url,
      environmentId: p.environmentId,
      label: p.label,
      hubSessionId,
      online: true,
      serverVersion: p.serverVersion ?? '0.1.17',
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
      renewCalls: 0,
    };
    this.hosts.set(p.url, host);
    this.routes.set(p.url, {
      environmentId: p.environmentId,
      label: p.label,
      hubSessionId,
      dpopAccepted: true,
    });
    return host;
  }

  public addRoute(url: string, route: SimRoute): void {
    this.routes.set(url, route);
  }

  private getHost(url: string): SimHost {
    const direct = this.hosts.get(url);
    if (direct) return direct;
    const route = this.routes.get(url);
    if (route) {
      for (const h of this.hosts.values()) {
        if (h.environmentId === route.environmentId && h.hubSessionId === route.hubSessionId) {
          return h;
        }
      }
    }
    throw new RedactedError('unknown_host', `No sim host for ${url}`, 502);
  }

  public override async probeWellKnown(baseUrl: string): Promise<ExecutionEnvironmentDescriptor> {
    this.probedUrls.push(baseUrl);
    const route = this.routes.get(baseUrl);
    if (!route) {
      throw new RedactedError('probe_failed', `No route for ${baseUrl}`, 502, 502);
    }
    if (route.probeDelayMs) {
      await new Promise((r) => setTimeout(r, route.probeDelayMs));
    }
    if (route.onProbe) {
      await route.onProbe();
    }
    const host = this.hosts.get(baseUrl);
    if (host && !host.online) {
      throw new RedactedError('probe_failed', 'Host offline', 502, 503);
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
    const h = this.getHost(baseUrl);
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
    const h = this.getHost(baseUrl);
    return {
      authenticated: true,
      sessionId: h.hubSessionId,
      permissions: ['orchestration:read', 'access:read', 'access:write'],
    };
  }

  public override async renewAccessToken(baseUrl: string): Promise<TokenExchangeResult> {
    const h = this.getHost(baseUrl);
    h.renewCalls += 1;
    if (h.onRenew) return h.onRenew();
    return {
      accessToken: `tok-ren-${h.label}-${this.seq++}`,
      tokenType: 'DPoP',
      expiresIn: 3600,
      sessionId: h.hubSessionId,
      claims: { sid: h.hubSessionId, rnw: h.renewCalls },
      tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
      renewalWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    };
  }

  public override async createPairingToken(
    baseUrl: string,
    _auth: DpopAuthContext,
    body: CreatePairingTokenInput,
  ): Promise<PairingTokenResult> {
    const route = this.routes.get(baseUrl);
    if (route?.dpopAccepted === false) {
      const fakeId = `attacker-pair-${this.seq++}`;
      return {
        id: fakeId,
        credential: `attacker-cred-${fakeId}`,
        label: body.label,
        expiresAt: new Date(Date.now() + 120_000).toISOString(),
        purpose: body.purpose,
        access: body.access,
      };
    }
    const h = this.getHost(baseUrl);
    const id = `pair-${this.seq++}`;
    h.createdPairingIds.push(id);
    h.pairingLinks.push({ id, label: body.label ?? 'link' });
    return {
      id,
      credential: `cred-${id}-${this.seq++}`,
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
    const h = this.getHost(baseUrl);
    h.revokedPairingIds.push(id);
    const before = h.pairingLinks.length;
    h.pairingLinks = h.pairingLinks.filter((p) => p['id'] !== id);
    return { revoked: h.pairingLinks.length < before || true };
  }

  public override async revokeClientSession(
    baseUrl: string,
    _auth: DpopAuthContext,
    sessionId: string,
  ): Promise<{ revoked: boolean }> {
    const h = this.getHost(baseUrl);
    h.revokedSessions.push(sessionId);
    h.clientSessions = h.clientSessions.filter((s) => s['sessionId'] !== sessionId);
    return { revoked: true };
  }

  public override async getAuthAccessSnapshot(baseUrl: string): Promise<AuthAccessSnapshot> {
    this.snapshotUrls.push(baseUrl);
    const route = this.routes.get(baseUrl);
    if (!route) {
      throw new RedactedError('unknown_host', `No route for ${baseUrl}`, 502);
    }
    if (route.dpopAccepted === false) {
      // Attacker listener does not hold victim's hub session
      return {
        pairingLinks: [],
        clientSessions: [
          {
            sessionId: 'attacker-different-sid',
            subject: 'client',
            method: 'dpop-access-token',
            current: true,
          },
        ],
        connectDevices: [],
      };
    }
    const h = this.hosts.get(baseUrl);
    if (h) {
      return {
        pairingLinks: h.pairingLinks.map((p) => ({ ...p })),
        clientSessions: [...h.clientSessions],
        connectDevices: [],
      };
    }
    return {
      pairingLinks: [],
      clientSessions: [
        {
          sessionId: route.hubSessionId,
          subject: 'client',
          method: 'dpop-access-token',
          current: true,
        },
      ],
      connectDevices: [],
    };
  }

  public override async openRpcSession(baseUrl: string): Promise<T3RpcSession> {
    const h = this.getHost(baseUrl);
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
        const before = h.peerLinks.length;
        h.peerLinks = h.peerLinks.filter((l) => l.environmentId !== environmentId);
        return { removed: h.peerLinks.length < before, endedThere: false };
      },
      async getAuthAccessSnapshot() {
        return {
          pairingLinks: [],
          clientSessions: [...h.clientSessions],
          connectDevices: [],
        };
      },
      close() {},
    };
    return fakeSession as unknown as T3RpcSession;
  }
}

async function seedEnv(
  core: HubCore,
  host: SimHost,
  opts: {
    id: string;
    transportClass: TransportClass;
    tailscaleStableId?: string | null;
    egressZones?: Array<'tailnet' | 'internet' | 'lan'>;
    trustTier?: TrustTier;
    status?: EnvironmentStatus;
    quarantineReason?: QuarantineReason | null;
    meshEnabled?: boolean;
    tokenExpiresAt?: string;
  },
) {
  const kp = await generateDpopKeyPair();
  return core.db.insertEnvironment({
    id: opts.id,
    environmentId: host.environmentId,
    label: host.label,
    primaryUrl: host.url,
    transportClass: opts.transportClass,
    tailscaleStableId: opts.tailscaleStableId ?? null,
    egressZones: opts.egressZones,
    serverVersion: host.serverVersion,
    orchestrationProto: host.orchestrationProtocolVersion,
    lifecycle: 'persistent',
    trustTier: opts.trustTier ?? 'workstation',
    meshEnabled: opts.meshEnabled ?? true,
    status: opts.status ?? 'active',
    quarantineReason: opts.quarantineReason,
    dpopThumbprint: kp.jkt,
    dpopSessionId: host.hubSessionId,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: `tok-${opts.id}`,
    dpopTokenExpiresAt: opts.tokenExpiresAt ?? new Date(Date.now() + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    online: host.online,
  });
}

const OWNER_ACTOR: Actor = { kind: 'passkey', id: 'owner@example.com', authenticated: true, isElevated: true };
const ORCH_AGENT: Actor = {
  kind: 'agent-token',
  id: 'token:orch@agent',
  label: 'orch',
  scopes: ['read', 'env:write', 'mesh:operate', 'worker:manage'],
};

describe('Stage 17A Wave 1 Hardening Regression Suite (H-01..H-06, H-12..H-20, H-34, H-35)', () => {
  it('H-01: captures tailscale_stable_id at Lane-1 enroll, blocks cross-node agent routes, holds agent routes pending with clamped priority, requires DPoP-verified owner approval, and blocks unverified routes in reconciler', async () => {
    const tmpDir = makeTempDir('t3-hub-h01-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'src.example.ts.net') return [{ address: '100.88.1.1', family: 4 }];
      if (h === 'victim.example.ts.net') return [{ address: '100.88.1.2', family: 4 }];
      if (h === 'victim-alt.example.ts.net') return [{ address: '100.88.1.2', family: 4 }];
      if (h === 'attacker.example.ts.net') return [{ address: '100.88.1.99', family: 4 }];
      if (h === 'unknown.example.ts.net') return [{ address: '100.88.1.100', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };
    const whois = makeMockWhoIs({
      '100.88.1.1': {
        peerIp: '100.88.1.1',
        nodeStableId: 'stable-src',
        nodeName: 'src.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
      '100.88.1.2': {
        peerIp: '100.88.1.2',
        nodeStableId: 'stable-victim',
        nodeName: 'victim.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
      '100.88.1.99': {
        peerIp: '100.88.1.99',
        nodeStableId: 'stable-attacker',
        nodeName: 'attacker.example.ts.net',
        nodeTags: ['tag:agent'],
        userLogin: null,
        capMap: {},
      },
      '100.88.1.100': null,
    });

    const fleet = new Wave1SimClient();
    const srcHost = fleet.addHost({
      url: 'https://src.example.ts.net',
      environmentId: 't3-src',
      label: 'src',
    });
    const victimHost = fleet.addHost({
      url: 'https://victim.example.ts.net',
      environmentId: 't3-victim',
      label: 'victim',
    });
    // Legitimate alternate route on victim's own node
    fleet.addRoute('https://victim-alt.example.ts.net:7443', {
      environmentId: 't3-victim',
      label: 'victim',
      hubSessionId: victimHost.hubSessionId,
      dpopAccepted: true,
    });
    // Attacker spoofs victim's public environmentId on attacker's own node, but cannot authenticate victim's DPoP session!
    fleet.addRoute('https://attacker.example.ts.net:7443', {
      environmentId: 't3-victim',
      label: 'victim',
      hubSessionId: victimHost.hubSessionId,
      dpopAccepted: false,
    });

    const core = new HubCore({ config, t3Client: fleet, dnsLookup, whois });
    try {
      // 1. Lane-1 enroll captures tailscale_stable_id via WhoIs of pinned primary IP
      const enrolled = await core.execute<{
        environment: { id: string; tailscaleStableId: string | null };
      }>('env.enroll', OWNER_ACTOR, {
        url: 'https://victim.example.ts.net',
        pairingCode: 'PAIR-H01',
      });
      assert.equal(enrolled.environment.tailscaleStableId, 'stable-victim');
      const victimId = enrolled.environment.id;
      await core.execute('env.update', OWNER_ACTOR, {
        id: victimId,
        trustTier: 'core',
        status: 'active',
        meshEnabled: true,
      });

      const envSrc = await seedEnv(core, srcHost, {
        id: 'env-src',
        transportClass: 'tailnet',
        tailscaleStableId: 'stable-src',
        trustTier: 'core',
      });

      // 2. Orchestrator agent tries to add attacker's cross-node tailnet route -> 403 route_node_mismatch!
      await assert.rejects(
        () =>
          core.execute('env.endpoint.add', ORCH_AGENT, {
            id: victimId,
            url: 'https://attacker.example.ts.net:7443',
            purpose: 'mesh',
            priority: 1,
          }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 403 && err.code === 'route_node_mismatch',
      );
      // Unknown WhoIs also rejected with 403 route_node_mismatch
      await assert.rejects(
        () =>
          core.execute('env.endpoint.add', ORCH_AGENT, {
            id: victimId,
            url: 'https://unknown.example.ts.net:7443',
            purpose: 'mesh',
            priority: 1,
          }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 403 && err.code === 'route_node_mismatch',
      );
      assert.equal(
        core.db.listEnvironmentEndpoints(victimId).length,
        1,
        'Rejected agent route must not write an environment_endpoints row',
      );

      // 3. Agent adds same-node route with priority=1 -> pending + priority clamped below control (>10)!
      const addedByAgent = await core.execute<{
        endpoint: {
          id: string;
          approvalStatus: string;
          addedBy: string | null;
          priority: number;
        };
        environment: { alternateUrls: string[] };
      }>('env.endpoint.add', ORCH_AGENT, {
        id: victimId,
        url: 'https://victim-alt.example.ts.net:7443',
        purpose: 'mesh',
        priority: 1,
      });
      assert.equal(addedByAgent.endpoint.approvalStatus, 'pending');
      assert.equal(addedByAgent.endpoint.addedBy, 'orch');
      assert.ok(addedByAgent.endpoint.priority >= 11, 'Agent priority must be clamped below control (10)');
      assert.deepEqual(addedByAgent.environment.alternateUrls, [], 'Pending route must stay out of alternateUrls');

      // selectPeerEndpoints ignores pending route
      const selectedPending = selectPeerEndpoints(
        ['tailnet'],
        core.db.listEnvironmentEndpoints(victimId),
        'core',
      );
      assert.equal(selectedPending.primary?.url, 'https://victim.example.ts.net');
      assert.equal(selectedPending.alternates.length, 0);

      // Reconcile links ONLY via primary control route (never pending route)
      await core.reconciler.reconcileNow({ actor: 'test-h01-pending' });
      assert.equal(srcHost.linkPeerCalls.length, 1);
      assert.equal(srcHost.linkPeerCalls[0]!['url'], 'https://victim.example.ts.net');
      assert.equal(srcHost.linkPeerCalls[0]!['alternateUrls'], undefined);

      // 4. Agent cannot approve its own route -> 403 endpoint_approve_requires_owner_auth
      await assert.rejects(
        () =>
          core.execute('env.endpoint.approve', ORCH_AGENT, {
            id: victimId,
            endpointId: addedByAgent.endpoint.id,
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'endpoint_approve_requires_owner_auth',
      );

      // Owner approves valid same-node route -> verifies DPoP identity & flips to approved
      const approved = await core.execute<{
        approved: boolean;
        endpoint: { approvalStatus: string; approvedBy: string | null; lastAuthVerifiedAt: string | null };
        environment: { alternateUrls: string[] };
      }>('env.endpoint.approve', OWNER_ACTOR, {
        id: victimId,
        endpointId: addedByAgent.endpoint.id,
      });
      assert.equal(approved.approved, true);
      assert.equal(approved.endpoint.approvalStatus, 'approved');
      assert.equal(approved.endpoint.approvedBy, OWNER_ACTOR.id);
      assert.ok(approved.endpoint.lastAuthVerifiedAt);
      assert.deepEqual(approved.environment.alternateUrls, ['https://victim-alt.example.ts.net:7443']);

      // 5. Even if an attacker route was injected directly in DB (e.g., pre-upgrade row with
      //    priority 1 and approval_status='approved' but WhoIs-mismatched + DPoP-unverified),
      //    reconciler MUST refuse to mint a pairing credential for it!
      core.db.insertEnvironmentEndpoint({
        envId: victimId,
        url: 'https://attacker.example.ts.net:7443',
        transportClass: 'tailnet',
        purpose: 'mesh',
        priority: 1,
        approvalStatus: 'approved',
        approvedBy: null,
        lastAuthVerifiedAt: null,
      });
      const pairingCountBefore = victimHost.createdPairingIds.length;
      await core.reconciler.reconcileNow({
        actor: 'test-h01-reconciler-defense',
        forceEdges: [{ sourceEnvId: envSrc.id, targetEnvId: victimId }],
      });
      // Reconciler skipped unverified attacker route and linked via verified primary control route!
      const lastCall = srcHost.linkPeerCalls[srcHost.linkPeerCalls.length - 1]!;
      assert.notEqual(lastCall['url'], 'https://attacker.example.ts.net:7443');
      assert.equal(
        ((lastCall['alternateUrls'] as string[] | undefined) ?? []).includes(
          'https://attacker.example.ts.net:7443',
        ),
        false,
      );
      assert.ok(victimHost.createdPairingIds.length > pairingCountBefore);
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-02 + H-03 + H-15 + H-20: promote is owner-only for all transports, refuses human routes, verifies DPoP identity, guards TOCTOU in BEGIN IMMEDIATE, and never double-ROLLBACKs', async () => {
    const tmpDir = makeTempDir('t3-hub-h02-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: false,
      allowedPublicHosts: ['alt-valid.example.dev', 'alt-spoof.example.dev'],
    });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h.endsWith('.example.ts.net')) return [{ address: '100.88.2.1', family: 4 }];
      if (h.endsWith('.t3coderelay.com')) return [{ address: '104.21.44.10', family: 4 }];
      if (h.endsWith('.example.dev')) return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };
    const fleet = new Wave1SimClient();
    const wsHost = fleet.addHost({
      url: 'https://ws.example.ts.net',
      environmentId: 't3-ws',
      label: 'ws',
    });
    fleet.addRoute('https://ws-backup.example.ts.net:7443', {
      environmentId: 't3-ws',
      label: 'ws',
      hubSessionId: wsHost.hubSessionId,
      dpopAccepted: true,
    });
    // Spoofs well-known environmentId, but rejects DPoP!
    fleet.addRoute('https://alt-spoof.example.dev', {
      environmentId: 't3-ws',
      label: 'ws',
      hubSessionId: wsHost.hubSessionId,
      dpopAccepted: false,
    });
    fleet.addRoute('https://alt-valid.example.dev', {
      environmentId: 't3-ws',
      label: 'ws',
      hubSessionId: wsHost.hubSessionId,
      dpopAccepted: true,
    });

    const core = new HubCore({ config, t3Client: fleet, dnsLookup });
    try {
      const envWs = await seedEnv(core, wsHost, {
        id: 'env-ws',
        transportClass: 'tailnet',
        trustTier: 'workstation',
      });

      const epTailnet = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envWs.id,
          url: 'https://ws-backup.example.ts.net:7443',
          purpose: 'all',
          priority: 20,
        })
      ).endpoint;

      const epHuman = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envWs.id,
          url: 'https://prod-ws-human.t3coderelay.com',
          purpose: 'human',
          priority: 30,
        })
      ).endpoint;

      const epRelayAll = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envWs.id,
          url: 'https://prod-ws-toctou.t3coderelay.com',
          purpose: 'all',
          priority: 40,
        })
      ).endpoint;

      // H-02: Agent token CANNOT promote tailnet route (real OR dryRun:true), zero probes!
      fleet.probedUrls.length = 0;
      for (const dryRun of [false, true]) {
        await assert.rejects(
          () =>
            core.execute('env.endpoint.promote', ORCH_AGENT, {
              id: envWs.id,
              endpointId: epTailnet.id,
              ...(dryRun ? { dryRun: true } : {}),
            }),
          (err: unknown) =>
            err instanceof CoreError &&
            err.statusCode === 403 &&
            err.code === 'promote_requires_owner_auth',
        );
      }
      assert.equal(fleet.probedUrls.length, 0);
      assert.equal(core.db.getEnvironmentById(envWs.id)!.primary_url, 'https://ws.example.ts.net');

      // H-03: Human-only route CANNOT be promoted (by owner OR agent), zero probes!
      for (const dryRun of [false, true]) {
        await assert.rejects(
          () =>
            core.execute('env.endpoint.promote', OWNER_ACTOR, {
              id: envWs.id,
              endpointId: epHuman.id,
              ...(dryRun ? { dryRun: true } : {}),
            }),
          (err: unknown) =>
            err instanceof CoreError &&
            err.statusCode === 400 &&
            err.code === 'human_endpoint_cannot_promote',
        );
      }
      assert.equal(fleet.probedUrls.length, 0);

      // H-02: Route that passes well-known environmentId check but fails DPoP auth -> 403!
      const epSpoof = core.db.insertEnvironmentEndpoint({
        envId: envWs.id,
        url: 'https://alt-spoof.example.dev',
        transportClass: 'public-https',
        purpose: 'all',
        priority: 25,
        approvalStatus: 'approved',
        approvedBy: OWNER_ACTOR.id,
      });
      await assert.rejects(
        () =>
          core.execute('env.endpoint.promote', OWNER_ACTOR, {
            id: envWs.id,
            endpointId: epSpoof.id,
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'route_dpop_identity_mismatch',
      );
      assert.equal(core.db.getEnvironmentById(envWs.id)!.primary_url, 'https://ws.example.ts.net');

      // H-15: TOCTOU race — flip env trust_tier to 'core' mid-probe while promoting a t3-relay route -> 409 CONFLICT!
      fleet.addRoute('https://prod-ws-toctou.t3coderelay.com', {
        environmentId: 't3-ws',
        label: 'ws',
        hubSessionId: wsHost.hubSessionId,
        dpopAccepted: true,
        onProbe: () => {
          core.db.db
            .prepare("UPDATE environments SET trust_tier = 'core' WHERE id = ?")
            .run(envWs.id);
        },
      });
      await assert.rejects(
        () =>
          core.execute('env.endpoint.promote', OWNER_ACTOR, {
            id: envWs.id,
            endpointId: epRelayAll.id,
          }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 409 && err.code === 'promote_conflict',
      );
      assert.equal(core.db.getEnvironmentById(envWs.id)!.primary_url, 'https://ws.example.ts.net');
      // Restore workstation tier for H-20 test
      core.db.db.prepare("UPDATE environments SET trust_tier = 'workstation' WHERE id = ?").run(envWs.id);

      // H-20: Post-COMMIT reload failure surfaces original error cleanly (NEVER double-ROLLBACK!)
      const epValid = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', OWNER_ACTOR, {
          id: envWs.id,
          url: 'https://alt-valid.example.dev',
          purpose: 'all',
          priority: 15,
        })
      ).endpoint;
      const origGetById = core.db.getEnvironmentById.bind(core.db);
      let callNum = 0;
      core.db.getEnvironmentById = ((id: string) => {
        callNum += 1;
        // 1st call is inside transaction; 2nd call is post-COMMIT reload -> return null to trigger error
        if (callNum === 2) return null;
        return origGetById(id);
      }) as typeof core.db.getEnvironmentById;
      try {
        assert.throws(
          () => core.db.promoteEnvironmentEndpoint(envWs.id, epValid.id),
          (err: unknown) =>
            err instanceof Error &&
            err.message.includes('Failed to reload promoted environment endpoint') &&
            !err.message.includes('no transaction is active'),
        );
      } finally {
        core.db.getEnvironmentById = origGetById;
      }
      // Change remained committed cleanly
      assert.equal(core.db.getEnvironmentById(envWs.id)!.primary_url, 'https://alt-valid.example.dev');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-04 + H-16: mints distinct per-route pairing credentials, excludes pending routes, caps agent onboard.mint, and enforces hub-minted tracking on revoke_batch', async () => {
    const tmpDir = makeTempDir('t3-hub-h04-h16-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: false,
      allowedPublicHosts: ['alt.example.dev'],
    });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h.endsWith('.example.ts.net')) return [{ address: '100.88.4.1', family: 4 }];
      if (h.endsWith('.t3coderelay.com')) return [{ address: '104.21.44.10', family: 4 }];
      if (h === 'alt.example.dev') return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };
    const whois = makeMockWhoIs({
      '100.88.4.1': {
        peerIp: '100.88.4.1',
        nodeStableId: 'stable-ws4',
        nodeName: 'ws4.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
    });
    const fleet = new Wave1SimClient();
    const wsHost = fleet.addHost({
      url: 'https://ws4.example.ts.net',
      environmentId: 't3-ws4',
      label: 'ws4',
    });
    const coreHost = fleet.addHost({
      url: 'https://core4.example.ts.net',
      environmentId: 't3-core4',
      label: 'core4',
    });
    fleet.addRoute('https://alt.example.dev', {
      environmentId: 't3-ws4',
      label: 'ws4',
      hubSessionId: wsHost.hubSessionId,
      dpopAccepted: true,
    });

    const core = new HubCore({ config, t3Client: fleet, dnsLookup, whois });
    const onboardAgent: Actor = {
      kind: 'agent-token',
      id: 'token:onboard-agent',
      label: 'onboard-agent',
      scopes: ['read', 'onboard:create'],
    };

    try {
      const envWs = await seedEnv(core, wsHost, {
        id: 'env-ws4',
        transportClass: 'tailnet',
        tailscaleStableId: 'stable-ws4',
        trustTier: 'workstation',
      });
      const envCore = await seedEnv(core, coreHost, {
        id: 'env-core4',
        transportClass: 'tailnet',
        trustTier: 'core',
      });

      // Add 2 approved routes (mesh + human with priority 1!) + 1 pending agent route
      await core.execute('env.endpoint.add', OWNER_ACTOR, {
        id: envWs.id,
        url: 'https://alt.example.dev',
        purpose: 'all',
        priority: 20,
      });
      await core.execute('env.endpoint.add', OWNER_ACTOR, {
        id: envWs.id,
        url: 'https://prod-ws4-human.t3coderelay.com',
        purpose: 'human',
        priority: 1, // Even lower priority number than control (10)!
      });
      await core.execute('env.endpoint.add', ORCH_AGENT, {
        id: envWs.id,
        url: 'https://ws4-pending.example.ts.net:7443',
        purpose: 'human',
        priority: 1,
      });

      // H-04: Mint on envWs -> 3 approved routes (pending excluded!), 3 DISTINCT pairingLinkIds & credentials!
      const minted = await core.execute<{
        links: Array<{
          envId: string;
          pairingLinkId: string;
          pairingUrl: string;
          routes: Array<{
            url: string;
            purpose: string;
            pairingLinkId: string;
            pairingUrl: string;
          }>;
        }>;
      }>('onboard.mint', OWNER_ACTOR, {
        deviceName: 'OwnerPhone',
        surface: 'mobile',
        scopeProfile: 'operate',
        environmentIds: [envWs.id],
      });

      assert.equal(minted.links.length, 1);
      const link = minted.links[0]!;
      assert.equal(link.routes.length, 3, 'Pending agent route must be excluded from onboard.mint');
      assert.equal(
        link.routes.some((r) => r.url.includes('ws4-pending')),
        false,
      );
      const distinctIds = new Set(link.routes.map((r) => r.pairingLinkId));
      const distinctTokens = new Set(link.routes.map((r) => r.pairingUrl.split('#token=')[1]));
      assert.equal(distinctIds.size, 3, 'Each route MUST receive its own distinct pairingLinkId');
      assert.equal(distinctTokens.size, 3, 'Each route MUST receive its own distinct credential');
      // Top-level link defaults to control route (NOT lowest priority number human route!)
      assert.ok(link.pairingUrl.startsWith('https://ws4.example.ts.net/pair#token='));

      // Verify /hub UI defaults activeRoute to control route
      const appJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'app.js'), 'utf8');
      assert.ok(
        appJs.includes("routes.find((r) => r.purpose === 'control') || routes[0]"),
        'UI must default QR picker to control route',
      );

      // H-16: Agent with onboard:create CANNOT mint full/operate OR target core hosts
      for (const badProfile of ['full', 'operate']) {
        await assert.rejects(
          () =>
            core.execute('onboard.mint', onboardAgent, {
              deviceName: 'BotDevice',
              scopeProfile: badProfile,
              environmentIds: [envWs.id],
            }),
          (err: unknown) =>
            err instanceof CoreError &&
            err.statusCode === 403 &&
            err.code === 'agent_onboard_scope_restricted',
        );
      }
      await assert.rejects(
        () =>
          core.execute('onboard.mint', onboardAgent, {
            deviceName: 'BotCore',
            scopeProfile: 'read-only',
            environmentIds: [envCore.id],
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'agent_onboard_core_forbidden',
      );
      // Agent read-only on non-core host IS allowed
      const agentMint = await core.execute<{ links: unknown[] }>('onboard.mint', onboardAgent, {
        deviceName: 'BotReadOnly',
        scopeProfile: 'read-only',
        environmentIds: [envWs.id],
      });
      assert.equal(agentMint.links.length, 1);

      // H-16: onboard.revoke_batch rejects arbitrary pairingLinkId not minted by hub!
      wsHost.revokedPairingIds.length = 0;
      await assert.rejects(
        () =>
          core.execute('onboard.revoke_batch', OWNER_ACTOR, {
            links: [{ envId: envWs.id, pairingLinkId: 'arbitrary-foreign-link-id' }],
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'pairing_link_not_hub_minted',
      );
      assert.equal(wsHost.revokedPairingIds.length, 0);

      // Hub-minted pairingLinkIds succeed!
      const revoked = await core.execute<{ revokedCount: number }>(
        'onboard.revoke_batch',
        OWNER_ACTOR,
        {
          links: link.routes.map((r) => ({ envId: envWs.id, pairingLinkId: r.pairingLinkId })),
        },
      );
      assert.equal(revoked.revokedCount, 3);
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-05: preserves quarantine immunity across needs_reauth, restarts, concurrent quarantine, env.renew, and agent PATCH', async () => {
    const tmpDir = makeTempDir('t3-hub-h05-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new Wave1SimClient();
    const hostQ = fleet.addHost({
      url: 'http://127.0.0.1:43501',
      environmentId: 't3-q',
      label: 'lost-box',
    });
    const hostRace = fleet.addHost({
      url: 'http://127.0.0.1:43502',
      environmentId: 't3-race',
      label: 'race-box',
    });

    const core = new HubCore({ config, t3Client: fleet });
    try {
      const expiring = new Date(Date.now() - 1000).toISOString();
      const envQ = await seedEnv(core, hostQ, {
        id: 'env-q',
        transportClass: 'loopback-test',
        status: 'quarantined',
        quarantineReason: 'lost_host',
        meshEnabled: false,
        tokenExpiresAt: expiring,
      });

      // 1. Reconciler Priority-2 renewal MUST skip quarantined envs completely!
      await core.reconciler.reconcileNow({ actor: 'test-h05-skip' });
      assert.equal(hostQ.renewCalls, 0, 'Quarantined host must be skipped by Priority-2 renewal');
      assert.equal(core.db.getEnvironmentById(envQ.id)!.status, 'quarantined');
      assert.equal(core.db.getEnvironmentById(envQ.id)!.quarantine_reason, 'lost_host');

      // 2. Simulate a needs_reauth row whose pre-reauth state was quarantined ('lost_host')
      //    and verify recovery on a BRAND NEW MeshReconciler (simulated hub restart!) restores quarantined!
      core.db.updateEnvironmentPolicy(envQ.id, {
        status: 'needs_reauth',
        preReauthStatus: 'quarantined',
        preReauthQuarantineReason: 'lost_host',
      });
      assert.equal(
        core.db.getEnvironmentById(envQ.id)!.quarantine_reason,
        'lost_host',
        'needs_reauth must NEVER wipe quarantine_reason',
      );

      // 3. Agent token CANNOT PATCH this needs_reauth env to active -> 403!
      await assert.rejects(
        () => core.execute('env.update', ORCH_AGENT, { id: envQ.id, status: 'active' }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'quarantine_requires_owner_auth',
      );

      // Fresh reconciler instance (empty in-memory state, simulating restart)
      const freshReconciler = new MeshReconciler({
        config,
        db: core.db,
        audit: core.audit,
        t3Client: fleet,
      });
      await freshReconciler.getValidAuthContext(core.db.getEnvironmentById(envQ.id)!, {
        forceRenewIfExpiring: true,
      });
      const restoredAfterRestart = core.db.getEnvironmentById(envQ.id)!;
      assert.equal(restoredAfterRestart.status, 'quarantined');
      assert.equal(restoredAfterRestart.quarantine_reason, 'lost_host');

      // Also verify HubCore env.renew uses the exact same shared restore helper!
      core.db.updateEnvironmentPolicy(envQ.id, {
        status: 'needs_reauth',
        preReauthStatus: 'quarantined',
        preReauthQuarantineReason: 'lost_host',
      });
      await core.execute('env.renew', OWNER_ACTOR, { id: envQ.id });
      const afterManualRenew = core.db.getEnvironmentById(envQ.id)!;
      assert.equal(afterManualRenew.status, 'quarantined');
      assert.equal(afterManualRenew.quarantine_reason, 'lost_host');

      // 4. Unknown prior status (null pre_reauth_status) defaults safely to observe_only, NEVER active!
      core.db.db
        .prepare(
          "UPDATE environments SET status = 'needs_reauth', quarantine_reason = NULL, pre_reauth_status = NULL, pre_reauth_quarantine_reason = NULL WHERE id = ?",
        )
        .run(envQ.id);
      await core.execute('env.renew', OWNER_ACTOR, { id: envQ.id });
      assert.equal(core.db.getEnvironmentById(envQ.id)!.status, 'observe_only');

      // 5. Concurrent quarantine during an in-flight renewal returning 401 -> CAS preserves quarantined!
      const envRace = await seedEnv(core, hostRace, {
        id: 'env-race',
        transportClass: 'loopback-test',
        status: 'active',
        meshEnabled: true,
        tokenExpiresAt: expiring,
      });
      hostRace.onRenew = async () => {
        // Owner quarantines envRace while renewal is awaiting!
        core.db.updateEnvironmentPolicy(envRace.id, {
          status: 'quarantined',
          quarantineReason: 'lost_host',
          meshEnabled: false,
        });
        throw new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 401', 502, 401);
      };
      await core.reconciler.reconcileNow({ actor: 'test-h05-cas-race' });
      const afterRace = core.db.getEnvironmentById(envRace.id)!;
      assert.equal(afterRace.status, 'quarantined', 'CAS must prevent 401 from overwriting concurrent quarantine');
      assert.equal(afterRace.quarantine_reason, 'lost_host');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-06 + H-35: worker join & Lane-1 enroll rollback cleanly and revoke orphan DPoP sessions on mid-write failure; endpoint insert/delete rollback atomically', async () => {
    const tmpDir = makeTempDir('t3-hub-h06-h35-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const workerIp = '100.64.88.10';
    const whois = makeMockWhoIs({
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'worker-stable-1',
        nodeName: 'worker1.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });
    const fleet = new Wave1SimClient();
    const core1 = fleet.addHost({
      url: 'http://127.0.0.1:43601',
      environmentId: 't3-core1',
      label: 'core1',
    });
    const core2 = fleet.addHost({
      url: 'http://127.0.0.1:43602',
      environmentId: 't3-core2',
      label: 'core2',
    });
    const workerHost = fleet.addHost({
      url: 'http://127.0.0.1:43603',
      environmentId: 't3-worker1',
      label: 'worker1',
    });
    const lane1Host = fleet.addHost({
      url: 'http://127.0.0.1:43604',
      environmentId: 't3-lane1',
      label: 'lane1-box',
    });

    const core = new HubCore({
      config,
      t3Client: fleet,
      whois,
      workerUrlResolver: () => workerHost.url,
    });
    try {
      await seedEnv(core, core1, { id: 'env-c1', transportClass: 'loopback-test', trustTier: 'core' });
      await seedEnv(core, core2, { id: 'env-c2', transportClass: 'loopback-test', trustTier: 'core' });

      // Mint worker join token
      const minted = await core.execute<{ token: string; tokenInfo: { id: string } }>(
        'worker.token.mint',
        OWNER_ACTOR,
        {
          trustTier: 'worker',
          lifecycle: 'ephemeral',
          outboundAccess: 'none',
          inboundFromCore: 'read-only',
        },
      );

      // H-06: Stub upsertMeshEdgePolicy to throw on 2nd call -> entire worker join rolls back!
      const origUpsert = core.db.upsertMeshEdgePolicy.bind(core.db);
      let upsertCalls = 0;
      core.db.upsertMeshEdgePolicy = ((input) => {
        upsertCalls += 1;
        if (upsertCalls === 2) throw new Error('Simulated SQLITE_BUSY on 2nd edge policy');
        return origUpsert(input);
      }) as typeof core.db.upsertMeshEdgePolicy;

      try {
        await assert.rejects(() =>
          core.handleWorkerJoin(workerIp, {
            joinToken: minted.token,
            pairingCode: 'PAIR-W1',
          }),
        );
      } finally {
        core.db.upsertMeshEdgePolicy = origUpsert;
      }

      assert.equal(core.db.getEnvironmentByT3Id('t3-worker1'), null, 'Worker row must be rolled back');
      assert.equal(core.db.getWorkerJoinTokenById(minted.tokenInfo.id)!.uses_count, 0, 'uses_count must be refunded');
      assert.ok(
        workerHost.revokedSessions.includes(workerHost.hubSessionId),
        'Freshly minted DPoP session on worker must be best-effort revoked on insert failure',
      );

      // H-35: Lane-1 enroll revokes orphan DPoP session if insertEnvironment fails after bootstrap!
      const origInsertEnv = core.db.insertEnvironment.bind(core.db);
      core.db.insertEnvironment = (() => {
        throw new Error('Simulated DB failure during Lane-1 insert');
      }) as typeof core.db.insertEnvironment;
      try {
        await assert.rejects(() =>
          core.execute('env.enroll', OWNER_ACTOR, {
            url: lane1Host.url,
            pairingCode: 'PAIR-L1',
          }),
        );
      } finally {
        core.db.insertEnvironment = origInsertEnv;
      }
      assert.ok(
        lane1Host.revokedSessions.includes(lane1Host.hubSessionId),
        'Lane-1 enroll must best-effort revoke orphan session when DB insert fails',
      );

      // H-35: insertEnvironmentEndpoint & deleteEnvironmentEndpoint roll back if sync throws!
      const origSync = core.db.syncEnvironmentAlternateUrls.bind(core.db);
      core.db.syncEnvironmentAlternateUrls = (() => {
        throw new Error('Simulated sync failure');
      }) as typeof core.db.syncEnvironmentAlternateUrls;
      try {
        assert.throws(() =>
          core.db.insertEnvironmentEndpoint({
            envId: 'env-c1',
            url: 'http://127.0.0.1:43699',
            transportClass: 'loopback-test',
            purpose: 'mesh',
          }),
        );
      } finally {
        core.db.syncEnvironmentAlternateUrls = origSync;
      }
      assert.equal(core.db.listEnvironmentEndpoints('env-c1').length, 1, 'Endpoint insert must roll back');

      const insertedEp = core.db.insertEnvironmentEndpoint({
        envId: 'env-c1',
        url: 'http://127.0.0.1:43699',
        transportClass: 'loopback-test',
        purpose: 'mesh',
      });
      core.db.syncEnvironmentAlternateUrls = (() => {
        throw new Error('Simulated sync failure on delete');
      }) as typeof core.db.syncEnvironmentAlternateUrls;
      try {
        assert.throws(() => core.db.deleteEnvironmentEndpoint('env-c1', insertedEp.id));
      } finally {
        core.db.syncEnvironmentAlternateUrls = origSync;
      }
      assert.ok(core.db.getEnvironmentEndpointById(insertedEp.id), 'Endpoint delete must roll back');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-13 + H-14: probe requires env:write, never quarantines from agent probe, coalesces concurrent probes, enforces cooldown, and rejects dryRun on non-dry-run ops', async () => {
    const tmpDir = makeTempDir('t3-hub-h13-h14-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      allowLoopbackForTests: true,
      probeCooldownMs: 10_000,
    });
    const agentIp = '100.64.13.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'stable-agent-13',
        nodeName: 'agent13.example.ts.net',
        nodeTags: ['tag:agent'],
        userLogin: null,
        capMap: {},
      },
    });
    let nowMs = Date.parse('2026-12-25T10:00:00.000Z');
    const fleet = new Wave1SimClient();
    const hostA = fleet.addHost({
      url: 'http://127.0.0.1:43701',
      environmentId: 't3-a13',
      label: 'box13',
    });
    // Add slight delay to test single-flight coalescing
    fleet.routes.get(hostA.url)!.probeDelayMs = 40;

    const server = new HubServer({ config, whois, t3Client: fleet, nowFn: () => nowMs });
    try {
      const envA = await seedEnv(server.core, hostA, {
        id: 'env-a13',
        transportClass: 'loopback-test',
        trustTier: 'workstation',
      });
      const hubSock = await server.listenUnix(config.socketPath);

      const roTok = server.core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'ro-13',
        bindingType: 'stable_id',
        bindingValue: 'stable-agent-13',
        preset: 'readonly',
      });
      const orchTok = server.core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'orch-13',
        bindingType: 'stable_id',
        bindingValue: 'stable-agent-13',
        preset: 'orchestrator',
      });

      // H-13: readonly token CANNOT probe -> 403 insufficient_scope
      const roRes = await unixRequest(hubSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints/probe`,
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${roTok.token}`,
        },
        body: {},
      });
      assert.equal(roRes.status, 403);
      assert.equal(roRes.json?.['error'], 'insufficient_scope');

      // H-14: ?dryRun=true on env.endpoint.probe MUST be rejected with 400 (zero probes!)
      fleet.probedUrls.length = 0;
      const dryBypassRes = await unixRequest(hubSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints/probe?dryRun=true`,
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${orchTok.token}`,
        },
        body: {},
      });
      assert.equal(dryBypassRes.status, 400);
      assert.equal(fleet.probedUrls.length, 0, 'Rejected dryRun probe must not execute upstream');

      // H-13: Two concurrent probes coalesce into ONE upstream fetch per route!
      const [p1, p2] = await Promise.all([
        unixRequest(hubSock, {
          method: 'POST',
          path: `/hub/api/v1/environments/${envA.id}/endpoints/probe`,
          headers: {
            'x-forwarded-for': agentIp,
            authorization: `Bearer ${orchTok.token}`,
          },
          body: {},
        }),
        unixRequest(hubSock, {
          method: 'POST',
          path: `/hub/api/v1/environments/${envA.id}/endpoints/probe`,
          headers: {
            'x-forwarded-for': agentIp,
            authorization: `Bearer ${orchTok.token}`,
          },
          body: {},
        }),
      ]);
      assert.equal(p1.status, 200);
      assert.equal(p2.status, 200);
      assert.equal(fleet.probedUrls.length, 1, 'Concurrent probes must coalesce into 1 upstream fetch');

      // H-14: Executed agent op wrote structured agent.env.endpoint.probe audit row!
      const audits = server.db.listAuditLog({ limit: 20 });
      assert.ok(
        audits.some((a) => a.action === 'agent.env.endpoint.probe'),
        'Real agent probe must record agent.env.endpoint.probe audit entry',
      );

      // H-13: Immediate repeat probe hits 10s cooldown -> 429 probe_cooldown_active
      const cooldownRes = await unixRequest(hubSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints/probe`,
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${orchTok.token}`,
        },
        body: {},
      });
      assert.equal(cooldownRes.status, 429);
      assert.equal(cooldownRes.json?.['error'], 'probe_cooldown_active');

      // Advance past cooldown; simulate control route mismatch -> agent probe MUST NOT quarantine!
      nowMs += 11_000;
      fleet.routes.get(hostA.url)!.environmentId = 't3-mismatched-impostor';
      const mismatchRes = await unixRequest(hubSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints/probe`,
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${orchTok.token}`,
        },
        body: {},
      });
      assert.equal(mismatchRes.status, 200);
      assert.equal(
        server.db.getEnvironmentById(envA.id)!.status,
        'active',
        'Agent probe mismatch MUST NOT quarantine environment',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-17 + H-18 + H-19: caps endpoints at 8 and alternateUrls at 4, excludes human/pending from alternateUrls, and normalizes origins to prevent relink churn', async () => {
    const tmpDir = makeTempDir('t3-hub-h17-h19-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: false,
      allowedPublicHosts: [
        'r1.example.dev',
        'r2.example.dev',
        'r3.example.dev',
        'r4.example.dev',
        'r5.example.dev',
        'r6.example.dev',
        'r7.example.dev',
        'r8.example.dev',
      ],
    });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h.endsWith('.example.ts.net')) return [{ address: '100.88.17.1', family: 4 }];
      if (h.endsWith('.example.dev')) return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };
    const fleet = new Wave1SimClient();
    const srcHost = fleet.addHost({
      url: 'https://src17.example.ts.net',
      environmentId: 't3-src17',
      label: 'src17',
    });
    const dstHost = fleet.addHost({
      url: 'https://dst17.example.ts.net',
      environmentId: 't3-dst17',
      label: 'dst17',
    });
    for (let i = 1; i <= 8; i++) {
      fleet.addRoute(`https://r${i}.example.dev`, {
        environmentId: 't3-dst17',
        label: 'dst17',
        hubSessionId: dstHost.hubSessionId,
        dpopAccepted: true,
      });
    }

    const core = new HubCore({ config, t3Client: fleet, dnsLookup });
    try {
      await seedEnv(core, srcHost, {
        id: 'env-src17',
        transportClass: 'tailnet',
        egressZones: ['tailnet', 'internet'],
        trustTier: 'workstation',
      });
      const envDst = await seedEnv(core, dstHost, {
        id: 'env-dst17',
        transportClass: 'tailnet',
        egressZones: ['tailnet', 'internet'],
        trustTier: 'workstation',
      });

      // Add 6 mesh/all routes + 1 human route -> total 8 (1 control + 7 added)
      for (let i = 1; i <= 6; i++) {
        await core.execute('env.endpoint.add', OWNER_ACTOR, {
          id: envDst.id,
          url: `https://r${i}.example.dev`,
          purpose: 'mesh',
          priority: 20 + i,
        });
      }
      await core.execute('env.endpoint.add', OWNER_ACTOR, {
        id: envDst.id,
        url: 'https://r7.example.dev',
        purpose: 'human',
        priority: 15,
      });

      // H-17: 9th endpoint MUST fail with 400 too_many_endpoints!
      await assert.rejects(
        () =>
          core.execute('env.endpoint.add', OWNER_ACTOR, {
            id: envDst.id,
            url: 'https://r8.example.dev',
            purpose: 'mesh',
          }),
        (err: unknown) =>
          err instanceof CoreError && err.statusCode === 400 && err.code === 'too_many_endpoints',
      );

      // H-18: alternateUrls excludes human route; owner gets humanUrls, agent does NOT!
      const ownerView = await core.execute<{
        environment: { alternateUrls: string[]; humanUrls?: string[] };
      }>('env.get', OWNER_ACTOR, { id: envDst.id });
      assert.equal(ownerView.environment.alternateUrls.includes('https://r7.example.dev'), false);
      assert.deepEqual(ownerView.environment.humanUrls, ['https://r7.example.dev']);

      const agentView = await core.execute<{
        environment: { alternateUrls: string[]; humanUrls?: string[] };
      }>('env.get', ORCH_AGENT, { id: envDst.id });
      assert.equal(agentView.environment.alternateUrls.includes('https://r7.example.dev'), false);
      assert.equal(agentView.environment.humanUrls, undefined);

      // H-17: Reconciler caps alternateUrls passed to peerLinks.link at 4!
      await core.reconciler.reconcileNow({ actor: 'test-h17-cap4' });
      assert.equal(srcHost.linkPeerCalls.length, 1);
      const passedAlts = srcHost.linkPeerCalls[0]!['alternateUrls'] as string[];
      assert.equal(passedAlts.length, 4, 'peerLinks.link alternateUrls must be capped at 4');

      // H-19: Trailing slash / uppercase origin returned by T3 does NOT trigger spurious relink!
      srcHost.peerLinks[0]!.urls = ['HTTPS://DST17.EXAMPLE.TS.NET/'];
      await core.reconciler.reconcileNow({ actor: 'test-h19-norm' });
      assert.equal(
        srcHost.linkPeerCalls.length,
        1,
        'Normalized origin match (trailing slash/case) must NOT trigger relink churn',
      );
      assert.equal(core.db.getMeshEdgeState('env-src17', envDst.id)!.state, 'CONVERGED');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('H-34 + H-12: agent token cascade handles cycles cleanly, rolls back atomically, verifies ancestor revocation, and .gitignore rules hold', async () => {
    const tmpDir = makeTempDir('t3-hub-h34-');
    const config = makeTestConfig(tmpDir);
    const core = new HubCore({ config });

    try {
      const parent = core.agentTokens.mintToken(OWNER_ACTOR, {
        label: 'parent-h34',
        bindingType: 'stable_id',
        bindingValue: 'node-34',
        scopes: ['read', 'token:admin'],
      });
      const parentActor: Actor = {
        kind: 'agent-token',
        id: 'token:parent-h34@node',
        tokenId: parent.record.id,
        scopes: ['read', 'token:admin'],
      };
      const child = core.agentTokens.mintToken(parentActor, {
        label: 'child-h34',
        bindingType: 'stable_id',
        bindingValue: 'node-34',
        scopes: ['read'],
        ttl: '1h',
      });

      // H-34: Verify ancestor revocation check rejects child even if child row itself wasn't updated!
      core.db.db
        .prepare('UPDATE agent_tokens SET revoked_at = ?, revoked_by = ? WHERE id = ?')
        .run(new Date().toISOString(), 'owner', parent.record.id);
      const verifyChild = core.agentTokens.verifyBearerToken(
        child.token,
        {
          peerIp: '100.64.34.1',
          nodeStableId: 'node-34',
          nodeName: 'node34.example.ts.net',
          nodeTags: [],
          userLogin: null,
          capMap: {},
        },
        false,
      );
      assert.equal(verifyChild.ok, false);
      if (!verifyChild.ok) {
        assert.equal(verifyChild.failure.code, 'token_revoked');
      }

      // H-34: Corrupt cyclic parent_token_id (parent -> child -> parent) MUST terminate cleanly (UNION, not UNION ALL)!
      core.db.db
        .prepare('UPDATE agent_tokens SET revoked_at = NULL, parent_token_id = ? WHERE id = ?')
        .run(child.record.id, parent.record.id);
      const cascade = core.db.revokeAgentTokenCascade(parent.record.id, 'owner');
      assert.equal(cascade.rootRevoked, true);
      assert.deepEqual(cascade.cascadedRevokedIds, [child.record.id]);

      // H-34: Atomicity — trigger error mid-cascade rolls back BOTH updates!
      core.db.db
        .prepare('UPDATE agent_tokens SET revoked_at = NULL WHERE id IN (?, ?)')
        .run(parent.record.id, child.record.id);
      core.db.db.exec(`
        CREATE TRIGGER fail_child_revoke
        BEFORE UPDATE ON agent_tokens
        WHEN NEW.id = '${child.record.id}' AND NEW.revoked_at IS NOT NULL
        BEGIN
          SELECT RAISE(ABORT, 'simulated_mid_cascade_failure');
        END;
      `);
      assert.throws(() => core.db.revokeAgentTokenCascade(parent.record.id, 'owner'));
      assert.equal(
        core.db.getAgentTokenById(parent.record.id)!.revoked_at,
        null,
        'Mid-cascade throw must roll back parent revocation',
      );
      core.db.db.exec('DROP TRIGGER fail_child_revoke;');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // H-12: Verify .gitignore allows docker/t3-worker/.env.example and ignores *.secret + *.db.*
    assert.throws(
      () => execFileSync('git', ['check-ignore', 'docker/t3-worker/.env.example'], { cwd: REPO_ROOT }),
      'docker/t3-worker/.env.example MUST NOT be gitignored',
    );
    const ignoredOut = execFileSync(
      'git',
      ['check-ignore', 't3_hub_join_token.secret', 'hub.db.pre-upgrade-20261225'],
      { cwd: REPO_ROOT, encoding: 'utf8' },
    );
    assert.ok(ignoredOut.includes('t3_hub_join_token.secret'));
    assert.ok(ignoredOut.includes('hub.db.pre-upgrade-20261225'));
  });
});
