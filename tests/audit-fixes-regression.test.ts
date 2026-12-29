import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import type { EnvironmentRecord, EnvironmentStatus, TrustTier } from '../src/db.ts';
import type { HealthcheckFetchFn } from '../src/mesh/reconciler.ts';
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
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ENTRYPOINT_SH = path.join(REPO_ROOT, 'docker', 't3-worker', 'entrypoint.sh');

interface FakeHostState {
  url: string;
  environmentId: string;
  label: string;
  online: boolean;
  serverVersion: string;
  orchestrationProtocolVersion: number;
  settings: Record<string, unknown>;
  peerLinks: PeerLinkSummary[];
  clientSessions: Array<Record<string, unknown>>;
  pairingLinks: Array<Record<string, unknown>>;
  // Recorded target-side calls (proves real target-side invocations!)
  revokedSessions: string[];
  revokedPairingLinks: string[];
  createdPairingTokens: CreatePairingTokenInput[];
  linkPeerCalls: Array<Record<string, unknown>>;
  unlinkPeerCalls: string[];
  renewAttempts: number;
  probeCount: number;
  // Programmable fault/behavior hooks
  onProbe?: () => Promise<void> | void;
  onRenew?: () => Promise<TokenExchangeResult> | TokenExchangeResult;
  onRevokeSession?: (sid: string) => Promise<void> | void;
  onUnlinkPeer?: (targetT3EnvId: string) => Promise<{ removed: boolean; endedThere?: boolean }>;
  onLinkPeer?: (params: Record<string, unknown>) => Promise<Record<string, unknown>>;
  onCreatePairingToken?: (body: CreatePairingTokenInput) => Promise<PairingTokenResult>;
  onBootstrap?: () => Promise<TokenExchangeResult>;
  onAuthSession?: () => Promise<AuthSessionInfo>;
  omitNewMcpSessionOnLink?: boolean;
}

class FakeT3FleetClient extends T3Client {
  public readonly hosts = new Map<string, FakeHostState>();
  private nextSidSeq = 1;

  constructor(tailnetDomain = 'example.ts.net') {
    super({ tailnetDomain, allowLoopbackForTests: true });
  }

  public registerHost(partial: {
    url: string;
    environmentId: string;
    label: string;
    hubSessionId?: string;
    online?: boolean;
    serverVersion?: string;
    orchestrationProtocolVersion?: number;
  }): FakeHostState {
    const hubSid = partial.hubSessionId ?? `hub-sid-${partial.label}`;
    const host: FakeHostState = {
      url: partial.url,
      environmentId: partial.environmentId,
      label: partial.label,
      online: partial.online ?? true,
      serverVersion: partial.serverVersion ?? '0.1.15',
      orchestrationProtocolVersion: partial.orchestrationProtocolVersion ?? 2,
      settings: { linkedEnvironmentsEnabled: true },
      peerLinks: [],
      clientSessions: [
        {
          sessionId: hubSid,
          subject: 'client',
          method: 'dpop-access-token',
          current: true,
          client: { label: 't3-hub', deviceType: 'desktop' },
        },
      ],
      pairingLinks: [],
      revokedSessions: [],
      revokedPairingLinks: [],
      createdPairingTokens: [],
      linkPeerCalls: [],
      unlinkPeerCalls: [],
      renewAttempts: 0,
      probeCount: 0,
    };
    this.hosts.set(partial.url, host);
    return host;
  }

  private getHost(baseUrl: string): FakeHostState {
    const h = this.hosts.get(baseUrl);
    if (!h) throw new RedactedError('unknown_host', `No fake host at ${baseUrl}`, 502);
    return h;
  }

  public override async probeWellKnown(baseUrl: string): Promise<ExecutionEnvironmentDescriptor> {
    const h = this.getHost(baseUrl);
    h.probeCount += 1;
    if (h.onProbe) await h.onProbe();
    if (!h.online) {
      throw new RedactedError('probe_failed', `Host ${baseUrl} is offline`, 502);
    }
    return {
      environmentId: h.environmentId,
      label: h.label,
      serverVersion: h.serverVersion,
      orchestrationProtocolVersion: h.orchestrationProtocolVersion,
      alwaysOn: true,
      capabilities: {},
    };
  }

  public override async exchangeBootstrap(
    baseUrl: string,
    _params: {
      pairingCode: string;
      keyPair: Pick<Awaited<ReturnType<typeof generateDpopKeyPair>>, 'privateKey' | 'publicJwk'>;
      clientLabel?: string;
      clientDeviceType?: string;
      clientOs?: string;
    },
  ): Promise<TokenExchangeResult> {
    const h = this.getHost(baseUrl);
    if (!h.online) throw new RedactedError('bootstrap_failed', 'offline', 502);
    if (h.onBootstrap) return h.onBootstrap();
    const sid = `hub-sid-${h.label}`;
    return {
      accessToken: `eyJzaWQiOiIke3NpZH0iLCJybnoiOjF9.sig`,
      tokenType: 'DPoP',
      expiresIn: 3600,
      sessionId: sid,
      claims: { sid, rnw: 1 },
      tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
      renewalWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    };
  }

  public override async getAuthSession(
    baseUrl: string,
    _auth: DpopAuthContext,
  ): Promise<AuthSessionInfo> {
    const h = this.getHost(baseUrl);
    if (!h.online) throw new RedactedError('auth_session_failed', 'offline', 502);
    if (h.onAuthSession) return h.onAuthSession();
    return {
      authenticated: true,
      sessionId: `hub-sid-${h.label}`,
      permissions: ['access:read', 'access:write'],
    };
  }

  public override async renewAccessToken(
    baseUrl: string,
    _auth: DpopAuthContext,
  ): Promise<TokenExchangeResult> {
    const h = this.getHost(baseUrl);
    h.renewAttempts += 1;
    if (h.onRenew) return h.onRenew();
    if (!h.online) {
      throw new RedactedError('network_error', 'ECONNREFUSED', 502);
    }
    return {
      accessToken: `eyJzaWQiOiJodWItc2lkIiwiZXhwIjo5OTk5OTk5OTk5fQ.renewed-${h.renewAttempts}`,
      tokenType: 'DPoP',
      expiresIn: 3600,
      sessionId: `hub-sid-${h.label}`,
      claims: { sid: `hub-sid-${h.label}`, rnw: 1 },
      tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
      renewalWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    };
  }

  public override async createPairingToken(
    baseUrl: string,
    _auth: DpopAuthContext,
    body: CreatePairingTokenInput,
  ): Promise<PairingTokenResult> {
    const h = this.getHost(baseUrl);
    if (!h.online) throw new RedactedError('pairing_create_failed', 'offline', 502);
    h.createdPairingTokens.push(body);
    if (h.onCreatePairingToken) return h.onCreatePairingToken(body);
    return {
      id: `pair-${this.nextSidSeq++}`,
      credential: `cred-${this.nextSidSeq}`,
      label: body.label,
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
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
    if (!h.online) throw new RedactedError('pairing_revoke_failed', 'offline', 502);
    h.revokedPairingLinks.push(id);
    h.pairingLinks = h.pairingLinks.filter((p) => p['id'] !== id);
    return { revoked: true };
  }

  public override async revokeClientSession(
    baseUrl: string,
    _auth: DpopAuthContext,
    sessionId: string,
  ): Promise<{ revoked: boolean }> {
    const h = this.getHost(baseUrl);
    if (!h.online) throw new RedactedError('client_revoke_failed', 'offline', 502);
    h.revokedSessions.push(sessionId);
    if (h.onRevokeSession) {
      await h.onRevokeSession(sessionId);
    }
    h.clientSessions = h.clientSessions.filter((s) => s['sessionId'] !== sessionId);
    return { revoked: true };
  }

  public override async getAuthAccessSnapshot(
    baseUrl: string,
    _auth: DpopAuthContext,
  ): Promise<AuthAccessSnapshot> {
    const h = this.getHost(baseUrl);
    if (!h.online) throw new RedactedError('ws_upgrade_failed', 'offline', 502);
    return {
      pairingLinks: h.pairingLinks.map((x) => ({ ...x })),
      clientSessions: h.clientSessions.map((x) => ({ ...x })),
      connectDevices: [],
    };
  }

  public override async openRpcSession(
    baseUrl: string,
    _auth: DpopAuthContext,
  ): Promise<T3RpcSession> {
    const h = this.getHost(baseUrl);
    if (!h.online) throw new RedactedError('ws_upgrade_failed', 'offline', 502);
    const fleet = this;

    const fakeRpc = {
      transportMode: 'direct-dpop' as const,
      async serverProbe() {
        return { serverTime: new Date().toISOString() };
      },
      async getSettings() {
        return { ...h.settings };
      },
      async updateSettings(patch: Record<string, unknown>) {
        Object.assign(h.settings, patch);
        return { ...h.settings };
      },
      async listPeerLinks() {
        return { links: h.peerLinks.map((l) => ({ ...l })) };
      },
      async linkPeer(params: {
        url: string;
        pairingCode: string;
        access: string;
        expectedEnvironmentId?: string;
        expectedLabel?: string;
      }) {
        h.linkPeerCalls.push({ ...params });
        if (h.onLinkPeer) {
          return h.onLinkPeer(params);
        }
        const target = fleet.hosts.get(params.url);
        assert.ok(target, `Fake linkPeer target not found: ${params.url}`);
        const nowIso = new Date().toISOString();
        const expiresAt = new Date(Date.now() + 30 * 86400_000).toISOString();
        h.peerLinks = h.peerLinks.filter((l) => l.environmentId !== target.environmentId);
        h.peerLinks.push({
          environmentId: target.environmentId,
          label: target.label,
          urls: [target.url],
          access: params.access,
          linkedAt: nowIso,
          expiresAt,
          fenced: 1,
        });
        if (!target.omitNewMcpSessionOnLink) {
          const newSid = `mcp-${h.label}-to-${target.label}-${fleet.nextSidSeq++}`;
          target.clientSessions.push({
            sessionId: newSid,
            subject: 'mcp-client',
            method: 'bearer-access-token',
            client: { label: `T3 Code · ${h.label}`, deviceType: 'bot' },
          });
        }
        return { expiresAt, urls: [target.url] };
      },
      async unlinkPeer(environmentId: string) {
        h.unlinkPeerCalls.push(environmentId);
        if (h.onUnlinkPeer) {
          return h.onUnlinkPeer(environmentId);
        }
        const before = h.peerLinks.length;
        h.peerLinks = h.peerLinks.filter((l) => l.environmentId !== environmentId);
        return { removed: h.peerLinks.length < before, endedThere: false };
      },
      async getAuthAccessSnapshot() {
        return fleet.getAuthAccessSnapshot(baseUrl, _auth);
      },
      close() {
        // noop
      },
    };

    return fakeRpc as unknown as T3RpcSession;
  }
}

async function seedEnv(
  server: HubServer,
  host: FakeHostState,
  opts: {
    id: string;
    trustTier?: TrustTier;
    status?: EnvironmentStatus;
    meshEnabled?: boolean;
    lifecycle?: 'persistent' | 'ephemeral';
    reapAfterMinutes?: number | null;
    tokenExpiresAt?: string;
    online?: boolean;
    offlineSinceAt?: string | null;
    tailscaleStableId?: string | null;
  },
): Promise<EnvironmentRecord> {
  const kp = await generateDpopKeyPair();
  const hubSid = `hub-sid-${host.label}`;
  const rec = server.db.insertEnvironment({
    id: opts.id,
    environmentId: host.environmentId,
    label: host.label,
    primaryUrl: host.url,
    tailscaleStableId: opts.tailscaleStableId ?? null,
    serverVersion: host.serverVersion,
    orchestrationProto: host.orchestrationProtocolVersion,
    alwaysOn: true,
    lifecycle: opts.lifecycle ?? 'persistent',
    reapAfterMinutes: opts.reapAfterMinutes ?? null,
    trustTier: opts.trustTier ?? 'core',
    meshEnabled: opts.meshEnabled ?? true,
    status: opts.status ?? 'active',
    dpopThumbprint: kp.jkt,
    dpopSessionId: hubSid,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: `tok-${opts.id}`,
    dpopTokenExpiresAt: opts.tokenExpiresAt ?? new Date(Date.now() + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    online: opts.online ?? host.online,
  });
  if (opts.offlineSinceAt) {
    server.db.updateEnvironmentOffline(rec.id, 'offline_seeded', opts.offlineSinceAt);
  }
  return server.db.getEnvironmentById(rec.id)!;
}

async function authenticateOwner(
  sock: string,
  ownerIp: string,
  config: ReturnType<typeof makeTestConfig>,
): Promise<Record<string, string>> {
  const csrfHeaders = {
    'x-forwarded-for': ownerIp,
    origin: config.origin,
    'sec-fetch-site': 'same-origin',
    'x-t3-hub-csrf': '1',
  };
  const passkey = new VirtualPasskey();
  const regOpt = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/options',
    headers: csrfHeaders,
    body: { bootstrapToken: config.bootstrapToken, label: 'Audit Test Key' },
  });
  assert.equal(regOpt.status, 200, regOpt.text);
  const regVerify = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/verify',
    headers: csrfHeaders,
    body: {
      challengeId: regOpt.json?.['challengeId'],
      response: passkey.createRegistrationResponse({
        challenge: (regOpt.json?.['options'] as { challenge: string }).challenge,
        origin: config.origin,
        rpId: config.rpId,
      }),
    },
  });
  assert.equal(regVerify.status, 200, regVerify.text);
  return {
    ...csrfHeaders,
    'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
    cookie: extractCookiePair(regVerify.headers['set-cookie']),
  };
}

describe('Stage 6 Audit Hardening Regression Suite (P0-1, P1-1..P1-5, P2-1..P2-7, P3s)', () => {
  it('P1-1: DELETE /environments/:id revokes outbound peer credentials on online peers and preserves pending revocations for offline peers BEFORE FK cascade', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-1-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const ownerIp = '100.64.90.1';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-p1-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const fleet = new FakeT3FleetClient();
    const hostX = fleet.registerHost({
      url: 'http://127.0.0.1:41001',
      environmentId: 't3-x',
      label: 'host-x',
    });
    const peerOnline = fleet.registerHost({
      url: 'http://127.0.0.1:41002',
      environmentId: 't3-p-on',
      label: 'peer-online',
    });
    const peerOffline = fleet.registerHost({
      url: 'http://127.0.0.1:41003',
      environmentId: 't3-p-off',
      label: 'peer-offline',
      online: false,
    });

    // Outbound credentials held by X on peerOnline (tracked + label-only) and peerOffline
    peerOnline.clientSessions.push(
      {
        sessionId: 'sid-x-on-online',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        client: { label: 'T3 Code · host-x', deviceType: 'bot' },
      },
      {
        sessionId: 'sid-x-label-only',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        client: { label: 'T3 Code · host-x', deviceType: 'bot' },
      },
    );
    peerOffline.clientSessions.push({
      sessionId: 'sid-x-on-offline',
      subject: 'mcp-client',
      method: 'bearer-access-token',
      client: { label: 'T3 Code · host-x', deviceType: 'bot' },
    });

    const server = new HubServer({ config, whois, t3Client: fleet });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const authed = await authenticateOwner(sock, ownerIp, config);

      const envX = await seedEnv(server, hostX, { id: 'env-x', trustTier: 'core' });
      const envOn = await seedEnv(server, peerOnline, { id: 'env-p-on', trustTier: 'core' });
      const envOff = await seedEnv(server, peerOffline, {
        id: 'env-p-off',
        trustTier: 'core',
        online: false,
      });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envX.id,
        targetEnvId: envOn.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-x-on-online',
        state: 'CONVERGED',
      });
      server.db.upsertIssuedSession({
        envId: envOn.id,
        sessionId: 'sid-x-on-online',
        kind: 'peer-link',
        sourceEnvId: envX.id,
      });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envX.id,
        targetEnvId: envOff.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-x-on-offline',
        state: 'CONVERGED',
      });
      server.db.upsertIssuedSession({
        envId: envOff.id,
        sessionId: 'sid-x-on-offline',
        kind: 'peer-link',
        sourceEnvId: envX.id,
      });

      // DELETE env-x -> triggers unlinkInboundAndRemoveEnvironment
      const delRes = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/environments/${envX.id}`,
        headers: authed,
      });
      assert.equal(delRes.status, 200, delRes.text);
      assert.equal(server.db.getEnvironmentById(envX.id), null);

      // Direct target-side assertion on peerOnline: BOTH tracked AND label-only outbound sessions revoked!
      assert.ok(
        peerOnline.revokedSessions.includes('sid-x-on-online'),
        `Expected sid-x-on-online revoked on peerOnline, got ${JSON.stringify(peerOnline.revokedSessions)}`,
      );
      assert.ok(
        peerOnline.revokedSessions.includes('sid-x-label-only'),
        `Expected sid-x-label-only revoked on peerOnline, got ${JSON.stringify(peerOnline.revokedSessions)}`,
      );

      // Offline peer's pending_revocation MUST survive deleteEnvironment(X) FK cascade!
      const pendingOff = server.db.listPendingActions(true, envOff.id);
      assert.ok(
        pendingOff.some(
          (p) =>
            p.action_type === 'revoke_peer_session' &&
            JSON.parse(p.payload_json)['sessionId'] === 'sid-x-on-offline',
        ),
        'Expected revoke_peer_session targeting peerOffline to survive deleteEnvironment(X) FK cascade',
      );

      // Bring peerOffline online and reconcile -> direct target-side revocation fires!
      peerOffline.online = true;
      await server.reconciler.reconcileNow({ actor: 'test-drain-p1-1' });
      assert.ok(
        peerOffline.revokedSessions.includes('sid-x-on-offline'),
        'Expected queued outbound session sid-x-on-offline to be revoked when peerOffline returns',
      );
      assert.equal(server.db.listPendingActions(true, envOff.id).length, 0);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-2: never trusts compromised source endedThere=true, revokes directly on target when source is offline, and serializes Lost-Host with linkOrRelinkEdge', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-2-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new FakeT3FleetClient();

    // Case 2a + 2b: Compromised lying source A1 & offline source A2 -> Target B
    const hostA1 = fleet.registerHost({
      url: 'http://127.0.0.1:41101',
      environmentId: 't3-a1',
      label: 'compromised-a1',
    });
    const hostA2 = fleet.registerHost({
      url: 'http://127.0.0.1:41102',
      environmentId: 't3-a2',
      label: 'offline-a2',
      online: false,
    });
    const hostB = fleet.registerHost({
      url: 'http://127.0.0.1:41103',
      environmentId: 't3-b',
      label: 'target-b',
    });

    // Compromised A1 LIES: reports endedThere: true without revoking anything on B!
    hostA1.peerLinks.push({
      environmentId: hostB.environmentId,
      label: hostB.label,
      urls: [hostB.url],
      access: 'full-access',
      linkedAt: new Date().toISOString(),
    });
    hostA1.onUnlinkPeer = async () => ({ removed: true, endedThere: true });

    hostB.clientSessions.push(
      {
        sessionId: 'sid-a1-on-b',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        client: { label: 'T3 Code · compromised-a1', deviceType: 'bot' },
      },
      {
        sessionId: 'sid-a2-on-b',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        client: { label: 'T3 Code · offline-a2', deviceType: 'bot' },
      },
    );

    const server = new HubServer({ config, t3Client: fleet });
    try {
      const envA1 = await seedEnv(server, hostA1, {
        id: 'env-a1',
        status: 'quarantined',
        meshEnabled: false,
      });
      const envA2 = await seedEnv(server, hostA2, {
        id: 'env-a2',
        status: 'quarantined',
        meshEnabled: false,
        online: false,
      });
      const envB = await seedEnv(server, hostB, { id: 'env-b', status: 'active', meshEnabled: true });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envA1.id,
        targetEnvId: envB.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-a1-on-b',
        state: 'CONVERGED',
      });
      server.db.upsertIssuedSession({
        envId: envB.id,
        sessionId: 'sid-a1-on-b',
        kind: 'peer-link',
        sourceEnvId: envA1.id,
      });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envA2.id,
        targetEnvId: envB.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-a2-on-b',
        state: 'CONVERGED',
      });
      server.db.upsertIssuedSession({
        envId: envB.id,
        sessionId: 'sid-a2-on-b',
        kind: 'peer-link',
        sourceEnvId: envA2.id,
      });

      await server.reconciler.reconcileNow({ actor: 'test-p1-2' });

      // Direct target-side assertions on B: BOTH sessions revoked directly on B!
      assert.ok(
        hostB.revokedSessions.includes('sid-a1-on-b'),
        'Hub MUST revoke directly on target B even when compromised A1 claims endedThere=true',
      );
      assert.ok(
        hostB.revokedSessions.includes('sid-a2-on-b'),
        'Hub MUST revoke directly on target B even when quarantined source A2 is offline',
      );

      // Case 2c: Lost-Host vs in-flight linkOrRelinkEdge race
      const hostA3 = fleet.registerHost({
        url: 'http://127.0.0.1:41104',
        environmentId: 't3-a3',
        label: 'race-a3',
      });
      const envA3 = await seedEnv(server, hostA3, {
        id: 'env-a3',
        status: 'active',
        meshEnabled: true,
      });

      // Hold target B's lock inside handleLostHost(envA3) while reconcileNow tries to link A3 -> B!
      let releaseLostHostLock!: () => void;
      const lostHostAcquiredLock = new Promise<void>((resolve) => {
        hostB.onRevokeSession = async (sid) => {
          if (sid === 'sid-a3-pre') {
            resolve();
            await new Promise<void>((r) => {
              releaseLostHostLock = r;
            });
          }
        };
      });
      hostB.clientSessions.push({
        sessionId: 'sid-a3-pre',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        client: { label: 'T3 Code · race-a3', deviceType: 'bot' },
      });
      server.db.upsertIssuedSession({
        envId: envB.id,
        sessionId: 'sid-a3-pre',
        kind: 'peer-link',
        sourceEnvId: envA3.id,
      });

      const lostPromise = server.onboardRoutes.handleLostHost('owner', envA3.id, {});
      await lostHostAcquiredLock;

      // Start reconcile while Lost-Host holds B's lock; linkOrRelinkEdge must abort after re-reading DB!
      hostB.createdPairingTokens.length = 0;
      const recPromise = server.reconciler.reconcileNow({ actor: 'test-race' });
      await new Promise((r) => setTimeout(r, 40));
      releaseLostHostLock();

      await Promise.all([lostPromise, recPromise]);

      // Target B must NEVER have minted a new pairing token for quarantined A3!
      assert.equal(
        hostB.createdPairingTokens.some((t) => t.label?.includes('race-a3')),
        false,
        'In-flight reconciler must NOT mint fresh peer credential for Lost-Host A3',
      );
      assert.equal(hostA3.linkPeerCalls.length, 0);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-3: always drains security revocations (revoke_session, revoke_peer_session, revoke_all_non_protected) even on observe_only hosts', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-3-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: true,
      allowedT3Versions: ['0.1.15'],
    });
    const fleet = new FakeT3FleetClient();
    const hostH = fleet.registerHost({
      url: 'http://127.0.0.1:41201',
      environmentId: 't3-h',
      label: 'upgraded-laptop',
      serverVersion: '0.9.99', // Unallowlisted -> probe demotes to observe_only!
    });
    hostH.clientSessions.push(
      {
        sessionId: 'sid-stolen-phone',
        subject: 'client',
        client: { label: 'iPhone-abcd', deviceType: 'mobile' },
      },
      {
        sessionId: 'sid-rogue-peer',
        subject: 'mcp-client',
        client: { label: 'T3 Code · removed', deviceType: 'bot' },
      },
      {
        sessionId: 'sid-extra-human',
        subject: 'client',
        client: { label: 'browser-xyz', deviceType: 'web' },
      },
    );

    const server = new HubServer({ config, t3Client: fleet });
    try {
      const envH = await seedEnv(server, hostH, {
        id: 'env-h',
        status: 'active',
        meshEnabled: true,
      });

      server.db.enqueuePendingAction({
        envId: envH.id,
        actionType: 'revoke_session',
        payload: { sessionId: 'sid-stolen-phone' },
        createdBy: 'owner',
      });
      server.db.enqueuePendingAction({
        envId: envH.id,
        actionType: 'revoke_peer_session',
        payload: { sessionId: 'sid-rogue-peer' },
        createdBy: 'owner',
      });
      server.db.enqueuePendingAction({
        envId: envH.id,
        actionType: 'revoke_all_non_protected',
        payload: { mode: 'lockdown', includePeerLinks: false },
        createdBy: 'owner',
      });
      server.db.enqueuePendingAction({
        envId: envH.id,
        actionType: 'unlink_peer',
        payload: { targetT3EnvId: 't3-other' },
        createdBy: 'owner',
      });

      const cycle = await server.reconciler.reconcileNow({ actor: 'test-p1-3' });

      // Host was demoted to observe_only by probe
      assert.equal(server.db.getEnvironmentById(envH.id)?.status, 'observe_only');
      // All 3 security revocations drained directly on hostH!
      assert.equal(cycle.drainedPendingActions, 3);
      assert.ok(hostH.revokedSessions.includes('sid-stolen-phone'));
      assert.ok(hostH.revokedSessions.includes('sid-rogue-peer'));
      assert.ok(hostH.revokedSessions.includes('sid-extra-human'));
      // Non-security unlink_peer remained gated by observe_only
      assert.equal(hostH.unlinkPeerCalls.length, 0);
      assert.equal(server.db.listPendingActions(true, envH.id).length, 1);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-4, P3-2, P3-7: worker join is async (201 immediately), idempotent (200 on retry without re-burning token), validates label, and refunds token on failure', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-4-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const ownerIp = '100.64.91.1';
    const workerIp = '100.64.91.50';
    const spoofWorkerIp = '100.64.91.51';

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-p1-4',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'worker-stable-p1-4',
        nodeName: 'worker-alpha.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
      [spoofWorkerIp]: {
        peerIp: spoofWorkerIp,
        nodeStableId: 'worker-stable-DIFFERENT',
        nodeName: 'worker-alpha.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const fleet = new FakeT3FleetClient();
    const slowPeer = fleet.registerHost({
      url: 'http://127.0.0.1:41301',
      environmentId: 't3-slow-core',
      label: 'slow-core',
    });
    slowPeer.onProbe = async () => {
      await new Promise((r) => setTimeout(r, 800));
    };

    const workerHost = fleet.registerHost({
      url: 'http://127.0.0.1:41302',
      environmentId: 't3-worker-alpha',
      label: 'Bad Label With Spaces!!!', // Forces P3-2 fallback to WhoIs short name!
    });

    const server = new HubServer({
      config,
      whois,
      t3Client: fleet,
      workerUrlResolver: () => workerHost.url,
    });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const authed = await authenticateOwner(sock, ownerIp, config);
      await seedEnv(server, slowPeer, { id: 'env-slow-core', trustTier: 'core' });

      const mintRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        headers: authed,
        body: { trustTier: 'worker', lifecycle: 'ephemeral', maxUses: 1, ttlMinutes: 30 },
      });
      assert.equal(mintRes.status, 201);
      const joinToken = String(mintRes.json?.['token']);
      const tokenId = String((mintRes.json?.['tokenInfo'] as Record<string, unknown>)['id']);

      // P2-7 UI snippet check: must use secret-file form, NOT T3_HUB_JOIN_TOKEN= env var!
      const snippet = String(mintRes.json?.['dockerComposeEnv'] ?? '');
      assert.ok(snippet.includes('t3_hub_join_token.secret'));
      assert.equal(/^T3_HUB_JOIN_TOKEN=/m.test(snippet), false, 'UI snippet must not pass join token as env var');

      // P3-7: Failed bootstrap exchange refunds token use cleanly!
      workerHost.onBootstrap = async () => {
        throw new RedactedError('bootstrap_failed', 'simulated bootstrap failure', 502);
      };
      const failedJoin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': workerIp },
        body: { joinToken, pairingCode: 'bad-code' },
      });
      assert.equal(failedJoin.status, 502);
      assert.equal(
        server.db.getWorkerJoinTokenById(tokenId)?.uses_count,
        0,
        'P3-7: Failed join exchange must refund consumed token use',
      );
      workerHost.onBootstrap = undefined;

      // P1-4: Async 201 returns IMMEDIATELY (< 400ms despite slowPeer 800ms probe!)
      const t0 = Date.now();
      const join1 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': workerIp },
        body: { joinToken, pairingCode: 'valid-code', label: '../evil;label!' },
      });
      const elapsedMs = Date.now() - t0;
      assert.equal(join1.status, 201, join1.text);
      assert.ok(elapsedMs < 500, `Expected async 201 return (< 500ms), took ${elapsedMs}ms`);
      const env1 = join1.json?.['environment'] as Record<string, unknown>;
      // P3-2: invalid requested & descriptor labels fall back to WhoIs short name 'worker-alpha'
      assert.equal(env1['label'], 'worker-alpha');
      assert.equal(server.db.getWorkerJoinTokenById(tokenId)?.uses_count, 1);

      // P1-4: Idempotent retry from SAME StableID with exhausted 1/1 token returns 200 with SAME id!
      const joinRetry = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': workerIp },
        body: { joinToken, pairingCode: 'valid-code-2' },
      });
      assert.equal(joinRetry.status, 200, joinRetry.text);
      assert.equal(joinRetry.json?.['alreadyEnrolled'], true);
      assert.equal((joinRetry.json?.['environment'] as Record<string, unknown>)['id'], env1['id']);
      assert.equal(server.db.getWorkerJoinTokenById(tokenId)?.uses_count, 1);

      // Different StableID claiming same environmentId -> 409 conflict!
      const hijackAttempt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': spoofWorkerIp },
        body: { joinToken, pairingCode: 'valid-code-3' },
      });
      assert.equal(hijackAttempt.status, 409);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-5: transient renewal error marks offline (not needs_reauth); 401 sets needs_reauth without relink storms and auto-restores active when renewal succeeds', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-5-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new FakeT3FleetClient();
    const hostA = fleet.registerHost({
      url: 'http://127.0.0.1:41401',
      environmentId: 't3-a',
      label: 'host-a',
    });
    const hostB = fleet.registerHost({
      url: 'http://127.0.0.1:41402',
      environmentId: 't3-b',
      label: 'host-b',
    });

    const server = new HubServer({ config, t3Client: fleet });
    try {
      const expiringSoon = new Date(Date.now() + 60_000).toISOString();
      const envA = await seedEnv(server, hostA, {
        id: 'env-a',
        status: 'active',
        meshEnabled: true,
        tokenExpiresAt: expiringSoon,
      });
      const envB = await seedEnv(server, hostB, {
        id: 'env-b',
        status: 'active',
        meshEnabled: true,
      });

      // 1. Transient network error (503 / timeout) on /oauth/token -> offline, NOT needs_reauth!
      hostA.onRenew = async () => {
        throw new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 503: unavailable', 502, 503);
      };
      await server.reconciler.reconcileNow({ actor: 'test-p1-5-transient' });
      let afterTransient = server.db.getEnvironmentById(envA.id)!;
      assert.equal(afterTransient.status, 'active', '503/network error must NOT set needs_reauth');
      assert.equal(afterTransient.online, 0, 'Transient renewal error should mark host offline');

      // 2. HTTP 401 from /oauth/token -> transitions to needs_reauth
      hostA.onRenew = async () => {
        throw new RedactedError('renewal_failed', 'OAuth token exchange failed with HTTP 401: invalid_credential', 502, 401);
      };
      await server.reconciler.reconcileNow({ actor: 'test-p1-5-401' });
      assert.equal(server.db.getEnvironmentById(envA.id)?.status, 'needs_reauth');

      // 3. While needs_reauth, N x N loop MUST skip mutations (zero relink storms!)
      hostB.createdPairingTokens.length = 0;
      hostA.linkPeerCalls.length = 0;
      // Set token far future so Priority 2 doesn't retry yet, verifying N x N loop itself freezes mutations
      server.db.updateEnvironmentTokens(envA.id, {
        accessToken: 'tok-still-needs-reauth',
        tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
        windowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
      });
      await server.reconciler.reconcileNow({ actor: 'test-p1-5-no-storm' });
      assert.equal(hostA.linkPeerCalls.length, 0, 'needs_reauth host must NOT trigger relink storms');
      assert.equal(server.db.getMeshEdgeState(envA.id, envB.id)?.state, 'NEEDS_REAUTH');

      // 4. When renewal later succeeds -> status automatically restores to active!
      hostA.onRenew = undefined;
      server.db.updateEnvironmentTokens(envA.id, {
        accessToken: 'tok-expiring-now',
        tokenExpiresAt: new Date(Date.now() - 1000).toISOString(),
        windowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
      });
      await server.reconciler.reconcileNow({ actor: 'test-p1-5-recover' });
      assert.equal(
        server.db.getEnvironmentById(envA.id)?.status,
        'active',
        'Successful renewAccessToken must automatically restore active status from needs_reauth',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-1: single pendingRerun slot coalesces concurrent reconcileNow callers with zero overlapping cycles', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-1-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new FakeT3FleetClient();
    const hostA = fleet.registerHost({
      url: 'http://127.0.0.1:41501',
      environmentId: 't3-a',
      label: 'host-a',
    });

    let activeProbes = 0;
    let maxConcurrentProbes = 0;
    let totalProbes = 0;
    let releaseFirstCycle!: () => void;
    const firstCycleStarted = new Promise<void>((resolve) => {
      hostA.onProbe = async () => {
        activeProbes += 1;
        totalProbes += 1;
        maxConcurrentProbes = Math.max(maxConcurrentProbes, activeProbes);
        if (totalProbes === 1) {
          resolve();
          await new Promise<void>((r) => {
            releaseFirstCycle = r;
          });
        }
        activeProbes -= 1;
      };
    });

    const server = new HubServer({ config, t3Client: fleet });
    try {
      const envA = await seedEnv(server, hostA, { id: 'env-a' });

      const c1 = server.reconciler.reconcileNow({ actor: 'c1' });
      await firstCycleStarted;

      // Fire 5 concurrent callers with distinct envId/forceRelink while Cycle 1 is active
      const waiters = [
        server.reconciler.reconcileNow({ envId: envA.id, actor: 'w1' }),
        server.reconciler.reconcileNow({ envId: 'env-other-1', actor: 'w2' }),
        server.reconciler.reconcileNow({ envId: 'env-other-2', forceRelink: true, actor: 'w3' }),
        server.reconciler.reconcileNow({ forceEdges: [{ sourceEnvId: envA.id, targetEnvId: 'x' }], actor: 'w4' }),
        server.reconciler.reconcileNow({ envId: 'env-other-3', actor: 'w5' }),
      ];

      releaseFirstCycle();
      await c1;
      const results = await Promise.all(waiters);

      assert.equal(maxConcurrentProbes, 1, 'Reconcile cycles must NEVER overlap concurrently');
      assert.equal(totalProbes, 2, 'All 5 concurrent callers must coalesce into ONE single follow-up cycle');
      for (const r of results) {
        assert.equal(r.startedAt, results[0]!.startedAt, 'All coalesced waiters share one follow-up cycle');
      }
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-2 & P2-3 & P3-1: guarded unlinkEdge never aborts cycle or liveness ping; no afterAllIds human misattribution; orphan GC revokes stale mcp-client; omits expectedLabel', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-2-');
    const healthPings: string[] = [];
    const pingFetchFn: HealthcheckFetchFn = async (url) => {
      healthPings.push(url);
      return { ok: true, status: 200 };
    };
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: true,
      healthchecksLivenessUrl: 'http://127.0.0.1:9999/live',
      livenessPingIntervalMs: 0,
    });
    const fleet = new FakeT3FleetClient();
    const hostA = fleet.registerHost({
      url: 'http://127.0.0.1:41601',
      environmentId: 't3-a',
      label: 'host-a',
    });
    const hostB = fleet.registerHost({
      url: 'http://127.0.0.1:41602',
      environmentId: 't3-b',
      label: 'host-b',
    });
    const hostC = fleet.registerHost({
      url: 'http://127.0.0.1:41603',
      environmentId: 't3-c',
      label: 'host-c',
    });

    // Make A -> B unlink fail on A (simulates source dropping mid-unlink)
    hostA.peerLinks.push({
      environmentId: hostB.environmentId,
      label: hostB.label,
      urls: [hostB.url],
      access: 'full-access',
      linkedAt: new Date().toISOString(),
    });
    hostA.onUnlinkPeer = async () => {
      throw new Error('simulated_unlink_rpc_boom');
    };

    const server = new HubServer({ config, t3Client: fleet, pingFetchFn });
    try {
      const envA = await seedEnv(server, hostA, { id: 'env-a', status: 'quarantined', meshEnabled: false });
      const envB = await seedEnv(server, hostB, { id: 'env-b', status: 'active', meshEnabled: true });
      const envC = await seedEnv(server, hostC, { id: 'env-c', status: 'active', meshEnabled: true });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envA.id,
        targetEnvId: envB.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-a-b',
        state: 'CONVERGED',
      });

      // Run cycle: A -> B unlink throws on source A, but cycle MUST NOT abort:
      // B <-> C must still converge AND liveness ping must fire!
      const cycle = await server.reconciler.reconcileNow({ actor: 'test-p2-2' });
      assert.equal(cycle.livenessPingSent, true, 'Liveness ping must still fire despite failing edge');
      assert.ok(healthPings.includes('http://127.0.0.1:9999/live'));
      assert.equal(server.db.getMeshEdgeState(envB.id, envC.id)?.state, 'CONVERGED');
      assert.equal(server.db.getMeshEdgeState(envC.id, envB.id)?.state, 'CONVERGED');

      // P3-1: Verify expectedLabel was omitted on linkPeer calls!
      assert.ok(hostB.linkPeerCalls.length >= 1);
      for (const call of hostB.linkPeerCalls) {
        assert.equal('expectedLabel' in call, false, 'P3-1: expectedLabel must be omitted on peerLinks.link');
      }

      // P2-3a: Safe orphan GC revokes stale mcp-client labelled for host-b on host-c while keeping current!
      const currentBcSid = server.db.getMeshEdgeState(envB.id, envC.id)!.target_session_id!;
      hostC.clientSessions.push({
        sessionId: 'sid-orphan-b-on-c',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        client: { label: 'T3 Code · host-b', deviceType: 'bot' },
      });
      const gcCycle = await server.reconciler.reconcileNow({ actor: 'test-p2-3-gc' });
      assert.ok(gcCycle.revokedOrphans >= 1);
      assert.ok(hostC.revokedSessions.includes('sid-orphan-b-on-c'), 'Orphan GC must revoke stale mcp-client');
      assert.equal(hostC.revokedSessions.includes(currentBcSid), false, 'Current target_session_id must survive GC');

      // P2-3b: Drop afterAllIds fallback — concurrent human session during link must NEVER be recorded as target_session_id!
      hostC.omitNewMcpSessionOnLink = true;
      hostB.onLinkPeer = async (params) => {
        // Concurrent human device pairs on C during the link window!
        hostC.clientSessions.push({
          sessionId: 'sid-concurrent-human-phone',
          subject: 'user',
          method: 'session-cookie',
          client: { label: 'Owner-iPhone', deviceType: 'mobile' },
        });
        return { expiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(), urls: [String(params['url'])] };
      };
      await server.reconciler.reconcileNow({
        forceEdges: [{ sourceEnvId: envB.id, targetEnvId: envC.id }],
        actor: 'test-p2-3-no-fallback',
      });
      assert.equal(
        server.db.getMeshEdgeState(envB.id, envC.id)?.target_session_id,
        null,
        'Concurrent human session must NEVER be misattributed as target_session_id',
      );
      assert.equal(
        hostC.revokedSessions.includes('sid-concurrent-human-phone'),
        false,
        'Concurrent human session must NOT be revoked',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-4 & P3-8: Lockdown revokes unknown mcp-client & pairingLinks, skips current=true, continues past single 404; bad URI encoding returns 400 and missing sessionId rejects enroll', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-4-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const ownerIp = '100.64.92.1';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-p2-4',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const fleet = new FakeT3FleetClient();
    const hostH = fleet.registerHost({
      url: 'http://127.0.0.1:41701',
      environmentId: 't3-h',
      label: 'host-h',
    });
    const hostPeer = fleet.registerHost({
      url: 'http://127.0.0.1:41702',
      environmentId: 't3-p',
      label: 'host-peer',
    });

    hostH.clientSessions.push(
      { sessionId: 'sid-current-flag', subject: 'client', current: true, client: { label: 'hub-current' } },
      { sessionId: 'sid-protected-hermes', subject: 'mcp-client', client: { label: 'hermes' } },
      { sessionId: 'sid-attributed-peer', subject: 'mcp-client', client: { label: 'T3 Code · host-peer' } },
      { sessionId: 'sid-unknown-attacker-mcp', subject: 'mcp-client', client: { label: 'evil-bot' } },
      { sessionId: 'sid-returns-404', subject: 'client', client: { label: 'stale-client' } },
      { sessionId: 'sid-human-after-404', subject: 'client', client: { label: 'tablet' } },
    );
    hostH.pairingLinks.push({ id: 'pair-attacker-1', label: 'sneaky-code' });
    hostH.onRevokeSession = async (sid) => {
      if (sid === 'sid-returns-404') {
        throw new RedactedError('client_revoke_failed', 'HTTP 404 not found', 502, 404);
      }
    };

    const server = new HubServer({ config, whois, t3Client: fleet });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const authed = await authenticateOwner(sock, ownerIp, config);

      const envH = await seedEnv(server, hostH, { id: 'env-h' });
      const envP = await seedEnv(server, hostPeer, { id: 'env-p' });

      server.db.addProtectedSession({
        envId: envH.id,
        sessionId: 'sid-protected-hermes',
        reason: 'Hermes',
        createdBy: 'owner',
      });
      server.db.upsertMeshEdgeState({
        sourceEnvId: envP.id,
        targetEnvId: envH.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-attributed-peer',
        state: 'CONVERGED',
      });

      const lockRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        headers: authed,
        body: { dryRun: false, includePeerLinks: false },
      });
      assert.equal(lockRes.status, 200, lockRes.text);

      // Direct target-side assertions on hostH:
      assert.equal(hostH.revokedSessions.includes(`hub-sid-${hostH.label}`), false);
      assert.equal(hostH.revokedSessions.includes('sid-current-flag'), false, 'P3-8: current===true must be skipped');
      assert.equal(hostH.revokedSessions.includes('sid-protected-hermes'), false);
      assert.equal(hostH.revokedSessions.includes('sid-attributed-peer'), false);

      assert.ok(
        hostH.revokedSessions.includes('sid-unknown-attacker-mcp'),
        'P2-4: Unattributed mcp-client token MUST be revoked by Lockdown!',
      );
      assert.ok(
        hostH.revokedSessions.includes('sid-human-after-404'),
        'P2-4: Single 404 revoke MUST NOT stall remaining revocations on the host!',
      );
      assert.ok(
        hostH.revokedPairingLinks.includes('pair-attacker-1'),
        'P2-4: Unredeemed pairingLinks MUST be revoked by Lockdown!',
      );
      assert.equal(
        server.db.listPendingActions(true, envH.id).length,
        0,
        'Single 404 error must not permanently re-queue whole host',
      );

      // P3-8: Malformed percent-encoding in DELETE /protected-sessions/:env/:sid -> 400 (not 500!)
      const badUri = await unixRequest(sock, {
        method: 'DELETE',
        path: '/hub/api/v1/protected-sessions/%E0%A4%A/sid-1',
        headers: authed,
      });
      assert.equal(badUri.status, 400);
      assert.equal(badUri.json?.['error'], 'invalid_uri_encoding');

      // P3-8: Lane 1 enroll rejects response without valid sessionId
      const hostNoSid = fleet.registerHost({
        url: 'http://127.0.0.1:41709',
        environmentId: 't3-nosid',
        label: 'no-sid-host',
      });
      hostNoSid.onBootstrap = async () => ({
        accessToken: 'opaque-no-sid',
        tokenType: 'DPoP',
        expiresIn: 3600,
        sessionId: null,
        claims: null,
        tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
        renewalWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
      });
      hostNoSid.onAuthSession = async () => ({
        authenticated: true,
        permissions: ['access:read'],
      });
      const noSidRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        headers: authed,
        body: { url: hostNoSid.url, pairingCode: 'code-1', label: 'no-sid-host' },
      });
      assert.equal(noSidRes.status, 502);
      assert.equal(noSidRes.json?.['error'], 'missing_session_id');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-5: partition guard skips ephemeral worker auto-reap when >= 80% probes fail OR tailscaled BackendState !== Running', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-5-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new FakeT3FleetClient();

    const core1 = fleet.registerHost({
      url: 'http://127.0.0.1:41801',
      environmentId: 't3-c1',
      label: 'core-1',
      online: false,
    });
    const core2 = fleet.registerHost({
      url: 'http://127.0.0.1:41802',
      environmentId: 't3-c2',
      label: 'core-2',
      online: false,
    });
    const ephWorker = fleet.registerHost({
      url: 'http://127.0.0.1:41803',
      environmentId: 't3-ew',
      label: 'eph-worker',
      online: false,
    });

    let backendState: string | null = 'Running';
    const server = new HubServer({
      config,
      t3Client: fleet,
      tailscaledStatusFn: async () => backendState,
    });

    try {
      const oldOffline = new Date(Date.now() - 60 * 60 * 1000).toISOString();
      await seedEnv(server, core1, { id: 'env-c1', online: false, offlineSinceAt: oldOffline });
      await seedEnv(server, core2, { id: 'env-c2', online: false, offlineSinceAt: oldOffline });
      const envW = await seedEnv(server, ephWorker, {
        id: 'env-ew',
        trustTier: 'worker',
        lifecycle: 'ephemeral',
        reapAfterMinutes: 5,
        online: false,
        offlineSinceAt: oldOffline,
      });

      // Subcase A: 3/3 = 100% (>= 80%) probes failed -> partition guard skips reaping!
      const c1 = await server.reconciler.reconcileNow({ actor: 'test-p2-5-probes' });
      assert.equal(c1.reapedWorkers.length, 0);
      assert.ok(server.db.getEnvironmentById(envW.id), 'Ephemeral worker must NOT be reaped during fleet partition');

      // Subcase B: Core hosts come back online (only 1/3 = 33% failed), BUT tailscaled reports Stopped -> still skips!
      core1.online = true;
      core2.online = true;
      backendState = 'Stopped';
      const c2 = await server.reconciler.reconcileNow({ actor: 'test-p2-5-ts' });
      assert.equal(c2.reapedWorkers.length, 0);
      assert.ok(server.db.getEnvironmentById(envW.id), 'Ephemeral worker must NOT be reaped while tailscaled !== Running');

      // Subcase C: tailscaled Running AND < 80% probes failed -> now reaps normally!
      backendState = 'Running';
      const c3 = await server.reconciler.reconcileNow({ actor: 'test-p2-5-healthy' });
      assert.deepEqual(c3.reapedWorkers, [envW.id]);
      assert.equal(server.db.getEnvironmentById(envW.id), null);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-6 & P3-4: caps malicious WS unexpected-response body at 8 KiB + timeout, truncates probe_failed to 512 chars, and enforces per-cycle deadline', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-6-');
    let mode: 'infinite-flood' | 'silent-hang' | 'huge-probe' = 'infinite-flood';

    const maliciousServer = http.createServer((req, res) => {
      if (req.url?.startsWith('/.well-known/t3/environment')) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('X'.repeat(4000));
        return;
      }
      if (req.url?.startsWith('/api/auth/websocket-ticket/')) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('no ticket');
        return;
      }
      // Malicious /ws response (non-101)
      res.writeHead(503, { 'Content-Type': 'text/plain' });
      if (mode === 'infinite-flood') {
        // Stream 128 KiB continuously without ending
        const chunk = Buffer.alloc(16 * 1024, 0x41);
        const interval = setInterval(() => {
          if (res.destroyed) {
            clearInterval(interval);
            return;
          }
          res.write(chunk);
        }, 5);
        res.once('close', () => clearInterval(interval));
      } else if (mode === 'silent-hang') {
        // Never send body or end -> must trip defaultTimeoutMs!
        res.flushHeaders();
      }
    });

    await new Promise<void>((resolve) => maliciousServer.listen(0, '127.0.0.1', resolve));
    const port = (maliciousServer.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const client = new T3Client({
        tailnetDomain: 'example.ts.net',
        allowLoopbackForTests: true,
        defaultTimeoutMs: 350,
      });
      const kp = await generateDpopKeyPair();
      const auth: DpopAuthContext = { keyPair: kp, accessToken: 'eyJzaWQiOiJ0ZXN0In0.sig' };

      // 1. P3-4: probe_failed error body truncated to 512 chars (never 4000+ chars!)
      mode = 'huge-probe';
      await assert.rejects(
        () => client.probeWellKnown(baseUrl),
        (err: unknown) => {
          assert.ok(err instanceof RedactedError);
          assert.equal(err.code, 'probe_failed');
          assert.ok(err.message.length < 600, `Expected truncated probe_failed error (< 600 chars), got ${err.message.length}`);
          return true;
        },
      );

      // 2. P2-6a: Infinite streaming HTTP 503 on /ws -> capped at 8 KiB & destroyed immediately!
      mode = 'infinite-flood';
      const tFlood = Date.now();
      await assert.rejects(() => client.openRpcSession(baseUrl, auth), /ws_upgrade_failed|503|AAA/);
      assert.ok(Date.now() - tFlood < 1500, 'Streaming unexpected-response must be capped & destroyed fast');

      // 3. P2-6b: Silent hanging HTTP 503 on /ws -> trips defaultTimeoutMs cleanly!
      mode = 'silent-hang';
      const tHang = Date.now();
      await assert.rejects(() => client.openRpcSession(baseUrl, auth), /timed out|ws_upgrade_failed/i);
      assert.ok(Date.now() - tHang < 1500, 'Hanging unexpected-response must time out cleanly');

      // 4. P2-6c: Per-cycle deadline stops loop cleanly & records mesh.cycle_deadline_exceeded
      let fakeNow = Date.now();
      const fleet = new FakeT3FleetClient();
      const h1 = fleet.registerHost({ url: 'http://127.0.0.1:41901', environmentId: 't3-d1', label: 'd1' });
      const h2 = fleet.registerHost({ url: 'http://127.0.0.1:41902', environmentId: 't3-d2', label: 'd2' });
      h1.onProbe = () => {
        fakeNow += 500; // Push fake clock past 200ms cycleDeadlineMs
      };
      const cfg = makeTestConfig(tmpDir, {
        allowLoopbackForTests: true,
        cycleDeadlineMs: 200,
      });
      const srv = new HubServer({ config: cfg, t3Client: fleet, nowFn: () => fakeNow });
      try {
        await seedEnv(srv, h1, { id: 'env-d1' });
        await seedEnv(srv, h2, { id: 'env-d2' });
        await srv.reconciler.reconcileNow({ actor: 'test-deadline' });
        const auditRows = srv.audit.list({ limit: 20 });
        assert.ok(
          auditRows.some((r) => r.action === 'mesh.cycle_deadline_exceeded'),
          'Expected mesh.cycle_deadline_exceeded audit record when cycle deadline is exceeded',
        );
      } finally {
        await srv.close();
      }
    } finally {
      await new Promise<void>((resolve) => maliciousServer.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-7, P0-1, P3-9, P3-10: entrypoint.sh strips T3_HUB_JOIN_TOKEN before t3 serve, fails non-zero when token unreadable/missing or on STARTUP_TIMEOUT, checks preflight health, and revokes only its own pairing IDs', async () => {
    const tmpDir = makeTempDir('t3-worker-p2-7-');
    try {
      // Case A (P2-7): T3_HUB_URL set + unreadable/missing token file + no .hub-enrolled -> exits 1 immediately!
      const missingRes = await runEntrypoint({
        tmpDir: path.join(tmpDir, 'case-missing'),
        env: {
          T3_HUB_URL: 'http://127.0.0.1:1',
          T3_HUB_JOIN_TOKEN_FILE: path.join(tmpDir, 'does-not-exist.secret'),
        },
      });
      assert.equal(missingRes.code, 1, `Expected exit 1 when token missing, got ${missingRes.code}`);
      assert.match(missingRes.stderr, /no join token/i);

      // Case B (P2-7 + P3-10): Fake T3_BIN dumps env of `t3 serve` and never listens -> proves
      // (1) T3_HUB_JOIN_TOKEN is ABSENT from t3 serve's environment, and
      // (2) STARTUP_TIMEOUT exits 1 (NOT 0!)
      const envDumpFile = path.join(tmpDir, 't3-serve-env.txt');
      const fakeT3Timeout = path.join(tmpDir, 'fake-t3-timeout.sh');
      fs.writeFileSync(
        fakeT3Timeout,
        `#!/usr/bin/env bash
if [ "$1" = "serve" ]; then
  env > "${envDumpFile}"
  exec sleep 30
fi
exit 0
`,
        { mode: 0o755 },
      );

      const timeoutRes = await runEntrypoint({
        tmpDir: path.join(tmpDir, 'case-timeout'),
        env: {
          T3_BIN: fakeT3Timeout,
          T3CODE_PORT: '1', // unreachable well-known
          T3_WORKER_READY_TIMEOUT_S: '1',
          T3_HUB_URL: 'http://127.0.0.1:1',
          T3_HUB_JOIN_TOKEN: 't3w_super_secret_should_not_be_in_t3_serve_env',
        },
      });
      assert.equal(timeoutRes.code, 1, `P3-10: STARTUP_TIMEOUT must exit 1 (got ${timeoutRes.code})`);
      const dumpedEnv = fs.readFileSync(envDumpFile, 'utf8');
      assert.equal(
        dumpedEnv.includes('T3_HUB_JOIN_TOKEN'),
        false,
        `P2-7: T3_HUB_JOIN_TOKEN MUST NOT leak into t3 serve environment!\n${dumpedEnv}`,
      );
      assert.equal(
        dumpedEnv.includes('t3w_super_secret_should_not_be_in_t3_serve_env'),
        false,
        'P2-7: Raw join token value MUST NOT appear in t3 serve environment',
      );

      // Case C (P0-1 preflight + P3-9 non-racy pairing cleanup):
      // Spin up tiny local HTTP server acting as both well-known and mock hub.
      let hubHealthStatus = 503;
      const hubServer = http.createServer((req, res) => {
        if (req.url === '/.well-known/t3/environment') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ environmentId: 'fake-env' }));
          return;
        }
        if (req.url === '/hub/api/v1/health') {
          res.writeHead(hubHealthStatus, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: hubHealthStatus === 200 ? 'ok' : 'down' }));
          return;
        }
        if (req.url === '/hub/api/v1/workers/join') {
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ environment: { id: 'hub-env-fake-1' } }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
      await new Promise<void>((resolve) => hubServer.listen(0, '127.0.0.1', resolve));
      const mockPort = (hubServer.address() as AddressInfo).port;

      try {
        const cliLogFile = path.join(tmpDir, 'fake-t3-cli.log');
        const fakeT3Join = path.join(tmpDir, 'fake-t3-join.sh');
        fs.writeFileSync(
          fakeT3Join,
          `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "${cliLogFile}"
if [ "$1" = "serve" ]; then
  exec sleep 30
elif [ "$1" = "auth" ] && [ "$2" = "pairing" ] && [ "$3" = "list" ]; then
  printf '[{"id":"startup-pair-1"},{"id":"concurrent-peer-link-keep-me"}]\\n'
  exit 0
elif [ "$1" = "auth" ] && [ "$2" = "pairing" ] && [ "$3" = "create" ]; then
  printf '{"id":"script-join-pair-2","credential":"pair-cred-secret"}\\n'
  exit 0
elif [ "$1" = "auth" ] && [ "$2" = "pairing" ] && [ "$3" = "revoke" ]; then
  exit 0
fi
exit 0
`,
          { mode: 0o755 },
        );

        // C1: Hub health returns 503 -> preflight fails BEFORE `auth pairing create` is ever called!
        const unreachableRes = await runEntrypoint({
          tmpDir: path.join(tmpDir, 'case-preflight-fail'),
          env: {
            T3_BIN: fakeT3Join,
            T3CODE_PORT: String(mockPort),
            T3_HUB_URL: `http://127.0.0.1:${mockPort}`,
            T3_HUB_JOIN_TOKEN: 't3w_preflight_tok',
            T3_HUB_PREFLIGHT_RETRIES: '1',
            T3_WORKER_TEST_MODE: '1',
          },
        });
        assert.equal(unreachableRes.code, 1, 'Unreachable hub must fail preflight with exit 1');
        assert.match(unreachableRes.stderr, /cannot reach t3-hub/i);
        const preflightLog = fs.readFileSync(cliLogFile, 'utf8');
        assert.equal(
          preflightLog.includes('auth pairing create'),
          false,
          'P0-1: Preflight failure must abort BEFORE minting a pairing code!',
        );

        // C2: Hub health returns 200 -> joins and revokes ONLY startup + script-join IDs (and if
        // `list` only returned `startup-pair-1` initially, concurrent `peer-link` created later is untouched!)
        fs.writeFileSync(cliLogFile, '');
        const fakeT3Selective = path.join(tmpDir, 'fake-t3-selective.sh');
        fs.writeFileSync(
          fakeT3Selective,
          `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "${cliLogFile}"
if [ "$1" = "serve" ]; then
  # Exit cleanly shortly after join so test completes quickly
  sleep 1.2
  exit 0
elif [ "$1" = "auth" ] && [ "$2" = "pairing" ] && [ "$3" = "list" ]; then
  printf '[{"id":"startup-pair-1"}]\\n'
  exit 0
elif [ "$1" = "auth" ] && [ "$2" = "pairing" ] && [ "$3" = "create" ]; then
  printf '{"id":"script-join-pair-2","credential":"pair-cred-secret"}\\n'
  exit 0
elif [ "$1" = "auth" ] && [ "$2" = "pairing" ] && [ "$3" = "revoke" ]; then
  exit 0
fi
exit 0
`,
          { mode: 0o755 },
        );
        hubHealthStatus = 200;
        const okRes = await runEntrypoint({
          tmpDir: path.join(tmpDir, 'case-selective-revoke'),
          env: {
            T3_BIN: fakeT3Selective,
            T3CODE_PORT: String(mockPort),
            T3_HUB_URL: `http://127.0.0.1:${mockPort}`,
            T3_HUB_JOIN_TOKEN: 't3w_ok_tok',
            T3_HUB_PREFLIGHT_RETRIES: '1',
            T3_WORKER_TEST_MODE: '1',
          },
        });
        assert.equal(okRes.code, 0, `Expected clean exit 0, got ${okRes.code}: ${okRes.stderr}`);
        const selectiveLog = fs.readFileSync(cliLogFile, 'utf8').trim().split('\n');
        // Must have called `auth pairing list` ONLY ONCE (at startup, BEFORE join), never after join!
        const listCalls = selectiveLog.filter((l) => l.includes('auth pairing list'));
        assert.equal(listCalls.length, 1, 'P3-9: Must capture startup IDs once and never list-and-wipe after join');
        assert.ok(selectiveLog.some((l) => l.includes('auth pairing revoke') && l.includes('startup-pair-1')));
        assert.ok(selectiveLog.some((l) => l.includes('auth pairing revoke') && l.includes('script-join-pair-2')));
      } finally {
        await new Promise<void>((resolve) => hubServer.close(() => resolve()));
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

function runEntrypoint(opts: {
  tmpDir: string;
  env: Record<string, string>;
}): Promise<{ code: number; stdout: string; stderr: string }> {
  fs.mkdirSync(opts.tmpDir, { recursive: true });
  const homeDir = path.join(opts.tmpDir, 'home');
  const t3Home = path.join(opts.tmpDir, 't3');
  const tmpSub = path.join(opts.tmpDir, 'tmp');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(t3Home, { recursive: true });
  fs.mkdirSync(tmpSub, { recursive: true });

  return new Promise((resolve, reject) => {
    const child = spawn(ENTRYPOINT_SH, [], {
      env: {
        PATH: process.env['PATH'] ?? '/usr/local/bin:/usr/bin:/bin',
        HOME: homeDir,
        TMPDIR: tmpSub,
        T3CODE_HOME: t3Home,
        T3_WORKER_NAME: 'test-worker-p27',
        T3_WORKER_LIFECYCLE: 'persistent',
        ...opts.env,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d: Buffer) => {
      stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d: Buffer) => {
      stderr += d.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code: code ?? -1, stdout, stderr }));
  });
}
