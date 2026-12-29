import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import {
  UrlGuardError,
  createPinnedLookup,
  guardedFetch,
  isHardDeniedIp,
  pinnedHttpRequest,
  validateEnvironmentUrl,
  type DnsLookupFn,
} from '../src/auth/url-guard.ts';
import { HubCore } from '../src/core/hub-core.ts';
import { HubDatabase, type EnvironmentStatus, type TransportClass, type TrustTier } from '../src/db.ts';
import { CoreError } from '../src/ops/types.ts';
import { RedactedError, formatShortErrorCode } from '../src/redact.ts';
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
import { makeTempDir, makeTestConfig } from './helpers.ts';

interface SimHost {
  url: string;
  environmentId: string;
  label: string;
  hubSessionId: string;
  online: boolean;
  serverVersion: string;
  orchestrationProtocolVersion: number;
  settings: Record<string, unknown>;
  peerLinks: PeerLinkSummary[];
  clientSessions: Array<Record<string, unknown>>;
  pairingLinks: Array<Record<string, unknown>>;
  createdPairingIds: string[];
  revokedPairingIds: string[];
  revokedSessions: string[];
  linkPeerCalls: Array<Record<string, unknown>>;
  renewCalls: number;
  probeOverrideEnvId?: string;
  probeError?: Error;
  linkError?: Error;
  omitNewMcpSessionOnLink?: boolean;
}

class SimFleetClient extends T3Client {
  public readonly hosts = new Map<string, SimHost>();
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
      settings: { linkedEnvironmentsEnabled: true },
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
    return host;
  }

  private get(url: string): SimHost {
    const h = this.hosts.get(url);
    if (!h) throw new RedactedError('unknown_host', `No sim host at ${url}`, 502);
    return h;
  }

  public override async probeWellKnown(baseUrl: string): Promise<ExecutionEnvironmentDescriptor> {
    const h = this.get(baseUrl);
    if (h.probeError) throw h.probeError;
    if (!h.online) throw new RedactedError('probe_failed', 'Host offline', 502, 503);
    return {
      environmentId: h.probeOverrideEnvId ?? h.environmentId,
      label: h.label,
      serverVersion: h.serverVersion,
      orchestrationProtocolVersion: h.orchestrationProtocolVersion,
      alwaysOn: true,
    };
  }

  public override async exchangeBootstrap(baseUrl: string): Promise<TokenExchangeResult> {
    const h = this.get(baseUrl);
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
    const h = this.get(baseUrl);
    return {
      authenticated: true,
      sessionId: h.hubSessionId,
      permissions: ['orchestration:read', 'access:read', 'access:write'],
    };
  }

  public override async renewAccessToken(baseUrl: string): Promise<TokenExchangeResult> {
    const h = this.get(baseUrl);
    h.renewCalls += 1;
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
    const h = this.get(baseUrl);
    const id = `pair-${this.seq++}`;
    h.createdPairingIds.push(id);
    h.pairingLinks.push({ id, label: body.label ?? 'link' });
    return {
      id,
      credential: `cred-${id}`,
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
    const h = this.get(baseUrl);
    h.revokedPairingIds.push(id);
    h.pairingLinks = h.pairingLinks.filter((p) => p['id'] !== id);
    return { revoked: true };
  }

  public override async revokeClientSession(
    baseUrl: string,
    _auth: DpopAuthContext,
    sessionId: string,
  ): Promise<{ revoked: boolean }> {
    const h = this.get(baseUrl);
    h.revokedSessions.push(sessionId);
    h.clientSessions = h.clientSessions.filter((s) => s['sessionId'] !== sessionId);
    return { revoked: true };
  }

  public override async getAuthAccessSnapshot(baseUrl: string): Promise<AuthAccessSnapshot> {
    const h = this.get(baseUrl);
    return {
      pairingLinks: h.pairingLinks.map((p) => ({ ...p })),
      clientSessions: [...h.clientSessions],
      connectDevices: [],
    };
  }

  public override async openRpcSession(baseUrl: string): Promise<T3RpcSession> {
    const h = this.get(baseUrl);
    const fleet = this;
    const fakeSession = {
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
        return { links: [...h.peerLinks] };
      },
      async linkPeer(params: Record<string, unknown>) {
        h.linkPeerCalls.push(params);
        if (h.linkError) throw h.linkError;
        const targetUrl = String(params['url']);
        const targetHost =
          fleet.hosts.get(targetUrl) ??
          [...fleet.hosts.values()].find((x) => x.environmentId === params['expectedEnvironmentId']);
        const access = String(params['access']);
        const expiresAt = new Date(Date.now() + 30 * 86400_000).toISOString();
        if (targetHost) {
          h.peerLinks = h.peerLinks.filter((l) => l.environmentId !== targetHost.environmentId);
          h.peerLinks.push({
            environmentId: targetHost.environmentId,
            label: targetHost.label,
            urls: [targetUrl],
            access,
            linkedAt: new Date().toISOString(),
            expiresAt,
          });
          if (!targetHost.omitNewMcpSessionOnLink) {
            targetHost.clientSessions.push({
              sessionId: `mcp-sid-${fleet.seq++}`,
              subject: 'mcp-client',
              method: 'bearer-access-token',
              issuedAt: new Date().toISOString(),
              client: { label: `Link · ${h.label}`, deviceType: 'bot' },
            });
          }
        }
        return { expiresAt, urls: [targetUrl] };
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
    egressZones?: Array<'tailnet' | 'internet' | 'lan'>;
    trustTier?: TrustTier;
    status?: EnvironmentStatus;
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
    egressZones: opts.egressZones,
    serverVersion: host.serverVersion,
    orchestrationProto: host.orchestrationProtocolVersion,
    lifecycle: 'persistent',
    trustTier: opts.trustTier ?? 'workstation',
    meshEnabled: opts.meshEnabled ?? true,
    status: opts.status ?? 'active',
    dpopThumbprint: kp.jkt,
    dpopSessionId: host.hubSessionId,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: `tok-${opts.id}`,
    dpopTokenExpiresAt: opts.tokenExpiresAt ?? new Date(Date.now() + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    online: host.online,
  });
}

describe('Stage 10A: Option B HTTPS-only Transport Profiles, Asymmetric Mesh, & 5 Red-Team Bug Fixes', () => {
  it('enforces all 4 HTTPS-only transport profiles, refuses http:// everywhere, and enforces the non-overridable IP deny-list', async () => {
    const tailnetDomain = 'example.ts.net';
    const dnsMap: Record<string, string[]> = {
      'host1.example.ts.net': ['100.88.10.4'],
      'meta-ts.example.ts.net': ['100.100.100.200'],
      'prod-0123456789abcdef.t3coderelay.com': ['104.21.44.10'],
      'evil-relay.t3coderelay.com': ['192.168.100.9'],
      'imds-relay.t3coderelay.com': ['169.254.169.254'],
      'mapped-relay.t3coderelay.com': ['::ffff:127.0.0.1'],
      'nat64-relay.t3coderelay.com': ['64:ff9b::169.254.169.254'],
      't3.custom.dev': ['203.0.114.20'],
      'box.fleet.dev': ['198.51.101.42'],
      'priv.fleet.dev': ['10.0.0.5'],
    };
    const dnsLookup: DnsLookupFn = async (h) => {
      const ips = dnsMap[h];
      if (!ips) throw new Error(`ENOTFOUND ${h}`);
      return ips.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
    };

    const opts = {
      tailnetDomain,
      allowedPublicHosts: ['t3.custom.dev', '*.fleet.dev'],
      allowedLanCidrs: ['192.168.100.0/24'],
      denyCidrs: ['192.168.100.2/32', '192.168.100.9/32'],
      localIps: ['192.168.100.136'],
      dnsLookup,
    };

    // 1. tailnet profile
    const rTailnet = await validateEnvironmentUrl('https://host1.example.ts.net:7443', opts);
    assert.equal(rTailnet.transportClass, 'tailnet');
    assert.equal(rTailnet.zone, 'tailnet');
    assert.equal(rTailnet.pinnedAddress.address, '100.88.10.4');

    // 2. t3-relay profile (443 only, public IP only)
    const rRelay = await validateEnvironmentUrl('https://prod-0123456789abcdef.t3coderelay.com', opts);
    assert.equal(rRelay.transportClass, 't3-relay');
    assert.equal(rRelay.zone, 'internet');
    assert.equal(rRelay.pinnedAddress.address, '104.21.44.10');

    await assert.rejects(
      () => validateEnvironmentUrl('https://prod-0123456789abcdef.t3coderelay.com:7443', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'port_not_allowed',
    );
    await assert.rejects(
      () => validateEnvironmentUrl('https://evil-relay.t3coderelay.com', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'ip_operator_denied',
    );
    await assert.rejects(
      () => validateEnvironmentUrl('https://imds-relay.t3coderelay.com', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'ip_hard_denied',
    );
    await assert.rejects(
      () => validateEnvironmentUrl('https://mapped-relay.t3coderelay.com', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'ip_hard_denied',
    );
    await assert.rejects(
      () => validateEnvironmentUrl('https://nat64-relay.t3coderelay.com', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'ip_hard_denied',
    );

    // 3. public-https profile (exact host + *.suffix, ports 443/7443, public IP only)
    const rPub1 = await validateEnvironmentUrl('https://t3.custom.dev', opts);
    assert.equal(rPub1.transportClass, 'public-https');
    const rPub2 = await validateEnvironmentUrl('https://box.fleet.dev:7443', opts);
    assert.equal(rPub2.transportClass, 'public-https');
    await assert.rejects(
      () => validateEnvironmentUrl('https://unlisted.example.org', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'domain_not_allowed',
    );
    await assert.rejects(
      () => validateEnvironmentUrl('https://priv.fleet.dev', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'non_public_ip',
    );

    // 4. lan-https profile (HTTPS IP literal in allowedLanCidrs minus denyCidrs & hard deny-list)
    const rLan = await validateEnvironmentUrl('https://192.168.100.50:7443', opts);
    assert.equal(rLan.transportClass, 'lan-https');
    assert.equal(rLan.zone, 'lan');

    // Operator denyCidrs override allowedLanCidrs!
    await assert.rejects(
      () => validateEnvironmentUrl('https://192.168.100.2:443', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'ip_operator_denied',
    );
    await assert.rejects(
      () => validateEnvironmentUrl('https://192.168.100.9:8006', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'ip_operator_denied',
    );
    // Hub's own local IP is hard-denied!
    await assert.rejects(
      () => validateEnvironmentUrl('https://192.168.100.136:7443', opts),
      (e: unknown) => e instanceof UrlGuardError && e.code === 'ip_hard_denied',
    );
    // Plaintext http:// is unconditionally refused across ALL profiles in production!
    for (const httpUrl of [
      'http://host1.example.ts.net',
      'http://prod-0123456789abcdef.t3coderelay.com',
      'http://t3.custom.dev',
      'http://192.168.100.50:3773',
    ]) {
      await assert.rejects(
        () => validateEnvironmentUrl(httpUrl, opts),
        (e: unknown) => e instanceof UrlGuardError && e.code === 'scheme_not_allowed',
      );
    }

    // Hard deny-list comprehensive check (including IPv4-mapped IPv6, NAT64, Tailscale metadata, multicast, loopback)
    for (const deniedIp of [
      '127.0.0.1',
      '::1',
      '169.254.169.254',
      'fe80::1',
      '100.100.100.200',
      '0.0.0.0',
      '224.0.0.1',
      '255.255.255.255',
      '::',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:0001',
      '::ffff:169.254.169.254',
      '64:ff9b::169.254.169.254',
      '192.168.100.136',
    ]) {
      assert.equal(isHardDeniedIp(deniedIp, ['192.168.100.136']), true, `Expected ${deniedIp} to be hard-denied`);
    }
    await assert.rejects(
      () => validateEnvironmentUrl('https://meta-ts.example.ts.net', opts),
      (e: unknown) => e instanceof UrlGuardError && (e.code === 'non_tailnet_ip' || e.code === 'ip_hard_denied'),
    );
  });

  it('Bug 1: uses DNS-pinned lookup on real HTTP connections with ZERO second DNS resolution and blocks redirects', async () => {
    const server = http.createServer((req, res) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { Location: 'http://127.0.0.1/evil' });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, host: req.headers.host }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;

    try {
      // Direct pinnedHttpRequest with a synthetic hostname that does NOT exist in system DNS:
      // succeeds ONLY because pinnedLookup connects directly to 127.0.0.1 without calling system DNS!
      const validated = {
        origin: `http://nonexistent-rebind-test.invalid:${port}`,
        hostname: 'nonexistent-rebind-test.invalid',
        port,
        transportClass: 'loopback-test' as const,
        zone: 'tailnet' as const,
        isLoopbackTest: true,
        pinnedAddress: { address: '127.0.0.1', family: 4 as const },
        resolvedAddresses: ['127.0.0.1'],
      };
      const res = await pinnedHttpRequest(`${validated.origin}/ok`, validated, {
        method: 'GET',
        timeoutMs: 3000,
        maxBytes: 4096,
      });
      assert.equal(res.status, 200);
      assert.deepEqual(res.json, { ok: true, host: `nonexistent-rebind-test.invalid:${port}` });

      // Redirects are aborted immediately at the transport layer
      await assert.rejects(
        () =>
          pinnedHttpRequest(`${validated.origin}/redirect`, validated, {
            method: 'GET',
            timeoutMs: 3000,
            maxBytes: 4096,
          }),
        (e: unknown) => e instanceof UrlGuardError && e.code === 'redirect_blocked',
      );

      // Verify createPinnedLookup handles both { all: true } and single callback forms
      const pinned = createPinnedLookup({ address: '100.88.10.4', family: 4 });
      const single = await new Promise<{ address: string; family: number }>((resolve, reject) => {
        pinned('rebind.evil', {}, (err, address, family) => {
          if (err) reject(err);
          else resolve({ address: String(address), family: Number(family) });
        });
      });
      assert.deepEqual(single, { address: '100.88.10.4', family: 4 });

      const allRes = await new Promise<unknown>((resolve, reject) => {
        pinned('rebind.evil', { all: true }, (err, addresses) => {
          if (err) reject(err);
          else resolve(addresses);
        });
      });
      assert.deepEqual(allRes, [{ address: '100.88.10.4', family: 4 }]);

      // Real loopback guardedFetch without fetchFn uses pinnedHttpRequest
      const loopRes = await guardedFetch(`http://127.0.0.1:${port}/ok`, {
        tailnetDomain: 'example.ts.net',
        allowLoopbackForTests: true,
      });
      assert.equal(loopRes.status, 200);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('Bug 2: pins environmentId on probe & renewal -> quarantines immediately on mismatch with zero token/peer mutation', async () => {
    const tmpDir = makeTempDir('t3-hub-bug2-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new SimFleetClient();
    const hostA = fleet.addHost({ url: 'http://127.0.0.1:42101', environmentId: 't3-real-a', label: 'host-a' });
    const hostB = fleet.addHost({ url: 'http://127.0.0.1:42102', environmentId: 't3-real-b', label: 'host-b' });

    const core = new HubCore({ config, t3Client: fleet });
    try {
      const envA = await seedEnv(core, hostA, {
        id: 'env-a',
        transportClass: 'loopback-test',
        trustTier: 'core',
        tokenExpiresAt: new Date(Date.now() - 1000).toISOString(), // expired so renewal WOULD run if not quarantined!
      });
      await seedEnv(core, hostB, {
        id: 'env-b',
        transportClass: 'loopback-test',
        trustTier: 'workstation',
      });

      // Impostor takes over hostA's URL and advertises a different environmentId!
      hostA.probeOverrideEnvId = 't3-impostor-evil';

      await core.reconciler.reconcileNow({ actor: 'test-bug2' });

      const afterA = core.db.getEnvironmentById(envA.id)!;
      assert.equal(afterA.status, 'quarantined');
      assert.equal(afterA.mesh_enabled, 0);
      assert.equal(afterA.online, 0);
      assert.equal(afterA.last_error, 'environment_id_mismatch');
      assert.equal(hostA.renewCalls, 0, 'MUST NOT send DPoP token renewal to mismatched host');
      assert.equal(hostA.linkPeerCalls.length, 0, 'MUST NOT mutate peers on mismatched host');
      assert.equal(hostB.linkPeerCalls.length, 0, 'MUST NOT link peers to mismatched host');

      const auditRows = core.audit.list({ limit: 20 });
      assert.ok(
        auditRows.some((r) => r.action === 'env.identity_mismatch_quarantined' && r.outcome === 'denied'),
        'Must record critical mismatch quarantine audit entry',
      );

      // Direct manual renewEnvironmentDpopToken also enforces environmentId pinning!
      await assert.rejects(
        () => core.renewEnvironmentDpopToken(envA.id, 'owner@example.com'),
        (err: unknown) => err instanceof CoreError && err.code === 'environment_id_mismatch',
      );
      assert.equal(hostA.renewCalls, 0);
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Bug 3 & Bug 4: revokes leaked pairing code on failed peerLinks.link, enforces 30s->60s->5m->15m backoff, and stores sanitized short last_error', async () => {
    const tmpDir = makeTempDir('t3-hub-bug34-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new SimFleetClient();
    let nowMs = Date.parse('2026-12-25T08:00:00.000Z');

    const hostA = fleet.addHost({ url: 'http://127.0.0.1:42201', environmentId: 't3-a', label: 'host-a' });
    const hostB = fleet.addHost({ url: 'http://127.0.0.1:42202', environmentId: 't3-b', label: 'host-b' });
    const hostC = fleet.addHost({ url: 'http://127.0.0.1:42203', environmentId: 't3-c', label: 'host-c' });

    // Host A fails peerLinks.link with a noisy upstream HTTP 502 error containing raw HTML body
    hostA.linkError = new RedactedError(
      'rpc_failure',
      '<html><body>SUPER_SECRET_INTERNAL_HTML_BANNER_DO_NOT_STORE</body></html> HTTP 502',
      502,
      502,
    );
    // Host C fails probe with a raw HTML 502 body
    hostC.probeError = new RedactedError(
      'probe_failed',
      '<html><body>INTERNAL_PVE_BANNER_SHOULD_NEVER_PERSIST</body></html>',
      502,
      502,
    );

    const core = new HubCore({ config, t3Client: fleet, nowFn: () => nowMs });
    try {
      const envA = await seedEnv(core, hostA, { id: 'env-a', transportClass: 'loopback-test', trustTier: 'core' });
      const envB = await seedEnv(core, hostB, { id: 'env-b', transportClass: 'loopback-test', trustTier: 'worker' });
      const envC = await seedEnv(core, hostC, { id: 'env-c', transportClass: 'loopback-test', trustTier: 'sandbox' });

      // Attempt 1 -> fails -> pairing code MUST be revoked on B, backoff = +30s, last_error sanitized!
      await core.reconciler.reconcileNow({ actor: 'test-bug3' });
      assert.equal(hostB.createdPairingIds.length, 1);
      assert.deepEqual(
        hostB.revokedPairingIds,
        hostB.createdPairingIds,
        'Bug 3: Failed peerLinks.link must immediately revoke minted pairing code on target B',
      );
      let edge = core.db.getMeshEdgeState(envA.id, envB.id)!;
      assert.equal(edge.state, 'BACKOFF_ERROR');
      assert.equal(edge.attempt_count, 1);
      assert.equal(Date.parse(edge.retry_after!) - nowMs, 30_000, 'Attempt 1 backoff must be 30s');
      assert.equal(edge.last_error, 'upstream_http_502', 'Bug 4: edge last_error must be short structured code');
      assert.equal(edge.last_error!.includes('SUPER_SECRET'), false);

      // Bug 4 on environment probe last_error
      const envCRow = core.db.getEnvironmentById(envC.id)!;
      assert.equal(envCRow.last_error, 'upstream_http_502');
      assert.equal(envCRow.last_error!.includes('INTERNAL_PVE'), false);
      assert.ok(envCRow.last_error!.length <= 120);

      // Cycle 10s later (inside 30s backoff) -> MUST NOT mint a new pairing code!
      nowMs += 10_000;
      await core.reconciler.reconcileNow({ actor: 'test-bug3-skip' });
      assert.equal(hostB.createdPairingIds.length, 1, 'Must skip minting during backoff window');

      // Advance past 30s -> Attempt 2 -> backoff = +60s
      nowMs += 25_000;
      await core.reconciler.reconcileNow({ actor: 'test-bug3-a2' });
      assert.equal(hostB.createdPairingIds.length, 2);
      assert.equal(hostB.revokedPairingIds.length, 2);
      edge = core.db.getMeshEdgeState(envA.id, envB.id)!;
      assert.equal(edge.attempt_count, 2);
      assert.equal(Date.parse(edge.retry_after!) - nowMs, 60_000, 'Attempt 2 backoff must be 60s');

      // Advance past 60s -> Attempt 3 -> backoff = +5m (300s)
      nowMs += 61_000;
      await core.reconciler.reconcileNow({ actor: 'test-bug3-a3' });
      edge = core.db.getMeshEdgeState(envA.id, envB.id)!;
      assert.equal(edge.attempt_count, 3);
      assert.equal(Date.parse(edge.retry_after!) - nowMs, 300_000, 'Attempt 3 backoff must be 5m');

      // Advance past 5m -> Attempt 4 -> backoff = +15m (900s)
      nowMs += 301_000;
      await core.reconciler.reconcileNow({ actor: 'test-bug3-a4' });
      edge = core.db.getMeshEdgeState(envA.id, envB.id)!;
      assert.equal(edge.attempt_count, 4);
      assert.equal(Date.parse(edge.retry_after!) - nowMs, 900_000, 'Attempt 4 backoff must be 15m');

      // Sanity check formatShortErrorCode for timeout & dns_denied
      assert.equal(formatShortErrorCode(new RedactedError('rpc_timeout', 'RPC timeout', 504)), 'timeout');
      assert.equal(
        formatShortErrorCode(new UrlGuardError('ip_hard_denied', 'Blocked 169.254.169.254')),
        'dns_denied:ip_hard_denied',
      );
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Bug 5: orphan GC checks live source.peerLinks.list() and 120s grace window so timed-out links are NEVER killed', async () => {
    const tmpDir = makeTempDir('t3-hub-bug5-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: true });
    const fleet = new SimFleetClient();
    const nowMs = Date.parse('2026-12-25T09:00:00.000Z');

    const hostA = fleet.addHost({ url: 'http://127.0.0.1:42301', environmentId: 't3-a', label: 'host-a' });
    const hostB = fleet.addHost({ url: 'http://127.0.0.1:42302', environmentId: 't3-b', label: 'host-b' });

    const core = new HubCore({ config, t3Client: fleet, nowFn: () => nowMs });
    try {
      const envA = await seedEnv(core, hostA, { id: 'env-a', transportClass: 'loopback-test', trustTier: 'core' });
      const envB = await seedEnv(core, hostB, { id: 'env-b', transportClass: 'loopback-test', trustTier: 'worker' });

      // Simulate timed-out linkPeer that actually succeeded on A and created an mcp-client session on B,
      // while the hub's mesh_edge_state still has target_session_id = null!
      hostA.peerLinks.push({
        environmentId: hostB.environmentId,
        label: hostB.label,
        urls: [hostB.url],
        access: 'full-access',
        linkedAt: new Date(nowMs - 300_000).toISOString(),
        expiresAt: new Date(nowMs + 30 * 86400_000).toISOString(),
      });
      hostB.clientSessions.push({
        sessionId: 'mcp-live-unattributed',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        issuedAt: new Date(nowMs - 300_000).toISOString(), // older than 120s, so live peerLinks check must protect it!
        client: { label: `Link · ${hostA.label}`, deviceType: 'bot' },
      });
      // Also test 120s grace window on a brand-new session even when edge is already attributed
      hostB.clientSessions.push({
        sessionId: 'mcp-fresh-grace',
        subject: 'mcp-client',
        method: 'bearer-access-token',
        issuedAt: new Date(nowMs - 30_000).toISOString(), // 30s old < 120s grace window
        client: { label: `Link · ${hostA.label}`, deviceType: 'bot' },
      });

      core.db.upsertMeshEdgeState({
        sourceEnvId: envA.id,
        targetEnvId: envB.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: null,
        state: 'CONVERGED',
        lastReconciledAt: new Date(nowMs - 300_000).toISOString(),
      });

      const cycle = await core.reconciler.reconcileNow({ actor: 'test-bug5' });
      assert.equal(cycle.revokedOrphans, 0);
      assert.equal(
        hostB.revokedSessions.includes('mcp-live-unattributed'),
        false,
        'Bug 5: Orphan GC MUST NOT revoke active unattributed peer link confirmed by source.peerLinks.list()',
      );
      assert.equal(
        hostB.revokedSessions.includes('mcp-fresh-grace'),
        false,
        'Bug 5: Orphan GC MUST respect 120s grace window on fresh sessions',
      );
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('asymmetric mesh: Homelab -> Muse converges, Muse -> Homelab settles at UNREACHABLE_ZONE (0 codes, non-paging), human routes stay unfetched', async () => {
    const tmpDir = makeTempDir('t3-hub-asym-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: true,
      allowedPublicHosts: ['homelab-public.example.dev'],
    });
    const fleet = new SimFleetClient();
    const homelab = fleet.addHost({
      url: 'https://homelab.example.ts.net',
      environmentId: 't3-homelab',
      label: 'homelab',
    });
    const muse = fleet.addHost({
      url: 'https://prod-0123456789abcdef.t3coderelay.com',
      environmentId: 't3-muse',
      label: 'muse',
    });

    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'homelab.example.ts.net') return [{ address: '100.88.10.4', family: 4 }];
      if (h.endsWith('.t3coderelay.com')) return [{ address: '104.21.44.10', family: 4 }];
      if (h === 'homelab-public.example.dev') return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const core = new HubCore({ config, t3Client: fleet, dnsLookup });
    const ownerActor = { kind: 'passkey' as const, id: 'owner@example.com', authenticated: true, isElevated: true };

    try {
      const envHomelab = await seedEnv(core, homelab, {
        id: 'env-homelab',
        transportClass: 'tailnet',
        egressZones: ['tailnet', 'internet'],
        trustTier: 'core',
      });
      const envMuse = await seedEnv(core, muse, {
        id: 'env-muse',
        transportClass: 't3-relay',
        egressZones: ['internet'],
        trustTier: 'workstation',
      });

      // t3-relay MUST reject promotion to 'core' trust tier!
      await assert.rejects(
        () => core.execute('env.update', ownerActor, { id: envMuse.id, trustTier: 'core' }),
        (err: unknown) => err instanceof CoreError && err.code === 'trust_tier_not_allowed_for_transport',
      );

      // Add a `human` relay route on Homelab -> hub MUST NEVER fetch it or use it for mesh!
      await core.execute('env.endpoint.add', ownerActor, {
        id: envHomelab.id,
        url: 'https://prod-homelab-human.t3coderelay.com',
        purpose: 'human',
      });

      const cycle1 = await core.reconciler.reconcileNow({ actor: 'test-asym' });

      // Homelab -> Muse converges via Muse's t3-relay endpoint
      const hToM = core.db.getMeshEdgeState(envHomelab.id, envMuse.id)!;
      assert.equal(hToM.state, 'CONVERGED');
      assert.equal(homelab.linkPeerCalls[0]?.['url'], muse.url);

      // Muse -> Homelab has NO shared control/mesh zone -> UNREACHABLE_ZONE, 0 pairing codes minted on Homelab, 0 drift alerts!
      const mToH = core.db.getMeshEdgeState(envMuse.id, envHomelab.id)!;
      assert.equal(mToH.state, 'UNREACHABLE_ZONE');
      assert.equal(homelab.createdPairingIds.length, 0, 'UNREACHABLE_ZONE must mint ZERO pairing codes');
      assert.equal(muse.linkPeerCalls.length, 0);
      assert.deepEqual(cycle1.driftReasons, [], 'UNREACHABLE_ZONE must be non-paging');

      // Human onboarding exposes BOTH control (tailnet) and human (relay) routes on Homelab!
      const minted = await core.execute<{ links: Array<{ envId: string; routes: Array<{ purpose: string; url: string }> }> }>(
        'onboard.mint',
        ownerActor,
        { deviceName: 'Owner-Phone', surface: 'mobile', scopeProfile: 'operate', environmentIds: [envHomelab.id] },
      );
      assert.equal(minted.links.length, 1);
      const purposes = minted.links[0]!.routes.map((r) => r.purpose).sort();
      assert.deepEqual(purposes, ['control', 'human']);
      assert.ok(minted.links[0]!.routes.some((r) => r.url === 'https://prod-homelab-human.t3coderelay.com'));

      // Now add a `mesh` public-https endpoint on Homelab -> Muse -> Homelab now converges via that mesh endpoint!
      fleet.hosts.set('https://homelab-public.example.dev', homelab);
      await core.execute('env.endpoint.add', ownerActor, {
        id: envHomelab.id,
        url: 'https://homelab-public.example.dev',
        purpose: 'mesh',
      });
      await core.reconciler.reconcileNow({ actor: 'test-asym-mesh-added' });
      const mToHAfter = core.db.getMeshEdgeState(envMuse.id, envHomelab.id)!;
      assert.equal(mToHAfter.state, 'CONVERGED');
      assert.equal(muse.linkPeerCalls[0]?.['url'], 'https://homelab-public.example.dev');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces passkey/local-admin-only non-tailnet enrollment & endpoint mutation gate (rejects agent-token with 403)', async () => {
    const tmpDir = makeTempDir('t3-hub-gate-');
    const config = makeTestConfig(tmpDir, {
      allowedPublicHosts: ['t3.pub.example'],
      allowedLanCidrs: ['192.168.100.0/24'],
      allowLoopbackForTests: false,
    });
    const fleet = new SimFleetClient();
    const relayHost = fleet.addHost({
      url: 'https://prod-abcd1234.t3coderelay.com',
      environmentId: 't3-relay-1',
      label: 'relay-1',
    });
    const tailnetHost = fleet.addHost({
      url: 'https://host1.example.ts.net',
      environmentId: 't3-host1',
      label: 'host1',
    });

    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'host1.example.ts.net') return [{ address: '100.88.10.4', family: 4 }];
      if (h === 'prod-abcd1234.t3coderelay.com') return [{ address: '104.21.44.10', family: 4 }];
      if (h === 't3.pub.example') return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const core = new HubCore({ config, t3Client: fleet, dnsLookup, localIps: ['192.168.100.136'] });
    const agentActor = {
      kind: 'agent-token' as const,
      id: 'token:hermes@host1',
      scopes: ['read', 'env:write'] as const,
    };
    const passkeyActor = { kind: 'passkey' as const, id: 'owner@example.com', authenticated: true, isElevated: true };
    const localAdminActor = { kind: 'local-admin' as const, id: 'local-admin@lxc' };

    try {
      // Agent token MUST be rejected with 403 non_tailnet_requires_owner_auth on all 3 non-tailnet profiles!
      for (const nonTailnetUrl of [
        relayHost.url,
        'https://t3.pub.example',
        'https://192.168.100.50:7443',
      ]) {
        await assert.rejects(
          () =>
            core.execute('env.enroll', agentActor, {
              url: nonTailnetUrl,
              pairingCode: 'PAIR-CODE-1',
            }),
          (err: unknown) =>
            err instanceof CoreError &&
            err.coreCode === 'FORBIDDEN' &&
            err.statusCode === 403 &&
            err.code === 'non_tailnet_requires_owner_auth',
        );
      }

      // Agent token CAN enroll a tailnet host
      const tailnetEnrolled = await core.execute<{ environment: { id: string; transportClass: string } }>(
        'env.enroll',
        agentActor,
        { url: tailnetHost.url, pairingCode: 'PAIR-TS-1' },
      );
      assert.equal(tailnetEnrolled.environment.transportClass, 'tailnet');

      // Agent token MUST ALSO be rejected when adding a non-tailnet endpoint to an existing host!
      await assert.rejects(
        () =>
          core.execute('env.endpoint.add', agentActor, {
            id: tailnetEnrolled.environment.id,
            url: relayHost.url,
            purpose: 'human',
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.coreCode === 'FORBIDDEN' &&
          err.code === 'non_tailnet_requires_owner_auth',
      );

      // Owner passkey CAN enroll a t3-relay host and local-admin CAN add a non-tailnet endpoint
      const relayEnrolled = await core.execute<{ environment: { id: string; transportClass: string; egressZones: string[] } }>(
        'env.enroll',
        passkeyActor,
        { url: relayHost.url, pairingCode: 'PAIR-RELAY-1' },
      );
      assert.equal(relayEnrolled.environment.transportClass, 't3-relay');
      assert.deepEqual(relayEnrolled.environment.egressZones, ['internet']);

      const addedEp = await core.execute<{ endpoint: { id: string; transportClass: string } }>(
        'env.endpoint.add',
        localAdminActor,
        { id: tailnetEnrolled.environment.id, url: 'https://t3.pub.example', purpose: 'human' },
      );
      assert.equal(addedEp.endpoint.transportClass, 'public-https');
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('migrates legacy SQLite DB schema idempotently with zero data loss and backfills environment_endpoints', () => {
    const tmpDir = makeTempDir('t3-hub-mig-');
    const dbPath = path.join(tmpDir, 'legacy-hub.db');
    const masterKey = makeTestConfig(tmpDir).masterKey;

    try {
      // Simulate pre-Stage-10A SQLite DB without transport_class, egress_zones_json, or environment_endpoints
      const rawDb = new DatabaseSync(dbPath);
      rawDb.exec(`
        CREATE TABLE environments (
          id TEXT PRIMARY KEY,
          environment_id TEXT UNIQUE NOT NULL,
          label TEXT UNIQUE NOT NULL,
          primary_url TEXT NOT NULL,
          alternate_urls_json TEXT NOT NULL DEFAULT '[]',
          tailscale_stable_id TEXT,
          os TEXT,
          server_version TEXT,
          orchestration_proto INTEGER,
          always_on INTEGER,
          lifecycle TEXT NOT NULL,
          reap_after_minutes INTEGER,
          trust_tier TEXT NOT NULL,
          mesh_enabled INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL,
          linked_env_enabled INTEGER,
          capabilities_json TEXT NOT NULL DEFAULT '{}',
          hub_scopes_json TEXT NOT NULL DEFAULT '[]',
          dpop_thumbprint TEXT NOT NULL,
          dpop_session_id TEXT,
          dpop_private_jwk_enc BLOB NOT NULL,
          dpop_access_token_enc BLOB NOT NULL,
          dpop_token_expires_at TEXT NOT NULL,
          dpop_window_expires_at TEXT NOT NULL,
          online INTEGER NOT NULL DEFAULT 0,
          offline_since_at TEXT,
          last_seen_at TEXT,
          last_error TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
      `);
      rawDb
        .prepare(`
          INSERT INTO environments (
            id, environment_id, label, primary_url, lifecycle, trust_tier, mesh_enabled, status,
            dpop_thumbprint, dpop_private_jwk_enc, dpop_access_token_enc,
            dpop_token_expires_at, dpop_window_expires_at, created_at, updated_at
          ) VALUES (
            'legacy-env-1', 't3-legacy-1', 'homelab-legacy', 'https://homelab.example.ts.net',
            'persistent', 'core', 1, 'active', 'jkt-1', X'0102', X'0304',
            '2027-01-01T00:00:00.000Z', '2027-02-01T00:00:00.000Z',
            '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z'
          )
        `)
        .run();
      rawDb.close();

      // Open once (triggers migration + backfill)
      const hubDb1 = new HubDatabase(dbPath, masterKey);
      const env1 = hubDb1.getEnvironmentById('legacy-env-1');
      assert.ok(env1);
      assert.equal(env1.label, 'homelab-legacy');
      assert.equal(env1.transport_class, 'tailnet');
      assert.equal(env1.egress_zones_json, '["tailnet","internet"]');
      const eps1 = hubDb1.listEnvironmentEndpoints('legacy-env-1');
      assert.equal(eps1.length, 1);
      assert.equal(eps1[0]!.url, 'https://homelab.example.ts.net');
      assert.equal(eps1[0]!.purpose, 'control');
      hubDb1.close();

      // Open a second time -> strictly idempotent (still 1 endpoint, zero duplicates, zero data loss!)
      const hubDb2 = new HubDatabase(dbPath, masterKey);
      const eps2 = hubDb2.listEnvironmentEndpoints('legacy-env-1');
      assert.equal(eps2.length, 1);
      assert.equal(eps2[0]!.id, eps1[0]!.id);
      hubDb2.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
