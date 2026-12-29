import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { UrlGuardError, type DnsLookupFn } from '../src/auth/url-guard.ts';
import { HubCore } from '../src/core/hub-core.ts';
import { HubDatabase, type EnvironmentStatus, type TransportClass, type TrustTier } from '../src/db.ts';
import { selectPeerEndpoints } from '../src/mesh/policy.ts';
import { CoreError } from '../src/ops/types.ts';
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
import { makeMockWhoIs, makeTempDir, makeTestConfig } from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 't3-hub');

interface SimRouteBehavior {
  environmentId: string;
  label: string;
  serverVersion?: string;
  orchestrationProtocolVersion?: number;
  probeError?: Error;
  probeDelayMs?: number;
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
  linkPeerCalls: Array<Record<string, unknown>>;
}

class MultiRouteSimClient extends T3Client {
  public readonly hosts = new Map<string, SimHost>();
  public readonly routes = new Map<string, SimRouteBehavior>();
  public readonly probedUrls: string[] = [];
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
      linkPeerCalls: [],
    };
    this.hosts.set(p.url, host);
    this.routes.set(p.url, {
      environmentId: p.environmentId,
      label: p.label,
      serverVersion: host.serverVersion,
      orchestrationProtocolVersion: host.orchestrationProtocolVersion,
    });
    return host;
  }

  public addRouteAlias(url: string, behavior: SimRouteBehavior): void {
    this.routes.set(url, behavior);
  }

  private getHost(url: string): SimHost {
    const direct = this.hosts.get(url);
    if (direct) return direct;
    const route = this.routes.get(url);
    if (route) {
      for (const h of this.hosts.values()) {
        if (h.environmentId === route.environmentId) return h;
      }
    }
    throw new RedactedError('unknown_host', `No sim host for ${url}`, 502);
  }

  public override async probeWellKnown(baseUrl: string): Promise<ExecutionEnvironmentDescriptor> {
    this.probedUrls.push(baseUrl);
    const route = this.routes.get(baseUrl);
    if (!route) {
      throw new UrlGuardError('dns_lookup_failed', `DNS lookup failed for ${baseUrl}`);
    }
    if (route.probeDelayMs) {
      await new Promise((r) => setTimeout(r, route.probeDelayMs));
    }
    if (route.probeError) {
      throw route.probeError;
    }
    const host = this.hosts.get(baseUrl);
    if (host && !host.online) {
      throw new RedactedError('probe_failed', 'Host offline', 502, 503);
    }
    return {
      environmentId: route.environmentId,
      label: route.label,
      serverVersion: route.serverVersion ?? '0.1.17',
      orchestrationProtocolVersion: route.orchestrationProtocolVersion ?? 2,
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
    const route = this.routes.get(baseUrl);
    if (route?.probeError) {
      throw route.probeError;
    }
    const h = this.getHost(baseUrl);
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
    const h = this.getHost(baseUrl);
    h.pairingLinks = h.pairingLinks.filter((p) => p['id'] !== id);
    return { revoked: true };
  }

  public override async revokeClientSession(
    baseUrl: string,
    _auth: DpopAuthContext,
    sessionId: string,
  ): Promise<{ revoked: boolean }> {
    const h = this.getHost(baseUrl);
    h.clientSessions = h.clientSessions.filter((s) => s['sessionId'] !== sessionId);
    return { revoked: true };
  }

  public override async getAuthAccessSnapshot(baseUrl: string): Promise<AuthAccessSnapshot> {
    const h = this.getHost(baseUrl);
    return {
      pairingLinks: h.pairingLinks.map((p) => ({ ...p })),
      clientSessions: [...h.clientSessions],
      connectDevices: [],
    };
  }

  public override async openRpcSession(baseUrl: string): Promise<T3RpcSession> {
    const h = this.getHost(baseUrl);
    const fleet = this;
    const fakeSession = {
      transportMode: 'direct-dpop' as const,
      async serverProbe() {
        return { serverTime: new Date().toISOString() };
      },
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
    egressZones?: Array<'tailnet' | 'internet' | 'lan'>;
    trustTier?: TrustTier;
    status?: EnvironmentStatus;
    meshEnabled?: boolean;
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
    dpopTokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    online: host.online,
  });
}

function runCliSubprocess(
  args: string[],
  opts: { env?: Record<string, string | undefined> } = {},
): Promise<{ code: number; stdout: string; stderr: string; json: Record<string, unknown> | null }> {
  return new Promise((resolve, reject) => {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('T3_HUB_')) cleanEnv[k] = v;
    }
    if (opts.env) {
      for (const [k, v] of Object.entries(opts.env)) {
        if (v === undefined) delete cleanEnv[k];
        else cleanEnv[k] = v;
      }
    }
    const child = spawn(process.execPath, [BIN_PATH, ...args], {
      cwd: REPO_ROOT,
      env: cleanEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => err.push(c));
    child.on('error', reject);
    child.on('close', (code) => {
      const stdout = Buffer.concat(out).toString('utf8');
      const stderr = Buffer.concat(err).toString('utf8');
      let json: Record<string, unknown> | null = null;
      try {
        json = JSON.parse(stdout) as Record<string, unknown>;
      } catch {
        // non-JSON output (e.g. table/quiet)
      }
      resolve({ code: code ?? -1, stdout, stderr, json });
    });
    child.stdin.end();
  });
}

function startFakeTailscaleServeProxy(
  hubSocketPath: string,
  peerIp: string,
): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const proxy = http.createServer((req, res) => {
      const upstream = http.request(
        {
          socketPath: hubSocketPath,
          path: req.url ?? '/',
          method: req.method ?? 'GET',
          headers: { ...req.headers, 'x-forwarded-for': peerIp },
        },
        (upRes) => {
          res.writeHead(upRes.statusCode ?? 502, upRes.headers);
          upRes.pipe(res);
        },
      );
      upstream.on('error', (err) => {
        res.statusCode = 502;
        res.end(err.message);
      });
      req.pipe(upstream);
    });
    proxy.on('error', reject);
    proxy.listen(0, '127.0.0.1', () => {
      const addr = proxy.address() as AddressInfo;
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise<void>((res, rej) => proxy.close((err) => (err ? rej(err) : res()))),
      });
    });
  });
}

class McpSubprocessClient {
  private readonly child: ReturnType<typeof spawn>;
  private readonly pending = new Map<
    number,
    { resolve: (msg: Record<string, unknown>) => void; reject: (err: Error) => void }
  >();
  private readonly stderrLines: string[] = [];
  private nextId = 1;

  constructor(args: string[], envOverrides: Record<string, string | undefined> = {}) {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('T3_HUB_')) cleanEnv[k] = v;
    }
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete cleanEnv[k];
      else cleanEnv[k] = v;
    }
    this.child = spawn(process.execPath, [BIN_PATH, ...args], {
      cwd: REPO_ROOT,
      env: cleanEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const rl = readline.createInterface({ input: this.child.stdout! });
    rl.on('line', (line) => {
      const parsed = JSON.parse(line) as Record<string, unknown>;
      const id = parsed['id'];
      if (typeof id === 'number' && this.pending.has(id)) {
        const entry = this.pending.get(id)!;
        this.pending.delete(id);
        entry.resolve(parsed);
      }
    });
    this.child.stderr!.on('data', (chunk: Buffer) => {
      this.stderrLines.push(chunk.toString('utf8'));
    });
  }

  public request(method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP "${method}" timed out: ${this.stderrLines.join('')}`));
      }, 10_000);
      this.pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.child.stdin!.write(
        `${JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) })}\n`,
      );
    });
  }

  public notify(method: string, params?: Record<string, unknown>): void {
    this.child.stdin!.write(
      `${JSON.stringify({ jsonrpc: '2.0', method, ...(params ? { params } : {}) })}\n`,
    );
  }

  public async close(): Promise<number> {
    this.child.stdin!.end();
    return new Promise((resolve) => {
      const timer = setTimeout(() => this.child.kill('SIGKILL'), 3000);
      this.child.once('close', (code) => {
        clearTimeout(timer);
        resolve(code ?? 0);
      });
    });
  }
}

describe('Stage 15: First-Class Multi-Route Support (Layer 1 Core + Reconciler + Onboard + Layer 2 CLI/MCP/UI)', () => {
  it('migrates legacy environment_endpoints idempotently and populates EnvironmentDto.alternateUrls sorted by priority ASC', async () => {
    const tmpDir = makeTempDir('t3-hub-s15-mig-');
    const dbPath = path.join(tmpDir, 'stage10a.db');
    const config = makeTestConfig(tmpDir, {
      dbPath,
      allowedPublicHosts: ['alt1.example.dev', 'alt2.example.dev'],
      allowLoopbackForTests: false,
    });

    try {
      // Create a pre-Stage-15 DB whose environment_endpoints lacks `all` purpose and probe columns
      const raw = new DatabaseSync(dbPath);
      raw.exec(`
        CREATE TABLE environments (
          id TEXT PRIMARY KEY,
          environment_id TEXT UNIQUE NOT NULL,
          label TEXT UNIQUE NOT NULL,
          primary_url TEXT NOT NULL,
          alternate_urls_json TEXT NOT NULL DEFAULT '[]',
          transport_class TEXT NOT NULL DEFAULT 'tailnet',
          egress_zones_json TEXT NOT NULL DEFAULT '["tailnet","internet"]',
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
          quarantine_reason TEXT,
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
        CREATE TABLE environment_endpoints (
          id TEXT PRIMARY KEY,
          env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
          url TEXT NOT NULL,
          transport_class TEXT NOT NULL CHECK (transport_class IN ('tailnet','t3-relay','public-https','lan-https','loopback-test')),
          purpose TEXT NOT NULL CHECK (purpose IN ('control','mesh','human')),
          priority INTEGER NOT NULL DEFAULT 100,
          created_at TEXT NOT NULL,
          UNIQUE (env_id, url, purpose)
        );
        INSERT INTO environments (
          id, environment_id, label, primary_url, lifecycle, trust_tier, mesh_enabled, status,
          dpop_thumbprint, dpop_private_jwk_enc, dpop_access_token_enc,
          dpop_token_expires_at, dpop_window_expires_at, created_at, updated_at
        ) VALUES (
          'env-mig-1', 't3-mig-1', 'workstation-mig', 'https://ws.example.ts.net',
          'persistent', 'workstation', 1, 'active', 'jkt-1', X'0102', X'0304',
          '2027-01-01T00:00:00.000Z', '2027-02-01T00:00:00.000Z',
          '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z'
        );
        INSERT INTO environment_endpoints (id, env_id, url, transport_class, purpose, priority, created_at)
        VALUES ('ep-ctrl-1', 'env-mig-1', 'https://ws.example.ts.net', 'tailnet', 'control', 10, '2026-12-01T00:00:00.000Z');
      `);
      raw.close();

      const dnsLookup: DnsLookupFn = async (h) => {
        if (h === 'ws.example.ts.net') return [{ address: '100.88.10.1', family: 4 }];
        if (h.endsWith('.t3coderelay.com')) return [{ address: '104.21.44.10', family: 4 }];
        if (h.endsWith('.example.dev')) return [{ address: '203.0.114.20', family: 4 }];
        throw new Error(`ENOTFOUND ${h}`);
      };

      // First boot triggers migration; second boot proves idempotency
      const db1 = new HubDatabase(dbPath, config.masterKey);
      db1.close();

      const core = new HubCore({ config, dnsLookup });
      const owner = { kind: 'passkey' as const, id: 'owner@example.com', authenticated: true, isElevated: true };

      try {
        // Add 3 extra routes in non-sorted priority order (`all`, `mesh`, `human`)
        const addedRelay = await core.execute<{
          endpoint: { id: string; label: string | null; purpose: string; priority: number };
          environment: { alternateUrls: string[]; endpoints: Array<Record<string, unknown>> };
        }>('env.endpoint.add', owner, {
          id: 'env-mig-1',
          url: 'https://prod-ws-relay.t3coderelay.com',
          label: 'T3 Connect',
          purpose: 'all',
          priority: 40,
        });
        assert.equal(addedRelay.endpoint.purpose, 'all');
        assert.equal(addedRelay.endpoint.label, 'T3 Connect');

        await core.execute('env.endpoint.add', owner, {
          id: 'env-mig-1',
          url: 'https://alt2.example.dev',
          label: 'Public Secondary',
          purpose: 'mesh',
          priority: 25,
        });
        const afterThird = await core.execute<{
          environment: {
            primaryUrl: string;
            alternateUrls: string[];
            endpoints: Array<{
              id: string;
              url: string;
              label: string | null;
              purpose: string;
              priority: number;
              lastProbeStatus: string | null;
              lastProbeLatencyMs: number | null;
              lastProbedAt: string | null;
              lastProbeError: string | null;
            }>;
          };
        }>('env.endpoint.add', owner, {
          id: 'env-mig-1',
          url: 'https://alt1.example.dev',
          label: 'Public Fast',
          purpose: 'human',
          priority: 15,
        });

        // H-18: alternateUrls MUST be sorted by priority ASC, exclude primaryUrl, AND exclude human-only routes!
        assert.deepEqual(afterThird.environment.alternateUrls, [
          'https://alt2.example.dev',
          'https://prod-ws-relay.t3coderelay.com',
        ]);
        assert.equal(afterThird.environment.endpoints.length, 4);
        assert.equal(afterThird.environment.endpoints[0]!.url, 'https://ws.example.ts.net');
        assert.equal(afterThird.environment.endpoints[1]!.label, 'Public Fast');
        assert.equal(afterThird.environment.endpoints[1]!.lastProbeStatus, null);
        assert.equal(afterThird.environment.endpoints[1]!.lastProbeLatencyMs, null);
        assert.equal(afterThird.environment.endpoints[1]!.lastProbedAt, null);
        assert.equal(afterThird.environment.endpoints[1]!.lastProbeError, null);

        // Removing a route automatically updates alternateUrls
        const removed = await core.execute<{ environment: { alternateUrls: string[] } }>(
          'env.endpoint.remove',
          owner,
          { id: 'env-mig-1', endpointId: addedRelay.endpoint.id },
        );
        assert.deepEqual(removed.environment.alternateUrls, [
          'https://alt2.example.dev',
        ]);
      } finally {
        await core.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('probes routes with environmentId verification, sanitized errors (502/timeout/dns_denied/mismatch), and blocks agent probing of human-only routes', async () => {
    const tmpDir = makeTempDir('t3-hub-s15-probe-');
    const config = makeTestConfig(tmpDir, {
      allowedPublicHosts: [
        'good.example.dev',
        'impostor.example.dev',
        'bad502.example.dev',
        'slow.example.dev',
        'dnsbad.example.dev',
        'human.example.dev',
      ],
      allowLoopbackForTests: false,
    });

    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'box.example.ts.net') return [{ address: '100.88.10.2', family: 4 }];
      if (h.endsWith('.example.dev')) return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const fleet = new MultiRouteSimClient();
    const boxHost = fleet.addHost({
      url: 'https://box.example.ts.net',
      environmentId: 't3-box-1',
      label: 'box',
    });
    fleet.addRouteAlias('https://good.example.dev', {
      environmentId: 't3-box-1',
      label: 'box',
    });
    fleet.addRouteAlias('https://impostor.example.dev', {
      environmentId: 't3-evil-impostor',
      label: 'impostor',
    });
    fleet.addRouteAlias('https://bad502.example.dev', {
      environmentId: 't3-box-1',
      label: 'box',
      probeError: new RedactedError(
        'probe_failed',
        '<html><body>SENSITIVE_HTML_SECRET_BODY_DO_NOT_STORE</body></html>',
        502,
        502,
      ),
    });
    const timeoutErr = new Error('The operation was aborted due to timeout');
    timeoutErr.name = 'TimeoutError';
    fleet.addRouteAlias('https://slow.example.dev', {
      environmentId: 't3-box-1',
      label: 'box',
      probeError: timeoutErr,
    });
    fleet.addRouteAlias('https://human.example.dev', {
      environmentId: 't3-box-1',
      label: 'box',
    });

    const core = new HubCore({ config, t3Client: fleet, dnsLookup });
    const owner = { kind: 'passkey' as const, id: 'owner@example.com', authenticated: true, isElevated: true };
    const agentProbeActor = {
      kind: 'agent-token' as const,
      id: 'token:bot',
      scopes: ['read', 'env:write'] as const,
    };

    try {
      const env = await seedEnv(core, boxHost, {
        id: 'env-box',
        transportClass: 'tailnet',
        trustTier: 'workstation',
      });

      const epGood = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: env.id,
          url: 'https://good.example.dev',
          label: 'Public Good',
          purpose: 'all',
          priority: 20,
        })
      ).endpoint;
      const epMismatch = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: env.id,
          url: 'https://impostor.example.dev',
          label: 'Impostor Route',
          purpose: 'mesh',
          priority: 30,
        })
      ).endpoint;
      const ep502 = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: env.id,
          url: 'https://bad502.example.dev',
          label: 'Broken 502',
          purpose: 'mesh',
          priority: 40,
        })
      ).endpoint;
      const epTimeout = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: env.id,
          url: 'https://slow.example.dev',
          label: 'Timeout Route',
          purpose: 'mesh',
          priority: 50,
        })
      ).endpoint;
      // Not registered in fleet.routes -> triggers UrlGuardError('dns_lookup_failed') -> dns_denied:*
      const epDnsDenied = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: env.id,
          url: 'https://dnsbad.example.dev',
          label: 'DNS Denied Route',
          purpose: 'mesh',
          priority: 55,
        })
      ).endpoint;
      const epHuman = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: env.id,
          url: 'https://human.example.dev',
          label: 'Human Only',
          purpose: 'human',
          priority: 60,
        })
      ).endpoint;

      // 1. Agent token probing all routes: probes non-human routes, SKIPS human-only route!
      const agentProbe = await core.execute<{
        results: Array<{
          endpointId: string;
          url: string;
          ok: boolean;
          status: string;
          error: string | null;
          environmentIdMatch: boolean | null;
          latencyMs: number;
        }>;
        skipped: Array<{ endpointId: string; reason: string }>;
        environment: { status: string; endpoints: Array<Record<string, unknown>> };
      }>('env.endpoint.probe', agentProbeActor, { id: env.id });

      assert.equal(agentProbe.results.length, 6);
      assert.equal(agentProbe.skipped.length, 1);
      assert.equal(agentProbe.skipped[0]!.endpointId, epHuman.id);
      assert.equal(agentProbe.skipped[0]!.reason, 'human_only_route');
      assert.equal(fleet.probedUrls.includes('https://human.example.dev'), false);

      const byId = new Map(agentProbe.results.map((r) => [r.endpointId, r]));
      assert.equal(byId.get(epGood.id)!.ok, true);
      assert.equal(byId.get(epGood.id)!.environmentIdMatch, true);
      assert.equal(byId.get(epGood.id)!.error, null);
      assert.ok(byId.get(epGood.id)!.latencyMs >= 0);

      assert.equal(byId.get(epMismatch.id)!.ok, false);
      assert.equal(byId.get(epMismatch.id)!.environmentIdMatch, false);
      assert.equal(byId.get(epMismatch.id)!.error, 'environment_id_mismatch');
      // Mismatch on secondary route MUST NOT quarantine healthy primary control environment
      assert.equal(agentProbe.environment.status, 'active');

      assert.equal(byId.get(ep502.id)!.ok, false);
      assert.equal(byId.get(ep502.id)!.error, 'upstream_http_502');
      assert.equal(String(byId.get(ep502.id)!.error).includes('SENSITIVE_HTML'), false);

      assert.equal(byId.get(epTimeout.id)!.ok, false);
      assert.equal(byId.get(epTimeout.id)!.error, 'timeout');

      assert.equal(byId.get(epDnsDenied.id)!.ok, false);
      assert.ok(String(byId.get(epDnsDenied.id)!.error).startsWith('dns_denied'));

      // Persisted in DB endpoints
      const persisted502 = core.db.getEnvironmentEndpointById(ep502.id)!;
      assert.equal(persisted502.last_probe_status, 'error');
      assert.equal(persisted502.last_probe_error, 'upstream_http_502');
      assert.ok(persisted502.last_probed_at);

      // 2. Agent token MUST BE BLOCKED from explicitly probing a human-only route (by endpointId OR includeHuman)
      await assert.rejects(
        () => core.execute('env.endpoint.probe', agentProbeActor, { id: env.id, endpointId: epHuman.id }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'human_endpoint_probe_forbidden',
      );
      await assert.rejects(
        () => core.execute('env.endpoint.probe', agentProbeActor, { id: env.id, includeHuman: true }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'human_endpoint_probe_forbidden',
      );
      assert.equal(fleet.probedUrls.includes('https://human.example.dev'), false);

      // 3. Owner passkey CAN explicitly probe the human-only route!
      const ownerHumanProbe = await core.execute<{
        results: Array<{ endpointId: string; ok: boolean; status: string }>;
      }>('env.endpoint.probe', owner, { id: env.id, endpointId: epHuman.id });
      assert.equal(ownerHumanProbe.results.length, 1);
      assert.equal(ownerHumanProbe.results[0]!.ok, true);
      assert.equal(fleet.probedUrls.includes('https://human.example.dev'), true);
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('promotes verified routes atomically while enforcing environmentId, non-tailnet owner-only, and t3-relay core cap', async () => {
    const tmpDir = makeTempDir('t3-hub-s15-promote-');
    const config = makeTestConfig(tmpDir, {
      allowedPublicHosts: ['pub-ws.example.dev', 'pub-impostor.example.dev'],
      allowLoopbackForTests: false,
    });

    const dnsLookup: DnsLookupFn = async (h) => {
      if (h.endsWith('.example.ts.net')) return [{ address: '100.88.10.5', family: 4 }];
      if (h.endsWith('.t3coderelay.com')) return [{ address: '104.21.44.10', family: 4 }];
      if (h.endsWith('.example.dev')) return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const fleet = new MultiRouteSimClient();
    const coreHost = fleet.addHost({
      url: 'https://core.example.ts.net',
      environmentId: 't3-core-1',
      label: 'core-box',
    });
    const wsHost = fleet.addHost({
      url: 'https://ws1.example.ts.net',
      environmentId: 't3-ws-1',
      label: 'ws-box',
    });
    fleet.addRouteAlias('https://ws2.example.ts.net', {
      environmentId: 't3-ws-1',
      label: 'ws-box',
    });
    fleet.addRouteAlias('https://pub-ws.example.dev', {
      environmentId: 't3-ws-1',
      label: 'ws-box',
    });
    fleet.addRouteAlias('https://pub-impostor.example.dev', {
      environmentId: 't3-wrong-env',
      label: 'impostor',
    });
    fleet.addRouteAlias('https://prod-core-relay.t3coderelay.com', {
      environmentId: 't3-core-1',
      label: 'core-box',
    });

    const whoisPromote = makeMockWhoIs({
      '100.88.10.5': {
        peerIp: '100.88.10.5',
        nodeStableId: 'node-ws-1',
        nodeName: 'ws1.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
    });
    const core = new HubCore({ config, t3Client: fleet, dnsLookup, whois: whoisPromote });
    const owner = { kind: 'passkey' as const, id: 'owner@example.com', authenticated: true, isElevated: true };
    const agentWrite = {
      kind: 'agent-token' as const,
      id: 'token:orch',
      scopes: ['read', 'env:write'] as const,
    };

    try {
      const envCore = await seedEnv(core, coreHost, {
        id: 'env-core',
        transportClass: 'tailnet',
        trustTier: 'core',
      });
      const envWs = await seedEnv(core, wsHost, {
        id: 'env-ws',
        transportClass: 'tailnet',
        trustTier: 'workstation',
      });
      core.db.db
        .prepare('UPDATE environments SET tailscale_stable_id = ? WHERE id = ?')
        .run('node-ws-1', envWs.id);

      // 1. t3-relay `core` cap MUST reject adding a t3-relay `all` route to a `core` host!
      await assert.rejects(
        () =>
          core.execute('env.endpoint.add', owner, {
            id: envCore.id,
            url: 'https://prod-core-relay.t3coderelay.com',
            purpose: 'all',
          }),
        (err: unknown) => err instanceof CoreError && err.code === 'trust_tier_not_allowed_for_transport',
      );

      // Adding a `human`-only relay route to a `core` host IS allowed, and H-03 blocks promoting human routes!
      const coreHumanRelay = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: envCore.id,
          url: 'https://prod-core-relay.t3coderelay.com',
          label: 'Relay Human',
          purpose: 'human',
        })
      ).endpoint;
      await assert.rejects(
        () =>
          core.execute('env.endpoint.promote', owner, {
            id: envCore.id,
            endpointId: coreHumanRelay.id,
          }),
        (err: unknown) => err instanceof CoreError && err.code === 'human_endpoint_cannot_promote',
      );

      // Also verify `env.update` to `core` rejects when workstation has a `t3-relay` `all` route
      const wsRelayAll = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: envWs.id,
          url: 'https://prod-ws-relay.t3coderelay.com',
          purpose: 'all',
        })
      ).endpoint;
      await assert.rejects(
        () => core.execute('env.update', owner, { id: envWs.id, trustTier: 'core' }),
        (err: unknown) => err instanceof CoreError && err.code === 'trust_tier_not_allowed_for_transport',
      );
      await core.execute('env.endpoint.remove', owner, { id: envWs.id, endpointId: wsRelayAll.id });

      // 2. Add tailnet backup (agent -> pending -> owner approves), public-https, and impostor routes to ws-box
      const epTailnetBackup = (
        await core.execute<{ endpoint: { id: string; approvalStatus: string } }>('env.endpoint.add', agentWrite, {
          id: envWs.id,
          url: 'https://ws2.example.ts.net',
          label: 'Tailscale Backup',
          purpose: 'all',
          priority: 20,
        })
      ).endpoint;
      assert.equal(epTailnetBackup.approvalStatus, 'pending');
      await core.execute('env.endpoint.approve', owner, {
        id: envWs.id,
        endpointId: epTailnetBackup.id,
      });

      const epPublic = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: envWs.id,
          url: 'https://pub-ws.example.dev',
          label: 'Public HTTPS',
          purpose: 'all',
          priority: 30,
        })
      ).endpoint;
      const epImpostor = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: envWs.id,
          url: 'https://pub-impostor.example.dev',
          purpose: 'mesh',
          priority: 40,
        })
      ).endpoint;

      // 3. H-02: Agent token CANNOT promote ANY route (public OR tailnet -> 403 promote_requires_owner_auth)
      await assert.rejects(
        () =>
          core.execute('env.endpoint.promote', agentWrite, {
            id: envWs.id,
            endpointId: epPublic.id,
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'promote_requires_owner_auth',
      );
      await assert.rejects(
        () =>
          core.execute('env.endpoint.promote', agentWrite, {
            id: envWs.id,
            endpointId: epTailnetBackup.id,
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'promote_requires_owner_auth',
      );

      // 4. Owner promote of impostor endpoint fails environmentId check (403) and leaves primaryUrl untouched
      await assert.rejects(
        () =>
          core.execute('env.endpoint.promote', owner, {
            id: envWs.id,
            endpointId: epImpostor.id,
          }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 403 &&
          err.code === 'environment_id_mismatch',
      );
      assert.equal(core.db.getEnvironmentById(envWs.id)!.primary_url, 'https://ws1.example.ts.net');

      // 5. Owner CAN promote approved tailnet route; old primary demoted to `all` and added to alternateUrls!
      const promotedTs = await core.execute<{
        promoted: boolean;
        previousPrimaryUrl: string;
        environment: {
          primaryUrl: string;
          transportClass: string;
          alternateUrls: string[];
          endpoints: Array<{ id: string; url: string; purpose: string; lastProbeStatus: string | null }>;
        };
      }>('env.endpoint.promote', owner, {
        id: envWs.id,
        endpointId: epTailnetBackup.id,
      });
      assert.equal(promotedTs.promoted, true);
      assert.equal(promotedTs.previousPrimaryUrl, 'https://ws1.example.ts.net');
      assert.equal(promotedTs.environment.primaryUrl, 'https://ws2.example.ts.net');
      assert.equal(promotedTs.environment.transportClass, 'tailnet');
      assert.ok(promotedTs.environment.alternateUrls.includes('https://ws1.example.ts.net'));
      assert.equal(promotedTs.environment.alternateUrls.includes('https://ws2.example.ts.net'), false);
      const oldControlAfter = promotedTs.environment.endpoints.find(
        (e) => e.url === 'https://ws1.example.ts.net',
      )!;
      assert.equal(oldControlAfter.purpose, 'all');

      // 6. Owner CAN promote public-https route -> updates primaryUrl AND transportClass atomically!
      const promotedPub = await core.execute<{
        promoted: boolean;
        environment: { primaryUrl: string; transportClass: string; alternateUrls: string[] };
      }>('env.endpoint.promote', owner, {
        id: envWs.id,
        endpointId: epPublic.id,
      });
      assert.equal(promotedPub.promoted, true);
      assert.equal(promotedPub.environment.primaryUrl, 'https://pub-ws.example.dev');
      assert.equal(promotedPub.environment.transportClass, 'public-https');
      assert.ok(promotedPub.environment.alternateUrls.includes('https://ws2.example.ts.net'));
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('reconciler passes alternateUrls to peerLinks.link and fails over to a healthy secondary route when primary mesh route fails', async () => {
    const tmpDir = makeTempDir('t3-hub-s15-reconcile-');
    const config = makeTestConfig(tmpDir, {
      allowedPublicHosts: ['mesh1.example.dev', 'mesh2.example.dev'],
      allowLoopbackForTests: false,
    });

    const dnsLookup: DnsLookupFn = async (h) => {
      if (h.endsWith('.example.ts.net')) return [{ address: '100.88.10.9', family: 4 }];
      if (h.endsWith('.t3coderelay.com')) return [{ address: '104.21.44.10', family: 4 }];
      if (h.endsWith('.example.dev')) return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const fleet = new MultiRouteSimClient();
    const srcHost = fleet.addHost({
      url: 'https://src-relay.t3coderelay.com',
      environmentId: 't3-src',
      label: 'src-muse',
    });
    const dstHost = fleet.addHost({
      url: 'https://dst.example.ts.net',
      environmentId: 't3-dst',
      label: 'dst-workstation',
    });
    fleet.addRouteAlias('https://mesh1.example.dev', {
      environmentId: 't3-dst',
      label: 'dst-workstation',
    });
    fleet.addRouteAlias('https://mesh2.example.dev', {
      environmentId: 't3-dst',
      label: 'dst-workstation',
    });
    fleet.addRouteAlias('https://prod-dst-relay.t3coderelay.com', {
      environmentId: 't3-dst',
      label: 'dst-workstation',
    });

    const core = new HubCore({ config, t3Client: fleet, dnsLookup });
    const owner = { kind: 'passkey' as const, id: 'owner@example.com', authenticated: true, isElevated: true };

    try {
      // Source only has `internet` egress; target has tailnet control + mesh1 (prio 20) + mesh2 (prio 30) + relay `all` (prio 40) + human-only relay (prio 5)
      const envSrc = await seedEnv(core, srcHost, {
        id: 'env-src',
        transportClass: 't3-relay',
        egressZones: ['internet'],
        trustTier: 'workstation',
      });
      const envDst = await seedEnv(core, dstHost, {
        id: 'env-dst',
        transportClass: 'tailnet',
        egressZones: ['tailnet', 'internet'],
        trustTier: 'workstation',
      });

      const epMesh1 = (
        await core.execute<{ endpoint: { id: string } }>('env.endpoint.add', owner, {
          id: envDst.id,
          url: 'https://mesh1.example.dev',
          label: 'Public Primary',
          purpose: 'mesh',
          priority: 20,
        })
      ).endpoint;
      await core.execute('env.endpoint.add', owner, {
        id: envDst.id,
        url: 'https://mesh2.example.dev',
        label: 'Public Backup',
        purpose: 'all',
        priority: 30,
      });
      await core.execute('env.endpoint.add', owner, {
        id: envDst.id,
        url: 'https://prod-dst-relay.t3coderelay.com',
        label: 'Relay All',
        purpose: 'all',
        priority: 40,
      });
      await core.execute('env.endpoint.add', owner, {
        id: envDst.id,
        url: 'https://prod-dst-human-only.t3coderelay.com',
        label: 'Human Only',
        purpose: 'human',
        priority: 5,
      });

      // Cycle 1: mesh1 is highest priority healthy mutually reachable route; mesh2 + relay-all passed in alternateUrls; human-only excluded!
      await core.reconciler.reconcileNow({ actor: 'test-multi-route-1' });
      assert.equal(srcHost.linkPeerCalls.length, 1);
      assert.equal(srcHost.linkPeerCalls[0]!['url'], 'https://mesh1.example.dev');
      assert.deepEqual(srcHost.linkPeerCalls[0]!['alternateUrls'], [
        'https://mesh2.example.dev',
        'https://prod-dst-relay.t3coderelay.com',
      ]);
      // Background reconciler MUST NEVER probe human-only routes!
      assert.equal(fleet.probedUrls.includes('https://prod-dst-human-only.t3coderelay.com'), false);

      // Now simulate mesh1 failing its probe across the H-08 hysteresis threshold (3 consecutive failures)!
      fleet.addRouteAlias('https://mesh1.example.dev', {
        environmentId: 't3-dst',
        label: 'dst-workstation',
        probeError: new RedactedError('probe_failed', 'HTTP 502', 502, 502),
      });
      await core.execute('env.endpoint.probe', owner, { id: envDst.id, endpointId: epMesh1.id });
      await core.execute('env.endpoint.probe', owner, { id: envDst.id, endpointId: epMesh1.id });
      await core.execute('env.endpoint.probe', owner, { id: envDst.id, endpointId: epMesh1.id });

      // Verify selectPeerEndpoints skips demoted mesh1 (consecutive_failures >= 3) and selects healthy mesh2 as primary!
      const selected = selectPeerEndpoints(
        ['internet'],
        core.db.listEnvironmentEndpoints(envDst.id),
        'workstation',
      );
      assert.equal(selected.primary?.url, 'https://mesh2.example.dev');
      assert.deepEqual(
        selected.alternates.map((e) => e.url),
        ['https://prod-dst-relay.t3coderelay.com', 'https://mesh1.example.dev'],
      );

      // Cycle 2: reconciler automatically fails over src -> dst to healthy mesh2 with remaining mutually reachable routes in alternateUrls!
      await core.reconciler.reconcileNow({ actor: 'test-multi-route-failover' });
      assert.equal(srcHost.linkPeerCalls.length, 2);
      assert.equal(srcHost.linkPeerCalls[1]!['url'], 'https://mesh2.example.dev');
      assert.deepEqual(srcHost.linkPeerCalls[1]!['alternateUrls'], [
        'https://prod-dst-relay.t3coderelay.com',
        'https://mesh1.example.dev',
      ]);

      // Cycle 3: stays CONVERGED with zero spurious relinks
      await core.reconciler.reconcileNow({ actor: 'test-multi-route-steady' });
      assert.equal(srcHost.linkPeerCalls.length, 2);
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('onboard.mint exposes ALL routes ordered by priority ASC with per-route QR data URLs and deep links without fetching human routes', async () => {
    const tmpDir = makeTempDir('t3-hub-s15-onboard-');
    const config = makeTestConfig(tmpDir, {
      allowedPublicHosts: ['mesh-alt.example.dev'],
      allowLoopbackForTests: false,
    });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h === 'desk.example.ts.net') return [{ address: '100.88.10.7', family: 4 }];
      if (h.endsWith('.t3coderelay.com')) return [{ address: '104.21.44.10', family: 4 }];
      if (h === 'mesh-alt.example.dev') return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };
    const fleet = new MultiRouteSimClient();
    const deskHost = fleet.addHost({
      url: 'https://desk.example.ts.net',
      environmentId: 't3-desk-1',
      label: 'desk',
    });

    const core = new HubCore({ config, t3Client: fleet, dnsLookup });
    const owner = { kind: 'passkey' as const, id: 'owner@example.com', authenticated: true, isElevated: true };

    try {
      const env = await seedEnv(core, deskHost, {
        id: 'env-desk',
        transportClass: 'tailnet',
        trustTier: 'workstation',
      });

      await core.execute('env.endpoint.add', owner, {
        id: env.id,
        url: 'https://prod-desk-relay.t3coderelay.com',
        label: 'T3 Connect',
        purpose: 'human',
        priority: 40,
      });
      await core.execute('env.endpoint.add', owner, {
        id: env.id,
        url: 'https://mesh-alt.example.dev',
        label: 'Public Mesh',
        purpose: 'mesh',
        priority: 25,
      });
      await core.execute('env.endpoint.add', owner, {
        id: env.id,
        url: 'https://prod-desk-all.t3coderelay.com',
        label: 'Relay All',
        purpose: 'all',
        priority: 30,
      });

      const minted = await core.execute<{
        links: Array<{
          envId: string;
          routes: Array<{
            endpointId: string;
            label: string | null;
            url: string;
            purpose: string;
            priority: number;
            pairingUrl: string;
            desktopDeepLink: string;
            mobileDeepLink: string;
            mobileNitroDeepLink: string;
            qrDataUrl: string;
          }>;
        }>;
      }>('onboard.mint', owner, {
        deviceName: 'iPhone',
        surface: 'mobile',
        scopeProfile: 'operate',
        environmentIds: [env.id],
      });

      assert.equal(minted.links.length, 1);
      const routes = minted.links[0]!.routes;
      assert.deepEqual(
        routes.map((r) => ({ url: r.url, purpose: r.purpose, priority: r.priority })),
        [
          { url: 'https://desk.example.ts.net', purpose: 'control', priority: 10 },
          { url: 'https://mesh-alt.example.dev', purpose: 'mesh', priority: 25 },
          { url: 'https://prod-desk-all.t3coderelay.com', purpose: 'all', priority: 30 },
          { url: 'https://prod-desk-relay.t3coderelay.com', purpose: 'human', priority: 40 },
        ],
      );
      for (const r of routes) {
        assert.ok(r.pairingUrl.startsWith(`${r.url}/pair#token=`));
        assert.equal(r.desktopDeepLink, `t3code://pair?pairingUrl=${encodeURIComponent(r.pairingUrl)}`);
        const expectedMobileLink = `t3code://connections/new?pairingUrl=${encodeURIComponent(r.pairingUrl)}&mode=direct`;
        assert.equal(r.mobileDeepLink, expectedMobileLink);
        assert.equal(r.mobileNitroDeepLink, expectedMobileLink);
        assert.ok(r.qrDataUrl.startsWith('data:image/svg+xml;base64,'));
      }
      // Different routes MUST have distinct QR codes!
      assert.notEqual(routes[0]!.qrDataUrl, routes[3]!.qrDataUrl);
      // Human routes MUST NEVER be probed/fetched by onboard.mint
      assert.equal(fleet.probedUrls.includes('https://prod-desk-relay.t3coderelay.com'), false);
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('runs real t3-hub env route list|add|probe|promote|remove CLI subprocess E2E + MCP schema discovery & strict-CSP UI check', async () => {
    const tmpDir = makeTempDir('t3-hub-s15-cli-mcp-');
    const adminSockPath = path.join(tmpDir, 'admin.sock');
    const tokenOutFile = path.join(tmpDir, 'orch.token');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSockPath,
      allowLoopbackForTests: false,
      allowedPublicHosts: ['alt-cli.example.dev'],
    });

    const agentIp = '100.64.25.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-s15-agent-1',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
      '100.88.10.20': {
        peerIp: '100.88.10.20',
        nodeStableId: 'n-s15-clibox-1',
        nodeName: 'cli-box1.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
    });
    const dnsLookup: DnsLookupFn = async (h) => {
      if (h.endsWith('.example.ts.net')) return [{ address: '100.88.10.20', family: 4 }];
      if (h === 'alt-cli.example.dev') return [{ address: '203.0.114.25', family: 4 }];
      throw new Error(`ENOTFOUND ${h}`);
    };

    const fleet = new MultiRouteSimClient();
    const boxHost = fleet.addHost({
      url: 'https://cli-box1.example.ts.net',
      environmentId: 't3-cli-box',
      label: 'cli-box',
    });
    fleet.addRouteAlias('https://cli-box2.example.ts.net', {
      environmentId: 't3-cli-box',
      label: 'cli-box',
    });
    fleet.addRouteAlias('https://alt-cli.example.dev', {
      environmentId: 't3-cli-box',
      label: 'cli-box',
    });

    const server = new HubServer({ config, whois, dnsLookup, t3Client: fleet });
    let proxy: { url: string; close: () => Promise<void> } | null = null;
    let mcpOrch: McpSubprocessClient | null = null;
    let mcpReadOnly: McpSubprocessClient | null = null;

    try {
      await seedEnv(server.core, boxHost, {
        id: 'env-cli-1',
        transportClass: 'tailnet',
        trustTier: 'workstation',
      });
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSockPath);
      proxy = await startFakeTailscaleServeProxy(hubSock, agentIp);

      // 1. CLI `env route list`
      const list1 = await runCliSubprocess(['--socket', adminSockPath, 'env', 'route', 'list', 'cli-box']);
      assert.equal(list1.code, 0, list1.stderr);
      assert.equal((list1.json?.['routes'] as unknown[]).length, 1);

      // 2. CLI `env route add --dry-run`
      const addDry = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'route',
        'add',
        'cli-box',
        'https://cli-box2.example.ts.net',
        '--label',
        'Tailnet Backup',
        '--purpose',
        'all',
        '--priority',
        '15',
        '--dry-run',
      ]);
      assert.equal(addDry.code, 0, addDry.stderr);
      assert.equal(addDry.json?.['dryRun'], true);

      // 3. CLI `env route add` (real)
      const addRes = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'route',
        'add',
        'cli-box',
        'https://cli-box2.example.ts.net',
        '--label',
        'Tailnet Backup',
        '--purpose',
        'all',
        '--priority',
        '15',
      ]);
      assert.equal(addRes.code, 0, addRes.stderr);
      const addedEp = addRes.json?.['endpoint'] as Record<string, unknown>;
      assert.equal(addedEp['label'], 'Tailnet Backup');
      assert.equal(addedEp['purpose'], 'all');
      assert.equal(addedEp['priority'], 15);
      const addedEpId = String(addedEp['id']);

      // Backward-compatible `env endpoint-add` still works!
      const compatAdd = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'endpoint-add',
        'cli-box',
        '--endpoint-url',
        'https://alt-cli.example.dev',
        '--purpose',
        'human',
        '--label',
        'Public Human',
        '--priority',
        '30',
      ]);
      assert.equal(compatAdd.code, 0, compatAdd.stderr);
      const humanEpId = String((compatAdd.json?.['endpoint'] as Record<string, unknown>)['id']);

      // 4. CLI `env route probe` (default skips human-only; --include-human probes all)
      const probeRes = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'route',
        'probe',
        'cli-box',
      ]);
      assert.equal(probeRes.code, 0, probeRes.stderr);
      assert.equal((probeRes.json?.['results'] as unknown[]).length, 2);
      assert.equal((probeRes.json?.['skipped'] as unknown[]).length, 1);

      const probeAllHuman = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'route',
        'probe',
        'cli-box',
        '--include-human',
      ]);
      assert.equal(probeAllHuman.code, 0, probeAllHuman.stderr);
      assert.equal((probeAllHuman.json?.['results'] as unknown[]).length, 3);

      // 5. CLI `env route promote --dry-run` and real `env route promote`
      const promoteDry = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'route',
        'promote',
        'cli-box',
        addedEpId,
        '--dry-run',
      ]);
      assert.equal(promoteDry.code, 0, promoteDry.stderr);
      assert.equal(promoteDry.json?.['dryRun'], true);

      const promoteRes = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'route',
        'promote',
        'cli-box',
        addedEpId,
      ]);
      assert.equal(promoteRes.code, 0, promoteRes.stderr);
      assert.equal(promoteRes.json?.['promoted'], true);
      assert.equal(
        (promoteRes.json?.['environment'] as Record<string, unknown>)['primaryUrl'],
        'https://cli-box2.example.ts.net',
      );

      // 6. CLI `env route remove`
      const removeRes = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'env',
        'route',
        'remove',
        'cli-box',
        humanEpId,
      ]);
      assert.equal(removeRes.code, 0, removeRes.stderr);
      assert.equal(removeRes.json?.['deleted'], true);

      // 7. Mint orchestrator token and verify MCP schema discovery & invocation
      const tokRes = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'token',
        'create',
        '--label',
        's15-orch',
        '--bind-stable-id',
        'n-s15-agent-1',
        '--preset',
        'orchestrator',
        '--out-file',
        tokenOutFile,
      ]);
      assert.equal(tokRes.code, 0, tokRes.stderr);

      mcpOrch = new McpSubprocessClient([
        '--url',
        proxy.url,
        '--token-file',
        tokenOutFile,
        'mcp',
      ]);
      await mcpOrch.request('initialize', {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'test-client', version: '1.0' },
      });
      mcpOrch.notify('notifications/initialized');

      const toolsResp = await mcpOrch.request('tools/list');
      const toolNames = ((toolsResp['result'] as { tools: Array<{ name: string }> }).tools).map(
        (t) => t.name,
      );
      assert.ok(toolNames.includes('env_endpoint_probe'), 'MCP must discover env_endpoint_probe');
      assert.ok(toolNames.includes('env_endpoint_promote'), 'MCP must discover env_endpoint_promote');

      const probeCall = await mcpOrch.request('tools/call', {
        name: 'env_endpoint_probe',
        arguments: { id: 'cli-box' },
      });
      const callRes = probeCall['result'] as { isError: boolean; structuredContent: { results: unknown[] } };
      assert.equal(callRes.isError, false);
      assert.equal(callRes.structuredContent.results.length, 2);

      // H-13: Verify --read-only MCP omits BOTH mutating env_endpoint_probe AND env_endpoint_promote!
      mcpReadOnly = new McpSubprocessClient([
        '--url',
        proxy.url,
        '--token-file',
        tokenOutFile,
        'mcp',
        '--read-only',
      ]);
      await mcpReadOnly.request('initialize', {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'test-ro', version: '1.0' },
      });
      mcpReadOnly.notify('notifications/initialized');
      const roToolsResp = await mcpReadOnly.request('tools/list');
      const roToolNames = ((roToolsResp['result'] as { tools: Array<{ name: string }> }).tools).map(
        (t) => t.name,
      );
      assert.equal(roToolNames.includes('env_endpoint_probe'), false);
      assert.equal(roToolNames.includes('env_endpoint_promote'), false);

      // 8. Static strict-CSP & multi-route UI sanity check
      const appJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'app.js'), 'utf8');
      const indexHtml = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'index.html'), 'utf8');
      assert.equal(appJs.includes('innerHTML'), false, 'UI must remain strictly zero-innerHTML');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(indexHtml), false, 'UI must remain zero inline <script>');
      assert.ok(appJs.includes('Probe All Routes'), 'Environment drawer must include Probe All Routes button');
      assert.ok(appJs.includes('route-pill'), 'Onboard wizard must include multi-route selector pills');
    } finally {
      if (mcpOrch) await mcpOrch.close();
      if (mcpReadOnly) await mcpReadOnly.close();
      if (proxy) await proxy.close();
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
