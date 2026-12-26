import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { HubApiClient } from '../src/client.ts';
import type { CanaryReport } from '../src/core/canary.ts';
import type { DoctorReport } from '../src/core/doctor.ts';
import { HubCore } from '../src/core/hub-core.ts';
import { CURRENT_SCHEMA_VERSION, HubDatabase } from '../src/db.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import { CoreError } from '../src/ops/types.ts';
import { HubServer } from '../src/server.ts';
import { generateDpopKeyPair, ORCHESTRATION_PROTOCOL_VERSION } from '../src/t3/dpop.ts';
import {
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HUB_BIN = path.join(REPO_ROOT, 'bin', 't3-hub');
const QUICKSTART_SCRIPT = path.join(REPO_ROOT, 'deploy', 'quickstart.sh');

interface BinResult {
  code: number;
  stdout: string;
  stderr: string;
  json: Record<string, unknown> | null;
}

function runBin(binPath: string, args: string[]): Promise<BinResult> {
  return new Promise((resolve, reject) => {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('T3_HUB_')) {
        cleanEnv[k] = v;
      }
    }
    const child = spawn(process.execPath, [binPath, ...args], {
      cwd: REPO_ROOT,
      env: cleanEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout.on('data', (c: Buffer) => outChunks.push(c));
    child.stderr.on('data', (c: Buffer) => errChunks.push(c));
    child.on('error', reject);
    child.on('close', (code) => {
      const stdout = Buffer.concat(outChunks).toString('utf8');
      const stderr = Buffer.concat(errChunks).toString('utf8');
      let json: Record<string, unknown> | null = null;
      try {
        json = JSON.parse(stdout) as Record<string, unknown>;
      } catch {
        // non-JSON output
      }
      resolve({ code: code ?? -1, stdout, stderr, json });
    });
    child.stdin.end();
  });
}

interface MockT3ServerHandle {
  url: string;
  environmentId: string;
  descriptor: {
    environmentId: string;
    label: string;
    serverVersion: string;
    orchestrationProtocolVersion: number;
    capabilities: { peerLinks: boolean; linkClientPairing: boolean };
  };
  pairingLinks: Array<{ id: string; label?: string; scopes?: string[]; access?: string; purpose?: string }>;
  peerLinks: Array<{
    environmentId: string;
    label: string;
    urls: string[];
    access: string;
    linkedAt: string;
    expiresAt: string;
  }>;
  clientSessions: Array<Record<string, unknown>>;
  dpopRequestsReceived: number;
  close(): Promise<void>;
}

async function startMockT3Server(opts: {
  environmentId: string;
  label: string;
  serverVersion?: string;
  orchestrationProtocolVersion?: number;
  capabilities?: { peerLinks: boolean; linkClientPairing: boolean };
  peerServersByEnvId?: Map<string, MockT3ServerHandle>;
}): Promise<MockT3ServerHandle> {
  const descriptor = {
    environmentId: opts.environmentId,
    label: opts.label,
    serverVersion: opts.serverVersion ?? '0.1.15',
    orchestrationProtocolVersion: opts.orchestrationProtocolVersion ?? ORCHESTRATION_PROTOCOL_VERSION,
    capabilities: opts.capabilities ?? { peerLinks: true, linkClientPairing: true },
  };
  const pairingLinks: MockT3ServerHandle['pairingLinks'] = [];
  const peerLinks: MockT3ServerHandle['peerLinks'] = [];
  const clientSessions: MockT3ServerHandle['clientSessions'] = [
    {
      sessionId: `hub-sid-${opts.label}`,
      subject: 't3-hub',
      method: 'dpop',
      current: true,
      client: { label: 't3-hub', deviceType: 'bot' },
    },
  ];
  let dpopRequestsReceived = 0;

  const httpServer = http.createServer((req, res) => {
    const pathname = (req.url ?? '/').split('?')[0] ?? '/';
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      let jsonBody: Record<string, unknown> = {};
      if (rawBody.trim()) {
        try {
          jsonBody = JSON.parse(rawBody) as Record<string, unknown>;
        } catch {
          // ignore
        }
      }

      if (req.method === 'GET' && pathname === '/.well-known/t3/environment') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(descriptor));
        return;
      }

      if (req.method === 'POST' && pathname === '/oauth/token') {
        const claimsB64 = Buffer.from(
          JSON.stringify({ sid: `hub-sid-${opts.label}`, rnw: 1 }),
          'utf8',
        ).toString('base64url');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: `${claimsB64}.${crypto.randomBytes(12).toString('base64url')}`,
            token_type: 'DPoP',
            expires_in: 3600,
          }),
        );
        return;
      }

      // Authenticated DPoP HTTP endpoints
      if (req.headers['authorization']?.startsWith('DPoP ')) {
        dpopRequestsReceived += 1;
      }

      if (req.method === 'GET' && pathname === '/api/auth/session') {
        const hasDpop = Boolean(req.headers['authorization']?.startsWith('DPoP ') && req.headers['dpop']);
        res.writeHead(hasDpop ? 200 : 401, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify(
            hasDpop
              ? {
                  authenticated: true,
                  sessionId: `hub-sid-${opts.label}`,
                  sessionMethod: 'dpop',
                  permissions: ['access:read', 'access:write'],
                }
              : { authenticated: false },
          ),
        );
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/pairing-token') {
        const id = `pl-${crypto.randomBytes(6).toString('hex')}`;
        const credential = `cred-${crypto.randomBytes(12).toString('hex')}`;
        const entry = {
          id,
          label: typeof jsonBody['label'] === 'string' ? jsonBody['label'] : undefined,
          scopes: Array.isArray(jsonBody['scopes']) ? (jsonBody['scopes'] as string[]) : undefined,
          purpose: typeof jsonBody['purpose'] === 'string' ? jsonBody['purpose'] : undefined,
          access: typeof jsonBody['access'] === 'string' ? jsonBody['access'] : undefined,
        };
        pairingLinks.push(entry);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            id,
            credential,
            label: entry.label,
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
            purpose: entry.purpose,
            access: entry.access,
          }),
        );
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/pairing-links/revoke') {
        const id = String(jsonBody['id'] ?? '');
        const idx = pairingLinks.findIndex((p) => p.id === id);
        if (idx >= 0) pairingLinks.splice(idx, 1);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ revoked: idx >= 0 }));
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/clients/revoke') {
        const sid = String(jsonBody['sessionId'] ?? '');
        const idx = clientSessions.findIndex((s) => s['sessionId'] === sid);
        if (idx >= 0) clientSessions.splice(idx, 1);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ revoked: true }));
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found' }));
    });
  });

  const wss = new WebSocketServer({ noServer: true });
  httpServer.on('upgrade', (req, socket, head) => {
    if (req.headers['authorization']?.startsWith('DPoP ')) {
      dpopRequestsReceived += 1;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req);
    });
  });

  wss.on('connection', (ws) => {
    ws.on('message', (data) => {
      const raw = typeof data === 'string' ? data : Buffer.from(data as Buffer).toString('utf8');
      let frame: Record<string, unknown>;
      try {
        frame = JSON.parse(raw) as Record<string, unknown>;
      } catch {
        return;
      }
      if (frame['_tag'] !== 'Request') return;
      const reqId = String(frame['id']);
      const tag = String(frame['tag']);
      const payload = (frame['payload'] as Record<string, unknown>) ?? {};

      const replySuccess = (value: unknown) => {
        ws.send(JSON.stringify({ _tag: 'Exit', requestId: reqId, exit: { _tag: 'Success', value } }));
      };

      if (tag === 'server.getSettings') {
        replySuccess({ linkedEnvironmentsEnabled: true });
        return;
      }
      if (tag === 'server.updateSettings') {
        replySuccess({ linkedEnvironmentsEnabled: true });
        return;
      }
      if (tag === 'peerLinks.list') {
        replySuccess({ links: peerLinks });
        return;
      }
      if (tag === 'peerLinks.link') {
        const url = String(payload['url'] ?? '');
        let targetPeer =
          typeof payload['expectedEnvironmentId'] === 'string'
            ? opts.peerServersByEnvId?.get(payload['expectedEnvironmentId'])
            : undefined;
        if (!targetPeer && opts.peerServersByEnvId) {
          for (const candidate of opts.peerServersByEnvId.values()) {
            if (candidate.url === url) {
              targetPeer = candidate;
              break;
            }
          }
        }
        const targetEnvId =
          targetPeer?.environmentId ?? String(payload['expectedEnvironmentId'] ?? 'unknown');
        const targetLabel =
          targetPeer?.descriptor.label ?? String(payload['expectedLabel'] ?? targetEnvId);
        const access = String(payload['access'] ?? 'read-only');
        const altUrls = Array.isArray(payload['alternateUrls'])
          ? (payload['alternateUrls'] as string[])
          : [];
        const nowIso = new Date().toISOString();
        const expIso = new Date(Date.now() + 30 * 86_400_000).toISOString();
        const existingIdx = peerLinks.findIndex((l) => l.environmentId === targetEnvId);
        const nextLink = {
          environmentId: targetEnvId,
          label: targetLabel,
          urls: [url, ...altUrls].filter(Boolean),
          access,
          linkedAt: nowIso,
          expiresAt: expIso,
        };
        if (existingIdx >= 0) peerLinks[existingIdx] = nextLink;
        else peerLinks.push(nextLink);

        // Simulate target creating a peer-link client session so snapshot-diff tracks target_session_id
        if (targetPeer) {
          targetPeer.clientSessions.push({
            sessionId: `peer-sid-${crypto.randomBytes(6).toString('hex')}`,
            subject: 'mcp-client',
            method: 'bearer-access-token',
            client: { label: `T3 Code · ${opts.label}`, deviceType: 'bot' },
          });
        }
        replySuccess({ linked: true, link: nextLink });
        return;
      }
      if (tag === 'peerLinks.unlink') {
        const targetEnvId = String(payload['environmentId'] ?? '');
        const idx = peerLinks.findIndex((l) => l.environmentId === targetEnvId);
        if (idx >= 0) peerLinks.splice(idx, 1);
        replySuccess({ removed: idx >= 0, endedThere: true });
        return;
      }
      if (tag === 'subscribeAuthAccess') {
        ws.send(
          JSON.stringify({
            _tag: 'Chunk',
            requestId: reqId,
            values: [
              {
                type: 'snapshot',
                payload: {
                  pairingLinks: [...pairingLinks],
                  clientSessions: [...clientSessions],
                  connectDevices: [],
                },
              },
            ],
          }),
        );
        return;
      }

      ws.send(
        JSON.stringify({
          _tag: 'Exit',
          requestId: reqId,
          exit: { _tag: 'Failure', cause: `unknown tag ${tag}` },
        }),
      );
    });
  });

  await new Promise<void>((resolve) => {
    httpServer.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = httpServer.address();
  assert.ok(addr && typeof addr === 'object');
  const url = `http://127.0.0.1:${addr.port}`;

  return {
    url,
    environmentId: opts.environmentId,
    descriptor,
    pairingLinks,
    peerLinks,
    clientSessions,
    get dpopRequestsReceived() {
      return dpopRequestsReceived;
    },
    async close() {
      for (const client of wss.clients) {
        try {
          client.terminate();
        } catch {
          // ignore
        }
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    },
  };
}

async function seedMockEnv(
  core: HubCore,
  opts: {
    label: string;
    environmentId: string;
    primaryUrl: string;
    trustTier: 'core' | 'workstation' | 'worker' | 'sandbox';
    status?: 'active' | 'quarantined' | 'observe_only' | 'needs_reauth' | 'decommissioning';
    serverVersion?: string;
    nowMs?: number;
  },
) {
  const kp = await generateDpopKeyPair();
  const now = opts.nowMs ?? Date.now();
  const id = crypto.randomUUID();
  const accessToken = `eyJhbGciOiJFUzI1NiJ9.${crypto.randomBytes(16).toString('base64url')}.sig`;
  return core.db.insertEnvironment({
    id,
    environmentId: opts.environmentId,
    label: opts.label,
    primaryUrl: opts.primaryUrl,
    transportClass: 'loopback-test',
    egressZones: ['tailnet', 'internet'],
    tailscaleStableId: `node-${opts.label}`,
    os: 'linux',
    serverVersion: opts.serverVersion ?? '0.1.15',
    orchestrationProto: ORCHESTRATION_PROTOCOL_VERSION,
    alwaysOn: true,
    lifecycle: 'persistent',
    trustTier: opts.trustTier,
    meshEnabled: true,
    status: opts.status ?? 'active',
    dpopThumbprint: kp.jkt,
    dpopSessionId: `hub-sid-${opts.label}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: accessToken,
    dpopTokenExpiresAt: new Date(now + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(now + 30 * 86_400_000).toISOString(),
    online: true,
    lastSeenAt: new Date(now).toISOString(),
  });
}

describe('stage20: v0.2 Standalone Operability — Time-Boxed Elevations, canary.run, First-Run UI Wizard & deploy/quickstart.sh', () => {
  it('1. Time-boxed elevations: DB v19 migration, expiresIn/expiresAt validation, agent 403 block, doctor visibility, CLI --for, and reconciler auto-expiry downgrade + audit', async () => {
    const tmpDir = makeTempDir('t3-hub-s20-expiry-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    let clockMs = Date.parse('2026-12-26T10:00:00.000Z');

    // 1a. Verify idempotent migration from pre-v19 schema (no override_expires_at column) -> v19
    const legacyDbPath = path.join(tmpDir, 'legacy-v18.db');
    const rawDb = new DatabaseSync(legacyDbPath);
    rawDb.exec(`
      CREATE TABLE mesh_edges (
        source_env_id TEXT NOT NULL,
        target_env_id TEXT NOT NULL,
        access_override TEXT,
        approved_by TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (source_env_id, target_env_id)
      );
      PRAGMA user_version = 18;
    `);
    rawDb.close();
    const migratedDb = new HubDatabase(legacyDbPath, crypto.randomBytes(32));
    try {
      assert.ok(CURRENT_SCHEMA_VERSION >= 19);
      assert.equal(migratedDb.getSchemaVersion(), CURRENT_SCHEMA_VERSION);
      const cols = migratedDb.db
        .prepare('PRAGMA table_info(mesh_edges)')
        .all() as unknown as Array<{ name: string }>;
      assert.ok(cols.some((c) => c.name === 'override_expires_at'));
    } finally {
      migratedDb.close();
    }

    // 1b. Live 2-host mock mesh for end-to-end auto-expiry downgrade verification
    const peerMap = new Map<string, MockT3ServerHandle>();
    const mockCore = await startMockT3Server({
      environmentId: 'env-core-s20',
      label: 'core-s20',
      peerServersByEnvId: peerMap,
    });
    const mockWs = await startMockT3Server({
      environmentId: 'env-ws-s20',
      label: 'ws-s20',
      peerServersByEnvId: peerMap,
    });
    peerMap.set(mockCore.environmentId, mockCore);
    peerMap.set(mockWs.environmentId, mockWs);

    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      allowLoopbackForTests: true,
    });
    const server = new HubServer({
      config,
      nowFn: () => clockMs,
      tailscaledStatusFn: async () => 'Running',
    });

    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const coreEnv = await seedMockEnv(server.core, {
        label: 'core-s20',
        environmentId: mockCore.environmentId,
        primaryUrl: mockCore.url,
        trustTier: 'core',
        nowMs: clockMs,
      });
      const wsEnv = await seedMockEnv(server.core, {
        label: 'ws-s20',
        environmentId: mockWs.environmentId,
        primaryUrl: mockWs.url,
        trustTier: 'workstation',
        nowMs: clockMs,
      });

      const ownerActor = { kind: 'local-admin' as const, id: 'local-admin' };
      const agentActor = {
        kind: 'agent-token' as const,
        id: 'token:mesh-bot',
        scopes: ['read', 'mesh:operate'] as const,
      };

      // Reject invalid / out-of-range durations (400 invalid_override_duration)
      for (const badInput of [
        { accessOverride: 'full-access', expiresIn: '30s' },
        { accessOverride: 'full-access', expiresIn: '0m' },
        { accessOverride: 'full-access', expiresIn: '-2h' },
        { accessOverride: 'full-access', expiresIn: '8d' },
        { accessOverride: 'full-access', expiresIn: 'not-a-duration' },
        {
          accessOverride: 'full-access',
          expiresIn: '2h',
          expiresAt: new Date(clockMs + 3600_000).toISOString(),
        },
        {
          accessOverride: 'full-access',
          expiresAt: new Date(clockMs - 10_000).toISOString(),
        },
        {
          accessOverride: 'full-access',
          expiresAt: new Date(clockMs + 8 * 86_400_000).toISOString(),
        },
        { accessOverride: null, expiresIn: '2h' },
      ]) {
        await assert.rejects(
          () =>
            server.core.execute('mesh.edge.set', ownerActor, {
              src: wsEnv.id,
              dst: coreEnv.id,
              ...badInput,
            }),
          (err: unknown) =>
            err instanceof CoreError &&
            err.statusCode === 400 &&
            err.code === 'invalid_override_duration',
          `Expected 400 invalid_override_duration for ${JSON.stringify(badInput)}`,
        );
      }

      // Agent token STILL blocked from elevating access even temporarily (403)
      await assert.rejects(
        () =>
          server.core.execute('mesh.edge.set', agentActor, {
            src: wsEnv.id,
            dst: coreEnv.id,
            accessOverride: 'full-access',
            expiresIn: '2h',
          }),
        (err: unknown) => err instanceof CoreError && err.statusCode === 403,
      );

      // PUT /hub/api/v1/mesh/edges/:src/:dst alias works cleanly
      const putRes = await unixRequest(adminSock, {
        method: 'PUT',
        path: `/hub/api/v1/mesh/edges/${wsEnv.id}/${coreEnv.id}`,
        body: { accessOverride: 'auto', expiresIn: '30m' },
      });
      assert.equal(putRes.status, 200);
      assert.equal(putRes.json?.['accessOverride'], 'auto');
      assert.equal(
        putRes.json?.['overrideExpiresAt'],
        new Date(clockMs + 30 * 60_000).toISOString(),
      );

      // CLI `t3-hub mesh edge set <src> <dst> --access full-access --for 2h` persists overrideExpiresAt
      const cliSet = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'mesh',
        'edge',
        'set',
        'ws-s20',
        'core-s20',
        '--access',
        'full-access',
        '--for',
        '2h',
      ]);
      assert.equal(cliSet.code, 0, cliSet.stderr);
      const expectedExpiryIso = new Date(clockMs + 2 * 3600_000).toISOString();
      assert.equal(cliSet.json?.['accessOverride'], 'full-access');
      assert.equal(cliSet.json?.['overrideExpiresAt'], expectedExpiryIso);

      // Verify persisted in DB & visible in mesh.get & doctor (pass informational check)
      const savedPolicy = server.db.getMeshEdgePolicy(wsEnv.id, coreEnv.id);
      assert.equal(savedPolicy?.access_override, 'full-access');
      assert.equal(savedPolicy?.override_expires_at, expectedExpiryIso);

      const doctorActive = await server.core.execute<DoctorReport>('hub.doctor', ownerActor);
      const expCheckActive = doctorActive.checks.find((c) => c.id === 'mesh.expiring_overrides');
      assert.equal(expCheckActive?.status, 'pass');
      assert.match(expCheckActive?.summary ?? '', /1 active time-boxed mesh override/);

      // Reconcile while override is active -> ws-s20 -> core-s20 converges to full-access!
      await server.core.reconciler.reconcileNow({ actor: 'test-active' });
      const liveLinkElevated = mockWs.peerLinks.find((l) => l.environmentId === mockCore.environmentId);
      assert.equal(liveLinkElevated?.access, 'full-access');

      // Advance clock past overrideExpiresAt (2h + 1m)
      clockMs += 2 * 3600_000 + 60_000;

      // Before reconcile, doctor warns that an expired override awaits reconcile
      const doctorExpired = await server.core.execute<DoctorReport>('hub.doctor', ownerActor);
      const expCheckWarn = doctorExpired.checks.find((c) => c.id === 'mesh.expiring_overrides');
      assert.equal(expCheckWarn?.status, 'warn');
      assert.match(expCheckWarn?.summary ?? '', /1 expired time-boxed mesh override/);

      // Reconcile after expiry -> atomically clears override, logs mesh.override_expired, downgrades live link to tier default (approval-required)!
      await server.core.reconciler.reconcileNow({ actor: 'test-expire' });

      const clearedPolicy = server.db.getMeshEdgePolicy(wsEnv.id, coreEnv.id);
      assert.equal(clearedPolicy?.access_override, null);
      assert.equal(clearedPolicy?.override_expires_at, null);
      assert.equal(clearedPolicy?.approved_by, null);

      const liveLinkDowngraded = mockWs.peerLinks.find(
        (l) => l.environmentId === mockCore.environmentId,
      );
      assert.equal(
        liveLinkDowngraded?.access,
        'approval-required',
        'Live peer link must automatically downgrade back to workstation->core tier default',
      );

      const auditRows = server.db.listAuditLog({ limit: 50 });
      const expiredAudit = auditRows.find((r) => r.action === 'mesh.override_expired');
      assert.ok(expiredAudit, 'Expected mesh.override_expired audit entry');
      const expiredDetail = JSON.parse(expiredAudit.detail_json) as Record<string, unknown>;
      assert.equal(expiredDetail['sourceEnvId'], wsEnv.id);
      assert.equal(expiredDetail['targetEnvId'], coreEnv.id);
      assert.equal(expiredDetail['previousOverride'], 'full-access');
      assert.equal(expiredDetail['expiredAt'], expectedExpiryIso);
    } finally {
      await server.close();
      await mockCore.close();
      await mockWs.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. canary.run: 5-check pass with zero leaked pairing links, unallowlisted warn, protocol/envId mismatch fail, quarantined 409, cooldown 429, CLI --human/--strict & MCP canary_run', async () => {
    const tmpDir = makeTempDir('t3-hub-s20-canary-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    let clockMs = Date.parse('2026-12-26T12:00:00.000Z');

    const mockHealthy = await startMockT3Server({
      environmentId: 'env-canary-ok',
      label: 'canary-ok',
      serverVersion: '0.1.15',
    });
    const mockNewVer = await startMockT3Server({
      environmentId: 'env-canary-newver',
      label: 'canary-newver',
      serverVersion: '0.2.0-rc1',
    });
    const mockBadProto = await startMockT3Server({
      environmentId: 'env-canary-proto1',
      label: 'canary-proto1',
      serverVersion: '0.1.15',
      orchestrationProtocolVersion: 1,
    });
    const mockSpoofed = await startMockT3Server({
      environmentId: 'env-DIFFERENT-SPOOFED-ID',
      label: 'canary-spoofed',
      serverVersion: '0.1.15',
    });

    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      allowLoopbackForTests: true,
      canaryCooldownMs: 0,
    });
    const server = new HubServer({
      config,
      nowFn: () => clockMs,
      tailscaledStatusFn: async () => 'Running',
    });

    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const okEnv = await seedMockEnv(server.core, {
        label: 'canary-ok',
        environmentId: 'env-canary-ok',
        primaryUrl: mockHealthy.url,
        trustTier: 'core',
        nowMs: clockMs,
      });
      const newVerEnv = await seedMockEnv(server.core, {
        label: 'canary-newver',
        environmentId: 'env-canary-newver',
        primaryUrl: mockNewVer.url,
        trustTier: 'workstation',
        status: 'observe_only',
        serverVersion: '0.2.0-rc1',
        nowMs: clockMs,
      });
      const badProtoEnv = await seedMockEnv(server.core, {
        label: 'canary-proto1',
        environmentId: 'env-canary-proto1',
        primaryUrl: mockBadProto.url,
        trustTier: 'workstation',
        nowMs: clockMs,
      });
      const spoofedEnv = await seedMockEnv(server.core, {
        label: 'canary-spoofed',
        environmentId: 'env-expected-original-id',
        primaryUrl: mockSpoofed.url,
        trustTier: 'workstation',
        nowMs: clockMs,
      });
      const quarantinedEnv = await seedMockEnv(server.core, {
        label: 'canary-quarantined',
        environmentId: 'env-canary-q',
        primaryUrl: mockHealthy.url,
        trustTier: 'sandbox',
        status: 'quarantined',
        nowMs: clockMs,
      });

      const ownerActor = { kind: 'local-admin' as const, id: 'local-admin' };

      // 2a. Healthy target passes all 5 checks with ZERO leaked pairing links!
      const okReport = await server.core.execute<CanaryReport>('canary.run', ownerActor, {
        envId: okEnv.id,
      });
      assert.equal(okReport.overallStatus, 'pass', JSON.stringify(okReport, null, 2));
      assert.equal(okReport.serverVersion, '0.1.15');
      assert.equal(okReport.protocolVersion, 2);
      assert.deepEqual(
        okReport.checks.map((c) => c.id),
        ['descriptor', 'version_allowlist', 'dpop_http', 'ws_effect_rpc', 'pairing_roundtrip'],
      );
      assert.ok(okReport.checks.every((c) => c.status === 'pass'));
      assert.equal(
        mockHealthy.pairingLinks.length,
        0,
        'Canary MUST revoke its ephemeral pairing link so ZERO links leak',
      );

      // 2b. Unallowlisted serverVersion -> overallStatus === 'warn' with exact remediation
      const warnReport = await server.core.execute<CanaryReport>('canary.run', ownerActor, {
        envId: newVerEnv.id,
      });
      assert.equal(warnReport.overallStatus, 'warn');
      const allowChk = warnReport.checks.find((c) => c.id === 'version_allowlist');
      assert.equal(allowChk?.status, 'warn');
      assert.equal(
        allowChk?.remediation,
        'Add "0.2.0-rc1" to T3_HUB_ALLOWED_T3_VERSIONS after verifying canary checks pass',
      );
      assert.equal(mockNewVer.pairingLinks.length, 0);

      // 2c. Protocol mismatch -> overallStatus === 'fail'
      const protoFail = await server.core.execute<CanaryReport>('canary.run', ownerActor, {
        envId: badProtoEnv.id,
      });
      assert.equal(protoFail.overallStatus, 'fail');
      assert.equal(protoFail.checks.find((c) => c.id === 'descriptor')?.status, 'fail');
      assert.equal(mockBadProto.pairingLinks.length, 0);

      // 2d. environmentId mismatch -> fails closed AND transmits ZERO DPoP requests!
      const spoofFail = await server.core.execute<CanaryReport>('canary.run', ownerActor, {
        envId: spoofedEnv.id,
      });
      assert.equal(spoofFail.overallStatus, 'fail');
      assert.equal(spoofFail.checks.find((c) => c.id === 'descriptor')?.status, 'fail');
      assert.equal(spoofFail.checks.find((c) => c.id === 'dpop_http')?.status, 'fail');
      assert.equal(
        mockSpoofed.dpopRequestsReceived,
        0,
        'Canary MUST refuse to send DPoP tokens on environmentId mismatch',
      );

      // 2e. Quarantined environment -> rejected with 409
      await assert.rejects(
        () => server.core.execute('canary.run', ownerActor, { envId: quarantinedEnv.id }),
        (err: unknown) => err instanceof CoreError && err.statusCode === 409,
      );

      // 2f. Real CLI subprocess `t3-hub canary run <label> --human` (+ `--strict` exit code 2 on fail)
      const cliPass = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'canary',
        'run',
        'canary-ok',
        '--human',
      ]);
      assert.equal(cliPass.code, 0, cliPass.stderr);
      assert.match(cliPass.stdout, /t3-hub canary \[PASS\]/);
      assert.match(cliPass.stdout, /pairing_roundtrip/);
      assert.equal(mockHealthy.pairingLinks.length, 0);

      const cliWarnStrict = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'canary',
        'run',
        'canary-newver',
        '--human',
        '--strict',
      ]);
      assert.equal(cliWarnStrict.code, 0, 'warn exits 0 even with --strict');
      assert.match(cliWarnStrict.stdout, /t3-hub canary \[WARN\]/);

      const cliFailStrict = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'canary',
        'run',
        'canary-proto1',
        '--human',
        '--strict',
      ]);
      assert.equal(cliFailStrict.code, 2, 'fail exits 2 with --strict');
      assert.match(cliFailStrict.stdout, /t3-hub canary \[FAIL\]/);

      // 2g. MCP discovers `canary_run` and executes it cleanly
      const client = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const mcp = new HubMcpStdioServer({ client, stdin, stdout, stderr });

      const frames: Array<Record<string, unknown>> = [];
      stdout.on('data', (chunk: Buffer) => {
        for (const line of chunk.toString('utf8').split('\n')) {
          if (line.trim()) frames.push(JSON.parse(line) as Record<string, unknown>);
        }
      });

      await mcp.handleMessage(
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      );
      const tools = (frames[0]?.['result'] as { tools: Array<{ name: string }> }).tools;
      assert.ok(
        tools.some((t) => t.name === 'canary_run'),
        'MCP must expose canary_run tool',
      );

      await mcp.handleMessage(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'canary_run', arguments: { envId: 'canary-ok' } },
        }),
      );
      const callRes = frames[1]?.['result'] as {
        isError: boolean;
        structuredContent: CanaryReport;
      };
      assert.equal(callRes.isError, false);
      assert.equal(callRes.structuredContent.overallStatus, 'pass');
      assert.equal(mockHealthy.pairingLinks.length, 0);

      // 2h. Cooldown enforcement (429 when canaryCooldownMs > 0)
      config.canaryCooldownMs = 15_000;
      clockMs += 20_000;
      const firstRun = await server.core.execute<CanaryReport>('canary.run', ownerActor, {
        envId: okEnv.id,
      });
      assert.equal(firstRun.overallStatus, 'pass');
      await assert.rejects(
        () => server.core.execute('canary.run', ownerActor, { envId: okEnv.id }),
        (err: unknown) =>
          err instanceof CoreError &&
          err.statusCode === 429 &&
          err.code === 'canary_cooldown_active',
      );
      // Advancing clock past 15s allows the next run
      clockMs += 16_000;
      const afterCooldown = await server.core.execute<CanaryReport>('canary.run', ownerActor, {
        envId: okEnv.id,
      });
      assert.equal(afterCooldown.overallStatus, 'pass');
    } finally {
      await server.close();
      await mockHealthy.close();
      await mockNewVer.close();
      await mockBadProto.close();
      await mockSpoofed.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('3. First-Run UI Onboarding Wizard, Canary & Expiry UI controls preserve strict CSP, zero innerHTML, and valid JS syntax', async () => {
    const tmpDir = makeTempDir('t3-hub-s20-ui-');
    const config = makeTestConfig(tmpDir, { serveUi: true });
    const ownerIp = '100.64.55.88';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-s20-ui',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({ config, whois });

    try {
      await server.listenUnix(config.socketPath);

      // Syntax check src/ui/app.js via node --check
      execFileSync(process.execPath, ['--check', path.join(REPO_ROOT, 'src', 'ui', 'app.js')], {
        stdio: 'pipe',
      });

      const html = await unixRequest(config.socketPath, {
        path: '/hub',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(html.status, 200);
      assert.match(String(html.headers['content-security-policy'] ?? ''), /script-src 'self'/);
      assert.match(String(html.headers['content-security-policy'] ?? ''), /style-src 'self'/);
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(html.text), false, 'No inline script tags');
      assert.equal(/<style\b/i.test(html.text), false, 'No inline style tags');
      assert.equal(/\sstyle=/i.test(html.text), false, 'No inline style= attributes');
      assert.equal(/\bon(?:click|change|submit|load)=/i.test(html.text), false, 'No inline event handlers');
      assert.match(html.text, /id="onboarding-wizard"/);
      assert.match(html.text, /id="doctor-onboarding-wizard"/);
      assert.match(html.text, /id="btn-toggle-wizard"/);
      assert.match(html.text, /id="doctor-canary-actions"/);

      const js = await unixRequest(config.socketPath, {
        path: '/hub/assets/app.js',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(js.status, 200);
      assert.equal(js.text.includes('innerHTML'), false, 'app.js must have ZERO innerHTML');
      assert.match(js.text, /\/hub\/api\/v1\/canary\/run/);
      assert.match(js.text, /edge-override-duration/);
      assert.match(js.text, /override-expiry-pill/);
      assert.match(js.text, /Getting Started/);
      assert.match(js.text, /Register Owner Passkey/);
      assert.match(js.text, /Enroll First Core Environment/);

      const css = await unixRequest(config.socketPath, {
        path: '/hub/assets/app.css',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(css.status, 200);
      assert.match(css.text, /\.wizard-card/);
      assert.match(css.text, /\.override-expiry-pill/);
      assert.match(css.text, /\.canary-report-box/);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. Standalone deploy/quickstart.sh is executable, passes bash -n, and runs --dry-run cleanly without modifying the host', () => {
    assert.ok(fs.existsSync(QUICKSTART_SCRIPT), 'deploy/quickstart.sh must exist');
    const st = fs.statSync(QUICKSTART_SCRIPT);
    assert.ok((st.mode & 0o111) !== 0, 'deploy/quickstart.sh must be executable');

    // Syntax check
    execFileSync('bash', ['-n', QUICKSTART_SCRIPT], { stdio: 'pipe' });

    // --help exits 0
    const helpOut = execFileSync('bash', [QUICKSTART_SCRIPT, '--help'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    assert.match(helpOut, /--tailnet/);
    assert.match(helpOut, /--owner-login/);
    assert.match(helpOut, /--dry-run/);

    // --dry-run with generic inputs exits 0 without touching host
    const dryOut = execFileSync(
      'bash',
      [
        QUICKSTART_SCRIPT,
        '--dry-run',
        '--tailnet',
        'example.ts.net',
        '--owner-login',
        'alice@example.com',
      ],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
      },
    );
    assert.match(dryOut, /\[quickstart\]/);
    assert.match(dryOut, /\[install-lxc\]/);
    assert.match(dryOut, /https:\/\/t3-hub\.example\.ts\.net\/hub/);
    assert.match(dryOut, /T3_HUB_OWNER_LOGIN=alice@example\.com/);
    assert.match(dryOut, /doctor --human/);
    assert.match(dryOut, /zero host modifications/i);
  });
});
