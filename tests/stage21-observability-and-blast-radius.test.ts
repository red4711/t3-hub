import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { HubApiClient } from '../src/client.ts';
import type { TrustTier } from '../src/db.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import { HubServer } from '../src/server.ts';
import { ORCHESTRATION_PROTOCOL_VERSION, generateDpopKeyPair } from '../src/t3/dpop.ts';
import { makeMockWhoIs, makeTempDir, makeTestConfig, unixRequest } from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_T3_HUB = path.join(REPO_ROOT, 'bin', 't3-hub');

interface BinResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

function runBin(binPath: string, args: string[], timeoutMs = 15_000): Promise<BinResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, ...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, NO_COLOR: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI timed out after ${timeoutMs}ms: ${args.join(' ')}`));
    }, timeoutMs);
    timer.unref();
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => err.push(c));
    child.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

interface MockT3ServerHandle {
  url: string;
  environmentId: string;
  label: string;
  clientSessions: Array<Record<string, unknown>>;
  revokedSessionIds: string[];
  close(): Promise<void>;
}

async function startMockT3Server(opts: {
  environmentId: string;
  label: string;
  clientSessions?: Array<Record<string, unknown>>;
}): Promise<MockT3ServerHandle> {
  const clientSessions: Array<Record<string, unknown>> = [
    {
      sessionId: `hub-sid-${opts.label}`,
      subject: 't3-hub',
      method: 'dpop',
      current: true,
      client: { label: 't3-hub', deviceType: 'bot' },
    },
    ...(opts.clientSessions ?? []),
  ];
  const revokedSessionIds: string[] = [];

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url ?? '/', 'http://127.0.0.1');
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    let jsonBody: Record<string, unknown> = {};
    if (bodyText.trim()) {
      try {
        jsonBody = JSON.parse(bodyText) as Record<string, unknown>;
      } catch {
        jsonBody = {};
      }
    }

    if (req.method === 'GET' && urlObj.pathname === '/.well-known/t3/environment') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          environmentId: opts.environmentId,
          label: opts.label,
          serverVersion: '0.1.15',
          orchestrationProtocolVersion: ORCHESTRATION_PROTOCOL_VERSION,
          capabilities: { peerLinks: true, linkClientPairing: true },
        }),
      );
      return;
    }

    if (req.method === 'POST' && urlObj.pathname === '/api/auth/clients/revoke') {
      const sid = String(jsonBody['sessionId'] ?? '');
      const idx = clientSessions.findIndex((s) => s['sessionId'] === sid);
      if (idx >= 0) {
        clientSessions.splice(idx, 1);
        revokedSessionIds.push(sid);
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ revoked: idx >= 0 }));
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  const wss = new WebSocketServer({ server, path: '/ws' });
  wss.on('connection', (ws) => {
    ws.on('message', (data) => {
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(data.toString('utf8')) as Record<string, unknown>;
      } catch {
        return;
      }
      const reqId = String(msg['id'] ?? '1');
      const tag = String(msg['tag'] ?? '');
      if (tag === 'server.getConfig') {
        ws.send(
          JSON.stringify({
            _tag: 'Exit',
            requestId: reqId,
            exit: {
              _tag: 'Success',
              value: {
                environment: {
                  environmentId: opts.environmentId,
                  label: opts.label,
                },
                serverVersion: '0.1.15',
              },
            },
          }),
        );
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
                  pairingLinks: [],
                  clientSessions: [...clientSessions],
                  connectDevices: [],
                },
              },
            ],
          }),
        );
        return;
      }
      if (tag === 'peerLinks.list') {
        ws.send(
          JSON.stringify({
            _tag: 'Exit',
            requestId: reqId,
            exit: { _tag: 'Success', value: { links: [] } },
          }),
        );
        return;
      }
      ws.send(
        JSON.stringify({
          _tag: 'Exit',
          requestId: reqId,
          exit: { _tag: 'Success', value: {} },
        }),
      );
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');

  return {
    url: `http://127.0.0.1:${addr.port}`,
    environmentId: opts.environmentId,
    label: opts.label,
    clientSessions,
    revokedSessionIds,
    async close() {
      for (const client of wss.clients) client.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

async function seedEnv(
  server: HubServer,
  opts: {
    id: string;
    environmentId: string;
    label: string;
    primaryUrl: string;
    trustTier: TrustTier;
    status?: 'active' | 'quarantined' | 'observe_only' | 'needs_reauth';
    online?: boolean;
    dpopAccessToken?: string;
    dpopWindowOffsetMs?: number;
  },
) {
  const kp = await generateDpopKeyPair();
  const now = Date.now();
  return server.db.insertEnvironment({
    id: opts.id,
    environmentId: opts.environmentId,
    label: opts.label,
    primaryUrl: opts.primaryUrl,
    transportClass: 'loopback-test',
    lifecycle: 'persistent',
    trustTier: opts.trustTier,
    meshEnabled: true,
    status: opts.status ?? 'active',
    alwaysOn: true,
    dpopThumbprint: kp.jkt,
    dpopSessionId: `hub-sid-${opts.label}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: opts.dpopAccessToken ?? `tok-${crypto.randomBytes(12).toString('hex')}`,
    dpopTokenExpiresAt: new Date(now + 45 * 60 * 1000).toISOString(),
    dpopWindowExpiresAt: new Date(now + (opts.dpopWindowOffsetMs ?? 20 * 86400 * 1000)).toISOString(),
    online: opts.online ?? true,
    lastSeenAt: new Date(now - 30_000).toISOString(),
    serverVersion: '0.1.15',
    orchestrationProto: ORCHESTRATION_PROTOCOL_VERSION,
  });
}

interface RawSseStream {
  status: number;
  headers: http.IncomingHttpHeaders;
  events: Array<{ id?: string; event?: string; data: string }>;
  waitForEvents(minCount: number, timeoutMs?: number): Promise<void>;
  close(): void;
}

function openUnixSseStream(
  socketPath: string,
  reqPath: string,
  headers: Record<string, string> = {},
): Promise<RawSseStream> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: reqPath,
        method: 'GET',
        headers: {
          Host: 't3-hub.local',
          Accept: 'text/event-stream',
          ...headers,
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const events: Array<{ id?: string; event?: string; data: string }> = [];
        const waiters: Array<{ min: number; resolve: () => void }> = [];

        let buf = '';
        let curId: string | undefined;
        let curEvent: string | undefined;
        let curData: string[] = [];

        const notify = () => {
          for (let i = waiters.length - 1; i >= 0; i--) {
            if (events.length >= waiters[i]!.min) {
              const w = waiters.splice(i, 1)[0]!;
              w.resolve();
            }
          }
        };

        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          buf += chunk;
          let idx = buf.indexOf('\n');
          while (idx !== -1) {
            const rawLine = buf.slice(0, idx);
            buf = buf.slice(idx + 1);
            const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
            if (line === '') {
              if (curData.length > 0) {
                events.push({ id: curId, event: curEvent, data: curData.join('\n') });
                notify();
              }
              curId = undefined;
              curEvent = undefined;
              curData = [];
            } else if (!line.startsWith(':')) {
              const colon = line.indexOf(':');
              const field = colon === -1 ? line : line.slice(0, colon);
              let val = colon === -1 ? '' : line.slice(colon + 1);
              if (val.startsWith(' ')) val = val.slice(1);
              if (field === 'id') curId = val;
              else if (field === 'event') curEvent = val;
              else if (field === 'data') curData.push(val);
            }
            idx = buf.indexOf('\n');
          }
        });

        resolve({
          status,
          headers: res.headers,
          events,
          waitForEvents(minCount: number, timeoutMs = 4000) {
            if (events.length >= minCount) return Promise.resolve();
            return new Promise<void>((resWait, rejWait) => {
              const t = setTimeout(() => {
                rejWait(
                  new Error(
                    `Timed out waiting for ${minCount} SSE events (received ${events.length})`,
                  ),
                );
              }, timeoutMs);
              t.unref();
              waiters.push({
                min: minCount,
                resolve: () => {
                  clearTimeout(t);
                  resWait();
                },
              });
            });
          },
          close() {
            res.destroy();
            req.destroy();
          },
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

describe('stage21: v0.3 Part 1 — Prometheus /metrics, Live Audit SSE + tail --follow, and Device Blast-Radius Cockpit', () => {
  it('1. /hub/api/v1/metrics enforces auth (401/403 unauth, 200 read token & admin.sock), emits valid Prometheus metrics, and leaks zero secrets', async () => {
    const tmpDir = makeTempDir('t3-hub-s21-metrics-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: true,
      serveUi: false,
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
    });
    const ownerIp = '100.64.21.10';
    const agentIp = '100.64.21.20';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-21',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'prom-scraper-21',
        nodeName: 'metrics-scraper.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: 'tagged-devices',
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    const secretDpopToken = 'super_secret_dpop_token_991122334455';

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath);
      assert.ok(adminSock);

      // Seed environments, extra route, mesh edge state, expiring override, and open pending revocation
      const envOnline = await seedEnv(server, {
        id: 'env-metrics-1',
        environmentId: 't3-env-metrics-1',
        label: 'core-prom',
        primaryUrl: 'https://core-prom.example.ts.net:7443',
        trustTier: 'core',
        status: 'active',
        online: true,
        dpopAccessToken: secretDpopToken,
        dpopWindowOffsetMs: 12 * 86400 * 1000,
      });
      const envOffline = await seedEnv(server, {
        id: 'env-metrics-2',
        environmentId: 't3-env-metrics-2',
        label: 'worker-prom',
        primaryUrl: 'https://worker-prom.example.ts.net:7443',
        trustTier: 'worker',
        status: 'quarantined',
        online: false,
      });
      server.db.insertEnvironmentEndpoint({
        envId: envOnline.id,
        url: 'https://core-prom-human.example.ts.net:7443',
        label: 'human-backup',
        transportClass: 'tailnet',
        purpose: 'human',
        priority: 50,
        approvalStatus: 'pending',
      });
      // Run one reconcile cycle first so reconcile_cycles_total >= 1
      await server.reconciler.reconcileNow({ actor: 'test-metrics', envId: envOffline.id });

      // Seed an explicit CONVERGED edge state, expiring override, and pending revocation after reconcile
      server.db.upsertMeshEdgeState({
        sourceEnvId: envOnline.id,
        targetEnvId: envOffline.id,
        desiredAccess: 'auto',
        observedAccess: 'auto',
        state: 'CONVERGED',
      });
      server.db.upsertMeshEdgePolicy({
        sourceEnvId: envOnline.id,
        targetEnvId: envOffline.id,
        accessOverride: 'full-access',
        overrideExpiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
        approvedBy: 'local-admin',
      });
      server.db.enqueuePendingAction({
        envId: envOffline.id,
        actionType: 'revoke_session',
        payload: { deviceId: 'a1b2' },
        createdBy: 'local-admin',
      });

      // Mint a read-only agent token via admin.sock
      const mintRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'prom-reader',
          bindingType: 'stable_id',
          bindingValue: 'prom-scraper-21',
          preset: 'readonly',
        },
      });
      assert.equal(mintRes.status, 201);
      const rawAgentToken = String(mintRes.json?.['token']);
      assert.ok(rawAgentToken.startsWith('t3h_'));

      // 1a. Unauthenticated with invalid Bearer -> 401
      const badBearer = await unixRequest(hubSock, {
        path: '/hub/api/v1/metrics',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: 'Bearer t3h_invalid_0000000000000000',
        },
      });
      assert.equal(badBearer.status, 401);

      // 1b. Tagged node without Bearer -> 403
      const unauthTagged = await unixRequest(hubSock, {
        path: '/hub/api/v1/metrics',
        headers: { 'x-forwarded-for': agentIp },
      });
      assert.equal(unauthTagged.status, 403);

      // 1c. No peer identity at all -> 403
      const noPeer = await unixRequest(hubSock, { path: '/hub/api/v1/metrics' });
      assert.equal(noPeer.status, 403);

      // 1d. Valid read-scope agent token -> 200 text/plain Prometheus exposition
      const tokenRes = await unixRequest(hubSock, {
        path: '/hub/api/v1/metrics',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${rawAgentToken}`,
        },
      });
      assert.equal(tokenRes.status, 200);
      assert.equal(
        tokenRes.headers['content-type'],
        'text/plain; version=0.0.4; charset=utf-8',
      );

      // 1e. admin.sock -> 200 text/plain Prometheus exposition
      const adminRes = await unixRequest(adminSock, { path: '/hub/api/v1/metrics' });
      assert.equal(adminRes.status, 200);
      assert.equal(
        adminRes.headers['content-type'],
        'text/plain; version=0.0.4; charset=utf-8',
      );

      const text = tokenRes.text;
      assert.match(text, /^# HELP t3_hub_up /m);
      assert.match(text, /^# TYPE t3_hub_up gauge$/m);
      assert.match(text, /^t3_hub_up 1$/m);
      assert.match(text, /^t3_hub_uptime_seconds \d+$/m);
      assert.match(
        text,
        /^t3_hub_environments_total\{status="active",trust_tier="core",transport_class="loopback-test"\} 1$/m,
      );
      assert.match(
        text,
        /^t3_hub_environments_total\{status="quarantined",trust_tier="worker",transport_class="loopback-test"\} 1$/m,
      );
      assert.match(text, /^t3_hub_environments_online 1$/m);
      assert.match(text, /^t3_hub_environments_offline 1$/m);
      assert.match(
        text,
        /^t3_hub_routes_total\{transport_class="tailnet",purpose="human",approval_status="pending",health="unknown"\} 1$/m,
      );
      assert.match(text, /^t3_hub_mesh_edges_total\{state="CONVERGED"\} 1$/m);
      assert.match(text, /^t3_hub_mesh_expiring_overrides 1$/m);
      assert.match(text, /^t3_hub_pending_revocations_open 1$/m);
      assert.match(text, /^t3_hub_reconcile_cycles_total 1$/m);
      assert.match(text, /^t3_hub_reconcile_last_duration_ms \d+$/m);
      assert.match(text, /^t3_hub_reconcile_drift_count \d+$/m);
      assert.match(text, /^t3_hub_env_dpop_expires_in_seconds\{env="core-prom"\} \d+$/m);
      assert.match(text, /^t3_hub_audit_events_total \d+$/m);

      // 1f. Zero secret / URL / owner email leakage!
      assert.equal(text.includes(secretDpopToken), false, 'DPoP token leaked in /metrics');
      assert.equal(text.includes(rawAgentToken), false, 'Agent token leaked in /metrics');
      assert.equal(text.includes('https://'), false, 'Raw URL leaked in /metrics');
      assert.equal(text.includes(config.ownerLogin), false, 'Owner email leaked in /metrics');

      // 1g. CLI parity: `t3-hub metrics` prints raw Prometheus text cleanly
      const cliRes = await runBin(BIN_T3_HUB, ['--socket', adminSock, 'metrics']);
      assert.equal(cliRes.code, 0, `CLI metrics failed: ${cliRes.stderr}`);
      assert.match(cliRes.stdout, /^t3_hub_up 1$/m);
      assert.match(cliRes.stdout, /^t3_hub_mesh_expiring_overrides 1$/m);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. /hub/api/v1/audit/stream replays sinceId, streams real-time events, enforces 16-client cap (429), and never blocks graceful shutdown', async () => {
    const tmpDir = makeTempDir('t3-hub-s21-sse-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: true,
      serveUi: false,
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
    });
    const ownerIp = '100.64.21.30';
    const agentIp = '100.64.21.31';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-sse-21',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-sse-21',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: 'tagged-devices',
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    const openStreams: RawSseStream[] = [];

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath);
      assert.ok(adminSock);

      // Auth check: bad bearer -> 401; tagged without bearer -> 403
      const badRes = await unixRequest(hubSock, {
        path: '/hub/api/v1/audit/stream',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: 'Bearer t3h_bad_token_1234',
        },
      });
      assert.equal(badRes.status, 401);

      const deniedRes = await unixRequest(hubSock, {
        path: '/hub/api/v1/audit/stream',
        headers: { 'x-forwarded-for': agentIp },
      });
      assert.equal(deniedRes.status, 403);

      // Seed 3 initial audit events before opening stream
      const e1 = server.audit.record({
        actor: 'local-admin',
        action: 'test.seed.1',
        target: 'alpha',
        outcome: 'ok',
        detail: { step: 1 },
      });
      const e2 = server.audit.record({
        actor: 'local-admin',
        action: 'test.seed.2',
        target: 'beta',
        outcome: 'ok',
        detail: { step: 2 },
      });
      const e3 = server.audit.record({
        actor: 'local-admin',
        action: 'test.seed.3',
        target: 'gamma',
        outcome: 'ok',
        detail: { step: 3 },
      });

      // Open stream with ?sinceId=e1.id -> MUST replay e2 and e3 in order, then stream live e4
      const stream1 = await openUnixSseStream(
        adminSock,
        `/hub/api/v1/audit/stream?sinceId=${e1.id}`,
      );
      openStreams.push(stream1);
      assert.equal(stream1.status, 200);
      assert.ok(String(stream1.headers['content-type']).includes('text/event-stream'));

      await stream1.waitForEvents(2);
      const replayA = JSON.parse(stream1.events[0]!.data) as { id: number; action: string };
      const replayB = JSON.parse(stream1.events[1]!.data) as { id: number; action: string };
      assert.equal(stream1.events[0]!.event, 'audit');
      assert.equal(stream1.events[0]!.id, String(e2.id));
      assert.equal(replayA.id, e2.id);
      assert.equal(replayA.action, 'test.seed.2');
      assert.equal(replayB.id, e3.id);
      assert.equal(replayB.action, 'test.seed.3');

      // Trigger a live mutation via API and verify real-time SSE emission (with secret scrubbing!)
      const mintRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'sse-watcher',
          bindingType: 'stable_id',
          bindingValue: 'agent-sse-21',
          preset: 'readonly',
        },
      });
      assert.equal(mintRes.status, 201);
      const mintedRaw = String(mintRes.json?.['token']);

      await stream1.waitForEvents(3);
      const liveEv = JSON.parse(stream1.events[2]!.data) as {
        id: number;
        action: string;
        detail_json: string;
      };
      assert.equal(liveEv.action, 'token.mint');
      assert.equal(stream1.events[2]!.data.includes(mintedRaw), false, 'Raw token must never leak in SSE');

      // Open 15 more SSE clients (total = 16, using read-scope agent token via hub.sock)
      for (let i = 0; i < 15; i++) {
        const s = await openUnixSseStream(hubSock, '/hub/api/v1/audit/stream', {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${mintedRaw}`,
        });
        assert.equal(s.status, 200, `Expected 200 for SSE client #${i + 2}`);
        openStreams.push(s);
      }

      // 17th concurrent client MUST receive 429 sse_client_limit_reached
      const capRes = await unixRequest(adminSock, { path: '/hub/api/v1/audit/stream' });
      assert.equal(capRes.status, 429);
      assert.equal(capRes.json?.['error'], 'sse_client_limit_reached');

      // Disconnect 1 client -> frees slot cleanly
      const popped = openStreams.pop()!;
      popped.close();
      await new Promise((r) => setTimeout(r, 80));

      const recovered = await openUnixSseStream(adminSock, '/hub/api/v1/audit/stream');
      openStreams.push(recovered);
      assert.equal(recovered.status, 200);

      // Graceful shutdown MUST NOT hang even with 16 active SSE connections open!
      const closeStart = Date.now();
      await server.close();
      const closeElapsed = Date.now() - closeStart;
      assert.ok(
        closeElapsed < 2000,
        `server.close() took ${closeElapsed}ms with active SSE clients (expected < 2000ms)`,
      );
    } finally {
      for (const s of openStreams) s.close();
      await server.close().catch(() => {});
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('3. t3-hub audit tail --follow CLI subprocess receives initial & live streamed events and exits cleanly on SIGINT', async () => {
    const tmpDir = makeTempDir('t3-hub-s21-cli-follow-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: true,
      serveUi: false,
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
    });
    const server = new HubServer({ config, whois: makeMockWhoIs({}) });

    let child: ReturnType<typeof spawn> | null = null;
    try {
      const adminSock = await server.listenAdminUnix(config.adminSocketPath);
      assert.ok(adminSock);

      server.audit.record({
        actor: 'local-admin',
        action: 'cli.follow.initial',
        target: 'init-1',
        outcome: 'ok',
        detail: { phase: 'before' },
      });

      child = spawn(
        process.execPath,
        [BIN_T3_HUB, '--socket', adminSock, 'audit', 'tail', '--limit', '10', '--follow'],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, NO_COLOR: '1' },
          stdio: ['ignore', 'pipe', 'pipe'],
        },
      );

      const receivedLines: string[] = [];
      let partial = '';
      const stderrChunks: string[] = [];
      let waitResolve: (() => void) | null = null;
      let waitPredicate: ((lines: string[]) => boolean) | null = null;

      child.stdout?.setEncoding('utf8');
      child.stdout?.on('data', (chunk: string) => {
        partial += chunk;
        let idx = partial.indexOf('\n');
        while (idx !== -1) {
          const line = partial.slice(0, idx).trim();
          partial = partial.slice(idx + 1);
          if (line) receivedLines.push(line);
          idx = partial.indexOf('\n');
        }
        if (waitPredicate && waitResolve && waitPredicate(receivedLines)) {
          const r = waitResolve;
          waitResolve = null;
          waitPredicate = null;
          r();
        }
      });
      child.stderr?.setEncoding('utf8');
      child.stderr?.on('data', (chunk: string) => stderrChunks.push(chunk));

      const waitUntil = (pred: (lines: string[]) => boolean, timeoutMs = 5000) => {
        if (pred(receivedLines)) return Promise.resolve();
        return new Promise<void>((resolve, reject) => {
          const t = setTimeout(() => {
            reject(
              new Error(
                `Timed out waiting for CLI audit tail output; got ${receivedLines.length} lines, stderr=${stderrChunks.join('')}`,
              ),
            );
          }, timeoutMs);
          t.unref();
          waitPredicate = pred;
          waitResolve = () => {
            clearTimeout(t);
            resolve();
          };
        });
      };

      // Wait for initial replayed line
      await waitUntil((lines) => lines.some((l) => l.includes('cli.follow.initial')));
      // Give the subprocess a brief tick to establish the SSE stream
      await new Promise((r) => setTimeout(r, 120));

      // Emit a live audit event after the CLI has attached to SSE
      server.audit.record({
        actor: 'local-admin',
        action: 'cli.follow.live_event',
        target: 'live-42',
        outcome: 'ok',
        detail: { phase: 'live' },
      });

      await waitUntil((lines) => lines.some((l) => l.includes('cli.follow.live_event')));

      const parsedLive = receivedLines
        .map((l) => JSON.parse(l) as { action: string; target: string })
        .find((e) => e.action === 'cli.follow.live_event');
      assert.equal(parsedLive?.target, 'live-42');

      // Send SIGINT and confirm clean exit code 0
      const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
        (resolve) => {
          child!.once('exit', (code, signal) => resolve({ code, signal }));
        },
      );
      child.kill('SIGINT');
      const exitResult = await exitPromise;
      assert.equal(
        exitResult.code,
        0,
        `Expected exit code 0 on SIGINT, got code=${exitResult.code} signal=${exitResult.signal} stderr=${stderrChunks.join('')}`,
      );
      child = null;
    } finally {
      if (child && !child.killed) {
        child.kill('SIGKILL');
      }
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. device.blast_radius aggregates multi-host access, ranks core first, marks protected + offline pending, and works across CLI, MCP, and strict-CSP /hub UI', async () => {
    const tmpDir = makeTempDir('t3-hub-s21-blast-');
    const config = makeTestConfig(tmpDir, {
      allowLoopbackForTests: true,
      serveUi: true,
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
    });
    const ownerIp = '100.64.21.40';
    const agentIp = '100.64.21.41';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-blast-21',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-blast-21',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: 'tagged-devices',
        capMap: {},
      },
    });

    const coreMock = await startMockT3Server({
      environmentId: 't3-core-blast',
      label: 'core-alpha',
      clientSessions: [
        {
          sessionId: 'sess-laptop-core',
          subject: 'owner',
          method: 'pairing',
          client: { label: 'laptop-a1b2', deviceType: 'desktop' },
          lastConnectedAt: '2026-12-26T19:00:00.000Z',
        },
      ],
    });
    const wsMock = await startMockT3Server({
      environmentId: 't3-ws-blast',
      label: 'ws-beta',
      clientSessions: [
        {
          sessionId: 'sess-laptop-ws',
          subject: 'client',
          method: 'pairing',
          client: { label: 'laptop-a1b2', deviceType: 'desktop' },
          lastConnectedAt: '2026-12-26T19:30:00.000Z',
        },
        {
          sessionId: 'sess-phone-ws',
          subject: 'client',
          method: 'pairing',
          client: { label: 'phone-c3d4', deviceType: 'mobile' },
          lastConnectedAt: '2026-12-26T18:00:00.000Z',
        },
      ],
    });
    const sandboxMock = await startMockT3Server({
      environmentId: 't3-sbx-blast',
      label: 'sandbox-delta',
      clientSessions: [
        {
          sessionId: 'sess-phone-sbx',
          subject: 'client',
          method: 'pairing',
          client: { label: 'phone-c3d4', deviceType: 'mobile' },
          lastConnectedAt: '2026-12-26T18:10:00.000Z',
        },
        {
          sessionId: 'sess-mcp-protected',
          subject: 'mcp-client',
          method: 'bearer-access-token',
          client: { label: 'mcp-bot', deviceType: 'bot' },
          lastConnectedAt: '2026-12-26T19:45:00.000Z',
        },
      ],
    });

    const server = new HubServer({ config, whois });

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath);
      assert.ok(adminSock);

      const envCore = await seedEnv(server, {
        id: 'env-core-1',
        environmentId: coreMock.environmentId,
        label: 'core-alpha',
        primaryUrl: coreMock.url,
        trustTier: 'core',
        online: true,
      });
      const envWs = await seedEnv(server, {
        id: 'env-ws-1',
        environmentId: wsMock.environmentId,
        label: 'ws-beta',
        primaryUrl: wsMock.url,
        trustTier: 'workstation',
        online: true,
      });
      const envOfflineWorker = await seedEnv(server, {
        id: 'env-worker-off',
        environmentId: 't3-worker-off',
        label: 'worker-gamma',
        primaryUrl: 'http://127.0.0.1:1', // unreachable port — MUST NOT be dialed since online=false!
        trustTier: 'worker',
        online: false,
      });
      const envSandbox = await seedEnv(server, {
        id: 'env-sbx-1',
        environmentId: sandboxMock.environmentId,
        label: 'sandbox-delta',
        primaryUrl: sandboxMock.url,
        trustTier: 'sandbox',
        online: true,
      });

      // Seed known human devices, cached offline session, protected sessions, and offline pending revocation
      server.db.upsertDevice({
        id: 'a1b2',
        label: 'laptop-a1b2',
        surface: 'desktop',
        defaultProfile: 'full',
      });
      server.db.upsertDevice({
        id: 'c3d4',
        label: 'phone-c3d4',
        surface: 'mobile',
        defaultProfile: 'operate',
      });
      server.db.upsertIssuedSession({
        envId: envOfflineWorker.id,
        sessionId: 'sess-laptop-worker-cached',
        kind: 'human',
        deviceId: 'a1b2',
      });
      server.db.addProtectedSession({
        envId: envCore.id,
        sessionId: 'sess-laptop-core',
        reason: 'Owner primary recovery laptop',
        createdBy: 'local-admin',
      });
      server.db.addProtectedSession({
        envId: envSandbox.id,
        sessionId: 'sess-mcp-protected',
        reason: 'Hermes MCP client',
        createdBy: 'local-admin',
      });
      server.db.enqueuePendingAction({
        envId: envOfflineWorker.id,
        actionType: 'revoke_session',
        payload: { deviceId: 'a1b2', trackedSessionIds: ['sess-laptop-worker-cached'] },
        createdBy: 'local-admin',
      });

      // 4a. GET /hub/api/v1/devices/blast-radius (unfiltered -> ranked core first, then hostCount desc)
      const allRes = await unixRequest(adminSock, { path: '/hub/api/v1/devices/blast-radius' });
      assert.equal(allRes.status, 200);
      const devices = allRes.json?.['devices'] as Array<Record<string, unknown>>;
      assert.ok(Array.isArray(devices) && devices.length >= 3);

      // Rank 1: laptop-a1b2 (core access, 3 hosts including offline worker, protected, pending=1)
      const first = devices[0]!;
      assert.equal(first['label'], 'laptop-a1b2');
      assert.equal(first['deviceId'], 'a1b2');
      assert.equal(first['highestAccessTier'], 'core');
      assert.equal(first['role'], 'owner');
      assert.equal(first['protected'], true);
      assert.equal(first['hostCount'], 3);
      assert.equal(first['onlineHostCount'], 2);
      assert.equal(first['offlineHostCount'], 1);
      assert.equal(first['offlinePendingCount'], 1);
      assert.ok(
        typeof first['lastSeenAt'] === 'string' && !Number.isNaN(Date.parse(first['lastSeenAt'])),
      );
      const firstEnvs = first['environments'] as Array<Record<string, unknown>>;
      const wsEnvEntry = firstEnvs.find((e) => e['envLabel'] === 'ws-beta');
      assert.equal(wsEnvEntry?.['lastSeenAt'], '2026-12-26T19:30:00.000Z');
      assert.deepEqual(first['sessionIds'], [
        'sess-laptop-core',
        'sess-laptop-worker-cached',
        'sess-laptop-ws',
      ]);

      // Rank 2: phone-c3d4 (workstation access, 2 hosts, not protected)
      const second = devices[1]!;
      assert.equal(second['label'], 'phone-c3d4');
      assert.equal(second['highestAccessTier'], 'workstation');
      assert.equal(second['hostCount'], 2);
      assert.equal(second['protected'], false);

      // Rank 3: mcp-bot (sandbox access, mcp-client, protected)
      const third = devices[2]!;
      assert.equal(third['label'], 'mcp-bot');
      assert.equal(third['highestAccessTier'], 'sandbox');
      assert.equal(third['role'], 'mcp-client');
      assert.equal(third['protected'], true);
      assert.deepEqual(third['sessionIds'], ['sess-mcp-protected']);

      // 4b. Filter by label, deviceId, and sessionId
      for (const q of ['laptop-a1b2', 'a1b2', 'sess-laptop-ws']) {
        const filtered = await unixRequest(adminSock, {
          path: `/hub/api/v1/devices/blast-radius?device=${encodeURIComponent(q)}`,
        });
        assert.equal(filtered.status, 200);
        assert.equal(filtered.json?.['totalDevices'], 1);
        assert.equal((filtered.json?.['device'] as Record<string, unknown>)['label'], 'laptop-a1b2');
      }

      // 4c. CLI parity: `t3-hub device blast-radius` (JSON + --human) + `device revoke` using returned sessionId
      const cliJson = await runBin(BIN_T3_HUB, ['--socket', adminSock, 'device', 'blast-radius']);
      assert.equal(cliJson.code, 0, cliJson.stderr);
      const cliParsed = JSON.parse(cliJson.stdout) as { devices: Array<{ label: string }> };
      assert.equal(cliParsed.devices[0]?.label, 'laptop-a1b2');

      const cliHuman = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'device',
        'blast-radius',
        'laptop-a1b2',
        '--human',
      ]);
      assert.equal(cliHuman.code, 0, cliHuman.stderr);
      assert.match(cliHuman.stdout, /laptop-a1b2/);
      assert.match(cliHuman.stdout, /tier=CORE/);
      assert.match(cliHuman.stdout, /\[PROTECTED\]/);
      assert.match(cliHuman.stdout, /\[pending:1\]/);

      // Revoke phone-c3d4's session seamlessly using a sessionId returned by blast-radius
      const revokeRes = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'device',
        'revoke',
        'sess-phone-ws',
        '--yes',
      ]);
      assert.equal(revokeRes.code, 0, revokeRes.stderr);
      assert.ok(wsMock.revokedSessionIds.includes('sess-phone-ws'));
      // Protected core session was NOT touched
      assert.equal(coreMock.revokedSessionIds.length, 0);

      // 4d. MCP schema auto-discovery & stdio tools/list + tools/call
      const schemaRes = await unixRequest(adminSock, { path: '/hub/api/v1/schema' });
      assert.equal(schemaRes.status, 200);
      const ops = schemaRes.json?.['operations'] as Array<{
        id: string;
        scope: string;
        mutating: boolean;
        mcp?: { name: string; annotations?: { readOnlyHint: boolean } };
      }>;
      const metricsOp = ops.find((o) => o.id === 'hub.metrics');
      const blastOp = ops.find((o) => o.id === 'device.blast_radius');
      assert.equal(metricsOp?.scope, 'read');
      assert.equal(metricsOp?.mutating, false);
      assert.equal(metricsOp?.mcp?.name, 'hub_metrics');
      assert.equal(metricsOp?.mcp?.annotations?.readOnlyHint, true);
      assert.equal(blastOp?.scope, 'read');
      assert.equal(blastOp?.mutating, false);
      assert.equal(blastOp?.mcp?.name, 'device_blast_radius');
      assert.equal(blastOp?.mcp?.annotations?.readOnlyHint, true);

      const mcpOut = new PassThrough();
      const mcpChunks: string[] = [];
      mcpOut.setEncoding('utf8');
      mcpOut.on('data', (c: string) => mcpChunks.push(c));
      const mcpServer = new HubMcpStdioServer({
        client: new HubApiClient({ kind: 'unix', socketPath: adminSock }),
        readOnly: true,
        stdout: mcpOut,
        stderr: new PassThrough(),
      });

      await mcpServer.handleMessage(
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      );
      await mcpServer.handleMessage(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'device_blast_radius', arguments: { device: 'laptop-a1b2' } },
        }),
      );
      await mcpServer.handleMessage(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'hub_metrics', arguments: {} },
        }),
      );

      const rpcResponses = mcpChunks
        .join('')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as { id: number; result?: Record<string, unknown> });

      const listedTools = (rpcResponses[0]?.result?.['tools'] as Array<{ name: string }>) ?? [];
      assert.ok(listedTools.some((t) => t.name === 'device_blast_radius'));
      assert.ok(listedTools.some((t) => t.name === 'hub_metrics'));

      assert.equal(rpcResponses[1]?.result?.['isError'], false);
      const mcpBlast = rpcResponses[1]?.result?.['structuredContent'] as {
        device?: { label?: string; highestAccessTier?: string };
      };
      assert.equal(mcpBlast?.device?.label, 'laptop-a1b2');
      assert.equal(mcpBlast?.device?.highestAccessTier, 'core');

      assert.equal(rpcResponses[2]?.result?.['isError'], false);
      const mcpMetrics = rpcResponses[2]?.result?.['structuredContent'] as { metrics?: string };
      assert.match(String(mcpMetrics?.metrics ?? ''), /^t3_hub_up 1$/m);

      // 4e. Web UI strict-CSP check, zero innerHTML, valid JS syntax, and Stage 21B UI hooks
      execFileSync(process.execPath, ['--check', path.join(REPO_ROOT, 'src', 'ui', 'app.js')], {
        stdio: 'pipe',
      });
      const htmlRes = await unixRequest(hubSock, {
        path: '/hub',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(htmlRes.status, 200);
      assert.ok(String(htmlRes.headers['content-security-policy']).includes("script-src 'self'"));
      assert.ok(String(htmlRes.headers['content-security-policy']).includes("connect-src 'self'"));
      assert.equal(/<script\b[^>]*>[^<\s]+/i.test(htmlRes.text), false);
      assert.equal(/<style\b/i.test(htmlRes.text), false);
      assert.equal(/\bon(?:click|change|submit|load)=/i.test(htmlRes.text), false);
      assert.match(htmlRes.text, /id="btn-audit-live"/);
      assert.match(htmlRes.text, /id="blast-radius-wrap"/);

      const jsRes = await unixRequest(hubSock, {
        path: '/hub/assets/app.js',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(jsRes.status, 200);
      assert.equal(jsRes.text.includes('innerHTML'), false, 'app.js must contain ZERO innerHTML');
      assert.match(jsRes.text, /new EventSource\(/);
      assert.match(jsRes.text, /\/hub\/api\/v1\/audit\/stream/);
      assert.match(jsRes.text, /\/hub\/api\/v1\/devices\/blast-radius/);
      assert.match(jsRes.text, /Revoke This Device Everywhere/);
      assert.match(jsRes.text, /stopAuditLive/);
    } finally {
      await server.close();
      await coreMock.close();
      await wsMock.close();
      await sandboxMock.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
