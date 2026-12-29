import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
import { HubServer } from '../src/server.ts';
import { generateDpopKeyPair, importDpopKeyPair } from '../src/t3/dpop.ts';
import type { HealthcheckFetchFn } from '../src/mesh/reconciler.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  resolveT3Bin,
  unixRequest,
} from './helpers.ts';

const T3_BIN = resolveT3Bin();
const LIVE_PROTECTED_PORT = 3773;

async function allocateEphemeralLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to allocate ephemeral port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else if (port === LIVE_PROTECTED_PORT) reject(new Error('Refusing live port 3773'));
        else resolve(port);
      });
    });
  });
}

async function runScratchT3Cli(
  args: string[],
  scratchDir: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(T3_BIN, args, {
      env: {
        ...process.env,
        T3CODE_HOME: scratchDir,
        T3CODE_TELEMETRY_ENABLED: 'false',
        DO_NOT_TRACK: '1',
        T3CODE_NO_BROWSER: '1',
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

interface ScratchT3Instance {
  name: string;
  port: number;
  url: string;
  baseDir: string;
  child: ChildProcess;
  stop: (signal?: NodeJS.Signals) => Promise<void>;
  restart: () => Promise<void>;
}

async function spawnScratchOnPort(
  name: string,
  baseDir: string,
  port: number,
  envName: string,
): Promise<{ child: ChildProcess; logs: string[] }> {
  assert.notEqual(port, LIVE_PROTECTED_PORT, 'SAFETY FENCE: must never touch port 3773');
  const userdataDir = path.join(baseDir, 'userdata');
  fs.mkdirSync(userdataDir, { recursive: true });

  // Pre-seed linkedEnvironmentsEnabled: false on first boot so A2 proves auto-enable via WS updateSettings!
  const settingsPath = path.join(userdataDir, 'settings.json');
  if (!fs.existsSync(settingsPath)) {
    fs.writeFileSync(
      settingsPath,
      JSON.stringify({ environmentName: envName, linkedEnvironmentsEnabled: false }, null, 2),
      'utf8',
    );
  }

  const logs: string[] = [];
  const child = spawn(
    T3_BIN,
    ['serve', '--host', '127.0.0.1', '--port', String(port), '--base-dir', baseDir, '--no-browser'],
    {
      env: {
        ...process.env,
        T3CODE_HOME: baseDir,
        T3CODE_HOST: '127.0.0.1',
        T3CODE_PORT: String(port),
        T3CODE_TELEMETRY_ENABLED: 'false',
        DO_NOT_TRACK: '1',
        T3CODE_NO_BROWSER: '1',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  child.stdout.on('data', (d: Buffer) => logs.push(d.toString('utf8')));
  child.stderr.on('data', (d: Buffer) => logs.push(d.toString('utf8')));

  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 25_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Scratch t3 (${name}) exited early (${child.exitCode}): ${logs.join('')}`);
    }
    try {
      const res = await fetch(`${url}/.well-known/t3/environment`, {
        signal: AbortSignal.timeout(1500),
      });
      if (res.status === 200) {
        const body = (await res.json()) as { environmentId?: string };
        if (body.environmentId) {
          ready = true;
          break;
        }
      }
    } catch {
      // retry until ready
    }
    await new Promise((r) => setTimeout(r, 200));
  }

  if (!ready) {
    try {
      child.kill('SIGKILL');
    } catch {
      // ignore
    }
    throw new Error(`Timed out waiting for scratch t3 (${name}) on ${url}`);
  }

  return { child, logs };
}

async function startScratchT3(name: string, baseDir: string): Promise<ScratchT3Instance> {
  const port = await allocateEphemeralLoopbackPort();
  const initial = await spawnScratchOnPort(name, baseDir, port, name);
  const inst: ScratchT3Instance = {
    name,
    port,
    url: `http://127.0.0.1:${port}`,
    baseDir,
    child: initial.child,
    stop: async (signal: NodeJS.Signals = 'SIGTERM') => {
      if (inst.child.exitCode !== null || inst.child.killed) return;
      inst.child.kill(signal);
      const deadline = Date.now() + 5000;
      while (inst.child.exitCode === null && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 100));
      }
      if (inst.child.exitCode === null) {
        inst.child.kill('SIGKILL');
        await new Promise((r) => setTimeout(r, 200));
      }
    },
    restart: async () => {
      await inst.stop('SIGTERM');
      const next = await spawnScratchOnPort(name, baseDir, port, name);
      inst.child = next.child;
    },
  };
  return inst;
}

async function mintScratchPairingCode(baseDir: string, label: string): Promise<string> {
  const cli = await runScratchT3Cli(
    ['auth', 'pairing', 'create', '--base-dir', baseDir, '--label', label, '--json'],
    baseDir,
  );
  assert.equal(cli.code, 0, `pairing create failed: ${cli.stderr || cli.stdout}`);
  const parsed = JSON.parse(cli.stdout.trim()) as { credential: string };
  return parsed.credential;
}

async function getHostLiveState(hub: HubServer, envId: string) {
  const env = hub.db.getEnvironmentById(envId);
  assert.ok(env, `Missing env ${envId}`);
  const secrets = hub.db.getEnvironmentSecrets(env);
  const keyPair = await importDpopKeyPair(secrets.privateJwk);
  const rpc = await hub.t3Client.openRpcSession(env.primary_url, {
    keyPair,
    accessToken: secrets.accessToken,
  });
  try {
    const [settings, peerLinks, authSnap] = await Promise.all([
      rpc.getSettings(),
      rpc.listPeerLinks(),
      rpc.getAuthAccessSnapshot(),
    ]);
    return { settings, peerLinks: peerLinks.links, authSnap };
  } finally {
    rpc.close();
  }
}

describe('E2E (3-host real scratch t3 v0.1.15): A2, A3, A4, A6, P0 #1 Onboarding, D2/D4/D5 Worker API, and /hub UI CSP', () => {
  it('proves all Milestone 2 acceptance gates end-to-end against 3 real isolated scratch t3 instances with zero leftover processes', async () => {
    const tmpRoot = makeTempDir('t3-hub-test-m2-');
    const coreDir = path.join(tmpRoot, 'scratch-core');
    const wsDir = path.join(tmpRoot, 'scratch-workstation');
    const worker1Dir = path.join(tmpRoot, 'scratch-worker-1');
    const worker2Dir = path.join(tmpRoot, 'scratch-worker-2');
    const hubDir = path.join(tmpRoot, 'hub');
    fs.mkdirSync(hubDir, { recursive: true });

    const instances: ScratchT3Instance[] = [];
    let hub: HubServer | null = null;

    const emergencyKillAll = () => {
      for (const inst of instances) {
        if (inst.child.exitCode === null) {
          try {
            inst.child.kill('SIGKILL');
          } catch {
            // ignore
          }
        }
      }
    };
    process.once('SIGINT', emergencyKillAll);
    process.once('SIGTERM', emergencyKillAll);

    try {
      // Spawn 3 real scratch t3 v0.1.15 hosts concurrently (all starting with linkedEnvironmentsEnabled: false)
      const [coreInst, wsInst, worker1Inst] = await Promise.all([
        startScratchT3('scratch-core', coreDir),
        startScratchT3('scratch-ws', wsDir),
        startScratchT3('scratch-worker-1', worker1Dir),
      ]);
      instances.push(coreInst, wsInst, worker1Inst);

      const healthPings: Array<{ url: string; body: string }> = [];
      const mockPingFetch: HealthcheckFetchFn = async (url, init) => {
        healthPings.push({ url, body: init.body });
        return { ok: true, status: 200 };
      };

      const ownerIp = '100.64.10.1';
      const rogueIp = '100.64.10.2';
      const worker1Ip = '100.64.10.51';
      const worker2Ip = '100.64.10.52';

      const workerUrlMap = new Map<string, string>([
        ['worker-1.example.ts.net', worker1Inst.url],
      ]);

      const config = makeTestConfig(hubDir, {
        allowLoopbackForTests: true,
        allowedT3Versions: ['0.1.15', '0.1.16', '0.1.17'],
        healthchecksLivenessUrl: 'http://127.0.0.1:9999/hc/liveness',
        healthchecksDriftUrl: 'http://127.0.0.1:9999/hc/drift',
        livenessPingIntervalMs: 0,
      });

      const whois = makeMockWhoIs({
        [ownerIp]: {
          peerIp: ownerIp,
          nodeStableId: 'owner-stable-e2e',
          nodeName: 'owner-laptop.example.ts.net',
          nodeTags: [],
          userLogin: config.ownerLogin,
          capMap: { [config.adminCapability!]: [{}] },
        },
        [rogueIp]: {
          peerIp: rogueIp,
          nodeStableId: 'rogue-stable-e2e',
          nodeName: 'rogue-box.example.ts.net',
          nodeTags: ['tag:server'], // NOT tag:t3-worker!
          userLogin: null,
          capMap: {},
        },
        [worker1Ip]: {
          peerIp: worker1Ip,
          nodeStableId: 'worker-1-stable-id',
          nodeName: 'worker-1.example.ts.net',
          nodeTags: ['tag:t3-worker'],
          userLogin: null,
          capMap: {},
        },
        [worker2Ip]: {
          peerIp: worker2Ip,
          nodeStableId: 'worker-2-stable-id',
          nodeName: 'worker-2.example.ts.net',
          nodeTags: ['tag:t3-worker'],
          userLogin: null,
          capMap: {},
        },
      });

      hub = new HubServer({
        config,
        whois,
        pingFetchFn: mockPingFetch,
        workerUrlResolver: (nodeName) => {
          const mapped = workerUrlMap.get(nodeName);
          if (!mapped) throw new Error(`Unexpected worker nodeName: ${nodeName}`);
          return mapped;
        },
      });
      const sock = await hub.listenUnix(config.socketPath);

      // ---- UI + CSP Check ----
      for (const [uiPath, expectedCt] of [
        ['/hub', 'text/html'],
        ['/hub/assets/app.js', 'javascript'],
        ['/hub/assets/app.css', 'text/css'],
      ] as const) {
        const res = await unixRequest(sock, {
          path: uiPath,
          headers: { 'x-forwarded-for': ownerIp },
        });
        assert.equal(res.status, 200, `Expected 200 for ${uiPath}`);
        assert.ok(String(res.headers['content-type']).includes(expectedCt));
        const csp = String(res.headers['content-security-policy'] ?? '');
        assert.ok(csp.includes("script-src 'self'"));
        assert.ok(csp.includes("frame-ancestors 'none'"));
        if (uiPath === '/hub') {
          assert.equal(/<script\b[^>]*>[^<\s]+/i.test(res.text), false, 'Zero inline scripts allowed');
        }
      }

      // ---- Authenticate Owner Passkey (Real WebAuthn) ----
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
        body: { bootstrapToken: config.bootstrapToken, label: 'E2E Owner Key' },
      });
      assert.equal(regOpt.status, 200);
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
      assert.equal(regVerify.status, 200);
      const cookie = extractCookiePair(regVerify.headers['set-cookie']);
      const authed = {
        ...csrfHeaders,
        'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
        cookie,
      };

      // ---- Enroll Host 1 (core) and Host 2 (workstation, alwaysOn=false laptop) via Lane 1 ----
      const [corePairCode, wsPairCode, worker1PairCode] = await Promise.all([
        mintScratchPairingCode(coreDir, 't3-hub-core'),
        mintScratchPairingCode(wsDir, 't3-hub-ws'),
        mintScratchPairingCode(worker1Dir, 't3-hub-worker1'),
      ]);

      const enrollCore = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        headers: authed,
        body: { url: coreInst.url, pairingCode: corePairCode, label: 'core-host', alwaysOn: true },
      });
      assert.equal(enrollCore.status, 201, enrollCore.text);
      const coreId = String((enrollCore.json?.['environment'] as Record<string, unknown>)['id']);
      const coreT3Id = String(
        (enrollCore.json?.['environment'] as Record<string, unknown>)['environmentId'],
      );

      const enrollWs = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        headers: authed,
        body: { url: wsInst.url, pairingCode: wsPairCode, label: 'ws-laptop', alwaysOn: false },
      });
      assert.equal(enrollWs.status, 201, enrollWs.text);
      const wsId = String((enrollWs.json?.['environment'] as Record<string, unknown>)['id']);
      const wsT3Id = String(
        (enrollWs.json?.['environment'] as Record<string, unknown>)['environmentId'],
      );

      // Approve core (tier=core) and workstation (tier=workstation)
      assert.equal(
        (
          await unixRequest(sock, {
            method: 'PATCH',
            path: `/hub/api/v1/environments/${coreId}`,
            headers: authed,
            body: { status: 'active', trustTier: 'core', meshEnabled: true, alwaysOn: true },
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await unixRequest(sock, {
            method: 'PATCH',
            path: `/hub/api/v1/environments/${wsId}`,
            headers: authed,
            body: { status: 'active', trustTier: 'workstation', meshEnabled: true, alwaysOn: false },
          })
        ).status,
        200,
      );

      // ---- D2: Lane 2 Worker Join Token + WhoIs SSRF / Tag Enforcement ----
      const tokRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        headers: authed,
        body: {
          trustTier: 'worker',
          lifecycle: 'ephemeral',
          inboundFromCore: 'full-access',
          inboundFromWs: 'auto',
          outboundAccess: 'none',
          ttlMinutes: 60,
          reapAfterMinutes: 15,
        },
      });
      assert.equal(tokRes.status, 201, tokRes.text);
      const worker1JoinToken = String(tokRes.json?.['token']);

      // Non-tag:t3-worker node MUST be rejected with 403
      const rogueJoin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': rogueIp },
        body: { joinToken: worker1JoinToken, pairingCode: worker1PairCode },
      });
      assert.equal(rogueJoin.status, 403, 'Non-tag:t3-worker node must get 403');

      // Valid tag:t3-worker joins while passing a spoofed attacker URL -> ignored, WhoIs Node.Name used!
      const joinWorker1 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker1Ip },
        body: {
          joinToken: worker1JoinToken,
          pairingCode: worker1PairCode,
          label: 'worker-1',
          url: 'https://attacker-spoofed.invalid:7443',
        },
      });
      assert.equal(joinWorker1.status, 201, `Worker join failed: ${joinWorker1.text}`);
      assert.equal(joinWorker1.json?.['derivedUrl'], 'https://worker-1.example.ts.net:7443');
      const worker1Id = String((joinWorker1.json?.['environment'] as Record<string, unknown>)['id']);
      const worker1LeaveToken = String(joinWorker1.json?.['leaveToken'] ?? '');
      assert.ok(worker1LeaveToken.startsWith('t3wl_'));
      const worker1T3Id = String(
        (joinWorker1.json?.['environment'] as Record<string, unknown>)['environmentId'],
      );

      // ---- A2: Full 3-Host N x N Convergence (with linkedEnvironmentsEnabled initially false!) ----
      const recA2 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: authed,
        body: {},
      });
      assert.equal(recA2.status, 200, recA2.text);

      // Verify mesh matrix & live T3 state on all 3 real hosts!
      const [coreLive, wsLive, worker1Live] = await Promise.all([
        getHostLiveState(hub, coreId),
        getHostLiveState(hub, wsId),
        getHostLiveState(hub, worker1Id),
      ]);

      // All 3 hosts have linkedEnvironmentsEnabled active (true on v0.1.15/v0.1.16, always-on/undefined on v0.1.17+)
      assert.notEqual(coreLive.settings['linkedEnvironmentsEnabled'], false);
      assert.notEqual(wsLive.settings['linkedEnvironmentsEnabled'], false);
      assert.notEqual(worker1Live.settings['linkedEnvironmentsEnabled'], false);

      // core -> workstation = full-access, core -> worker1 = full-access
      assert.equal(
        coreLive.peerLinks.find((l) => l.environmentId === wsT3Id)?.access,
        'full-access',
      );
      assert.equal(
        coreLive.peerLinks.find((l) => l.environmentId === worker1T3Id)?.access,
        'full-access',
      );

      // workstation -> core = approval-required, workstation -> worker1 = auto
      assert.equal(
        wsLive.peerLinks.find((l) => l.environmentId === coreT3Id)?.access,
        'approval-required',
      );
      assert.equal(
        wsLive.peerLinks.find((l) => l.environmentId === worker1T3Id)?.access,
        'auto',
      );

      // worker -> * = none (ZERO outbound links on worker1!)
      assert.equal(worker1Live.peerLinks.length, 0, 'Worker must have zero outbound peer links');

      // Check hub /mesh API reports all 4 active directed edges CONVERGED and exact targetSessionIds
      const meshRes = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(meshRes.status, 200);
      const edges = meshRes.json?.['edges'] as Array<Record<string, unknown>>;
      const activeEdges = edges.filter((e) => e['desiredAccess'] !== 'none');
      assert.equal(activeEdges.length, 4);
      for (const edge of activeEdges) {
        assert.equal(edge['state'], 'CONVERGED');
        assert.ok(edge['targetSessionId'], 'Every converged edge must record targetSessionId');
      }

      // ---- A3: Force Re-link -> Zero Orphans (exactly 1 mcp-client session per incoming edge) ----
      const forceRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: authed,
        body: { forceRelink: true },
      });
      assert.equal(forceRes.status, 200, forceRes.text);
      const forceResult = forceRes.json?.['result'] as Record<string, unknown>;
      assert.equal(forceResult['relinkedEdges'], 4);
      assert.equal(forceResult['revokedOrphans'], 4);

      const [coreAfterA3, wsAfterA3, worker1AfterA3] = await Promise.all([
        getHostLiveState(hub, coreId),
        getHostLiveState(hub, wsId),
        getHostLiveState(hub, worker1Id),
      ]);

      const countMcp = (snap: { clientSessions: Array<Record<string, unknown>> }) =>
        snap.clientSessions.filter((s) => s['subject'] === 'mcp-client').length;

      // core has 1 incoming edge (ws -> core) => exactly 1 mcp-client session (0 orphans!)
      assert.equal(countMcp(coreAfterA3.authSnap), 1, 'Core must have exactly 1 mcp-client session (0 orphans)');
      // workstation has 1 incoming edge (core -> ws) => exactly 1 mcp-client session (0 orphans!)
      assert.equal(countMcp(wsAfterA3.authSnap), 1, 'Workstation must have exactly 1 mcp-client session (0 orphans)');
      // worker1 has 2 incoming edges (core -> worker1, ws -> worker1) => exactly 2 mcp-client sessions (0 orphans!)
      assert.equal(countMcp(worker1AfterA3.authSnap), 2, 'Worker1 must have exactly 2 mcp-client sessions (0 orphans)');

      // ---- A4: Sleeping Laptop (always_on=0) -> WAITING_HOST with 0 /fail drift pings -> Wake & Converge ----
      healthPings.length = 0;
      await wsInst.stop('SIGTERM');

      const recWhileSleeping = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: authed,
        body: {},
      });
      assert.equal(recWhileSleeping.status, 200);
      const sleepResult = recWhileSleeping.json?.['result'] as Record<string, unknown>;
      assert.equal(sleepResult['livenessPingSent'], true, 'Liveness ping must fire inside reconciler loop');
      assert.equal(sleepResult['driftPingKind'], 'ok', 'Sleeping laptop must NOT trigger /fail drift ping');
      assert.equal(
        healthPings.some((p) => p.url.endsWith('/fail')),
        false,
        'Zero /fail drift pings allowed for sleeping always_on=0 laptop',
      );
      // Verify liveness ping body contains no URLs or credentials
      const livenessPing = healthPings.find((p) => p.url.includes('/liveness'));
      assert.ok(livenessPing);
      assert.equal(livenessPing.body.includes('http://'), false);
      assert.ok(livenessPing.body.includes('waiting_host'));

      const meshWhileSleeping = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp },
      });
      const wsEdgesSleeping = (meshWhileSleeping.json?.['edges'] as Array<Record<string, unknown>>).filter(
        (e) =>
          (e['sourceEnvId'] === wsId || e['targetEnvId'] === wsId) &&
          e['desiredAccess'] !== 'none',
      );
      assert.ok(wsEdgesSleeping.length >= 2);
      for (const e of wsEdgesSleeping) {
        assert.equal(e['state'], 'WAITING_HOST');
      }

      // Restart workstation and verify clean re-convergence
      await wsInst.restart();
      const recAfterWake = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: authed,
        body: {},
      });
      assert.equal(recAfterWake.status, 200);
      const meshAfterWake = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp },
      });
      for (const e of (meshAfterWake.json?.['edges'] as Array<Record<string, unknown>>).filter(
        (edge) => edge['desiredAccess'] !== 'none',
      )) {
        assert.equal(e['state'], 'CONVERGED');
      }

      // ---- P0 #1 Onboarding + SVG QR + Coverage Matrix + 2-Min Auto-Revoke ----
      const mintDev = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        headers: authed,
        body: {
          deviceName: 'TestMac',
          deviceClass: 'desktop',
          scopeProfile: 'operate',
          environmentIds: [coreId],
        },
      });
      assert.equal(mintDev.status, 200, mintDev.text);
      const mintedDevice = mintDev.json?.['device'] as { id: string; label: string };
      assert.match(mintedDevice.label, /^TestMac-[0-9a-f]{4}$/);
      const mintedLinks = mintDev.json?.['links'] as Array<Record<string, string>>;
      assert.equal(mintedLinks.length, 1);
      const coreLink = mintedLinks[0]!;
      assert.ok(coreLink['desktopDeepLink']!.startsWith('t3code://pair?pairingUrl='));
      assert.ok(coreLink['mobileNitroDeepLink']!.startsWith('t3code://connections/new?pairingUrl='));
      assert.ok(coreLink['browserPairUrl']!.includes('/pair#token='));
      assert.ok(coreLink['qrSvg']!.includes('<svg'));
      assert.ok(coreLink['qrDataUrl']!.startsWith('data:image/svg+xml;base64,'));

      // Redeem minted pairing code on core to simulate real human pairing
      const testMacCredential = decodeURIComponent(coreLink['browserPairUrl']!.split('#token=')[1]!);
      const testMacKp = await generateDpopKeyPair();
      const testMacCoreSession = await hub.t3Client.exchangeBootstrap(coreInst.url, {
        pairingCode: testMacCredential,
        keyPair: testMacKp,
        clientLabel: mintedDevice.label,
      });
      assert.ok(testMacCoreSession.sessionId);

      // Verify Devices x Hosts Coverage Matrix shows TestMac paired on core, missing on workstation & worker1
      const devicesRes = await unixRequest(sock, {
        path: '/hub/api/v1/devices',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(devicesRes.status, 200);
      const covRows = devicesRes.json?.['coverageMatrix'] as Array<Record<string, unknown>>;
      const testMacRow = covRows.find((r) => r['deviceId'] === mintedDevice.id);
      assert.ok(testMacRow, 'Coverage matrix must contain TestMac');
      assert.equal(testMacRow['pairedCount'], 1);
      const missingIds = testMacRow['missingEnvIds'] as string[];
      assert.ok(missingIds.includes(wsId), 'Coverage matrix must mark workstation as missing');
      assert.ok(missingIds.includes(worker1Id), 'Coverage matrix must mark worker1 as missing');

      // Test server-side auto-revoke of unredeemed pairing link (short test TTL = 300ms)
      const mintAutoRevoke = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        headers: authed,
        body: {
          deviceName: 'TempPhone',
          deviceClass: 'mobile',
          scopeProfile: 'read-only',
          environmentIds: [coreId],
          autoRevokeMs: 300,
        },
      });
      assert.equal(mintAutoRevoke.status, 200);
      const unredeemedLinkId = (
        mintAutoRevoke.json?.['links'] as Array<Record<string, string>>
      )[0]!['pairingLinkId']!;

      // Wait for auto-revoke timer to fire and verify link is gone on core
      await new Promise((r) => setTimeout(r, 700));
      const coreSnapAfterAutoRevoke = await getHostLiveState(hub, coreId);
      assert.equal(
        coreSnapAfterAutoRevoke.authSnap.pairingLinks.some((p) => p['id'] === unredeemedLinkId),
        false,
        'Unredeemed pairing link must be auto-revoked on core',
      );

      // ---- A6: Panic Revoke + Safe Lockdown (Hermes Protected Session Survives!) + Offline Queue + Lost Host ----
      // 1. Create a simulated Hermes protected session on core and protect it
      const hermesCode = await mintScratchPairingCode(coreDir, 'hermes-mcp-client');
      const hermesKp = await generateDpopKeyPair();
      const hermesSession = await hub.t3Client.exchangeBootstrap(coreInst.url, {
        pairingCode: hermesCode,
        keyPair: hermesKp,
        clientLabel: 'hermes-mcp-client',
      });
      assert.ok(hermesSession.sessionId);

      const protectRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/protected-sessions',
        headers: authed,
        body: {
          envId: coreId,
          sessionId: hermesSession.sessionId,
          reason: 'Hermes Agent MCP client',
        },
      });
      assert.equal(protectRes.status, 201);

      // 2. Pair TestMac onto workstation too, and create an extra unprotected human session on core
      const mintWsForTestMac = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        headers: authed,
        body: {
          deviceId: mintedDevice.id,
          deviceClass: 'desktop',
          scopeProfile: 'operate',
          environmentIds: [wsId],
        },
      });
      assert.equal(mintWsForTestMac.status, 200);
      const wsTestMacCred = decodeURIComponent(
        (mintWsForTestMac.json?.['links'] as Array<Record<string, string>>)[0]![
          'browserPairUrl'
        ]!.split('#token=')[1]!,
      );
      const testMacWsKp = await generateDpopKeyPair();
      const testMacWsSession = await hub.t3Client.exchangeBootstrap(wsInst.url, {
        pairingCode: wsTestMacCred,
        keyPair: testMacWsKp,
        clientLabel: mintedDevice.label,
      });
      assert.ok(testMacWsSession.sessionId);

      // Extra unprotected human session on core for Safe Lockdown to revoke
      const extraHumanCode = await mintScratchPairingCode(coreDir, 'unprotected-tablet');
      const extraHumanKp = await generateDpopKeyPair();
      const extraHumanSession = await hub.t3Client.exchangeBootstrap(coreInst.url, {
        pairingCode: extraHumanCode,
        keyPair: extraHumanKp,
        clientLabel: 'unprotected-tablet',
      });
      assert.ok(extraHumanSession.sessionId);

      // Take workstation OFFLINE and probe via reconciler so hub sees workstation offline
      await wsInst.stop('SIGTERM');
      await hub.reconciler.reconcileNow({ actor: 'test-offline-probe' });

      // 3. Panic Revoke TestMac -> revokes on online core immediately, queues for offline workstation!
      const panicRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${mintedDevice.id}/revoke`,
        headers: authed,
        body: {},
      });
      assert.equal(panicRes.status, 200, panicRes.text);
      assert.ok(
        (panicRes.json?.['revokedOnline'] as Array<Record<string, string>>).some(
          (r) => r['envId'] === coreId && r['sessionId'] === testMacCoreSession.sessionId,
        ),
        'Panic revoke must immediately revoke TestMac session on online core',
      );
      assert.ok(
        (panicRes.json?.['queuedOfflineHosts'] as string[]).includes(wsId),
        'Panic revoke must queue offline workstation in pending_revocations',
      );

      // 4. Safe Lockdown -> revokes extraHumanSession on core, PRESERVES Hermes protected session & hub's own session!
      const lockdownRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        headers: authed,
        body: { dryRun: false, includePeerLinks: false },
      });
      assert.equal(lockdownRes.status, 200, lockdownRes.text);

      const coreAfterLockdown = await getHostLiveState(hub, coreId);
      const coreLiveSids = new Set(
        coreAfterLockdown.authSnap.clientSessions.map((s) => String(s['sessionId'])),
      );
      assert.equal(
        coreLiveSids.has(extraHumanSession.sessionId),
        false,
        'Unprotected human session must be revoked by Safe Lockdown',
      );
      assert.equal(
        coreLiveSids.has(testMacCoreSession.sessionId),
        false,
        'TestMac session must remain revoked on core',
      );
      assert.equal(
        coreLiveSids.has(hermesSession.sessionId),
        true,
        'Protected Hermes session MUST survive Safe Lockdown!',
      );
      const coreEnvRow = hub.db.getEnvironmentById(coreId)!;
      assert.equal(
        coreLiveSids.has(coreEnvRow.dpop_session_id!),
        true,
        'Hub DPoP session MUST survive Safe Lockdown!',
      );

      // 5. Bring offline workstation back online -> reconciler Priority 1 drains pending_revocations BEFORE mesh work!
      const pendingBeforeWake = hub.db.listPendingActions(true, wsId);
      assert.ok(pendingBeforeWake.length >= 1, 'Expected queued pending_revocations for offline workstation');

      await wsInst.restart();
      const recDrain = await hub.reconciler.reconcileNow({ actor: 'test-drain-wake' });
      assert.ok(recDrain.drainedPendingActions >= 1, 'Expected pending_revocations to drain on wake');
      assert.equal(hub.db.listPendingActions(true, wsId).length, 0, 'All pending_revocations for workstation must be drained');

      const wsAfterDrain = await getHostLiveState(hub, wsId);
      const wsLiveSids = new Set(
        wsAfterDrain.authSnap.clientSessions.map((s) => String(s['sessionId'])),
      );
      assert.equal(
        wsLiveSids.has(testMacWsSession.sessionId),
        false,
        'Queued TestMac session on workstation must be revoked upon wake',
      );
      assert.equal(
        wsLiveSids.has(hub.db.getEnvironmentById(wsId)!.dpop_session_id!),
        true,
        'Hub session on workstation must survive pending drain',
      );

      // 6. Lost Host on workstation -> quarantines ws AND revokes outbound plk:1 peer session (ws -> core) on core!
      const wsToCoreEdgeBefore = hub.db.getMeshEdgeState(wsId, coreId);
      assert.ok(wsToCoreEdgeBefore?.target_session_id, 'Expected tracked ws -> core target_session_id');
      const wsOutboundPeerSid = wsToCoreEdgeBefore.target_session_id;

      const lostRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${wsId}/lost-host`,
        headers: authed,
        body: {},
      });
      assert.equal(lostRes.status, 200, lostRes.text);
      assert.equal(lostRes.json?.['quarantined'], true);

      const wsEnvAfterLost = hub.db.getEnvironmentById(wsId)!;
      assert.equal(wsEnvAfterLost.status, 'quarantined');
      assert.equal(wsEnvAfterLost.mesh_enabled, 0);

      const coreAfterLost = await getHostLiveState(hub, coreId);
      const coreSidsAfterLost = new Set(
        coreAfterLost.authSnap.clientSessions.map((s) => String(s['sessionId'])),
      );
      assert.equal(
        coreSidsAfterLost.has(wsOutboundPeerSid),
        false,
        'Lost Host MUST revoke outbound plk:1 peer session on core',
      );
      assert.equal(
        coreSidsAfterLost.has(hermesSession.sessionId),
        true,
        'Protected Hermes session MUST survive Lost Host',
      );
      assert.equal(
        coreAfterLost.peerLinks.some((l) => l.environmentId === wsT3Id),
        false,
        'core -> lost workstation link must be unlinked',
      );

      // ---- D4: Graceful Lane 2 Worker Leave (WhoIs StableID verified) ----
      // Wrong StableID -> 403
      const badLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': rogueIp },
      });
      assert.equal(badLeave.status, 403);

      // Matching worker1 StableID WITHOUT leaveToken -> 403
      const noTokenLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker1Ip },
      });
      assert.equal(noTokenLeave.status, 403);

      // Matching worker1 StableID + cryptographic leaveToken -> 200, unlinks core -> worker1, removes worker1
      const goodLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker1Ip },
        body: { leaveToken: worker1LeaveToken },
      });
      assert.equal(goodLeave.status, 200, goodLeave.text);
      assert.equal(goodLeave.json?.['left'], true);
      assert.equal(hub.db.getEnvironmentById(worker1Id), null);

      const coreAfterLeave = await getHostLiveState(hub, coreId);
      assert.equal(
        coreAfterLeave.peerLinks.some((l) => l.environmentId === worker1T3Id),
        false,
        'core -> worker1 must be cleanly unlinked on worker leave',
      );

      // ---- D5: Ephemeral Worker Crash Auto-Reap (SIGKILL without /leave -> 0 orphans!) ----
      const worker2Inst = await startScratchT3('scratch-worker-2', worker2Dir);
      instances.push(worker2Inst);
      workerUrlMap.set('worker-2.example.ts.net', worker2Inst.url);

      const tok2Res = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        headers: authed,
        body: {
          trustTier: 'worker',
          lifecycle: 'ephemeral',
          inboundFromCore: 'full-access',
          outboundAccess: 'none',
          reapAfterMinutes: 0, // immediate reap once offline for fast E2E proof
        },
      });
      assert.equal(tok2Res.status, 201);
      const worker2Token = String(tok2Res.json?.['token']);
      const worker2PairCode = await mintScratchPairingCode(worker2Dir, 't3-hub-worker2');

      const joinWorker2 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker2Ip },
        body: { joinToken: worker2Token, pairingCode: worker2PairCode, label: 'worker-2-ephemeral' },
      });
      assert.equal(joinWorker2.status, 201, joinWorker2.text);
      const worker2Id = String((joinWorker2.json?.['environment'] as Record<string, unknown>)['id']);
      const worker2T3Id = String(
        (joinWorker2.json?.['environment'] as Record<string, unknown>)['environmentId'],
      );

      // P1-4: worker join triggers async reconcile; wait for convergence before checking core -> worker2
      await hub.reconciler.reconcileNow({ envId: worker2Id, actor: 'test-wait-worker2' });

      // Verify core -> worker2 is linked
      const coreWithWorker2 = await getHostLiveState(hub, coreId);
      assert.equal(
        coreWithWorker2.peerLinks.some((l) => l.environmentId === worker2T3Id),
        true,
        'core -> worker2 should be linked after join',
      );

      // Hard-kill worker2 (SIGKILL — no /leave call!)
      await worker2Inst.stop('SIGKILL');

      // Reconciler detects dead ephemeral worker -> auto-reaps & unlinks core -> worker2!
      const reapCycle = await hub.reconciler.reconcileNow({ actor: 'test-auto-reap' });
      assert.ok(
        reapCycle.reapedWorkers.includes(worker2Id),
        `Expected worker2 (${worker2Id}) to be auto-reaped`,
      );
      assert.equal(hub.db.getEnvironmentById(worker2Id), null, 'Reaped worker must be removed from DB');

      const coreAfterReap = await getHostLiveState(hub, coreId);
      assert.equal(
        coreAfterReap.peerLinks.some((l) => l.environmentId === worker2T3Id),
        false,
        'core -> worker2 must be unlinked after crash auto-reap (0 orphans)',
      );
    } finally {
      process.off('SIGINT', emergencyKillAll);
      process.off('SIGTERM', emergencyKillAll);
      if (hub) await hub.close();
      await Promise.allSettled(instances.map((i) => i.stop('SIGTERM')));
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
