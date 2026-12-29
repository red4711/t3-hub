import assert from 'node:assert/strict';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HubServer } from '../src/server.ts';
import { importDpopKeyPair } from '../src/t3/dpop.ts';
import {
  VirtualPasskey,
  buildPortableTestPath,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  resolveT3Bin,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ENTRYPOINT_SH = path.join(REPO_ROOT, 'docker', 't3-worker', 'entrypoint.sh');
const T3_BIN = resolveT3Bin();
const PORTABLE_PATH = buildPortableTestPath(T3_BIN);
const LIVE_PROTECTED_PORT = 3773;

async function allocateEphemeralPort(): Promise<number> {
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

async function startScratchCoreHost(baseDir: string): Promise<{
  port: number;
  url: string;
  child: ChildProcess;
  stop: () => Promise<void>;
}> {
  const port = await allocateEphemeralPort();
  assert.notEqual(port, LIVE_PROTECTED_PORT, 'SAFETY FENCE: must never touch port 3773');

  const userdataDir = path.join(baseDir, 'userdata');
  fs.mkdirSync(userdataDir, { recursive: true });
  fs.writeFileSync(
    path.join(userdataDir, 'settings.json'),
    JSON.stringify({ environmentName: 'scratch-core-m3', linkedEnvironmentsEnabled: true }, null, 2),
    'utf8',
  );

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
  const deadline = Date.now() + 20_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Scratch core exited early (${child.exitCode}): ${logs.join('')}`);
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
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!ready) {
    try {
      child.kill('SIGKILL');
    } catch {
      // ignore
    }
    throw new Error(`Timed out waiting for scratch core on ${url}`);
  }

  return {
    port,
    url,
    child,
    stop: async () => {
      if (child.exitCode !== null || child.killed) return;
      child.kill('SIGTERM');
      const end = Date.now() + 5000;
      while (child.exitCode === null && Date.now() < end) {
        await new Promise((r) => setTimeout(r, 100));
      }
      if (child.exitCode === null) {
        child.kill('SIGKILL');
        await new Promise((r) => setTimeout(r, 200));
      }
    },
  };
}

async function getHostLiveState(hub: HubServer, envId: string) {
  const env = hub.db.getEnvironmentById(envId);
  assert.ok(env, `Missing environment ${envId}`);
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

describe('docker/t3-worker/entrypoint.sh real integration tests (Gates D1, D3, D4)', () => {
  it('proves D1 (cold boot + pre-seed + auto-join < 15s), D3 (zero leaked tokens/QR + pairing links revoked), and D4 (SIGTERM ephemeral leave + 0 orphans + exit 0)', async () => {
    const tmpRoot = makeTempDir('t3-worker-test-m3-');
    const coreDir = path.join(tmpRoot, 'scratch-core');
    const hubDir = path.join(tmpRoot, 'hub');
    const workerHome = path.join(tmpRoot, 'worker-home');
    const workerT3Home = path.join(tmpRoot, 'worker-t3');
    const workerTmp = path.join(tmpRoot, 'worker-tmp');
    fs.mkdirSync(hubDir, { recursive: true });
    fs.mkdirSync(workerHome, { recursive: true });
    fs.mkdirSync(workerTmp, { recursive: true });

    let coreHost: Awaited<ReturnType<typeof startScratchCoreHost>> | null = null;
    let hub: HubServer | null = null;
    let entrypointProc: ChildProcess | null = null;

    const emergencyKill = () => {
      if (entrypointProc && entrypointProc.exitCode === null && entrypointProc.pid) {
        try {
          process.kill(-entrypointProc.pid, 'SIGKILL');
        } catch {
          // ignore
        }
      }
      if (coreHost?.child && coreHost.child.exitCode === null) {
        try {
          coreHost.child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
    };
    process.once('SIGINT', emergencyKill);
    process.once('SIGTERM', emergencyKill);

    try {
      // 1. Start scratch core host & allocate ephemeral port for worker entrypoint.sh
      const [core, workerPort] = await Promise.all([
        startScratchCoreHost(coreDir),
        allocateEphemeralPort(),
      ]);
      coreHost = core;
      assert.notEqual(workerPort, LIVE_PROTECTED_PORT);
      assert.notEqual(workerPort, core.port);

      // 2. Start real t3-hub listening exclusively on 0600 Unix domain socket + mock WhoIs
      const ownerIp = '100.64.20.1';
      const workerIp = '100.64.20.99';
      const workerNodeName = 'ephemeral-worker.example.ts.net';

      const config = makeTestConfig(hubDir, {
        allowLoopbackForTests: true,
        allowedT3Versions: ['0.1.15', '0.1.16', '0.1.17'],
      });
      const whois = makeMockWhoIs({
        [ownerIp]: {
          peerIp: ownerIp,
          nodeStableId: 'owner-stable-m3',
          nodeName: 'owner-laptop.example.ts.net',
          nodeTags: [],
          userLogin: config.ownerLogin,
          capMap: { [config.adminCapability!]: [{}] },
        },
        [workerIp]: {
          peerIp: workerIp,
          nodeStableId: 'worker-ephemeral-stable-m3',
          nodeName: workerNodeName,
          nodeTags: ['tag:t3-worker'],
          userLogin: null,
          capMap: {},
        },
      });

      hub = new HubServer({
        config,
        whois,
        workerUrlResolver: (nodeName) => {
          assert.equal(nodeName, workerNodeName, 'Hub must derive URL strictly from WhoIs Node.Name');
          return `http://127.0.0.1:${workerPort}`;
        },
      });
      const sock = await hub.listenUnix(config.socketPath);

      // 3. Authenticate owner passkey & enroll scratch core host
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
        body: { bootstrapToken: config.bootstrapToken, label: 'M3 Owner Key' },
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

      const corePairCli = await runScratchT3Cli(
        ['auth', 'pairing', 'create', '--base-dir', coreDir, '--label', 't3-hub-core', '--json'],
        coreDir,
      );
      assert.equal(corePairCli.code, 0, corePairCli.stderr || corePairCli.stdout);
      const corePairCode = (JSON.parse(corePairCli.stdout.trim()) as { credential: string })
        .credential;

      const enrollCore = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        headers: authed,
        body: { url: core.url, pairingCode: corePairCode, label: 'core-m3', alwaysOn: true },
      });
      assert.equal(enrollCore.status, 201, enrollCore.text);
      const coreId = String((enrollCore.json?.['environment'] as Record<string, unknown>)['id']);

      const approveCore = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${coreId}`,
        headers: authed,
        body: { status: 'active', trustTier: 'core', meshEnabled: true, alwaysOn: true },
      });
      assert.equal(approveCore.status, 200, approveCore.text);

      // 4. Mint ephemeral Worker Join Token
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
          maxUses: 1,
          reapAfterMinutes: 15,
        },
      });
      assert.equal(tokRes.status, 201, tokRes.text);
      const joinToken = String(tokRes.json?.['token']);
      assert.ok(joinToken.startsWith('t3w_'));

      // 5. Launch the REAL docker/t3-worker/entrypoint.sh cold (no pre-existing settings.json!)
      const stdoutChunks: string[] = [];
      const stderrChunks: string[] = [];
      const t0 = Date.now();

      entrypointProc = spawn(ENTRYPOINT_SH, [], {
        detached: true,
        env: {
          PATH: PORTABLE_PATH,
          HOME: workerHome,
          TMPDIR: workerTmp,
          T3_BIN,
          T3CODE_HOME: workerT3Home,
          T3CODE_HOST: '127.0.0.1',
          T3CODE_PORT: String(workerPort),
          T3_WORKER_NAME: 'ephemeral-antigravity-worker',
          T3_WORKER_LIFECYCLE: 'ephemeral',
          T3_PROVIDERS: 'antigravity,muse',
          T3_HUB_URL: 'http://localhost',
          T3_HUB_JOIN_TOKEN: joinToken,
          T3_WORKER_TEST_MODE: '1',
          T3_HUB_TEST_UNIX_SOCKET: sock,
          T3_HUB_TEST_FORWARDED_FOR: workerIp,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      entrypointProc.stdout!.on('data', (d: Buffer) => stdoutChunks.push(d.toString('utf8')));
      entrypointProc.stderr!.on('data', (d: Buffer) => stderrChunks.push(d.toString('utf8')));

      // ---- Gate D1: Wait for worker enrollment, .hub-enrolled marker, & inbound mesh readiness (< 15s) ----
      const markerPath = path.join(workerT3Home, 'userdata', '.hub-enrolled');
      let workerEnvDto: Record<string, unknown> | null = null;
      const d1Deadline = t0 + 15_000;
      while (Date.now() < d1Deadline) {
        if (entrypointProc.exitCode !== null) {
          throw new Error(
            `entrypoint.sh exited prematurely (${entrypointProc.exitCode}):\nSTDOUT:\n${stdoutChunks.join('')}\nSTDERR:\n${stderrChunks.join('')}`,
          );
        }
        const envList = await unixRequest(sock, {
          path: '/hub/api/v1/environments',
          headers: { 'x-forwarded-for': ownerIp },
        });
        const envs = (envList.json?.['environments'] as Array<Record<string, unknown>>) ?? [];
        const found = envs.find((e) => e['label'] === 'ephemeral-antigravity-worker');
        if (found && fs.existsSync(markerPath)) {
          workerEnvDto = found;
          break;
        }
        await new Promise((r) => setTimeout(r, 200));
      }

      const enrollMs = Date.now() - t0;
      assert.ok(
        workerEnvDto,
        `D1 failed: worker did not enroll & write .hub-enrolled within 15s.\nSTDOUT:\n${stdoutChunks.join('')}\nSTDERR:\n${stderrChunks.join('')}`,
      );
      assert.ok(enrollMs < 15_000, `D1 latency exceeded 15s: ${enrollMs}ms`);
      assert.equal(workerEnvDto['trustTier'], 'worker');
      assert.equal(workerEnvDto['lifecycle'], 'ephemeral');
      assert.equal(workerEnvDto['status'], 'active');
      assert.equal(workerEnvDto['online'], true);

      const workerId = String(workerEnvDto['id']);
      const workerT3Id = String(workerEnvDto['environmentId']);

      // Verify .hub-enrolled marker written with exact hubEnvId
      assert.equal(fs.existsSync(markerPath), true, '.hub-enrolled marker must exist');
      assert.equal(fs.readFileSync(markerPath, 'utf8').trim(), workerId);

      // P1-4: /workers/join is async; poll GET /hub/api/v1/mesh until core -> worker converges!
      let meshConverged = false;
      const meshDeadline = Date.now() + 10_000;
      while (Date.now() < meshDeadline) {
        const meshRes = await unixRequest(sock, {
          path: '/hub/api/v1/mesh',
          headers: { 'x-forwarded-for': ownerIp },
        });
        const edges = (meshRes.json?.['edges'] as Array<Record<string, unknown>>) ?? [];
        const coreEdge = edges.find(
          (e) => e['sourceEnvId'] === coreId && e['targetEnvId'] === workerId,
        );
        if (coreEdge && coreEdge['state'] === 'CONVERGED') {
          meshConverged = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 150));
      }
      assert.equal(meshConverged, true, 'D1: async worker join must converge core -> worker edge');

      // Verify pre-seeded settings.json on disk AND live via WS server.getSettings
      const [coreLive, workerLive] = await Promise.all([
        getHostLiveState(hub, coreId),
        getHostLiveState(hub, workerId),
      ]);

      // linkedEnvironmentsEnabled is true on v0.1.15/v0.1.16, or omitted (always-on) on v0.1.17+
      assert.notEqual(workerLive.settings['linkedEnvironmentsEnabled'], false);
      assert.equal(workerLive.settings['environmentName'], 'ephemeral-antigravity-worker');
      const provInstances = workerLive.settings['providerInstances'] as Record<
        string,
        Record<string, unknown>
      >;
      assert.equal(provInstances['antigravity-worker']?.['driver'], 'antigravity');
      assert.equal(provInstances['antigravity-worker']?.['enabled'], true);
      assert.equal(provInstances['muse-worker']?.['driver'], 'muse');
      assert.equal(provInstances['muse-worker']?.['enabled'], true);

      // Verify inbound delegation edge core -> worker (full-access) is ready & worker -> * = none
      const coreToWorker = coreLive.peerLinks.find((l) => l.environmentId === workerT3Id);
      assert.ok(coreToWorker, 'core must have inbound delegation link to worker');
      assert.equal(coreToWorker.access, 'full-access');
      assert.equal(workerLive.peerLinks.length, 0, 'worker must have ZERO outbound peer links');

      // ---- Gate D3: Zero leaked credentials / QR in logs AND zero active pairing links ----
      // Give scrubber a brief moment to flush any trailing startup lines
      await new Promise((r) => setTimeout(r, 400));
      const combinedLogs = stdoutChunks.join('') + '\n' + stderrChunks.join('');

      assert.equal(
        combinedLogs.includes(joinToken),
        false,
        'D3 violation: T3_HUB_JOIN_TOKEN leaked into entrypoint output',
      );
      assert.equal(
        /\bt3w_[A-Za-z0-9_-]{8,}\b/.test(combinedLogs),
        false,
        'D3 violation: raw worker join token pattern leaked into output',
      );
      assert.equal(
        /Token:\s+(?!\[REDACTED\])\S+/i.test(combinedLogs),
        false,
        `D3 violation: unredacted startup Token line leaked:\n${combinedLogs}`,
      );
      assert.equal(
        /\/pair#token=(?!\[REDACTED\])[^\s"']+/i.test(combinedLogs),
        false,
        `D3 violation: unredacted /pair#token= leaked:\n${combinedLogs}`,
      );
      assert.equal(
        /t3code:\/\/pair/i.test(combinedLogs),
        false,
        `D3 violation: t3code://pair deep link leaked:\n${combinedLogs}`,
      );
      assert.equal(
        /[\u2580-\u259F]/.test(combinedLogs),
        false,
        `D3 violation: Unicode QR block leaked into logs:\n${combinedLogs}`,
      );
      // Confirm the scrubber actually processed & redacted the real startup banner
      assert.ok(
        combinedLogs.includes('[t3-worker] Token: [REDACTED]'),
        `Expected scrubbed Token marker in logs:\n${combinedLogs}`,
      );
      assert.ok(
        combinedLogs.includes('[t3-worker] [redacted startup QR block]'),
        `Expected scrubbed QR marker in logs:\n${combinedLogs}`,
      );

      // Verify zero unredeemed pairing links remain on worker (both CLI list and live WS snapshot)
      const listJsonRaw = execFileSync(
        T3_BIN,
        ['auth', 'pairing', 'list', '--base-dir', workerT3Home, '--json'],
        {
          env: {
            PATH: PORTABLE_PATH,
            HOME: workerHome,
            T3CODE_HOME: workerT3Home,
          },
          encoding: 'utf8',
        },
      );
      const remainingCliLinks = JSON.parse(listJsonRaw.trim()) as unknown[];
      assert.equal(remainingCliLinks.length, 0, 'D3: zero active pairing links must remain via CLI');
      assert.equal(
        workerLive.authSnap.pairingLinks.length,
        0,
        'D3: zero active pairing links must remain in live auth snapshot',
      );

      // ---- Gate D4: SIGTERM on ephemeral entrypoint -> /workers/:id/leave -> 0 orphans -> exit 0 ----
      const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
        (resolve) => {
          entrypointProc!.once('exit', (code, signal) => resolve({ code, signal }));
        },
      );

      const tStop = Date.now();
      entrypointProc.kill('SIGTERM');
      const exitRes = await Promise.race([
        exitPromise,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('D4 timeout: entrypoint.sh did not exit within 15s')), 15_000),
        ),
      ]);
      const stopMs = Date.now() - tStop;
      assert.equal(
        exitRes.code,
        0,
        `D4: entrypoint.sh must exit 0 on SIGTERM (got code=${exitRes.code}, signal=${exitRes.signal})\nLOGS:\n${stdoutChunks.join('')}\n${stderrChunks.join('')}`,
      );
      assert.ok(stopMs < 15_000, `D4 shutdown exceeded 15s: ${stopMs}ms`);

      const finalLogs = stdoutChunks.join('') + '\n' + stderrChunks.join('');
      assert.ok(
        finalLogs.includes(`Notified t3-hub of ephemeral leave (env=${workerId}`),
        `D4: expected ephemeral leave confirmation in logs:\n${finalLogs}`,
      );

      // Verify worker was cleanly removed from t3-hub inventory
      const envAfterLeave = await unixRequest(sock, {
        path: '/hub/api/v1/environments',
        headers: { 'x-forwarded-for': ownerIp },
      });
      const envsAfter = (envAfterLeave.json?.['environments'] as Array<Record<string, unknown>>) ?? [];
      assert.equal(
        envsAfter.some((e) => e['id'] === workerId),
        false,
        'D4: ephemeral worker must be removed from t3-hub after SIGTERM leave',
      );

      // Verify core host has ZERO links to departed worker and ZERO orphan mcp-client sessions
      const coreAfterLeave = await getHostLiveState(hub, coreId);
      assert.equal(
        coreAfterLeave.peerLinks.some((l) => l.environmentId === workerT3Id),
        false,
        'D4: core host must have zero peer links to departed ephemeral worker',
      );
      const coreMcpSessions = coreAfterLeave.authSnap.clientSessions.filter(
        (s) => s['subject'] === 'mcp-client',
      );
      assert.equal(
        coreMcpSessions.length,
        0,
        `D4: core host must have 0 orphan mcp-client sessions (found ${coreMcpSessions.length})`,
      );
    } finally {
      process.off('SIGINT', emergencyKill);
      process.off('SIGTERM', emergencyKill);
      if (entrypointProc && entrypointProc.exitCode === null && entrypointProc.pid) {
        try {
          process.kill(-entrypointProc.pid, 'SIGKILL');
        } catch {
          // ignore
        }
      }
      if (hub) {
        await hub.close();
      }
      if (coreHost) {
        await coreHost.stop();
      }
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('preserves existing persistent settings.json and exits 0 cleanly on SIGTERM without unlinking', async () => {
    const tmpRoot = makeTempDir('t3-worker-test-persist-');
    const workerHome = path.join(tmpRoot, 'home');
    const workerT3Home = path.join(tmpRoot, 't3');
    const workerTmp = path.join(tmpRoot, 'tmp');
    fs.mkdirSync(path.join(workerT3Home, 'userdata'), { recursive: true });
    fs.mkdirSync(workerHome, { recursive: true });
    fs.mkdirSync(workerTmp, { recursive: true });

    const existingSettings = {
      linkedEnvironmentsEnabled: true,
      environmentName: 'my-existing-persistent-worker',
      providerInstances: {
        'custom-claude': {
          driver: 'claude',
          displayName: 'Custom Persistent Claude',
          enabled: true,
          config: {},
        },
      },
    };
    const settingsPath = path.join(workerT3Home, 'userdata', 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify(existingSettings, null, 2) + '\n', 'utf8');

    let proc: ChildProcess | null = null;
    try {
      const port = await allocateEphemeralPort();
      const logs: string[] = [];
      proc = spawn(ENTRYPOINT_SH, [], {
        env: {
          PATH: PORTABLE_PATH,
          HOME: workerHome,
          TMPDIR: workerTmp,
          T3_BIN,
          T3CODE_HOME: workerT3Home,
          T3CODE_HOST: '127.0.0.1',
          T3CODE_PORT: String(port),
          T3_WORKER_NAME: 'should-not-overwrite',
          T3_WORKER_LIFECYCLE: 'persistent',
          T3_PROVIDERS: 'antigravity',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      proc.stdout!.on('data', (d: Buffer) => logs.push(d.toString('utf8')));
      proc.stderr!.on('data', (d: Buffer) => logs.push(d.toString('utf8')));

      const deadline = Date.now() + 15_000;
      let ready = false;
      while (Date.now() < deadline) {
        if (proc.exitCode !== null) {
          throw new Error(`Persistent entrypoint exited early (${proc.exitCode}): ${logs.join('')}`);
        }
        try {
          const r = await fetch(`http://127.0.0.1:${port}/.well-known/t3/environment`, {
            signal: AbortSignal.timeout(1000),
          });
          if (r.status === 200) {
            ready = true;
            break;
          }
        } catch {
          // retry
        }
        await new Promise((r) => setTimeout(r, 150));
      }
      assert.equal(ready, true, 'Persistent worker failed to become ready');

      // Existing persistent settings.json MUST NOT have been overwritten
      const afterSettings = JSON.parse(fs.readFileSync(settingsPath, 'utf8')) as Record<
        string,
        unknown
      >;
      assert.equal(afterSettings['environmentName'], 'my-existing-persistent-worker');
      assert.ok(
        (afterSettings['providerInstances'] as Record<string, unknown>)['custom-claude'],
        'Existing persistent providerInstances must be preserved',
      );
      assert.equal(
        (afterSettings['providerInstances'] as Record<string, unknown>)['antigravity-worker'],
        undefined,
        'Persistent mode must not overwrite existing settings.json',
      );

      // SIGTERM exits 0 cleanly without calling /leave
      const exitPromise = new Promise<number | null>((resolve) => {
        proc!.once('exit', (code) => resolve(code));
      });
      proc.kill('SIGTERM');
      const exitCode = await Promise.race([
        exitPromise,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('Persistent entrypoint did not exit within 10s')), 10_000),
        ),
      ]);
      assert.equal(exitCode, 0);
      assert.equal(logs.join('').includes('Notified t3-hub of ephemeral leave'), false);
    } finally {
      if (proc && proc.exitCode === null) {
        try {
          proc.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
