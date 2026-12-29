import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
import { HubServer } from '../src/server.ts';
import { decodeT3TokenPayload, importDpopKeyPair } from '../src/t3/dpop.ts';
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
  port: number;
  url: string;
  baseDir: string;
  child: ChildProcess;
  stop: () => Promise<void>;
}

async function startScratchT3(baseDir: string): Promise<ScratchT3Instance> {
  const port = await allocateEphemeralLoopbackPort();
  assert.notEqual(port, LIVE_PROTECTED_PORT, 'SAFETY FENCE: must never touch port 3773');

  fs.mkdirSync(path.join(baseDir, 'userdata'), { recursive: true });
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

  const stop = async () => {
    if (child.exitCode !== null || child.killed) return;
    child.kill('SIGTERM');
    const deadline = Date.now() + 5000;
    while (child.exitCode === null && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 100));
    }
    if (child.exitCode === null) {
      child.kill('SIGKILL');
      await new Promise((r) => setTimeout(r, 200));
    }
  };

  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 25_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Scratch t3 exited early (${child.exitCode}): ${logs.join('')}`);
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
    await new Promise((r) => setTimeout(r, 250));
  }

  if (!ready) {
    await stop();
    throw new Error(`Timed out waiting for scratch t3 on ${url}`);
  }

  return { port, url, baseDir, child, stop };
}

describe('integration: real scratch t3 v0.1.15 Lane 1 enroll, approve, DPoP renew, and direct WS Effect RPC', () => {
  it('completes full Milestone 1 lifecycle against an isolated scratch t3 instance and cleans up cleanly', async () => {
    const tmpRoot = makeTempDir('t3-hub-test-');
    const scratchT3Dir = path.join(tmpRoot, 'scratch-t3');
    const hubDir = path.join(tmpRoot, 'hub');
    fs.mkdirSync(hubDir, { recursive: true });

    let scratch: ScratchT3Instance | null = null;
    let hub: HubServer | null = null;

    const emergencyKill = () => {
      if (scratch?.child && scratch.child.exitCode === null) {
        try {
          scratch.child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
    };
    process.once('SIGINT', emergencyKill);
    process.once('SIGTERM', emergencyKill);

    try {
      scratch = await startScratchT3(scratchT3Dir);

      // Configure t3-hub with Unix domain socket + test-only loopback allowance for scratch t3
      const config = makeTestConfig(hubDir, {
        allowLoopbackForTests: true,
        allowedT3Versions: ['0.1.15', '0.1.16', '0.1.17'],
      });
      const ownerIp = '100.64.9.1';
      const whois = makeMockWhoIs({
        [ownerIp]: {
          peerIp: ownerIp,
          nodeStableId: 'owner-stable-1',
          nodeName: 'owner-laptop.example.ts.net',
          nodeTags: [],
          userLogin: config.ownerLogin,
          capMap: { [config.adminCapability!]: [{}] },
        },
      });

      hub = new HubServer({ config, whois });
      const sock = await hub.listenUnix(config.socketPath);

      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };

      // 1. Register & authenticate owner passkey via real @simplewebauthn/server
      const passkey = new VirtualPasskey();
      const regOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: csrfHeaders,
        body: { bootstrapToken: config.bootstrapToken, label: 'Integration Key' },
      });
      assert.equal(regOpt.status, 200);
      const regChallenge = (regOpt.json?.['options'] as { challenge: string }).challenge;
      const regResp = passkey.createRegistrationResponse({
        challenge: regChallenge,
        origin: config.origin,
        rpId: config.rpId,
      });
      const regVerify = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/verify',
        headers: csrfHeaders,
        body: { challengeId: regOpt.json?.['challengeId'], response: regResp },
      });
      assert.equal(regVerify.status, 200);
      const cookie = extractCookiePair(regVerify.headers['set-cookie']);
      const authedHeaders = {
        ...csrfHeaders,
        'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
        cookie,
      };

      // 2. Mint 1-time pairing code via scratch t3 CLI
      const cli = await runScratchT3Cli(
        ['auth', 'pairing', 'create', '--base-dir', scratchT3Dir, '--label', 't3-hub-test', '--json'],
        scratchT3Dir,
      );
      assert.equal(cli.code, 0, `pairing create failed: ${cli.stderr || cli.stdout}`);
      const pairing = JSON.parse(cli.stdout.trim()) as { id: string; credential: string };
      assert.ok(pairing.credential);

      // 3. Lane 1 pull-enrollment through t3-hub -> lands quarantined (mesh_enabled=0)
      const enrollRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        headers: authedHeaders,
        body: {
          url: scratch.url,
          pairingCode: pairing.credential,
          label: 'scratch-node-a',
        },
      });
      assert.equal(enrollRes.status, 201, `Enroll failed: ${enrollRes.text}`);
      const enrolled = enrollRes.json?.['environment'] as Record<string, unknown>;
      assert.equal(enrolled['status'], 'quarantined');
      assert.equal(enrolled['trustTier'], 'sandbox');
      assert.equal(enrolled['meshEnabled'], false);
      assert.equal(enrolled['primaryUrl'], scratch.url);
      assert.ok(
        ['0.1.15', '0.1.16', '0.1.17'].includes(String(enrolled['serverVersion'])),
        `Unexpected scratch serverVersion: ${String(enrolled['serverVersion'])}`,
      );
      assert.equal(enrolled['orchestrationProto'], 2);
      const envId = String(enrolled['id']);

      // Verify raw DB file contains ZERO plaintext pairingCode, access_token, or private JWK "d"
      const storedRowBefore = hub.db.getEnvironmentById(envId);
      assert.ok(storedRowBefore);
      const secretsBefore = hub.db.getEnvironmentSecrets(storedRowBefore);
      hub.db.db.exec('PRAGMA wal_checkpoint(FULL);');
      const rawDbBytes = fs.readFileSync(config.dbPath);
      assert.equal(rawDbBytes.includes(Buffer.from(pairing.credential, 'utf8')), false);
      assert.equal(rawDbBytes.includes(Buffer.from(secretsBefore.accessToken, 'utf8')), false);
      assert.equal(
        rawDbBytes.includes(Buffer.from(String(secretsBefore.privateJwk['d']), 'utf8')),
        false,
      );

      // 4. Approve quarantined environment via authenticated PATCH
      const approveRes = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envId}`,
        headers: authedHeaders,
        body: {
          status: 'active',
          trustTier: 'core',
          meshEnabled: true,
        },
      });
      assert.equal(approveRes.status, 200, `Approve failed: ${approveRes.text}`);
      const approved = approveRes.json?.['environment'] as Record<string, unknown>;
      assert.equal(approved['status'], 'active');
      assert.equal(approved['trustTier'], 'core');
      assert.equal(approved['meshEnabled'], true);

      // 5. Hub DPoP renewal using RFC 8693 urn:ietf:params:oauth:token-type:access_token (zero scope, fresh jti)
      const claimsBefore = decodeT3TokenPayload(secretsBefore.accessToken);
      const renewedDto = await hub.renewEnvironmentDpopToken(envId);
      assert.equal(renewedDto.id, envId);

      const storedRowAfter = hub.db.getEnvironmentById(envId);
      assert.ok(storedRowAfter);
      const secretsAfter = hub.db.getEnvironmentSecrets(storedRowAfter);
      const claimsAfter = decodeT3TokenPayload(secretsAfter.accessToken);
      assert.notEqual(secretsAfter.accessToken, secretsBefore.accessToken, 'Renewed token should rotate');
      assert.equal(claimsAfter?.sid, claimsBefore?.sid, 'Renewal must preserve same session id (sid)');
      assert.equal(claimsAfter?.rnw, 1);

      // 6. Direct ticket-less WS Effect RPC (serverProbe, getSettings, listPeerLinks, getAuthAccessSnapshot)
      const keyPair = await importDpopKeyPair(secretsAfter.privateJwk);
      const rpcSession = await hub.t3Client.openRpcSession(scratch.url, {
        keyPair,
        accessToken: secretsAfter.accessToken,
      });
      try {
        assert.equal(
          rpcSession.transportMode,
          'direct-dpop',
          'Expected direct ticket-less WS DPoP upgrade on T3 v0.1.15',
        );

        const probe = await rpcSession.serverProbe();
        assert.equal(typeof probe.serverTime, 'string');
        assert.ok(!Number.isNaN(Date.parse(probe.serverTime)));

        const settings = await rpcSession.getSettings();
        assert.equal(typeof settings, 'object');
        assert.ok(settings !== null);

        const peerLinks = await rpcSession.listPeerLinks();
        assert.ok(Array.isArray(peerLinks.links));

        const snapshot = await rpcSession.getAuthAccessSnapshot();
        assert.ok(Array.isArray(snapshot.clientSessions));
        assert.ok(Array.isArray(snapshot.pairingLinks));
        assert.ok(Array.isArray(snapshot.connectDevices));
        const hubSessionPresent = snapshot.clientSessions.some(
          (s) => s['sessionId'] === storedRowAfter.dpop_session_id,
        );
        assert.equal(hubSessionPresent, true, 'Hub DPoP session must appear in subscribeAuthAccess snapshot');
      } finally {
        rpcSession.close();
      }

      // 7. Verify overview & audit endpoints reflect active host with zero leaked secrets
      const overview = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(overview.status, 200);
      assert.equal(overview.json?.['totalHosts'], 1);
      assert.equal(overview.json?.['activeHosts'], 1);
      assert.equal(overview.json?.['quarantinedHosts'], 0);

      const audit = await unixRequest(sock, {
        path: '/hub/api/v1/audit',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(audit.status, 200);
      assert.equal(audit.text.includes(pairing.credential), false);
      assert.equal(audit.text.includes(secretsAfter.accessToken), false);
    } finally {
      process.off('SIGINT', emergencyKill);
      process.off('SIGTERM', emergencyKill);
      if (hub) await hub.close();
      if (scratch) await scratch.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
