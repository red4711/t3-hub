import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  SESSION_COOKIE_NAME,
  WebAuthnService,
  type WebAuthnServiceConfig,
} from '../src/auth/webauthn.ts';
import { canonicalizePeerIp, extractRightmostForwardedIp } from '../src/auth/whois.ts';
import {
  HubApiClient,
  readStoredCliSessionToken,
  saveCliSessionToken,
} from '../src/client.ts';
import { HubCore } from '../src/core/hub-core.ts';
import { HubDatabase } from '../src/db.ts';
import { OPERATION_CATALOG } from '../src/ops/catalog.ts';
import { HubServer } from '../src/server.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import type { T3Client } from '../src/t3/client.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function registerPasskey(
  sock: string,
  config: ReturnType<typeof makeTestConfig>,
  passkey: VirtualPasskey,
  ownerIp: string,
  label = 'Primary Passkey',
): Promise<{
  cookie: string;
  csrfToken: string;
  sessionId: string;
  rawToken: string;
}> {
  const preAuthHeaders = {
    'x-forwarded-for': ownerIp,
    origin: config.origin,
    'sec-fetch-site': 'same-origin',
    'x-t3-hub-csrf': '1',
  };
  const optRes = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/options',
    headers: preAuthHeaders,
    body: { bootstrapToken: config.bootstrapToken, label },
  });
  assert.equal(optRes.status, 200, `register/options failed: ${optRes.text}`);
  const challenge = (optRes.json?.['options'] as { challenge: string }).challenge;
  const verRes = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/verify',
    headers: preAuthHeaders,
    body: {
      challengeId: optRes.json?.['challengeId'],
      response: passkey.createRegistrationResponse({
        challenge,
        origin: config.origin,
        rpId: config.rpId,
      }),
      label,
    },
  });
  assert.equal(verRes.status, 200, `register/verify failed: ${verRes.text}`);
  const cookie = extractCookiePair(verRes.headers['set-cookie']);
  return {
    cookie,
    csrfToken: String(verRes.json?.['csrfToken'] ?? ''),
    sessionId: String(verRes.json?.['sessionId'] ?? ''),
    rawToken: cookie.slice(`${SESSION_COOKIE_NAME}=`.length),
  };
}

interface LiveSseHandle {
  events: Array<{ id: number; data: Record<string, unknown> }>;
  closed: Promise<void>;
  isClosed: () => boolean;
  close: () => void;
}

function openAuditSseStream(
  sock: string,
  headers: Record<string, string>,
): Promise<LiveSseHandle> {
  return new Promise((resolve, reject) => {
    const events: Array<{ id: number; data: Record<string, unknown> }> = [];
    let isClosedFlag = false;
    let resolveClosed!: () => void;
    const closed = new Promise<void>((r) => {
      resolveClosed = r;
    });

    const req = http.request(
      {
        socketPath: sock,
        path: '/hub/api/v1/audit/stream',
        method: 'GET',
        headers: {
          Accept: 'text/event-stream',
          ...headers,
        },
        agent: false,
      },
      (res) => {
        if (res.statusCode !== 200) {
          reject(new Error(`Expected 200 for SSE stream, got ${res.statusCode}`));
          res.resume();
          return;
        }
        let buf = '';
        let resolvedReady = false;
        const markReady = () => {
          if (resolvedReady) return;
          resolvedReady = true;
          resolve({
            events,
            closed,
            isClosed: () => isClosedFlag,
            close: () => {
              req.destroy();
              res.destroy();
            },
          });
        };

        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          buf += chunk;
          let idx = buf.indexOf('\n\n');
          while (idx !== -1) {
            const frame = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            if (frame.startsWith(': connected')) {
              markReady();
            } else {
              let id = 0;
              let dataStr = '';
              for (const line of frame.split('\n')) {
                if (line.startsWith('id:')) id = Number(line.slice(3).trim());
                if (line.startsWith('data:')) dataStr += line.slice(5).trim();
              }
              if (dataStr) {
                try {
                  events.push({ id, data: JSON.parse(dataStr) as Record<string, unknown> });
                } catch {
                  // ignore malformed test chunk
                }
              }
            }
            idx = buf.indexOf('\n\n');
          }
        });
        const onEnd = () => {
          isClosedFlag = true;
          resolveClosed();
        };
        res.on('end', onEnd);
        res.on('close', onEnd);
        res.on('error', onEnd);
      },
    );
    req.on('error', (err) => {
      if (!isClosedFlag) {
        isClosedFlag = true;
        resolveClosed();
      }
      reject(err);
    });
    req.end();
  });
}

async function waitForCondition(
  fn: () => boolean,
  timeoutMs = 3000,
  stepMs = 20,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return true;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  return fn();
}

describe('auth-hardening-fixes: P1-1..P1-5 and P2-1..P2-6 regression suite', () => {
  it('P1-1 (ATK-10A, ATK-10B, ATK-10D + challenge DoS): attacker rate-limit floods NEVER lock out owner t3s_, t3h_, login, step-up, or cli/poll', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-1-');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      authRateLimitPerMin: 5,
      authFailLimitPerMin: 5,
      agentAuthFailLimitPerMin: 5,
    });

    const ownerIp = '100.64.11.10';
    const attackerOwnerIp = '100.64.11.99';
    const agentIp = '100.64.11.20';
    const attackerAgentIp = '100.64.11.98';

    const whois = {
      async lookup(peerIp: string) {
        if (peerIp === ownerIp) {
          return {
            peerIp,
            nodeStableId: 'owner-legit-node',
            nodeName: 'owner-laptop.example.ts.net',
            nodeTags: [],
            userLogin: config.ownerLogin,
            capMap: { [config.adminCapability!]: [{}] },
          };
        }
        if (peerIp === attackerOwnerIp || peerIp.startsWith('100.64.99.')) {
          return {
            peerIp,
            nodeStableId: `attacker-node-${peerIp}`,
            nodeName: 'attacker.example.ts.net',
            nodeTags: [],
            userLogin: config.ownerLogin,
            capMap: { [config.adminCapability!]: [{}] },
          };
        }
        if (peerIp === agentIp) {
          return {
            peerIp,
            nodeStableId: 'agent-legit-node',
            nodeName: 'agent-legit.example.ts.net',
            nodeTags: ['tag:orchestrator'],
            userLogin: null,
            capMap: {},
          };
        }
        if (peerIp === attackerAgentIp) {
          return {
            peerIp,
            nodeStableId: 'agent-attacker-node',
            nodeName: 'agent-attacker.example.ts.net',
            nodeTags: ['tag:orchestrator'],
            userLogin: null,
            capMap: {},
          };
        }
        return null;
      },
    };

    const server = new HubServer({ config, whois });
    const passkey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath!);
      assert.ok(adminSock);

      // Register passkey for owner & create valid t3s_ CLI session + valid t3h_ agent token
      const ownerReg = await registerPasskey(sock, config, passkey, ownerIp);
      const cliSess = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: passkey.credentialId,
        nodeStableId: 'owner-legit-node',
        nodeName: 'owner-laptop.example.ts.net',
        peerIp: ownerIp,
      });

      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const minted = await adminClient.request<{ token: string }>({
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'legit-agent',
          bindingType: 'stable_id',
          bindingValue: 'agent-legit-node',
          preset: 'readonly',
        },
      });
      const validAgentToken = minted.token;

      // Start a valid CLI login ceremony on ownerIp to test cli/poll survival later
      const verifier = crypto.randomBytes(32).toString('base64url');
      const verifierHash = crypto.createHash('sha256').update(verifier, 'utf8').digest('hex');
      const cliStartRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/start',
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-cli': '1' },
        body: { verifierHash },
      });
      assert.equal(cliStartRes.status, 201);
      const cliRequestId = String(cliStartRes.json?.['requestId']);

      // ---- ATK-10A: Flood unauth register/options, bogus t3s_, and bogus login/verify from attacker IP ----
      let regOpt429 = false;
      for (let i = 0; i < 20; i++) {
        const r = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/register/options',
          headers: {
            'x-forwarded-for': attackerOwnerIp,
            origin: config.origin,
            'sec-fetch-site': 'same-origin',
            'x-t3-hub-csrf': '1',
          },
          body: {},
        });
        if (r.status === 429) regOpt429 = true;
      }
      assert.equal(regOpt429, true, 'Attacker IP must hit 429 on register/options flood');

      let cliFail429 = false;
      for (let i = 0; i < 20; i++) {
        const r = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': attackerOwnerIp,
            authorization: `Bearer t3s_${'a'.repeat(43)}`,
          },
        });
        if (r.status === 429) cliFail429 = true;
      }
      assert.equal(cliFail429, true, 'Attacker IP must hit 429 on bogus t3s_ flood');

      let loginVerifyFail429 = false;
      for (let i = 0; i < 20; i++) {
        const r = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/verify',
          headers: {
            'x-forwarded-for': attackerOwnerIp,
            origin: config.origin,
            'sec-fetch-site': 'same-origin',
            'x-t3-hub-csrf': '1',
          },
          body: { challengeId: 'nonexistent-challenge', response: { id: 'bad' } },
        });
        if (r.status === 429) loginVerifyFail429 = true;
      }
      assert.equal(loginVerifyFail429, true, 'Attacker IP must hit 429 on bogus login/verify flood');

      // ---- ATK-10D: Flood login/options from attacker IP AND multiple attacker IPs ----
      let loginOpt429 = false;
      for (let i = 0; i < 20; i++) {
        const r = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/options',
          headers: {
            'x-forwarded-for': attackerOwnerIp,
            origin: config.origin,
            'sec-fetch-site': 'same-origin',
            'x-t3-hub-csrf': '1',
          },
          body: {},
        });
        if (r.status === 429) loginOpt429 = true;
      }
      assert.equal(loginOpt429, true, 'Attacker IP must hit 429 on login/options flood');

      // ---- ATK-10B: Flood invalid Bearer t3h_ from attackerAgentIp (and even from agentIp!) ----
      let agentFail429 = false;
      for (let i = 0; i < 20; i++) {
        const r = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': attackerAgentIp,
            authorization: `Bearer t3h_0123456789abcdef.${'x'.repeat(43)}`,
          },
        });
        if (r.status === 429) agentFail429 = true;
      }
      assert.equal(agentFail429, true, 'Attacker agent IP must hit 429 on bogus t3h_ flood');

      // Even if bogus t3h_ attempts happen on the SAME agentIp, a cryptographically valid t3h_ MUST still work!
      for (let i = 0; i < 10; i++) {
        await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': agentIp,
            authorization: `Bearer t3h_deadbeefdeadbeef.${'z'.repeat(43)}`,
          },
        });
      }

      // ---- Assert ALL legitimate owner & agent flows STILL return 200! ----
      // 1. Valid t3s_ CLI session (even after bogus t3s_ from attacker IP AND same ownerIp!)
      for (let i = 0; i < 8; i++) {
        await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': ownerIp,
            authorization: `Bearer t3s_${'b'.repeat(43)}`,
          },
        });
      }
      const validCliRes = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${cliSess.rawToken}` },
      });
      assert.equal(validCliRes.status, 200, `Valid t3s_ must never be locked out: ${validCliRes.text}`);

      // 2. Valid t3h_ agent token
      const validAgentRes = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': agentIp, authorization: `Bearer ${validAgentToken}` },
      });
      assert.equal(validAgentRes.status, 200, `Valid t3h_ must never be locked out: ${validAgentRes.text}`);

      // 3. Legitimate owner cli/poll
      const validCliPoll = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-cli': '1' },
        body: { requestId: cliRequestId, verifier },
      });
      assert.equal(validCliPoll.status, 200, `Valid cli/poll must not be locked out: ${validCliPoll.text}`);
      assert.equal(validCliPoll.json?.['status'], 'pending');

      // 4. Active browser session step-up/options + step-up/verify survives 120 unauth login challenge floods!
      const stepOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/options',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': ownerReg.csrfToken,
          cookie: ownerReg.cookie,
        },
        body: {},
      });
      assert.equal(stepOpt.status, 200, `step-up/options must succeed: ${stepOpt.text}`);

      // Flood 120 unauthenticated login/options challenges across 30 attacker IPs (exceeds MAX_PENDING_CHALLENGES=100)
      for (let i = 0; i < 120; i++) {
        const ip = `100.64.99.${(i % 30) + 1}`;
        await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/options',
          headers: {
            'x-forwarded-for': ip,
            origin: config.origin,
            'sec-fetch-site': 'same-origin',
            'x-t3-hub-csrf': '1',
          },
          body: {},
        });
      }

      // Owner's in-flight step-up challenge MUST NOT have been evicted by unauth login flood!
      const stepVerify = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/verify',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': ownerReg.csrfToken,
          cookie: ownerReg.cookie,
        },
        body: {
          challengeId: stepOpt.json?.['challengeId'],
          response: passkey.createAuthenticationResponse({
            challenge: (stepOpt.json?.['options'] as { challenge: string }).challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(stepVerify.status, 200, `step-up/verify must survive flood: ${stepVerify.text}`);

      // 5. Legitimate owner login/options + login/verify on ownerIp STILL returns 200!
      const loginOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/options',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': '1',
        },
        body: {},
      });
      assert.equal(loginOpt.status, 200, `Owner login/options must succeed: ${loginOpt.text}`);
      const loginVerify = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': '1',
        },
        body: {
          challengeId: loginOpt.json?.['challengeId'],
          response: passkey.createAuthenticationResponse({
            challenge: (loginOpt.json?.['options'] as { challenge: string }).challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(loginVerify.status, 200, `Owner login/verify must succeed: ${loginVerify.text}`);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-2 (ATK-10C): public-IP floods on /workers/join and /workers/:id/leave NEVER exhaust real Tailscale worker quota and preserve uniform 403', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-2-');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      allowLoopbackForTests: true,
      authRateLimitPerMin: 5,
    });

    const workerIp = '100.64.20.1';
    const whois = makeMockWhoIs({
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'worker-stable-1',
        nodeName: 'worker-01.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const mockT3Client = {
      async probeWellKnown() {
        return {
          environmentId: 't3-worker-env-01',
          label: 'worker-01',
          serverVersion: '0.1.17',
          orchestrationProtocolVersion: 2,
          platform: { os: 'linux' },
          capabilities: {},
        };
      },
      async exchangeBootstrap() {
        return {
          accessToken: 'dpop-worker-access-tok',
          sessionId: 'dpop-worker-sess-1',
          tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
          renewalWindowExpiresAt: new Date(Date.now() + 7 * 86400_000).toISOString(),
        };
      },
      async getAuthSession() {
        return { authenticated: true, sessionId: 'dpop-worker-sess-1', scopes: ['admin'] };
      },
      async revokeClientSession() {
        return { ok: true };
      },
    } as unknown as T3Client;

    const server = new HubServer({
      config,
      whois,
      t3Client: mockT3Client,
      dnsLookup: async () => [{ address: workerIp, family: 4 }],
    });

    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath!);
      assert.ok(adminSock);

      // Mint a real worker join token via admin.sock
      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const minted = await adminClient.request<{ token: string }>({
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        body: { allowedTag: 'tag:t3-worker', trustTier: 'worker', lifecycle: 'ephemeral' },
      });

      // Flood 65 distinct public internet IPs on /workers/join -> all 403, NEVER starving worker_join:global!
      for (let i = 1; i <= 65; i++) {
        const res = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/workers/join',
          headers: { 'x-forwarded-for': `203.0.113.${i}` },
          body: {},
        });
        assert.equal(res.status, 403, `Public IP 203.0.113.${i} should get 403, got ${res.status}`);
      }

      // Single spamming public IP DOES hit per-IP 429 in worker_join_unauth
      let singleIp429 = false;
      for (let i = 0; i < 10; i++) {
        const r = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/workers/join',
          headers: { 'x-forwarded-for': '203.0.113.200' },
          body: {},
        });
        if (r.status === 429) singleIp429 = true;
      }
      assert.equal(singleIp429, true, 'Repeated public IP spam on /workers/join must hit per-IP 429');

      // Real Tailscale worker on 100.64.20.1 MUST join cleanly (201, NOT 429!)
      const joinRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': workerIp },
        body: { joinToken: minted.token, pairingCode: 'worker-pair-1234', label: 'worker-01' },
      });
      assert.equal(joinRes.status, 201, `Real worker join must succeed: ${joinRes.text}`);
      const workerId = String((joinRes.json?.['environment'] as Record<string, unknown>)['id']);
      const leaveToken = String(joinRes.json?.['leaveToken'] ?? '');
      assert.ok(leaveToken.startsWith('t3wl_'));

      // Flood 65 distinct public internet IPs on /workers/:id/leave -> uniform 403 (no existence oracle!)
      const nonexistentLeave = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/nonexistent-worker-id/leave',
        headers: { 'x-forwarded-for': '203.0.113.250' },
        body: {},
      });
      assert.equal(nonexistentLeave.status, 403);

      for (let i = 1; i <= 65; i++) {
        const res = await unixRequest(sock, {
          method: 'POST',
          path: `/hub/api/v1/workers/${encodeURIComponent(workerId)}/leave`,
          headers: { 'x-forwarded-for': `203.0.113.${i}` },
          body: {},
        });
        assert.equal(res.status, 403);
        assert.deepEqual(
          res.json,
          nonexistentLeave.json,
          'Uniform 403 body must prevent worker existence oracle',
        );
      }

      // Real Tailscale worker MUST leave cleanly (200, NOT 429!)
      const leaveRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${encodeURIComponent(workerId)}/leave`,
        headers: {
          'x-forwarded-for': workerIp,
          'x-t3-worker-leave-token': leaveToken,
        },
        body: {},
      });
      assert.equal(leaveRes.status, 200, `Real worker leave must succeed: ${leaveRes.text}`);
      assert.equal(leaveRes.json?.['left'], true);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-3 (ATK-05, ATK-19): stale browser & CLI sessions get 403 step_up_required on mesh.edge.set, env.update (trust/security fields), onboard.mint, and newly guarded ops; succeed after step-up', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-3-');
    let nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      sessionAbsoluteTtlSeconds: 7 * 86400,
      sessionIdleTtlSeconds: 86400,
      stepUpTtlSeconds: 600,
    });
    const ownerIp = '100.64.13.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-p13',
        nodeName: 'owner-p13.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const server = new HubServer({ config, whois, nowFn: () => nowMs });
    const passkey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const reg = await registerPasskey(sock, config, passkey, ownerIp);
      const cliSess = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: passkey.credentialId,
        nodeStableId: 'owner-node-p13',
        nodeName: 'owner-p13.example.ts.net',
        peerIp: ownerIp,
      });

      // Seed two environments + pending endpoint + worker token
      const kp1 = await generateDpopKeyPair();
      const kp2 = await generateDpopKeyPair();
      const envA = server.db.insertEnvironment({
        id: 'env-a',
        environmentId: 't3-env-a',
        label: 'host-a',
        primaryUrl: 'https://host-a.example.ts.net',
        serverVersion: '0.1.17',
        orchestrationProto: 2,
        lifecycle: 'persistent',
        trustTier: 'workstation',
        meshEnabled: false,
        status: 'quarantined',
        dpopThumbprint: kp1.jkt,
        dpopPrivateJwk: kp1.privateJwk as unknown as Record<string, unknown>,
        dpopAccessToken: 'tok-a',
        dpopTokenExpiresAt: new Date(nowMs + 3600_000).toISOString(),
        dpopWindowExpiresAt: new Date(nowMs + 7 * 86400_000).toISOString(),
      });
      const envB = server.db.insertEnvironment({
        id: 'env-b',
        environmentId: 't3-env-b',
        label: 'host-b',
        primaryUrl: 'https://host-b.example.ts.net',
        serverVersion: '0.1.17',
        orchestrationProto: 2,
        lifecycle: 'persistent',
        trustTier: 'workstation',
        meshEnabled: true,
        status: 'active',
        dpopThumbprint: kp2.jkt,
        dpopPrivateJwk: kp2.privateJwk as unknown as Record<string, unknown>,
        dpopAccessToken: 'tok-b',
        dpopTokenExpiresAt: new Date(nowMs + 3600_000).toISOString(),
        dpopWindowExpiresAt: new Date(nowMs + 7 * 86400_000).toISOString(),
      });

      const pendingEp = server.db.insertEnvironmentEndpoint({
        id: 'ep-pending-1',
        envId: envA.id,
        url: 'https://human.example.ts.net',
        label: 'human-route',
        purpose: 'human',
        transportClass: 'tailnet',
        priority: 100,
        approvalStatus: 'pending',
        approvedBy: null,
      });

      const workerTok = server.db.insertWorkerJoinToken({
        id: 'wt-p13-1',
        tokenHash: crypto.createHash('sha256').update('t3w_dummy').digest('hex'),
        allowedTag: 'tag:t3-worker',
        trustTier: 'worker',
        lifecycle: 'ephemeral',
        outboundAccess: 'none',
        inboundFromCore: 'full-access',
        inboundFromWs: 'auto',
        reapAfterMinutes: 15,
        maxUses: 1,
        createdBy: config.ownerLogin,
        expiresAt: new Date(nowMs + 3600_000).toISOString(),
      });

      // Advance clock 15m -> BOTH browser & CLI sessions become stale (non-elevated)
      nowMs += 15 * 60 * 1000;

      const staleBrowserHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': reg.csrfToken,
        cookie: reg.cookie,
      };
      const staleCliHeaders = {
        'x-forwarded-for': ownerIp,
        authorization: `Bearer ${cliSess.rawToken}`,
      };

      const gatedCases: Array<{
        name: string;
        method: string;
        path: string;
        body: Record<string, unknown>;
      }> = [
        {
          name: 'mesh.edge.set',
          method: 'PATCH',
          path: `/hub/api/v1/mesh/edges/${envA.id}/${envB.id}`,
          body: { accessOverride: 'full-access' },
        },
        {
          name: 'env.update (trustTier -> core)',
          method: 'PATCH',
          path: `/hub/api/v1/environments/${envA.id}`,
          body: { trustTier: 'core' },
        },
        {
          name: 'env.update (status -> active)',
          method: 'PATCH',
          path: `/hub/api/v1/environments/${envA.id}`,
          body: { status: 'active' },
        },
        {
          name: 'env.update (meshEnabled -> true)',
          method: 'PATCH',
          path: `/hub/api/v1/environments/${envA.id}`,
          body: { meshEnabled: true },
        },
        {
          name: 'env.update (egressZones change)',
          method: 'PATCH',
          path: `/hub/api/v1/environments/${envA.id}`,
          body: { egressZones: ['tailnet'] },
        },
        {
          name: 'onboard.mint',
          method: 'POST',
          path: '/hub/api/v1/onboard/mint',
          body: { deviceName: 'attacker-phone', scopeProfile: 'full', environmentIds: [envB.id] },
        },
        {
          name: 'session.protected.add',
          method: 'POST',
          path: '/hub/api/v1/protected-sessions',
          body: { envId: envB.id, sessionId: 'rogue-sess-1', reason: 'bypass' },
        },
        {
          name: 'env.endpoint.approve',
          method: 'POST',
          path: `/hub/api/v1/environments/${envA.id}/endpoints/${pendingEp.id}/approve`,
          body: {},
        },
        {
          name: 'env.endpoint.promote',
          method: 'POST',
          path: `/hub/api/v1/environments/${envA.id}/endpoints/${pendingEp.id}/promote`,
          body: {},
        },
        {
          name: 'worker.token.revoke',
          method: 'DELETE',
          path: `/hub/api/v1/workers/tokens/${workerTok.id}`,
          body: {},
        },
      ];

      for (const tc of gatedCases) {
        const bRes = await unixRequest(sock, {
          method: tc.method,
          path: tc.path,
          headers: staleBrowserHeaders,
          body: tc.body,
        });
        assert.equal(bRes.status, 403, `Browser stale session must be blocked on ${tc.name}: ${bRes.text}`);
        assert.equal(bRes.json?.['error'], 'step_up_required', `Expected step_up_required on ${tc.name}`);

        const cRes = await unixRequest(sock, {
          method: tc.method,
          path: tc.path,
          headers: staleCliHeaders,
          body: tc.body,
        });
        assert.equal(cRes.status, 403, `CLI stale session must be blocked on ${tc.name}: ${cRes.text}`);
        assert.equal(cRes.json?.['error'], 'step_up_required', `Expected step_up_required on CLI ${tc.name}`);
      }

      // Benign label-only rename + dryRun previews on env.update still work without step-up
      const benignRename = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envA.id}`,
        headers: staleBrowserHeaders,
        body: { label: 'host-a-renamed' },
      });
      assert.equal(benignRename.status, 200);

      const dryRunPromote = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envA.id}`,
        headers: staleBrowserHeaders,
        body: { trustTier: 'core', dryRun: true },
      });
      assert.equal(dryRunPromote.status, 200);
      assert.equal(dryRunPromote.json?.['dryRun'], true);

      // Perform fresh WebAuthn step-up -> previously blocked mutations now SUCCEED!
      const stepOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/options',
        headers: staleBrowserHeaders,
        body: {},
      });
      assert.equal(stepOpt.status, 200);
      const stepVer = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/verify',
        headers: staleBrowserHeaders,
        body: {
          challengeId: stepOpt.json?.['challengeId'],
          response: passkey.createAuthenticationResponse({
            challenge: (stepOpt.json?.['options'] as { challenge: string }).challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(stepVer.status, 200);

      const elevatedHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': String(stepVer.json?.['csrfToken'] ?? ''),
        cookie: extractCookiePair(stepVer.headers['set-cookie']),
      };

      const edgeOk = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${envA.id}/${envB.id}`,
        headers: elevatedHeaders,
        body: { accessOverride: 'full-access' },
      });
      assert.equal(edgeOk.status, 200, `mesh.edge.set must succeed post-step-up: ${edgeOk.text}`);

      const envPromoteOk = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envA.id}`,
        headers: elevatedHeaders,
        body: { trustTier: 'core', status: 'active', meshEnabled: true },
      });
      assert.equal(envPromoteOk.status, 200, `env.update must succeed post-step-up: ${envPromoteOk.text}`);

      const protOk = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/protected-sessions',
        headers: elevatedHeaders,
        body: { envId: envB.id, sessionId: 'owner-sess-1', reason: 'verified' },
      });
      assert.equal(protOk.status, 201);

      const wtRevokeOk = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/workers/tokens/${workerTok.id}`,
        headers: elevatedHeaders,
        body: {},
      });
      assert.equal(wtRevokeOk.status, 200);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-3 Catalog Enumeration Guard: EVERY operation in catalog.ts & OperationRegistry is explicitly classified for step-up', async () => {
    const tmpDir = makeTempDir('t3-hub-catalog-guard-');
    const config = makeTestConfig(tmpDir);
    const core = new HubCore({ config });

    try {
      const STEP_UP_OPS = new Set<string>([
        'env.delete',
        'env.endpoint.add',
        'env.endpoint.approve',
        'env.endpoint.promote',
        'env.endpoint.remove',
        'env.lost_host',
        'env.tags.set',
        'env.policy.set',
        'mesh.policy.set',
        'mesh.policy.apply',
        'mesh.policy.rollback',
        'mesh.edge.set',
        'mesh.unfreeze',
        'onboard.session.create',
        'onboard.session.revoke',
        'onboard.policy.set',
        'onboard.mint',
        'device.panic_revoke',
        'device.delete',
        'device.policy.set',
        'device.link.approve',
        'device.link.deny',
        'device.route.revoke',
        'session.protected.add',
        'session.protected.remove',
        'session.lockdown',
        'worker.token.mint',
        'worker.token.revoke',
        'recipe.create',
        'recipe.delete',
        'pool.create',
        'pool.delete',
        'token.mint',
        'token.revoke',
        'backup.create',
      ]);

      const CONDITIONAL_STEP_UP_OPS = new Set<string>([
        'env.update', // step-up required when mutating trustTier, status, meshEnabled, or egressZones
        'env.reconcile', // step-up required when forceRelink=true or non-empty forceEdges
        'mesh.reconcile', // step-up required when forceRelink=true or non-empty forceEdges
        'pool.scale', // step-up required when raising maxTotal
      ]);

      const NON_STEP_UP_MUTATIONS = new Set<string>([
        'env.enroll',
        'env.renew',
        'env.endpoint.probe',
        'onboard.revoke_batch',
        'pool.heartbeat',
        'canary.run',
      ]);

      const READ_ONLY_OPS = new Set<string>([
        'system.health',
        'auth.status',
        'schema.get',
        'overview.get',
        'env.list',
        'env.get',
        'mesh.get',
        'mesh.policy.get',
        'mesh.policy.preview',
        'mesh.policy.history',
        'mesh.explain',
        'onboard.session.get',
        'onboard.policy.get',
        'device.list',
        'device.blast_radius',
        'device.explain',
        'device.link.list',
        'session.protected.list',
        'worker.token.list',
        'recipe.list',
        'pool.list',
        'token.list',
        'hub.doctor',
        'hub.metrics',
        'audit.list',
      ]);

      const buckets = [
        STEP_UP_OPS,
        CONDITIONAL_STEP_UP_OPS,
        NON_STEP_UP_MUTATIONS,
        READ_ONLY_OPS,
      ];
      const allClassified = new Set<string>();
      for (const bucket of buckets) {
        for (const id of bucket) {
          assert.equal(allClassified.has(id), false, `Operation "${id}" classified in multiple buckets`);
          allClassified.add(id);
        }
      }

      const catalogOps = OPERATION_CATALOG;
      const registryOps = core.registry.listDescriptors();
      assert.equal(
        registryOps.length,
        catalogOps.length,
        'OperationRegistry and OPERATION_CATALOG must have identical operation counts',
      );

      for (const op of registryOps) {
        assert.equal(
          allClassified.has(op.id),
          true,
          `Unclassified operation "${op.id}" detected! Classify it in the step-up audit guard test.`,
        );
        if (STEP_UP_OPS.has(op.id)) {
          assert.equal(op.mutating, true, `${op.id} in STEP_UP_OPS must be mutating`);
          assert.equal(op.stepUpRequired, true, `${op.id} in STEP_UP_OPS must have stepUpRequired: true`);
        } else if (CONDITIONAL_STEP_UP_OPS.has(op.id)) {
          assert.equal(op.mutating, true, `${op.id} in CONDITIONAL_STEP_UP_OPS must be mutating`);
        } else if (NON_STEP_UP_MUTATIONS.has(op.id)) {
          assert.equal(op.mutating, true, `${op.id} in NON_STEP_UP_MUTATIONS must be mutating`);
          assert.notEqual(op.stepUpRequired, true, `${op.id} has stepUpRequired: true; move to STEP_UP_OPS`);
        } else if (READ_ONLY_OPS.has(op.id)) {
          assert.equal(op.mutating, false, `${op.id} in READ_ONLY_OPS must not be mutating`);
          assert.notEqual(op.stepUpRequired, true, `${op.id} is read-only and should not set stepUpRequired`);
        }
      }

      const registryIds = new Set(registryOps.map((o) => o.id));
      for (const id of allClassified) {
        assert.equal(
          registryIds.has(id),
          true,
          `Stale operation "${id}" in step-up classification allowlist is no longer registered`,
        );
      }
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-4 (ATK-06): /audit/stream SSE immediately terminates on browser logout, CLI logout/revoke, admin.sock token.revoke, step-up rotation, and session expiry with ZERO post-revoke events', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-4-');
    let nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      sessionAbsoluteTtlSeconds: 7 * 86400,
      sessionIdleTtlSeconds: 3600,
      stepUpTtlSeconds: 600,
    });
    const ownerIp = '100.64.14.10';
    const agentIp = '100.64.14.20';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-sse',
        nodeName: 'owner-sse.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-node-sse',
        nodeName: 'agent-sse.example.ts.net',
        nodeTags: ['tag:orchestrator'],
        userLogin: null,
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois, nowFn: () => nowMs });
    const passkey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath!);
      assert.ok(adminSock);

      // 1. Browser session SSE -> logout immediately closes stream; 0 post-logout events
      const reg1 = await registerPasskey(sock, config, passkey, ownerIp);
      const browserSse = await openAuditSseStream(sock, {
        'x-forwarded-for': ownerIp,
        cookie: reg1.cookie,
      });
      server.audit.record({ actor: 'test', action: 'pre.logout.browser', outcome: 'ok' });
      assert.equal(
        await waitForCondition(() =>
          browserSse.events.some((e) => e.data['action'] === 'pre.logout.browser'),
        ),
        true,
      );

      const logoutRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/logout',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': reg1.csrfToken,
          cookie: reg1.cookie,
        },
        body: {},
      });
      assert.equal(logoutRes.status, 200);
      await Promise.race([
        browserSse.closed,
        new Promise((_, rej) => setTimeout(() => rej(new Error('Browser SSE did not close on logout')), 2000)),
      ]);
      server.audit.record({ actor: 'test', action: 'post.logout.browser', outcome: 'ok' });
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(
        browserSse.events.some((e) => e.data['action'] === 'post.logout.browser'),
        false,
        'Browser SSE must receive ZERO events after logout',
      );

      // 2. t3s_ CLI session SSE -> logout immediately closes stream; 0 post-logout events
      const cliSess = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: passkey.credentialId,
        nodeStableId: 'owner-node-sse',
        nodeName: 'owner-sse.example.ts.net',
        peerIp: ownerIp,
      });
      const cliSse = await openAuditSseStream(sock, {
        'x-forwarded-for': ownerIp,
        authorization: `Bearer ${cliSess.rawToken}`,
      });
      server.audit.record({ actor: 'test', action: 'pre.logout.cli', outcome: 'ok' });
      assert.equal(
        await waitForCondition(() =>
          cliSse.events.some((e) => e.data['action'] === 'pre.logout.cli'),
        ),
        true,
      );
      const cliLogout = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/logout',
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${cliSess.rawToken}` },
        body: {},
      });
      assert.equal(cliLogout.status, 200);
      await Promise.race([
        cliSse.closed,
        new Promise((_, rej) => setTimeout(() => rej(new Error('CLI SSE did not close on logout')), 2000)),
      ]);
      server.audit.record({ actor: 'test', action: 'post.logout.cli', outcome: 'ok' });
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(
        cliSse.events.some((e) => e.data['action'] === 'post.logout.cli'),
        false,
        'CLI SSE must receive ZERO events after logout',
      );

      // 3. t3h_ agent token SSE -> revoke via admin.sock immediately closes stream; 0 post-revoke events
      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const minted = await adminClient.request<{ token: string; record: { id: string } }>({
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'sse-agent',
          bindingType: 'stable_id',
          bindingValue: 'agent-node-sse',
          preset: 'readonly',
        },
      });
      const agentSse = await openAuditSseStream(sock, {
        'x-forwarded-for': agentIp,
        authorization: `Bearer ${minted.token}`,
      });
      server.audit.record({ actor: 'test', action: 'pre.revoke.agent', outcome: 'ok' });
      assert.equal(
        await waitForCondition(() =>
          agentSse.events.some((e) => e.data['action'] === 'pre.revoke.agent'),
        ),
        true,
      );
      await adminClient.request({
        method: 'DELETE',
        path: `/hub/api/v1/tokens/${encodeURIComponent(minted.record.id)}`,
      });
      await Promise.race([
        agentSse.closed,
        new Promise((_, rej) => setTimeout(() => rej(new Error('Agent SSE did not close on admin.sock revoke')), 2000)),
      ]);
      server.audit.record({ actor: 'test', action: 'post.revoke.agent', outcome: 'ok' });
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(
        agentSse.events.some((e) => e.data['action'] === 'post.revoke.agent'),
        false,
        'Agent SSE must receive ZERO events after admin.sock revoke',
      );

      // 4. Expired session (TTL elapsed without explicit logout) -> pre-write guard closes stream & delivers 0 events
      const expCliSess = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: passkey.credentialId,
        nodeStableId: 'owner-node-sse',
        nodeName: 'owner-sse.example.ts.net',
        peerIp: ownerIp,
      });
      const expSse = await openAuditSseStream(sock, {
        'x-forwarded-for': ownerIp,
        authorization: `Bearer ${expCliSess.rawToken}`,
      });
      // Advance clock past idle TTL (3600s)
      nowMs += 4000 * 1000;
      server.audit.record({ actor: 'test', action: 'post.expiry.event', outcome: 'ok' });
      await Promise.race([
        expSse.closed,
        new Promise((_, rej) => setTimeout(() => rej(new Error('Expired SSE did not close on emit')), 2000)),
      ]);
      assert.equal(
        expSse.events.some((e) => e.data['action'] === 'post.expiry.event'),
        false,
        'Expired SSE must receive ZERO post-expiry events',
      );

      // 5. Session rotation via step-up/verify immediately closes old session SSE stream; 0 post-rotation events
      const rotOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/options',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': '1',
        },
        body: {},
      });
      assert.equal(rotOpt.status, 200);
      const rotLogin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': '1',
        },
        body: {
          challengeId: rotOpt.json?.['challengeId'],
          response: passkey.createAuthenticationResponse({
            challenge: (rotOpt.json?.['options'] as { challenge: string }).challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(rotLogin.status, 200);
      const rotCookie = extractCookiePair(rotLogin.headers['set-cookie']);
      const rotCsrf = String(rotLogin.json?.['csrfToken'] ?? '');
      const rotSse = await openAuditSseStream(sock, {
        'x-forwarded-for': ownerIp,
        cookie: rotCookie,
      });
      const stepOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/options',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': rotCsrf,
          cookie: rotCookie,
        },
        body: {},
      });
      assert.equal(stepOpt.status, 200);
      const stepVer = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/verify',
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': rotCsrf,
          cookie: rotCookie,
        },
        body: {
          challengeId: stepOpt.json?.['challengeId'],
          response: passkey.createAuthenticationResponse({
            challenge: (stepOpt.json?.['options'] as { challenge: string }).challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(stepVer.status, 200);
      await Promise.race([
        rotSse.closed,
        new Promise((_, rej) => setTimeout(() => rej(new Error('Rotated session SSE did not close on step-up')), 2000)),
      ]);
      server.audit.record({ actor: 'test', action: 'post.stepup.rotation', outcome: 'ok' });
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(
        rotSse.events.some((e) => e.data['action'] === 'post.stepup.rotation'),
        false,
        'Old session SSE must receive ZERO events after step-up rotation',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-5 (ATK-03): defeats sequential AND concurrent multi-challenge bootstrap registration races', async () => {
    const tmpDir = makeTempDir('t3-hub-p1-5-');
    const ownerIp = '100.64.15.10';

    // Part A: Sequential 2-challenge bootstrap race
    const cfgSeq = makeTestConfig(path.join(tmpDir, 'seq'));
    fs.mkdirSync(path.join(tmpDir, 'seq'), { recursive: true });
    const whoisSeq = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-p15',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: cfgSeq.ownerLogin,
        capMap: { [cfgSeq.adminCapability!]: [{}] },
      },
    });
    const srvSeq = new HubServer({ config: cfgSeq, whois: whoisSeq });

    // Part B: Concurrent Promise.all 2-challenge bootstrap race
    const cfgConc = makeTestConfig(path.join(tmpDir, 'conc'));
    fs.mkdirSync(path.join(tmpDir, 'conc'), { recursive: true });
    const srvConc = new HubServer({ config: cfgConc, whois: whoisSeq });

    try {
      const sockSeq = await srvSeq.listenUnix(cfgSeq.socketPath);
      const headersSeq = {
        'x-forwarded-for': ownerIp,
        origin: cfgSeq.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };
      const pk1 = new VirtualPasskey();
      const pk2 = new VirtualPasskey();

      // Issue 2 bootstrap challenges while count === 0
      const opt1 = await unixRequest(sockSeq, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: headersSeq,
        body: { bootstrapToken: cfgSeq.bootstrapToken, label: 'Key 1' },
      });
      const opt2 = await unixRequest(sockSeq, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: headersSeq,
        body: { bootstrapToken: cfgSeq.bootstrapToken, label: 'Key 2' },
      });
      assert.equal(opt1.status, 200);
      assert.equal(opt2.status, 200);

      // Complete challenge #1 -> count becomes 1
      const ver1 = await unixRequest(sockSeq, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/verify',
        headers: headersSeq,
        body: {
          challengeId: opt1.json?.['challengeId'],
          response: pk1.createRegistrationResponse({
            challenge: (opt1.json?.['options'] as { challenge: string }).challenge,
            origin: cfgSeq.origin,
            rpId: cfgSeq.rpId,
          }),
        },
      });
      assert.equal(ver1.status, 200);
      assert.equal(srvSeq.db.countWebAuthnCredentials(), 1);

      // Submit challenge #2 with NO cookie -> MUST be rejected (401 webauthn_session_required), count stays 1!
      const ver2 = await unixRequest(sockSeq, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/verify',
        headers: headersSeq,
        body: {
          challengeId: opt2.json?.['challengeId'],
          response: pk2.createRegistrationResponse({
            challenge: (opt2.json?.['options'] as { challenge: string }).challenge,
            origin: cfgSeq.origin,
            rpId: cfgSeq.rpId,
          }),
        },
      });
      assert.equal(ver2.status, 401);
      assert.equal(ver2.json?.['error'], 'webauthn_session_required');
      assert.equal(srvSeq.db.countWebAuthnCredentials(), 1);

      // Part B: Concurrent Promise.all race on fresh hub
      const sockConc = await srvConc.listenUnix(cfgConc.socketPath);
      const headersConc = {
        'x-forwarded-for': ownerIp,
        origin: cfgConc.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };
      const cPk1 = new VirtualPasskey();
      const cPk2 = new VirtualPasskey();

      const cOpt1 = await unixRequest(sockConc, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: headersConc,
        body: { bootstrapToken: cfgConc.bootstrapToken, label: 'Race Key 1' },
      });
      const cOpt2 = await unixRequest(sockConc, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: headersConc,
        body: { bootstrapToken: cfgConc.bootstrapToken, label: 'Race Key 2' },
      });
      assert.equal(cOpt1.status, 200);
      assert.equal(cOpt2.status, 200);

      const [rA, rB] = await Promise.all([
        unixRequest(sockConc, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/register/verify',
          headers: headersConc,
          body: {
            challengeId: cOpt1.json?.['challengeId'],
            response: cPk1.createRegistrationResponse({
              challenge: (cOpt1.json?.['options'] as { challenge: string }).challenge,
              origin: cfgConc.origin,
              rpId: cfgConc.rpId,
            }),
          },
        }),
        unixRequest(sockConc, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/register/verify',
          headers: headersConc,
          body: {
            challengeId: cOpt2.json?.['challengeId'],
            response: cPk2.createRegistrationResponse({
              challenge: (cOpt2.json?.['options'] as { challenge: string }).challenge,
              origin: cfgConc.origin,
              rpId: cfgConc.rpId,
            }),
          },
        }),
      ]);
      const raceStatuses = [rA.status, rB.status].sort((a, b) => a - b);
      assert.deepEqual(raceStatuses, [200, 401], 'Concurrent bootstrap race must allow exactly ONE passkey');
      assert.equal(srvConc.db.countWebAuthnCredentials(), 1);
    } finally {
      await srvSeq.close();
      await srvConc.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-1 (ATK-07): WebAuthn verify errors return uniform 403 with zero 500 or internal leakage across UV=false, wrong origin, wrong rpId, expired challenge, signCount rollback, and unknown credentialId', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-1-');
    let nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      authRateLimitPerMin: 100,
      authFailLimitPerMin: 100,
    });
    const ownerIp = '100.64.21.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-p21',
        nodeName: 'owner-p21.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({ config, whois, nowFn: () => nowMs });
    const passkey = new VirtualPasskey();
    const unknownPasskey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };

      // Register passkey and advance stored signCount to 5 so rollback is testable
      await registerPasskey(sock, config, passkey, ownerIp);
      server.db.updateWebAuthnCredentialCounter(passkey.credentialId, 5);

      const startLoginChallenge = async () => {
        const res = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/options',
          headers: csrfHeaders,
          body: {},
        });
        assert.equal(res.status, 200);
        return {
          challengeId: String(res.json?.['challengeId']),
          challenge: (res.json?.['options'] as { challenge: string }).challenge,
        };
      };

      const expectedBody = {
        error: 'webauthn_auth_failed',
        message: 'Passkey authentication verification failed',
      };

      // 1. UV=false
      const c1 = await startLoginChallenge();
      const rUv = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: csrfHeaders,
        body: {
          challengeId: c1.challengeId,
          response: passkey.createAuthenticationResponse({
            challenge: c1.challenge,
            origin: config.origin,
            rpId: config.rpId,
            userVerified: false,
          }),
        },
      });
      assert.equal(rUv.status, 403);
      assert.deepEqual(rUv.json, expectedBody);

      // 2. Wrong origin
      const c2 = await startLoginChallenge();
      const rOrigin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: csrfHeaders,
        body: {
          challengeId: c2.challengeId,
          response: passkey.createAuthenticationResponse({
            challenge: c2.challenge,
            origin: 'https://evil.example.com',
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(rOrigin.status, 403);
      assert.deepEqual(rOrigin.json, expectedBody);

      // 3. Wrong rpId
      const c3 = await startLoginChallenge();
      const rRpId = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: csrfHeaders,
        body: {
          challengeId: c3.challengeId,
          response: passkey.createAuthenticationResponse({
            challenge: c3.challenge,
            origin: config.origin,
            rpId: 'wrong.example.ts.net',
          }),
        },
      });
      assert.equal(rRpId.status, 403);
      assert.deepEqual(rRpId.json, expectedBody);

      // 4. signCount rollback (stored counter is 5, passkey internal counter is 4 < 5!)
      const c4 = await startLoginChallenge();
      const rRollback = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: csrfHeaders,
        body: {
          challengeId: c4.challengeId,
          response: passkey.createAuthenticationResponse({
            challenge: c4.challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(rRollback.status, 403);
      assert.deepEqual(rRollback.json, expectedBody);

      // 5. Unknown credentialId
      const c5 = await startLoginChallenge();
      const rUnknown = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: csrfHeaders,
        body: {
          challengeId: c5.challengeId,
          response: unknownPasskey.createAuthenticationResponse({
            challenge: c5.challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(rUnknown.status, 403);
      assert.deepEqual(rUnknown.json, expectedBody);

      // 6. Expired challenge
      const c6 = await startLoginChallenge();
      nowMs += 3 * 60 * 1000;
      const rExpired = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/verify',
        headers: csrfHeaders,
        body: {
          challengeId: c6.challengeId,
          response: passkey.createAuthenticationResponse({
            challenge: c6.challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(rExpired.status, 403);
      assert.deepEqual(rExpired.json, expectedBody);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-2 (ATK-16): raw HTTP/1.1 request with duplicate Authorization headers returns 400 ambiguous_auth_credentials', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-2-');
    const config = makeTestConfig(tmpDir);
    const ownerIp = '100.64.22.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-p22',
        nodeName: 'owner-p22.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({ config, whois });

    try {
      const sock = await server.listenUnix(config.socketPath);
      const rawResponse = await new Promise<string>((resolve, reject) => {
        const client = net.createConnection(sock);
        let data = '';
        client.on('connect', () => {
          client.write(
            'GET /hub/api/v1/overview HTTP/1.1\r\n' +
              'Host: t3-hub.example.ts.net\r\n' +
              `X-Forwarded-For: ${ownerIp}\r\n` +
              'Authorization: Bearer t3h_0000000000000001.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n' +
              'Authorization: Bearer t3h_0000000000000002.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\r\n' +
              'Connection: close\r\n\r\n',
          );
        });
        client.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        client.on('end', () => resolve(data));
        client.on('error', reject);
      });

      const [headerPart, bodyPart] = rawResponse.split('\r\n\r\n');
      assert.ok(headerPart?.startsWith('HTTP/1.1 400'), `Expected HTTP/1.1 400, got: ${headerPart}`);
      const parsed = JSON.parse(bodyPart ?? '{}') as Record<string, unknown>;
      assert.equal(parsed['error'], 'ambiguous_auth_credentials');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-3 (ATK-09): IPv4-mapped IPv6 forms share the exact same canonical IPv4 rate-limit bucket', async () => {
    // Direct canonicalization checks
    assert.equal(extractRightmostForwardedIp('::ffff:100.64.10.1'), '100.64.10.1');
    assert.equal(extractRightmostForwardedIp('0::ffff:100.64.10.1'), '100.64.10.1');
    assert.equal(extractRightmostForwardedIp('0000::ffff:100.64.10.1'), '100.64.10.1');
    assert.equal(extractRightmostForwardedIp('::ffff:6440:0a01'), '100.64.10.1');
    assert.equal(canonicalizePeerIp('2001:0DB8:0000:0000::0001'), '2001:db8::1');

    const tmpDir = makeTempDir('t3-hub-p2-3-');
    const config = makeTestConfig(tmpDir, { authRateLimitPerMin: 2 });
    const ownerIp = '100.64.10.1';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-p23',
        nodeName: 'owner-p23.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({ config, whois });

    try {
      const sock = await server.listenUnix(config.socketPath);
      const baseHeaders = {
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };

      // Exhaust per-IP limit (2/min) using dotted IPv4
      for (let i = 0; i < 2; i++) {
        const res = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/options',
          headers: { ...baseHeaders, 'x-forwarded-for': ownerIp },
          body: {},
        });
        assert.equal(res.status, 409); // no passkeys registered, consumes bucket slot
      }

      // Every IPv4-mapped IPv6 alias MUST immediately hit 429 in the same bucket!
      for (const alias of [
        '::ffff:100.64.10.1',
        '0::ffff:100.64.10.1',
        '0000::ffff:100.64.10.1',
        '::ffff:6440:0a01',
      ]) {
        const res = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/options',
          headers: { ...baseHeaders, 'x-forwarded-for': alias },
          body: {},
        });
        assert.equal(res.status, 429, `IPv4-mapped alias ${alias} must hit 429 in same bucket`);
        assert.equal(res.json?.['error'], 'rate_limited');
      }
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-4 (ATK-04): zero cookie whitespace parser differential across /overview, /cli/start, mixed Cookie+Bearer, and duplicate cookie checks', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-4-');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
    });
    const ownerIp = '100.64.24.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-p24',
        nodeName: 'owner-p24.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({ config, whois });
    const passkey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath!);
      assert.ok(adminSock);

      const reg = await registerPasskey(sock, config, passkey, ownerIp);
      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const minted = await adminClient.request<{ token: string }>({
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'p24-agent',
          bindingType: 'owner_login',
          bindingValue: config.ownerLogin,
          preset: 'readonly',
        },
      });

      const whitespaceCookie = `${SESSION_COOKIE_NAME} =${reg.rawToken}`;

      // 1. /overview recognizes the cookie consistently
      const ov = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp, cookie: whitespaceCookie },
      });
      assert.equal(ov.status, 200);

      // 2. POST /auth/cli/start MUST reject with 400 (NEVER bypass!)
      const verifierHash = crypto.createHash('sha256').update('test-verifier').digest('hex');
      const cliStart = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/start',
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-cli': '1',
          cookie: whitespaceCookie,
        },
        body: { verifierHash },
      });
      assert.equal(cliStart.status, 400);
      assert.equal(cliStart.json?.['error'], 'cookie_forbidden_on_cli_ceremony');

      // 3. Mixed whitespace Cookie + Bearer MUST reject with 400 (NEVER bypass!)
      const mixed = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': ownerIp,
          cookie: whitespaceCookie,
          authorization: `Bearer ${minted.token}`,
        },
      });
      assert.equal(mixed.status, 400);
      assert.equal(mixed.json?.['error'], 'ambiguous_auth_credentials');

      // 4. Duplicate normal + whitespace cookie MUST reject with 400
      const dup = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': ownerIp,
          cookie: `${SESSION_COOKIE_NAME}=aaaaaaaaaaaaaaaaaaaa; ${whitespaceCookie}`,
        },
      });
      assert.equal(dup.status, 400);
      assert.equal(dup.json?.['error'], 'duplicate_session_cookie');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-5 (ATK-02, ATK-13): uniform 403 across all 4 WhoIs denial classes, per-IP WhoIs denial throttle, and ownerLogin=null for agent tokens', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-5-');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      authRateLimitPerMin: 4,
    });
    const ownerIp = '100.64.25.10';
    const unknownIp = '203.0.113.99';
    const taggedIp = '100.64.25.20';
    const wrongOwnerIp = '100.64.25.30';
    const noCapIp = '100.64.25.40';

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-p25',
        nodeName: 'owner-p25.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [taggedIp]: {
        peerIp: taggedIp,
        nodeStableId: 'tagged-node-p25',
        nodeName: 'agent-p25.example.ts.net',
        nodeTags: ['tag:orchestrator'],
        userLogin: null,
        capMap: {},
      },
      [wrongOwnerIp]: {
        peerIp: wrongOwnerIp,
        nodeStableId: 'other-user-node',
        nodeName: 'other.example.ts.net',
        nodeTags: [],
        userLogin: 'stranger@example.com',
        capMap: { [config.adminCapability!]: [{}] },
      },
      [noCapIp]: {
        peerIp: noCapIp,
        nodeStableId: 'owner-nocap-node',
        nodeName: 'nocap.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    const passkey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath!);
      assert.ok(adminSock);

      const ownerReg = await registerPasskey(sock, config, passkey, ownerIp);

      // 1. All 4 WhoIs denial classes return IDENTICAL 403 body with no reason oracle
      const expectedDeny = { error: 'forbidden', message: 'Forbidden' };
      for (const ip of [unknownIp, taggedIp, wrongOwnerIp, noCapIp]) {
        const res = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: { 'x-forwarded-for': ip },
        });
        assert.equal(res.status, 403, `Expected 403 for ${ip}`);
        assert.deepEqual(res.json, expectedDeny, `Expected uniform 403 body for ${ip}`);
      }

      // Detailed granular reasons are preserved in audit_log
      const auditDetails = server.audit
        .list({ limit: 50 })
        .filter((r) => r.outcome === 'denied')
        .map((r) => r.detail_json);
      for (const expectedReason of [
        'whois_not_found',
        'tagged_node_forbidden',
        'owner_login_mismatch',
        'missing_admin_capability',
      ]) {
        assert.ok(
          auditDetails.some((d) => d.includes(expectedReason)),
          `Audit log must retain detailed denial reason "${expectedReason}"`,
        );
      }

      // 2. Repeated unknown-IP probes hit per-IP 429 throttling without affecting legitimate owner
      let hit429 = false;
      for (let i = 0; i < 8; i++) {
        const r = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: { 'x-forwarded-for': unknownIp },
        });
        if (r.status === 429) hit429 = true;
      }
      assert.equal(hit429, true, 'Repeated WhoIs denials from unknown IP must hit 429');

      const ownerStillOk = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp, cookie: ownerReg.cookie },
      });
      assert.equal(ownerStillOk.status, 200, 'Owner IP must remain unaffected by unknown-IP WhoIs denials');

      // 3. GET /auth/whoami and /auth/status with t3h_ agent token return ownerLogin: null (zero email PII leak)
      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const minted = await adminClient.request<{ token: string }>({
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'scoped-agent-p25',
          bindingType: 'stable_id',
          bindingValue: 'tagged-node-p25',
          preset: 'readonly',
        },
      });

      for (const statusPath of ['/hub/api/v1/auth/whoami', '/hub/api/v1/auth/status']) {
        const res = await unixRequest(sock, {
          path: statusPath,
          headers: {
            'x-forwarded-for': taggedIp,
            authorization: `Bearer ${minted.token}`,
          },
        });
        assert.equal(res.status, 200);
        assert.equal(res.json?.['authKind'], 'agent-token');
        assert.equal(res.json?.['ownerLogin'], null, `${statusPath} must not leak ownerLogin to agent tokens`);
        assert.equal(res.text.includes(config.ownerLogin), false);
      }
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-6 (ATK-22): empty nodeStableId fails closed when sessionBindNode=true, WebAuthnService rejects missing/bad masterKey, and CLI login --step-up revokes prior CLI session', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-6-');
    const config = makeTestConfig(tmpDir, {
      sessionBindNode: true,
      allowLoopbackForTests: true,
    });
    const db = new HubDatabase(config.dbPath, config.masterKey);
    const passkey = new VirtualPasskey();

    try {
      // 1. WebAuthnService constructor MUST throw when masterKey is missing or wrong length (no SHA256 fallback)
      assert.throws(
        () =>
          new WebAuthnService(db, {
            ...config,
            masterKey: undefined as unknown as Buffer,
          } as WebAuthnServiceConfig),
        /requires a 32-byte masterKey/i,
      );
      assert.throws(
        () =>
          new WebAuthnService(db, {
            ...config,
            masterKey: Buffer.alloc(16, 1),
          }),
        /requires a 32-byte masterKey/i,
      );

      // 2. Empty/missing nodeStableId MUST fail closed (403 missing_node_identity) when sessionBindNode=true
      const wa = new WebAuthnService(db, config);
      const regOpt = await wa.startRegistration({
        ownerLogin: config.ownerLogin,
        bootstrapToken: config.bootstrapToken ?? undefined,
        activeSession: null,
      });
      await assert.rejects(
        () =>
          wa.finishRegistration({
            ownerLogin: config.ownerLogin,
            challengeId: regOpt.challengeId,
            response: passkey.createRegistrationResponse({
              challenge: regOpt.options.challenge,
              origin: config.origin,
              rpId: config.rpId,
            }),
            context: { nodeStableId: '' },
          }),
        (err: unknown) => {
          const e = err as { code?: string; statusCode?: number };
          return e.code === 'missing_node_identity' && e.statusCode === 403;
        },
      );
      // Credential must NOT have been orphaned by failed node-bound session creation
      assert.equal(db.countWebAuthnCredentials(), 0);

      assert.throws(
        () =>
          wa.createCliSession({
            ownerLogin: config.ownerLogin,
            credentialId: 'cred-1',
            nodeStableId: '',
            nodeName: 'cli.example.ts.net',
          }),
        (err: unknown) => {
          const e = err as { code?: string; statusCode?: number };
          return e.code === 'missing_node_identity' && e.statusCode === 403;
        },
      );
    } finally {
      db.close();
    }

    // 3. CLI `login --step-up` revokes the previous CLI session server-side (zero orphan sessions)
    const cliDir = path.join(tmpDir, 'cli-step-up');
    const fakeHome = path.join(cliDir, 'home');
    fs.mkdirSync(fakeHome, { recursive: true });
    const cliCfg = makeTestConfig(cliDir, {
      allowLoopbackForTests: true,
      sessionBindNode: true,
    });
    const cliIp = '100.64.26.10';
    const whois = {
      async lookup() {
        return {
          peerIp: cliIp,
          nodeStableId: 'owner-cli-node-p26',
          nodeName: 'owner-cli.example.ts.net',
          nodeTags: [],
          userLogin: cliCfg.ownerLogin,
          capMap: { [cliCfg.adminCapability!]: [{}] },
        };
      },
    };
    const server = new HubServer({ config: cliCfg, whois });
    const cliPk = new VirtualPasskey();

    try {
      const addr = await server.listenLoopbackForTests(0);
      // Front-end proxy that injects X-Forwarded-For just like tailscale serve
      const proxy = http.createServer((req, res) => {
        const fwd = http.request(
          {
            hostname: '127.0.0.1',
            port: addr.port,
            path: req.url,
            method: req.method,
            headers: {
              ...req.headers,
              'x-forwarded-for': cliIp,
            },
          },
          (upRes) => {
            res.writeHead(upRes.statusCode ?? 500, upRes.headers);
            upRes.pipe(res);
          },
        );
        req.pipe(fwd);
      });
      await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve));
      const proxyAddr = proxy.address() as net.AddressInfo;
      const hubUrl = `http://127.0.0.1:${proxyAddr.port}`;

      try {
        // Seed passkey + browser session (for approving CLI login) + existing old CLI session saved in fakeHome
        const seedReg = await server.webauthn.startRegistration({
          ownerLogin: cliCfg.ownerLogin,
          bootstrapToken: cliCfg.bootstrapToken ?? undefined,
          activeSession: null,
        });
        const regDone = await server.webauthn.finishRegistration({
          ownerLogin: cliCfg.ownerLogin,
          challengeId: seedReg.challengeId,
          response: cliPk.createRegistrationResponse({
            challenge: seedReg.options.challenge,
            origin: cliCfg.origin,
            rpId: cliCfg.rpId,
          }),
          context: { nodeStableId: 'owner-cli-node-p26', nodeName: 'owner-cli.example.ts.net', peerIp: cliIp },
        });
        const oldCliSess = server.webauthn.createCliSession({
          ownerLogin: cliCfg.ownerLogin,
          credentialId: cliPk.credentialId,
          nodeStableId: 'owner-cli-node-p26',
          nodeName: 'owner-cli.example.ts.net',
          peerIp: cliIp,
        });
        const envMap = { HOME: fakeHome };
        saveCliSessionToken(
          oldCliSess.rawToken,
          {
            url: hubUrl,
            sessionId: oldCliSess.session.id,
            idleExpiresAt: oldCliSess.session.expires_at,
            absoluteExpiresAt: oldCliSess.session.absolute_expires_at,
            elevatedUntil: oldCliSess.session.elevated_until,
            loggedInAt: new Date().toISOString(),
          },
          envMap,
        );

        // Spawn real CLI `t3-hub login --step-up --no-browser --url <hubUrl> --json`
        const child = spawn(
          process.execPath,
          [
            path.join(REPO_ROOT, 'src', 'cli.ts'),
            'login',
            '--step-up',
            '--no-browser',
            '--url',
            hubUrl,
            '--json',
          ],
          {
            cwd: REPO_ROOT,
            env: { ...process.env, HOME: fakeHome, T3_HUB_NO_BROWSER: '1' },
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        );

        let stdout = '';
        let stderr = '';
        let approved = false;
        child.stdout.on('data', (c: Buffer) => {
          stdout += c.toString('utf8');
        });
        child.stderr.on('data', (c: Buffer) => {
          stderr += c.toString('utf8');
          if (!approved) {
            const reqMatch = /#cli-login=([A-Za-z0-9-]+)/.exec(stderr);
            const codeMatch = /Confirmation code:\s*([A-Z0-9-]+)/.exec(stderr);
            if (reqMatch?.[1] && codeMatch?.[1]) {
              approved = true;
              server.webauthn.approveCliLogin({
                requestId: reqMatch[1],
                ownerLogin: cliCfg.ownerLogin,
                activeSession: regDone.session.session,
                userCode: codeMatch[1],
              });
            }
          }
        });

        const exitCode = await new Promise<number | null>((resolve, reject) => {
          child.on('error', reject);
          child.on('close', (code) => resolve(code));
        });
        assert.equal(exitCode, 0, `CLI login --step-up failed (exit ${exitCode}): ${stderr}`);
        const outJson = JSON.parse(stdout) as Record<string, unknown>;
        assert.equal(outJson['authenticated'], true);
        assert.equal(outJson['previousSessionRevoked'], true);

        // Old CLI session MUST now be revoked in DB!
        const oldRow = server.db.getWebAuthnSessionById(oldCliSess.session.id);
        assert.ok(oldRow?.revoked_at, 'Previous CLI session must be revoked server-side after login --step-up');

        // New CLI session token is saved and different from old token
        const newStoredTok = readStoredCliSessionToken(hubUrl, envMap);
        assert.ok(newStoredTok && newStoredTok.startsWith('t3s_'));
        assert.notEqual(newStoredTok, oldCliSess.rawToken);
      } finally {
        await new Promise<void>((resolve) => proxy.close(() => resolve()));
      }
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('endpoint step-up & adjacent-op guard: stale browser/CLI sessions cannot add/remove endpoints or force-relink mesh; elevated sessions, local-admin, and scoped t3h_ agent tokens behave safely', async () => {
    const tmpDir = makeTempDir('t3-hub-ep-stepup-');
    let nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      sessionAbsoluteTtlSeconds: 7 * 86400,
      sessionIdleTtlSeconds: 86400,
      stepUpTtlSeconds: 600,
      allowLoopbackForTests: false,
      allowedPublicHosts: ['alt-browser.example.dev', 'alt-cli.example.dev', 'alt-admin.example.dev'],
    });
    const ownerIp = '100.64.31.10';
    const agentIp = '100.64.31.20';
    const hostIp = '100.64.31.50';

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-ep-stepup',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-node-ep-stepup',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:orchestrator'],
        userLogin: null,
        capMap: {},
      },
      [hostIp]: {
        peerIp: hostIp,
        nodeStableId: 'host-a-stable-id',
        nodeName: 'host-a.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: {},
      },
    });

    const dnsLookup = async (hostname: string) => {
      if (hostname === 'host-a.example.ts.net' || hostname === 'host-a-alt.example.ts.net') {
        return [{ address: hostIp, family: 4 }];
      }
      if (hostname === 'host-b.example.ts.net') {
        return [{ address: '100.64.31.51', family: 4 }];
      }
      if (hostname.endsWith('.example.dev')) {
        return [{ address: '203.0.114.50', family: 4 }];
      }
      throw new Error(`ENOTFOUND ${hostname}`);
    };

    const server = new HubServer({ config, whois, dnsLookup, nowFn: () => nowMs });
    const passkey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath!);
      assert.ok(adminSock);

      const reg = await registerPasskey(sock, config, passkey, ownerIp);
      const staleCliSess = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: passkey.credentialId,
        nodeStableId: 'owner-node-ep-stepup',
        nodeName: 'owner.example.ts.net',
        peerIp: ownerIp,
      });

      // Seed offline environment (avoids upstream DPoP probe noise while verifying approval semantics)
      const kp1 = await generateDpopKeyPair();
      const envA = server.db.insertEnvironment({
        id: 'env-stepup-a',
        environmentId: 't3-env-stepup-a',
        label: 'host-a',
        primaryUrl: 'https://host-a.example.ts.net',
        transportClass: 'tailnet',
        tailscaleStableId: 'host-a-stable-id',
        serverVersion: '0.1.17',
        orchestrationProto: 2,
        lifecycle: 'persistent',
        trustTier: 'workstation',
        meshEnabled: true,
        status: 'active',
        dpopThumbprint: kp1.jkt,
        dpopPrivateJwk: kp1.privateJwk as unknown as Record<string, unknown>,
        dpopAccessToken: 'tok-stepup-a',
        dpopTokenExpiresAt: new Date(nowMs + 3600_000).toISOString(),
        dpopWindowExpiresAt: new Date(nowMs + 7 * 86400_000).toISOString(),
        online: false,
      });

      const existingApprovedEp = server.db.insertEnvironmentEndpoint({
        id: 'ep-approved-existing',
        envId: envA.id,
        url: 'https://alt-admin.example.dev',
        label: 'existing-approved',
        purpose: 'human',
        transportClass: 'public-https',
        priority: 30,
        approvalStatus: 'approved',
        approvedBy: config.ownerLogin,
      });

      // Mint scoped t3h_ agent token with env:write + read
      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const mintedAgent = await adminClient.request<{ token: string }>({
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'ep-stepup-agent',
          bindingType: 'stable_id',
          bindingValue: 'agent-node-ep-stepup',
          scopes: ['read', 'env:write'],
        },
      });

      // Advance clock 15m (> 10m stepUpTtlSeconds) -> browser & CLI sessions become stale
      nowMs += 15 * 60 * 1000;

      const staleBrowserHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': reg.csrfToken,
        cookie: reg.cookie,
      };
      const staleCliHeaders = {
        'x-forwarded-for': ownerIp,
        authorization: `Bearer ${staleCliSess.rawToken}`,
      };

      const endpointsBefore = server.db.listEnvironmentEndpoints(envA.id).length;

      // 1. Stale browser & CLI sessions MUST get 403 step_up_required on env.endpoint.add
      for (const [label, headers] of [
        ['browser', staleBrowserHeaders],
        ['cli', staleCliHeaders],
      ] as const) {
        const addRes = await unixRequest(sock, {
          method: 'POST',
          path: `/hub/api/v1/environments/${envA.id}/endpoints`,
          headers,
          body: { url: 'https://alt-browser.example.dev', purpose: 'human' },
        });
        assert.equal(addRes.status, 403, `Stale ${label} session must be blocked on env.endpoint.add: ${addRes.text}`);
        assert.equal(addRes.json?.['error'], 'step_up_required');

        // Adjacent op: env.endpoint.remove must also require step-up
        const remRes = await unixRequest(sock, {
          method: 'DELETE',
          path: `/hub/api/v1/environments/${envA.id}/endpoints/${existingApprovedEp.id}`,
          headers,
          body: {},
        });
        assert.equal(remRes.status, 403, `Stale ${label} session must be blocked on env.endpoint.remove: ${remRes.text}`);
        assert.equal(remRes.json?.['error'], 'step_up_required');

        // Adjacent ops: forceRelink / forceEdges on mesh.reconcile & env.reconcile require step-up
        for (const recCase of [
          { path: '/hub/api/v1/mesh/reconcile', body: { forceRelink: true } },
          { path: '/hub/api/v1/mesh/reconcile', body: { forceEdges: [{ sourceEnvId: envA.id, targetEnvId: 'env-other' }] } },
          { path: `/hub/api/v1/environments/${envA.id}/reconcile`, body: { forceRelink: true } },
          { path: `/hub/api/v1/environments/${envA.id}/reconcile`, body: { forceEdges: [{ sourceEnvId: envA.id, targetEnvId: 'env-other' }] } },
        ]) {
          const recRes = await unixRequest(sock, {
            method: 'POST',
            path: recCase.path,
            headers,
            body: recCase.body,
          });
          assert.equal(
            recRes.status,
            403,
            `Stale ${label} session must be blocked on ${recCase.path} with force flags: ${recRes.text}`,
          );
          assert.equal(recRes.json?.['error'], 'step_up_required');
        }
      }

      // Zero endpoints were added or removed by stale sessions
      assert.equal(server.db.listEnvironmentEndpoints(envA.id).length, endpointsBefore);

      // Non-mutating dryRun preview on env.endpoint.add and non-force mesh.reconcile still succeed for stale sessions
      const dryRunAdd = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints`,
        headers: staleBrowserHeaders,
        body: { url: 'https://alt-browser.example.dev', purpose: 'human', dryRun: true },
      });
      assert.equal(dryRunAdd.status, 200, `dryRun env.endpoint.add should succeed: ${dryRunAdd.text}`);
      assert.equal(dryRunAdd.json?.['dryRun'], true);

      const normalReconcile = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: staleBrowserHeaders,
        body: {},
      });
      assert.equal(normalReconcile.status, 200, `Non-force mesh.reconcile should succeed: ${normalReconcile.text}`);

      // 2. Defense-in-depth in HubCore.planAddEndpoint: even if called directly bypassing
      // OperationRegistry with an un-elevated passkey actor (isElevated: undefined), it NEVER approves!
      const directUnElevated = await server.core.execute<{
        endpoint: { id: string; approvalStatus: string; approvedBy: string | null };
      }>(
        'env.endpoint.add',
        { kind: 'passkey', id: config.ownerLogin, authenticated: true },
        { id: envA.id, url: 'https://alt-browser.example.dev', purpose: 'human' },
      );
      assert.equal(
        directUnElevated.endpoint.approvalStatus,
        'pending',
        'Direct HubCore call with missing isElevated must fail closed to pending',
      );
      assert.equal(directUnElevated.endpoint.approvedBy, null);
      server.db.deleteEnvironmentEndpoint(envA.id, directUnElevated.endpoint.id);

      // 3. Elevated browser session succeeds on env.endpoint.add with approvalStatus: 'approved',
      // and succeeds on env.endpoint.remove and forceRelink reconcile
      const stepOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/options',
        headers: staleBrowserHeaders,
        body: {},
      });
      assert.equal(stepOpt.status, 200);
      const stepVer = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/verify',
        headers: staleBrowserHeaders,
        body: {
          challengeId: stepOpt.json?.['challengeId'],
          response: passkey.createAuthenticationResponse({
            challenge: (stepOpt.json?.['options'] as { challenge: string }).challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(stepVer.status, 200);
      const elevatedBrowserHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': String(stepVer.json?.['csrfToken'] ?? ''),
        cookie: extractCookiePair(stepVer.headers['set-cookie']),
      };

      const browserAddOk = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints`,
        headers: elevatedBrowserHeaders,
        body: { url: 'https://alt-browser.example.dev', purpose: 'human' },
      });
      assert.equal(browserAddOk.status, 201, `Elevated browser add must succeed: ${browserAddOk.text}`);
      const browserEp = browserAddOk.json?.['endpoint'] as Record<string, unknown>;
      assert.equal(browserEp['approvalStatus'], 'approved');
      assert.equal(browserEp['approvedBy'], config.ownerLogin);

      const browserForceRecOk = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: elevatedBrowserHeaders,
        body: { forceRelink: true },
      });
      assert.equal(browserForceRecOk.status, 200, `Elevated browser forceRelink must succeed: ${browserForceRecOk.text}`);

      const browserRemoveOk = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/environments/${envA.id}/endpoints/${String(browserEp['id'])}`,
        headers: elevatedBrowserHeaders,
        body: {},
      });
      assert.equal(browserRemoveOk.status, 200, `Elevated browser remove must succeed: ${browserRemoveOk.text}`);

      // 4. Freshly elevated t3s_ CLI session succeeds on env.endpoint.add with approvalStatus: 'approved'
      const freshCliSess = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: passkey.credentialId,
        nodeStableId: 'owner-node-ep-stepup',
        nodeName: 'owner.example.ts.net',
        peerIp: ownerIp,
      });
      const elevatedCliHeaders = {
        'x-forwarded-for': ownerIp,
        authorization: `Bearer ${freshCliSess.rawToken}`,
      };
      const cliAddOk = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints`,
        headers: elevatedCliHeaders,
        body: { url: 'https://alt-cli.example.dev', purpose: 'human' },
      });
      assert.equal(cliAddOk.status, 201, `Elevated CLI add must succeed: ${cliAddOk.text}`);
      const cliEp = cliAddOk.json?.['endpoint'] as Record<string, unknown>;
      assert.equal(cliEp['approvalStatus'], 'approved');
      assert.equal(cliEp['approvedBy'], config.ownerLogin);

      // 5. Scoped t3h_ agent token succeeds on env.endpoint.add with approvalStatus: 'pending',
      // and calling env.endpoint.approve fails with 403
      const agentHeaders = {
        'x-forwarded-for': agentIp,
        authorization: `Bearer ${mintedAgent.token}`,
      };
      const agentAddOk = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints`,
        headers: agentHeaders,
        body: { url: 'https://host-a-alt.example.ts.net', purpose: 'mesh' },
      });
      assert.equal(agentAddOk.status, 201, `Agent token add must succeed: ${agentAddOk.text}`);
      const agentEp = agentAddOk.json?.['endpoint'] as Record<string, unknown>;
      assert.equal(agentEp['approvalStatus'], 'pending');
      assert.equal(agentEp['approvedBy'], null);

      const agentApproveDenied = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints/${String(agentEp['id'])}/approve`,
        headers: agentHeaders,
        body: {},
      });
      assert.equal(agentApproveDenied.status, 403);
      assert.equal(agentApproveDenied.json?.['error'], 'endpoint_approve_requires_owner_auth');

      // 6. local-admin (admin.sock) continues to work and creates approved endpoints
      const adminAddOk = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envA.id}/endpoints`,
        body: { url: 'https://alt-browser.example.dev', purpose: 'mesh' },
      });
      assert.equal(adminAddOk.status, 201, `local-admin add must succeed: ${adminAddOk.text}`);
      assert.equal((adminAddOk.json?.['endpoint'] as Record<string, unknown>)['approvalStatus'], 'approved');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('bounded rate-limit storage: rotating-IP floods strictly bound auth_rate_limits table and AgentTokenService.authFailBuckets while preserving active-attacker 429s, global buckets, and valid requests', async () => {
    const tmpDir = makeTempDir('t3-hub-bounded-rl-');
    let nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const maxDbBuckets = 40;
    const maxAgentBuckets = 40;
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      authRateLimitPerMin: 4,
      authFailLimitPerMin: 4,
      agentAuthFailLimitPerMin: 4,
      maxAuthRateLimitBuckets: maxDbBuckets,
      maxAgentAuthFailBuckets: maxAgentBuckets,
    });

    const ownerIp = '100.64.41.10';
    const legitAgentIp = '100.64.41.20';
    const activeWhoIsAttackerIp = '203.0.113.250';
    const activeAgentAttackerIp = '100.64.41.250';

    const whois = {
      async lookup(peerIp: string) {
        if (peerIp === ownerIp) {
          return {
            peerIp,
            nodeStableId: 'owner-node-bounded',
            nodeName: 'owner.example.ts.net',
            nodeTags: [],
            userLogin: config.ownerLogin,
            capMap: { [config.adminCapability!]: [{}] },
          };
        }
        if (peerIp === legitAgentIp) {
          return {
            peerIp,
            nodeStableId: 'agent-legit-bounded',
            nodeName: 'agent-legit.example.ts.net',
            nodeTags: ['tag:orchestrator'],
            userLogin: null,
            capMap: {},
          };
        }
        if (peerIp === activeAgentAttackerIp || peerIp.startsWith('100.64.88.')) {
          return {
            peerIp,
            nodeStableId: `agent-flood-${peerIp}`,
            nodeName: 'agent-flood.example.ts.net',
            nodeTags: ['tag:orchestrator'],
            userLogin: null,
            capMap: {},
          };
        }
        return null;
      },
    };

    const server = new HubServer({ config, whois, nowFn: () => nowMs });
    const passkey = new VirtualPasskey();

    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath!);
      assert.ok(adminSock);

      const ownerReg = await registerPasskey(sock, config, passkey, ownerIp);
      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const minted = await adminClient.request<{ token: string }>({
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'bounded-legit-agent',
          bindingType: 'stable_id',
          bindingValue: 'agent-legit-bounded',
          preset: 'readonly',
        },
      });
      const validAgentToken = minted.token;

      // Seed a global bucket to verify eviction NEVER drops :global buckets
      server.db.consumeAuthRateLimit('auth:worker_join:global', nowMs, 60_000, 100);

      // 1. Prime an active WhoIs-denied attacker IP to reach its per-IP limit (4/min)
      for (let i = 0; i < 4; i++) {
        const r = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: { 'x-forwarded-for': activeWhoIsAttackerIp },
        });
        assert.equal(r.status, 403);
      }
      const preFlood429 = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': activeWhoIsAttackerIp },
      });
      assert.equal(preFlood429.status, 429, 'Active WhoIs attacker must hit 429 before flood');

      // 2. Flood 150 distinct rotating public IPs against WhoIs-denied & unauth /workers/join
      for (let i = 1; i <= 150; i++) {
        const floodIp = `198.51.100.${(i % 250) + 1}`;
        const floodIp2 = `203.0.113.${(i % 240) + 1}`;
        const r1 = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: { 'x-forwarded-for': floodIp },
        });
        assert.equal(r1.status, 403);
        const r2 = await unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/workers/join',
          headers: { 'x-forwarded-for': floodIp2 },
          body: {},
        });
        assert.equal(r2.status, 403);
      }

      // Row count in auth_rate_limits MUST stay strictly <= maxDbBuckets!
      const dbRowCount = server.db.countAuthRateLimits();
      assert.ok(
        dbRowCount <= maxDbBuckets,
        `auth_rate_limits row count (${dbRowCount}) must stay strictly <= ${maxDbBuckets}`,
      );

      // Global bucket MUST still exist (never evicted by per-IP flood)
      const globalCheck = server.db.db
        .prepare('SELECT count FROM auth_rate_limits WHERE bucket_key = ?')
        .get('auth:worker_join:global') as unknown as { count?: number } | undefined;
      assert.equal(Number(globalCheck?.count ?? 0), 1, 'Global bucket must never be evicted');

      // Active WhoIs attacker MUST STILL hit 429 after rotating-IP flood!
      const postFlood429 = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': activeWhoIsAttackerIp },
      });
      assert.equal(
        postFlood429.status,
        429,
        'Active WhoIs attacker must still hit 429 after rotating-IP flood',
      );

      // Legitimate owner request MUST STILL return 200!
      const ownerOk = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp, cookie: ownerReg.cookie },
      });
      assert.equal(ownerOk.status, 200, `Legitimate owner must still return 200: ${ownerOk.text}`);

      // 3. Prime an active invalid-t3h_ attacker IP to hit 429 (limit = 4)
      for (let i = 0; i < 4; i++) {
        const r = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': activeAgentAttackerIp,
            authorization: `Bearer t3h_0123456789abcdef.${'x'.repeat(43)}`,
          },
        });
        assert.equal(r.status, 401);
      }
      const agentPreFlood429 = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': activeAgentAttackerIp,
          authorization: `Bearer t3h_0123456789abcdef.${'x'.repeat(43)}`,
        },
      });
      assert.equal(agentPreFlood429.status, 429, 'Active agent attacker must hit 429 before flood');

      // 4. Flood 150 distinct rotating IPs with invalid t3h_ tokens
      for (let i = 1; i <= 150; i++) {
        const rotIp = `100.64.88.${i}`;
        const r = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': rotIp,
            authorization: `Bearer t3h_fedcba9876543210.${'y'.repeat(43)}`,
          },
        });
        assert.equal(r.status, 401);
      }

      // AgentTokenService.authFailBuckets MUST stay strictly <= maxAgentBuckets!
      const mapCount = server.core.agentTokens.getAuthFailBucketCount();
      assert.ok(
        mapCount <= maxAgentBuckets,
        `AgentTokenService.authFailBuckets size (${mapCount}) must stay strictly <= ${maxAgentBuckets}`,
      );

      // Active single agent attacker MUST STILL hit 429 (including via IPv4-mapped IPv6 alias)!
      const agentPostFlood429 = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': `::ffff:${activeAgentAttackerIp}`,
          authorization: `Bearer t3h_0123456789abcdef.${'x'.repeat(43)}`,
        },
      });
      assert.equal(
        agentPostFlood429.status,
        429,
        'Active agent attacker must still hit 429 after rotating-IP flood',
      );

      // Valid t3h_ agent token MUST STILL succeed (200)!
      const validAgentOk = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': legitAgentIp,
          authorization: `Bearer ${validAgentToken}`,
        },
      });
      assert.equal(validAgentOk.status, 200, `Valid t3h_ token must still return 200: ${validAgentOk.text}`);

      // 5. Advance clock > 60s -> opportunistic pruning clears expired rows/entries on subsequent writes
      nowMs += 65_000;
      for (let i = 1; i <= 15; i++) {
        await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: { 'x-forwarded-for': `198.51.100.${i}` },
        });
        await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': `100.64.88.${i}`,
            authorization: `Bearer t3h_fedcba9876543210.${'z'.repeat(43)}`,
          },
        });
      }
      assert.ok(
        server.db.countAuthRateLimits() <= 20,
        `Expired DB rate-limit rows should be opportunistically pruned (got ${server.db.countAuthRateLimits()})`,
      );
      assert.ok(
        server.core.agentTokens.getAuthFailBucketCount() <= 20,
        `Expired agent fail buckets should be opportunistically pruned (got ${server.core.agentTokens.getAuthFailBucketCount()})`,
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
