import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CLI_SESSION_TOKEN_PREFIX,
  SESSION_COOKIE_NAME,
  WebAuthnService,
  verifyCsrfAndOrigin,
} from '../src/auth/webauthn.ts';
import {
  HubApiClient,
  clearCliSessionToken,
  readStoredCliSessionToken,
  resolveClientTransport,
  saveCliSessionToken,
} from '../src/client.ts';
import {
  DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS,
  DEFAULT_SESSION_IDLE_TTL_SECONDS,
  DEFAULT_STEP_UP_TTL_SECONDS,
  loadConfig,
} from '../src/config.ts';
import { CURRENT_SCHEMA_VERSION, HubDatabase } from '../src/db.ts';
import { redactString } from '../src/redact.ts';
import { HubServer } from '../src/server.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function registerPasskeyOverUnix(
  sock: string,
  config: ReturnType<typeof makeTestConfig>,
  passkey: VirtualPasskey,
  ownerIp: string,
  label = 'Primary Passkey',
): Promise<{
  cookie: string;
  setCookieHeader: string;
  csrfToken: string;
  sessionId: string;
  json: Record<string, unknown>;
}> {
  const preAuthCsrf = {
    'x-forwarded-for': ownerIp,
    origin: config.origin,
    'sec-fetch-site': 'same-origin',
    'x-t3-hub-csrf': '1',
  };
  const regOpt = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/options',
    headers: preAuthCsrf,
    body: { bootstrapToken: config.bootstrapToken, label },
  });
  assert.equal(regOpt.status, 200, `register/options failed: ${regOpt.text}`);
  const opts = regOpt.json?.['options'] as { challenge: string };
  const regVerify = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/verify',
    headers: preAuthCsrf,
    body: {
      challengeId: regOpt.json?.['challengeId'],
      response: passkey.createRegistrationResponse({
        challenge: opts.challenge,
        origin: config.origin,
        rpId: config.rpId,
      }),
      label,
    },
  });
  assert.equal(regVerify.status, 200, `register/verify failed: ${regVerify.text}`);
  const rawSetCookie = Array.isArray(regVerify.headers['set-cookie'])
    ? regVerify.headers['set-cookie'][0]!
    : String(regVerify.headers['set-cookie'] ?? '');
  return {
    cookie: extractCookiePair(regVerify.headers['set-cookie']),
    setCookieHeader: rawSetCookie,
    csrfToken: String(regVerify.json?.['csrfToken'] ?? ''),
    sessionId: String(regVerify.json?.['sessionId'] ?? ''),
    json: regVerify.json ?? {},
  };
}

async function loginPasskeyOverUnix(
  sock: string,
  config: ReturnType<typeof makeTestConfig>,
  passkey: VirtualPasskey,
  ownerIp: string,
  existingCookie?: string,
  existingCsrfToken?: string,
): Promise<{
  cookie: string;
  setCookieHeader: string;
  csrfToken: string;
  sessionId: string;
  json: Record<string, unknown>;
}> {
  const headers: Record<string, string> = {
    'x-forwarded-for': ownerIp,
    origin: config.origin,
    'sec-fetch-site': 'same-origin',
    'x-t3-hub-csrf': existingCsrfToken || '1',
    ...(existingCookie ? { cookie: existingCookie } : {}),
  };
  const optRes = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/login/options',
    headers,
    body: {},
  });
  assert.equal(optRes.status, 200, `login/options failed: ${optRes.text}`);
  const opts = optRes.json?.['options'] as { challenge: string };
  const verifyRes = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/login/verify',
    headers,
    body: {
      challengeId: optRes.json?.['challengeId'],
      response: passkey.createAuthenticationResponse({
        challenge: opts.challenge,
        origin: config.origin,
        rpId: config.rpId,
      }),
    },
  });
  assert.equal(verifyRes.status, 200, `login/verify failed: ${verifyRes.text}`);
  const rawSetCookie = Array.isArray(verifyRes.headers['set-cookie'])
    ? verifyRes.headers['set-cookie'][0]!
    : String(verifyRes.headers['set-cookie'] ?? '');
  return {
    cookie: extractCookiePair(verifyRes.headers['set-cookie']),
    setCookieHeader: rawSetCookie,
    csrfToken: String(verifyRes.json?.['csrfToken'] ?? ''),
    sessionId: String(verifyRes.json?.['sessionId'] ?? ''),
    json: verifyRes.json ?? {},
  };
}

describe('session-hardening: passkey door gate, durable sessions, step-up, CSRF, rate limits & CLI login', () => {
  it('config defaults provide conventional control-panel session TTLs and configurable overrides', () => {
    const tmpDir = makeTempDir('t3-hub-cfg-');
    const keyPath = path.join(tmpDir, 'master.key');
    fs.writeFileSync(keyPath, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
    fs.chmodSync(keyPath, 0o600);

    try {
      const defaults = loadConfig({
        T3_HUB_TAILNET_DOMAIN: 'example.ts.net',
        T3_HUB_OWNER_LOGIN: 'owner@example.com',
        T3_HUB_MASTER_KEY_FILE: keyPath,
      });
      assert.equal(defaults.sessionAbsoluteTtlSeconds, DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS);
      assert.equal(defaults.sessionTtlSeconds, 604800);
      assert.equal(defaults.sessionIdleTtlSeconds, DEFAULT_SESSION_IDLE_TTL_SECONDS);
      assert.equal(defaults.stepUpTtlSeconds, DEFAULT_STEP_UP_TTL_SECONDS);
      assert.equal(defaults.sessionBindNode, true);
      assert.equal(defaults.authRateLimitPerMin, 20);
      assert.equal(defaults.authFailLimitPerMin, 10);

      const custom = loadConfig({
        T3_HUB_TAILNET_DOMAIN: 'example.ts.net',
        T3_HUB_OWNER_LOGIN: 'owner@example.com',
        T3_HUB_MASTER_KEY_FILE: keyPath,
        T3_HUB_SESSION_ABSOLUTE_TTL_SECONDS: '1209600', // 14d
        T3_HUB_SESSION_IDLE_TTL_SECONDS: '43200', // 12h
        T3_HUB_STEP_UP_TTL_SECONDS: '900', // 15m
        T3_HUB_SESSION_BIND_NODE: 'false',
      });
      assert.equal(custom.sessionAbsoluteTtlSeconds, 1209600);
      assert.equal(custom.sessionIdleTtlSeconds, 43200);
      assert.equal(custom.stepUpTtlSeconds, 900);
      assert.equal(custom.sessionBindNode, false);

      // Idle TTL > Absolute TTL must fail closed
      assert.throws(() =>
        loadConfig({
          T3_HUB_TAILNET_DOMAIN: 'example.ts.net',
          T3_HUB_OWNER_LOGIN: 'owner@example.com',
          T3_HUB_MASTER_KEY_FILE: keyPath,
          T3_HUB_SESSION_ABSOLUTE_TTL_SECONDS: '3600',
          T3_HUB_SESSION_IDLE_TTL_SECONDS: '7200',
        }),
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces hard server-side 401 gate on ALL operational GET & mutating API endpoints pre-auth, leaking zero fleet data', async () => {
    const tmpDir = makeTempDir('t3-hub-gate-');
    const config = makeTestConfig(tmpDir, {
      sessionTtlSeconds: DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS,
      sessionAbsoluteTtlSeconds: DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS,
      sessionIdleTtlSeconds: DEFAULT_SESSION_IDLE_TTL_SECONDS,
      stepUpTtlSeconds: DEFAULT_STEP_UP_TTL_SECONDS,
    });
    const ownerIp = '100.64.9.10';
    const taggedIp = '100.64.9.20';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-gate',
        nodeName: 'owner-laptop.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [taggedIp]: {
        peerIp: taggedIp,
        nodeStableId: 'tagged-node-1',
        nodeName: 'worker.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);

      // 1. Minimal healthcheck returns 200 with ZERO fleet data
      const health = await unixRequest(sock, { path: '/hub/api/v1/health' });
      assert.equal(health.status, 200);
      assert.equal(health.json?.['status'], 'ok');
      assert.equal(health.json?.['environments'], undefined);

      // 2. Tagged node gets 403 even on /hub and /auth/status
      for (const p of ['/hub', '/hub/api/v1/auth/status', '/hub/api/v1/overview']) {
        const res = await unixRequest(sock, { path: p, headers: { 'x-forwarded-for': taggedIp } });
        assert.equal(res.status, 403, `Expected 403 for tagged node on ${p}`);
      }

      // 3. Owner WhoIs WITHOUT passkey session gets ONLY minimal door-gate metadata on /auth/status
      const statusRes = await unixRequest(sock, {
        path: '/hub/api/v1/auth/status',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(statusRes.status, 200);
      assert.equal(statusRes.json?.['authenticated'], false);
      assert.deepEqual(statusRes.json?.['scopes'], []);
      assert.equal(statusRes.json?.['actor'], null);
      assert.equal(statusRes.json?.['ownerLogin'], null);
      assert.equal(statusRes.json?.['nodeName'], null);
      assert.equal(statusRes.json?.['csrfToken'], null);
      assert.equal(statusRes.json?.['hasPasskeys'], false);
      assert.equal(statusRes.json?.['bootstrapRequired'], true);

      // 4. EVERY operational read & SSE endpoint MUST return 401 session_required pre-auth
      const gatedReadPaths = [
        '/hub/api/v1/overview',
        '/hub/api/v1/environments',
        '/hub/api/v1/environments/nonexistent',
        '/hub/api/v1/mesh',
        '/hub/api/v1/devices',
        '/hub/api/v1/devices/blast-radius',
        '/hub/api/v1/protected-sessions',
        '/hub/api/v1/workers/tokens',
        '/hub/api/v1/recipes',
        '/hub/api/v1/pools',
        '/hub/api/v1/tokens',
        '/hub/api/v1/doctor',
        '/hub/api/v1/metrics',
        '/hub/api/v1/audit',
        '/hub/api/v1/audit/stream',
        '/hub/api/v1/schema',
        '/hub/api/v1/auth/sessions',
        '/hub/api/v1/auth/passkeys',
      ];
      for (const reqPath of gatedReadPaths) {
        const res = await unixRequest(sock, {
          path: reqPath,
          headers: { 'x-forwarded-for': ownerIp },
        });
        assert.equal(res.status, 401, `Expected 401 pre-auth on GET ${reqPath}, got ${res.status}: ${res.text}`);
        assert.equal(res.json?.['error'], 'session_required');
      }

      // 5. UI HTML starts gated at the door (#login-gate visible, #app-shell hidden, strict CSP)
      const [htmlRes, jsRes] = await Promise.all([
        unixRequest(sock, { path: '/hub', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/app.js', headers: { 'x-forwarded-for': ownerIp } }),
      ]);
      assert.equal(htmlRes.status, 200);
      assert.ok(htmlRes.text.includes('id="login-gate"'));
      assert.ok(htmlRes.text.includes('id="app-shell" class="app-shell hidden"'));
      assert.ok(htmlRes.text.includes('id="step-up-modal"'));
      assert.ok(htmlRes.text.includes('id="cli-login-modal"'));
      assert.ok(htmlRes.text.includes('id="doctor-sessions-card"'));
      assert.equal(/\bstyle\s*=/i.test(htmlRes.text), false);
      assert.equal(jsRes.text.includes('innerHTML'), false);
      execFileSync(process.execPath, ['--check', path.join(REPO_ROOT, 'src', 'ui', 'app.js')], {
        stdio: 'pipe',
      });
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces sliding idle TTL, hard absolute TTL, step-up re-auth, session rotation, WhoIs node binding, CSRF, session revocation & restart durability', async () => {
    const tmpDir = makeTempDir('t3-hub-lifecycle-');
    let nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      sessionTtlSeconds: 7 * 86400, // 7d absolute
      sessionAbsoluteTtlSeconds: 7 * 86400,
      sessionIdleTtlSeconds: 86400, // 24h idle
      stepUpTtlSeconds: 600, // 10m step-up
      sessionBindNode: true,
    });

    const nodeAIp = '100.64.10.10';
    const nodeBIp = '100.64.10.11';
    const whois = makeMockWhoIs({
      [nodeAIp]: {
        peerIp: nodeAIp,
        nodeStableId: 'owner-node-A',
        nodeName: 'laptop-a.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [nodeBIp]: {
        peerIp: nodeBIp,
        nodeStableId: 'owner-node-B',
        nodeName: 'desktop-b.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const passkey = new VirtualPasskey();
    let server = new HubServer({ config, whois, nowFn: () => nowMs });

    try {
      let sock = await server.listenUnix(config.socketPath);

      // Register primary passkey -> durable 7d cookie with secure flags
      const reg = await registerPasskeyOverUnix(sock, config, passkey, nodeAIp, 'YubiKey Primary');
      assert.ok(reg.setCookieHeader.startsWith(`${SESSION_COOKIE_NAME}=`));
      assert.ok(reg.setCookieHeader.includes('HttpOnly'));
      assert.ok(reg.setCookieHeader.includes('Secure'));
      assert.ok(reg.setCookieHeader.includes('SameSite=Strict'));
      assert.ok(reg.setCookieHeader.includes('Path=/'));
      assert.ok(reg.setCookieHeader.includes(`Max-Age=${7 * 86400}`));
      assert.ok(reg.csrfToken.length >= 32);

      // Tailscale WhoIs node binding: replaying Node A's cookie from Node B MUST fail 401!
      const stolenReplay = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeBIp, cookie: reg.cookie },
      });
      assert.equal(stolenReplay.status, 401);
      assert.equal(stolenReplay.json?.['reason'], 'node_binding_mismatch');

      // Per-session CSRF check: static "1" or wrong token MUST fail 403 on authenticated mutations!
      const badCsrfStatic = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': '1',
          cookie: reg.cookie,
        },
        body: {},
      });
      assert.equal(badCsrfStatic.status, 403);
      assert.equal(badCsrfStatic.json?.['reason'], 'invalid_csrf_token');

      const goodCsrf = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': reg.csrfToken,
          cookie: reg.cookie,
        },
        body: {},
      });
      assert.equal(goodCsrf.status, 200);

      // Session rotation on re-login: prior session ID immediately revoked!
      const login2 = await loginPasskeyOverUnix(sock, config, passkey, nodeAIp, reg.cookie, reg.csrfToken);
      assert.notEqual(login2.sessionId, reg.sessionId);
      assert.notEqual(login2.cookie, reg.cookie);
      assert.notEqual(login2.csrfToken, reg.csrfToken);

      const oldCookieAfterRotate = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: reg.cookie },
      });
      assert.equal(oldCookieAfterRotate.status, 401);

      // Step-up enforcement: within 10m of login, sensitive op (token.mint) succeeds
      const mintElevated = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': login2.csrfToken,
          cookie: login2.cookie,
        },
        body: {
          label: 'elevated-bot',
          bindingType: 'owner_login',
          bindingValue: config.ownerLogin,
          preset: 'readonly',
        },
      });
      assert.equal(mintElevated.status, 201);

      // Advance clock 15 minutes (past 10m step-up window, well within 24h idle TTL)
      nowMs += 15 * 60 * 1000;

      // Normal reads and non-step-up ops STILL work
      const ovAfter15m = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: login2.cookie },
      });
      assert.equal(ovAfter15m.status, 200);

      // dryRun preview of sensitive op STILL works without step-up
      const dryMint = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': login2.csrfToken,
          cookie: login2.cookie,
        },
        body: {
          label: 'preview-bot',
          bindingType: 'owner_login',
          bindingValue: config.ownerLogin,
          preset: 'readonly',
          dryRun: true,
        },
      });
      assert.equal(dryMint.status, 200);
      assert.equal(dryMint.json?.['dryRun'], true);

      // Real sensitive ops (token.mint, mesh.policy.set, backup passkey registration) MUST return 403 step_up_required!
      const blockedMint = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': login2.csrfToken,
          cookie: login2.cookie,
        },
        body: {
          label: 'blocked-bot',
          bindingType: 'owner_login',
          bindingValue: config.ownerLogin,
          preset: 'readonly',
        },
      });
      assert.equal(blockedMint.status, 403);
      assert.equal(blockedMint.json?.['error'], 'step_up_required');

      const blockedBackupReg = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': login2.csrfToken,
          cookie: login2.cookie,
        },
        body: { label: 'Backup Key' },
      });
      assert.equal(blockedBackupReg.status, 403);
      assert.equal(blockedBackupReg.json?.['error'], 'step_up_required');

      // Perform step-up ceremony -> rotates session, preserves original absoluteExpiresAt, re-elevates!
      const stepUpOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/options',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': login2.csrfToken,
          cookie: login2.cookie,
        },
        body: {},
      });
      assert.equal(stepUpOpt.status, 200);
      const stepUpVerify = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/step-up/verify',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': login2.csrfToken,
          cookie: login2.cookie,
        },
        body: {
          challengeId: stepUpOpt.json?.['challengeId'],
          response: passkey.createAuthenticationResponse({
            challenge: (stepUpOpt.json?.['options'] as { challenge: string }).challenge,
            origin: config.origin,
            rpId: config.rpId,
          }),
        },
      });
      assert.equal(stepUpVerify.status, 200);
      const steppedCookie = extractCookiePair(stepUpVerify.headers['set-cookie']);
      const steppedCsrf = String(stepUpVerify.json?.['csrfToken'] ?? '');
      const steppedSessionId = String(stepUpVerify.json?.['sessionId'] ?? '');
      assert.notEqual(steppedSessionId, login2.sessionId);
      assert.equal(
        stepUpVerify.json?.['sessionAbsoluteExpiresAt'],
        login2.json['sessionAbsoluteExpiresAt'],
        'Step-up rotation must preserve original absolute session ceiling',
      );

      // Old cookie from before step-up is revoked immediately
      const preStepCookieRes = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: login2.cookie },
      });
      assert.equal(preStepCookieRes.status, 401);

      // Sensitive op now succeeds with elevated rotated session!
      const mintAfterStepUp = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': steppedCsrf,
          cookie: steppedCookie,
        },
        body: {
          label: 'after-step-up-bot',
          bindingType: 'owner_login',
          bindingValue: config.ownerLogin,
          preset: 'readonly',
        },
      });
      assert.equal(mintAfterStepUp.status, 201);

      // Concurrent session on Node B + session listing + revoke-others
      const nodeBSess = await loginPasskeyOverUnix(sock, config, passkey, nodeBIp);
      const listRes = await unixRequest(sock, {
        path: '/hub/api/v1/auth/sessions',
        headers: { 'x-forwarded-for': nodeAIp, cookie: steppedCookie },
      });
      assert.equal(listRes.status, 200);
      const sessions = listRes.json?.['sessions'] as Array<Record<string, unknown>>;
      assert.equal(sessions.length, 2);
      assert.ok(sessions.some((s) => s['id'] === steppedSessionId && s['isCurrent'] === true));
      assert.ok(sessions.some((s) => s['id'] === nodeBSess.sessionId && s['isCurrent'] === false));

      // Durability across HubServer restart (DB-backed sessions & challenges!)
      await server.close();
      server = new HubServer({ config, whois, nowFn: () => nowMs });
      sock = await server.listenUnix(config.socketPath);

      const afterRestart = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: steppedCookie },
      });
      assert.equal(afterRestart.status, 200, 'DB-backed session must survive hub restart');

      // Revoke other sessions from Node A -> Node B immediately gets 401
      const revOthers = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/sessions/revoke-others',
        headers: {
          'x-forwarded-for': nodeAIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': steppedCsrf,
          cookie: steppedCookie,
        },
        body: {},
      });
      assert.equal(revOthers.status, 200);
      assert.equal(revOthers.json?.['revokedCount'], 1);

      const nodeBAfterRevoke = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeBIp, cookie: nodeBSess.cookie },
      });
      assert.equal(nodeBAfterRevoke.status, 401);

      // Sliding idle renewal: advance 20h, touch, advance another 20h (40h > 24h idle) -> STILL valid!
      nowMs += 20 * 3600 * 1000;
      const slide1 = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: steppedCookie },
      });
      assert.equal(slide1.status, 200);

      nowMs += 20 * 3600 * 1000;
      const slide2 = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: steppedCookie },
      });
      assert.equal(slide2.status, 200);

      // Idle timeout: stay idle > 24h -> expires with session_expired (idle_expired)
      nowMs += 25 * 3600 * 1000;
      const idleExpired = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: steppedCookie },
      });
      assert.equal(idleExpired.status, 401);
      assert.equal(idleExpired.json?.['error'], 'session_expired');
      assert.equal(idleExpired.json?.['reason'], 'idle_expired');

      // Absolute ceiling test: create a fresh session and keep touching every 12h past 7 days -> hard-expires!
      const longSess = await loginPasskeyOverUnix(sock, config, passkey, nodeAIp);
      for (let i = 0; i < 13; i++) {
        nowMs += 12 * 3600 * 1000;
        const touch = await unixRequest(sock, {
          path: '/hub/api/v1/overview',
          headers: { 'x-forwarded-for': nodeAIp, cookie: longSess.cookie },
        });
        assert.equal(touch.status, 200, `Expected active at ${(i + 1) * 12}h`);
      }
      // Now at 6.5 days; advance 13h -> past 7d absolute ceiling!
      nowMs += 13 * 3600 * 1000;
      const absExpired = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': nodeAIp, cookie: longSess.cookie },
      });
      assert.equal(absExpired.status, 401);
      assert.equal(absExpired.json?.['error'], 'session_expired');
      assert.equal(absExpired.json?.['reason'], 'absolute_expired');

      // Verify audit log recorded key auth lifecycle actions
      const auditActions = new Set(server.db.listAuditLog({ limit: 200 }).map((r) => r.action));
      for (const expectedAction of [
        'auth.webauthn.register',
        'auth.webauthn.login',
        'auth.webauthn.step_up',
        'auth.session.revoke_others',
        'auth.session.denied',
      ]) {
        assert.ok(auditActions.has(expectedAction), `Missing audit action: ${expectedAction}`);
      }
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('completes CLI passkey login ceremony end-to-end, enforces WhoIs binding, step-up, logout & token redaction while preserving agent tokens and admin.sock', async () => {
    const tmpDir = makeTempDir('t3-hub-cli-login-');
    const fakeHome = path.join(tmpDir, 'home');
    fs.mkdirSync(fakeHome, { recursive: true });
    let nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      sessionAbsoluteTtlSeconds: 7 * 86400,
      sessionIdleTtlSeconds: 86400,
      stepUpTtlSeconds: 600,
    });

    const browserIp = '100.64.20.10';
    const cliIp = '100.64.20.20';
    const otherOwnerIp = '100.64.20.30';
    const agentIp = '100.64.20.40';
    const whois = makeMockWhoIs({
      [browserIp]: {
        peerIp: browserIp,
        nodeStableId: 'owner-browser-node',
        nodeName: 'browser.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [cliIp]: {
        peerIp: cliIp,
        nodeStableId: 'owner-cli-node',
        nodeName: 'cli-workstation.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [otherOwnerIp]: {
        peerIp: otherOwnerIp,
        nodeStableId: 'owner-other-node',
        nodeName: 'other-laptop.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-node-1',
        nodeName: 'agent.example.ts.net',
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

      // Browser registers passkey (elevated)
      const browserReg = await registerPasskeyOverUnix(sock, config, passkey, browserIp);

      // 1. Remote CLI read WITHOUT token/session -> 401 session_required
      const unauthCliRead = await unixRequest(sock, {
        path: '/hub/api/v1/environments',
        headers: { 'x-forwarded-for': cliIp },
      });
      assert.equal(unauthCliRead.status, 401);

      // 2. CLI starts login ceremony with PKCE verifierHash
      const verifier = crypto.randomBytes(32).toString('base64url');
      const verifierHash = crypto.createHash('sha256').update(verifier, 'utf8').digest('hex');

      // Missing X-T3-Hub-CLI header must be rejected 403
      const missingCliHdr = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/start',
        headers: { 'x-forwarded-for': cliIp },
        body: { verifierHash },
      });
      assert.equal(missingCliHdr.status, 403);

      const startRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/start',
        headers: { 'x-forwarded-for': cliIp, 'x-t3-hub-cli': '1' },
        body: { verifierHash, label: 'dev-laptop' },
      });
      assert.equal(startRes.status, 201);
      const requestId = String(startRes.json?.['requestId'] ?? '');
      const userCode = String(startRes.json?.['userCode'] ?? '');
      assert.ok(requestId);
      assert.match(userCode, /^[A-Z0-9]{4}-[A-Z0-9]{4}$/);

      // Poll before approval -> pending
      const pollPending = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        headers: { 'x-forwarded-for': cliIp, 'x-t3-hub-cli': '1' },
        body: { requestId, verifier },
      });
      assert.equal(pollPending.status, 200);
      assert.equal(pollPending.json?.['status'], 'pending');

      // Browser inspects pending CLI request & approves it
      const pendingInfo = await unixRequest(sock, {
        path: `/hub/api/v1/auth/cli/pending/${encodeURIComponent(requestId)}`,
        headers: { 'x-forwarded-for': browserIp, cookie: browserReg.cookie },
      });
      assert.equal(pendingInfo.status, 200);
      assert.equal(pendingInfo.json?.['userCode'], userCode);

      const approveRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/approve',
        headers: {
          'x-forwarded-for': browserIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': browserReg.csrfToken,
          cookie: browserReg.cookie,
        },
        body: { requestId, userCode },
      });
      assert.equal(approveRes.status, 200);

      // Wrong verifier OR wrong Tailscale node MUST NOT steal the approved CLI token!
      const badVerifierPoll = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        headers: { 'x-forwarded-for': cliIp, 'x-t3-hub-cli': '1' },
        body: { requestId, verifier: 'wrong-verifier' },
      });
      assert.equal(badVerifierPoll.status, 403);

      const wrongNodePoll = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        headers: { 'x-forwarded-for': otherOwnerIp, 'x-t3-hub-cli': '1' },
        body: { requestId, verifier },
      });
      assert.equal(wrongNodePoll.status, 403);

      // Legitimate CLI polls and receives t3s_ token ONCE
      const approvedPoll = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        headers: { 'x-forwarded-for': cliIp, 'x-t3-hub-cli': '1' },
        body: { requestId, verifier },
      });
      assert.equal(approvedPoll.status, 200);
      assert.equal(approvedPoll.json?.['status'], 'approved');
      const cliToken = String(approvedPoll.json?.['token'] ?? '');
      assert.ok(cliToken.startsWith(CLI_SESSION_TOKEN_PREFIX));
      assert.equal(redactString(`leaked=${cliToken}`), 'leaked=[REDACTED_CLI_SESSION_TOKEN]');

      // Second poll MUST NOT replay the token (already consumed & wiped from DB!)
      const replayPoll = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        headers: { 'x-forwarded-for': cliIp, 'x-t3-hub-cli': '1' },
        body: { requestId, verifier },
      });
      assert.equal(replayPoll.status, 200);
      assert.equal(replayPoll.json?.['status'], 'expired');
      assert.equal(replayPoll.json?.['token'], undefined);

      // Test local 0600 storage + URL-bound resolution in client.ts
      const envMap = { HOME: fakeHome };
      const saved = saveCliSessionToken(
        cliToken,
        {
          url: config.origin,
          sessionId: String(approvedPoll.json?.['sessionId']),
          idleExpiresAt: String(approvedPoll.json?.['idleExpiresAt']),
          absoluteExpiresAt: String(approvedPoll.json?.['absoluteExpiresAt']),
          elevatedUntil: String(approvedPoll.json?.['elevatedUntil']),
          loggedInAt: new Date(nowMs).toISOString(),
        },
        envMap,
      );
      assert.equal(fs.statSync(saved.tokenPath).mode & 0o777, 0o600);
      assert.equal(readStoredCliSessionToken(config.origin, envMap), cliToken);
      assert.equal(
        readStoredCliSessionToken('https://other-hub.example.ts.net', envMap),
        undefined,
        'Stored CLI session token must NEVER be sent to a different hub URL',
      );
      const resolved = resolveClientTransport({
        url: config.origin,
        allowAutoAdminSocket: false,
        env: envMap,
      });
      assert.equal(resolved.transport.kind, 'http');
      if (resolved.transport.kind === 'http') {
        assert.equal(resolved.transport.bearerToken, cliToken);
      }

      // CLI reads work with Bearer t3s_ from the bound Tailscale node
      const cliOverview = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': cliIp, authorization: `Bearer ${cliToken}` },
      });
      assert.equal(cliOverview.status, 200);

      // Replaying CLI token from a different Tailscale node fails 401!
      const stolenCliUse = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': otherOwnerIp, authorization: `Bearer ${cliToken}` },
      });
      assert.equal(stolenCliUse.status, 401);

      // After step-up window expires, CLI reads still work, but sensitive mutations require step-up
      nowMs += 15 * 60 * 1000;
      const cliReadPostStep = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': cliIp, authorization: `Bearer ${cliToken}` },
      });
      assert.equal(cliReadPostStep.status, 200);

      const cliMintBlocked = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: { 'x-forwarded-for': cliIp, authorization: `Bearer ${cliToken}` },
        body: {
          label: 'cli-blocked',
          bindingType: 'owner_login',
          bindingValue: config.ownerLogin,
          preset: 'readonly',
        },
      });
      assert.equal(cliMintBlocked.status, 403);
      assert.equal(cliMintBlocked.json?.['error'], 'step_up_required');

      // CLI logout revokes server-side; subsequent read returns 401
      const cliLogout = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/logout',
        headers: { 'x-forwarded-for': cliIp, authorization: `Bearer ${cliToken}` },
        body: {},
      });
      assert.equal(cliLogout.status, 200);
      assert.equal(cliLogout.json?.['revoked'], true);

      const cliAfterLogout = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': cliIp, authorization: `Bearer ${cliToken}` },
      });
      assert.equal(cliAfterLogout.status, 401);

      clearCliSessionToken(envMap);
      assert.equal(fs.existsSync(saved.tokenPath), false);

      // Separate lanes intact: admin.sock + scoped t3h_ agent token unaffected!
      const adminClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const mintedAgent = await adminClient.request<{ token: string }>({
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'automation-agent',
          bindingType: 'stable_id',
          bindingValue: 'agent-node-1',
          preset: 'readonly',
        },
      });
      assert.ok(mintedAgent.token.startsWith('t3h_'));

      const agentOverview = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': agentIp, authorization: `Bearer ${mintedAgent.token}` },
      });
      assert.equal(agentOverview.status, 200);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces DB-backed auth rate limits (429 + Retry-After) and migrates v20 DB cleanly to v21 without breaking existing passkeys', async () => {
    const tmpDir = makeTempDir('t3-hub-rl-mig-');
    const dbPath = path.join(tmpDir, 'legacy-v20.db');
    const masterKey = crypto.randomBytes(32);

    // 1. Create a legacy v20 SQLite DB with existing passkey + session rows
    const raw = new DatabaseSync(dbPath);
    raw.exec(`
      CREATE TABLE webauthn_credentials (
        id TEXT PRIMARY KEY,
        owner_login TEXT NOT NULL,
        label TEXT NOT NULL,
        public_key_cose BLOB NOT NULL,
        counter INTEGER NOT NULL,
        transports_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL,
        last_used_at TEXT
      );
      CREATE TABLE webauthn_sessions (
        id TEXT PRIMARY KEY,
        token_hash TEXT UNIQUE NOT NULL,
        owner_login TEXT NOT NULL,
        credential_id TEXT NOT NULL REFERENCES webauthn_credentials(id) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        revoked_at TEXT
      );
      INSERT INTO webauthn_credentials VALUES (
        'cred-legacy-1', 'owner@example.com', 'Legacy Key', X'010203', 5, '["usb"]',
        '2026-12-28T00:00:00.000Z', '2026-12-28T01:00:00.000Z'
      );
      INSERT INTO webauthn_sessions VALUES (
        'sess-legacy-1', 'deadbeef00000000000000000000000000000000000000000000000000000001',
        'owner@example.com', 'cred-legacy-1',
        '2026-12-28T01:00:00.000Z', '2026-12-30T01:00:00.000Z', '2026-12-28T01:00:00.000Z', NULL
      );
      PRAGMA user_version = 20;
    `);
    raw.close();

    // Open with HubDatabase -> additive migration to v21 preserves existing credential & backfills session!
    const migratedDb = new HubDatabase(dbPath, masterKey);
    try {
      assert.equal(migratedDb.getSchemaVersion(), CURRENT_SCHEMA_VERSION);
      assert.equal(CURRENT_SCHEMA_VERSION, 21);
      assert.equal(migratedDb.countWebAuthnCredentials(), 1);
      const legacySess = migratedDb.getWebAuthnSessionById('sess-legacy-1');
      assert.ok(legacySess);
      assert.equal(legacySess.session_kind, 'browser');
      assert.equal(legacySess.absolute_expires_at, '2026-12-30T01:00:00.000Z');
      assert.equal(legacySess.elevated_until, null);
    } finally {
      migratedDb.close();
    }

    // 2. DB-backed rate limiting returns 429 + Retry-After and persists across HubServer restarts
    const rlDir = makeTempDir('t3-hub-rl-');
    const nowMs = Date.parse('2026-12-29T00:00:00.000Z');
    const rlConfig = makeTestConfig(rlDir, { authRateLimitPerMin: 2, authFailLimitPerMin: 2 });
    const ownerIp = '100.64.30.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-rl-node',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: rlConfig.ownerLogin,
        capMap: { [rlConfig.adminCapability!]: [{}] },
      },
    });
    const csrfHeaders = {
      'x-forwarded-for': ownerIp,
      origin: rlConfig.origin,
      'sec-fetch-site': 'same-origin',
      'x-t3-hub-csrf': '1',
    };

    let srv = new HubServer({ config: rlConfig, whois, nowFn: () => nowMs });
    try {
      let sock = await srv.listenUnix(rlConfig.socketPath);
      const r1 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/options',
        headers: csrfHeaders,
        body: {},
      });
      assert.equal(r1.status, 409); // no passkeys yet, consumes slot 1
      const r2 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/options',
        headers: csrfHeaders,
        body: {},
      });
      assert.equal(r2.status, 409); // consumes slot 2

      // Restart hub: DB-backed rate-limit bucket MUST still block slot 3!
      await srv.close();
      srv = new HubServer({ config: rlConfig, whois, nowFn: () => nowMs });
      sock = await srv.listenUnix(rlConfig.socketPath);

      const r3 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/options',
        headers: csrfHeaders,
        body: {},
      });
      assert.equal(r3.status, 429);
      assert.equal(r3.json?.['error'], 'rate_limited');
      assert.ok(Number(r3.headers['retry-after']) >= 1);

      // Verify per-session CSRF token validation helper directly
      assert.equal(
        verifyCsrfAndOrigin(
          {
            headers: {
              origin: rlConfig.origin,
              'sec-fetch-site': 'same-origin',
              'x-t3-hub-csrf': 'expected-secret-token',
            },
          },
          rlConfig.origin,
          'expected-secret-token',
        ).ok,
        true,
      );
      assert.equal(
        verifyCsrfAndOrigin(
          {
            headers: {
              origin: rlConfig.origin,
              'sec-fetch-site': 'same-origin',
              'x-t3-hub-csrf': '1',
            },
          },
          rlConfig.origin,
          'expected-secret-token',
        ).ok,
        false,
      );
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(rlDir, { recursive: true, force: true });
    }
  });

  it('public-exposure battle-test: defeats spoofed XFF, WS upgrade, method fuzzing, path traversal, cookie/header smuggling, cross-kind token confusion, replay race, and rotating-IP brute force', async () => {
    const tmpDir = makeTempDir('t3-hub-battletest-');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
      authRateLimitPerMin: 20,
      authFailLimitPerMin: 10,
    });
    const ownerIp = '100.64.50.10';
    // Simulate worst-case public-exposure attacker who can spoof ANY X-Forwarded-For IP
    // (including the owner's Tailscale IP and rotating arbitrary IPs)
    const whois = {
      async lookup(peerIp: string) {
        if (peerIp === ownerIp) {
          return {
            peerIp,
            nodeStableId: 'owner-bt-node',
            nodeName: 'owner.example.ts.net',
            nodeTags: [],
            userLogin: config.ownerLogin,
            capMap: { [config.adminCapability!]: [{}] },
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

      // 1. Public unauthenticated caller with NO XFF or public IP XFF -> 403 on everything except /health
      const noXff = await unixRequest(sock, { path: '/hub/api/v1/overview' });
      assert.equal(noXff.status, 403);
      const publicXff = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': '203.0.113.55' },
      });
      assert.equal(publicXff.status, 403);

      // 2. HTTP method fuzzing (OPTIONS, HEAD, TRACE) -> 405 Method Not Allowed, zero CORS headers
      for (const m of ['OPTIONS', 'HEAD', 'TRACE']) {
        const res = await unixRequest(sock, {
          method: m,
          path: '/hub/api/v1/overview',
          headers: { 'x-forwarded-for': ownerIp, origin: 'https://evil.example' },
        });
        assert.equal(res.status, 405, `Expected 405 on ${m}`);
        assert.equal(res.headers['access-control-allow-origin'], undefined);
      }

      // 3. Path traversal & double-slash bypass attempts -> blocked (401/404, never 200)
      for (const badPath of [
        '/hub/api/v1/health/../overview',
        '/hub/api/v1//overview',
        '/hub/api/v1/overview/',
        '/hub/api/v1/health/../../etc/passwd',
      ]) {
        const res = await unixRequest(sock, {
          path: badPath,
          headers: { 'x-forwarded-for': ownerIp },
        });
        assert.notEqual(res.status, 200, `Path ${badPath} must never return 200 pre-auth`);
      }

      // 4. Duplicate __Host-t3hub_session cookie smuggling -> 400
      const dupCookie = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': ownerIp,
          cookie: `${SESSION_COOKIE_NAME}=aaaaaaaaaaaaaaaaaaaa; ${SESSION_COOKIE_NAME}=bbbbbbbbbbbbbbbbbbbb`,
        },
      });
      assert.equal(dupCookie.status, 400);
      assert.equal(dupCookie.json?.['error'], 'duplicate_session_cookie');

      // 5. WebSocket Upgrade smuggling -> 403 Forbidden and socket closed immediately
      const wsStatusLine = await new Promise<string>((resolve, reject) => {
        const netMod = import('node:net');
        void netMod.then(({ default: net }) => {
          const client = net.createConnection(sock);
          let buf = '';
          client.on('connect', () => {
            client.write(
              'GET /hub/api/v1/overview HTTP/1.1\r\n' +
                'Host: t3-hub.example.ts.net\r\n' +
                'Connection: Upgrade\r\n' +
                'Upgrade: websocket\r\n' +
                'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
                'Sec-WebSocket-Version: 13\r\n' +
                `X-Forwarded-For: ${ownerIp}\r\n\r\n`,
            );
          });
          client.on('data', (chunk) => {
            buf += chunk.toString('utf8');
          });
          client.on('end', () => resolve(buf.split('\r\n')[0] ?? ''));
          client.on('error', reject);
        });
      });
      assert.ok(wsStatusLine.includes('403 Forbidden'), `Expected WS upgrade 403, got: ${wsStatusLine}`);

      // 6. admin.sock rejects all proxy forwarding headers
      for (const hdr of ['x-forwarded-for', 'forwarded', 'x-real-ip']) {
        const res = await unixRequest(adminSock, {
          path: '/hub/api/v1/overview',
          headers: { [hdr]: '203.0.113.10' },
        });
        assert.equal(res.status, 403, `admin.sock must reject ${hdr}`);
      }

      // 7. Register passkey and test cross-kind token confusion + concurrent replay race
      const reg = await registerPasskeyOverUnix(sock, config, passkey, ownerIp);
      const rawBrowserToken = reg.cookie.slice(`${SESSION_COOKIE_NAME}=`.length);

      // Putting a browser session token in Authorization: Bearer t3s_<token> MUST fail 401!
      const browserAsCli = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': ownerIp,
          authorization: `Bearer ${CLI_SESSION_TOKEN_PREFIX}${rawBrowserToken}`,
        },
      });
      assert.equal(browserAsCli.status, 401);

      // Mint a real CLI session directly and try stuffing t3s_ token into browser Cookie -> MUST fail 401!
      const cliSess = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: passkey.credentialId,
        nodeStableId: 'owner-bt-node',
        nodeName: 'owner.example.ts.net',
      });
      const cliAsCookie = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': ownerIp,
          cookie: `${SESSION_COOKIE_NAME}=${cliSess.rawToken}`,
        },
      });
      assert.equal(cliAsCookie.status, 401);

      // 8. Concurrent WebAuthn replay race: identical valid assertion sent twice concurrently -> ONLY 1 succeeds!
      const preAuthHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };
      const optRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/login/options',
        headers: preAuthHeaders,
        body: {},
      });
      assert.equal(optRes.status, 200);
      const assertion = passkey.createAuthenticationResponse({
        challenge: (optRes.json?.['options'] as { challenge: string }).challenge,
        origin: config.origin,
        rpId: config.rpId,
      });
      const [raceA, raceB] = await Promise.all([
        unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/verify',
          headers: preAuthHeaders,
          body: { challengeId: optRes.json?.['challengeId'], response: assertion },
        }),
        unixRequest(sock, {
          method: 'POST',
          path: '/hub/api/v1/auth/webauthn/login/verify',
          headers: preAuthHeaders,
          body: { challengeId: optRes.json?.['challengeId'], response: assertion },
        }),
      ]);
      const statuses = [raceA.status, raceB.status].sort((a, b) => a - b);
      assert.deepEqual(statuses, [200, 403], 'Replay race must allow exactly ONE success and reject replay 403');

      // 9. CLI poll uniform 403 (missing requestId vs wrong verifier) + approve requires userCode
      const nonexistentPoll = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-cli': '1' },
        body: { requestId: '00000000-0000-0000-0000-000000000000', verifier: 'abc' },
      });
      assert.equal(nonexistentPoll.status, 403);
      assert.equal(nonexistentPoll.json?.['error'], 'cli_login_denied');

      // 10. Rotating-IP global brute-force ceiling: even across distinct peer IPs, global bucket trips 429!
      // globalLimit = max(limitPerMin * 3, limitPerMin + 10) = 12 when limitPerMin=2
      let trippedGlobal = false;
      for (let i = 0; i < 20; i++) {
        const res = server.webauthn.consumeRateLimit('worker_join', `198.51.100.${i + 1}`, 2);
        if (!res.allowed && res.scope === 'global') {
          trippedGlobal = true;
          break;
        }
      }
      assert.equal(trippedGlobal, true, 'Global rate-limit bucket must stop rotating-IP brute force');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
