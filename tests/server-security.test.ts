import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import { HubServer } from '../src/server.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

describe('server-security: Unix 0600 socket, WebAuthn gate, CSRF, CSP, and immutable primaryUrl', () => {
  it('binds ONLY a 0600 Unix socket in production mode and blocks TCP bind, unauth curl, CSRF, and tagged nodes', async () => {
    const tmpDir = makeTempDir('t3-hub-srv-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });

    const ownerIp = '100.64.1.10';
    const workerIp = '100.64.1.99';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node-1',
        nodeName: 'owner-laptop.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'worker-node-1',
        nodeName: 'worker-1.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    const passkey = new VirtualPasskey();

    try {
      // Production mode MUST refuse TCP loopback listener!
      await assert.rejects(
        () => server.listenLoopbackForTests(0),
        /TCP listener is forbidden in production mode/i,
      );

      // Listen on Unix domain socket and verify strict 0600 permissions
      const sock = await server.listenUnix(config.socketPath);
      const stat = fs.lstatSync(sock);
      assert.equal(stat.isSocket(), true);
      assert.equal(stat.mode & 0o777, 0o600);

      // Health endpoint returns strict CSP & security headers
      const health = await unixRequest(sock, { path: '/hub/api/v1/health' });
      assert.equal(health.status, 200);
      assert.equal(health.headers['x-frame-options'], 'DENY');
      assert.equal(health.headers['x-content-type-options'], 'nosniff');
      assert.ok(String(health.headers['content-security-policy']).includes("frame-ancestors 'none'"));
      assert.ok(String(health.headers['content-security-policy']).includes("script-src 'self'"));

      // Tagged worker node attempting owner route (even with spoofed left XFF!) -> 403
      const spoofed = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': `${ownerIp}, ${workerIp}` },
      });
      assert.equal(spoofed.status, 403);

      // Unauthenticated owner read MUST be gated at the door (401)
      const unauthOverview = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(unauthOverview.status, 401);

      // Unauthenticated curl-like POST/PATCH/DELETE to mutating endpoints -> 403 (CSRF) or 401 (WebAuthn)
      const csrfFail = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        headers: { 'x-forwarded-for': ownerIp },
        body: { url: 'https://host.example.ts.net', pairingCode: 'code' },
      });
      assert.equal(csrfFail.status, 403);

      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };

      // With valid CSRF headers but NO WebAuthn cookie -> 401 on EVERY mutating endpoint
      for (const [method, reqPath] of [
        ['POST', '/hub/api/v1/environments'],
        ['PATCH', '/hub/api/v1/environments/env-id-1'],
        ['DELETE', '/hub/api/v1/environments/env-id-1'],
      ] as const) {
        const res = await unixRequest(sock, {
          method,
          path: reqPath,
          headers: csrfHeaders,
          body: {},
        });
        assert.equal(res.status, 401, `Expected 401 for unauthenticated ${method} ${reqPath}`);
      }

      // Register passkey via HTTP over Unix socket and get __Host-t3hub_session cookie
      const regOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: csrfHeaders,
        body: { bootstrapToken: config.bootstrapToken, label: 'Test Key' },
      });
      assert.equal(regOpt.status, 200);
      const regOpts = regOpt.json?.['options'] as { challenge: string };
      const regResp = passkey.createRegistrationResponse({
        challenge: regOpts.challenge,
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
      const sessionCookie = extractCookiePair(regVerify.headers['set-cookie']);
      const authedHeaders = {
        ...csrfHeaders,
        'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
        cookie: sessionCookie,
      };

      // Authenticated owner read works
      const overview = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp, cookie: sessionCookie },
      });
      assert.equal(overview.status, 200);
      assert.equal(overview.json?.['totalHosts'], 0);

      // Seed a host directly in DB with an unknown T3 version to test immutable primaryUrl + P1-8 observe_only gate
      const kp = await generateDpopKeyPair();
      const envRow = server.db.insertEnvironment({
        id: 'env-unknown-ver',
        environmentId: 't3-env-unknown',
        label: 'unknown-ver-host',
        primaryUrl: 'https://unknown.example.ts.net',
        serverVersion: '0.9.99',
        orchestrationProto: 2,
        lifecycle: 'persistent',
        trustTier: 'sandbox',
        meshEnabled: false,
        status: 'quarantined',
        dpopThumbprint: kp.jkt,
        dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
        dpopAccessToken: 'tok-abc',
        dpopTokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
        dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
      });

      // Attempt to mutate primaryUrl -> 400 immutable_field
      const immutRes = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envRow.id}`,
        headers: authedHeaders,
        body: { primaryUrl: 'https://hijack.example.ts.net' },
      });
      assert.equal(immutRes.status, 400);
      assert.equal(immutRes.json?.['error'], 'immutable_field');

      // Attempt to activate unknown T3 version -> automatically downgraded to observe_only + meshEnabled=false
      const downgradeRes = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envRow.id}`,
        headers: authedHeaders,
        body: { status: 'active', trustTier: 'workstation', meshEnabled: true },
      });
      assert.equal(downgradeRes.status, 200);
      const updatedEnv = downgradeRes.json?.['environment'] as Record<string, unknown>;
      assert.equal(updatedEnv['status'], 'observe_only');
      assert.equal(updatedEnv['meshEnabled'], false);

      // Logout revokes session -> subsequent PATCH returns 401
      const logoutRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/logout',
        headers: authedHeaders,
      });
      assert.equal(logoutRes.status, 200);

      const afterLogout = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/environments/${envRow.id}`,
        headers: { ...csrfHeaders, cookie: sessionCookie },
      });
      assert.equal(afterLogout.status, 401);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
