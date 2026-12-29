import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import { HubServer } from '../src/server.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

describe('ui & worker-token security: strict CSP UI at /hub and WhoIs worker join SSRF/tag defenses', () => {
  it('serves /hub, /hub/assets/app.js, and /hub/assets/app.css with strict CSP and zero inline <script> tags', async () => {
    const tmpDir = makeTempDir('t3-hub-ui-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const ownerIp = '100.64.2.10';
    const workerIp = '100.64.2.99';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-ui-1',
        nodeName: 'owner-mac.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'worker-ui-1',
        nodeName: 'worker-ui.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);

      // Tagged worker cannot view /hub UI (403)
      const workerHtml = await unixRequest(sock, {
        path: '/hub',
        headers: { 'x-forwarded-for': workerIp },
      });
      assert.equal(workerHtml.status, 403);

      // Owner gets 200 on /hub, /hub/assets/app.js, /hub/assets/app.css with strict CSP
      const htmlRes = await unixRequest(sock, {
        path: '/hub',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(htmlRes.status, 200);
      assert.ok(String(htmlRes.headers['content-type']).includes('text/html'));
      const csp = String(htmlRes.headers['content-security-policy'] ?? '');
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      assert.ok(csp.includes("frame-ancestors 'none'"));
      assert.equal(htmlRes.headers['x-frame-options'], 'DENY');

      // Verify ZERO inline <script> bodies, ZERO <style> tags, ZERO style= attributes, ZERO inline event handlers
      const scriptTags = htmlRes.text.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) ?? [];
      assert.equal(scriptTags.length, 1, 'Expected exactly one external <script src=...> tag');
      assert.ok(scriptTags[0]?.includes('src="/hub/assets/app.js"'));
      assert.equal(/<script\b[^>]*>[^<\s]+/i.test(htmlRes.text), false, 'Inline script body forbidden');
      assert.equal(/<style\b/i.test(htmlRes.text), false, 'Inline <style> tag forbidden');
      assert.equal(/\bstyle\s*=/i.test(htmlRes.text), false, 'Inline style= attribute forbidden');
      assert.equal(/\bon(?:click|change|submit|load)=/i.test(htmlRes.text), false, 'Inline event handlers forbidden');
      assert.ok(htmlRes.text.includes('id="confirm-modal"'), 'In-app confirmation modal required');

      const jsRes = await unixRequest(sock, {
        path: '/hub/assets/app.js',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(jsRes.status, 200);
      assert.ok(String(jsRes.headers['content-type']).includes('javascript'));
      assert.ok(String(jsRes.headers['content-security-policy']).includes("script-src 'self'"));
      assert.equal(jsRes.text.includes('innerHTML'), false, 'app.js must contain ZERO innerHTML');
      assert.ok(jsRes.text.includes('navigator.credentials.create'));
      assert.ok(jsRes.text.includes('navigator.credentials.get'));
      assert.ok(jsRes.text.includes('openRemoveDeviceModal'));

      // Verify device.delete removes a 0-session device cleanly when passkey-authenticated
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
        body: { bootstrapToken: config.bootstrapToken },
      });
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
      const cookie = extractCookiePair(regVerify.headers['set-cookie']);
      const delAuthed = {
        ...csrfHeaders,
        'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
        cookie,
      };
      server.db.upsertDevice({
        id: 'fe01',
        label: 'Retired Device-fe01',
        surface: 'desktop',
        defaultProfile: 'operate',
      });
      const delRes = await unixRequest(sock, {
        method: 'DELETE',
        path: '/hub/api/v1/devices/fe01',
        headers: delAuthed,
        body: {},
      });
      assert.equal(delRes.status, 200);
      assert.equal(delRes.json?.['deleted'], true);
      assert.equal(server.db.getDeviceById('fe01'), null);

      const cssRes = await unixRequest(sock, {
        path: '/hub/assets/app.css',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(cssRes.status, 200);
      assert.ok(String(cssRes.headers['content-type']).includes('text/css'));
      assert.ok(String(cssRes.headers['content-security-policy']).includes("frame-ancestors 'none'"));
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects core/workstation worker tokens, rejects non-tag:t3-worker joins with 403, and derives URL strictly from WhoIs Node.Name', async () => {
    const tmpDir = makeTempDir('t3-hub-wrk-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const ownerIp = '100.64.3.10';
    const untaggedIp = '100.64.3.20';
    const workerIp = '100.64.3.50';
    const fetchedUrls: string[] = [];

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-node',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [untaggedIp]: {
        peerIp: untaggedIp,
        nodeStableId: 'rogue-node',
        nodeName: 'rogue.example.ts.net',
        nodeTags: ['tag:server'],
        userLogin: null,
        capMap: {},
      },
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'worker-stable-xyz',
        nodeName: 'docker-worker-01.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      fetchedUrls.push(url);
      if (url.endsWith('/.well-known/t3/environment')) {
        return new Response(
          JSON.stringify({
            environmentId: 'env-mock-worker-1',
            label: 'docker-worker-01',
            serverVersion: '0.1.15',
            orchestrationProtocolVersion: 2,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/oauth/token')) {
        const claimsB64 = Buffer.from(JSON.stringify({ sid: 'hub-sid-1', rnw: 1 }), 'utf8').toString('base64url');
        return new Response(
          JSON.stringify({
            access_token: `${claimsB64}.sig`,
            token_type: 'DPoP',
            expires_in: 3600,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/auth/session')) {
        return new Response(
          JSON.stringify({
            authenticated: true,
            sessionId: 'hub-sid-1',
            permissions: ['access:read', 'access:write'],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('not found', { status: 404 });
    };

    const server = new HubServer({
      config,
      whois,
      fetchFn: mockFetch,
      dnsLookup: async () => [{ address: '100.64.3.50', family: 4 }],
    });

    try {
      const sock = await server.listenUnix(config.socketPath);
      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };

      // Authenticate owner via passkey
      const passkey = new VirtualPasskey();
      const regOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: csrfHeaders,
        body: { bootstrapToken: config.bootstrapToken },
      });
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
      const cookie = extractCookiePair(regVerify.headers['set-cookie']);
      const authed = {
        ...csrfHeaders,
        'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
        cookie,
      };

      // Attempting to mint a 'core' worker token MUST fail 400
      const badTier = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        headers: authed,
        body: { trustTier: 'core', lifecycle: 'ephemeral' },
      });
      assert.equal(badTier.status, 400);

      // Mint valid worker join token
      const mint = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        headers: authed,
        body: {
          trustTier: 'worker',
          lifecycle: 'ephemeral',
          outboundAccess: 'none',
          ttlMinutes: 30,
          reapAfterMinutes: 10,
        },
      });
      assert.equal(mint.status, 201);
      const joinToken = String(mint.json?.['token']);
      assert.ok(joinToken.startsWith('t3w_'));

      // Non-tag:t3-worker node attempting join -> 403
      const rogueJoin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': untaggedIp },
        body: { joinToken, pairingCode: 'PAIRCODE1234' },
      });
      assert.equal(rogueJoin.status, 403);

      // Valid tag:t3-worker node supplies an attacker URL -> hub IGNORES it and uses WhoIs Node.Name:7443!
      const joinRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': workerIp },
        body: {
          joinToken,
          pairingCode: 'PAIRCODE1234',
          url: 'https://evil-attacker.invalid:7443',
          primaryUrl: 'http://169.254.169.254/latest/meta-data',
        },
      });
      assert.equal(joinRes.status, 201, `Expected 201, got ${joinRes.status}: ${joinRes.text}`);
      assert.equal(joinRes.json?.['derivedUrl'], 'https://docker-worker-01.example.ts.net:7443');
      const env = joinRes.json?.['environment'] as Record<string, unknown>;
      assert.equal(env['primaryUrl'], 'https://docker-worker-01.example.ts.net:7443');
      assert.equal(env['trustTier'], 'worker');
      assert.equal(env['meshEnabled'], true);

      // Verify zero requests went to any attacker URL and all requests went to WhoIs-derived origin
      assert.ok(fetchedUrls.length >= 3);
      for (const u of fetchedUrls) {
        assert.ok(
          u.startsWith('https://docker-worker-01.example.ts.net:7443/'),
          `Unexpected URL fetched: ${u}`,
        );
      }

      // Spoofed worker leave from different StableID -> 403
      const badLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${String(env['id'])}/leave`,
        headers: { 'x-forwarded-for': untaggedIp },
      });
      assert.equal(badLeave.status, 403);

      // Battle-test: matching WhoIs StableID WITHOUT cryptographic leaveToken MUST ALSO fail 403!
      const noTokLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${String(env['id'])}/leave`,
        headers: { 'x-forwarded-for': workerIp },
      });
      assert.equal(noTokLeave.status, 403);
      assert.ok(String(joinRes.json?.['leaveToken'] ?? '').startsWith('t3wl_'));
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
