import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { redactString, redactValue, sanitizeErrorMessage } from '../src/redact.ts';
import { HubServer } from '../src/server.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

describe('Stage 10B: Scoped Tailscale-WhoIs-Bound t3h_ Agent Tokens, admin.sock, & UI Tokens Tab', () => {
  it('enforces HKDF-HMAC zero-plaintext storage, redaction, WhoIs binding, mixed-auth/no-fallback, scopes, rate-limit, audit actor, and Agent-SSRF block', async () => {
    const tmpDir = makeTempDir('t3-hub-10b-tokens-');
    const adminSockPath = path.join(tmpDir, 'admin.sock');
    let nowMs = Date.now();

    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSockPath,
      allowLoopbackForTests: false,
      allowedPublicHosts: ['t3.custom.dev'],
      allowedLanCidrs: ['192.168.100.0/24'],
      agentAuthFailLimitPerMin: 5,
    });

    const ownerIp = '100.64.10.1';
    const agentIp = '100.64.10.20';
    const otherAgentIp = '100.64.10.21';
    const taggedAgentIp = '100.64.10.22';
    const workerIp = '100.64.10.23';

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'n-owner-1',
        nodeName: 'owner-mac.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-agent-stable-1',
        nodeName: 'agent-vm.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
      [otherAgentIp]: {
        peerIp: otherAgentIp,
        nodeStableId: 'n-other-node-2',
        nodeName: 'other-vm.example.ts.net',
        nodeTags: ['tag:other'],
        userLogin: null,
        capMap: {},
      },
      [taggedAgentIp]: {
        peerIp: taggedAgentIp,
        nodeStableId: 'n-tagged-agent-3',
        nodeName: 'agent-pool-2.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'n-worker-1',
        nodeName: 'worker-01.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const dnsLookup = async (host: string) => {
      if (host === 'box.example.ts.net') return [{ address: '100.64.99.1', family: 4 }];
      if (host === 'prod-0000000000000000.t3coderelay.com') return [{ address: '104.21.44.10', family: 4 }];
      if (host === 't3.custom.dev') return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${host}`);
    };

    const server = new HubServer({
      config,
      whois,
      dnsLookup,
      nowFn: () => nowMs,
    });

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(adminSockPath);
      assert.equal(adminSock, adminSockPath);

      // 1. Verify admin.sock has strict 0600 permissions
      const adminStat = fs.statSync(adminSockPath);
      assert.equal(adminStat.mode & 0o777, 0o600);

      // 2. Verify admin.sock rejects X-Forwarded-For, Forwarded, and X-Real-IP with 403
      for (const [hdr, val] of [
        ['x-forwarded-for', '100.64.10.1'],
        ['forwarded', 'for=100.64.10.1'],
        ['x-real-ip', '100.64.10.1'],
      ] as const) {
        const blocked = await unixRequest(adminSockPath, {
          path: '/hub/api/v1/overview',
          headers: { [hdr]: val },
        });
        assert.equal(blocked.status, 403);
        assert.equal(blocked.json?.['error'], 'forwarded_headers_forbidden_on_admin_socket');
      }

      // 3. Verify admin.sock rejects Web UI & WebAuthn & Lane 2 worker join routes with 404
      for (const forbiddenPath of [
        '/hub',
        '/hub/api/v1/auth/webauthn/login/options',
        '/hub/api/v1/workers/join',
      ]) {
        const res = await unixRequest(adminSockPath, {
          method: forbiddenPath === '/hub' ? 'GET' : 'POST',
          path: forbiddenPath,
          body: forbiddenPath === '/hub' ? undefined : {},
        });
        assert.equal(res.status, 404, `Expected 404 on admin.sock ${forbiddenPath}`);
      }

      // 4. Verify admin.sock authenticates as local-admin and mints scoped t3h_ token headlessly
      const adminWhoami = await unixRequest(adminSockPath, { path: '/hub/api/v1/auth/whoami' });
      assert.equal(adminWhoami.status, 200);
      assert.equal(adminWhoami.json?.['authKind'], 'local-admin');
      assert.equal(adminWhoami.json?.['authenticated'], true);

      const mintRes = await unixRequest(adminSockPath, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'agent-orch-1',
          bindingType: 'stable_id',
          bindingValue: 'n-agent-stable-1',
          preset: 'orchestrator',
          ttl: '1h',
        },
      });
      assert.equal(mintRes.status, 201, `Mint failed: ${mintRes.text}`);
      const rawToken = String(mintRes.json?.['token']);
      const tokenRecord = mintRes.json?.['record'] as Record<string, unknown>;
      assert.match(rawToken, /^t3h_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}$/);
      const rawSecret = rawToken.split('.')[1]!;

      // 5. Verify ZERO plaintext token or secret stored in SQLite DB or on disk!
      const rawRow = server.db.getAgentTokenById(String(tokenRecord['id']));
      assert.ok(rawRow);
      assert.equal(JSON.stringify(rawRow).includes(rawToken), false);
      assert.equal(JSON.stringify(rawRow).includes(rawSecret), false);
      assert.notEqual(rawRow.secret_hash, rawSecret);
      const dbBytes = fs.readFileSync(config.dbPath);
      assert.equal(dbBytes.includes(Buffer.from(rawToken, 'utf8')), false);
      assert.equal(dbBytes.includes(Buffer.from(rawSecret, 'utf8')), false);

      // 6. Verify redaction of t3h_ and t3w_ tokens everywhere
      const sampleWorkerTok = 't3w_0123456789abcdef0123456789abcdef';
      assert.equal(
        redactString(`leak ${rawToken} and ${sampleWorkerTok}`).includes(rawSecret),
        false,
      );
      assert.equal(
        redactString(`leak ${rawToken} and ${sampleWorkerTok}`).includes(sampleWorkerTok),
        false,
      );
      assert.ok(redactString(`tok ${rawToken}`).includes('[REDACTED_AGENT_TOKEN]'));
      assert.ok(redactString(`tok ${sampleWorkerTok}`).includes('[REDACTED_WORKER_TOKEN]'));
      assert.equal(
        sanitizeErrorMessage(new Error(`Bearer ${rawToken}`)).includes(rawSecret),
        false,
      );
      const redactedObj = redactValue({ agentToken: rawToken, msg: sampleWorkerTok }) as Record<
        string,
        unknown
      >;
      assert.equal(redactedObj['agentToken'], '[REDACTED]');
      assert.equal(redactedObj['msg'], '[REDACTED_WORKER_TOKEN]');

      // 7. Tagged node WITHOUT Bearer token still receives uniform 403 (detailed reason audited only, P2-5)
      const ambientTagged = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': agentIp },
      });
      assert.equal(ambientTagged.status, 403);
      assert.deepEqual(ambientTagged.json, { error: 'forbidden', message: 'Forbidden' });
      const taggedDenyAudit = server.audit
        .list({ limit: 10 })
        .find((r) => r.action === 'http.get' && r.outcome === 'denied');
      assert.ok(taggedDenyAudit && taggedDenyAudit.detail_json.includes('tagged_node_forbidden'));

      // 8. Valid Bearer token from bound stable_id succeeds AND bypasses browser CSRF headers
      const agentWhoami = await unixRequest(hubSock, {
        path: '/hub/api/v1/auth/whoami',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${rawToken}`,
        },
      });
      assert.equal(agentWhoami.status, 200);
      assert.equal(agentWhoami.json?.['authKind'], 'agent-token');
      assert.equal(agentWhoami.json?.['tokenLabel'], 'agent-orch-1');

      const agentReconcile = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${rawToken}`,
        },
        body: {},
      });
      assert.equal(agentReconcile.status, 200);

      // Verify last_used_at, last_used_ip updated and structured actor recorded in audit_log
      const updatedTokRow = server.db.getAgentTokenById(String(tokenRecord['id']));
      assert.ok(updatedTokRow?.last_used_at);
      assert.equal(updatedTokRow?.last_used_ip, agentIp);

      const auditRows = server.audit.list({ limit: 20 });
      const agentAudit = auditRows.find((r) => r.action === 'agent.mesh.reconcile');
      assert.ok(agentAudit, 'Expected agent.mesh.reconcile audit entry');
      const parsedDetail = JSON.parse(agentAudit.detail_json) as {
        actor?: { kind?: string; label?: string; tokenId?: string; nodeName?: string; scopes?: string[] };
      };
      assert.equal(parsedDetail.actor?.kind, 'agent-token');
      assert.equal(parsedDetail.actor?.label, 'agent-orch-1');
      assert.equal(parsedDetail.actor?.tokenId, String(tokenRecord['id']));
      assert.equal(parsedDetail.actor?.nodeName, 'agent-vm.example.ts.net');
      assert.deepEqual(parsedDetail.actor?.scopes, ['read', 'env:write', 'mesh:operate', 'worker:manage']);

      // 9. WhoIs caller binding mismatch (stolen token replayed from other node) -> 403
      const wrongNodeRes = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': otherAgentIp,
          authorization: `Bearer ${rawToken}`,
        },
      });
      assert.equal(wrongNodeRes.status, 403);
      assert.equal(wrongNodeRes.json?.['error'], 'token_binding_mismatch');

      // 10. Scope enforcement: orchestrator token CANNOT call lockdown, onboard, panic-revoke, or tokens
      for (const denied of [
        { method: 'POST', path: '/hub/api/v1/lockdown', body: { dryRun: true } },
        { method: 'POST', path: '/hub/api/v1/onboard/mint', body: { deviceName: 'x' } },
        { method: 'GET', path: '/hub/api/v1/tokens' },
      ]) {
        const res = await unixRequest(hubSock, {
          method: denied.method,
          path: denied.path,
          headers: {
            'x-forwarded-for': agentIp,
            authorization: `Bearer ${rawToken}`,
          },
          body: denied.body,
        });
        assert.equal(res.status, 403, `Expected 403 on ${denied.path}, got ${res.status}`);
        assert.equal(res.json?.['error'], 'insufficient_scope');
      }

      // 11. CRITICAL Agent-SSRF Invariant over HTTP: orchestrator t3h_ token can dry-run tailnet,
      //     but MUST get 403 non_tailnet_requires_owner_auth for t3-relay, public-https, and lan-https!
      const tailnetDry = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${rawToken}`,
        },
        body: { url: 'https://box.example.ts.net:7443', dryRun: true },
      });
      assert.equal(tailnetDry.status, 200);
      assert.equal(tailnetDry.json?.['dryRun'], true);

      for (const nonTailnetUrl of [
        'https://prod-0000000000000000.t3coderelay.com',
        'https://t3.custom.dev',
        'https://192.168.100.50:7443',
      ]) {
        const blockedEnroll = await unixRequest(hubSock, {
          method: 'POST',
          path: '/hub/api/v1/environments',
          headers: {
            'x-forwarded-for': agentIp,
            authorization: `Bearer ${rawToken}`,
          },
          body: { url: nonTailnetUrl, pairingCode: 'PAIR1234', dryRun: true },
        });
        assert.equal(
          blockedEnroll.status,
          403,
          `Expected 403 for agent-token enrolling ${nonTailnetUrl}, got ${blockedEnroll.status}: ${blockedEnroll.text}`,
        );
        assert.equal(blockedEnroll.json?.['error'], 'non_tailnet_requires_owner_auth');

        // Local-admin on admin.sock IS permitted to dry-run non-tailnet enrollment
        const adminAllowed = await unixRequest(adminSockPath, {
          method: 'POST',
          path: '/hub/api/v1/environments',
          body: { url: nonTailnetUrl, dryRun: true },
        });
        assert.equal(adminAllowed.status, 200, `Expected admin.sock 200 for ${nonTailnetUrl}`);
      }

      // 12. Register a valid owner passkey session to test mixed-auth (400) and bad-Bearer no-fallback (401)
      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };
      const passkey = new VirtualPasskey();
      const regOpt = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: csrfHeaders,
        body: { bootstrapToken: config.bootstrapToken },
      });
      const regVerify = await unixRequest(hubSock, {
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

      // Mixed cookie + Bearer -> 400 ambiguous_auth_credentials
      const mixed = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': ownerIp,
          cookie,
          authorization: `Bearer ${rawToken}`,
        },
      });
      assert.equal(mixed.status, 400);
      assert.equal(mixed.json?.['error'], 'ambiguous_auth_credentials');

      // Bad Bearer token on owner IP NEVER falls back to owner WhoIs -> 401
      const badBearer = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': ownerIp,
          authorization: 'Bearer t3h_0000000000000000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        },
      });
      assert.equal(badBearer.status, 401);
      assert.equal(badBearer.json?.['error'], 'invalid_agent_token');

      // 13. Tag binding + owner_login binding + worker tag guard + no privilege escalation
      const tagMint = await unixRequest(adminSockPath, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'tag-bound-token',
          bindingType: 'tag',
          bindingValue: 'tag:t3-agent',
          scopes: ['read', 'token:admin'],
          ttl: '2h',
        },
      });
      assert.equal(tagMint.status, 201);
      const tagToken = String(tagMint.json?.['token']);

      const tagOk = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: {
          'x-forwarded-for': taggedAgentIp,
          authorization: `Bearer ${tagToken}`,
        },
      });
      assert.equal(tagOk.status, 200);

      // No privilege escalation: token:admin without security:lockdown cannot mint security:lockdown
      const escalate = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: {
          'x-forwarded-for': taggedAgentIp,
          authorization: `Bearer ${tagToken}`,
        },
        body: {
          label: 'escalated',
          bindingType: 'tag',
          bindingValue: 'tag:t3-agent',
          scopes: ['read', 'security:lockdown'],
        },
      });
      assert.equal(escalate.status, 403);
      assert.equal(escalate.json?.['error'], 'privilege_escalation_forbidden');

      // Worker tag cannot get mutating scopes
      const badWorkerTag = await unixRequest(adminSockPath, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'bad-worker-tok',
          bindingType: 'tag',
          bindingValue: 'tag:t3-worker',
          scopes: ['read', 'env:write'],
        },
      });
      assert.equal(badWorkerTag.status, 400);
      assert.equal(badWorkerTag.json?.['error'], 'worker_tag_scope_denied');

      // Owner login binding works for untagged owner, rejects tagged node
      const ownerBindMint = await unixRequest(adminSockPath, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'owner-cli',
          bindingType: 'owner_login',
          bindingValue: config.ownerLogin,
          preset: 'readonly',
          ttl: '2h',
        },
      });
      assert.equal(ownerBindMint.status, 201);
      const ownerToken = String(ownerBindMint.json?.['token']);

      const ownerTokOk = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${ownerToken}` },
      });
      assert.equal(ownerTokOk.status, 200);

      const ownerTokOnWorker = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': workerIp, authorization: `Bearer ${ownerToken}` },
      });
      assert.equal(ownerTokOnWorker.status, 403);

      // 14. Expiry check (advance clock past 1h TTL of rawToken)
      nowMs += 3_700_000;
      const expiredRes = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': agentIp, authorization: `Bearer ${rawToken}` },
      });
      assert.equal(expiredRes.status, 401);
      assert.equal(expiredRes.json?.['error'], 'token_expired');

      // 15. Revocation check on still-valid tagToken
      const revokeRes = await unixRequest(adminSockPath, {
        method: 'DELETE',
        path: '/hub/api/v1/tokens/tag-bound-token',
        body: {},
      });
      assert.equal(revokeRes.status, 200);
      assert.equal(revokeRes.json?.['revoked'], true);

      const revokedRes = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': taggedAgentIp, authorization: `Bearer ${tagToken}` },
      });
      assert.equal(revokedRes.status, 401);
      assert.equal(revokedRes.json?.['error'], 'token_revoked');

      // 16. Rate limit on repeated auth failures -> 429 + Retry-After
      for (let i = 0; i < 6; i++) {
        const res = await unixRequest(hubSock, {
          path: '/hub/api/v1/overview',
          headers: {
            'x-forwarded-for': workerIp,
            authorization: 'Bearer t3h_1111111111111111.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
          },
        });
        if (i < 5) {
          assert.equal(res.status, 401);
        } else {
          assert.equal(res.status, 429);
          assert.equal(res.json?.['error'], 'rate_limited');
          assert.ok(Number(res.headers['retry-after']) >= 1);
        }
      }

      // 17. Verify /hub UI strict-CSP with new 7th Tokens tab (zero innerHTML, zero inline script)
      const uiHtml = await unixRequest(hubSock, {
        path: '/hub',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(uiHtml.status, 200);
      assert.ok(uiHtml.text.includes('data-tab="tokens"'));
      assert.ok(uiHtml.text.includes('id="panel-tokens"'));
      assert.ok(uiHtml.text.includes('id="form-agent-token"'));
      assert.ok(uiHtml.text.includes('id="token-reveal-banner"'));
      assert.equal(/<script\b[^>]*>[^<\s]+/i.test(uiHtml.text), false);
      assert.equal(/\bon(?:click|change|submit|load)=/i.test(uiHtml.text), false);

      const uiJs = await unixRequest(hubSock, {
        path: '/hub/assets/app.js',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(uiJs.status, 200);
      assert.equal(uiJs.text.includes('innerHTML'), false, 'app.js must never use innerHTML');
      assert.ok(uiJs.text.includes('/hub/api/v1/tokens'));
      assert.ok(uiJs.text.includes('T3_HUB_TOKEN_FILE'));
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
