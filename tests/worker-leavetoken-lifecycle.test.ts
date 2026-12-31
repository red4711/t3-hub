import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '../src/crypto.ts';
import { redactString, redactValue } from '../src/redact.ts';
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
const ENTRYPOINT_SH = path.join(REPO_ROOT, 'docker', 't3-worker', 'entrypoint.sh');
const SCRUB_LOGS_MJS = path.join(REPO_ROOT, 'docker', 't3-worker', 'scrub-logs.mjs');

async function authenticateOwner(sock: string, ownerIp: string, config: ReturnType<typeof makeTestConfig>) {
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
    body: { bootstrapToken: config.bootstrapToken, label: 'Worker Lifecycle Owner Key' },
  });
  assert.equal(regOpt.status, 200, regOpt.text);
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
  assert.equal(regVerify.status, 200, regVerify.text);
  const cookie = extractCookiePair(regVerify.headers['set-cookie']);
  return {
    ...csrfHeaders,
    'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
    cookie,
  };
}

function makeMockWorkerFetch(workerMap: Record<string, { envId: string; label: string; sessionId: string }>): typeof fetch {
  return async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const host = new URL(url).hostname;
    const entry = workerMap[host];
    if (!entry) {
      return new Response('not found', { status: 404 });
    }
    if (url.endsWith('/.well-known/t3/environment')) {
      return new Response(
        JSON.stringify({
          environmentId: entry.envId,
          label: entry.label,
          serverVersion: '0.1.15',
          orchestrationProtocolVersion: 2,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.endsWith('/oauth/token')) {
      const claimsB64 = Buffer.from(JSON.stringify({ sid: entry.sessionId, rnw: 1 }), 'utf8').toString('base64url');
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
          sessionId: entry.sessionId,
          permissions: ['access:read', 'access:write'],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('not found', { status: 404 });
  };
}

describe('worker leaveToken contract, error paths, force-delete, and log/entrypoint hardening', () => {
  it('enforces full leaveToken contract: mint -> join -> idempotent duplicate join -> leave error paths -> clean leave -> replay 403 -> force-delete & revoke', async () => {
    const tmpDir = makeTempDir('t3-worker-leave-unit-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const ownerIp = '100.64.41.10';
    const worker1Ip = '100.64.41.51';
    const worker2Ip = '100.64.41.52';
    const worker3Ip = '100.64.41.53';
    const worker1Host = 'worker-ephem-1.example.ts.net';
    const worker2Host = 'worker-ephem-2.example.ts.net';
    const worker3Host = 'worker-impostor-3.example.ts.net';

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-leave-unit-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [worker1Ip]: {
        peerIp: worker1Ip,
        nodeStableId: 'worker-stable-01',
        nodeName: worker1Host,
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
      [worker2Ip]: {
        peerIp: worker2Ip,
        nodeStableId: 'worker-stable-02',
        nodeName: worker2Host,
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
      [worker3Ip]: {
        peerIp: worker3Ip,
        nodeStableId: 'worker-stable-03-impostor',
        nodeName: worker3Host,
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const server = new HubServer({
      config,
      whois,
      fetchFn: makeMockWorkerFetch({
        [worker1Host]: { envId: 't3-env-w1', label: 'worker-ephem-1', sessionId: 'sid-w1' },
        [worker2Host]: { envId: 't3-env-w2', label: 'worker-ephem-2', sessionId: 'sid-w2' },
        // Impostor worker3 advertises worker2's environmentId from a different Tailscale StableID
        [worker3Host]: { envId: 't3-env-w2', label: 'worker-impostor-3', sessionId: 'sid-w3' },
      }),
      dnsLookup: async (hostname) => {
        if (hostname === worker1Host) return [{ address: worker1Ip, family: 4 }];
        if (hostname === worker2Host) return [{ address: worker2Ip, family: 4 }];
        if (hostname === worker3Host) return [{ address: worker3Ip, family: 4 }];
        return [{ address: '100.64.41.99', family: 4 }];
      },
    });

    try {
      const sock = await server.listenUnix(config.socketPath);
      const authed = await authenticateOwner(sock, ownerIp, config);

      // 1. Mint single-use ephemeral join token
      const mint1 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        headers: authed,
        body: {
          trustTier: 'worker',
          lifecycle: 'ephemeral',
          outboundAccess: 'none',
          ttlMinutes: 30,
          maxUses: 1,
          reapAfterMinutes: 15,
        },
      });
      assert.equal(mint1.status, 201, mint1.text);
      const joinToken1 = String(mint1.json?.['token']);
      const token1Id = String((mint1.json?.['tokenInfo'] as Record<string, unknown>)['id']);
      assert.ok(joinToken1.startsWith('t3w_'));

      // 2. Worker 1 joins -> receives 201 + cryptographic t3wl_ leaveToken
      const join1 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker1Ip },
        body: { joinToken: joinToken1, pairingCode: 'PAIR-W1-CODE', label: 'worker-ephem-1' },
      });
      assert.equal(join1.status, 201, join1.text);
      assert.equal(join1.json?.['alreadyEnrolled'], false);
      const worker1Id = String((join1.json?.['environment'] as Record<string, unknown>)['id']);
      const leaveToken1 = String(join1.json?.['leaveToken'] ?? '');
      assert.match(leaveToken1, /^t3wl_[A-Za-z0-9_-]{43}$/);

      // 3. Idempotent duplicate join by same worker1 (same StableID + environmentId) -> 200 without burning extra use
      const dupJoin1 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker1Ip },
        body: { joinToken: joinToken1, pairingCode: 'PAIR-W1-RETRY', label: 'worker-ephem-1' },
      });
      assert.equal(dupJoin1.status, 200, dupJoin1.text);
      assert.equal(dupJoin1.json?.['alreadyEnrolled'], true);
      assert.equal(dupJoin1.json?.['leaveToken'], leaveToken1);

      // 4. Exhausted single-use token rejected 401 when used by a different worker (worker2)
      const exhaustedJoin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker2Ip },
        body: { joinToken: joinToken1, pairingCode: 'PAIR-W2-CODE', label: 'worker-ephem-2' },
      });
      assert.equal(exhaustedJoin.status, 401);
      assert.equal(exhaustedJoin.json?.['error'], 'join_token_exhausted');

      // 5. Leave error paths: missing token, malformed token, wrong HMAC token, wrong StableID -> ALL uniform 403
      const expectedUniform403 = { error: 'worker_leave_forbidden', message: 'Worker leave denied' };
      const missingLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker1Ip },
        body: {},
      });
      assert.equal(missingLeave.status, 403);
      assert.deepEqual(missingLeave.json, expectedUniform403);

      const badFormatLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker1Ip },
        body: { leaveToken: 't3wl_short' },
      });
      assert.equal(badFormatLeave.status, 403);
      assert.deepEqual(badFormatLeave.json, expectedUniform403);

      const wrongHmacToken = `t3wl_${'A'.repeat(43)}`;
      const wrongHmacLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker1Ip },
        body: { leaveToken: wrongHmacToken },
      });
      assert.equal(wrongHmacLeave.status, 403);
      assert.deepEqual(wrongHmacLeave.json, expectedUniform403);

      const wrongNodeLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker2Ip },
        body: { leaveToken: leaveToken1 },
      });
      assert.equal(wrongNodeLeave.status, 403);
      assert.deepEqual(wrongNodeLeave.json, expectedUniform403);

      // 6. Valid leave with JSON body -> 200 & removes worker
      const validLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker1Ip },
        body: { leaveToken: leaveToken1 },
      });
      assert.equal(validLeave.status, 200, validLeave.text);
      assert.equal(validLeave.json?.['left'], true);
      assert.equal(validLeave.json?.['removed'], true);
      assert.equal(server.db.getEnvironmentById(worker1Id), null);

      // 7. Replay of exact same leaveToken after removal -> uniform 403 (zero existence oracle)
      const replayLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker1Id}/leave`,
        headers: { 'x-forwarded-for': worker1Ip },
        body: { leaveToken: leaveToken1 },
      });
      assert.equal(replayLeave.status, 403);
      assert.deepEqual(replayLeave.json, expectedUniform403);

      // 8. Mint second token (maxUses=2), join worker2, attach a device link + session, revoke token, force-delete worker2
      const mint2 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        headers: authed,
        body: {
          trustTier: 'worker',
          lifecycle: 'persistent',
          outboundAccess: 'none',
          ttlMinutes: 30,
          maxUses: 2,
          reapAfterMinutes: 15,
        },
      });
      assert.equal(mint2.status, 201, mint2.text);
      const joinToken2 = String(mint2.json?.['token']);
      const token2Id = String((mint2.json?.['tokenInfo'] as Record<string, unknown>)['id']);

      const join2 = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker2Ip },
        body: { joinToken: joinToken2, pairingCode: 'PAIR-W2-CODE', label: 'worker-ephem-2' },
      });
      assert.equal(join2.status, 201, join2.text);
      const worker2Id = String((join2.json?.['environment'] as Record<string, unknown>)['id']);
      const leaveToken2 = String(join2.json?.['leaveToken'] ?? '');
      assert.match(leaveToken2, /^t3wl_[A-Za-z0-9_-]{43}$/);

      // Attach a device link & issued session referencing worker2 to verify cascade cleanup on force-delete
      server.db.upsertDevice({
        id: 'dev-wrk-test',
        label: 'Test Laptop',
        surface: 'desktop',
        defaultProfile: 'operate',
      });
      server.db.upsertDeviceEnvLink({
        deviceId: 'dev-wrk-test',
        envId: worker2Id,
        desiredProfile: 'operate',
        linkedProfile: 'operate',
        state: 'LINKED',
        approvalStatus: 'approved',
      });
      server.db.upsertIssuedSession({
        envId: worker2Id,
        sessionId: 'dev-sess-on-w2',
        kind: 'human',
        deviceId: 'dev-wrk-test',
      });
      assert.equal(server.db.listDeviceEnvLinks({ envId: worker2Id }).length, 1);
      assert.equal(server.db.listIssuedSessions({ envId: worker2Id }).length, 1);

      // Idempotent duplicate join rejected 409 environment_decommissioning for the SAME StableID,
      // while a DIFFERENT StableID receives uniform 409 environment_already_enrolled (zero cross-worker state oracle)
      server.db.updateEnvironmentPolicy(worker2Id, { status: 'decommissioning', meshEnabled: false });
      const decomJoin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker2Ip },
        body: { joinToken: joinToken2, pairingCode: 'PAIR-W2-DECOM' },
      });
      assert.equal(decomJoin.status, 409);
      assert.equal(decomJoin.json?.['error'], 'environment_decommissioning');

      // Different node (worker3Ip) advertising worker2's environmentId must NOT observe decommissioning state
      const crossWorkerDecomProbe = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker3Ip },
        body: { joinToken: joinToken2, pairingCode: 'PAIR-W2-CROSS' },
      });
      assert.equal(crossWorkerDecomProbe.status, 409);
      assert.equal(crossWorkerDecomProbe.json?.['error'], 'environment_already_enrolled');
      // Restore active before testing force-delete
      server.db.updateEnvironmentPolicy(worker2Id, { status: 'active', meshEnabled: true });

      // Revoke join token 2 -> subsequent joins with token2 MUST fail 401 join_token_revoked
      const revokeTok2 = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/workers/tokens/${token2Id}`,
        headers: authed,
        body: {},
      });
      assert.equal(revokeTok2.status, 200, revokeTok2.text);

      // Force-delete worker2 from hub -> cleans up worker, device_env_links, and issued_sessions
      const forceDel = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/environments/${worker2Id}`,
        headers: authed,
        body: {},
      });
      assert.equal(forceDel.status, 200, forceDel.text);
      assert.equal(server.db.getEnvironmentById(worker2Id), null);
      assert.equal(server.db.listDeviceEnvLinks({ envId: worker2Id }).length, 0);
      assert.equal(server.db.listIssuedSessions({ envId: worker2Id }).length, 0);

      // Stale worker2 cannot /leave (uniform 403) and cannot re-join with revoked token2 (401)
      const staleLeave = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/workers/${worker2Id}/leave`,
        headers: { 'x-forwarded-for': worker2Ip },
        body: { leaveToken: leaveToken2 },
      });
      assert.equal(staleLeave.status, 403);
      assert.deepEqual(staleLeave.json, expectedUniform403);

      const revokedRejoin = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker2Ip },
        body: { joinToken: joinToken2, pairingCode: 'PAIR-W2-REJOIN' },
      });
      assert.equal(revokedRejoin.status, 401);
      assert.equal(revokedRejoin.json?.['error'], 'join_token_revoked');

      // 9. Expired join token -> 401 join_token_expired
      const expiredJoinToken = 't3w_expired_test_token_value_1234567890ABCD';
      server.db.insertWorkerJoinToken({
        id: 'expired-tok-test-1',
        tokenHash: sha256Hex(expiredJoinToken),
        allowedTag: 'tag:t3-worker',
        trustTier: 'worker',
        lifecycle: 'ephemeral',
        outboundAccess: 'none',
        inboundFromCore: 'full-access',
        inboundFromWs: 'auto',
        reapAfterMinutes: 15,
        maxUses: 1,
        createdBy: config.ownerLogin,
        expiresAt: new Date(Date.now() - 60_000).toISOString(),
      });

      const expiredJoinRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: { 'x-forwarded-for': worker1Ip },
        body: { joinToken: expiredJoinToken, pairingCode: 'PAIR-EXP' },
      });
      assert.equal(expiredJoinRes.status, 401);
      assert.equal(expiredJoinRes.json?.['error'], 'join_token_expired');

      // 10. Audit log must contain worker lifecycle records and NEVER leak raw t3w_ or t3wl_ tokens
      const auditRows = server.db.listAuditLog({ limit: 200 });
      const auditSerialized = JSON.stringify(auditRows);
      assert.equal(auditSerialized.includes(joinToken1), false, 'joinToken1 leaked in audit log');
      assert.equal(auditSerialized.includes(joinToken2), false, 'joinToken2 leaked in audit log');
      assert.equal(auditSerialized.includes(leaveToken1), false, 'leaveToken1 leaked in audit log');
      assert.equal(auditSerialized.includes(leaveToken2), false, 'leaveToken2 leaked in audit log');
      assert.equal(/\bt3w_[A-Za-z0-9_-]{8,}\b/.test(auditSerialized), false, 'raw t3w_ leaked in audit');
      assert.equal(/\bt3wl_[A-Za-z0-9_-]{8,}\b/.test(auditSerialized), false, 'raw t3wl_ leaked in audit');
      assert.ok(auditRows.some((r) => r.action === 'worker.token_mint' && r.target === token1Id));
      assert.ok(auditRows.some((r) => r.action === 'worker.join' && r.target === worker1Id));
      assert.ok(auditRows.some((r) => r.action === 'worker.leave' && r.target === worker1Id));
      assert.ok(auditRows.some((r) => r.action === 'worker.token_revoke' && r.target === token2Id));
      assert.ok(auditRows.some((r) => r.action === 'env.delete' && r.target === worker2Id));
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('scrubs t3w_ and t3wl_ tokens (including ANSI-wrapped, underscore-prefixed, and trailing-hyphen) in scrub-logs.mjs and src/redact.ts, and verifies entrypoint.sh invariants', () => {
    const sampleJoin = 't3w_abcdefghijklmnopqrstuvwxyz1234567890ABCD';
    const sampleLeave = 't3wl_abcdefghijklmnopqrstuvwxyz1234567890ABC';
    const sampleLeaveHyphen = 't3wl_abcdefghijklmnopqrstuvwxyz1234567890A-';
    const sampleJoinHyphen = 't3w_abcdefghijklmnopqrstuvwxyz1234567890AB-';

    // src/redact.ts checks (ANSI-wrapped, underscore-prefixed, trailing-hyphen, snake_case & camelCase JSON)
    assert.equal(redactString(`leaked ${sampleLeave}`).includes(sampleLeave), false);
    assert.equal(redactString(`\x1b[32m${sampleLeave}\x1b[0m`).includes(sampleLeave), false);
    assert.equal(redactString(`foo_${sampleLeave}`).includes(sampleLeave), false);
    assert.equal(redactString(`trailing ${sampleLeaveHyphen} end`).includes(sampleLeaveHyphen), false);
    assert.equal(redactString(`\x1b[32m${sampleJoinHyphen}\x1b[0m`).includes(sampleJoinHyphen), false);
    assert.equal(redactString(`{"leaveToken":"short-secret"}`).includes('short-secret'), false);
    assert.equal(redactString(`{"leave_token":"snake-leave-secret"}`).includes('snake-leave-secret'), false);
    assert.equal(redactString(`{"join_token":"snake-join-secret"}`).includes('snake-join-secret'), false);
    assert.equal(
      redactString(`\x1b[32mBearer supersecretbearertoken123456\x1b[0m`).includes('supersecretbearertoken123456'),
      false,
    );
    const redactedObj = redactValue({ leaveToken: sampleLeave, joinToken: sampleJoin }) as Record<
      string,
      unknown
    >;
    assert.equal(redactedObj['leaveToken'], '[REDACTED]');
    assert.equal(redactedObj['joinToken'], '[REDACTED]');

    // docker/t3-worker/scrub-logs.mjs checks
    const input = [
      `Token: secret-startup-token-123`,
      `Pairing URL: https://worker.example.ts.net/pair#token=abcdef123456`,
      `App link: t3code://pair?token=abcdef123456`,
      `▄▄▄▄▄ █▀█`,
      `join=${sampleJoin} leave=${sampleLeave}`,
      `ansi=\x1b[32m${sampleLeave}\x1b[0m ansi_join=\x1b[33m${sampleJoin}\x1b[0m`,
      `prefixed=foo_${sampleLeave} hyphen=${sampleLeaveHyphen} join_hyphen=${sampleJoinHyphen}`,
      `Authorization: Bearer supersecretbearertoken123456`,
      `\x1b[32mBearer ansisecretbearertoken987654321\x1b[0m`,
      `\x1b[1m\x1b[36mDPoP ansisecretdpoptoken987654321000\x1b[0m`,
      `normal startup log line`,
    ].join('\n') + '\n';

    const scrubbed = execFileSync(process.execPath, [SCRUB_LOGS_MJS], {
      input,
      encoding: 'utf8',
    });
    assert.equal(scrubbed.includes(sampleJoin), false, 'scrub-logs.mjs leaked t3w_ token');
    assert.equal(scrubbed.includes(sampleLeave), false, 'scrub-logs.mjs leaked t3wl_ token');
    assert.equal(scrubbed.includes(sampleLeaveHyphen), false, 'scrub-logs.mjs leaked trailing-hyphen t3wl_ token');
    assert.equal(scrubbed.includes(sampleJoinHyphen), false, 'scrub-logs.mjs leaked trailing-hyphen t3w_ token');
    assert.equal(scrubbed.includes('secret-startup-token-123'), false);
    assert.equal(scrubbed.includes('abcdef123456'), false);
    assert.equal(scrubbed.includes('supersecretbearertoken123456'), false);
    assert.equal(scrubbed.includes('ansisecretbearertoken987654321'), false);
    assert.equal(scrubbed.includes('ansisecretdpoptoken987654321000'), false);
    assert.ok(scrubbed.includes('t3w_[REDACTED]'));
    assert.ok(scrubbed.includes('t3wl_[REDACTED]'));
    assert.ok(scrubbed.includes('\x1b[32mBearer [REDACTED]\x1b[0m'));
    assert.ok(scrubbed.includes('\x1b[1m\x1b[36mDPoP [REDACTED]\x1b[0m'));
    assert.ok(scrubbed.includes('[t3-worker] [redacted startup QR block]'));
    assert.ok(scrubbed.includes('normal startup log line'));

    // docker/t3-worker/entrypoint.sh structural security & timing-budget checks
    const entrypointSrc = fs.readFileSync(ENTRYPOINT_SH, 'utf8');
    assert.ok(entrypointSrc.includes('write_secret_file()'), 'atomic 0600 writer required');
    assert.ok(entrypointSrc.includes('umask 077'), 'umask 077 required for secret temp files');
    assert.ok(
      entrypointSrc.includes('rm -f "$ENROLLED_MARKER" "${ENROLLED_MARKER}.leave"'),
      'ephemeral startup/shutdown must clean both .hub-enrolled and .leave',
    );
    assert.ok(
      entrypointSrc.includes('--data-binary @-'),
      'secrets must be sent via curl stdin, never argv',
    );
    assert.ok(
      entrypointSrc.includes('--connect-timeout 3 --max-time 3') &&
        entrypointSrc.includes('--connect-timeout 2 --max-time 2'),
      'ephemeral /leave must use bounded 3s + 0.5s + 2s = 5.5s max budget',
    );
    assert.equal(
      entrypointSrc.includes('--arg leaveToken'),
      false,
      'leaveToken must never be passed as jq --arg argv',
    );
    assert.equal(
      entrypointSrc.includes('--arg joinToken'),
      false,
      'joinToken must never be passed as jq --arg argv',
    );
  });
});
