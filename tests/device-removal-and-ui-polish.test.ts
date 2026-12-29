import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HubApiClient } from '../src/client.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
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

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_T3_HUB = path.join(REPO_ROOT, 'bin', 't3-hub');

function runBin(binPath: string, args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (c: string) => {
      stdout += c;
    });
    child.stderr.on('data', (c: string) => {
      stderr += c;
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

async function seedMockEnv(
  server: HubServer,
  opts: {
    id: string;
    label: string;
    primaryUrl: string;
    trustTier: 'core' | 'workstation' | 'worker' | 'sandbox';
    online: boolean;
    dpopSessionId?: string;
  },
) {
  const kp = await generateDpopKeyPair();
  const future = new Date(Date.now() + 86_400_000).toISOString();
  const windowFuture = new Date(Date.now() + 25 * 86_400_000).toISOString();
  server.db.insertEnvironment({
    id: opts.id,
    environmentId: `t3-${opts.id}`,
    label: opts.label,
    primaryUrl: opts.primaryUrl,
    transportClass: 'tailnet',
    egressZones: ['tailnet', 'internet'],
    lifecycle: 'persistent',
    trustTier: opts.trustTier,
    meshEnabled: true,
    status: 'active',
    serverVersion: '0.1.16',
    orchestrationProto: 2,
    dpopThumbprint: kp.jkt,
    dpopSessionId: opts.dpopSessionId ?? `hub-sid-${opts.id}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: 'eyJzaWQiOiJodWItc2lkIn0.sig',
    dpopTokenExpiresAt: future,
    dpopWindowExpiresAt: windowFuture,
    online: opts.online,
    lastSeenAt: opts.online ? new Date().toISOString() : null,
  });
}

describe('device.delete backend op, CLI/MCP parity, auth guards, and UI polish + strict CSP', () => {
  it('supports 0-session removal (revoking unredeemed pairing links), 409 active/protected guards, revokeSessions=true, dryRun, auth guards, and CLI/MCP parity', async () => {
    const tmpDir = makeTempDir('t3-hub-dev-del-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      allowLoopbackForTests: false,
    });

    const ownerIp = '100.64.71.10';
    const agentReadIp = '100.64.71.20';
    const agentRevokeIp = '100.64.71.21';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-devdel-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentReadIp]: {
        peerIp: agentReadIp,
        nodeStableId: 'agent-ro-1',
        nodeName: 'agent-ro.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
      [agentRevokeIp]: {
        peerIp: agentRevokeIp,
        nodeStableId: 'agent-rev-1',
        nodeName: 'agent-rev.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });

    // Stateful mock T3 fleet for core-primary (online) + ws-dev (offline)
    const liveCoreSessions = new Map<string, Record<string, unknown>>([
      [
        'hub-sid-env-core',
        {
          sessionId: 'hub-sid-env-core',
          subject: 'owner',
          current: true,
          method: 'dpop',
          client: { label: 't3-hub' },
          connected: true,
        },
      ],
    ]);
    const mintedCoreLinks = new Map<string, { id: string; label: string }>();
    const revokedCoreLinks: string[] = [];
    const revokedCoreSessions: string[] = [];
    let linkSeq = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (!url.startsWith('https://core-primary.example.ts.net:7443/')) {
        return new Response('unreachable', { status: 503 });
      }
      if (url.endsWith('/api/auth/pairing-token') && method === 'POST') {
        linkSeq += 1;
        const id = `pl-core-${linkSeq}`;
        const rawBody = typeof init?.body === 'string' ? JSON.parse(init.body) as Record<string, unknown> : {};
        mintedCoreLinks.set(id, { id, label: String(rawBody['label'] ?? 'dev') });
        return new Response(
          JSON.stringify({
            id,
            credential: `cred-${id}`,
            expiresAt: new Date(Date.now() + 120_000).toISOString(),
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/auth/pairing-links/revoke') && method === 'POST') {
        const rawBody = typeof init?.body === 'string' ? JSON.parse(init.body) as Record<string, unknown> : {};
        const pid = String(rawBody['id'] ?? '');
        const existed = mintedCoreLinks.delete(pid);
        revokedCoreLinks.push(pid);
        return new Response(JSON.stringify({ revoked: existed || pid.length > 0 }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/api/auth/access') && method === 'GET') {
        return new Response(
          JSON.stringify({
            clientSessions: [...liveCoreSessions.values()],
            pairingLinks: [...mintedCoreLinks.values()],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/auth/clients/revoke') && method === 'POST') {
        const rawBody = typeof init?.body === 'string' ? JSON.parse(init.body) as Record<string, unknown> : {};
        const sid = String(rawBody['sessionId'] ?? '');
        liveCoreSessions.delete(sid);
        revokedCoreSessions.push(sid);
        return new Response(JSON.stringify({ revoked: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    };

    const server = new HubServer({
      config,
      whois,
      fetchFn: mockFetch,
      dnsLookup: async (host) => {
        if (host === 'core-primary.example.ts.net') return [{ address: '100.64.71.50', family: 4 }];
        if (host === 'ws-dev.example.ts.net') return [{ address: '100.64.71.51', family: 4 }];
        throw new Error(`ENOTFOUND ${host}`);
      },
    });
    server.t3Client.getAuthAccessSnapshot = async (baseUrl) => {
      if (!baseUrl.startsWith('https://core-primary.example.ts.net:7443')) {
        throw new Error('host_offline');
      }
      return {
        clientSessions: [...liveCoreSessions.values()],
        pairingLinks: [...mintedCoreLinks.values()],
        connectDevices: [],
      };
    };

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      await seedMockEnv(server, {
        id: 'env-core',
        label: 'core-primary',
        primaryUrl: 'https://core-primary.example.ts.net:7443',
        trustTier: 'core',
        online: true,
      });
      await seedMockEnv(server, {
        id: 'env-ws-off',
        label: 'ws-dev',
        primaryUrl: 'https://ws-dev.example.ts.net:7443',
        trustTier: 'workstation',
        online: false,
      });

      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };

      // Bootstrap owner passkey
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
      const authed = {
        ...csrfHeaders,
        'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
        cookie,
      };

      // Mint read-only and security:revoke agent tokens for auth/scope tests
      const roTokRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'ro-bot',
          bindingType: 'stable_id',
          bindingValue: 'agent-ro-1',
          scopes: ['read'],
        },
      });
      assert.equal(roTokRes.status, 201);
      const roBearer = String(roTokRes.json?.['token']);

      const revTokRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'rev-bot',
          bindingType: 'stable_id',
          bindingValue: 'agent-rev-1',
          scopes: ['read', 'security:revoke'],
        },
      });
      assert.equal(revTokRes.status, 201);
      const revBearer = String(revTokRes.json?.['token']);

      // ---- 1. 0-session device removal (including pending auto-revoke pairing link cleanup!) ----
      const mintZero = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        headers: authed,
        body: {
          deviceName: 'Unpaired Tablet',
          surface: 'mobile',
          scopeProfile: 'operate',
          environmentIds: ['env-core'],
        },
      });
      assert.equal(mintZero.status, 200);
      const zeroDev = mintZero.json?.['device'] as { id: string; label: string };
      const zeroLinks = mintZero.json?.['links'] as Array<{ pairingLinkId: string }>;
      assert.ok(zeroDev?.id);
      assert.equal(zeroLinks.length, 1);

      // Auth guard: locked owner (no cookie) -> 401
      const unauthDel = await unixRequest(hubSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${encodeURIComponent(zeroDev.id)}`,
        headers: csrfHeaders,
        body: {},
      });
      assert.equal(unauthDel.status, 401);

      // Auth guard: read-only agent token -> 403
      const roDel = await unixRequest(hubSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${encodeURIComponent(zeroDev.id)}`,
        headers: {
          'x-forwarded-for': agentReadIp,
          authorization: `Bearer ${roBearer}`,
        },
        body: {},
      });
      assert.equal(roDel.status, 403);

      // Dry-run preview does not mutate state
      const dryZero = await unixRequest(hubSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${encodeURIComponent(zeroDev.id)}`,
        headers: authed,
        body: { dryRun: true },
      });
      assert.equal(dryZero.status, 200);
      assert.equal(dryZero.json?.['dryRun'], true);
      assert.equal(dryZero.json?.['operationId'], 'device.delete');
      const dryPlan = (dryZero.json?.['plan'] as { changes: Record<string, unknown> }).changes;
      assert.equal(dryPlan['deviceId'], zeroDev.id);
      assert.equal(dryPlan['activeSessionCount'], 0);
      assert.equal(dryPlan['protected'], false);
      assert.ok(server.db.getDeviceById(zeroDev.id), 'dryRun must not delete device');

      // Delete 0-session device via security:revoke agent token -> 200 (must NOT block on auto-revoke timer!)
      const delZero = await unixRequest(hubSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${encodeURIComponent(zeroDev.id)}`,
        headers: {
          'x-forwarded-for': agentRevokeIp,
          authorization: `Bearer ${revBearer}`,
        },
        body: {},
      });
      assert.equal(delZero.status, 200, delZero.text);
      assert.equal(delZero.json?.['deleted'], true);
      assert.deepEqual(delZero.json?.['revokedOnline'], []);
      assert.deepEqual(delZero.json?.['queuedOfflineHosts'], []);
      // Unredeemed pairing link was revoked on core-primary
      assert.ok(revokedCoreLinks.includes(zeroLinks[0]!.pairingLinkId));
      // Device disappears from DB, device.list, and device.blast_radius
      assert.equal(server.db.getDeviceById(zeroDev.id), null);
      const listAfterZero = await unixRequest(adminSock, { path: '/hub/api/v1/devices' });
      assert.equal(
        (listAfterZero.json?.['devices'] as Array<{ id: string }>).some((d) => d.id === zeroDev.id),
        false,
      );
      const blastAfterZero = await unixRequest(adminSock, { path: '/hub/api/v1/devices/blast-radius' });
      assert.equal(
        (blastAfterZero.json?.['devices'] as Array<{ deviceId: string | null }>).some(
          (d) => d.deviceId === zeroDev.id,
        ),
        false,
      );
      // Audit entry recorded
      const audits = server.db.listAuditLog({ limit: 50 });
      assert.ok(audits.some((a) => a.action === 'device.delete' && a.target === zeroDev.id && a.outcome === 'ok'));

      // Unknown device -> 404
      const notFoundDel = await unixRequest(adminSock, {
        method: 'DELETE',
        path: '/hub/api/v1/devices/does-not-exist',
        body: {},
      });
      assert.equal(notFoundDel.status, 404);
      assert.equal(notFoundDel.json?.['error'], 'device_not_found');

      // ---- 2. Active sessions guard (409) + revokeSessions: true + offline queue ----
      const activeDev = server.db.upsertDevice({
        id: 'ab12',
        label: 'Work Laptop-ab12',
        surface: 'desktop',
        defaultProfile: 'operate',
      });
      liveCoreSessions.set('sess-laptop-core', {
        sessionId: 'sess-laptop-core',
        subject: 'client',
        method: 'pairing',
        client: { label: activeDev.label },
        connected: true,
      });
      server.db.upsertIssuedSession({
        envId: 'env-core',
        sessionId: 'sess-laptop-core',
        kind: 'human',
        deviceId: activeDev.id,
      });
      server.db.upsertIssuedSession({
        envId: 'env-ws-off',
        sessionId: 'sess-laptop-ws',
        kind: 'human',
        deviceId: activeDev.id,
      });

      // Without revokeSessions -> 409 device_has_active_sessions
      const conflictActive = await unixRequest(hubSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${activeDev.id}`,
        headers: authed,
        body: {},
      });
      assert.equal(conflictActive.status, 409);
      assert.equal(conflictActive.json?.['error'], 'device_has_active_sessions');
      assert.ok(server.db.getDeviceById(activeDev.id), '409 must keep device intact');

      // ---- 3. Protected session guard (409 even when revokeSessions: true) ----
      server.db.addProtectedSession({
        envId: 'env-core',
        sessionId: 'sess-laptop-core',
        reason: 'Critical admin terminal',
        createdBy: config.ownerLogin,
      });
      const conflictProtected = await unixRequest(hubSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${activeDev.id}`,
        headers: authed,
        body: { revokeSessions: true },
      });
      assert.equal(conflictProtected.status, 409);
      assert.equal(conflictProtected.json?.['error'], 'device_has_protected_sessions');
      assert.ok(server.db.getDeviceById(activeDev.id), 'protected guard must keep device intact');

      // Unprotect and remove with revokeSessions: true -> revokes online, queues offline, deletes row
      server.db.removeProtectedSession('env-core', 'sess-laptop-core');
      const delActive = await unixRequest(hubSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${activeDev.id}`,
        headers: authed,
        body: { revokeSessions: true },
      });
      assert.equal(delActive.status, 200, delActive.text);
      assert.equal(delActive.json?.['deleted'], true);
      assert.deepEqual(delActive.json?.['revokedOnline'], [
        { envId: 'env-core', sessionId: 'sess-laptop-core' },
      ]);
      assert.deepEqual(delActive.json?.['queuedOfflineHosts'], ['env-ws-off']);
      assert.ok(revokedCoreSessions.includes('sess-laptop-core'));
      assert.equal(server.db.getDeviceById(activeDev.id), null);

      // ---- 4. CLI `t3-hub device delete` parity ----
      const cliDev = server.db.upsertDevice({
        id: 'cd34',
        label: 'CLI Phone-cd34',
        surface: 'mobile',
        defaultProfile: 'read-only',
      });

      // Dry-run works without --yes
      const cliDry = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'device',
        'delete',
        cliDev.id,
        '--dry-run',
      ]);
      assert.equal(cliDry.code, 0, cliDry.stderr);
      const cliDryJson = JSON.parse(cliDry.stdout) as { dryRun: boolean; operationId: string };
      assert.equal(cliDryJson.dryRun, true);
      assert.equal(cliDryJson.operationId, 'device.delete');

      // Missing --yes refused with exit code 2
      const cliNoYes = await runBin(BIN_T3_HUB, ['--socket', adminSock, 'device', 'delete', cliDev.id]);
      assert.equal(cliNoYes.code, 2);

      // With --yes succeeds
      const cliDel = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'device',
        'delete',
        cliDev.id,
        '--revoke-sessions',
        '--yes',
      ]);
      assert.equal(cliDel.code, 0, cliDel.stderr);
      const cliDelJson = JSON.parse(cliDel.stdout) as { deleted: boolean };
      assert.equal(cliDelJson.deleted, true);
      assert.equal(server.db.getDeviceById(cliDev.id), null);

      // ---- 5. MCP `device_delete` parity ----
      const mcpDev = server.db.upsertDevice({
        id: 'ef56',
        label: 'MCP Browser-ef56',
        surface: 'browser',
        defaultProfile: 'read-only',
      });

      // Without allowDestructive: device_delete is hidden
      const safeOut = new PassThrough();
      const safeChunks: string[] = [];
      safeOut.setEncoding('utf8');
      safeOut.on('data', (c: string) => safeChunks.push(c));
      const safeMcp = new HubMcpStdioServer({
        client: new HubApiClient({ kind: 'unix', socketPath: adminSock }),
        allowDestructive: false,
        stdout: safeOut,
        stderr: new PassThrough(),
      });
      await safeMcp.handleMessage(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }));
      const safeList = JSON.parse(safeChunks.join('').trim()) as {
        result: { tools: Array<{ name: string }> };
      };
      assert.equal(safeList.result.tools.some((t) => t.name === 'device_delete'), false);

      // With allowDestructive: device_delete is exposed and executes cleanly
      const destOut = new PassThrough();
      const destChunks: string[] = [];
      destOut.setEncoding('utf8');
      destOut.on('data', (c: string) => destChunks.push(c));
      const destMcp = new HubMcpStdioServer({
        client: new HubApiClient({ kind: 'unix', socketPath: adminSock }),
        allowDestructive: true,
        stdout: destOut,
        stderr: new PassThrough(),
      });
      await destMcp.handleMessage(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }));
      await destMcp.handleMessage(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'device_delete', arguments: { id: mcpDev.id } },
        }),
      );
      const destFrames = destChunks
        .join('')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as { id: number; result?: Record<string, unknown> });
      const destTools = (destFrames[0]?.result?.['tools'] as Array<{ name: string }>) ?? [];
      assert.ok(destTools.some((t) => t.name === 'device_delete'));
      assert.equal(destFrames[1]?.result?.['isError'], false);
      const mcpResult = destFrames[1]?.result?.['structuredContent'] as { deleted?: boolean };
      assert.equal(mcpResult?.deleted, true);
      assert.equal(server.db.getDeviceById(mcpDev.id), null);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('serves redesigned UI with strict CSP, zero innerHTML/inline handlers/window.confirm, light+dark themes, and all polish + removal hooks', async () => {
    const tmpDir = makeTempDir('t3-hub-ui-polish-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const ownerIp = '100.64.72.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-polish-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    // Valid JS syntax check
    execFileSync(process.execPath, ['--check', path.join(REPO_ROOT, 'src', 'ui', 'app.js')], {
      stdio: 'pipe',
    });

    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const [htmlRes, jsRes, cssRes] = await Promise.all([
        unixRequest(sock, { path: '/hub', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/app.js', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/app.css', headers: { 'x-forwarded-for': ownerIp } }),
      ]);

      assert.equal(htmlRes.status, 200);
      assert.equal(jsRes.status, 200);
      assert.equal(cssRes.status, 200);

      // Strict CSP invariants
      const csp = String(htmlRes.headers['content-security-policy'] ?? '');
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      assert.ok(!csp.includes('unsafe-inline'));
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(htmlRes.text), false, 'Zero inline <script> tags');
      assert.equal(/<style\b/i.test(htmlRes.text), false, 'Zero <style> tags');
      assert.equal(/\bstyle\s*=/i.test(htmlRes.text), false, 'Zero inline style= attributes');
      assert.equal(/\bon(?:click|change|submit|load)=/i.test(htmlRes.text), false, 'Zero inline handlers');
      assert.equal(/https?:\/\/fonts\./i.test(htmlRes.text + cssRes.text), false, 'Zero external font URLs');

      // Zero innerHTML and zero window.confirm / bare confirm() in app.js
      assert.equal(jsRes.text.includes('innerHTML'), false, 'app.js must contain ZERO innerHTML');
      assert.equal(/\bwindow\.confirm\s*\(/.test(jsRes.text), false, 'app.js must not call window.confirm()');
      assert.equal(/(?:^|[^.\w])confirm\s*\(/.test(jsRes.text), false, 'app.js must not call confirm()');

      // UI Polish & IA markers in HTML
      for (const marker of [
        'class="sidebar"',
        'role="none"',
        'tabindex="0"',
        'tabindex="-1"',
        'id="overview-verdict"',
        'id="overview-snapshots"',
        'id="confirm-modal"',
        'id="add-passkey-modal"',
        'id="mesh-tier-matrix-wrap"',
        'id="btn-edit-tier-matrix"',
        'id="env-search-input"',
        'id="audit-search-input"',
        'id="audit-outcome-filter"',
        'id="btn-audit-load-older"',
        'id="btn-add-backup-passkey"',
        'data-theme-choice="auto"',
        'data-theme-choice="dark"',
        'data-theme-choice="light"',
      ]) {
        assert.ok(htmlRes.text.includes(marker), `Expected index.html to include ${marker}`);
      }

      // Theme, WCAG AA contrast (P1-6), & layout markers in CSS
      assert.ok(cssRes.text.includes('prefers-color-scheme: light'));
      assert.ok(cssRes.text.includes('[data-theme="light"]'));
      assert.ok(cssRes.text.includes('tabular-nums'));
      assert.ok(cssRes.text.includes(':focus-visible'));
      assert.ok(cssRes.text.includes('--muted: #848f9f;'), 'Dark theme --muted must meet WCAG AA (#848f9f)');
      assert.ok(cssRes.text.includes('--danger-fill: #dc2626;'), 'Dark theme --danger-fill must meet WCAG AA (#dc2626)');
      assert.ok(cssRes.text.includes('--danger-fill-hover: #b91c1c;'));
      assert.ok(cssRes.text.includes('.kv-list > *'), 'Narrow drawer .kv-list children must wrap cleanly');

      // Device removal, DPoP renew, tier matrix, pool scale, backup passkey, DTO parity & focus safety in JS
      for (const marker of [
        'openRemoveDeviceModal',
        'buildDeviceBlastSummaryNodes',
        'fetchFreshDeviceBlastEntry',
        'unprotectProtectedSessions',
        'refreshActiveTabAfterMutation',
        'attachDialogFocusTrap',
        'syncNavAriaOrientation',
        'rec.cyclesTotal',
        'rec.lastDurationMs',
        'cancelBtn.focus()',
        'Registered Devices',
        'Remove Device from Hub',
        'Revoke Sessions & Remove',
        'Renew DPoP Token',
        '/hub/api/v1/mesh/policy',
        'openPoolScaleDrawer',
        'registerBackupPasskey',
        'beforeId=',
      ]) {
        assert.ok(jsRes.text.includes(marker), `Expected app.js to include ${marker}`);
      }

      // P1-1 & P1-2 negative assertions: zero stale DTO names and zero acceptBtn auto-focus
      assert.equal(jsRes.text.includes('rec.cycleCount'), false, 'app.js must not read stale rec.cycleCount');
      assert.equal(jsRes.text.includes('rec.lastResult'), false, 'app.js must not read stale rec.lastResult');
      assert.equal(jsRes.text.includes('acceptBtn.focus()'), false, 'Confirm modal must never auto-focus destructive acceptBtn');

      // DTO parity check against real GET /hub/api/v1/mesh payload (requires passkey session)
      const preAuthMesh = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(preAuthMesh.status, 401);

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

      const meshRes = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp, cookie },
      });
      assert.equal(meshRes.status, 200);
      const recStatus = meshRes.json?.['reconcilerStatus'] as Record<string, unknown>;
      assert.equal(typeof recStatus?.['cyclesTotal'], 'number');
      assert.equal(typeof recStatus?.['lastDurationMs'], 'number');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces fail-closed unreachable host guard, unconditional revokeSessions, deduplicated offline pending revokes without deadlock or ghost blast-radius rows, atomic server-side unprotect, and dryRun blockedReason', async () => {
    const tmpDir = makeTempDir('t3-hub-dev-hardening-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      allowLoopbackForTests: false,
    });

    const ownerIp = '100.64.73.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-hardening-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    let coreReachable = true;
    const liveCoreSessions = new Map<string, Record<string, unknown>>([
      [
        'hub-sid-env-core',
        {
          sessionId: 'hub-sid-env-core',
          subject: 'owner',
          current: true,
          method: 'dpop',
          client: { label: 't3-hub' },
          connected: true,
        },
      ],
    ]);
    const revokedCoreSessions: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (!coreReachable || !url.startsWith('https://core-primary.example.ts.net:7443/')) {
        return new Response('unreachable', { status: 503 });
      }
      if (url.endsWith('/api/auth/clients/revoke') && method === 'POST') {
        const rawBody = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : {};
        const sid = String(rawBody['sessionId'] ?? '');
        liveCoreSessions.delete(sid);
        revokedCoreSessions.push(sid);
        return new Response(JSON.stringify({ revoked: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    };

    const server = new HubServer({
      config,
      whois,
      fetchFn: mockFetch,
      dnsLookup: async (host) => {
        if (host === 'core-primary.example.ts.net') return [{ address: '100.64.73.50', family: 4 }];
        if (host === 'ws-offline.example.ts.net') return [{ address: '100.64.73.51', family: 4 }];
        throw new Error(`ENOTFOUND ${host}`);
      },
    });

    server.t3Client.getAuthAccessSnapshot = async (baseUrl) => {
      if (!coreReachable || !baseUrl.startsWith('https://core-primary.example.ts.net:7443')) {
        throw new Error('host_unreachable');
      }
      return {
        clientSessions: [...liveCoreSessions.values()],
        pairingLinks: [],
        connectDevices: [],
      };
    };

    try {
      await server.listenAdminUnix(adminSock);
      await seedMockEnv(server, {
        id: 'env-core',
        label: 'core-primary',
        primaryUrl: 'https://core-primary.example.ts.net:7443',
        trustTier: 'core',
        online: true,
      });
      await seedMockEnv(server, {
        id: 'env-ws-off',
        label: 'ws-offline',
        primaryUrl: 'https://ws-offline.example.ts.net:7443',
        trustTier: 'workstation',
        online: false,
      });

      // ---- P0-1a + P1-5: Unreachable online host + revokeSessions=false -> 409 device_host_unreachable ----
      const devUnreach = server.db.upsertDevice({
        id: '11aa',
        label: 'Field Laptop-11aa',
        surface: 'desktop',
        defaultProfile: 'operate',
      });
      coreReachable = false;

      const dryUnreach = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devUnreach.id}`,
        body: { dryRun: true },
      });
      assert.equal(dryUnreach.status, 200);
      assert.equal(dryUnreach.json?.['valid'], false);
      const dryUnreachChanges = (dryUnreach.json?.['plan'] as { changes: Record<string, unknown> }).changes;
      assert.equal(dryUnreachChanges['blockedReason'], 'device_host_unreachable');
      assert.deepEqual(dryUnreachChanges['unreachableOnlineEnvIds'], ['env-core']);

      const delUnreachBlocked = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devUnreach.id}`,
        body: { revokeSessions: false },
      });
      assert.equal(delUnreachBlocked.status, 409);
      assert.equal(delUnreachBlocked.json?.['error'], 'device_host_unreachable');
      assert.ok(server.db.getDeviceById(devUnreach.id), 'device must NOT be deleted when online host is unreachable');

      // With revokeSessions: true, dryRun reports valid: true + blockedReason: null
      const dryUnreachForce = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devUnreach.id}`,
        body: { dryRun: true, revokeSessions: true },
      });
      assert.equal(dryUnreachForce.status, 200);
      assert.equal(dryUnreachForce.json?.['valid'], true);
      assert.equal(
        (dryUnreachForce.json?.['plan'] as { changes: Record<string, unknown> }).changes['blockedReason'],
        null,
      );

      coreReachable = true;

      // ---- P0-1b: Offline host with unscraped session + revokeSessions=true -> queues revoke_session & deletes ----
      const devUnscraped = server.db.upsertDevice({
        id: '22bb',
        label: 'Unscraped Phone-22bb',
        surface: 'mobile',
        defaultProfile: 'operate',
      });
      // Notice: never listed via device.list and zero issued_sessions rows!
      const delUnscraped = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devUnscraped.id}`,
        body: { revokeSessions: true },
      });
      assert.equal(delUnscraped.status, 200, delUnscraped.text);
      assert.equal(delUnscraped.json?.['deleted'], true);
      assert.deepEqual(delUnscraped.json?.['queuedOfflineHosts'], ['env-ws-off']);
      assert.equal(server.db.getDeviceById(devUnscraped.id), null);

      const pendingForUnscraped = server.db
        .listPendingActions(true, 'env-ws-off')
        .filter((a) => a.action_type === 'revoke_session' && a.payload_json.includes(devUnscraped.id));
      assert.equal(pendingForUnscraped.length, 1);

      // Blast radius must NOT synthesize a raw-hex ghost entry for speculative 0-session offline sweep
      const blastAfterUnscraped = await unixRequest(adminSock, { path: '/hub/api/v1/devices/blast-radius' });
      const blastDevs1 = (blastAfterUnscraped.json?.['devices'] as Array<Record<string, unknown>>) ?? [];
      assert.equal(
        blastDevs1.some((d) => d['deviceId'] === devUnscraped.id || d['deviceKey'] === devUnscraped.id),
        false,
        'Speculative offline sweep on deleted device must not synthesize ghost blast-radius row',
      );

      // ---- P0-2a + P0-2b: panic_revoke with offline host -> device.delete without 409 deadlock or duplicates or ghosts ----
      const devPanic = server.db.upsertDevice({
        id: '33cc',
        label: 'Travel Tablet-33cc',
        surface: 'mobile',
        defaultProfile: 'operate',
      });
      liveCoreSessions.set('sess-33cc-core', {
        sessionId: 'sess-33cc-core',
        subject: 'client',
        method: 'pairing',
        client: { label: devPanic.label },
        connected: true,
      });
      server.db.upsertIssuedSession({
        envId: 'env-core',
        sessionId: 'sess-33cc-core',
        kind: 'human',
        deviceId: devPanic.id,
      });
      // Also enqueue an open revoke_pairing_link on the offline host for this device
      server.db.enqueuePendingAction({
        envId: 'env-ws-off',
        actionType: 'revoke_pairing_link',
        payload: { pairingLinkId: 'pl-off-33cc', deviceId: devPanic.id },
        createdBy: 'auto-revoke:owner',
      });

      const panicRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${devPanic.id}/revoke`,
        body: {},
      });
      assert.equal(panicRes.status, 200, panicRes.text);
      assert.deepEqual(panicRes.json?.['revokedOnline'], [{ envId: 'env-core', sessionId: 'sess-33cc-core' }]);
      assert.deepEqual(panicRes.json?.['queuedOfflineHosts'], ['env-ws-off']);

      // dryRun after panic_revoke reports valid: true, blockedReason: null, hasOpenRevokeSessionPending: true
      const dryAfterPanic = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devPanic.id}`,
        body: { dryRun: true },
      });
      assert.equal(dryAfterPanic.status, 200);
      assert.equal(dryAfterPanic.json?.['valid'], true);
      const dryAfterPanicChanges = (dryAfterPanic.json?.['plan'] as { changes: Record<string, unknown> }).changes;
      assert.equal(dryAfterPanicChanges['blockedReason'], null);
      assert.equal(dryAfterPanicChanges['hasOpenRevokeSessionPending'], true);

      // Now delete WITHOUT revokeSessions -> must succeed cleanly (no 409 deadlock!)
      const delAfterPanic = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devPanic.id}`,
        body: {},
      });
      assert.equal(delAfterPanic.status, 200, delAfterPanic.text);
      assert.equal(delAfterPanic.json?.['deleted'], true);
      assert.equal(server.db.getDeviceById(devPanic.id), null);

      // Exactly 1 revoke_session pending action for 33cc on env-ws-off (zero duplicates), annotated with deletedDevice
      const pending33cc = server.db
        .listPendingActions(true, 'env-ws-off')
        .filter((a) => a.action_type === 'revoke_session' && a.payload_json.includes(devPanic.id));
      assert.equal(pending33cc.length, 1);
      const p33 = JSON.parse(pending33cc[0]!.payload_json) as Record<string, unknown>;
      assert.equal(p33['deletedDevice'], true);
      assert.equal(p33['deviceLabel'], devPanic.label);

      // Blast radius must NOT re-synthesize 33cc from either revoke_session or revoke_pairing_link
      const blastAfterPanicDel = await unixRequest(adminSock, { path: '/hub/api/v1/devices/blast-radius' });
      const blastDevs2 = (blastAfterPanicDel.json?.['devices'] as Array<Record<string, unknown>>) ?? [];
      assert.equal(
        blastDevs2.some((d) => d['deviceId'] === devPanic.id || d['deviceKey'] === devPanic.id),
        false,
        'Deleted device with offline revoke_pairing_link and empty revoke_session must not reappear in blast-radius',
      );

      // ---- P0-2b tracked offline session + deduplication when panic_revoke followed by delete(revokeSessions: true) ----
      const devOffTracked = server.db.upsertDevice({
        id: '44dd',
        label: 'Lab Workstation-44dd',
        surface: 'desktop',
        defaultProfile: 'operate',
      });
      server.db.upsertIssuedSession({
        envId: 'env-ws-off',
        sessionId: 'sess-44dd-ws',
        kind: 'human',
        deviceId: devOffTracked.id,
      });

      const panicOffTracked = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${devOffTracked.id}/revoke`,
        body: {},
      });
      assert.equal(panicOffTracked.status, 200);

      // Delete with revokeSessions: true -> must MERGE into existing pending revoke_session (still 1 row!)
      const delOffTracked = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devOffTracked.id}`,
        body: { revokeSessions: true },
      });
      assert.equal(delOffTracked.status, 200, delOffTracked.text);
      assert.equal(server.db.getDeviceById(devOffTracked.id), null);

      const pending44dd = server.db
        .listPendingActions(true, 'env-ws-off')
        .filter((a) => a.action_type === 'revoke_session' && a.payload_json.includes(devOffTracked.id));
      assert.equal(pending44dd.length, 1, 'revoke_session pending actions must deduplicate/merge on offline host');

      // Blast radius renders ONE removed:44dd entry with deviceId: null and ZERO standalone session:sess-44dd-ws orphan
      const blastAfterTrackedDel = await unixRequest(adminSock, { path: '/hub/api/v1/devices/blast-radius' });
      const blastDevs3 = (blastAfterTrackedDel.json?.['devices'] as Array<Record<string, unknown>>) ?? [];
      assert.equal(
        blastDevs3.some((d) => d['deviceKey'] === 'session:sess-44dd-ws'),
        false,
        'Must not create duplicate standalone session:<sid> orphan row',
      );
      assert.equal(
        blastDevs3.some((d) => d['deviceId'] === devOffTracked.id),
        false,
        'Must never materialize raw-hex deviceId for deleted device',
      );
      const removedEntry = blastDevs3.find((d) => d['deviceKey'] === `removed:${devOffTracked.id}`);
      assert.ok(removedEntry, 'Tracked offline session pending revoke should appear under removed:<id>');
      assert.equal(removedEntry['deviceId'], null);
      assert.equal(
        removedEntry['label'],
        `${devOffTracked.label} (removed · pending offline revoke)`,
      );

      // ---- P1-3 + P1-5: dryRun blockedReason for active & protected + atomic server-side unprotectProtectedSessions ----
      const devProt = server.db.upsertDevice({
        id: '55ee',
        label: 'Admin Console-55ee',
        surface: 'desktop',
        defaultProfile: 'full',
      });
      liveCoreSessions.set('sess-55ee-core', {
        sessionId: 'sess-55ee-core',
        subject: 'client',
        method: 'pairing',
        client: { label: devProt.label },
        connected: true,
      });
      server.db.upsertIssuedSession({
        envId: 'env-core',
        sessionId: 'sess-55ee-core',
        kind: 'human',
        deviceId: devProt.id,
      });

      // Active session without revokeSessions -> dryRun valid: false, blockedReason: device_has_active_sessions
      const dryActiveBlocked = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devProt.id}`,
        body: { dryRun: true },
      });
      assert.equal(dryActiveBlocked.status, 200);
      assert.equal(dryActiveBlocked.json?.['valid'], false);
      assert.equal(
        (dryActiveBlocked.json?.['plan'] as { changes: Record<string, unknown> }).changes['blockedReason'],
        'device_has_active_sessions',
      );

      // Protect the session -> dryRun valid: false, blockedReason: device_has_protected_sessions
      server.db.addProtectedSession({
        envId: 'env-core',
        sessionId: 'sess-55ee-core',
        reason: 'Critical ops terminal',
        createdBy: config.ownerLogin,
      });

      const dryProtBlocked = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devProt.id}`,
        body: { dryRun: true, revokeSessions: true },
      });
      assert.equal(dryProtBlocked.status, 200);
      assert.equal(dryProtBlocked.json?.['valid'], false);
      assert.equal(
        (dryProtBlocked.json?.['plan'] as { changes: Record<string, unknown> }).changes['blockedReason'],
        'device_has_protected_sessions',
      );

      // unprotectProtectedSessions: true WITHOUT revokeSessions -> still blocked (device_has_active_sessions)
      const dryProtNoRevoke = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devProt.id}`,
        body: { dryRun: true, unprotectProtectedSessions: true, revokeSessions: false },
      });
      assert.equal(dryProtNoRevoke.status, 200);
      assert.equal(dryProtNoRevoke.json?.['valid'], false);
      assert.equal(
        (dryProtNoRevoke.json?.['plan'] as { changes: Record<string, unknown> }).changes['blockedReason'],
        'device_has_active_sessions',
      );

      // unprotectProtectedSessions: true + revokeSessions: true -> dryRun valid: true, blockedReason: null
      const dryProtAllowed = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devProt.id}`,
        body: { dryRun: true, unprotectProtectedSessions: true, revokeSessions: true },
      });
      assert.equal(dryProtAllowed.status, 200);
      assert.equal(dryProtAllowed.json?.['valid'], true);
      assert.equal(
        (dryProtAllowed.json?.['plan'] as { changes: Record<string, unknown> }).changes['blockedReason'],
        null,
      );

      // Execute atomic server-side unprotect + revoke + delete in one request!
      const delAtomicProt = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${devProt.id}`,
        body: { unprotectProtectedSessions: true, revokeSessions: true },
      });
      assert.equal(delAtomicProt.status, 200, delAtomicProt.text);
      assert.equal(delAtomicProt.json?.['deleted'], true);
      assert.deepEqual(delAtomicProt.json?.['revokedOnline'], [
        { envId: 'env-core', sessionId: 'sess-55ee-core' },
      ]);
      assert.ok(revokedCoreSessions.includes('sess-55ee-core'));
      assert.equal(server.db.isProtectedSession('env-core', 'sess-55ee-core'), false);
      assert.equal(server.db.getDeviceById(devProt.id), null);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
