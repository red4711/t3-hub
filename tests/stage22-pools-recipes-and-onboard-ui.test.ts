import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HubApiClient } from '../src/client.ts';
import { computePoolScaleIntent } from '../src/core/pools.ts';
import { CURRENT_SCHEMA_VERSION, type TrustTier } from '../src/db.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import { HubServer } from '../src/server.ts';
import { ORCHESTRATION_PROTOCOL_VERSION, generateDpopKeyPair } from '../src/t3/dpop.ts';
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

interface BinResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

function runBin(binPath: string, args: string[], timeoutMs = 15_000): Promise<BinResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, ...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, NO_COLOR: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI timed out after ${timeoutMs}ms: ${args.join(' ')}`));
    }, timeoutMs);
    timer.unref();
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => err.push(c));
    child.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

async function seedEnv(
  server: HubServer,
  opts: {
    id: string;
    label: string;
    primaryUrl: string;
    trustTier: TrustTier;
    status?: 'active' | 'quarantined' | 'observe_only' | 'needs_reauth';
    online?: boolean;
  },
) {
  const kp = await generateDpopKeyPair();
  const now = Date.now();
  return server.db.insertEnvironment({
    id: opts.id,
    environmentId: `t3-env-${opts.id}`,
    label: opts.label,
    primaryUrl: opts.primaryUrl,
    transportClass: 'tailnet',
    lifecycle: 'persistent',
    trustTier: opts.trustTier,
    meshEnabled: true,
    status: opts.status ?? 'active',
    alwaysOn: true,
    orchestrationProto: ORCHESTRATION_PROTOCOL_VERSION,
    dpopThumbprint: kp.jkt,
    dpopSessionId: `hub-sid-${opts.label}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: `tok-${crypto.randomBytes(12).toString('hex')}`,
    dpopTokenExpiresAt: new Date(now + 45 * 60 * 1000).toISOString(),
    dpopWindowExpiresAt: new Date(now + 20 * 86400 * 1000).toISOString(),
    online: opts.online ?? true,
    lastSeenAt: new Date(now - 10_000).toISOString(),
  });
}

async function registerOwnerPasskey(
  sock: string,
  config: ReturnType<typeof makeTestConfig>,
  ownerIp: string,
): Promise<{ cookie: string; headers: Record<string, string> }> {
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
  return {
    cookie,
    headers: {
      ...csrfHeaders,
      'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
      cookie,
    },
  };
}

async function sendMcpRpc(
  mcp: HubMcpStdioServer,
  outChunks: string[],
  req: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const before = outChunks.length;
  await mcp.handleMessage(JSON.stringify({ jsonrpc: '2.0', ...req }));
  assert.ok(outChunks.length > before, `Expected MCP response for ${String(req['method'])}`);
  return JSON.parse(outChunks[outChunks.length - 1]!.trim()) as Record<string, unknown>;
}

describe('Stage 22: Scalable Onboard Host Picker UI + v0.3 Worker Pools & Recipes + t3-worker fixes', () => {
  it('1. Scalable Onboard Host Picker UI & Workers Recipes/Pools UI are strict-CSP, zero innerHTML, and include all markers', async () => {
    const tmpDir = makeTempDir('t3-hub-s22-ui-');
    const config = makeTestConfig(tmpDir, { serveUi: true, allowLoopbackForTests: true });
    const ownerIp = '100.64.22.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-s22-ui',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const envCore = await seedEnv(server, {
        id: 'env-core-1',
        label: 'core-primary',
        primaryUrl: 'https://core-primary.example.ts.net:7443',
        trustTier: 'core',
        online: true,
      });
      server.db.insertEnvironmentEndpoint({
        envId: envCore.id,
        url: 'https://core-primary.example.ts.net:8443',
        transportClass: 'tailnet',
        purpose: 'human',
        priority: 20,
        approvalStatus: 'approved',
      });
      await seedEnv(server, {
        id: 'env-ws-1',
        label: 'ws-dev',
        primaryUrl: 'https://ws-dev.example.ts.net:7443',
        trustTier: 'workstation',
        online: true,
      });
      await seedEnv(server, {
        id: 'env-quar-1',
        label: 'quarantined-node',
        primaryUrl: 'https://quarantined-node.example.ts.net:7443',
        trustTier: 'worker',
        status: 'quarantined',
        online: false,
      });

      const { cookie } = await registerOwnerPasskey(sock, config, ownerIp);
      const [htmlRes, jsRes, cssRes, devicesRes] = await Promise.all([
        unixRequest(sock, { path: '/hub', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/app.js', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/app.css', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/api/v1/devices', headers: { 'x-forwarded-for': ownerIp, cookie } }),
      ]);

      assert.equal(htmlRes.status, 200);
      assert.equal(jsRes.status, 200);
      assert.equal(cssRes.status, 200);
      assert.equal(devicesRes.status, 200);

      // Strict CSP header
      const csp = String(htmlRes.headers['content-security-policy'] ?? '');
      assert.ok(csp.includes("script-src 'self'"), `Expected strict CSP script-src 'self', got: ${csp}`);
      assert.ok(csp.includes("style-src 'self'"), `Expected strict CSP style-src 'self', got: ${csp}`);
      assert.ok(!csp.includes('unsafe-inline'), `CSP must forbid unsafe-inline: ${csp}`);

      // Zero innerHTML in app.js, zero inline <script> or style= in index.html
      assert.equal(/\binnerHTML\b/.test(jsRes.text), false, 'app.js must NEVER use innerHTML');
      assert.equal(
        /<script(?![^>]*\bsrc=)/i.test(htmlRes.text),
        false,
        'index.html must contain zero inline <script> tags',
      );
      assert.equal(/\bstyle\s*=/i.test(htmlRes.text), false, 'index.html must contain zero inline style= attributes');

      // Scalable Onboard Host Picker UI markers
      for (const marker of [
        'id="onboard-host-picker"',
        'id="btn-onboard-preset-online"',
        'id="btn-onboard-preset-core"',
        'id="btn-onboard-preset-workstations"',
        'id="btn-onboard-preset-workers"',
        'id="btn-onboard-preset-clear"',
        'id="onboard-host-filter"',
        'Filter by name, tier, or transport...',
        'id="onboard-show-ineligible"',
        'id="onboard-selection-summary"',
        'id="btn-onboard-mint"',
        'id="form-recipe-create"',
        'id="recipes-table-wrap"',
        'id="form-pool-create"',
        'id="pools-table-wrap"',
      ]) {
        assert.ok(htmlRes.text.includes(marker), `Expected index.html to include ${marker}`);
      }

      // Scrollable picker CSS & compact row styles
      assert.ok(cssRes.text.includes('max-height: 240px'), 'app.css must cap host picker height at 240px');
      assert.ok(cssRes.text.includes('.onboard-host-row'), 'app.css must style compact host rows');
      assert.ok(cssRes.text.includes('.onboard-host-row-disabled'), 'app.css must style disabled rows');

      // Selection state preservation & Mint disabling logic in app.js
      assert.ok(jsRes.text.includes('onboardSelectedIds'), 'app.js must track selection state across filters');
      assert.ok(jsRes.text.includes('mintBtn.disabled = selectedCount === 0'), 'app.js must disable Mint when 0 selected');
      assert.ok(jsRes.text.includes('renderScaleIntentBadge'), 'app.js must render pool scale intent badges');

      // Devices endpoint exposes transportClass and routeCount for the host picker
      const hosts = devicesRes.json?.['hosts'] as Array<Record<string, unknown>>;
      assert.ok(Array.isArray(hosts) && hosts.length === 3);
      const coreHost = hosts.find((h) => h['id'] === 'env-core-1');
      assert.ok(coreHost);
      assert.equal(coreHost['transportClass'], 'tailnet');
      assert.equal(coreHost['routeCount'], 2);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. Pure computePoolScaleIntent handles scale_up, hold, scale_down, disabled->0, and maxTotal bounds deterministically', () => {
    // Cold start -> scale_up to minIdle
    const cold = computePoolScaleIntent({
      enabled: true,
      minIdle: 2,
      maxTotal: 6,
      observedRunning: 0,
      observedIdle: 0,
    });
    assert.equal(cold.action, 'scale_up');
    assert.equal(cold.desiredDelta, 2);
    assert.equal(cold.targetTotal, 2);

    // Steady warm -> hold
    const steady = computePoolScaleIntent({
      enabled: true,
      minIdle: 2,
      maxTotal: 6,
      observedRunning: 4,
      observedIdle: 2,
    });
    assert.equal(steady.action, 'hold');
    assert.equal(steady.desiredDelta, 0);
    assert.equal(steady.targetTotal, 4);

    // Busy workers + below minIdle but capped at maxTotal -> hold at maxTotal
    const capped = computePoolScaleIntent({
      enabled: true,
      minIdle: 3,
      maxTotal: 5,
      observedRunning: 5,
      observedIdle: 1,
    });
    assert.equal(capped.action, 'hold');
    assert.equal(capped.desiredDelta, 0);
    assert.equal(capped.targetTotal, 5);
    assert.equal(capped.reason, 'capped_at_max_total');

    // Excess idle workers -> scale_down
    const excess = computePoolScaleIntent({
      enabled: true,
      minIdle: 1,
      maxTotal: 6,
      observedRunning: 5,
      observedIdle: 4,
    });
    assert.equal(excess.action, 'scale_down');
    assert.equal(excess.desiredDelta, -3);
    assert.equal(excess.targetTotal, 2);

    // Running above maxTotal -> scale_down to maxTotal
    const overCap = computePoolScaleIntent({
      enabled: true,
      minIdle: 2,
      maxTotal: 3,
      observedRunning: 5,
      observedIdle: 1,
    });
    assert.equal(overCap.action, 'scale_down');
    assert.equal(overCap.desiredDelta, -2);
    assert.equal(overCap.targetTotal, 3);
    assert.equal(overCap.reason, 'above_max_total');

    // Disabled pool with running workers -> drain to 0
    const disabledDrain = computePoolScaleIntent({
      enabled: false,
      minIdle: 3,
      maxTotal: 6,
      observedRunning: 3,
      observedIdle: 2,
    });
    assert.equal(disabledDrain.action, 'scale_down');
    assert.equal(disabledDrain.desiredDelta, -3);
    assert.equal(disabledDrain.targetTotal, 0);
    assert.equal(disabledDrain.reason, 'pool_disabled_drain');

    // Disabled pool with 0 running -> hold at 0
    const disabledIdle = computePoolScaleIntent({
      enabled: false,
      minIdle: 2,
      maxTotal: 4,
      observedRunning: 0,
      observedIdle: 0,
    });
    assert.equal(disabledIdle.action, 'hold');
    assert.equal(disabledIdle.desiredDelta, 0);
    assert.equal(disabledIdle.targetTotal, 0);
  });

  it('3. Recipe & Worker Pool CRUD, owner-only guards, agent-token boundaries, metrics, doctor, CLI, and MCP parity', async () => {
    const tmpDir = makeTempDir('t3-hub-s22-pools-');
    let fakeNowMs = Date.parse('2026-12-26T20:00:00.000Z');
    const config = makeTestConfig(tmpDir, {
      serveUi: false,
      allowLoopbackForTests: true,
      adminSocketPath: path.join(tmpDir, 'admin.sock'),
    });
    const ownerIp = '100.64.22.1';
    const agentIp = '100.64.22.50';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-s22',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-pool-node-1',
        nodeName: 'pool-agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: '',
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois, nowFn: () => fakeNowMs });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const adminSock = await server.listenAdminUnix(config.adminSocketPath);
      assert.ok(adminSock, 'Expected admin socket to listen');

      // Verify schema version >= 20 and matches CURRENT_SCHEMA_VERSION
      assert.ok(CURRENT_SCHEMA_VERSION >= 20);
      assert.equal(server.db.getSchemaVersion(), CURRENT_SCHEMA_VERSION);

      const { headers: ownerHeaders } = await registerOwnerPasskey(sock, config, ownerIp);

      // Mint a worker:manage + read agent token bound to agent-pool-node-1
      const tokRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: ownerHeaders,
        body: {
          label: 'pool-agent-bot',
          bindingType: 'stable_id',
          bindingValue: 'agent-pool-node-1',
          scopes: ['read', 'worker:manage'],
          ttl: '24h',
        },
      });
      assert.equal(tokRes.status, 201);
      const agentToken = String(tokRes.json?.['token']);
      const agentHeaders = {
        'x-forwarded-for': agentIp,
        authorization: `Bearer ${agentToken}`,
      };

      // ---- Recipe validation & owner-only checks ----
      // Agent CANNOT create a recipe -> 403
      const agentCreateRecipe = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/recipes',
        headers: agentHeaders,
        body: {
          name: 'agent-recipe',
          trustTier: 'worker',
          providers: ['claudeAgent'],
        },
      });
      assert.equal(agentCreateRecipe.status, 403);

      // Invalid provider ("claude" instead of "claudeAgent") -> 400
      const badProvider = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/recipes',
        headers: ownerHeaders,
        body: {
          name: 'bad-prov',
          trustTier: 'worker',
          providers: ['claude'],
        },
      });
      assert.equal(badProvider.status, 400);

      // Non-HTTPS repo -> 400
      const badRepoHttp = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/recipes',
        headers: ownerHeaders,
        body: {
          name: 'bad-repo-http',
          trustTier: 'worker',
          providers: ['claudeAgent'],
          repos: ['http://github.com/org/repo.git'],
        },
      });
      assert.equal(badRepoHttp.status, 400);

      // Embedded credentials in HTTPS repo -> 400
      const badRepoCreds = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/recipes',
        headers: ownerHeaders,
        body: {
          name: 'bad-repo-creds',
          trustTier: 'worker',
          repos: ['https://user:secret@github.com/org/repo.git'],
        },
      });
      assert.equal(badRepoCreds.status, 400);

      // Invalid trust tier ("core") -> 400
      const badTier = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/recipes',
        headers: ownerHeaders,
        body: {
          name: 'bad-tier',
          trustTier: 'core',
        },
      });
      assert.equal(badTier.status, 400);

      // Owner creates valid workspace recipe -> 201
      const createRecipe = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/recipes',
        headers: ownerHeaders,
        body: {
          name: 'claude-ephemeral',
          description: 'Ephemeral Claude worker pool',
          trustTier: 'worker',
          ephemeral: true,
          providers: ['claudeAgent', 'codex'],
          repos: ['https://github.com/example/project.git'],
          ttlSeconds: 3600,
        },
      });
      assert.equal(createRecipe.status, 201);
      const recipe = createRecipe.json?.['recipe'] as Record<string, unknown>;
      assert.equal(recipe['name'], 'claude-ephemeral');
      assert.equal(recipe['trustTier'], 'worker');
      assert.deepEqual(recipe['providers'], ['claudeAgent', 'codex']);
      const recipeId = String(recipe['id']);

      // Agent CAN list recipes -> 200
      const listRecipesAgent = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/recipes',
        headers: agentHeaders,
      });
      assert.equal(listRecipesAgent.status, 200);
      assert.equal((listRecipesAgent.json?.['recipes'] as unknown[]).length, 1);

      // ---- Worker Pool creation & bounds ----
      // Agent CANNOT create a pool -> 403
      const agentCreatePool = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/pools',
        headers: agentHeaders,
        body: { name: 'rogue-pool', recipeId, minIdle: 1, maxTotal: 4 },
      });
      assert.equal(agentCreatePool.status, 403);

      // Invalid bounds (minIdle > maxTotal, maxTotal > 64) -> 400
      const badBounds = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/pools',
        headers: ownerHeaders,
        body: { name: 'bad-bounds', recipeId, minIdle: 5, maxTotal: 4 },
      });
      assert.equal(badBounds.status, 400);

      const overMaxBounds = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/pools',
        headers: ownerHeaders,
        body: { name: 'too-big', recipeId, minIdle: 1, maxTotal: 65 },
      });
      assert.equal(overMaxBounds.status, 400);

      // Owner creates pool -> 201
      const createPool = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/pools',
        headers: ownerHeaders,
        body: {
          name: 'warm-claude',
          recipeId,
          minIdle: 2,
          maxTotal: 4,
          enabled: true,
        },
      });
      assert.equal(createPool.status, 201);
      const pool = createPool.json?.['pool'] as Record<string, unknown>;
      const poolId = String(pool['id']);
      assert.equal((pool['scaleIntent'] as Record<string, unknown>)['action'], 'scale_up');
      assert.equal((pool['scaleIntent'] as Record<string, unknown>)['desiredDelta'], 2);

      // Deleting recipe while referenced by pool MUST refuse with 409
      const delInUseRecipe = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/recipes/${encodeURIComponent(recipeId)}`,
        headers: ownerHeaders,
        body: {},
      });
      assert.equal(delInUseRecipe.status, 409);
      assert.equal(delInUseRecipe.json?.['error'], 'recipe_in_use');

      // ---- Agent scale & heartbeat authorization boundaries ----
      // Agent with worker:manage CAN adjust minIdle within maxTotal -> 200
      const agentScaleOk = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/pools/${encodeURIComponent(poolId)}`,
        headers: agentHeaders,
        body: { minIdle: 3 },
      });
      assert.equal(agentScaleOk.status, 200);
      assert.equal((agentScaleOk.json?.['pool'] as Record<string, unknown>)['minIdle'], 3);

      // Agent with worker:manage CANNOT raise maxTotal -> 403!
      const agentRaiseMax = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/pools/${encodeURIComponent(poolId)}`,
        headers: agentHeaders,
        body: { maxTotal: 8 },
      });
      assert.equal(agentRaiseMax.status, 403);
      assert.equal(agentRaiseMax.json?.['error'], 'max_total_raise_requires_owner_auth');

      // Owner CAN raise maxTotal -> 200
      const ownerRaiseMax = await unixRequest(sock, {
        method: 'PATCH',
        path: `/hub/api/v1/pools/${encodeURIComponent(poolId)}`,
        headers: ownerHeaders,
        body: { maxTotal: 6 },
      });
      assert.equal(ownerRaiseMax.status, 200);
      assert.equal((ownerRaiseMax.json?.['pool'] as Record<string, unknown>)['maxTotal'], 6);

      // Doctor warns before first heartbeat
      const docBeforeHb = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/doctor',
        headers: ownerHeaders,
      });
      assert.equal(docBeforeHb.status, 200);
      const beforeChecks = docBeforeHb.json?.['checks'] as Array<Record<string, unknown>>;
      const hbWarnMissing = beforeChecks.find((c) => c['id'] === 'pool.warm-claude.heartbeat');
      assert.ok(hbWarnMissing, 'Expected doctor check for pool.warm-claude.heartbeat');
      assert.equal(hbWarnMissing['status'], 'warn');

      // Agent sends pool.heartbeat -> receives scaleIntent + recipe
      const hbRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/pools/${encodeURIComponent(poolId)}/heartbeat`,
        headers: agentHeaders,
        body: { observedRunning: 2, observedIdle: 1 },
      });
      assert.equal(hbRes.status, 200);
      const hbIntent = hbRes.json?.['scaleIntent'] as Record<string, unknown>;
      // busy = 1, minIdle = 3 -> targetTotal = 4, observedRunning = 2 -> desiredDelta = +2
      assert.equal(hbIntent['action'], 'scale_up');
      assert.equal(hbIntent['desiredDelta'], 2);
      assert.equal(hbIntent['targetTotal'], 4);
      assert.equal((hbRes.json?.['recipe'] as Record<string, unknown>)['name'], 'claude-ephemeral');

      // Doctor passes immediately after fresh heartbeat
      const docFreshHb = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/doctor',
        headers: ownerHeaders,
      });
      const freshChecks = docFreshHb.json?.['checks'] as Array<Record<string, unknown>>;
      const hbPass = freshChecks.find((c) => c['id'] === 'pool.warm-claude.heartbeat');
      assert.equal(hbPass?.['status'], 'pass');

      // Prometheus metrics include t3_hub_worker_pools_total and t3_hub_worker_pool_desired_delta{pool}
      const metricsRes = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/metrics',
        headers: ownerHeaders,
      });
      assert.equal(metricsRes.status, 200);
      assert.ok(
        metricsRes.text.includes('t3_hub_worker_pools_total 1'),
        `Expected t3_hub_worker_pools_total 1 in metrics:\n${metricsRes.text}`,
      );
      assert.ok(
        metricsRes.text.includes('t3_hub_worker_pool_desired_delta{pool="warm-claude"} 2'),
        `Expected desired_delta 2 for warm-claude in metrics:\n${metricsRes.text}`,
      );

      // Advance clock 6 minutes (> 5m stale threshold, < 10m passkey TTL) -> doctor warns about stale agent heartbeat
      fakeNowMs += 6 * 60 * 1000;
      const docStaleHb = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/doctor',
        headers: ownerHeaders,
      });
      const staleChecks = docStaleHb.json?.['checks'] as Array<Record<string, unknown>>;
      const hbStale = staleChecks.find((c) => c['id'] === 'pool.warm-claude.heartbeat');
      assert.equal(hbStale?.['status'], 'warn');
      assert.ok(String(hbStale?.['summary']).includes('stale'));

      // ---- MCP auto-discovery parity ----
      const adminClient = HubApiClient.fromOptions({
        socketPath: adminSock,
        allowAutoAdminSocket: true,
      });
      const outChunks: string[] = [];
      const mcpOut = new PassThrough();
      mcpOut.on('data', (c: Buffer) => outChunks.push(c.toString('utf8')));
      const mcp = new HubMcpStdioServer({
        client: adminClient,
        allowDestructive: true,
        stdin: new PassThrough(),
        stdout: mcpOut,
        stderr: new PassThrough(),
      });

      const listToolsResp = await sendMcpRpc(mcp, outChunks, { id: 1, method: 'tools/list' });
      const tools = (listToolsResp['result'] as { tools: Array<{ name: string }> }).tools;
      const toolNames = new Set(tools.map((t) => t.name));
      assert.ok(toolNames.has('recipe_list'), 'MCP must auto-discover recipe_list');
      assert.ok(toolNames.has('pool_list'), 'MCP must auto-discover pool_list');
      assert.ok(toolNames.has('pool_scale'), 'MCP must auto-discover pool_scale');
      assert.ok(toolNames.has('pool_heartbeat'), 'MCP must auto-discover pool_heartbeat');
      // Owner-only ops must NEVER be exposed as MCP tools
      assert.equal(toolNames.has('recipe_create'), false);
      assert.equal(toolNames.has('recipe_delete'), false);
      assert.equal(toolNames.has('pool_create'), false);
      assert.equal(toolNames.has('pool_delete'), false);

      const mcpPoolList = await sendMcpRpc(mcp, outChunks, {
        id: 2,
        method: 'tools/call',
        params: { name: 'pool_list', arguments: {} },
      });
      const mcpResult = mcpPoolList['result'] as { isError: boolean; structuredContent: { pools: unknown[] } };
      assert.equal(mcpResult.isError, false);
      assert.equal(mcpResult.structuredContent.pools.length, 1);

      const mcpHb = await sendMcpRpc(mcp, outChunks, {
        id: 3,
        method: 'tools/call',
        params: {
          name: 'pool_heartbeat',
          arguments: { id: poolId, observedRunning: 4, observedIdle: 3, agentNode: 'mcp-agent-1' },
        },
      });
      const mcpHbRes = mcpHb['result'] as {
        isError: boolean;
        structuredContent: { scaleIntent: { action: string; desiredDelta: number } };
      };
      assert.equal(mcpHbRes.isError, false);
      assert.equal(mcpHbRes.structuredContent.scaleIntent.action, 'hold');
      assert.equal(mcpHbRes.structuredContent.scaleIntent.desiredDelta, 0);

      // ---- CLI parity over admin.sock ----
      const cliRecipeCreate = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        '--json',
        'recipe',
        'create',
        '--name',
        'cli-sandbox',
        '--tier',
        'sandbox',
        '--providers',
        'claudeAgent,opencode',
        '--repos',
        'https://github.com/example/sandbox.git',
        '--ttl-seconds',
        '1800',
      ]);
      assert.equal(cliRecipeCreate.code, 0, cliRecipeCreate.stderr);
      const cliRecipeJson = JSON.parse(cliRecipeCreate.stdout) as { recipe: { id: string; name: string } };
      assert.equal(cliRecipeJson.recipe.name, 'cli-sandbox');

      const cliRecipeList = await runBin(BIN_T3_HUB, ['--socket', adminSock, '--json', 'recipe', 'list']);
      assert.equal(cliRecipeList.code, 0, cliRecipeList.stderr);
      assert.equal((JSON.parse(cliRecipeList.stdout) as { recipes: unknown[] }).recipes.length, 2);

      const cliPoolCreate = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        '--json',
        'pool',
        'create',
        '--name',
        'cli-pool',
        '--recipe',
        'cli-sandbox',
        '--min-idle',
        '1',
        '--max-total',
        '3',
      ]);
      assert.equal(cliPoolCreate.code, 0, cliPoolCreate.stderr);

      const cliPoolScale = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        '--json',
        'pool',
        'scale',
        'cli-pool',
        '--min-idle',
        '2',
      ]);
      assert.equal(cliPoolScale.code, 0, cliPoolScale.stderr);
      assert.equal((JSON.parse(cliPoolScale.stdout) as { pool: { minIdle: number } }).pool.minIdle, 2);

      const cliPoolHb = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        '--json',
        'pool',
        'heartbeat',
        'cli-pool',
        '--running',
        '1',
        '--idle',
        '1',
        '--node',
        'proxmox-agent-01',
      ]);
      assert.equal(cliPoolHb.code, 0, cliPoolHb.stderr);
      const cliHbJson = JSON.parse(cliPoolHb.stdout) as { scaleIntent: { action: string; desiredDelta: number } };
      assert.equal(cliHbJson.scaleIntent.action, 'scale_up');
      assert.equal(cliHbJson.scaleIntent.desiredDelta, 1);

      const cliPoolList = await runBin(BIN_T3_HUB, ['--socket', adminSock, '--json', 'pool', 'list']);
      assert.equal(cliPoolList.code, 0, cliPoolList.stderr);
      assert.equal((JSON.parse(cliPoolList.stdout) as { pools: unknown[] }).pools.length, 2);

      // Delete cli-pool then cli-sandbox via CLI
      const cliPoolDel = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        '--json',
        '--yes',
        'pool',
        'delete',
        'cli-pool',
      ]);
      assert.equal(cliPoolDel.code, 0, cliPoolDel.stderr);

      const cliRecipeDel = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        '--json',
        '--yes',
        'recipe',
        'delete',
        'cli-sandbox',
      ]);
      assert.equal(cliRecipeDel.code, 0, cliRecipeDel.stderr);

      // Agent CANNOT delete pool -> 403
      const agentDelPool = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/pools/${encodeURIComponent(poolId)}`,
        headers: agentHeaders,
        body: {},
      });
      assert.equal(agentDelPool.status, 403);

      // Owner deletes pool, then recipe succeeds
      const ownerDelPool = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/pools/${encodeURIComponent(poolId)}`,
        headers: ownerHeaders,
        body: {},
      });
      assert.equal(ownerDelPool.status, 200);

      const ownerDelRecipe = await unixRequest(sock, {
        method: 'DELETE',
        path: `/hub/api/v1/recipes/${encodeURIComponent(recipeId)}`,
        headers: ownerHeaders,
        body: {},
      });
      assert.equal(ownerDelRecipe.status, 200);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. docker/t3-worker fixes: entrypoint uses "claudeAgent", Dockerfile supports T3_SHA256_AMD64/ARM64, compose ephemeral valid, zero Docker in Layer 1', () => {
    const entrypointSrc = fs.readFileSync(
      path.join(REPO_ROOT, 'docker', 't3-worker', 'entrypoint.sh'),
      'utf8',
    );
    const dockerfileSrc = fs.readFileSync(
      path.join(REPO_ROOT, 'docker', 't3-worker', 'Dockerfile'),
      'utf8',
    );
    const readmeSrc = fs.readFileSync(
      path.join(REPO_ROOT, 'docker', 't3-worker', 'README.md'),
      'utf8',
    );
    const ephemeralComposeSrc = fs.readFileSync(
      path.join(REPO_ROOT, 'docker', 't3-worker', 'docker-compose.ephemeral.yml'),
      'utf8',
    );
    const poolsCoreSrc = fs.readFileSync(path.join(REPO_ROOT, 'src', 'core', 'pools.ts'), 'utf8');

    // entrypoint.sh uses "claudeAgent", never "driver":"claude"
    assert.ok(
      entrypointSrc.includes('"driver":"claudeAgent"'),
      'entrypoint.sh must emit driver "claudeAgent"',
    );
    assert.equal(
      entrypointSrc.includes('"driver":"claude"'),
      false,
      'entrypoint.sh must NOT emit obsolete driver "claude"',
    );
    assert.ok(
      entrypointSrc.includes('claude|claudeagent)'),
      'entrypoint.sh should accept both claude and claudeAgent in T3_PROVIDERS',
    );

    // Execute seed_settings_if_needed in isolation via bash to verify actual settings.json output!
    const tmpDir = makeTempDir('t3-worker-seed-s22-');
    try {
      const fakeT3Home = path.join(tmpDir, 't3');
      const scriptCheck = `
        set -euo pipefail
        eval "$(sed -n '/^seed_settings_if_needed()/,/^}/p' "${path.join(REPO_ROOT, 'docker', 't3-worker', 'entrypoint.sh')}")"
        log_info() { :; }
        T3_WORKER_LIFECYCLE=ephemeral
        T3_WORKER_NAME=test-worker
        T3_PROVIDERS=claude
        T3_PROVIDER_CONFIG_FILE=""
        USERDATA_DIR="${fakeT3Home}/userdata"
        SETTINGS_FILE="\${USERDATA_DIR}/settings.json"
        mkdir -p "\$USERDATA_DIR"
        seed_settings_if_needed
        cat "\$SETTINGS_FILE"
      `;
      const seededRaw = execFileSync('bash', ['-c', scriptCheck], { encoding: 'utf8' });
      const seeded = JSON.parse(seededRaw) as {
        providerInstances: Record<string, { driver: string }>;
      };
      assert.equal(seeded.providerInstances['claude-worker']?.driver, 'claudeAgent');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // Dockerfile supports 0.1.17 pinned SHA-256 and T3_SHA256_AMD64/T3_SHA256_ARM64
    assert.ok(dockerfileSrc.includes('ARG T3_VERSION=0.1.17'));
    assert.ok(
      dockerfileSrc.includes(
        'ARG T3_SHA256_X64=bf4f5fb427ccc44d980f67884252febc8f34f5902ac07734c1cac2b2b33f332e',
      ),
    );
    assert.ok(dockerfileSrc.includes('ARG T3_SHA256_AMD64='));
    assert.ok(
      dockerfileSrc.includes(
        'ARG T3_SHA256_ARM64=16e3f22dcad0a3263d8c8908961ab085a7ccdfcbc69abd9400f262a7def0f931',
      ),
    );
    assert.ok(dockerfileSrc.includes('${T3_SHA256_AMD64:-${T3_SHA256_X64}}'));

    // README matches claudeAgent + T3_SHA256_AMD64/ARM64
    assert.ok(readmeSrc.includes('claudeAgent'));
    assert.ok(readmeSrc.includes('T3_SHA256_AMD64'));
    assert.ok(readmeSrc.includes('T3_SHA256_ARM64'));

    // docker-compose.ephemeral.yml has no bare null `volumes:` key
    assert.equal(
      /^\s+volumes:\s*$/m.test(ephemeralComposeSrc.split('worker:')[1] ?? ''),
      false,
      'services.worker must not have an empty/null volumes: mapping',
    );

    // Zero Docker / child_process execution inside Layer 1 src/core/pools.ts
    assert.equal(
      /node:child_process|docker\s+run|docker\s+compose/i.test(poolsCoreSrc),
      false,
      'Layer 1 src/core/pools.ts must NEVER import child_process or invoke Docker',
    );
  });
});
