import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HubApiClient } from '../src/client.ts';
import { parseMasterKeyMaterial } from '../src/config.ts';
import {
  BACKUP_FORMAT_VERSION,
  createBackupEnvelope,
  restoreBackupEnvelope,
  verifyBackupEnvelope,
} from '../src/core/backup.ts';
import { type DoctorReport } from '../src/core/doctor.ts';
import { HubCore } from '../src/core/hub-core.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import { CoreError } from '../src/ops/types.ts';
import { HubServer } from '../src/server.ts';
import { generateDpopKeyPair, ORCHESTRATION_PROTOCOL_VERSION } from '../src/t3/dpop.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HUB_BIN = path.join(REPO_ROOT, 'bin', 't3-hub');
const BACKUP_BIN = path.join(REPO_ROOT, 'bin', 't3-hub-backup');

interface BinResult {
  code: number;
  stdout: string;
  stderr: string;
  json: Record<string, unknown> | null;
}

function runBin(binPath: string, args: string[]): Promise<BinResult> {
  return new Promise((resolve, reject) => {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('T3_HUB_')) {
        cleanEnv[k] = v;
      }
    }
    const child = spawn(process.execPath, [binPath, ...args], {
      cwd: REPO_ROOT,
      env: cleanEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout.on('data', (c: Buffer) => outChunks.push(c));
    child.stderr.on('data', (c: Buffer) => errChunks.push(c));
    child.on('error', reject);
    child.on('close', (code) => {
      const stdout = Buffer.concat(outChunks).toString('utf8');
      const stderr = Buffer.concat(errChunks).toString('utf8');
      let json: Record<string, unknown> | null = null;
      try {
        json = JSON.parse(stdout) as Record<string, unknown>;
      } catch {
        // non-JSON output
      }
      resolve({ code: code ?? -1, stdout, stderr, json });
    });
    child.stdin.end();
  });
}

function writeSecret0600(filePath: string, value: string): string {
  fs.writeFileSync(filePath, `${value}\n`, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
  return filePath;
}

async function seedEnvironment(
  core: HubCore,
  opts: {
    label: string;
    primaryUrl: string;
    transportClass?: 'tailnet' | 'public-https' | 'lan-https' | 't3-relay' | 'loopback-test';
    egressZones?: Array<'tailnet' | 'internet' | 'lan'>;
    tailscaleStableId?: string | null;
    status?: 'active' | 'quarantined' | 'observe_only' | 'needs_reauth' | 'decommissioning';
    quarantineReason?: 'lost_host' | 'environment_id_mismatch' | 'lane1_pending' | null;
    trustTier?: 'core' | 'workstation' | 'worker' | 'sandbox';
    serverVersion?: string;
    online?: boolean;
    tokenExpiresAt?: string;
    windowExpiresAt?: string;
    accessToken?: string;
  },
) {
  const kp = await generateDpopKeyPair();
  const now = Date.now();
  const id = crypto.randomUUID();
  const accessToken =
    opts.accessToken ?? `eyJhbGciOiJFUzI1NiJ9.${crypto.randomBytes(18).toString('base64url')}.sig`;
  const rec = core.db.insertEnvironment({
    id,
    environmentId: `env-${id.slice(0, 8)}`,
    label: opts.label,
    primaryUrl: opts.primaryUrl,
    transportClass: opts.transportClass ?? 'tailnet',
    egressZones: opts.egressZones ?? ['tailnet', 'internet'],
    tailscaleStableId:
      opts.tailscaleStableId === undefined ? `node-${id.slice(0, 8)}` : opts.tailscaleStableId,
    os: 'linux',
    serverVersion: opts.serverVersion ?? '0.1.15',
    orchestrationProto: ORCHESTRATION_PROTOCOL_VERSION,
    alwaysOn: true,
    lifecycle: 'persistent',
    trustTier: opts.trustTier ?? 'core',
    meshEnabled: true,
    status: opts.status ?? 'active',
    quarantineReason: opts.quarantineReason ?? null,
    dpopThumbprint: kp.jkt,
    dpopSessionId: `sid-${id.slice(0, 8)}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: accessToken,
    dpopTokenExpiresAt: opts.tokenExpiresAt ?? new Date(now + 3600_000).toISOString(),
    dpopWindowExpiresAt: opts.windowExpiresAt ?? new Date(now + 30 * 86_400_000).toISOString(),
    online: opts.online ?? true,
    lastSeenAt: new Date(now).toISOString(),
  });
  return { rec, kp, accessToken };
}

describe('stage19: v0.2 Day-2 Operability — hub.doctor + encrypted backup.create/verify/restore', () => {
  it('1. hub.doctor returns pass on a healthy fleet and detects fleet faults while redacting secrets and non-owner routes', async () => {
    const tmpDir = makeTempDir('t3-hub-s19-doctor-');
    const nowMs = Date.now();
    let tailscaleState: string | null = 'Running';

    const config = makeTestConfig(tmpDir, {
      bootstrapToken: null,
      tailscaleSockPath: path.join(tmpDir, 'nonexistent-tailscaled.sock'),
    });
    const core = new HubCore({
      config,
      tailscaledStatusFn: async () => tailscaleState,
      nowFn: () => nowMs,
    });

    try {
      // Seed 1 passkey so auth.passkeys passes and no leftover bootstrap token
      core.db.insertWebAuthnCredential({
        id: 'cred-owner-1',
        ownerLogin: config.ownerLogin,
        label: 'Owner Hardware Key',
        publicKeyCose: Buffer.from([0x01, 0x02, 0x03]),
        counter: 1,
        transports: ['internal'],
      });

      const healthyA = await seedEnvironment(core, {
        label: 'core-alpha',
        primaryUrl: 'https://alpha.example.ts.net:7443',
        trustTier: 'core',
      });
      const healthyB = await seedEnvironment(core, {
        label: 'ws-beta',
        primaryUrl: 'https://beta.example.ts.net:7443',
        trustTier: 'workstation',
      });
      core.db.upsertMeshEdgeState({
        sourceEnvId: healthyA.rec.id,
        targetEnvId: healthyB.rec.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        state: 'CONVERGED',
      });

      // Healthy fleet => overallStatus === 'pass'
      const ownerActor = { kind: 'local-admin' as const, id: 'local-admin' };
      const healthyReport = await core.execute<DoctorReport>('hub.doctor', ownerActor);
      assert.equal(healthyReport.overallStatus, 'pass', JSON.stringify(healthyReport, null, 2));
      assert.equal(healthyReport.summary.warn, 0);
      assert.equal(healthyReport.summary.fail, 0);
      assert.ok(healthyReport.checks.some((c) => c.id === 'runtime.tailscale' && c.status === 'pass'));
      assert.ok(healthyReport.checks.some((c) => c.id === 'storage.quick_check' && c.status === 'pass'));
      assert.ok(healthyReport.checks.some((c) => c.id === 'storage.synchronous' && c.status === 'pass'));
      assert.ok(healthyReport.checks.some((c) => c.id === 'storage.schema_version' && c.status === 'pass'));
      assert.ok(healthyReport.checks.some((c) => c.id === 'storage.master_key_canary' && c.status === 'pass'));

      // Now inject every fault class into the fleet!
      // a) Leftover bootstrap token while passkey exists
      config.bootstrapToken = 'leftover-bootstrap-secret-value';

      // b) Expiring agent token (<7d)
      core.db.insertAgentToken({
        id: '0123456789abcdef',
        label: 'expiring-bot',
        salt: 'salt',
        secretHash: 'hash',
        scopes: ['read'],
        bindingType: 'owner_login',
        bindingValue: config.ownerLogin,
        createdBy: 'local-admin',
        expiresAt: new Date(nowMs + 2 * 86_400_000).toISOString(),
      });

      // c) Quarantined host (lost_host)
      const quarantined = await seedEnvironment(core, {
        label: 'lost-laptop',
        primaryUrl: 'https://lost.example.ts.net:7443',
        status: 'quarantined',
        quarantineReason: 'lost_host',
        tailscaleStableId: null, // also triggers missing tailscale_stable_id warning
      });

      // d) observe_only host with unallowed version + expiring DPoP window (<48h)
      const observeOnly = await seedEnvironment(core, {
        label: 'old-host',
        primaryUrl: 'https://old.example.ts.net:7443',
        status: 'observe_only',
        serverVersion: '0.9.99-unverified',
        windowExpiresAt: new Date(nowMs + 12 * 3600_000).toISOString(),
      });

      // e) Pending route + human-only route + failing route + stale auth-verified route on core-alpha
      const pendingEp = core.db.insertEnvironmentEndpoint({
        id: 'ep-pending-1',
        envId: healthyA.rec.id,
        url: 'https://pending-secret-route.example.com',
        label: 'Pending Route',
        transportClass: 'public-https',
        purpose: 'mesh',
        priority: 30,
        approvalStatus: 'pending',
        addedBy: 'token:bot',
      });
      const humanEp = core.db.insertEnvironmentEndpoint({
        id: 'ep-human-1',
        envId: healthyA.rec.id,
        url: 'https://human-only-portal.example.com',
        label: 'Human Portal',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 30,
        approvalStatus: 'approved',
        approvedBy: 'local-admin',
      });
      const staleAuthEp = core.db.insertEnvironmentEndpoint({
        id: 'ep-stale-auth-1',
        envId: healthyA.rec.id,
        url: 'https://alt-mesh.example.ts.net:7443',
        transportClass: 'tailnet',
        purpose: 'mesh',
        priority: 15,
        approvalStatus: 'approved',
        approvedBy: 'local-admin',
        lastAuthVerifiedAt: new Date(nowMs - 48 * 3600_000).toISOString(),
      });
      const failingEp = core.db.insertEnvironmentEndpoint({
        id: 'ep-failing-1',
        envId: healthyB.rec.id,
        url: 'https://flaky.example.ts.net:7443',
        transportClass: 'tailnet',
        purpose: 'mesh',
        priority: 15,
        approvalStatus: 'approved',
        approvedBy: 'local-admin',
        lastAuthVerifiedAt: new Date(nowMs - 60_000).toISOString(),
      });
      core.db.db
        .prepare(
          `UPDATE environment_endpoints
           SET last_probe_status = 'error', last_probed_at = ?, consecutive_failures = 4, last_probe_error = ?
           WHERE id = ?`,
        )
        .run(
          new Date(nowMs - 10_000).toISOString(),
          'Bearer t3h_0123456789abcdef.SecretAgentTokenShouldNeverAppear12345',
          failingEp.id,
        );

      // f) Mesh edges: BACKOFF_ERROR (with token in last_error to verify redaction) & UNREACHABLE_ZONE
      const lanOnly = await seedEnvironment(core, {
        label: 'lan-box',
        primaryUrl: 'https://192.168.50.10:7443',
        transportClass: 'lan-https',
        egressZones: ['lan'],
        trustTier: 'workstation',
      });
      core.db.upsertMeshEdgeState({
        sourceEnvId: healthyA.rec.id,
        targetEnvId: observeOnly.rec.id,
        desiredAccess: 'full-access',
        observedAccess: null,
        state: 'BACKOFF_ERROR',
        attemptCount: 3,
        retryAfter: new Date(nowMs + 300_000).toISOString(),
        lastError: 'upstream failed Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig12345',
      });
      core.db.upsertMeshEdgeState({
        sourceEnvId: lanOnly.rec.id,
        targetEnvId: healthyA.rec.id,
        desiredAccess: 'auto',
        observedAccess: null,
        state: 'UNREACHABLE_ZONE',
      });

      // g) Open pending_revocations older than 1h
      core.db.db
        .prepare(
          `INSERT INTO pending_revocations (id, env_id, action_type, payload_json, created_by, created_at)
           VALUES (?, ?, 'revoke_session', '{"sessionId":"s-1"}', 'local-admin', ?)`,
        )
        .run('pr-stale-1', healthyB.rec.id, new Date(nowMs - 2 * 3600_000).toISOString());

      // h) Tailscale stopped
      tailscaleState = 'Stopped';

      const ownerReport = await core.execute<DoctorReport>('hub.doctor', ownerActor);
      assert.equal(ownerReport.overallStatus, 'fail');
      assert.ok(ownerReport.summary.fail >= 3);
      assert.ok(ownerReport.summary.warn >= 6);

      const byId = new Map(ownerReport.checks.map((c) => [c.id, c]));

      // Verify every injected condition is caught!
      assert.equal(byId.get('runtime.tailscale')?.status, 'fail');
      assert.equal(byId.get('auth.bootstrap_token')?.status, 'warn');
      assert.match(byId.get('auth.bootstrap_token')?.remediation ?? '', /t3-hub-bootstrap\.token/);
      assert.equal(byId.get('auth.agent_tokens')?.status, 'warn');

      assert.equal(byId.get(`env.${quarantined.rec.id}.status`)?.status, 'fail');
      assert.match(byId.get(`env.${quarantined.rec.id}.status`)?.detail ?? '', /lost_host/);
      assert.equal(byId.get(`env.${quarantined.rec.id}.tailscale_identity`)?.status, 'warn');

      assert.equal(byId.get(`env.${observeOnly.rec.id}.status`)?.status, 'warn');
      assert.match(byId.get(`env.${observeOnly.rec.id}.status`)?.detail ?? '', /0\.9\.99-unverified/);
      assert.equal(byId.get(`env.${observeOnly.rec.id}.dpop`)?.status, 'warn');

      const pendingCheck = byId.get(`route.${healthyA.rec.id}.${pendingEp.id}`);
      assert.equal(pendingCheck?.status, 'warn');
      assert.match(pendingCheck?.remediation ?? '', /env route approve/);

      // Owner sees human route
      assert.ok(byId.has(`route.${healthyA.rec.id}.${humanEp.id}`));
      const staleAuthCheck = byId.get(`route.${healthyA.rec.id}.${staleAuthEp.id}`);
      assert.equal(staleAuthCheck?.status, 'warn');
      assert.match(
        staleAuthCheck?.remediation ?? '',
        new RegExp(`t3-hub env route approve ${healthyA.rec.label} ${staleAuthEp.id}`),
      );
      assert.match(staleAuthCheck?.remediation ?? '', /t3-hub mesh reconcile/);
      assert.doesNotMatch(staleAuthCheck?.remediation ?? '', /env route probe/);
      assert.equal(byId.get(`route.${healthyB.rec.id}.${failingEp.id}`)?.status, 'warn');

      const backoffCheck = byId.get(`mesh.edge.${healthyA.rec.id}.${observeOnly.rec.id}`);
      assert.equal(backoffCheck?.status, 'fail');
      assert.match(backoffCheck?.detail ?? '', /retryAfter=/);
      assert.equal(backoffCheck?.detail.includes('secretpayload'), false, 'JWT must be redacted');

      const unreachCheck = byId.get(`mesh.edge.${lanOnly.rec.id}.${healthyA.rec.id}`);
      assert.equal(unreachCheck?.status, 'warn');
      assert.match(unreachCheck?.detail ?? '', /egressZones=\[lan\]/);
      assert.match(unreachCheck?.detail ?? '', /tailnet/);

      assert.equal(byId.get('mesh.pending_revocations')?.status, 'warn');

      // Zero secrets leaked anywhere in the serialized doctor report
      const reportStr = JSON.stringify(ownerReport);
      assert.equal(reportStr.includes('SecretAgentTokenShouldNeverAppear12345'), false);
      assert.equal(reportStr.includes('secretpayload'), false);
      assert.equal(reportStr.includes('leftover-bootstrap-secret-value'), false);
      assert.equal(reportStr.includes(healthyA.accessToken), false);

      // Non-owner agent-token MUST NOT see human or pending route URLs or IDs (H-18 / R-1)!
      const agentReport = await core.execute<DoctorReport>('hub.doctor', {
        kind: 'agent-token',
        id: 'token:ro-bot',
        scopes: ['read'],
      });
      const agentStr = JSON.stringify(agentReport);
      assert.equal(agentStr.includes(pendingEp.url), false, 'agent-token must not see pending route URL');
      assert.equal(agentStr.includes(pendingEp.id), false, 'agent-token must not see pending route ID');
      assert.equal(agentStr.includes(humanEp.url), false, 'agent-token must not see human route URL');
      assert.equal(agentStr.includes(humanEp.id), false, 'agent-token must not see human route ID');

      // Scoped ?envId works and unknown envId -> 404
      const scoped = await core.execute<DoctorReport>('hub.doctor', ownerActor, {
        envId: 'old-host',
      });
      assert.ok(scoped.checks.some((c) => c.id === `env.${observeOnly.rec.id}.status`));
      assert.equal(
        scoped.checks.some((c) => c.id === `env.${quarantined.rec.id}.status`),
        false,
      );
      await assert.rejects(
        () => core.execute('hub.doctor', ownerActor, { envId: 'does-not-exist' }),
        (err: unknown) => err instanceof CoreError && err.statusCode === 404,
      );
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. CLI t3-hub doctor (--human, --strict), MCP hub_doctor discovery (and no backup.create in MCP), and /hub strict-CSP UI', async () => {
    const tmpDir = makeTempDir('t3-hub-s19-cli-mcp-ui-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      serveUi: true,
    });
    const ownerIp = '100.64.55.20';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-s19-ui',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({
      config,
      whois,
      tailscaledStatusFn: async () => 'Running',
    });

    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      // Seed 1 quarantined lost_host env so overallStatus === 'fail'
      await seedEnvironment(server.core, {
        label: 'broken-host',
        primaryUrl: 'https://broken.example.ts.net:7443',
        status: 'quarantined',
        quarantineReason: 'lost_host',
      });

      // CLI default JSON output exits 0 without --strict
      const jsonRun = await runBin(HUB_BIN, ['--socket', adminSock, 'doctor']);
      assert.equal(jsonRun.code, 0, jsonRun.stderr);
      assert.equal(jsonRun.json?.['overallStatus'], 'fail');
      assert.ok(Array.isArray(jsonRun.json?.['checks']));

      // CLI --human --strict exits 2 on fail and renders readable report
      const humanStrict = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'doctor',
        '--human',
        '--strict',
      ]);
      assert.equal(humanStrict.code, 2);
      assert.match(humanStrict.stdout, /t3-hub doctor \[FAIL\]/);
      assert.match(humanStrict.stdout, /\[STORAGE\]/);
      assert.match(humanStrict.stdout, /broken-host/);

      // MCP discovers `hub_doctor`, executes it, and NEVER exposes `backup.create`
      const client = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const mcp = new HubMcpStdioServer({
        client,
        allowDestructive: true,
        stdin,
        stdout,
        stderr,
      });

      const frames: Array<Record<string, unknown>> = [];
      stdout.on('data', (chunk: Buffer) => {
        for (const line of chunk.toString('utf8').split('\n')) {
          if (line.trim()) frames.push(JSON.parse(line) as Record<string, unknown>);
        }
      });

      await mcp.handleMessage(
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      );
      const listResult = frames[0]?.['result'] as { tools: Array<{ name: string }> };
      const toolNames = listResult.tools.map((t) => t.name);
      assert.ok(toolNames.includes('hub_doctor'), 'MCP must expose hub_doctor');
      assert.equal(
        toolNames.some((n) => n.includes('backup')),
        false,
        'MCP must NEVER expose backup.create',
      );

      await mcp.handleMessage(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'hub_doctor', arguments: {} },
        }),
      );
      const callResult = frames[1]?.['result'] as {
        isError: boolean;
        structuredContent: DoctorReport;
      };
      assert.equal(callResult.isError, false);
      assert.equal(callResult.structuredContent.overallStatus, 'fail');

      // /hub UI serves Doctor tab + Encrypted Backup form under strict CSP with zero innerHTML / inline script
      const uiHtml = await unixRequest(config.socketPath, {
        path: '/hub',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(uiHtml.status, 200);
      assert.match(String(uiHtml.headers['content-security-policy'] ?? ''), /script-src 'self'/);
      assert.match(uiHtml.text, /data-tab="doctor"/);
      assert.match(uiHtml.text, /id="panel-doctor"/);
      assert.match(uiHtml.text, /id="form-backup-create"/);
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(uiHtml.text), false, 'No inline scripts allowed');

      const uiJs = await unixRequest(config.socketPath, {
        path: '/hub/assets/app.js',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(uiJs.status, 200);
      assert.equal(uiJs.text.includes('innerHTML'), false, 'app.js must remain zero-innerHTML');
      assert.match(uiJs.text, /\/hub\/api\/v1\/doctor/);
      assert.match(uiJs.text, /\/hub\/api\/v1\/backup\/create/);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('3. backup.create enforces owner-only auth, rejects weak passphrases, emits zero plaintext secrets, and scrubs audit log', async () => {
    const tmpDir = makeTempDir('t3-hub-s19-backup-auth-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.55.30';
    const agentIp = '100.64.55.31';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-s19-bak',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-s19-bak',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const server = new HubServer({ config, whois });

    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      // Seed an environment with a recognizable secret access token
      const secretAccessToken = 'eyJhbGciOiJFUzI1NiJ9.SuperSecretDpopPayloadMarker999.signature';
      const seeded = await seedEnvironment(server.core, {
        label: 'secret-host',
        primaryUrl: 'https://secret-host.example.ts.net:7443',
        accessToken: secretAccessToken,
      });

      // Mint a high-privilege agent token (even with token:admin!)
      const minted = await server.core.execute<{ token: string }>(
        'token.mint',
        { kind: 'local-admin', id: 'local-admin' },
        {
          label: 'admin-agent',
          bindingType: 'stable_id',
          bindingValue: 'agent-s19-bak',
          scopes: ['read', 'token:admin'],
        },
      );

      // Agent token MUST be rejected with 403 backup_requires_owner_auth
      const agentRes = await unixRequest(config.socketPath, {
        method: 'POST',
        path: '/hub/api/v1/backup/create',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${minted.token}`,
        },
        body: { passphrase: 'correct-horse-battery-staple-2026' },
      });
      assert.equal(agentRes.status, 403);
      assert.equal(agentRes.json?.['error'], 'backup_requires_owner_auth');

      // Weak passphrase (<16 chars) MUST be rejected with 400 weak_backup_passphrase
      const weakRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/backup/create',
        body: { passphrase: 'too-short-123' },
      });
      assert.equal(weakRes.status, 400);
      assert.equal(weakRes.json?.['error'], 'weak_backup_passphrase');

      // Valid owner/local-admin backup creation
      const strongPassphrase = 'correct-horse-battery-staple-s19-unique-passphrase';
      const okRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/backup/create',
        body: { passphrase: strongPassphrase },
      });
      assert.equal(okRes.status, 200);
      assert.match(String(okRes.json?.['filename'] ?? ''), /\.t3hub-backup\.json$/);
      const envelopeJson = String(okRes.json?.['envelopeJson'] ?? '');
      assert.ok(envelopeJson.length > 100);

      // Zero plaintext master key, DPoP access token, private JWK d-value, or passphrase in envelope!
      assert.equal(envelopeJson.includes(strongPassphrase), false);
      assert.equal(envelopeJson.includes(config.masterKey.toString('hex')), false);
      assert.equal(envelopeJson.includes(config.masterKey.toString('base64')), false);
      assert.equal(envelopeJson.includes(secretAccessToken), false);
      assert.equal(envelopeJson.includes(String(seeded.kp.privateJwk.d)), false);

      // Audit log records scrubbed backup.create entry with dbSha256 & counts and ZERO passphrase!
      const auditRows = server.db.listAuditLog({ limit: 20 });
      const backupAudit = auditRows.find((r) => r.action === 'backup.create' && r.outcome === 'ok');
      assert.ok(backupAudit, 'Expected backup.create audit log entry');
      const auditDetail = JSON.parse(backupAudit.detail_json) as Record<string, unknown>;
      assert.match(String(auditDetail['dbSha256'] ?? ''), /^[0-9a-f]{64}$/);
      assert.equal((auditDetail['counts'] as Record<string, unknown>)?.['environments'], 1);
      for (const row of auditRows) {
        assert.equal(row.detail_json.includes(strongPassphrase), false, 'Audit log must NEVER contain passphrase');
        assert.equal(row.detail_json.includes(config.masterKey.toString('hex')), false);
      }

      // CLI rejects --passphrase on argv and rejects overly permissive passphrase file
      const badPassFile = path.join(tmpDir, 'world-readable.pass');
      fs.writeFileSync(badPassFile, `${strongPassphrase}\n`, { mode: 0o644 });
      fs.chmodSync(badPassFile, 0o644);
      const outPath = path.join(tmpDir, 'cli-out.t3hub-backup.json');

      const argvReject = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'backup',
        'create',
        '--out',
        outPath,
        '--passphrase',
        strongPassphrase,
      ]);
      assert.equal(argvReject.code, 2);
      assert.equal(fs.existsSync(outPath), false);

      const permsReject = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'backup',
        'create',
        '--out',
        outPath,
        '--passphrase-file',
        badPassFile,
      ]);
      assert.equal(permsReject.code, 2);
      assert.equal(fs.existsSync(outPath), false);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. verifyBackupEnvelope rejects wrong passphrase, tampered AAD header, and tampered ciphertext', async () => {
    const tmpDir = makeTempDir('t3-hub-s19-tamper-');
    const config = makeTestConfig(tmpDir);
    const core = new HubCore({ config });

    try {
      await seedEnvironment(core, {
        label: 'tamper-host',
        primaryUrl: 'https://tamper.example.ts.net:7443',
      });

      const passphrase = 'unit-test-strong-passphrase-123456';
      const created = createBackupEnvelope({
        db: core.db,
        masterKey: config.masterKey,
        passphrase,
        // Lower scrypt cost explicitly in fast unit test
        scrypt: { N: 1024, r: 8, p: 1 },
      });
      assert.equal(created.header.formatVersion, BACKUP_FORMAT_VERSION);

      // Valid verification succeeds
      const verified = verifyBackupEnvelope(created.envelopeJson, passphrase);
      assert.equal(verified.valid, true);
      assert.equal(verified.integrityCheck, 'ok');
      assert.equal(verified.decryptedEnvSecretCount, 1);

      // Wrong passphrase fails deterministically
      assert.throws(
        () => verifyBackupEnvelope(created.envelopeJson, 'wrong-passphrase-that-is-long-enough'),
        (err: unknown) => err instanceof CoreError && err.code === 'backup_decryption_failed',
      );

      // Tampered AAD header (modifying counts.environments) fails GCM auth!
      const tamperedHeader = JSON.parse(created.envelopeJson) as {
        header: { counts: { environments: number } };
        cipher: { ciphertextBase64: string };
      };
      tamperedHeader.header.counts.environments = 999;
      assert.throws(
        () => verifyBackupEnvelope(JSON.stringify(tamperedHeader), passphrase),
        (err: unknown) => err instanceof CoreError && err.code === 'backup_decryption_failed',
      );

      // Tampered ciphertext fails GCM auth!
      const tamperedCipher = JSON.parse(created.envelopeJson) as {
        cipher: { ciphertextBase64: string };
      };
      const ctBuf = Buffer.from(tamperedCipher.cipher.ciphertextBase64, 'base64');
      ctBuf[0] = ctBuf[0]! ^ 0xff;
      tamperedCipher.cipher.ciphertextBase64 = ctBuf.toString('base64');
      assert.throws(
        () => verifyBackupEnvelope(JSON.stringify(tamperedCipher), passphrase),
        (err: unknown) => err instanceof CoreError && err.code === 'backup_decryption_failed',
      );

      // restoreBackupEnvelope refuses to touch destination when verification fails
      const badDbOut = path.join(tmpDir, 'should-not-exist.db');
      const badKeyOut = path.join(tmpDir, 'should-not-exist.key');
      assert.throws(
        () =>
          restoreBackupEnvelope(JSON.stringify(tamperedHeader), passphrase, {
            dbOutPath: badDbOut,
            masterKeyOutPath: badKeyOut,
          }),
        (err: unknown) => err instanceof CoreError && err.code === 'backup_decryption_failed',
      );
      assert.equal(fs.existsSync(badDbOut), false);
      assert.equal(fs.existsSync(badKeyOut), false);
    } finally {
      await core.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('5. End-to-end wipe-and-restore drill: backup -> delete DB & master key -> verify -> restore -> boot new HubCore with zero re-enrollment', async () => {
    const tmpDir = makeTempDir('t3-hub-s19-drill-');
    const origDir = path.join(tmpDir, 'original');
    const restoredDir = path.join(tmpDir, 'restored');
    fs.mkdirSync(origDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(restoredDir, { recursive: true, mode: 0o700 });

    const adminSock = path.join(origDir, 'admin.sock');
    const origMasterKey = crypto.randomBytes(32);
    const origMasterKeyPath = writeSecret0600(
      path.join(origDir, 'master.key'),
      origMasterKey.toString('hex'),
    );
    const config = makeTestConfig(origDir, {
      adminSocketPath: adminSock,
      masterKey: origMasterKey,
      bootstrapToken: 'drill-bootstrap-token-for-passkey',
    });

    const ownerIp = '100.64.55.40';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-drill-node',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const server = new HubServer({
      config,
      whois,
      tailscaledStatusFn: async () => 'Running',
    });

    const passphrase = 'disaster-recovery-passphrase-zero-reenroll-2026!';
    const passphraseFile = writeSecret0600(path.join(tmpDir, 'backup.pass'), passphrase);
    const backupFile = path.join(tmpDir, 'fleet.t3hub-backup.json');

    let envAId = '';
    let envBId = '';
    let expectedSecretsA: { privateJwk: Record<string, unknown>; accessToken: string };
    let expectedSecretsB: { privateJwk: Record<string, unknown>; accessToken: string };
    let passkeyCredId = '';

    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      // 1. Register real WebAuthn passkey via HTTP ceremony
      const passkey = new VirtualPasskey();
      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };
      const regOpt = await unixRequest(config.socketPath, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: csrfHeaders,
        body: { bootstrapToken: config.bootstrapToken, label: 'Drill YubiKey' },
      });
      assert.equal(regOpt.status, 200);
      const regVerify = await unixRequest(config.socketPath, {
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
          label: 'Drill YubiKey',
        },
      });
      assert.equal(regVerify.status, 200);
      passkeyCredId = String(regVerify.json?.['credentialId']);
      const cookie = extractCookiePair(regVerify.headers['set-cookie']);
      assert.ok(cookie.startsWith('__Host-t3hub_session='));

      // 2. Enroll 2 environments + mesh policy override + converged edge state
      const envA = await seedEnvironment(server.core, {
        label: 'drill-core',
        primaryUrl: 'https://drill-core.example.ts.net:7443',
        trustTier: 'core',
      });
      const envB = await seedEnvironment(server.core, {
        label: 'drill-ws',
        primaryUrl: 'https://drill-ws.example.ts.net:7443',
        trustTier: 'workstation',
      });
      envAId = envA.rec.id;
      envBId = envB.rec.id;
      expectedSecretsA = server.db.getEnvironmentSecrets(envA.rec);
      expectedSecretsB = server.db.getEnvironmentSecrets(envB.rec);

      server.db.upsertMeshEdgePolicy({
        sourceEnvId: envBId,
        targetEnvId: envAId,
        accessOverride: 'auto',
        approvedBy: config.ownerLogin,
      });
      server.db.upsertMeshEdgeState({
        sourceEnvId: envBId,
        targetEnvId: envAId,
        desiredAccess: 'auto',
        observedAccess: 'auto',
        targetSessionId: 'peer-sid-drill-1',
        state: 'CONVERGED',
      });

      // 3. Create encrypted backup via `t3-hub backup create` CLI!
      const cliBackup = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'backup',
        'create',
        '--out',
        backupFile,
        '--passphrase-file',
        passphraseFile,
      ]);
      assert.equal(cliBackup.code, 0, cliBackup.stderr);
      assert.equal(cliBackup.json?.['outPath'], backupFile);
      // CLI stdout MUST NOT echo envelopeJson or passphrase
      assert.equal(cliBackup.stdout.includes('envelopeJson'), false);
      assert.equal(cliBackup.stdout.includes(passphrase), false);
      assert.equal(fs.statSync(backupFile).mode & 0o777, 0o600);

      // Refuses overwriting existing backup file without leaving partial state
      const dupBackup = await runBin(HUB_BIN, [
        '--socket',
        adminSock,
        'backup',
        'create',
        '--out',
        backupFile,
        '--passphrase-file',
        passphraseFile,
      ]);
      assert.equal(dupBackup.code, 2);
    } finally {
      await server.close();
    }

    // 4. TOTAL WIPE: Delete original DB (+ WAL/SHM) and master key completely!
    for (const p of [
      config.dbPath,
      `${config.dbPath}-wal`,
      `${config.dbPath}-shm`,
      origMasterKeyPath,
    ]) {
      fs.rmSync(p, { force: true });
    }
    assert.equal(fs.existsSync(config.dbPath), false);
    assert.equal(fs.existsSync(origMasterKeyPath), false);

    // 5. Offline verify via `bin/t3-hub-backup verify`
    const verifyRun = await runBin(BACKUP_BIN, [
      'verify',
      backupFile,
      '--passphrase-file',
      passphraseFile,
    ]);
    assert.equal(verifyRun.code, 0, verifyRun.stderr);
    assert.equal(verifyRun.json?.['valid'], true);
    assert.equal(verifyRun.json?.['integrityCheck'], 'ok');
    assert.equal(verifyRun.json?.['decryptedEnvSecretCount'], 2);

    // 6. Offline restore via `bin/t3-hub-backup restore`
    const restoredDbPath = path.join(restoredDir, 'hub.db');
    const restoredKeyPath = path.join(restoredDir, 'master.key');
    const restoreRun = await runBin(BACKUP_BIN, [
      'restore',
      backupFile,
      '--passphrase-file',
      passphraseFile,
      '--db-out',
      restoredDbPath,
      '--master-key-out',
      restoredKeyPath,
    ]);
    assert.equal(restoreRun.code, 0, restoreRun.stderr);
    assert.equal(restoreRun.json?.['restored'], true);
    assert.equal(fs.statSync(restoredDbPath).mode & 0o777, 0o600);
    assert.equal(fs.statSync(restoredKeyPath).mode & 0o777, 0o600);

    // Refuses overwrite without --force (exit 5 / CONFLICT)
    const noForceRun = await runBin(BACKUP_BIN, [
      'restore',
      backupFile,
      '--passphrase-file',
      passphraseFile,
      '--db-out',
      restoredDbPath,
      '--master-key-out',
      restoredKeyPath,
    ]);
    assert.equal(noForceRun.code, 5);

    // 7. Boot brand-new HubCore against restored DB + restored master key (ZERO re-enrollment!)
    const restoredMasterKey = parseMasterKeyMaterial(fs.readFileSync(restoredKeyPath));
    assert.deepEqual(restoredMasterKey, origMasterKey);

    const restoredCore = new HubCore({
      config: makeTestConfig(restoredDir, {
        dbPath: restoredDbPath,
        masterKey: restoredMasterKey,
        bootstrapToken: null,
      }),
      tailscaledStatusFn: async () => 'Running',
    });

    try {
      // Passkey intact
      const creds = restoredCore.db.listWebAuthnCredentials();
      assert.equal(creds.length, 1);
      assert.equal(creds[0]?.id, passkeyCredId);

      // Environments & decrypted DPoP credentials intact byte-for-byte
      const rEnvA = restoredCore.db.getEnvironmentById(envAId);
      const rEnvB = restoredCore.db.getEnvironmentById(envBId);
      assert.ok(rEnvA);
      assert.ok(rEnvB);
      assert.deepEqual(restoredCore.db.getEnvironmentSecrets(rEnvA), expectedSecretsA);
      assert.deepEqual(restoredCore.db.getEnvironmentSecrets(rEnvB), expectedSecretsB);

      // Mesh policy & converged edge state intact
      const edgePolicy = restoredCore.db.getMeshEdgePolicy(envBId, envAId);
      assert.equal(edgePolicy?.access_override, 'auto');
      const edgeState = restoredCore.db.getMeshEdgeState(envBId, envAId);
      assert.equal(edgeState?.state, 'CONVERGED');
      assert.equal(edgeState?.target_session_id, 'peer-sid-drill-1');

      // Doctor reports PASS on the restored fleet!
      const restoredDoctor = await restoredCore.execute<DoctorReport>('hub.doctor', {
        kind: 'local-admin',
        id: 'local-admin',
      });
      assert.equal(
        restoredDoctor.overallStatus,
        'pass',
        JSON.stringify(restoredDoctor, null, 2),
      );
    } finally {
      await restoredCore.close();
    }

    // 8. Cold offline `t3-hub-backup create` + `verify`
    const coldBackupFile = path.join(tmpDir, 'cold.t3hub-backup.json');
    const coldCreate = await runBin(BACKUP_BIN, [
      'create',
      '--db',
      restoredDbPath,
      '--master-key-file',
      restoredKeyPath,
      '--out',
      coldBackupFile,
      '--passphrase-file',
      passphraseFile,
    ]);
    assert.equal(coldCreate.code, 0, coldCreate.stderr);
    const coldVerify = await runBin(BACKUP_BIN, [
      'verify',
      coldBackupFile,
      '--passphrase-file',
      passphraseFile,
      '--human',
    ]);
    assert.equal(coldVerify.code, 0, coldVerify.stderr);
    assert.match(coldVerify.stdout, /Backup VERIFIED/);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
