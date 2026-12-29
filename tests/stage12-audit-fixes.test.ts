import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { isHardDeniedIp, isPublicUnicastIp } from '../src/auth/url-guard.ts';
import { HubApiClient, HubClientError, readPairingCodeFileChecked } from '../src/client.ts';
import { loadConfig } from '../src/config.ts';
import { HubDatabase } from '../src/db.ts';
import { selectPeerEndpoints } from '../src/mesh/policy.ts';
import { validateInput } from '../src/ops/validate.ts';
import { HubServer } from '../src/server.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import { makeMockWhoIs, makeTempDir, makeTestConfig, unixRequest } from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 't3-hub');
const INSTALL_SCRIPT = path.join(REPO_ROOT, 'deploy', 'lxc', 'install-lxc.sh');

interface CliRunResult {
  code: number;
  stdout: string;
  stderr: string;
  json: Record<string, unknown> | null;
}

function runCliSubprocess(
  args: string[],
  opts: { env?: Record<string, string | undefined>; stdin?: string } = {},
): Promise<CliRunResult> {
  return new Promise((resolve, reject) => {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('T3_HUB_')) cleanEnv[k] = v;
    }
    if (opts.env) {
      for (const [k, v] of Object.entries(opts.env)) {
        if (v === undefined) delete cleanEnv[k];
        else cleanEnv[k] = v;
      }
    }

    const child = spawn(process.execPath, [BIN_PATH, ...args], {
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
        // non-JSON stdout
      }
      resolve({ code: code ?? -1, stdout, stderr, json });
    });
    if (opts.stdin !== undefined) child.stdin.write(opts.stdin);
    child.stdin.end();
  });
}

function startFakeTailscaleServeProxy(
  hubSocketPath: string,
  peerIp: string,
): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const proxy = http.createServer((req, res) => {
      const headers: Record<string, string | string[] | undefined> = {
        ...req.headers,
        'x-forwarded-for': peerIp,
      };
      const upstream = http.request(
        {
          socketPath: hubSocketPath,
          path: req.url ?? '/',
          method: req.method ?? 'GET',
          headers,
        },
        (upRes) => {
          res.writeHead(upRes.statusCode ?? 502, upRes.headers);
          upRes.pipe(res);
        },
      );
      upstream.on('error', (err) => {
        res.statusCode = 502;
        res.end(err.message);
      });
      req.pipe(upstream);
    });
    proxy.on('error', reject);
    proxy.listen(0, '127.0.0.1', () => {
      const addr = proxy.address() as AddressInfo;
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise<void>((res, rej) => proxy.close((err) => (err ? rej(err) : res()))),
      });
    });
  });
}

class McpSubprocessClient {
  private readonly child: ReturnType<typeof spawn>;
  private readonly pending = new Map<
    number,
    { resolve: (msg: Record<string, unknown>) => void; reject: (err: Error) => void }
  >();
  private readonly stderrLines: string[] = [];
  private nextId = 1;

  constructor(args: string[], envOverrides: Record<string, string | undefined> = {}) {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('T3_HUB_')) cleanEnv[k] = v;
    }
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete cleanEnv[k];
      else cleanEnv[k] = v;
    }

    this.child = spawn(process.execPath, [BIN_PATH, ...args], {
      cwd: REPO_ROOT,
      env: cleanEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const rl = readline.createInterface({ input: this.child.stdout! });
    rl.on('line', (line) => {
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(line) as Record<string, unknown>;
      } catch (err) {
        for (const p of this.pending.values()) {
          p.reject(new Error(`Invalid JSON on MCP stdout: ${line} (${String(err)})`));
        }
        this.pending.clear();
        return;
      }
      const id = parsed['id'];
      if (typeof id === 'number' && this.pending.has(id)) {
        const entry = this.pending.get(id)!;
        this.pending.delete(id);
        entry.resolve(parsed);
      }
    });

    this.child.stderr!.on('data', (chunk: Buffer) => {
      this.stderrLines.push(chunk.toString('utf8'));
    });
  }

  public request(method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request "${method}" timed out (stderr=${this.stderrLines.join('')})`));
      }, 10_000);
      this.pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      const frame = JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) });
      this.child.stdin!.write(`${frame}\n`);
    });
  }

  public async close(): Promise<number> {
    this.child.stdin!.end();
    return new Promise((resolve) => {
      const timer = setTimeout(() => this.child.kill('SIGKILL'), 3000);
      this.child.once('close', (code) => {
        clearTimeout(timer);
        resolve(code ?? 0);
      });
    });
  }
}

async function seedEnv(
  db: HubDatabase,
  overrides: {
    id: string;
    label: string;
    primaryUrl: string;
    transportClass?: 'tailnet' | 't3-relay' | 'public-https' | 'lan-https' | 'loopback-test';
    trustTier?: 'core' | 'workstation' | 'worker' | 'sandbox';
    status?: 'quarantined' | 'active' | 'observe_only' | 'needs_reauth' | 'decommissioning';
    quarantineReason?: 'lost_host' | 'environment_id_mismatch' | 'lane1_pending' | null;
    meshEnabled?: boolean;
    tailscaleStableId?: string | null;
    serverVersion?: string;
    online?: boolean;
  },
) {
  const kp = await generateDpopKeyPair();
  return db.insertEnvironment({
    id: overrides.id,
    environmentId: `t3-${overrides.id}`,
    label: overrides.label,
    primaryUrl: overrides.primaryUrl,
    transportClass: overrides.transportClass ?? 'tailnet',
    tailscaleStableId: overrides.tailscaleStableId ?? null,
    serverVersion: overrides.serverVersion ?? '0.1.15',
    orchestrationProto: 2,
    lifecycle: 'persistent',
    trustTier: overrides.trustTier ?? 'workstation',
    meshEnabled: overrides.meshEnabled ?? true,
    status: overrides.status ?? 'active',
    quarantineReason: overrides.quarantineReason,
    dpopThumbprint: kp.jkt,
    dpopSessionId: `sid-${overrides.id}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: `tok-${overrides.id}`,
    dpopTokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    online: overrides.online ?? false,
  });
}

describe('Stage 12: Pre-Deploy Audit Fixes (ALL 5 P1s + ALL 13 P2s)', () => {
  it('P1-1: Lost Host revokes bound & IP-matched agent tokens, sets sticky quarantine_reason, blocks agent un-quarantine & core-tier promotion, and migrates legacy DB cleanly', async () => {
    const tmpDir = makeTempDir('t3-hub-s12-p1-1-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      allowLoopbackForTests: false,
    });

    const hostHIp = '100.64.50.10';
    const otherAgentIp = '100.64.50.99';
    const whois = makeMockWhoIs({
      [hostHIp]: {
        peerIp: hostHIp,
        nodeStableId: 'n-host-h',
        nodeName: 'host-h.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
      [otherAgentIp]: {
        peerIp: otherAgentIp,
        nodeStableId: 'n-other-agent',
        nodeName: 'other-agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const dnsLookup = async (host: string) => {
      if (host === 'host-h.example.ts.net') return [{ address: hostHIp, family: 4 }];
      if (host === 'host-m.example.ts.net') return [{ address: '100.64.50.20', family: 4 }];
      if (host === 'host-l1.example.ts.net') return [{ address: '100.64.50.30', family: 4 }];
      throw new Error(`ENOTFOUND ${host}`);
    };

    const server = new HubServer({ config, whois, dnsLookup });
    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const hostH = await seedEnv(server.db, {
        id: 'env-h',
        label: 'host-h',
        primaryUrl: 'https://host-h.example.ts.net',
        tailscaleStableId: 'n-host-h',
        trustTier: 'workstation',
        status: 'active',
        meshEnabled: true,
      });
      const hostM = await seedEnv(server.db, {
        id: 'env-m',
        label: 'host-m',
        primaryUrl: 'https://host-m.example.ts.net',
        trustTier: 'workstation',
        status: 'active',
        meshEnabled: true,
      });
      const hostL1 = await seedEnv(server.db, {
        id: 'env-l1',
        label: 'host-l1',
        primaryUrl: 'https://host-l1.example.ts.net',
        trustTier: 'sandbox',
        status: 'quarantined',
        quarantineReason: 'lane1_pending',
        meshEnabled: false,
      });

      // Mint tokens: one bound to host-h stable_id, one tag-bound used from host-h's IP, and one on another host
      const tokHStable = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        { label: 'tok-h-stable', bindingType: 'stable_id', bindingValue: 'n-host-h', preset: 'orchestrator' },
      );
      const tokHIp = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        { label: 'tok-h-ip', bindingType: 'tag', bindingValue: 'tag:t3-agent', preset: 'orchestrator' },
      );
      const tokOther = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        { label: 'tok-other', bindingType: 'stable_id', bindingValue: 'n-other-agent', preset: 'orchestrator' },
      );

      // Touch tokHIp from hostHIp so last_used_ip = hostHIp
      const preUse = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': hostHIp, authorization: `Bearer ${tokHIp.token}` },
      });
      assert.equal(preUse.status, 200);

      // Execute Lost Host on host-h via admin.sock
      const lostRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${hostH.id}/lost-host`,
        body: {},
      });
      assert.equal(lostRes.status, 200, `Lost host failed: ${lostRes.text}`);
      const revokedIds = lostRes.json?.['revokedAgentTokens'] as string[];
      assert.ok(revokedIds.includes(tokHStable.record.id), 'Expected stable_id token revoked');
      assert.ok(revokedIds.includes(tokHIp.record.id), 'Expected IP-matched token revoked');
      assert.equal(revokedIds.includes(tokOther.record.id), false, 'Unrelated token must remain active');

      // Verify sticky quarantine_reason === 'lost_host' and audit log records revoked token IDs
      const reloadedH = server.db.getEnvironmentById(hostH.id);
      assert.equal(reloadedH?.status, 'quarantined');
      assert.equal(reloadedH?.quarantine_reason, 'lost_host');
      const lostAudit = server.audit.list({ limit: 10 }).find((a) => a.action === 'security.lost_host');
      assert.ok(lostAudit);
      const lostDetail = JSON.parse(lostAudit.detail_json) as { revokedAgentTokenIds?: string[] };
      assert.ok(lostDetail.revokedAgentTokenIds?.includes(tokHStable.record.id));
      assert.ok(lostDetail.revokedAgentTokenIds?.includes(tokHIp.record.id));

      // Both revoked tokens immediately fail with 401 token_revoked
      for (const tok of [tokHStable.token, tokHIp.token]) {
        const res = await unixRequest(hubSock, {
          method: 'PATCH',
          path: `/hub/api/v1/environments/${hostH.id}`,
          headers: { 'x-forwarded-for': hostHIp, authorization: `Bearer ${tok}` },
          body: { status: 'active', meshEnabled: true },
        });
        assert.equal(res.status, 401);
        assert.equal(res.json?.['error'], 'token_revoked');
      }

      // Even a STILL-VALID orchestrator token on another host CANNOT un-quarantine lost_host!
      const undoLost = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${hostH.id}`,
        headers: { 'x-forwarded-for': otherAgentIp, authorization: `Bearer ${tokOther.token}` },
        body: { status: 'active', meshEnabled: true },
      });
      assert.equal(undoLost.status, 403);
      assert.equal(undoLost.json?.['error'], 'quarantine_requires_owner_auth');

      // Bug 2 mismatch quarantine sets quarantine_reason='environment_id_mismatch' and blocks agent un-quarantine
      server.db.quarantineEnvironmentOnMismatch(hostM.id, 'environment_id_mismatch');
      assert.equal(server.db.getEnvironmentById(hostM.id)?.quarantine_reason, 'environment_id_mismatch');
      const undoMismatch = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${hostM.id}`,
        headers: { 'x-forwarded-for': otherAgentIp, authorization: `Bearer ${tokOther.token}` },
        body: { status: 'active', meshEnabled: true },
      });
      assert.equal(undoMismatch.status, 403);
      assert.equal(undoMismatch.json?.['error'], 'quarantine_requires_owner_auth');

      // Agent token CANNOT assign trustTier='core' even on a lane1_pending host!
      const setCore = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${hostL1.id}`,
        headers: { 'x-forwarded-for': otherAgentIp, authorization: `Bearer ${tokOther.token}` },
        body: { status: 'active', trustTier: 'core', meshEnabled: true },
      });
      assert.equal(setCore.status, 403);
      assert.equal(setCore.json?.['error'], 'core_tier_requires_owner_auth');

      // Policy v1A P0-1: Agent token CANNOT promote trustTier upward (sandbox -> workstation) even on a lane1_pending host!
      const promoteUpL1 = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${hostL1.id}`,
        headers: { 'x-forwarded-for': otherAgentIp, authorization: `Bearer ${tokOther.token}` },
        body: { status: 'active', trustTier: 'workstation', meshEnabled: true },
      });
      assert.equal(promoteUpL1.status, 403);
      assert.equal(promoteUpL1.json?.['error'], 'trust_tier_promotion_requires_owner_auth');

      // Agent token CAN activate lane1_pending host at its current sandbox tier
      const promoteL1 = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${hostL1.id}`,
        headers: { 'x-forwarded-for': otherAgentIp, authorization: `Bearer ${tokOther.token}` },
        body: { status: 'active', meshEnabled: true },
      });
      assert.equal(promoteL1.status, 200);
      assert.equal((promoteL1.json?.['environment'] as Record<string, unknown>)['quarantineReason'], null);

      // Local-admin CAN un-quarantine lost_host & environment_id_mismatch hosts
      const adminRestore = await unixRequest(adminSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${hostH.id}`,
        body: { status: 'active', meshEnabled: true },
      });
      assert.equal(adminRestore.status, 200);
      assert.equal(server.db.getEnvironmentById(hostH.id)?.quarantine_reason, null);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-2: mesh:operate agent tokens allow ONLY downgrades on non-core tailnet edges, never set approved_by, and cannot mutate tierMatrix', async () => {
    const tmpDir = makeTempDir('t3-hub-s12-p1-2-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock, allowLoopbackForTests: false });
    const agentIp = '100.64.51.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-mesh-agent',
        nodeName: 'mesh-agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const server = new HubServer({ config, whois });
    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const coreHost = await seedEnv(server.db, {
        id: 'env-core',
        label: 'core-host',
        primaryUrl: 'https://core-host.example.ts.net',
        trustTier: 'core',
      });
      const ws1 = await seedEnv(server.db, {
        id: 'env-ws1',
        label: 'ws-1',
        primaryUrl: 'https://ws-1.example.ts.net',
        trustTier: 'workstation',
      });
      const ws2 = await seedEnv(server.db, {
        id: 'env-ws2',
        label: 'ws-2',
        primaryUrl: 'https://ws-2.example.ts.net',
        trustTier: 'workstation',
      });
      const relayWs = await seedEnv(server.db, {
        id: 'env-relay',
        label: 'relay-ws',
        primaryUrl: 'https://prod-0000000000000000.t3coderelay.com',
        transportClass: 't3-relay',
        trustTier: 'workstation',
      });

      const tok = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        { label: 'mesh-orch', bindingType: 'stable_id', bindingValue: 'n-mesh-agent', preset: 'orchestrator' },
      );
      const agentHeaders = { 'x-forwarded-for': agentIp, authorization: `Bearer ${tok.token}` };

      // 1. Relay source -> core target full-access upgrade MUST be rejected (403)
      const relayToCore = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${relayWs.id}/${coreHost.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'full-access' },
      });
      assert.equal(relayToCore.status, 403);
      assert.equal(relayToCore.json?.['error'], 'agent_non_tailnet_edge_override_forbidden');

      // 2. Relay source -> workstation downgrade MUST also be rejected (non-tailnet source)
      const relayToWs = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${relayWs.id}/${ws1.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'read-only' },
      });
      assert.equal(relayToWs.status, 403);
      assert.equal(relayToWs.json?.['error'], 'agent_non_tailnet_edge_override_forbidden');

      // 3. Tailnet source -> core target MUST be rejected (target is core)
      const wsToCore = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${ws1.id}/${coreHost.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'read-only' },
      });
      assert.equal(wsToCore.status, 403);
      assert.equal(wsToCore.json?.['error'], 'agent_core_target_override_forbidden');

      // 4. Tailnet ws1 -> ws2 upgrade (auto -> full-access) MUST be rejected
      const wsUpgrade = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${ws1.id}/${ws2.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'full-access' },
      });
      assert.equal(wsUpgrade.status, 403);
      assert.equal(wsUpgrade.json?.['error'], 'agent_upgrade_override_forbidden');

      // 5. Tailnet ws1 -> ws2 downgrade (auto -> read-only) IS allowed, with approvedBy === null!
      const wsDowngrade = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${ws1.id}/${ws2.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'read-only' },
      });
      assert.equal(wsDowngrade.status, 200);
      assert.equal(wsDowngrade.json?.['accessOverride'], 'read-only');
      assert.equal(wsDowngrade.json?.['approvedBy'], null);
      assert.equal(server.db.getMeshEdgePolicy(ws1.id, ws2.id)?.approved_by, null);

      // 6. Clearing that downgrade as agent (raising read-only -> auto) MUST be rejected
      const clearUpgrade = await unixRequest(hubSock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${ws1.id}/${ws2.id}`,
        headers: agentHeaders,
        body: { accessOverride: null },
      });
      assert.equal(clearUpgrade.status, 403);
      assert.equal(clearUpgrade.json?.['error'], 'agent_upgrade_override_forbidden');

      // 7. tierMatrix changes via mesh.policy.set MUST require passkey/local-admin
      const matrixAgent = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy',
        headers: agentHeaders,
        body: { tierMatrix: { workstation: { core: 'full-access' } } },
      });
      assert.equal(matrixAgent.status, 403);
      assert.equal(matrixAgent.json?.['error'], 'tier_matrix_requires_owner_auth');

      // 8. Local-admin CAN set upgrade override (stores approvedBy) AND update tierMatrix
      const adminOverride = await unixRequest(adminSock, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${ws1.id}/${ws2.id}`,
        body: { accessOverride: 'full-access' },
      });
      assert.equal(adminOverride.status, 200);
      assert.equal(adminOverride.json?.['approvedBy'], 'local-admin');

      const adminMatrix = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy',
        body: { tierMatrix: { workstation: { sandbox: 'read-only' } } },
      });
      assert.equal(adminMatrix.status, 200);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-3: token:admin agents cannot mint never/longer-lived, re-bound, or token:admin children; revoking parent cascades to all descendants', async () => {
    const tmpDir = makeTempDir('t3-hub-s12-p1-3-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock, allowLoopbackForTests: false });
    const agentIp = '100.64.52.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-parent-node',
        nodeName: 'parent-node.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const server = new HubServer({ config, whois });
    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const parent = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        {
          label: 'parent-admin',
          bindingType: 'stable_id',
          bindingValue: 'n-parent-node',
          scopes: ['read', 'env:write', 'token:admin'],
          ttl: '1h',
        },
      );
      const parentHeaders = { 'x-forwarded-for': agentIp, authorization: `Bearer ${parent.token}` };

      // 1. Reject ttl: 'never' / expiresAt: null
      for (const body of [
        { label: 'child-never', bindingType: 'stable_id', bindingValue: 'n-parent-node', scopes: ['read'], ttl: 'never' },
        { label: 'child-null', bindingType: 'stable_id', bindingValue: 'n-parent-node', scopes: ['read'], expiresAt: null },
        { label: 'child-longer', bindingType: 'stable_id', bindingValue: 'n-parent-node', scopes: ['read'], ttl: '2h' },
      ]) {
        const res = await unixRequest(hubSock, {
          method: 'POST',
          path: '/hub/api/v1/tokens',
          headers: parentHeaders,
          body,
        });
        assert.equal(res.status, 403, `Expected 403 for ${body.label}, got ${res.status}: ${res.text}`);
        assert.equal(res.json?.['error'], 'expiry_escalation_forbidden');
      }

      // 2. Reject re-binding to a tag or different stable_id
      for (const body of [
        { label: 'child-rebind-tag', bindingType: 'tag', bindingValue: 'tag:t3-agent', scopes: ['read'], ttl: '30m' },
        { label: 'child-rebind-id', bindingType: 'stable_id', bindingValue: 'n-other-node', scopes: ['read'], ttl: '30m' },
      ]) {
        const res = await unixRequest(hubSock, {
          method: 'POST',
          path: '/hub/api/v1/tokens',
          headers: parentHeaders,
          body,
        });
        assert.equal(res.status, 403);
        assert.equal(res.json?.['error'], 'binding_escalation_forbidden');
      }

      // 3. Reject minting token:admin from an agent actor
      const adminChild = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: parentHeaders,
        body: {
          label: 'child-token-admin',
          bindingType: 'stable_id',
          bindingValue: 'n-parent-node',
          scopes: ['read', 'token:admin'],
          ttl: '30m',
        },
      });
      assert.equal(adminChild.status, 403);
      assert.equal(adminChild.json?.['error'], 'token_admin_requires_owner_auth');

      // 4. Valid narrower child succeeds & stores parentTokenId
      const okChild = await unixRequest(hubSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        headers: parentHeaders,
        body: {
          label: 'child-ok',
          bindingType: 'stable_id',
          bindingValue: 'n-parent-node',
          scopes: ['read', 'env:write'],
          ttl: '30m',
        },
      });
      assert.equal(okChild.status, 201, `Valid child failed: ${okChild.text}`);
      const childToken = String(okChild.json?.['token']);
      const childRecord = okChild.json?.['record'] as Record<string, unknown>;
      assert.equal(childRecord['parentTokenId'], parent.record.id);

      // Child works before parent is revoked
      const childBefore = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': agentIp, authorization: `Bearer ${childToken}` },
      });
      assert.equal(childBefore.status, 200);

      // 5. Revoke parent -> cascades immediately to child!
      const revokeParent = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/tokens/${parent.record.id}`,
        body: {},
      });
      assert.equal(revokeParent.status, 200);
      assert.deepEqual(revokeParent.json?.['cascadedRevokedIds'], [childRecord['id']]);

      const childAfter = await unixRequest(hubSock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': agentIp, authorization: `Bearer ${childToken}` },
      });
      assert.equal(childAfter.status, 401);
      assert.equal(childAfter.json?.['error'], 'token_revoked');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-4: enforces t3-relay core cap across handleAddEndpoint, handleEnvironmentPatch, dry-runs, and selectPeerEndpoints', async () => {
    const tmpDir = makeTempDir('t3-hub-s12-p1-4-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock, allowLoopbackForTests: false });
    const dnsLookup = async (host: string) => {
      if (host === 'prod-0000000000000000.t3coderelay.com') return [{ address: '104.21.44.10', family: 4 }];
      throw new Error(`ENOTFOUND ${host}`);
    };
    const server = new HubServer({ config, dnsLookup });
    try {
      await server.listenAdminUnix(adminSock);

      const coreHost = await seedEnv(server.db, {
        id: 'env-core-ep',
        label: 'core-ep',
        primaryUrl: 'https://core-ep.example.ts.net',
        trustTier: 'core',
      });
      const wsHost = await seedEnv(server.db, {
        id: 'env-ws-ep',
        label: 'ws-ep',
        primaryUrl: 'https://ws-ep.example.ts.net',
        trustTier: 'workstation',
      });

      // 1. Adding t3-relay mesh endpoint to core host MUST be rejected (real + dry-run)
      for (const dryRun of [true, false]) {
        const res = await unixRequest(adminSock, {
          method: 'POST',
          path: `/hub/api/v1/environments/${coreHost.id}/endpoints`,
          body: {
            url: 'https://prod-0000000000000000.t3coderelay.com',
            purpose: 'mesh',
            ...(dryRun ? { dryRun: true } : {}),
          },
        });
        assert.equal(res.status, 400);
        assert.equal(res.json?.['error'], 'trust_tier_not_allowed_for_transport');
      }

      // 2. Adding t3-relay human endpoint to core host IS allowed (human browser/app, not mesh/control)
      const humanRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${coreHost.id}/endpoints`,
        body: { url: 'https://prod-0000000000000000.t3coderelay.com', purpose: 'human' },
      });
      assert.equal(humanRes.status, 201);

      // 3. Adding t3-relay mesh endpoint to workstation succeeds, then promoting it to core MUST fail!
      const wsRelayEp = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${wsHost.id}/endpoints`,
        body: { url: 'https://prod-0000000000000000.t3coderelay.com', purpose: 'mesh' },
      });
      assert.equal(wsRelayEp.status, 201);

      for (const dryRun of [true, false]) {
        const promoteCore = await unixRequest(adminSock, {
          method: 'PATCH',
          path: `/hub/api/v1/environments/${wsHost.id}`,
          body: { trustTier: 'core', ...(dryRun ? { dryRun: true } : {}) },
        });
        assert.equal(promoteCore.status, 400);
        assert.equal(promoteCore.json?.['error'], 'trust_tier_not_allowed_for_transport');
      }

      // 4. Defense in depth: selectPeerEndpoints skips t3-relay endpoints on core targets
      const relayEpRecord = server.db
        .listEnvironmentEndpoints(wsHost.id)
        .find((e) => e.transport_class === 't3-relay')!;
      assert.equal(selectPeerEndpoints(['internet'], [relayEpRecord], 'core').primary, null);
      assert.equal(
        selectPeerEndpoints(['internet'], [relayEpRecord], 'workstation').primary?.id,
        relayEpRecord.id,
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-5 + P2-6 + P2-7 + P2-8: MCP refuses pairingCodeFile & auto admin.sock, gates token_mint behind --allow-destructive, supports global flags before mcp, and CLI validates --code-file & token create -q', async () => {
    const tmpDir = makeTempDir('t3-hub-s12-p1-5-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const tokenFile = path.join(tmpDir, 'orch.token');
    const badModeCodeFile = path.join(tmpDir, 'bad-mode.code');
    const bigCodeFile = path.join(tmpDir, 'big.code');
    const pemCodeFile = path.join(tmpDir, 'pem.code');
    const goodCodeFile = path.join(tmpDir, 'good.code');

    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock, allowLoopbackForTests: false });
    const agentIp = '100.64.53.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-mcp-s12',
        nodeName: 'mcp-s12.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const server = new HubServer({ config, whois });
    let proxy: { url: string; close: () => Promise<void> } | null = null;

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      proxy = await startFakeTailscaleServeProxy(hubSock, agentIp);

      // P2-7: `token create -q` without `--out-file` prints the raw one-time token!
      const quietCreate = await runCliSubprocess([
        '--socket',
        adminSock,
        'token',
        'create',
        '-q',
        '--label',
        's12-mcp-orch',
        '--bind-stable-id',
        'n-mcp-s12',
        '--preset',
        'orchestrator',
      ]);
      assert.equal(quietCreate.code, 0, `token create -q failed: ${quietCreate.stderr}`);
      const mintedRaw = quietCreate.stdout.trim();
      assert.match(mintedRaw, /^t3h_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}$/);
      fs.writeFileSync(tokenFile, `${mintedRaw}\n`, { mode: 0o600 });
      fs.chmodSync(tokenFile, 0o600);

      // P1-5: CLI --code-file checks (0600, max 256B, charset/no PEM/no whitespace)
      fs.writeFileSync(badModeCodeFile, 'PAIR-CODE-1234\n', { mode: 0o644 });
      fs.chmodSync(badModeCodeFile, 0o644);
      assert.throws(
        () => readPairingCodeFileChecked(badModeCodeFile),
        (err: unknown) => err instanceof HubClientError && err.errorCode === 'insecure_pairing_file_perms',
      );

      fs.writeFileSync(bigCodeFile, 'A'.repeat(300), { mode: 0o600 });
      fs.chmodSync(bigCodeFile, 0o600);
      assert.throws(
        () => readPairingCodeFileChecked(bigCodeFile),
        (err: unknown) => err instanceof HubClientError && err.errorCode === 'pairing_file_too_large',
      );

      fs.writeFileSync(pemCodeFile, '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n', { mode: 0o600 });
      fs.chmodSync(pemCodeFile, 0o600);
      assert.throws(
        () => readPairingCodeFileChecked(pemCodeFile),
        (err: unknown) => err instanceof HubClientError && err.errorCode === 'invalid_pairing_code',
      );

      fs.writeFileSync(goodCodeFile, 'PAIR-VALID_1234:ok\n', { mode: 0o600 });
      fs.chmodSync(goodCodeFile, 0o600);
      assert.equal(readPairingCodeFileChecked(goodCodeFile), 'PAIR-VALID_1234:ok');

      // P1-5: Server-side handleLane1Enroll rejects malformed pairing codes
      const badHubCode = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/environments',
        body: { url: 'https://box.example.ts.net', pairingCode: 'line1\nline2', dryRun: true },
      });
      assert.equal(badHubCode.status, 400);
      assert.equal(badHubCode.json?.['error'], 'invalid_pairing_code');

      // P2-6 + P1-5: Global flags BEFORE `mcp` (`t3-hub --url ... --token-file ... mcp`) work AND MCP refuses pairingCodeFile!
      const mcpGlobalFlags = new McpSubprocessClient([
        '--url',
        proxy.url,
        '--token-file',
        tokenFile,
        'mcp',
      ]);
      try {
        const initRes = await mcpGlobalFlags.request('initialize', { protocolVersion: '2025-03-26' });
        assert.equal((initRes['result'] as Record<string, unknown>)['protocolVersion'], '2025-03-26');

        const listRes = await mcpGlobalFlags.request('tools/list');
        const tools = (listRes['result'] as { tools: Array<Record<string, unknown>> }).tools;
        const enrollTool = tools.find((t) => t['name'] === 'env_enroll');
        assert.ok(enrollTool);
        const props = (enrollTool['inputSchema'] as { properties?: Record<string, unknown> }).properties ?? {};
        assert.equal(Object.hasOwn(props, 'pairingCodeFile'), false, 'pairingCodeFile must NOT be in MCP schema');

        const fileReadAttempt = await mcpGlobalFlags.request('tools/call', {
          name: 'env_enroll',
          arguments: {
            url: 'https://box.example.ts.net',
            pairingCodeFile: goodCodeFile,
            dryRun: true,
          },
        });
        const callResult = fileReadAttempt['result'] as Record<string, unknown>;
        assert.equal(callResult['isError'], true);
        const txt = ((callResult['content'] as Array<{ text: string }>)[0]?.text ?? '');
        assert.ok(txt.includes('pairing_code_file_forbidden_in_mcp'), `Unexpected MCP response: ${txt}`);
      } finally {
        assert.equal(await mcpGlobalFlags.close(), 0);
      }

      // P2-8: MCP refuses admin.sock WITHOUT --allow-local-admin
      const refusedAdminMcp = await runCliSubprocess(['--socket', adminSock, 'mcp']);
      assert.equal(refusedAdminMcp.code, 2);
      assert.ok(refusedAdminMcp.stderr.includes('mcp_local_admin_disabled'));

      // P2-8: With --allow-local-admin (no --allow-destructive), MCP connects to admin.sock AND hides token_mint!
      const mcpAdminSafe = new McpSubprocessClient(['--socket', adminSock, '--allow-local-admin', 'mcp']);
      try {
        await mcpAdminSafe.request('initialize', { protocolVersion: '2025-03-26' });
        const listRes = await mcpAdminSafe.request('tools/list');
        const names = new Set(
          (listRes['result'] as { tools: Array<Record<string, unknown>> }).tools.map((t) => String(t['name'])),
        );
        assert.ok(names.has('token_list'));
        assert.equal(names.has('token_mint'), false, 'token_mint MUST be hidden without --allow-destructive');
      } finally {
        await mcpAdminSafe.close();
      }

      // P2-8: With --allow-local-admin AND --allow-destructive, token_mint IS exposed
      const mcpAdminDestructive = new McpSubprocessClient([
        '--socket',
        adminSock,
        '--allow-local-admin',
        'mcp',
        '--allow-destructive',
      ]);
      try {
        await mcpAdminDestructive.request('initialize', { protocolVersion: '2025-03-26' });
        const listRes = await mcpAdminDestructive.request('tools/list');
        const names = new Set(
          (listRes['result'] as { tools: Array<Record<string, unknown>> }).tools.map((t) => String(t['name'])),
        );
        assert.ok(names.has('token_mint'), 'token_mint should appear with --allow-destructive');
      } finally {
        await mcpAdminDestructive.close();
      }
    } finally {
      if (proxy) await proxy.close();
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-1, P2-2, P2-3, P2-4, P2-5, P2-9, P2-10, P2-11, P2-12, P2-13: verifies all remaining P2 hardening fixes', async () => {
    const tmpDir = makeTempDir('t3-hub-s12-p2-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const keyFile = path.join(tmpDir, 'master.key');
    fs.writeFileSync(keyFile, 'a'.repeat(64), { mode: 0o600 });

    // P2-1: Malformed CIDRs in T3_HUB_DENY_CIDRS or T3_HUB_ALLOWED_LAN_CIDRS fail closed at loadConfig()
    const baseEnv = {
      T3_HUB_TAILNET_DOMAIN: 'example.ts.net',
      T3_HUB_OWNER_LOGIN: 'owner@example.com',
      T3_HUB_MASTER_KEY_FILE: keyFile,
    };
    for (const badCidr of ['192.168.100.2/33', '192.168.512.0/24', '10.0.0.1/24abc', 'not-a-cidr']) {
      assert.throws(() => loadConfig({ ...baseEnv, T3_HUB_DENY_CIDRS: badCidr }), /Invalid CIDR/);
      assert.throws(() => loadConfig({ ...baseEnv, T3_HUB_ALLOWED_LAN_CIDRS: badCidr }), /Invalid CIDR/);
    }
    assert.doesNotThrow(() =>
      loadConfig({
        ...baseEnv,
        T3_HUB_DENY_CIDRS: '192.168.100.2/32,fd00::1/128',
        T3_HUB_ALLOWED_LAN_CIDRS: '192.168.100.0/24',
      }),
    );

    // P2-10: IPv4-compatible (::/96) and IPv4-translated (::ffff:0:0:0/96) are hard-denied
    for (const specialV6 of ['::7f00:1', '::127.0.0.1', '::ffff:0:127.0.0.1', '::ffff:0:0:1']) {
      assert.equal(isHardDeniedIp(specialV6, []), true, `Expected ${specialV6} to be hard-denied`);
      assert.equal(isPublicUnicastIp(specialV6, []), false, `Expected ${specialV6} not to be public unicast`);
    }

    // P2-9: Object.hasOwn rejects prototype keys & additionalProperties:false rejects typos
    const protoCheck = validateInput(
      {
        type: 'object',
        additionalProperties: false,
        properties: { trustTier: { type: 'string' } },
      },
      { constructor: 'evil' },
    );
    assert.equal(protoCheck.ok, false);

    // P2-11: Client refuses sending Bearer over cleartext non-https:// unless loopback
    const cleartextClient = new HubApiClient({
      kind: 'http',
      baseUrl: 'http://hub.example.ts.net',
      bearerToken: 't3h_0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    });
    await assert.rejects(
      () => cleartextClient.request({ method: 'GET', path: '/hub/api/v1/overview' }),
      (err: unknown) => err instanceof HubClientError && err.errorCode === 'insecure_http_bearer_forbidden',
    );

    // P2-5: UI app.js Tokens snippet uses umask 077 + cat stdin, NEVER interpolates rawToken in shell argv
    const uiJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'app.js'), 'utf8');
    assert.ok(uiJs.includes('umask 077; cat > ~/.config/t3-hub/agent.token'));
    assert.equal(uiJs.includes("printf '%s\\\\n' '${rawToken}'"), false);

    // P2-12 + H-38: install-lxc.sh syntax valid + dry-run stages & runs npm ci BEFORE stop, then stops + backs up DB BEFORE swapping into APP_DIR
    execFileSync('bash', ['-n', INSTALL_SCRIPT]);
    const dryOut = execFileSync('bash', [INSTALL_SCRIPT, '--dry-run'], { encoding: 'utf8' });
    const stageIdx = dryOut.indexOf('npm ci --omit=dev --ignore-scripts');
    const stopIdx = dryOut.indexOf('systemctl stop t3-hub.service');
    const backupIdx = dryOut.indexOf('VACUUM INTO');
    const swapIdx = dryOut.indexOf('Would swap');
    assert.ok(
      stageIdx > 0 && stopIdx > stageIdx && backupIdx > stopIdx && swapIdx > backupIdx,
      'Upgrade must stage + npm ci BEFORE stop, and stop + backup BEFORE swap',
    );

    // P2-2, P2-3, P2-4, P2-9 (HTTP), P2-13 (umask) against real HubServer
    let dnsCalls = 0;
    const dnsLookup = async (host: string) => {
      dnsCalls += 1;
      if (host === 'box.example.ts.net') return [{ address: '100.64.99.5', family: 4 }];
      throw new Error(`ENOTFOUND ${host}`);
    };
    const agentIp = '100.64.54.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-p2-agent',
        nodeName: 'p2-agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      allowLoopbackForTests: false,
      allowedPublicHosts: ['t3.custom.dev'],
      allowedLanCidrs: ['192.168.100.0/24'],
    });
    const prevUmask = process.umask();
    const server = new HubServer({ config, whois, dnsLookup });
    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      // P2-13: Unix sockets are 0600 and process.umask() is restored cleanly
      assert.equal(fs.statSync(hubSock).mode & 0o777, 0o600);
      assert.equal(fs.statSync(adminSock).mode & 0o777, 0o600);
      assert.equal(process.umask(), prevUmask);

      const tok = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        { label: 'p2-orch', bindingType: 'stable_id', bindingValue: 'n-p2-agent', preset: 'orchestrator' },
      );
      const agentHeaders = { 'x-forwarded-for': agentIp, authorization: `Bearer ${tok.token}` };

      // P2-2: Agent calling env.enroll on relay, public, or LAN IP triggers ZERO DNS lookups!
      dnsCalls = 0;
      for (const nonTailnetUrl of [
        'https://prod-0000000000000000.t3coderelay.com',
        'https://secret-internal.example.org',
        'https://10.0.0.1:8006',
      ]) {
        const res = await unixRequest(hubSock, {
          method: 'POST',
          path: '/hub/api/v1/environments',
          headers: agentHeaders,
          body: { url: nonTailnetUrl, pairingCode: 'PAIR-1234', dryRun: true },
        });
        assert.equal(res.status, 403);
        assert.equal(res.json?.['error'], 'non_tailnet_requires_owner_auth');
      }
      assert.equal(dnsCalls, 0, 'Agent non-tailnet enroll MUST NOT trigger DNS resolution');

      // P2-4: Deny non-read scopes for tag:t3-worker-* prefix AND custom active worker allowedTag
      const prefixDeny = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'gpu-worker-write',
          bindingType: 'tag',
          bindingValue: 'tag:t3-worker-gpu',
          scopes: ['read', 'env:write'],
        },
      });
      assert.equal(prefixDeny.status, 400);
      assert.equal(prefixDeny.json?.['error'], 'worker_tag_scope_denied');

      // Mint a worker join token with custom allowedTag `tag:gpu-runner`
      const customWorkerTok = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        body: { allowedTag: 'tag:gpu-runner', trustTier: 'worker', lifecycle: 'ephemeral' },
      });
      assert.equal(customWorkerTok.status, 201);

      const customTagWrite = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'custom-worker-write',
          bindingType: 'tag',
          bindingValue: 'tag:gpu-runner',
          scopes: ['read', 'mesh:operate'],
        },
      });
      assert.equal(customTagWrite.status, 400);
      assert.equal(customTagWrite.json?.['error'], 'worker_tag_scope_denied');

      const customTagReadOnly = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'custom-worker-ro',
          bindingType: 'tag',
          bindingValue: 'tag:gpu-runner',
          scopes: ['read'],
        },
      });
      assert.equal(customTagReadOnly.status, 201);

      // P2-9: Mutating ops reject unknown typo fields via additionalProperties: false
      const envRow = await seedEnv(server.db, {
        id: 'env-p2-9',
        label: 'p2-9-host',
        primaryUrl: 'https://p2-9.example.ts.net',
        serverVersion: '0.9.99',
        status: 'quarantined',
        meshEnabled: false,
      });
      const typoPatch = await unixRequest(adminSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envRow.id}`,
        body: { trust_tier: 'core' },
      });
      assert.equal(typoPatch.status, 400);
      assert.equal(typoPatch.json?.['error'], 'invalid_payload');
      assert.ok(String(typoPatch.json?.['message']).includes('Unknown field "trust_tier"'));

      const typoToken = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: { label: 'typo-tok', bindingtype: 'tag', bindingValue: 'tag:t3-agent' },
      });
      assert.equal(typoToken.status, 400);
      assert.ok(String(typoToken.json?.['message']).includes('Unknown field "bindingtype"'));

      // P2-3: Dry-run handlers run real validations (invalid status, worker tier cap, control endpoint removal, version warning)
      const dryBadStatus = await unixRequest(adminSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envRow.id}`,
        body: { status: 'bogus_status', dryRun: true },
      });
      assert.equal(dryBadStatus.status, 400);
      assert.equal(dryBadStatus.json?.['error'], 'invalid_status');

      const dryVerWarn = await unixRequest(adminSock, {
        method: 'PATCH',
        path: `/hub/api/v1/environments/${envRow.id}`,
        body: { status: 'active', dryRun: true },
      });
      assert.equal(dryVerWarn.status, 200);
      assert.deepEqual(
        ((dryVerWarn.json?.['plan'] as Record<string, unknown>)['changes'] as Record<string, unknown>)['status'],
        ['quarantined', 'observe_only'],
      );
      assert.ok(((dryVerWarn.json?.['plan'] as Record<string, unknown>)['warnings'] as string[]).length > 0);

      const dryBadWorker = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        body: { trustTier: 'core', dryRun: true },
      });
      assert.equal(dryBadWorker.status, 400);
      assert.equal(dryBadWorker.json?.['error'], 'invalid_worker_tier');

      const controlEp = server.db.listEnvironmentEndpoints(envRow.id).find((e) => e.purpose === 'control')!;
      const dryRmControl = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/environments/${envRow.id}/endpoints/${controlEp.id}`,
        body: { dryRun: true },
      });
      assert.equal(dryRmControl.status, 400);
      assert.equal(dryRmControl.json?.['error'], 'cannot_remove_control_endpoint');

      // Legacy DB idempotent migration check for quarantine_reason & parent_token_id
      const legacyDbPath = path.join(tmpDir, 'legacy.db');
      const rawDb = new DatabaseSync(legacyDbPath);
      rawDb.exec(`
        CREATE TABLE environments (
          id TEXT PRIMARY KEY, environment_id TEXT UNIQUE NOT NULL, label TEXT UNIQUE NOT NULL,
          primary_url TEXT NOT NULL, alternate_urls_json TEXT NOT NULL DEFAULT '[]',
          tailscale_stable_id TEXT, os TEXT, server_version TEXT, orchestration_proto INTEGER,
          always_on INTEGER, lifecycle TEXT NOT NULL, reap_after_minutes INTEGER,
          trust_tier TEXT NOT NULL, mesh_enabled INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
          linked_env_enabled INTEGER, capabilities_json TEXT NOT NULL DEFAULT '{}',
          hub_scopes_json TEXT NOT NULL DEFAULT '[]', dpop_thumbprint TEXT NOT NULL,
          dpop_session_id TEXT, dpop_private_jwk_enc BLOB NOT NULL, dpop_access_token_enc BLOB NOT NULL,
          dpop_token_expires_at TEXT NOT NULL, dpop_window_expires_at TEXT NOT NULL,
          online INTEGER NOT NULL DEFAULT 0, offline_since_at TEXT, last_seen_at TEXT,
          last_error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE agent_tokens (
          id TEXT PRIMARY KEY, label TEXT UNIQUE NOT NULL, salt TEXT NOT NULL,
          secret_hash TEXT NOT NULL, scopes_json TEXT NOT NULL,
          binding_type TEXT NOT NULL, binding_value TEXT NOT NULL,
          created_by TEXT NOT NULL, created_at TEXT NOT NULL,
          expires_at TEXT, revoked_at TEXT, revoked_by TEXT,
          last_used_at TEXT, last_used_ip TEXT
        );
      `);
      rawDb.close();
      const migrated = new HubDatabase(legacyDbPath, config.masterKey);
      try {
        const envCols = (
          migrated.db.prepare('PRAGMA table_info(environments)').all() as Array<{ name: string }>
        ).map((c) => c.name);
        const tokCols = (
          migrated.db.prepare('PRAGMA table_info(agent_tokens)').all() as Array<{ name: string }>
        ).map((c) => c.name);
        assert.ok(envCols.includes('quarantine_reason'));
        assert.ok(tokCols.includes('parent_token_id'));
      } finally {
        migrated.close();
      }
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
