import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HubServer } from '../src/server.ts';
import { makeMockWhoIs, makeTempDir, makeTestConfig } from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 't3-hub');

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
      if (v !== undefined && !k.startsWith('T3_HUB_')) {
        cleanEnv[k] = v;
      }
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

    if (opts.stdin !== undefined) {
      child.stdin.write(opts.stdin);
    }
    child.stdin.end();
  });
}

/**
 * Tiny test-only reverse proxy simulating `tailscale serve`: forwards HTTP requests
 * over a local TCP port to `hub.sock` with a fixed `X-Forwarded-For` peer IP.
 */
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
  private readonly rawStdoutLines: string[] = [];
  private nextId = 1;

  constructor(args: string[], envOverrides: Record<string, string | undefined>) {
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
      this.rawStdoutLines.push(line);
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

  public notify(method: string, params?: Record<string, unknown>): void {
    const frame = JSON.stringify({ jsonrpc: '2.0', method, ...(params ? { params } : {}) });
    this.child.stdin!.write(`${frame}\n`);
  }

  public getStdoutLines(): readonly string[] {
    return this.rawStdoutLines;
  }

  public async close(): Promise<number> {
    this.child.stdin!.end();
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.child.kill('SIGKILL');
      }, 3000);
      this.child.once('close', (code) => {
        clearTimeout(timer);
        resolve(code ?? 0);
      });
    });
  }
}

describe('Stage 10B: Real Subprocess CLI & Stdio MCP E2E (including Agent-SSRF Enforcement)', () => {
  it('runs t3-hub CLI end-to-end over admin.sock and remote Bearer token with deterministic exit codes & Agent-SSRF block', async () => {
    const tmpDir = makeTempDir('t3-hub-10b-cli-e2e-');
    const adminSockPath = path.join(tmpDir, 'admin.sock');
    const tokenOutFile = path.join(tmpDir, 'agent.token');
    const badPermsTokenFile = path.join(tmpDir, 'insecure.token');

    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSockPath,
      allowLoopbackForTests: false,
      allowedPublicHosts: ['t3.custom.dev'],
      allowedLanCidrs: ['192.168.100.0/24'],
    });

    const agentIp = '100.64.20.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-cli-agent-1',
        nodeName: 'cli-agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const dnsLookup = async (host: string) => {
      if (host === 'box.example.ts.net') return [{ address: '100.64.99.5', family: 4 }];
      if (host === 'prod-0000000000000000.t3coderelay.com') return [{ address: '104.21.44.10', family: 4 }];
      if (host === 't3.custom.dev') return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${host}`);
    };

    const server = new HubServer({ config, whois, dnsLookup });
    let proxy: { url: string; close: () => Promise<void> } | null = null;

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSockPath);
      proxy = await startFakeTailscaleServeProxy(hubSock, agentIp);

      // 1. Offline schema
      const schemaLocal = await runCliSubprocess(['schema']);
      assert.equal(schemaLocal.code, 0);
      assert.ok(Array.isArray(schemaLocal.json?.['operations']));
      assert.ok((schemaLocal.json?.['operations'] as unknown[]).length >= 30);

      // 2. Local admin.sock health & remote schema
      const health = await runCliSubprocess(['--socket', adminSockPath, 'health']);
      assert.equal(health.code, 0);
      assert.equal(health.json?.['status'], 'ok');

      const schemaRemote = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'schema',
        '--remote',
      ]);
      assert.equal(schemaRemote.code, 0);
      assert.equal(schemaRemote.json?.['schemaVersion'], '1.0.0');

      // 3. Mint scoped orchestrator token via admin.sock with --out-file (0600, omitted from stdout!)
      const mintCli = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'token',
        'create',
        '--label',
        'cli-orch',
        '--bind-stable-id',
        'n-cli-agent-1',
        '--preset',
        'orchestrator',
        '--out-file',
        tokenOutFile,
      ]);
      assert.equal(mintCli.code, 0, `token create failed: ${mintCli.stderr}`);
      assert.equal(mintCli.json?.['token'], undefined, 'Raw token must be omitted when --out-file is used');
      assert.equal(mintCli.json?.['tokenWrittenTo'], tokenOutFile);
      assert.equal(fs.statSync(tokenOutFile).mode & 0o777, 0o600);
      const mintedRawToken = fs.readFileSync(tokenOutFile, 'utf8').trim();
      assert.match(mintedRawToken, /^t3h_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}$/);

      // 4. Token list via admin.sock
      const listCli = await runCliSubprocess(['--socket', adminSockPath, 'token', 'list']);
      assert.equal(listCli.code, 0);
      const tokens = listCli.json?.['tokens'] as Array<Record<string, unknown>>;
      assert.equal(tokens.length, 1);
      assert.equal(tokens[0]?.['label'], 'cli-orch');

      // 5. Remote CLI with T3_HUB_URL + T3_HUB_TOKEN_FILE: status, env list, dry-run reconcile
      const remoteEnv = {
        T3_HUB_URL: proxy.url,
        T3_HUB_TOKEN_FILE: tokenOutFile,
      };
      const statusCli = await runCliSubprocess(['status'], { env: remoteEnv });
      assert.equal(statusCli.code, 0, `status failed: ${statusCli.stderr}`);
      assert.equal(
        (statusCli.json?.['auth'] as Record<string, unknown>)['tokenLabel'],
        'cli-orch',
      );

      const envListCli = await runCliSubprocess(['env', 'list'], { env: remoteEnv });
      assert.equal(envListCli.code, 0);
      assert.deepEqual(envListCli.json?.['environments'], []);

      const dryReconcile = await runCliSubprocess(['mesh', 'reconcile', '--dry-run'], {
        env: remoteEnv,
      });
      assert.equal(dryReconcile.code, 0);
      assert.equal(dryReconcile.json?.['dryRun'], true);
      assert.equal(dryReconcile.json?.['operationId'], 'mesh.reconcile');

      // 6. CRITICAL Agent-SSRF block via CLI subprocess for t3-relay, public-https, and lan-https!
      for (const nonTailnetUrl of [
        'https://prod-0000000000000000.t3coderelay.com',
        'https://t3.custom.dev',
        'https://192.168.100.50:7443',
      ]) {
        const blocked = await runCliSubprocess(
          ['env', 'enroll', '--url', nonTailnetUrl, '--code-stdin', '--dry-run'],
          { env: remoteEnv, stdin: 'PAIRING-SECRET-1234\n' },
        );
        assert.equal(blocked.code, 3, `Expected exit 3 for ${nonTailnetUrl}, got ${blocked.code}: ${blocked.stderr}`);
        assert.ok(blocked.stderr.includes('non_tailnet_requires_owner_auth'));
        assert.equal(blocked.stderr.includes(mintedRawToken), false, 'Bearer token leaked to stderr');
      }

      // 7. Deterministic exit codes: 2 (usage/perms/argv-secret/missing --yes), 3 (forbidden), 4 (not found)
      fs.writeFileSync(badPermsTokenFile, `${mintedRawToken}\n`, { mode: 0o644 });
      fs.chmodSync(badPermsTokenFile, 0o644);
      const insecureRes = await runCliSubprocess(['overview'], {
        env: { T3_HUB_URL: proxy.url, T3_HUB_TOKEN_FILE: badPermsTokenFile },
      });
      assert.equal(insecureRes.code, 2);
      assert.ok(insecureRes.stderr.includes('insecure_token_file_perms'));

      const argvTokenRes = await runCliSubprocess(['--token', mintedRawToken, 'overview'], {
        env: { T3_HUB_URL: proxy.url },
      });
      assert.equal(argvTokenRes.code, 2);
      assert.ok(argvTokenRes.stderr.includes('secret_on_argv_forbidden'));

      const noYesRes = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'token',
        'revoke',
        'cli-orch',
      ]);
      assert.equal(noYesRes.code, 2);
      assert.ok(noYesRes.stderr.includes('confirmation_required'));

      const forbiddenScopeRes = await runCliSubprocess(['token', 'list'], { env: remoteEnv });
      assert.equal(forbiddenScopeRes.code, 3);
      assert.ok(forbiddenScopeRes.stderr.includes('insufficient_scope'));

      const notFoundRes = await runCliSubprocess(['env', 'get', 'no-such-env'], { env: remoteEnv });
      assert.equal(notFoundRes.code, 4);

      // 8. Revoke via admin.sock --yes, verify subsequent CLI call fails with exit 3
      const revokeCli = await runCliSubprocess([
        '--socket',
        adminSockPath,
        'token',
        'revoke',
        'cli-orch',
        '--yes',
      ]);
      assert.equal(revokeCli.code, 0);
      assert.equal(revokeCli.json?.['revoked'], true);

      const afterRevoke = await runCliSubprocess(['overview'], { env: remoteEnv });
      assert.equal(afterRevoke.code, 3);
      assert.ok(afterRevoke.stderr.includes('token_revoked'));
    } finally {
      if (proxy) await proxy.close();
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('runs t3-hub mcp stdio JSON-RPC subprocess E2E with scope + --allow-destructive filtering and Agent-SSRF block', async () => {
    const tmpDir = makeTempDir('t3-hub-10b-mcp-e2e-');
    const adminSockPath = path.join(tmpDir, 'admin.sock');
    const tokenFile = path.join(tmpDir, 'mcp-agent.token');

    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSockPath,
      allowLoopbackForTests: false,
      allowedPublicHosts: ['t3.custom.dev'],
      allowedLanCidrs: ['192.168.100.0/24'],
    });

    const agentIp = '100.64.21.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-mcp-agent-1',
        nodeName: 'mcp-agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });
    const dnsLookup = async (host: string) => {
      if (host === 'prod-0000000000000000.t3coderelay.com') return [{ address: '104.21.44.10', family: 4 }];
      if (host === 't3.custom.dev') return [{ address: '203.0.114.20', family: 4 }];
      throw new Error(`ENOTFOUND ${host}`);
    };

    const server = new HubServer({ config, whois, dnsLookup });
    let proxy: { url: string; close: () => Promise<void> } | null = null;

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSockPath);
      proxy = await startFakeTailscaleServeProxy(hubSock, agentIp);

      // Mint orchestrator token into 0600 token file
      const mint = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        {
          label: 'mcp-orch',
          bindingType: 'stable_id',
          bindingValue: 'n-mcp-agent-1',
          preset: 'orchestrator',
        },
      );
      fs.writeFileSync(tokenFile, `${mint.token}\n`, { mode: 0o600 });
      fs.chmodSync(tokenFile, 0o600);

      // 1. Default MCP server (NO --allow-destructive) with orchestrator token
      const mcp = new McpSubprocessClient(['mcp'], {
        T3_HUB_URL: proxy.url,
        T3_HUB_TOKEN_FILE: tokenFile,
      });

      try {
        const initRes = await mcp.request('initialize', {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'test-client', version: '1.0.0' },
        });
        const initResult = initRes['result'] as Record<string, unknown>;
        assert.equal(initResult['protocolVersion'], '2025-03-26');
        assert.equal((initResult['serverInfo'] as Record<string, unknown>)['name'], 't3-hub');

        mcp.notify('notifications/initialized');
        const pingRes = await mcp.request('ping');
        assert.deepEqual(pingRes['result'], {});

        const listRes = await mcp.request('tools/list');
        const tools = (listRes['result'] as { tools: Array<Record<string, unknown>> }).tools;
        const toolNames = new Set(tools.map((t) => String(t['name'])));

        // Permitted non-destructive orchestrator tools MUST be exposed
        assert.ok(toolNames.has('hub_overview'));
        assert.ok(toolNames.has('env_list'));
        assert.ok(toolNames.has('env_enroll'));
        assert.ok(toolNames.has('mesh_reconcile'));
        assert.ok(toolNames.has('worker_token_mint'));

        // Missing-scope tools MUST be hidden
        assert.equal(toolNames.has('onboard_mint'), false);
        assert.equal(toolNames.has('session_lockdown'), false);
        assert.equal(toolNames.has('token_mint'), false);
        assert.equal(toolNames.has('env_lost_host'), false);
        assert.equal(toolNames.has('device_panic_revoke'), false);

        // Destructive tool (`env_delete`) MUST be hidden without `--allow-destructive`
        assert.equal(toolNames.has('env_delete'), false);

        // Verify accurate MCP annotations
        const overviewTool = tools.find((t) => t['name'] === 'hub_overview');
        assert.deepEqual(overviewTool?.['annotations'], {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        });
        const enrollTool = tools.find((t) => t['name'] === 'env_enroll');
        assert.deepEqual(enrollTool?.['annotations'], {
          readOnlyHint: false,
          destructiveHint: false,
          idempotentHint: false,
          openWorldHint: true,
        });

        // Execute real read + dryRun mutating ops via tools/call
        const ovCall = await mcp.request('tools/call', {
          name: 'hub_overview',
          arguments: {},
        });
        const ovResult = ovCall['result'] as Record<string, unknown>;
        assert.equal(ovResult['isError'], false);
        assert.equal(
          (ovResult['structuredContent'] as Record<string, unknown>)['totalHosts'],
          0,
        );

        const dryCall = await mcp.request('tools/call', {
          name: 'mesh_reconcile',
          arguments: { dryRun: true },
        });
        const dryResult = dryCall['result'] as Record<string, unknown>;
        assert.equal(dryResult['isError'], false);
        assert.equal(
          (dryResult['structuredContent'] as Record<string, unknown>)['dryRun'],
          true,
        );

        // CRITICAL Agent-SSRF block via MCP tools/call for t3-relay, public-https, and lan-https!
        for (const nonTailnetUrl of [
          'https://prod-0000000000000000.t3coderelay.com',
          'https://t3.custom.dev',
          'https://192.168.100.50:7443',
        ]) {
          const ssrfCall = await mcp.request('tools/call', {
            name: 'env_enroll',
            arguments: {
              url: nonTailnetUrl,
              pairingCode: 'PAIR-MCP-1234',
              dryRun: true,
            },
          });
          const ssrfResult = ssrfCall['result'] as Record<string, unknown>;
          assert.equal(ssrfResult['isError'], true, `Expected MCP isError for ${nonTailnetUrl}`);
          const text = ((ssrfResult['content'] as Array<{ text: string }>)[0]?.text ?? '');
          assert.ok(
            text.includes('non_tailnet_requires_owner_auth'),
            `Expected non_tailnet_requires_owner_auth for ${nonTailnetUrl}, got: ${text}`,
          );
          assert.equal(text.includes(mint.token), false, 'Bearer token must never leak in MCP error');
        }

        // Verify server stays healthy and stdout only contains valid JSON-RPC frames
        const postPing = await mcp.request('ping');
        assert.deepEqual(postPing['result'], {});
        for (const line of mcp.getStdoutLines()) {
          const parsed = JSON.parse(line) as Record<string, unknown>;
          assert.equal(parsed['jsonrpc'], '2.0');
        }
      } finally {
        const exitCode = await mcp.close();
        assert.equal(exitCode, 0);
      }

      // 2. MCP server WITH `--allow-destructive` exposes `env_delete` (has env:write) but still hides out-of-scope tools
      const mcpDestructive = new McpSubprocessClient(['mcp', '--allow-destructive'], {
        T3_HUB_URL: proxy.url,
        T3_HUB_TOKEN_FILE: tokenFile,
      });
      try {
        await mcpDestructive.request('initialize', { protocolVersion: '2025-03-26' });
        const listRes = await mcpDestructive.request('tools/list');
        const tools = (listRes['result'] as { tools: Array<Record<string, unknown>> }).tools;
        const toolNames = new Set(tools.map((t) => String(t['name'])));
        assert.ok(toolNames.has('env_delete'), 'Expected env_delete with --allow-destructive');
        const delTool = tools.find((t) => t['name'] === 'env_delete');
        assert.equal(
          (delTool?.['annotations'] as Record<string, unknown>)['destructiveHint'],
          true,
        );
        assert.equal(toolNames.has('session_lockdown'), false, 'Still missing security:lockdown scope');
        assert.equal(toolNames.has('token_revoke'), false, 'Still missing token:admin scope');
      } finally {
        await mcpDestructive.close();
      }
    } finally {
      if (proxy) await proxy.close();
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('falls back to zero-secret ~/.config/t3-hub/config.json for bare CLI & MCP and rejects raw token fields', async () => {
    const tmpDir = makeTempDir('t3-hub-stage14-config-');
    const fakeHome = path.join(tmpDir, 'home');
    const cfgDir = path.join(fakeHome, '.config', 't3-hub');
    const cfgPath = path.join(cfgDir, 'config.json');
    const tokenFile = path.join(cfgDir, 'agent.token');
    const adminSockPath = path.join(tmpDir, 'admin.sock');
    fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });

    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSockPath,
      allowLoopbackForTests: false,
    });

    const agentIp = '100.64.22.10';
    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-cfg-agent-1',
        nodeName: 'cfg-agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    let proxy: { url: string; close: () => Promise<void> } | null = null;

    try {
      const hubSock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSockPath);
      proxy = await startFakeTailscaleServeProxy(hubSock, agentIp);

      const mint = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        {
          label: 'cfg-agent',
          bindingType: 'stable_id',
          bindingValue: 'n-cfg-agent-1',
          preset: 'orchestrator',
        },
      );
      fs.writeFileSync(tokenFile, `${mint.token}\n`, { mode: 0o600 });
      fs.chmodSync(tokenFile, 0o600);

      // 1. Reject raw `token` field in ~/.config/t3-hub/config.json without leaking the secret!
      fs.writeFileSync(
        cfgPath,
        `${JSON.stringify({ url: proxy.url, token: mint.token }, null, 2)}\n`,
        { mode: 0o600 },
      );
      const rawTokenRes = await runCliSubprocess(['env', 'list'], { env: { HOME: fakeHome } });
      assert.equal(rawTokenRes.code, 2);
      assert.ok(
        rawTokenRes.stderr.includes('secret_in_config_forbidden'),
        `Expected secret_in_config_forbidden, got: ${rawTokenRes.stderr}`,
      );
      assert.equal(rawTokenRes.stderr.includes(mint.token), false, 'Raw token must NEVER appear in stderr');

      // 2. Valid zero-secret config.json (`url` + `tokenFile`) powers bare CLI & MCP
      fs.writeFileSync(
        cfgPath,
        `${JSON.stringify({ url: proxy.url, tokenFile }, null, 2)}\n`,
        { mode: 0o600 },
      );

      const healthRes = await runCliSubprocess(['health'], { env: { HOME: fakeHome } });
      assert.equal(healthRes.code, 0, `bare health failed: ${healthRes.stderr}`);
      assert.equal(healthRes.json?.['status'], 'ok');

      const envListRes = await runCliSubprocess(['env', 'list'], { env: { HOME: fakeHome } });
      assert.equal(envListRes.code, 0, `bare env list failed: ${envListRes.stderr}`);
      assert.deepEqual(envListRes.json?.['environments'], []);

      // Passing explicit --url matching config.json still falls back to config.json tokenFile
      const explicitSameUrl = await runCliSubprocess(['--url', proxy.url, 'auth', 'whoami'], {
        env: { HOME: fakeHome },
      });
      assert.equal(explicitSameUrl.code, 0, `same-url fallback failed: ${explicitSameUrl.stderr}`);
      assert.equal(explicitSameUrl.json?.['tokenLabel'], 'cfg-agent');

      // Bare `t3-hub mcp` works end-to-end using ~/.config/t3-hub/config.json
      const mcp = new McpSubprocessClient(['mcp'], { HOME: fakeHome });
      try {
        const initRes = await mcp.request('initialize', { protocolVersion: '2025-03-26' });
        assert.equal((initRes['result'] as Record<string, unknown>)['protocolVersion'], '2025-03-26');

        const listRes = await mcp.request('tools/list');
        const names = new Set(
          (listRes['result'] as { tools: Array<Record<string, unknown>> }).tools.map((t) => String(t['name'])),
        );
        assert.ok(names.has('env_list'));

        const callRes = await mcp.request('tools/call', { name: 'env_list', arguments: {} });
        const callResult = callRes['result'] as Record<string, unknown>;
        assert.equal(callResult['isError'], false);
        assert.deepEqual(
          (callResult['structuredContent'] as Record<string, unknown>)['environments'],
          [],
        );
      } finally {
        assert.equal(await mcp.close(), 0);
      }
    } finally {
      if (proxy) await proxy.close();
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
