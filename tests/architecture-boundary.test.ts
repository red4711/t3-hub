import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HubCore } from '../src/core/hub-core.ts';
import { createHubDaemon } from '../src/daemon.ts';
import { CoreError } from '../src/ops/types.ts';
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
const SRC_ROOT = path.join(REPO_ROOT, 'src');

function collectTsFiles(targetPath: string): string[] {
  if (!fs.existsSync(targetPath)) return [];
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return targetPath.endsWith('.ts') ? [targetPath] : [];
  const out: string[] = [];
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    const full = path.join(targetPath, entry.name);
    if (entry.isDirectory()) out.push(...collectTsFiles(full));
    else if (entry.isFile() && entry.name.endsWith('.ts')) out.push(full);
  }
  return out;
}

describe('architecture-boundary: Layer 1 durable headless core vs Layer 2 UI/HTTP/CLI/MCP adapters', () => {
  it('enforces ZERO UI/HTTP-server/CLI/MCP imports and ZERO IncomingMessage/ServerResponse types in core runtime layers', () => {
    const protectedTargets = [
      path.join(SRC_ROOT, 'core'),
      path.join(SRC_ROOT, 'ops'),
      path.join(SRC_ROOT, 'mesh'),
      path.join(SRC_ROOT, 't3'),
      path.join(SRC_ROOT, 'db.ts'),
      path.join(SRC_ROOT, 'crypto.ts'),
    ];

    const files = protectedTargets.flatMap(collectTsFiles);
    assert.ok(files.length >= 9, `Expected >= 9 core runtime files, found ${files.length}`);

    const forbiddenImportRe =
      /(?:from\s+['"]|import\s*\(\s*['"])[^'"]*(?:\/ui(?:\/|['"])|ui-adapter|\/server(?:\.ts)?['"]|\/cli(?:\.ts)?['"]|\/mcp(?:\.ts)?['"])/;
    const forbiddenHttpTypesRe = /\b(?:IncomingMessage|ServerResponse)\b/;
    const forbiddenNodeHttpImportRe = /from\s+['"]node:http['"]/;

    for (const file of files) {
      const rel = path.relative(REPO_ROOT, file);
      const src = fs.readFileSync(file, 'utf8');
      assert.equal(
        forbiddenImportRe.test(src),
        false,
        `Architecture boundary violation in ${rel}: must not import ui, ui-adapter, server, cli, or mcp`,
      );
      assert.equal(
        forbiddenHttpTypesRe.test(src),
        false,
        `Architecture boundary violation in ${rel}: must not reference IncomingMessage or ServerResponse`,
      );
      assert.equal(
        forbiddenNodeHttpImportRe.test(src),
        false,
        `Architecture boundary violation in ${rel}: must not import node:http`,
      );
    }
  });

  it('enforces Layer 2 CLI, MCP, and API client NEVER import src/core, src/db, src/server, or src/ui', () => {
    const layer2Clients = [
      path.join(SRC_ROOT, 'cli.ts'),
      path.join(SRC_ROOT, 'mcp.ts'),
      path.join(SRC_ROOT, 'client.ts'),
      path.join(REPO_ROOT, 'bin', 't3-hub'),
    ];

    const forbiddenLayer1OrUiRe =
      /(?:from\s+['"]|import\s*\(\s*['"])[^'"]*(?:\/core(?:\/|['"])|\/db(?:\.ts)?['"]|\/server(?:\.ts)?['"]|\/ui(?:\/|['"])|ui-adapter|node:sqlite)/;

    for (const file of layer2Clients) {
      assert.ok(fs.existsSync(file), `Expected Layer 2 client file to exist: ${file}`);
      const rel = path.relative(REPO_ROOT, file);
      const src = fs.readFileSync(file, 'utf8');
      assert.equal(
        forbiddenLayer1OrUiRe.test(src),
        false,
        `Architecture boundary violation in ${rel}: Layer 2 CLI/MCP/client must talk ONLY via HTTP/Unix-socket API and never import core, db, server, ui, or node:sqlite`,
      );
    }
  });

  it('boots t3-hub cleanly in pure headless mode (serveUi: false): /hub -> 404, API + schema + reconciler -> 200', async () => {
    const tmpDir = makeTempDir('t3-hub-headless-');
    const config = makeTestConfig(tmpDir, {
      serveUi: false,
      allowLoopbackForTests: false,
    });
    const ownerIp = '100.64.55.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-headless-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);

      // Pure headless mode MUST return 404 on all /hub UI routes
      for (const uiPath of ['/hub', '/hub/', '/hub/assets/app.js', '/hub/assets/app.css']) {
        const res = await unixRequest(sock, {
          path: uiPath,
          headers: { 'x-forwarded-for': ownerIp },
        });
        assert.equal(res.status, 404, `Expected 404 on ${uiPath} with serveUi=false`);
      }

      // Control-plane health works publicly; schema/overview require passkey session
      const health = await unixRequest(sock, { path: '/hub/api/v1/health' });
      assert.equal(health.status, 200);
      assert.equal(health.json?.['status'], 'ok');

      const unauthOverview = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(unauthOverview.status, 401);

      // Mutating & read API + reconciler work headlessly with WebAuthn passkey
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
      const authedHeaders = {
        ...csrfHeaders,
        'x-t3-hub-csrf': String(regVerify.json?.['csrfToken'] ?? ''),
        cookie,
      };

      const schema = await unixRequest(sock, {
        path: '/hub/api/v1/schema',
        headers: { 'x-forwarded-for': ownerIp, cookie },
      });
      assert.equal(schema.status, 200);
      assert.ok(Array.isArray(schema.json?.['operations']));
      assert.ok((schema.json?.['operations'] as unknown[]).length >= 25);

      const overview = await unixRequest(sock, {
        path: '/hub/api/v1/overview',
        headers: { 'x-forwarded-for': ownerIp, cookie },
      });
      assert.equal(overview.status, 200);
      assert.equal(overview.json?.['totalHosts'], 0);

      const reconcile = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        headers: authedHeaders,
        body: {},
      });
      assert.equal(reconcile.status, 200);
      assert.equal((reconcile.json?.['result'] as Record<string, unknown>)['probedHosts'], 0);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('runs HubCore and HubDaemon durably with ZERO HTTP server and enforces typed Actor + deterministic CoreError codes', async () => {
    const tmpDir = makeTempDir('t3-hub-core-only-');
    const config = makeTestConfig(tmpDir, { serveUi: false });
    const daemon = createHubDaemon({ config });

    try {
      const core: HubCore = daemon.core;
      daemon.start();

      // Local-admin actor executes canonical registry ops directly
      const ov = await core.execute<Record<string, unknown>>('overview.get', {
        kind: 'local-admin',
        id: 'local-admin@lxc',
      });
      assert.equal(ov['totalHosts'], 0);
      assert.equal(ov['reconcilerRunning'], true);

      // Dry-run works without mutating state
      const dryRec = await core.execute<Record<string, unknown>>(
        'mesh.reconcile',
        { kind: 'local-admin', id: 'local-admin@lxc' },
        { dryRun: true },
      );
      assert.equal(dryRec['dryRun'], true);
      assert.equal(dryRec['operationId'], 'mesh.reconcile');

      // Deterministic CoreError codes: NOT_FOUND, UNAUTHORIZED, FORBIDDEN, VALIDATION
      await assert.rejects(
        () =>
          core.execute('env.get', { kind: 'local-admin', id: 'local-admin@lxc' }, { id: 'missing-id' }),
        (err: unknown) => err instanceof CoreError && err.coreCode === 'NOT_FOUND',
      );

      await assert.rejects(
        () =>
          core.execute(
            'mesh.reconcile',
            { kind: 'passkey', id: 'owner@example.com', authenticated: false },
            {},
          ),
        (err: unknown) => err instanceof CoreError && err.coreCode === 'UNAUTHORIZED',
      );

      await assert.rejects(
        () =>
          core.execute(
            'session.lockdown',
            { kind: 'agent-token', id: 'token:bot', scopes: ['read', 'env:write'] },
            {},
          ),
        (err: unknown) => err instanceof CoreError && err.coreCode === 'FORBIDDEN',
      );

      await assert.rejects(
        () =>
          core.execute(
            'env.endpoint.add',
            { kind: 'local-admin', id: 'local-admin@lxc' },
            { id: 'x', url: 'https://a.example.ts.net', purpose: 'control' },
          ),
        (err: unknown) => err instanceof CoreError && err.coreCode === 'VALIDATION',
      );
    } finally {
      await daemon.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
