import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { AuditLogger } from '../src/audit.ts';
import { DEFAULT_HUB_VERSION } from '../src/core/backup.ts';
import { HubDatabase } from '../src/db.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import { OperationRegistry } from '../src/ops/registry.ts';
import { HubServer } from '../src/server.ts';
import { HUB_VERSION } from '../src/version.ts';
import { makeMockWhoIs, makeTempDir, makeTestConfig, unixRequest } from './helpers.ts';
import { PassThrough } from 'node:stream';
import type { HubApiClient } from '../src/client.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PKG = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
  name: string;
  version: string;
};
const PKG_LOCK = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package-lock.json'), 'utf8')) as {
  version: string;
  packages?: Record<string, { version?: string }>;
};

function collectSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectSourceFiles(full));
    else if (entry.isFile() && /\.(?:ts|js|mjs)$/.test(entry.name)) out.push(full);
  }
  return out;
}

describe('version parity across package.json, HTTP health, ops registry, CLI, backup, and MCP', () => {
  it('matches HUB_VERSION, package.json, package-lock.json, and DEFAULT_HUB_VERSION', () => {
    assert.match(PKG.version, /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/);
    assert.equal(HUB_VERSION, PKG.version);
    assert.equal(DEFAULT_HUB_VERSION, PKG.version);
    assert.equal(PKG_LOCK.version, PKG.version);
    assert.equal(PKG_LOCK.packages?.['']?.version, PKG.version);
  });

  it('reports package.json version from OperationRegistry.getSchemaDocument()', () => {
    const registry = new OperationRegistry();
    const doc = registry.getSchemaDocument();
    assert.equal(doc.hubVersion, PKG.version);
  });

  it('reports package.json version from /hub/api/v1/health', async () => {
    const tmpDir = makeTempDir('t3-hub-version-health-');
    const config = makeTestConfig(tmpDir, { serveUi: false });
    const server = new HubServer({ config, whois: makeMockWhoIs({}) });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const res = await unixRequest(sock, { path: '/hub/api/v1/health' });
      assert.equal(res.status, 200);
      assert.equal(res.json?.['status'], 'ok');
      assert.equal(res.json?.['version'], PKG.version);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('reports package.json version from t3-hub CLI (--version, -V, version, --json, -q, schema) and t3-hub-backup', () => {
    const cliBin = path.join(REPO_ROOT, 'bin', 't3-hub');
    const backupBin = path.join(REPO_ROOT, 'bin', 't3-hub-backup');

    assert.equal(
      execFileSync(process.execPath, [cliBin, '--version'], { encoding: 'utf8' }).trim(),
      `t3-hub ${PKG.version}`,
    );
    assert.equal(
      execFileSync(process.execPath, [cliBin, '-V'], { encoding: 'utf8' }).trim(),
      `t3-hub ${PKG.version}`,
    );
    assert.equal(
      execFileSync(process.execPath, [cliBin, 'version'], { encoding: 'utf8' }).trim(),
      `t3-hub ${PKG.version}`,
    );
    assert.equal(
      execFileSync(process.execPath, [cliBin, '--version', '-q'], { encoding: 'utf8' }).trim(),
      PKG.version,
    );
    const jsonOut = JSON.parse(
      execFileSync(process.execPath, [cliBin, '--version', '--json'], { encoding: 'utf8' }),
    ) as { name: string; version: string };
    assert.deepEqual(jsonOut, { name: 't3-hub', version: PKG.version });

    const localSchema = JSON.parse(
      execFileSync(process.execPath, [cliBin, 'schema'], { encoding: 'utf8' }),
    ) as { hubVersion: string };
    assert.equal(localSchema.hubVersion, PKG.version);

    assert.equal(
      execFileSync(process.execPath, [backupBin, '--version'], { encoding: 'utf8' }).trim(),
      `t3-hub-backup ${PKG.version}`,
    );
    assert.equal(
      execFileSync(process.execPath, [backupBin, '-V'], { encoding: 'utf8' }).trim(),
      `t3-hub-backup ${PKG.version}`,
    );
  });

  it('reports package.json version from MCP initialize serverInfo.version', async () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const mcp = new HubMcpStdioServer({
      client: {} as HubApiClient,
      stdin,
      stdout,
      stderr,
    });

    const responseLine = new Promise<string>((resolve) => {
      let buf = '';
      stdout.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8');
        const idx = buf.indexOf('\n');
        if (idx >= 0) {
          resolve(buf.slice(0, idx));
        }
      });
    });

    const runPromise = mcp.start();
    stdin.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'version-parity-test', version: '1.0.0' },
        },
      })}\n`,
    );

    const line = await responseLine;
    stdin.end();
    await runPromise;

    const msg = JSON.parse(line) as {
      result?: { serverInfo?: { name?: string; version?: string } };
    };
    assert.equal(msg.result?.serverInfo?.name, 't3-hub');
    assert.equal(msg.result?.serverInfo?.version, PKG.version);
  });

  it('sends package.json version in AuditLogger off-box webhook User-Agent', async () => {
    const tmpDir = makeTempDir('t3-hub-version-audit-');
    const db = new HubDatabase(path.join(tmpDir, 'hub.db'), crypto.randomBytes(32));
    let capturedUa: string | undefined;
    try {
      const logger = new AuditLogger(db, {
        webhookUrl: 'https://audit.example.com/hook',
        fetchFn: async (_url, init) => {
          capturedUa = init.headers['User-Agent'];
          return { ok: true, status: 200 };
        },
      });
      logger.record({ actor: 'test', action: 'version.check', outcome: 'ok' });
      await logger.flushPending();
      assert.equal(capturedUa, `t3-hub-audit/${PKG.version}`);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('contains zero stale hardcoded 0.1.0 or t3-hub*/0.1 version literals in src/', () => {
    const files = collectSourceFiles(path.join(REPO_ROOT, 'src'));
    assert.ok(files.length >= 10);
    const staleRe = /['"]0\.1\.0['"]|t3-hub(?:-[a-z]+)?\/0\.1(?:\.0)?\b/;
    for (const file of files) {
      const rel = path.relative(REPO_ROOT, file);
      const src = fs.readFileSync(file, 'utf8');
      assert.equal(
        staleRe.test(src),
        false,
        `Found stale hardcoded version literal in ${rel}; import HUB_VERSION from src/version.ts instead`,
      );
    }
  });
});
