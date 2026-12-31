#!/usr/bin/env node
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import {
  HubApiClient,
  HubClientError,
  clearCliSessionToken,
  readPairingCodeFileChecked,
  readPassphraseFileChecked,
  readStoredCliSessionToken,
  reserveSecretFileExclusive,
  saveCliSessionToken,
} from './client.ts';
import { runMcpServerFromArgs } from './mcp.ts';
import { OPERATION_CATALOG, OPERATION_DESCRIPTORS_BY_ID } from './ops/catalog.ts';
import { AGENT_SCOPES, SCOPE_PRESETS, type CatalogDocument } from './ops/types.ts';
import { redactString, sanitizeErrorMessage } from './redact.ts';
import { HUB_VERSION } from './version.ts';

function readStdinAll(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on('data', (c: Buffer) => chunks.push(c));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

function formatTable(headers: readonly string[], rows: ReadonlyArray<readonly string[]>): string {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)),
  );
  const sep = widths.map((w) => '-'.repeat(w)).join('  ');
  const fmtRow = (cells: readonly string[]) =>
    cells.map((c, i) => c.padEnd(widths[i] ?? 0)).join('  ');
  return [fmtRow(headers), sep, ...rows.map(fmtRow)].join('\n');
}

function printHelp(): void {
  process.stdout.write(`t3-hub — Agent-Native Fleet Control Plane CLI

Global Flags:
  --socket <path>             Local admin.sock path (or T3_HUB_ADMIN_SOCKET)
  --url, --hub-url <url>      Remote hub HTTPS URL (or T3_HUB_URL, ~/.config/t3-hub/config.json)
  --token-file <path>         Path to 0600 t3h_ token file (or T3_HUB_TOKEN_FILE, ~/.config/t3-hub/config.json)
  --token-stdin               Read t3h_ token from stdin
  --allow-insecure-perms      Skip 0600 permission check on token file
  --timeout-ms <ms>           HTTP timeout in ms (default: 30000)
  --json                      Force JSON output (default when stdout is not a TTY)
  --table                     Force human-readable table output
  --quiet, -q                 Print primary IDs only
  --dry-run                   Preview mutating operations with zero side effects
  --yes, -y                   Confirm destructive operations
  --version, -V               Print t3-hub version and exit

Commands:
  version                                 Print t3-hub version and exit
  health                                  Hub health check
  overview | status                       Fleet overview & caller auth status
  metrics                                 Prometheus text exposition metrics
  doctor [--env <id|label>] [--human] [--strict]
  canary run <envIdOrLabel> [--human] [--strict]
  backup create --out <file> --passphrase-file <path>
  login [--url <url>] [--no-browser] [--step-up] [--label <name>]
  logout                                  Revoke CLI session server-side & clear local token
  whoami                                  Caller identity, session expiry & granted scopes
  auth status | auth whoami | auth logout
  auth sessions [list | revoke <id> | revoke-others]
  schema [--op <id>] [--format json|mcp] [--remote]
  env list|get|enroll|update|delete|renew|reconcile|lost-host|endpoint-add|endpoint-remove
  env route list|add|approve|remove|probe|promote
  mesh status|get|reconcile|policy-set|policy-delete|edge set [--for <dur>|--expires-at <iso>]|approve-upgrade|lockdown|lost-host|unfreeze
  onboard session create|get|revoke | policy get|set | create|mint|list|revoke|revoke-batch
  device list|coverage|blast-radius [<device>]|revoke|panic-revoke|delete
  session list|protect|unprotect|protected list|revoke|lockdown
  worker list|token-list|token-create|token-revoke (or worker token list|mint|revoke)
  recipe list|create|delete
  pool list|create|scale|heartbeat|delete
  token list|create|mint|revoke
  audit tail|list [--limit <1..200>] [--before-id <n>] [--follow|-f] [--human]
  mcp [--read-only] [--allow-destructive] [--allow-local-admin]
`);
}

function asString(v: unknown): string | undefined {
  if (typeof v === 'string' && v.trim() !== '') return v.trim();
  if (Array.isArray(v)) {
    const last = v[v.length - 1];
    if (typeof last === 'string' && last.trim() !== '') return last.trim();
  }
  return undefined;
}

function asStringList(v: unknown): string[] {
  if (typeof v === 'string') return [v];
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string');
  return [];
}

function asInt(v: unknown, name: string): number | undefined {
  const s = asString(v);
  if (s === undefined) return undefined;
  const n = Number.parseInt(s, 10);
  if (!Number.isFinite(n)) {
    throw new HubClientError('invalid_argument', `--${name} must be an integer`, 2);
  }
  return n;
}

function requireYes(yes: boolean, dryRun: boolean, opDesc: string): void {
  if (dryRun || yes) return;
  throw new HubClientError(
    'confirmation_required',
    `Refusing destructive operation (${opDesc}) without --yes (or pass --dry-run to preview)`,
    2,
  );
}

function outputResult(
  data: unknown,
  opts: { json: boolean; table: boolean; quiet: boolean; quietValues?: string[]; tableLines?: string },
): void {
  if (opts.quiet) {
    if (opts.quietValues && opts.quietValues.length > 0) {
      process.stdout.write(`${opts.quietValues.join('\n')}\n`);
    }
    return;
  }
  const useJson = opts.json || (!opts.table && !process.stdout.isTTY);
  if (useJson || !opts.tableLines) {
    process.stdout.write(`${JSON.stringify(data)}\n`);
    return;
  }
  process.stdout.write(`${opts.tableLines}\n`);
}

function getLocalSchemaDocument(): CatalogDocument {
  return {
    schemaVersion: '1.0.0',
    hubVersion: HUB_VERSION,
    auth: {
      scopes: AGENT_SCOPES,
      presets: SCOPE_PRESETS,
    },
    operations: OPERATION_CATALOG,
  };
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    printHelp();
    return 0;
  }

  // Explicitly forbid passing raw secrets on CLI argv!
  for (const arg of argv) {
    if (arg === '--token' || arg.startsWith('--token=')) {
      throw new HubClientError(
        'secret_on_argv_forbidden',
        'Passing raw tokens via --token on argv is forbidden (leaks in ps). Use --token-file, --token-stdin, or T3_HUB_TOKEN_FILE.',
        2,
      );
    }
    if (arg === '--code' || arg.startsWith('--code=')) {
      throw new HubClientError(
        'secret_on_argv_forbidden',
        'Passing raw pairing codes via --code on argv is forbidden. Use --code-stdin, --code-file, or T3_HUB_PAIRING_CODE.',
        2,
      );
    }
    if (arg === '--passphrase' || arg.startsWith('--passphrase=')) {
      throw new HubClientError(
        'secret_on_argv_forbidden',
        'Passing raw backup passphrases via --passphrase on argv is forbidden (leaks in ps). Use --passphrase-file (0600/0400).',
        2,
      );
    }
  }

  const parsed = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: false,
    options: {
      // Global / transport flags
      socket: { type: 'string' },
      'hub-url': { type: 'string' },
      url: { type: 'string', multiple: true },
      'env-url': { type: 'string' },
      'endpoint-url': { type: 'string' },
      'token-file': { type: 'string' },
      'token-stdin': { type: 'boolean' },
      'allow-insecure-perms': { type: 'boolean' },
      'allow-local-admin': { type: 'boolean' },
      'allow-destructive': { type: 'boolean' },
      'read-only': { type: 'boolean' },
      'timeout-ms': { type: 'string' },
      json: { type: 'boolean' },
      table: { type: 'boolean' },
      quiet: { type: 'boolean', short: 'q' },
      'dry-run': { type: 'boolean' },
      yes: { type: 'boolean', short: 'y' },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'V' },

      // Schema flags
      op: { type: 'string' },
      format: { type: 'string' },
      remote: { type: 'boolean' },

      // Env flags
      status: { type: 'string' },
      tier: { type: 'string' },
      online: { type: 'boolean' },
      offline: { type: 'boolean' },
      label: { type: 'string' },
      lifecycle: { type: 'string' },
      'code-stdin': { type: 'boolean' },
      'code-file': { type: 'string' },
      'always-on': { type: 'boolean' },
      'no-always-on': { type: 'boolean' },
      'mesh-enabled': { type: 'boolean' },
      'no-mesh-enabled': { type: 'boolean' },
      'reap-after-minutes': { type: 'string' },
      'egress-zones': { type: 'string' },
      purpose: { type: 'string' },
      priority: { type: 'string' },
      'include-human': { type: 'boolean' },
      force: { type: 'boolean' },
      'device-id': { type: 'string' },

      // Mesh flags
      'tier-matrix-file': { type: 'string' },
      'tier-matrix-stdin': { type: 'boolean' },
      file: { type: 'string' },
      stdin: { type: 'boolean' },
      'if-match': { type: 'string' },
      summary: { type: 'string' },
      'approve-upgrades': { type: 'boolean' },
      'no-approve-upgrades': { type: 'boolean' },
      reconcile: { type: 'boolean' },
      tags: { type: 'string' },
      targets: { type: 'string' },
      clear: { type: 'boolean' },
      'include-none': { type: 'boolean' },
      'no-include-none': { type: 'boolean' },
      edge: { type: 'string', multiple: true },
      access: { type: 'string' },
      for: { type: 'string' },
      'expires-at': { type: 'string' },
      'device-fanout': { type: 'boolean' },
      'no-device-fanout': { type: 'boolean' },
      'peer-links': { type: 'boolean' },
      'no-peer-links': { type: 'boolean' },

      // Onboard / Device / Session flags
      'device-name': { type: 'string' },
      surface: { type: 'string' },
      profile: { type: 'string' },
      fanout: { type: 'string' },
      mode: { type: 'string' },
      'policy-file': { type: 'string' },
      'policy-stdin': { type: 'boolean' },
      'require-approval-for-core': { type: 'boolean' },
      'no-require-approval-for-core': { type: 'boolean' },
      env: { type: 'string', multiple: true },
      'links-stdin': { type: 'boolean' },
      'links-file': { type: 'string' },
      link: { type: 'string', multiple: true },
      class: { type: 'string' },
      reason: { type: 'string' },
      'include-peer-links': { type: 'boolean' },
      'revoke-sessions': { type: 'boolean' },

      // Worker token flags
      'inbound-core': { type: 'string' },
      'inbound-ws': { type: 'string' },
      outbound: { type: 'string' },
      'allowed-tag': { type: 'string' },
      'ttl-minutes': { type: 'string' },
      'max-uses': { type: 'string' },
      'out-file': { type: 'string' },

      // Agent token flags
      'bind-stable-id': { type: 'string' },
      'bind-tag': { type: 'string' },
      'bind-owner': { type: 'string' },
      'binding-type': { type: 'string' },
      'binding-value': { type: 'string' },
      preset: { type: 'string' },
      scopes: { type: 'string' },
      ttl: { type: 'string' },
      'include-revoked': { type: 'boolean' },
      'active-only': { type: 'boolean' },

      // Audit flags
      limit: { type: 'string' },
      'before-id': { type: 'string' },
      follow: { type: 'boolean', short: 'f' },

      // Doctor & Backup flags
      human: { type: 'boolean' },
      strict: { type: 'boolean' },
      out: { type: 'string' },
      'passphrase-file': { type: 'string' },

      // Auth / CLI login flags
      'no-browser': { type: 'boolean' },
      'step-up': { type: 'boolean' },
      'poll-timeout-ms': { type: 'string' },

      // Recipe & Worker Pool flags
      name: { type: 'string' },
      description: { type: 'string' },
      providers: { type: 'string' },
      repos: { type: 'string' },
      'ttl-seconds': { type: 'string' },
      ephemeral: { type: 'boolean' },
      persistent: { type: 'boolean' },
      recipe: { type: 'string' },
      'min-idle': { type: 'string' },
      'max-total': { type: 'string' },
      enabled: { type: 'boolean' },
      disabled: { type: 'boolean' },
      running: { type: 'string' },
      idle: { type: 'string' },
      node: { type: 'string' },
    },
  });

  const v = parsed.values;
  const pos = parsed.positionals;

  if (v['version'] === true || pos[0] === 'version') {
    if (v['json'] === true) {
      process.stdout.write(`${JSON.stringify({ name: 't3-hub', version: HUB_VERSION })}\n`);
    } else if (v['quiet'] === true) {
      process.stdout.write(`${HUB_VERSION}\n`);
    } else {
      process.stdout.write(`t3-hub ${HUB_VERSION}\n`);
    }
    return 0;
  }

  if (v['help'] === true || pos.length === 0) {
    printHelp();
    return 0;
  }

  const cmd = pos[0]!;
  const sub = pos[1];

  // P2-6: Detect `mcp` subcommand AFTER parseArgs using positionals[0] so global flags
  // before `mcp` (e.g. `t3-hub --url https://... --token-file ... mcp`) work cleanly!
  if (cmd === 'mcp') {
    const urlFlagsForMcp = asStringList(v['url']);
    const mcpUrl =
      asString(v['hub-url']) ??
      (urlFlagsForMcp.length > 0 ? urlFlagsForMcp[urlFlagsForMcp.length - 1] : undefined);
    return runMcpServerFromArgs([], {
      socketPath: asString(v['socket']),
      url: mcpUrl,
      tokenFile: asString(v['token-file']),
      allowInsecurePerms: v['allow-insecure-perms'] === true,
      allowLocalAdmin: v['allow-local-admin'] === true,
      allowDestructive: v['allow-destructive'] === true,
      readOnly: v['read-only'] === true,
      timeoutMs: asInt(v['timeout-ms'], 'timeout-ms'),
    });
  }

  const dryRun = v['dry-run'] === true;
  const yes = v['yes'] === true;
  const outOpts = {
    json: v['json'] === true,
    table: v['table'] === true,
    quiet: v['quiet'] === true,
  };

  // Disambiguate `--url` when used with `env enroll`, `env endpoint-add`, or `env route add`:
  // If two `--url` flags are provided, the first is the hub URL and the second is the target env/endpoint URL.
  // If one `--url` flag is provided AND a positional target URL was already given, `--url` is the hub URL.
  const urlFlags = asStringList(v['url']);
  const isRouteAddCmd = cmd === 'env' && sub === 'route' && pos[2] === 'add';
  const isTargetUrlCmd =
    cmd === 'env' && (sub === 'enroll' || sub === 'endpoint-add' || isRouteAddCmd);
  let hubUrlFlag = asString(v['hub-url']);
  let targetUrlFlag = asString(v['env-url']) ?? asString(v['endpoint-url']);

  if (isTargetUrlCmd) {
    if (urlFlags.length >= 2) {
      hubUrlFlag = hubUrlFlag ?? urlFlags[0];
      targetUrlFlag = targetUrlFlag ?? urlFlags[1];
    } else if (urlFlags.length === 1) {
      const hasOtherHubTarget = Boolean(
        hubUrlFlag ||
          asString(v['socket']) ||
          process.env['T3_HUB_ADMIN_SOCKET']?.trim() ||
          process.env['T3_HUB_URL']?.trim(),
      );
      const hasPositionalTargetUrl =
        (isRouteAddCmd && Boolean(pos[4])) ||
        (sub === 'endpoint-add' && Boolean(pos[3]));
      if (!hasOtherHubTarget && hasPositionalTargetUrl) {
        hubUrlFlag = urlFlags[0];
      } else {
        targetUrlFlag = targetUrlFlag ?? urlFlags[0];
      }
    }
  } else if (urlFlags.length > 0) {
    hubUrlFlag = hubUrlFlag ?? urlFlags[urlFlags.length - 1];
  }

  // `schema` runs offline from static catalog unless `--remote` is set
  if (cmd === 'schema' && v['remote'] !== true) {
    const doc = getLocalSchemaDocument();
    const opFilter = asString(v['op']);
    const fmt = asString(v['format']) ?? 'json';
    let payload: unknown = doc;
    if (opFilter) {
      const found = OPERATION_DESCRIPTORS_BY_ID.get(opFilter);
      if (!found) {
        throw new HubClientError('unknown_operation', `Unknown operation "${opFilter}"`, 4);
      }
      payload = found;
    } else if (fmt === 'mcp') {
      payload = doc.operations
        .filter((o) => o.mcp)
        .map((o) => ({
          name: o.mcp!.name,
          description: o.description,
          scope: o.scope,
          destructive: o.destructive,
          annotations: o.mcp!.annotations,
          inputSchema: o.inputSchema,
        }));
    }
    outputResult(payload, outOpts);
    return 0;
  }

  let tokenFromStdin: string | undefined;
  if (v['token-stdin'] === true) {
    tokenFromStdin = await readStdinAll();
  }

  let client: HubApiClient;
  try {
    client = HubApiClient.fromOptions({
      socketPath: asString(v['socket']),
      url: hubUrlFlag,
      tokenFile: asString(v['token-file']),
      tokenFromStdin,
      allowInsecurePerms: v['allow-insecure-perms'] === true,
      timeoutMs: asInt(v['timeout-ms'], 'timeout-ms'),
    });
  } catch (err) {
    if (
      (cmd === 'logout' || (cmd === 'auth' && sub === 'logout')) &&
      err instanceof HubClientError &&
      err.errorCode === 'no_hub_target'
    ) {
      const cleared = clearCliSessionToken();
      outputResult(
        { ok: true, serverRevoked: false, localTokenRemoved: cleared.removedToken },
        {
          ...outOpts,
          tableLines: formatTable(
            ['FIELD', 'VALUE'],
            [
              ['Server Revoked', 'false'],
              ['Local Session Cleared', String(cleared.removedToken)],
            ],
          ),
        },
      );
      return 0;
    }
    throw err;
  }

  // ---- Top-level commands ----
  if (cmd === 'health') {
    const res = await client.request<Record<string, unknown>>({
      method: 'GET',
      path: '/hub/api/v1/health',
    });
    outputResult(res, {
      ...outOpts,
      quietValues: [String(res['status'] ?? 'ok')],
      tableLines: `status=${String(res['status'])} version=${String(res['version'])} uptime=${String(res['uptimeSeconds'])}s`,
    });
    return 0;
  }

  if (cmd === 'schema') {
    const doc = await client.request<CatalogDocument>({
      method: 'GET',
      path: '/hub/api/v1/schema',
    });
    const opFilter = asString(v['op']);
    const payload = opFilter
      ? doc.operations.find((o) => o.id === opFilter)
      : doc;
    if (opFilter && !payload) {
      throw new HubClientError('unknown_operation', `Unknown operation "${opFilter}"`, 4);
    }
    outputResult(payload, outOpts);
    return 0;
  }

  if (cmd === 'metrics') {
    const res = await client.requestText({
      method: 'GET',
      path: '/hub/api/v1/metrics',
      accept: 'text/plain; version=0.0.4; charset=utf-8',
    });
    process.stdout.write(res.text.endsWith('\n') ? res.text : `${res.text}\n`);
    return 0;
  }

  if (cmd === 'doctor') {
    const envId = asStringList(v['env'])[0] ?? sub;
    const res = await client.request<{
      generatedAt: string;
      overallStatus: 'pass' | 'warn' | 'fail';
      summary: { pass: number; warn: number; fail: number };
      checks: Array<{
        id: string;
        category: string;
        status: 'pass' | 'warn' | 'fail';
        target?: string;
        summary: string;
        detail: string;
        remediation?: string;
      }>;
    }>({
      method: 'GET',
      path: '/hub/api/v1/doctor',
      query: envId ? { envId } : undefined,
    });

    const wantHuman = v['human'] === true || v['table'] === true;
    const wantStrict = v['strict'] === true;

    if (outOpts.quiet) {
      process.stdout.write(`${res.overallStatus}\n`);
    } else if (wantHuman && !outOpts.json) {
      const lines: string[] = [];
      const badge = res.overallStatus.toUpperCase();
      lines.push(
        `t3-hub doctor [${badge}] — pass: ${res.summary.pass}, warn: ${res.summary.warn}, fail: ${res.summary.fail} (${res.generatedAt})`,
      );
      const grouped = new Map<string, typeof res.checks>();
      for (const chk of res.checks) {
        const list = grouped.get(chk.category) ?? [];
        list.push(chk);
        grouped.set(chk.category, list);
      }
      for (const [category, items] of grouped) {
        lines.push('');
        lines.push(`[${category.toUpperCase()}]`);
        for (const item of items) {
          const tag = item.status.toUpperCase().padEnd(4);
          const targetPart = item.target ? ` (${item.target})` : '';
          lines.push(`  ${tag} ${item.id}${targetPart}: ${item.summary}`);
          if (item.detail) {
            lines.push(`       detail: ${item.detail}`);
          }
          if (item.remediation) {
            lines.push(`       fix:    ${item.remediation}`);
          }
        }
      }
      process.stdout.write(`${lines.join('\n')}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(res)}\n`);
    }

    if (wantStrict && res.overallStatus === 'fail') {
      return 2;
    }
    return 0;
  }

  if (cmd === 'canary') {
    if (sub !== 'run') {
      throw new HubClientError(
        'unknown_subcommand',
        'Usage: t3-hub canary run <envIdOrLabel> [--human] [--strict]',
        2,
      );
    }
    const envTarget = pos[2] ?? asStringList(v['env'])[0];
    if (!envTarget) {
      throw new HubClientError(
        'missing_argument',
        'Usage: t3-hub canary run <envIdOrLabel> [--human] [--strict]',
        2,
      );
    }
    const res = await client.request<{
      envId: string;
      label: string;
      serverVersion: string | null;
      protocolVersion: number | null;
      overallStatus: 'pass' | 'warn' | 'fail';
      durationMs: number;
      checkedAt: string;
      checks: Array<{
        id: string;
        status: 'pass' | 'warn' | 'fail';
        durationMs: number;
        summary: string;
        detail: string;
        remediation?: string;
      }>;
    }>({
      method: 'POST',
      path: '/hub/api/v1/canary/run',
      body: { envId: envTarget },
    });

    const wantHuman = v['human'] === true || v['table'] === true;
    const wantStrict = v['strict'] === true;

    if (outOpts.quiet) {
      process.stdout.write(`${res.overallStatus}\n`);
    } else if (wantHuman && !outOpts.json) {
      const lines: string[] = [];
      const badge = res.overallStatus.toUpperCase();
      lines.push(
        `t3-hub canary [${badge}] — ${res.label} (v${res.serverVersion ?? '?'} · proto ${res.protocolVersion ?? '?'}) in ${res.durationMs}ms (${res.checkedAt})`,
      );
      for (const chk of res.checks) {
        const tag = chk.status.toUpperCase().padEnd(4);
        lines.push(`  ${tag} ${chk.id} (${chk.durationMs}ms): ${chk.summary}`);
        if (chk.detail) {
          lines.push(`       detail: ${chk.detail}`);
        }
        if (chk.remediation) {
          lines.push(`       fix:    ${chk.remediation}`);
        }
      }
      process.stdout.write(`${lines.join('\n')}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(res)}\n`);
    }

    if (wantStrict && res.overallStatus === 'fail') {
      return 2;
    }
    return 0;
  }

  if (cmd === 'backup') {
    if (sub !== 'create') {
      throw new HubClientError(
        'unknown_subcommand',
        'Usage: t3-hub backup create --out <file> --passphrase-file <0600-path> (for offline verify/restore, use `t3-hub-backup`)',
        2,
      );
    }
    const outFile = asString(v['out']) ?? asString(v['out-file']);
    const passphraseFile = asString(v['passphrase-file']);
    if (!outFile || !passphraseFile) {
      throw new HubClientError(
        'missing_argument',
        'Usage: t3-hub backup create --out <file> --passphrase-file <0600-path>',
        2,
      );
    }
    const passphrase = readPassphraseFileChecked(passphraseFile, {
      allowInsecurePerms: v['allow-insecure-perms'] === true,
    });
    // Reserve --out exclusively (O_CREAT|O_EXCL, 0600) BEFORE calling POST /backup/create
    const reservedOut = reserveSecretFileExclusive(outFile);
    let res: Record<string, unknown>;
    try {
      res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/backup/create',
        body: { passphrase },
      });
    } catch (err) {
      reservedOut.abortAndCleanup();
      throw err;
    }
    if (typeof res['envelopeJson'] !== 'string' || !res['envelopeJson']) {
      reservedOut.abortAndCleanup();
      throw new HubClientError(
        'invalid_backup_response',
        'Hub returned an empty backup envelope',
        5,
      );
    }
    try {
      reservedOut.writeAndClose(res['envelopeJson']);
    } catch (err) {
      reservedOut.abortAndCleanup();
      throw err;
    }
    const sanitized = {
      filename: res['filename'],
      outPath: outFile,
      header: res['header'],
    };
    outputResult(sanitized, {
      ...outOpts,
      quietValues: [outFile],
      tableLines: formatTable(
        ['FIELD', 'VALUE'],
        [
          ['Output File', outFile],
          ['Filename', String(res['filename'] ?? '')],
          [
            'DB SHA-256',
            String((res['header'] as Record<string, unknown> | undefined)?.['dbSha256'] ?? ''),
          ],
        ],
      ),
    });
    return 0;
  }

  if (cmd === 'overview') {
    const res = await client.request<Record<string, unknown>>({
      method: 'GET',
      path: '/hub/api/v1/overview',
    });
    outputResult(res, {
      ...outOpts,
      tableLines: formatTable(
        ['METRIC', 'VALUE'],
        [
          ['Hosts (online/total)', `${String(res['onlineHosts'])}/${String(res['totalHosts'])}`],
          ['Active / Quarantined', `${String(res['activeHosts'])}/${String(res['quarantinedHosts'])}`],
          ['Mesh Converged', `${String(res['meshEdgesConverged'])}/${String(res['meshEdgesTotal'])}`],
          ['Pending Actions', String(res['pendingActions'])],
          ['Drift Status', String(res['driftStatus'])],
        ],
      ),
    });
    return 0;
  }

  if (cmd === 'status') {
    const [overview, auth] = await Promise.all([
      client.request<Record<string, unknown>>({ method: 'GET', path: '/hub/api/v1/overview' }),
      client.request<Record<string, unknown>>({ method: 'GET', path: '/hub/api/v1/auth/whoami' }),
    ]);
    const combined = { auth, overview };
    outputResult(combined, {
      ...outOpts,
      tableLines: formatTable(
        ['FIELD', 'VALUE'],
        [
          ['Actor', `${String(auth['actor'])} (${String(auth['authKind'])})`],
          ['Scopes', Array.isArray(auth['scopes']) ? (auth['scopes'] as string[]).join(', ') : ''],
          ['Hosts', `${String(overview['onlineHosts'])}/${String(overview['totalHosts'])} online (${String(overview['activeHosts'])} active)`],
          ['Mesh', `${String(overview['meshEdgesConverged'])}/${String(overview['meshEdgesTotal'])} converged`],
          ['Drift', String(overview['driftStatus'])],
        ],
      ),
    });
    return 0;
  }

  if (cmd === 'login' || (cmd === 'auth' && sub === 'login')) {
    if (client.transport.kind !== 'http') {
      throw new HubClientError(
        'login_requires_remote_url',
        'Passkey CLI login applies to remote HTTPS hubs (--url https://t3-hub.<tailnet> or ~/.config/t3-hub/config.json). Local admin.sock already authenticates as local-admin.',
        2,
      );
    }
    const verifier = crypto.randomBytes(32).toString('base64url');
    const verifierHash = crypto.createHash('sha256').update(verifier, 'utf8').digest('hex');
    const clientLabel = asString(v['label']) ?? os.hostname();
    const stepUp = v['step-up'] === true;

    const started = await client.request<{
      requestId: string;
      userCode: string;
      verificationUrl: string;
      expiresAt: string;
      pollIntervalMs?: number;
    }>({
      method: 'POST',
      path: '/hub/api/v1/auth/cli/start',
      omitAuth: true,
      headers: { 'X-T3-Hub-CLI': '1' },
      body: { verifierHash, label: clientLabel, stepUp },
    });

    process.stderr.write(
      `Open this URL in your browser to approve CLI login with your passkey:\n` +
        `  ${started.verificationUrl}\n` +
        `Confirmation code: ${started.userCode}\n` +
        `Expires at: ${started.expiresAt}\n`,
    );

    const noBrowser = v['no-browser'] === true || process.env['T3_HUB_NO_BROWSER'] === '1';
    if (!noBrowser) {
      tryOpenBrowser(started.verificationUrl);
    }

    const pollIntervalMs = Math.max(250, Math.min(Number(started.pollIntervalMs ?? 2000), 5000));
    const maxWaitMs = Math.max(
      5000,
      Math.min(asInt(v['poll-timeout-ms'], 'poll-timeout-ms') ?? 300_000, 600_000),
    );
    const deadlineMs = Math.min(Date.now() + maxWaitMs, Date.parse(started.expiresAt) || Date.now() + maxWaitMs);

    while (Date.now() < deadlineMs) {
      const poll = await client.request<{
        status: string;
        token?: string;
        sessionId?: string;
        idleExpiresAt?: string;
        absoluteExpiresAt?: string;
        elevatedUntil?: string | null;
      }>({
        method: 'POST',
        path: '/hub/api/v1/auth/cli/poll',
        omitAuth: true,
        headers: { 'X-T3-Hub-CLI': '1' },
        body: { requestId: started.requestId, verifier },
      });

      if (poll.status === 'approved' && poll.token && poll.sessionId) {
        // P2-6: Capture any existing CLI session token for the same hub URL BEFORE overwriting
        // so we can best-effort revoke it server-side and avoid leaving orphan CLI sessions.
        let previousToken: string | undefined;
        try {
          previousToken = readStoredCliSessionToken(
            client.transport.baseUrl,
            process.env,
            v['allow-insecure-perms'] === true,
          );
        } catch {
          previousToken = undefined;
        }
        const saved = saveCliSessionToken(poll.token, {
          url: client.transport.baseUrl,
          sessionId: poll.sessionId,
          idleExpiresAt: poll.idleExpiresAt ?? '',
          absoluteExpiresAt: poll.absoluteExpiresAt ?? '',
          elevatedUntil: poll.elevatedUntil ?? null,
          loggedInAt: new Date().toISOString(),
        });
        let previousSessionRevoked = false;
        if (
          previousToken &&
          previousToken.startsWith('t3s_') &&
          previousToken !== poll.token
        ) {
          try {
            const oldClient = new HubApiClient(
              {
                kind: 'http',
                baseUrl: client.transport.baseUrl,
                bearerToken: previousToken,
              },
              client.timeoutMs,
            );
            const revRes = await oldClient.request<{ ok?: boolean; revoked?: boolean }>({
              method: 'POST',
              path: '/hub/api/v1/auth/logout',
              body: {},
            });
            previousSessionRevoked = revRes.revoked === true || revRes.ok === true;
          } catch {
            // Best-effort: prior session may already be expired or revoked
            previousSessionRevoked = false;
          }
        }
        const summary = {
          authenticated: true,
          url: client.transport.baseUrl,
          sessionId: poll.sessionId,
          idleExpiresAt: poll.idleExpiresAt ?? null,
          absoluteExpiresAt: poll.absoluteExpiresAt ?? null,
          elevatedUntil: poll.elevatedUntil ?? null,
          previousSessionRevoked,
          tokenPath: saved.tokenPath,
        };
        outputResult(summary, {
          ...outOpts,
          quietValues: [poll.sessionId],
          tableLines: formatTable(
            ['FIELD', 'VALUE'],
            [
              ['Status', 'Authenticated (passkey CLI session)'],
              ['Hub URL', client.transport.baseUrl],
              ['Session ID', poll.sessionId],
              ['Idle Expires', String(poll.idleExpiresAt ?? '—')],
              ['Absolute Expires', String(poll.absoluteExpiresAt ?? '—')],
              ['Step-Up Until', String(poll.elevatedUntil ?? '—')],
              ['Token File', `${saved.tokenPath} (0600)`],
            ],
          ),
        });
        return 0;
      }

      if (poll.status === 'denied') {
        throw new HubClientError('cli_login_denied', 'CLI login request was denied in browser', 3);
      }
      if (poll.status === 'expired') {
        throw new HubClientError('cli_login_expired', 'CLI login request expired before approval', 3);
      }

      await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
    }

    throw new HubClientError('cli_login_timeout', 'Timed out waiting for passkey approval in browser', 3);
  }

  if (cmd === 'logout' || (cmd === 'auth' && sub === 'logout')) {
    let serverRevoked = false;
    if (client.transport.kind === 'http' && client.transport.bearerToken?.startsWith('t3s_')) {
      try {
        const res = await client.request<{ ok?: boolean; revoked?: boolean }>({
          method: 'POST',
          path: '/hub/api/v1/auth/logout',
          body: {},
        });
        serverRevoked = res.revoked === true || res.ok === true;
      } catch {
        // Always clean up local session token even if server session was already expired/revoked
        serverRevoked = false;
      }
    }
    const cleared = clearCliSessionToken();
    const out = {
      ok: true,
      serverRevoked,
      localTokenRemoved: cleared.removedToken,
    };
    outputResult(out, {
      ...outOpts,
      tableLines: formatTable(
        ['FIELD', 'VALUE'],
        [
          ['Server Revoked', String(serverRevoked)],
          ['Local Session Cleared', String(cleared.removedToken)],
        ],
      ),
    });
    return 0;
  }

  if (cmd === 'whoami' || (cmd === 'auth' && (sub === 'status' || sub === 'whoami' || !sub))) {
    const res = await client.request<Record<string, unknown>>({
      method: 'GET',
      path: '/hub/api/v1/auth/whoami',
    });
    const rows: Array<[string, string]> = [
      ['Authenticated', String(res['authenticated'])],
      ['Auth Kind', String(res['authKind'])],
      ['Actor', String(res['actor'] ?? '—')],
      ['Scopes', Array.isArray(res['scopes']) ? (res['scopes'] as string[]).join(', ') : ''],
    ];
    if (res['sessionKind']) rows.push(['Session Kind', String(res['sessionKind'])]);
    if (res['sessionId']) rows.push(['Session ID', String(res['sessionId'])]);
    if (res['sessionExpiresAt']) rows.push(['Idle Expires', String(res['sessionExpiresAt'])]);
    if (res['sessionAbsoluteExpiresAt']) {
      rows.push(['Absolute Expires', String(res['sessionAbsoluteExpiresAt'])]);
    }
    if (res['isElevated'] !== undefined && res['isElevated'] !== null) {
      rows.push([
        'Step-Up Elevated',
        res['isElevated'] === true ? `yes (until ${String(res['elevatedUntil'] ?? '—')})` : 'no',
      ]);
    }
    outputResult(res, {
      ...outOpts,
      quietValues: [String(res['actor'] ?? '')],
      tableLines: formatTable(['FIELD', 'VALUE'], rows),
    });
    return 0;
  }

  if (cmd === 'auth') {
    if (sub === 'sessions') {
      const action = pos[2] ?? 'list';
      if (action === 'list') {
        const res = await client.request<{ sessions?: Array<Record<string, unknown>> }>({
          method: 'GET',
          path: '/hub/api/v1/auth/sessions',
        });
        const sessions = res.sessions ?? [];
        outputResult(res, {
          ...outOpts,
          quietValues: sessions.map((s) => String(s['id'])),
          tableLines: formatTable(
            ['ID', 'KIND', 'NODE', 'ELEVATED', 'CURRENT', 'IDLE EXPIRES'],
            sessions.map((s) => [
              String(s['id']),
              String(s['sessionKind'] ?? 'browser'),
              String(s['nodeName'] ?? '—'),
              s['isElevated'] === true ? 'yes' : 'no',
              s['isCurrent'] === true ? '*' : '',
              String(s['idleExpiresAt'] ?? '—'),
            ]),
          ),
        });
        return 0;
      }
      if (action === 'revoke') {
        const id = pos[3];
        if (!id) {
          throw new HubClientError('missing_argument', 'Usage: t3-hub auth sessions revoke <sessionId>', 2);
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'DELETE',
          path: `/hub/api/v1/auth/sessions/${encodeURIComponent(id)}`,
          body: {},
        });
        outputResult(res, {
          ...outOpts,
          quietValues: [id],
          tableLines: `Revoked session ${id}`,
        });
        return 0;
      }
      if (action === 'revoke-others') {
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: '/hub/api/v1/auth/sessions/revoke-others',
          body: {},
        });
        outputResult(res, {
          ...outOpts,
          tableLines: `Revoked ${String(res['revokedCount'] ?? 0)} other session(s)`,
        });
        return 0;
      }
      throw new HubClientError('unknown_subcommand', `Unknown auth sessions subcommand "${action}"`, 2);
    }
    throw new HubClientError('unknown_subcommand', `Unknown auth subcommand "${sub}"`, 2);
  }

  // ---- Environment commands ----
  if (cmd === 'env') {
    if (sub === 'list') {
      const res = await client.request<{ environments: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/environments',
      });
      let envs = res.environments ?? [];
      const statusFilter = asString(v['status']);
      const tierFilter = asString(v['tier']);
      if (statusFilter) envs = envs.filter((e) => e['status'] === statusFilter);
      if (tierFilter) envs = envs.filter((e) => e['trustTier'] === tierFilter);
      if (v['online'] === true) envs = envs.filter((e) => e['online'] === true);
      if (v['offline'] === true) envs = envs.filter((e) => e['online'] === false);

      outputResult(
        { environments: envs },
        {
          ...outOpts,
          quietValues: envs.map((e) => String(e['id'])),
          tableLines: formatTable(
            ['LABEL', 'TRANSPORT', 'TIER', 'STATUS', 'ONLINE', 'URL'],
            envs.map((e) => [
              String(e['label']),
              String(e['transportClass']),
              String(e['trustTier']),
              String(e['status']),
              e['online'] ? 'yes' : 'no',
              String(e['primaryUrl']),
            ]),
          ),
        },
      );
      return 0;
    }

    if (sub === 'get') {
      const id = pos[2];
      if (!id) throw new HubClientError('missing_argument', 'Usage: t3-hub env get <id-or-label>', 2);
      const res = await client.request<Record<string, unknown>>({
        method: 'GET',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}`,
      });
      outputResult(res, {
        ...outOpts,
        quietValues: [String((res['environment'] as Record<string, unknown> | undefined)?.['id'] ?? '')],
      });
      return 0;
    }

    if (sub === 'enroll') {
      const targetUrl = targetUrlFlag;
      if (!targetUrl) {
        throw new HubClientError(
          'missing_argument',
          'env enroll requires --url <https://...> (or --env-url <https://...>)',
          2,
        );
      }
      let pairingCode: string | undefined;
      if (v['code-stdin'] === true) {
        pairingCode = (await readStdinAll()).trim();
      } else if (asString(v['code-file'])) {
        // P1-5: Enforce strict 0600, owner===uid, <=256B, and pairing-code charset validation
        pairingCode = readPairingCodeFileChecked(asString(v['code-file'])!);
      } else if (process.env['T3_HUB_PAIRING_CODE']?.trim()) {
        pairingCode = process.env['T3_HUB_PAIRING_CODE'].trim();
      }
      if (!pairingCode && !dryRun) {
        throw new HubClientError(
          'missing_pairing_code',
          'env enroll requires --code-stdin, --code-file <path>, or T3_HUB_PAIRING_CODE',
          2,
        );
      }
      const body: Record<string, unknown> = {
        url: targetUrl,
        ...(pairingCode ? { pairingCode } : {}),
        ...(asString(v['label']) ? { label: asString(v['label']) } : {}),
        ...(asString(v['lifecycle']) ? { lifecycle: asString(v['lifecycle']) } : {}),
        ...(v['always-on'] === true ? { alwaysOn: true } : {}),
        ...(v['no-always-on'] === true ? { alwaysOn: false } : {}),
        ...(asString(v['egress-zones'])
          ? { egressZones: asString(v['egress-zones'])!.split(',').map((s) => s.trim()).filter(Boolean) }
          : {}),
        ...(dryRun ? { dryRun: true } : {}),
      };
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/environments',
        body,
      });
      outputResult(res, {
        ...outOpts,
        quietValues: [String((res['environment'] as Record<string, unknown> | undefined)?.['id'] ?? '')],
      });
      return 0;
    }

    if (sub === 'update') {
      const id = pos[2];
      if (!id) throw new HubClientError('missing_argument', 'Usage: t3-hub env update <id-or-label> [flags]', 2);
      const body: Record<string, unknown> = {};
      if (asString(v['label'])) body['label'] = asString(v['label']);
      if (asString(v['tier'])) body['trustTier'] = asString(v['tier']);
      if (asString(v['status'])) body['status'] = asString(v['status']);
      if (v['mesh-enabled'] === true) body['meshEnabled'] = true;
      if (v['no-mesh-enabled'] === true) body['meshEnabled'] = false;
      if (v['always-on'] === true) body['alwaysOn'] = true;
      if (v['no-always-on'] === true) body['alwaysOn'] = false;
      const reapRaw = asString(v['reap-after-minutes']);
      if (reapRaw !== undefined) {
        body['reapAfterMinutes'] = reapRaw === 'null' ? null : asInt(reapRaw, 'reap-after-minutes');
      }
      if (asString(v['egress-zones'])) {
        body['egressZones'] = asString(v['egress-zones'])!.split(',').map((s) => s.trim()).filter(Boolean);
      }
      if (dryRun) body['dryRun'] = true;

      const res = await client.request<Record<string, unknown>>({
        method: 'PATCH',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}`,
        body,
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'delete') {
      const id = pos[2];
      if (!id) throw new HubClientError('missing_argument', 'Usage: t3-hub env delete <id-or-label> --yes', 2);
      requireYes(yes, dryRun, `env delete ${id}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'renew') {
      const id = pos[2];
      if (!id) throw new HubClientError('missing_argument', 'Usage: t3-hub env renew <id-or-label>', 2);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}/renew`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'reconcile') {
      const id = pos[2];
      if (!id) throw new HubClientError('missing_argument', 'Usage: t3-hub env reconcile <id-or-label>', 2);
      const force = v['force'] === true;
      if (force) requireYes(yes, dryRun, `env reconcile ${id} --force`);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}/reconcile`,
        body: { ...(force ? { forceRelink: true } : {}), ...(dryRun ? { dryRun: true } : {}) },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'lost-host') {
      const id = pos[2];
      if (!id) throw new HubClientError('missing_argument', 'Usage: t3-hub env lost-host <id-or-label> --yes', 2);
      requireYes(yes, dryRun, `env lost-host ${id}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}/lost-host`,
        body: {
          ...(asString(v['device-id']) ? { deviceId: asString(v['device-id']) } : {}),
          ...(dryRun ? { dryRun: true } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'endpoint-add') {
      const id = pos[2];
      const epUrl = targetUrlFlag ?? pos[3];
      const purpose = asString(v['purpose']) ?? pos[4];
      if (!id || !epUrl || !purpose) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub env endpoint-add <id-or-label> --endpoint-url <https://...> --purpose <all|mesh|human> [--label <text>] [--priority <n>]',
          2,
        );
      }
      const priority = asInt(v['priority'], 'priority');
      const label = asString(v['label']);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints`,
        body: {
          url: epUrl,
          purpose,
          ...(label ? { label } : {}),
          ...(priority !== undefined ? { priority } : {}),
          ...(dryRun ? { dryRun: true } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'endpoint-remove') {
      const id = pos[2];
      const endpointId = pos[3];
      if (!id || !endpointId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub env endpoint-remove <id-or-label> <endpoint-id>',
          2,
        );
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints/${encodeURIComponent(endpointId)}`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'route') {
      const routeSub = pos[2];

      if (routeSub === 'list') {
        const id = pos[3];
        if (!id) {
          throw new HubClientError('missing_argument', 'Usage: t3-hub env route list <id-or-label>', 2);
        }
        const res = await client.request<{ environment: Record<string, unknown> }>({
          method: 'GET',
          path: `/hub/api/v1/environments/${encodeURIComponent(id)}`,
        });
        const envObj = res.environment ?? {};
        const routes = Array.isArray(envObj['endpoints'])
          ? (envObj['endpoints'] as Array<Record<string, unknown>>)
          : [];
        const payload = {
          envId: envObj['id'],
          label: envObj['label'],
          primaryUrl: envObj['primaryUrl'],
          alternateUrls: envObj['alternateUrls'] ?? [],
          routes,
        };
        outputResult(payload, {
          ...outOpts,
          quietValues: routes.map((r) => String(r['id'])),
          tableLines: formatTable(
            ['ID', 'LABEL', 'PURPOSE', 'TRANSPORT', 'PRIORITY', 'PROBE', 'URL'],
            routes.map((r) => {
              const probeStatus = r['lastProbeStatus'];
              const probeMs = r['lastProbeLatencyMs'];
              const probeErr = r['lastProbeError'];
              const probeCell =
                probeStatus === 'ok'
                  ? `ok (${String(probeMs ?? 0)}ms)`
                  : probeStatus === 'error'
                    ? `err (${String(probeErr ?? 'error')})`
                    : '—';
              return [
                String(r['id']),
                String(r['label'] ?? '—'),
                String(r['purpose']),
                String(r['transportClass']),
                String(r['priority']),
                probeCell,
                String(r['url']),
              ];
            }),
          ),
        });
        return 0;
      }

      if (routeSub === 'add') {
        const id = pos[3];
        const routeUrl = targetUrlFlag ?? pos[4];
        const purpose = asString(v['purpose']) ?? pos[5] ?? 'all';
        if (!id || !routeUrl) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub env route add <id-or-label> <https://...> [--label <text>] [--purpose <all|mesh|human>] [--priority <n>] [--dry-run]',
            2,
          );
        }
        const priority = asInt(v['priority'], 'priority');
        const label = asString(v['label']);
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints`,
          body: {
            url: routeUrl,
            purpose,
            ...(label ? { label } : {}),
            ...(priority !== undefined ? { priority } : {}),
            ...(dryRun ? { dryRun: true } : {}),
          },
        });
        outputResult(res, {
          ...outOpts,
          quietValues: [
            String(
              (res['endpoint'] as Record<string, unknown> | undefined)?.['id'] ??
                res['target'] ??
                '',
            ),
          ],
        });
        return 0;
      }

      if (routeSub === 'remove') {
        const id = pos[3];
        const endpointId = pos[4];
        if (!id || !endpointId) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub env route remove <id-or-label> <endpoint-id> [--dry-run]',
            2,
          );
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'DELETE',
          path: `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints/${encodeURIComponent(endpointId)}`,
          body: dryRun ? { dryRun: true } : {},
        });
        outputResult(res, outOpts);
        return 0;
      }

      if (routeSub === 'probe') {
        const id = pos[3];
        const endpointId = pos[4];
        if (!id) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub env route probe <id-or-label> [<endpoint-id>] [--include-human]',
            2,
          );
        }
        const includeHuman = v['include-human'] === true;
        const reqPath = endpointId
          ? `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints/${encodeURIComponent(endpointId)}/probe`
          : `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints/probe`;
        const res = await client.request<{
          results?: Array<Record<string, unknown>>;
          skipped?: Array<Record<string, unknown>>;
        }>({
          method: 'POST',
          path: reqPath,
          body: includeHuman ? { includeHuman: true } : {},
        });
        const results = res.results ?? [];
        outputResult(res, {
          ...outOpts,
          quietValues: results.map((r) => `${String(r['endpointId'])}:${String(r['status'])}`),
          tableLines: formatTable(
            ['ID', 'LABEL', 'PURPOSE', 'STATUS', 'LATENCY', 'ERROR', 'URL'],
            results.map((r) => [
              String(r['endpointId']),
              String(r['label'] ?? '—'),
              String(r['purpose']),
              String(r['status']),
              `${String(r['latencyMs'] ?? 0)}ms`,
              String(r['error'] ?? '—'),
              String(r['url']),
            ]),
          ),
        });
        return 0;
      }

      if (routeSub === 'approve') {
        const id = pos[3];
        const endpointId = pos[4];
        if (!id || !endpointId) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub env route approve <id-or-label> <endpoint-id> [--dry-run]',
            2,
          );
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints/${encodeURIComponent(endpointId)}/approve`,
          body: dryRun ? { dryRun: true } : {},
        });
        outputResult(res, {
          ...outOpts,
          quietValues: [
            String(
              (res['endpoint'] as Record<string, unknown> | undefined)?.['id'] ??
                res['target'] ??
                '',
            ),
          ],
        });
        return 0;
      }

      if (routeSub === 'promote') {
        const id = pos[3];
        const endpointId = pos[4];
        if (!id || !endpointId) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub env route promote <id-or-label> <endpoint-id> [--dry-run]',
            2,
          );
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: `/hub/api/v1/environments/${encodeURIComponent(id)}/endpoints/${encodeURIComponent(endpointId)}/promote`,
          body: dryRun ? { dryRun: true } : {},
        });
        outputResult(res, {
          ...outOpts,
          quietValues: [
            String(
              (res['endpoint'] as Record<string, unknown> | undefined)?.['id'] ??
                res['target'] ??
                '',
            ),
          ],
        });
        return 0;
      }

      throw new HubClientError(
        'unknown_subcommand',
        `Unknown env route subcommand "${routeSub ?? ''}" (expected: list, add, approve, remove, probe, promote)`,
        2,
      );
    }

    if (sub === 'tags' && pos[2] === 'set') {
      const envId = pos[3];
      if (!envId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub env tags set <env-id-or-label> <tag:a> [tag:b...] | --tags tag:a,tag:b | --clear [--dry-run]',
          2,
        );
      }
      let tags: string[] = [];
      if (v['clear'] !== true) {
        const fromFlag = asString(v['tags']);
        if (fromFlag) {
          tags = fromFlag
            .split(',')
            .map((t) => t.trim())
            .filter(Boolean);
        } else {
          tags = pos.slice(4).filter(Boolean);
        }
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'PUT',
        path: `/hub/api/v1/environments/${encodeURIComponent(envId)}/tags`,
        body: { tags, ...(dryRun ? { dryRun: true } : {}) },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'policy' && pos[2] === 'set') {
      const envId = pos[3];
      if (!envId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub env policy set <env-id-or-label> [--preset <p>] [--file <json>] [--clear] [--approve-upgrades] [--dry-run]',
          2,
        );
      }
      const body: Record<string, unknown> = {};
      const filePath = asString(v['file']) ?? asString(v['policy-file']);
      if (filePath || v['stdin'] === true || v['policy-stdin'] === true) {
        const raw = filePath ? fs.readFileSync(filePath, 'utf8') : await readStdinAll();
        try {
          Object.assign(body, JSON.parse(raw) as Record<string, unknown>);
        } catch {
          throw new HubClientError('invalid_json', 'Environment policy payload must be valid JSON', 2);
        }
      }
      if (asString(v['preset'])) body['preset'] = asString(v['preset']);
      if (v['clear'] === true) body['clear'] = true;
      if (asString(v['if-match'])) body['expectedEtag'] = asString(v['if-match']);
      if (v['approve-upgrades'] === true) body['approveUpgrades'] = true;
      if (dryRun) body['dryRun'] = true;

      const res = await client.request<Record<string, unknown>>({
        method: 'PUT',
        path: `/hub/api/v1/environments/${encodeURIComponent(envId)}/policy`,
        body,
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown env subcommand "${sub ?? ''}"`, 2);
  }

  // ---- Mesh commands ----
  if (cmd === 'mesh') {
    if (sub === 'get' || sub === 'status' || !sub) {
      const res = await client.request<{ edges?: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/mesh',
      });
      const edges = res.edges ?? [];
      outputResult(res, {
        ...outOpts,
        tableLines: formatTable(
          ['SOURCE', 'TARGET', 'DESIRED', 'OBSERVED', 'STATE'],
          edges.map((e) => [
            String(e['sourceLabel']),
            String(e['targetLabel']),
            String(e['desiredAccess']),
            String(e['observedAccess'] ?? '—'),
            String(e['state']),
          ]),
        ),
      });
      return 0;
    }

    if (sub === 'reconcile') {
      const force = v['force'] === true;
      if (force) requireYes(yes, dryRun, 'mesh reconcile --force');
      const forceEdges = asStringList(v['edge']).map((e) => {
        const [sourceEnvId, targetEnvId] = e.split(':');
        if (!sourceEnvId || !targetEnvId) {
          throw new HubClientError('invalid_argument', `--edge must be <src>:<dst> (got "${e}")`, 2);
        }
        return { sourceEnvId, targetEnvId };
      });
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/mesh/reconcile',
        body: {
          ...(force ? { forceRelink: true } : {}),
          ...(forceEdges.length > 0 ? { forceEdges } : {}),
          ...(dryRun ? { dryRun: true } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'edge' && pos[2] === 'set') {
      const src = pos[3];
      const dst = pos[4];
      const access = pos[5] ?? asString(v['access']);
      if (!src || !dst || !access) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub mesh edge set <src> <dst> <access|default> [--for <duration>|--expires-at <iso>]',
          2,
        );
      }
      const accessOverride = access === 'default' || access === 'null' ? null : access;
      const expiresIn = asString(v['for']);
      const expiresAt = asString(v['expires-at']);
      const res = await client.request<Record<string, unknown>>({
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${encodeURIComponent(src)}/${encodeURIComponent(dst)}`,
        body: {
          accessOverride,
          ...(expiresIn ? { expiresIn } : {}),
          ...(expiresAt ? { expiresAt } : {}),
          ...(dryRun ? { dryRun: true } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'policy' && pos[2] && pos[2] !== 'set') {
      const polSub = pos[2];
      if (polSub === 'get') {
        const res = await client.request<Record<string, unknown>>({
          method: 'GET',
          path: '/hub/api/v1/mesh/policy',
        });
        outputResult(res, outOpts);
        return 0;
      }
      if (polSub === 'history') {
        const limitNum = asInt(v['limit'], 'limit');
        const res = await client.request<{
          activeRevision?: number | null;
          revisions?: Array<Record<string, unknown>>;
        }>({
          method: 'GET',
          path: '/hub/api/v1/mesh/policy/history',
          query: limitNum ? { limit: String(limitNum) } : undefined,
        });
        const revs = Array.isArray(res.revisions) ? res.revisions : [];
        outputResult(res, {
          ...outOpts,
          tableLines: formatTable(
            ['REV', 'ACTIVE', 'ETAG', 'CREATED BY', 'ROLLBACK', 'SUMMARY'],
            revs.map((r) => [
              String(r['revision']),
              r['active'] ? '*' : '',
              String(r['etag']),
              String(r['createdBy'] ?? '—'),
              r['rolledBackFrom'] ? `from #${String(r['rolledBackFrom'])}` : '—',
              String(r['summary'] ?? ''),
            ]),
          ),
        });
        return 0;
      }
      if (polSub === 'preview') {
        const filePath = asString(v['file']) ?? asString(v['policy-file']) ?? pos[3];
        if (!filePath && v['stdin'] !== true && v['policy-stdin'] !== true) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub mesh policy preview (--file <hujson-path> | --stdin)',
            2,
          );
        }
        const rawSource = filePath ? fs.readFileSync(filePath, 'utf8') : await readStdinAll();
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: '/hub/api/v1/mesh/policy/preview',
          body: { rawSource },
        });
        outputResult(res, outOpts);
        return 0;
      }
      if (polSub === 'apply') {
        const filePath = asString(v['file']) ?? asString(v['policy-file']) ?? pos[3];
        if (!filePath && v['stdin'] !== true && v['policy-stdin'] !== true) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub mesh policy apply (--file <hujson-path> | --stdin) [--if-match <etag>] [--summary <text>] [--approve-upgrades] [--reconcile] [--dry-run]',
            2,
          );
        }
        const rawSource = filePath ? fs.readFileSync(filePath, 'utf8') : await readStdinAll();
        let expectedEtag = asString(v['if-match']);
        if (!expectedEtag && !dryRun) {
          const cur = await client.request<{ etag?: string | null }>({
            method: 'GET',
            path: '/hub/api/v1/mesh/policy',
          });
          if (typeof cur.etag === 'string' && cur.etag.length > 0) {
            expectedEtag = cur.etag;
          }
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'PUT',
          path: '/hub/api/v1/mesh/policy',
          body: {
            rawSource,
            ...(expectedEtag ? { expectedEtag } : {}),
            ...(asString(v['summary']) ? { summary: asString(v['summary']) } : {}),
            ...(v['approve-upgrades'] === true ? { approveUpgrades: true } : {}),
            ...(v['reconcile'] === true ? { reconcileNow: true } : {}),
            ...(dryRun ? { dryRun: true } : {}),
          },
        });
        outputResult(res, outOpts);
        return 0;
      }
      if (polSub === 'rollback') {
        const revRaw = pos[3];
        const targetRevision = revRaw ? Number.parseInt(revRaw, 10) : Number.NaN;
        if (!Number.isInteger(targetRevision) || targetRevision < 1) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub mesh policy rollback <revision> [--if-match <etag>] [--no-approve-upgrades] [--dry-run]',
            2,
          );
        }
        const body: Record<string, unknown> = { targetRevision };
        if (asString(v['if-match'])) body['expectedEtag'] = asString(v['if-match']);
        if (v['no-approve-upgrades'] === true) body['approveUpgrades'] = false;
        else if (v['approve-upgrades'] === true) body['approveUpgrades'] = true;
        if (asString(v['summary'])) body['summary'] = asString(v['summary']);
        if (dryRun) body['dryRun'] = true;
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: '/hub/api/v1/mesh/policy/rollback',
          body,
        });
        outputResult(res, outOpts);
        return 0;
      }
      throw new HubClientError(
        'unknown_subcommand',
        `Unknown mesh policy subcommand "${polSub}" (expected get|preview|apply|history|rollback|set)`,
        2,
      );
    }

    if (sub === 'explain') {
      const src = pos[2];
      const dst = pos[3];
      if (!src || !dst) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub mesh explain <src> <dst>', 2);
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'GET',
        path: '/hub/api/v1/mesh/explain',
        query: { sourceEnvId: src, targetEnvId: dst },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'policy-set' || (sub === 'policy' && pos[2] === 'set')) {
      const offset = sub === 'policy' ? 3 : 2;
      const matrixFile = asString(v['tier-matrix-file']);
      if (matrixFile || v['tier-matrix-stdin'] === true) {
        const raw = matrixFile ? fs.readFileSync(matrixFile, 'utf8') : await readStdinAll();
        let tierMatrix: unknown;
        try {
          tierMatrix = JSON.parse(raw);
        } catch {
          throw new HubClientError('invalid_json', 'tierMatrix must be valid JSON', 2);
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: '/hub/api/v1/mesh/policy',
          body: { tierMatrix, ...(dryRun ? { dryRun: true } : {}) },
        });
        outputResult(res, outOpts);
        return 0;
      }
      const src = pos[offset];
      const dst = pos[offset + 1];
      const access = pos[offset + 2] ?? asString(v['access']);
      if (!src || !dst || !access) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub mesh policy-set <src> <dst> <access> OR --tier-matrix-file <json>',
          2,
        );
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${encodeURIComponent(src)}/${encodeURIComponent(dst)}`,
        body: {
          accessOverride: access === 'default' || access === 'null' ? null : access,
          ...(dryRun ? { dryRun: true } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'policy-delete') {
      const src = pos[2];
      const dst = pos[3];
      if (!src || !dst) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub mesh policy-delete <src> <dst>', 2);
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${encodeURIComponent(src)}/${encodeURIComponent(dst)}`,
        body: { accessOverride: null, ...(dryRun ? { dryRun: true } : {}) },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'approve-upgrade') {
      const src = pos[2];
      const dst = pos[3];
      let access = pos[4] ?? asString(v['access']);
      if (!src || !dst) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub mesh approve-upgrade <src> <dst> [access]',
          2,
        );
      }
      if (!access) {
        const mesh = await client.request<{ edges?: Array<Record<string, unknown>> }>({
          method: 'GET',
          path: '/hub/api/v1/mesh',
        });
        const edge = (mesh.edges ?? []).find(
          (e) =>
            (e['sourceEnvId'] === src || e['sourceLabel'] === src) &&
            (e['targetEnvId'] === dst || e['targetLabel'] === dst),
        );
        if (!edge || typeof edge['desiredAccess'] !== 'string') {
          throw new HubClientError('edge_not_found', `Mesh edge ${src} -> ${dst} not found`, 4);
        }
        access = edge['desiredAccess'];
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${encodeURIComponent(src)}/${encodeURIComponent(dst)}`,
        body: { accessOverride: access, ...(dryRun ? { dryRun: true } : {}) },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'lockdown') {
      requireYes(yes, dryRun, 'mesh lockdown');
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        body: {
          dryRun,
          includePeerLinks: v['include-peer-links'] === true,
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'lost-host') {
      const id = pos[2];
      if (!id) throw new HubClientError('missing_argument', 'Usage: t3-hub mesh lost-host <id-or-label> --yes', 2);
      requireYes(yes, dryRun, `mesh lost-host ${id}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/environments/${encodeURIComponent(id)}/lost-host`,
        body: {
          ...(asString(v['device-id']) ? { deviceId: asString(v['device-id']) } : {}),
          ...(dryRun ? { dryRun: true } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'unfreeze') {
      const body: Record<string, unknown> = {
        ...(dryRun ? { dryRun: true } : {}),
      };
      if (v['device-fanout'] === true) body['deviceFanout'] = true;
      else if (v['no-device-fanout'] === true) body['deviceFanout'] = false;
      if (v['peer-links'] === true) body['peerLinks'] = true;
      else if (v['no-peer-links'] === true) body['peerLinks'] = false;
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/mesh/unfreeze',
        body,
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown mesh subcommand "${sub}"`, 2);
  }

  // ---- Onboard commands ----
  if (cmd === 'onboard') {
    if (sub === 'session') {
      const sessSub = pos[2];
      if (sessSub === 'create') {
        const label = asString(v['label']) ?? asString(v['device-name']);
        const deviceId = asString(v['device-id']);
        if (!label && !deviceId) {
          throw new HubClientError(
            'missing_argument',
            'Usage: t3-hub onboard session create (--label <name> | --device-id <id>) [--surface mobile|desktop|browser] [--profile operate|read-only|full] [--preset all-enrolled|core-only|manual] [--fanout continuous|snapshot|manual] [--mode jit|bundle] [--ttl-seconds <60..900>] [--env <id>...] [--out-file <0600-path>] [--dry-run]',
            2,
          );
        }
        const envIds = asStringList(v['env']);
        const ttlSec = asInt(v['ttl-seconds'] ?? v['ttl'], 'ttl-seconds');
        const outFile = asString(v['out-file']);
        const reservedOut = outFile && !dryRun ? reserveSecretFileExclusive(outFile) : null;
        let res: Record<string, unknown>;
        try {
          res = await client.request<Record<string, unknown>>({
            method: 'POST',
            path: '/hub/api/v1/onboard/sessions',
            body: {
              ...(label ? { label } : {}),
              ...(deviceId ? { deviceId } : {}),
              ...(asString(v['surface']) ? { surface: asString(v['surface']) } : {}),
              ...(asString(v['profile']) ? { scopeProfile: asString(v['profile']) } : {}),
              ...(asString(v['preset']) ? { policyPreset: asString(v['preset']) } : {}),
              ...(asString(v['fanout']) ? { fanoutMode: asString(v['fanout']) } : {}),
              ...(asString(v['mode']) ? { mode: asString(v['mode']) } : {}),
              ...(ttlSec !== undefined ? { ttlSeconds: ttlSec } : {}),
              ...(envIds.length > 0 ? { environmentIds: envIds } : {}),
              ...(dryRun ? { dryRun: true } : {}),
            },
          });
        } catch (err) {
          reservedOut?.abortAndCleanup();
          throw err;
        }
        if (reservedOut) {
          if (typeof res['enrollUrl'] === 'string') {
            try {
              reservedOut.writeAndClose(res['enrollUrl']);
            } catch (writeErr) {
              reservedOut.abortAndCleanup();
              const createdSessionId = typeof res['sessionId'] === 'string' ? res['sessionId'] : '';
              if (createdSessionId) {
                await client
                  .request({
                    method: 'POST',
                    path: `/hub/api/v1/onboard/sessions/${encodeURIComponent(createdSessionId)}/revoke`,
                    body: {},
                  })
                  .catch(() => {});
              }
              throw writeErr;
            }
            const safeOut: Record<string, unknown> = { ...res, enrollUrlWrittenTo: outFile };
            delete safeOut['enrollUrl'];
            delete safeOut['qrSvg'];
            delete safeOut['qrDataUrl'];
            outputResult(safeOut, {
              ...outOpts,
              quietValues: typeof res['sessionId'] === 'string' ? [res['sessionId']] : undefined,
            });
            return 0;
          }
          reservedOut.abortAndCleanup();
        }
        outputResult(res, {
          ...outOpts,
          quietValues:
            typeof res['enrollUrl'] === 'string'
              ? [res['enrollUrl']]
              : typeof res['sessionId'] === 'string'
                ? [res['sessionId']]
                : undefined,
        });
        return 0;
      }

      if (sessSub === 'get') {
        const sid = pos[3];
        if (!sid) {
          throw new HubClientError('missing_argument', 'Usage: t3-hub onboard session get <sessionId>', 2);
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'GET',
          path: `/hub/api/v1/onboard/sessions/${encodeURIComponent(sid)}`,
        });
        outputResult(res, outOpts);
        return 0;
      }

      if (sessSub === 'revoke') {
        const sid = pos[3];
        if (!sid) {
          throw new HubClientError('missing_argument', 'Usage: t3-hub onboard session revoke <sessionId> --yes', 2);
        }
        requireYes(yes, dryRun, `onboard session revoke ${sid}`);
        const res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: `/hub/api/v1/onboard/sessions/${encodeURIComponent(sid)}/revoke`,
          body: { ...(dryRun ? { dryRun: true } : {}) },
        });
        outputResult(res, outOpts);
        return 0;
      }

      throw new HubClientError(
        'unknown_subcommand',
        `Unknown onboard session subcommand "${sessSub ?? ''}" (expected create|get|revoke)`,
        2,
      );
    }

    if (sub === 'policy') {
      const polSub = pos[2] ?? 'get';
      if (polSub === 'get') {
        const res = await client.request<Record<string, unknown>>({
          method: 'GET',
          path: '/hub/api/v1/onboard/policy',
        });
        outputResult(res, outOpts);
        return 0;
      }
      if (polSub === 'set') {
        let policyBody: Record<string, unknown> = {};
        if (v['policy-stdin'] === true) {
          try {
            const parsedJson = JSON.parse(await readStdinAll()) as unknown;
            if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
              throw new Error('Policy JSON must be an object');
            }
            policyBody = parsedJson as Record<string, unknown>;
          } catch (err) {
            throw new HubClientError(
              'invalid_json',
              `Invalid JSON on --policy-stdin: ${err instanceof Error ? err.message : String(err)}`,
              2,
            );
          }
        } else if (asString(v['policy-file'])) {
          const policyFilePath = asString(v['policy-file'])!;
          try {
            const parsedJson = JSON.parse(fs.readFileSync(policyFilePath, 'utf8')) as unknown;
            if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
              throw new Error('Policy JSON must be an object');
            }
            policyBody = parsedJson as Record<string, unknown>;
          } catch (err) {
            throw new HubClientError(
              'invalid_json',
              `Invalid policy file "${policyFilePath}": ${err instanceof Error ? err.message : String(err)}`,
              2,
            );
          }
        } else {
          const current = await client.request<{ policy: Record<string, unknown> }>({
            method: 'GET',
            path: '/hub/api/v1/onboard/policy',
          });
          policyBody = { ...(current.policy ?? {}) };
          if (asString(v['fanout'])) policyBody['fanoutMode'] = asString(v['fanout']);
          if (v['require-approval-for-core'] === true) {
            policyBody['requireApprovalForCore'] = true;
          } else if (v['no-require-approval-for-core'] === true) {
            policyBody['requireApprovalForCore'] = false;
          }
        }
        const res = await client.request<Record<string, unknown>>({
          method: 'PUT',
          path: '/hub/api/v1/onboard/policy',
          body: { ...policyBody, ...(dryRun ? { dryRun: true } : {}) },
        });
        outputResult(res, outOpts);
        return 0;
      }
      throw new HubClientError(
        'unknown_subcommand',
        `Unknown onboard policy subcommand "${polSub}" (expected get|set)`,
        2,
      );
    }

    if (sub === 'list') {
      const res = await client.request<Record<string, unknown>>({
        method: 'GET',
        path: '/hub/api/v1/devices',
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'create' || sub === 'mint') {
      const deviceName = asString(v['device-name']);
      const deviceId = asString(v['device-id']);
      if (!deviceName && !deviceId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub onboard create (--device-name <name> | --device-id <id>) [--surface desktop|mobile|browser] [--profile full|operate|read-only]',
          2,
        );
      }
      const envIds = asStringList(v['env']);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        body: {
          ...(deviceName ? { deviceName } : {}),
          ...(deviceId ? { deviceId } : {}),
          ...(asString(v['surface']) ? { deviceClass: asString(v['surface']) } : {}),
          ...(asString(v['profile']) ? { scopeProfile: asString(v['profile']) } : {}),
          ...(envIds.length > 0 ? { environmentIds: envIds } : {}),
          ...(dryRun ? { dryRun: true } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'revoke' || sub === 'revoke-batch') {
      let links: unknown[] = [];
      if (v['links-stdin'] === true) {
        links = JSON.parse(await readStdinAll()) as unknown[];
      } else if (asString(v['links-file'])) {
        links = JSON.parse(fs.readFileSync(asString(v['links-file'])!, 'utf8')) as unknown[];
      } else {
        links = asStringList(v['link']).map((entry) => {
          const [envId, pairingLinkId] = entry.split(':');
          if (!envId || !pairingLinkId) {
            throw new HubClientError(
              'invalid_argument',
              `--link must be <envId>:<pairingLinkId> (got "${entry}")`,
              2,
            );
          }
          return { envId, pairingLinkId };
        });
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/onboard/revoke-batch',
        body: { links, ...(dryRun ? { dryRun: true } : {}) },
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown onboard subcommand "${sub ?? ''}"`, 2);
  }

  // ---- Device commands ----
  if (cmd === 'device') {
    if (sub === 'list' || sub === 'coverage') {
      const res = await client.request<Record<string, unknown>>({
        method: 'GET',
        path: '/hub/api/v1/devices',
      });
      const devices = Array.isArray(res['devices']) ? (res['devices'] as Array<Record<string, unknown>>) : [];
      const coverage = Array.isArray(res['coverageMatrix'])
        ? (res['coverageMatrix'] as Array<Record<string, unknown>>)
        : Array.isArray(res['coverage'])
          ? (res['coverage'] as Array<Record<string, unknown>>)
          : [];
      const payload = sub === 'coverage' ? { devices, coverage } : res;
      const tableLines =
        sub === 'coverage'
          ? formatTable(
              ['DEVICE', 'SURFACE', 'PROFILE', 'PAIRED', 'MISSING'],
              coverage.map((row) => {
                const missing = Array.isArray(row['missingEnvIds'])
                  ? (row['missingEnvIds'] as unknown[]).map(String)
                  : [];
                return [
                  String(row['deviceLabel'] ?? row['deviceId'] ?? ''),
                  String(row['surface'] ?? ''),
                  String(row['defaultProfile'] ?? ''),
                  `${String(row['pairedCount'] ?? 0)}/${String(row['totalEligibleHosts'] ?? 0)}`,
                  missing.length > 0 ? missing.join(',') : '-',
                ];
              }),
            )
          : formatTable(
              ['ID', 'LABEL', 'SURFACE', 'PROFILE'],
              devices.map((d) => [
                String(d['id']),
                String(d['label']),
                String(d['surface']),
                String(d['default_profile'] ?? d['defaultProfile'] ?? ''),
              ]),
            );
      outputResult(payload, {
        ...outOpts,
        quietValues: devices.map((d) => String(d['id'])),
        tableLines,
      });
      return 0;
    }

    if (sub === 'blast-radius' || sub === 'blast') {
      const deviceQuery = pos[2] ?? asString(v['device-id']) ?? asString(v['label']);
      const res = await client.request<{
        generatedAt?: string;
        filter?: string | null;
        totalDevices?: number;
        devices?: Array<{
          deviceKey: string;
          deviceId: string | null;
          label: string;
          role: string;
          protected: boolean;
          highestAccessTier: string | null;
          hostCount: number;
          onlineHostCount: number;
          offlineHostCount: number;
          sessionIds: string[];
          lastSeenAt: string | null;
          offlinePendingCount: number;
          environments: Array<{
            envId: string;
            envLabel: string;
            trustTier: string;
            online: boolean;
            source: string;
            role: string;
            protected: boolean;
            sessionIds: string[];
            pendingRevocationCount: number;
          }>;
        }>;
      }>({
        method: 'GET',
        path: '/hub/api/v1/devices/blast-radius',
        query: deviceQuery ? { device: deviceQuery } : undefined,
      });

      const devices = Array.isArray(res.devices) ? res.devices : [];
      const human = v['human'] === true;

      if (human && !outOpts.json && !outOpts.quiet) {
        if (devices.length === 0) {
          process.stdout.write(
            deviceQuery
              ? `No matching devices found for "${deviceQuery}".\n`
              : 'No devices or active fleet sessions found.\n',
          );
          return 0;
        }
        const lines: string[] = [];
        for (const d of devices) {
          const tierBadge = (d.highestAccessTier ?? 'none').toUpperCase();
          const protBadge = d.protected ? ' [PROTECTED]' : '';
          const pendBadge = d.offlinePendingCount > 0 ? ` [pending:${d.offlinePendingCount}]` : '';
          lines.push(
            `${d.label} (${d.deviceId ?? d.deviceKey}) — tier=${tierBadge} role=${d.role} hosts=${d.hostCount} sessions=${d.sessionIds.length}${protBadge}${pendBadge}`,
          );
          for (const e of d.environments) {
            lines.push(
              `  - ${e.envLabel} [${e.trustTier}, ${e.online ? 'online' : 'offline'}/${e.source}] role=${e.role} protected=${e.protected ? 'yes' : 'no'} sessions=[${e.sessionIds.join(', ')}]${e.pendingRevocationCount > 0 ? ` pending=${e.pendingRevocationCount}` : ''}`,
            );
          }
        }
        process.stdout.write(`${lines.join('\n')}\n`);
        return 0;
      }

      outputResult(res, {
        ...outOpts,
        quietValues: devices.map((d) => d.deviceId ?? d.deviceKey),
        tableLines: formatTable(
          ['DEVICE', 'ID', 'HIGHEST TIER', 'ROLE', 'HOSTS', 'SESSIONS', 'PROTECTED', 'PENDING', 'LAST SEEN'],
          devices.map((d) => [
            d.label,
            d.deviceId ?? d.deviceKey,
            d.highestAccessTier ?? 'none',
            d.role,
            `${d.hostCount} (${d.onlineHostCount} on / ${d.offlineHostCount} off)`,
            String(d.sessionIds.length),
            d.protected ? 'yes' : 'no',
            String(d.offlinePendingCount),
            d.lastSeenAt ?? '—',
          ]),
        ),
      });
      return 0;
    }

    if (sub === 'revoke' || sub === 'panic-revoke') {
      const deviceId = pos[2];
      if (!deviceId) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub device revoke <device-id> --yes', 2);
      }
      requireYes(yes, dryRun, `device revoke ${deviceId}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'delete' || sub === 'remove') {
      const deviceId = pos[2];
      if (!deviceId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub device delete <id-or-label> [--revoke-sessions] --yes',
          2,
        );
      }
      requireYes(yes, dryRun, `device delete ${deviceId}`);
      const body: Record<string, unknown> = {};
      if (v['revoke-sessions'] === true) body['revokeSessions'] = true;
      if (dryRun) body['dryRun'] = true;
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/devices/${encodeURIComponent(deviceId)}`,
        body,
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'explain') {
      const deviceId = pos[2];
      const envId = pos[3];
      if (!deviceId || !envId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub device explain <device-id-or-label> <env-id-or-label>',
          2,
        );
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'GET',
        path: `/hub/api/v1/devices/${encodeURIComponent(deviceId)}/explain`,
        query: { envId },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'policy' && pos[2] === 'set') {
      const deviceId = pos[3];
      if (!deviceId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub device policy set <device-id-or-label> [--preset <p>] [--profile <p>] [--fanout <m>] [--targets <json>] [--clear] [--approve-upgrades] [--dry-run]',
          2,
        );
      }
      const body: Record<string, unknown> = {};
      if (asString(v['preset'])) body['preset'] = asString(v['preset']);
      if (asString(v['profile'])) body['scopeProfile'] = asString(v['profile']);
      if (asString(v['fanout'])) body['fanoutMode'] = asString(v['fanout']);
      if (asString(v['targets'])) {
        try {
          body['targets'] = JSON.parse(asString(v['targets'])!);
        } catch {
          throw new HubClientError('invalid_json', '--targets must be valid JSON selector', 2);
        }
      }
      if (v['clear'] === true) body['clear'] = true;
      if (asString(v['if-match'])) body['expectedEtag'] = asString(v['if-match']);
      if (v['approve-upgrades'] === true) body['approveUpgrades'] = true;
      if (dryRun) body['dryRun'] = true;

      const res = await client.request<Record<string, unknown>>({
        method: 'PUT',
        path: `/hub/api/v1/devices/${encodeURIComponent(deviceId)}/policy`,
        body,
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown device subcommand "${sub ?? ''}"`, 2);
  }

  // ---- Session commands ----
  if (cmd === 'session') {
    if (sub === 'list') {
      const res = await client.request<{ sessions?: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/devices',
      });
      let sessions = res.sessions ?? [];
      const envFilter = asStringList(v['env'])[0];
      const classFilter = asString(v['class']);
      if (envFilter) {
        sessions = sessions.filter((s) => s['envId'] === envFilter || s['envLabel'] === envFilter);
      }
      if (classFilter) {
        sessions = sessions.filter((s) => s['classification'] === classFilter);
      }
      outputResult(
        { sessions },
        {
          ...outOpts,
          quietValues: sessions.map((s) => String(s['sessionId'])),
          tableLines: formatTable(
            ['ENV', 'SESSION', 'CLASS', 'CLIENT', 'CONNECTED'],
            sessions.map((s) => [
              String(s['envLabel']),
              String(s['sessionId']),
              String(s['classification']),
              String(s['clientLabel'] ?? '—'),
              s['connected'] ? 'yes' : 'no',
            ]),
          ),
        },
      );
      return 0;
    }

    if (sub === 'protected' && pos[2] === 'list') {
      const envId = asStringList(v['env'])[0];
      const res = await client.request<Record<string, unknown>>({
        method: 'GET',
        path: '/hub/api/v1/protected-sessions',
        query: envId ? { envId } : undefined,
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'protect') {
      const envId = pos[2];
      const sessionId = pos[3];
      const reason = asString(v['reason']) ?? 'Protected via t3-hub CLI';
      if (!envId || !sessionId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub session protect <env-id-or-label> <session-id> --reason <text>',
          2,
        );
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/protected-sessions',
        body: { envId, sessionId, reason, ...(dryRun ? { dryRun: true } : {}) },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'unprotect') {
      const envId = pos[2];
      const sessionId = pos[3];
      if (!envId || !sessionId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub session unprotect <env-id-or-label> <session-id> --yes',
          2,
        );
      }
      requireYes(yes, dryRun, `session unprotect ${envId}/${sessionId}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/protected-sessions/${encodeURIComponent(envId)}/${encodeURIComponent(sessionId)}`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'revoke') {
      const deviceId = pos[2] ?? asString(v['device-id']);
      if (!deviceId) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub session revoke <device-id> --yes', 2);
      }
      requireYes(yes, dryRun, `session revoke ${deviceId}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'lockdown') {
      requireYes(yes, dryRun, 'session lockdown');
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        body: {
          dryRun,
          includePeerLinks: v['include-peer-links'] === true,
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown session subcommand "${sub ?? ''}"`, 2);
  }

  // ---- Worker commands ----
  if (cmd === 'worker') {
    const normalizedSub =
      sub === 'token' ? `token-${pos[2] ?? ''}` : sub ?? 'list';

    if (normalizedSub === 'list' || normalizedSub === 'token-list') {
      const res = await client.request<{ tokens?: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/workers/tokens',
      });
      const tokens = res.tokens ?? [];
      outputResult(res, {
        ...outOpts,
        quietValues: tokens.map((t) => String(t['id'])),
        tableLines: formatTable(
          ['ID', 'TIER', 'LIFECYCLE', 'USES', 'ACTIVE', 'EXPIRES'],
          tokens.map((t) => [
            String(t['id']),
            String(t['trustTier']),
            String(t['lifecycle']),
            `${String(t['usesCount'])}/${String(t['maxUses'])}`,
            t['active'] ? 'yes' : 'no',
            String(t['expiresAt']),
          ]),
        ),
      });
      return 0;
    }

    if (normalizedSub === 'token-create' || normalizedSub === 'token-mint') {
      const body: Record<string, unknown> = {
        ...(asString(v['tier']) ? { trustTier: asString(v['tier']) } : {}),
        ...(asString(v['lifecycle']) ? { lifecycle: asString(v['lifecycle']) } : {}),
        ...(asString(v['inbound-core']) ? { inboundFromCore: asString(v['inbound-core']) } : {}),
        ...(asString(v['inbound-ws']) ? { inboundFromWs: asString(v['inbound-ws']) } : {}),
        ...(asString(v['outbound']) ? { outboundAccess: asString(v['outbound']) } : {}),
        ...(asString(v['allowed-tag']) ? { allowedTag: asString(v['allowed-tag']) } : {}),
        ...(asInt(v['ttl-minutes'], 'ttl-minutes') !== undefined
          ? { ttlMinutes: asInt(v['ttl-minutes'], 'ttl-minutes') }
          : {}),
        ...(asInt(v['max-uses'], 'max-uses') !== undefined
          ? { maxUses: asInt(v['max-uses'], 'max-uses') }
          : {}),
        ...(asInt(v['reap-after-minutes'], 'reap-after-minutes') !== undefined
          ? { reapAfterMinutes: asInt(v['reap-after-minutes'], 'reap-after-minutes') }
          : {}),
        ...(dryRun ? { dryRun: true } : {}),
      };
      const outFile = asString(v['out-file']);
      // H-24: Reserve --out-file exclusively (O_CREAT|O_EXCL, 0600) BEFORE mint POST
      const reservedOut = outFile && !dryRun ? reserveSecretFileExclusive(outFile) : null;
      let res: Record<string, unknown>;
      try {
        res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: '/hub/api/v1/workers/tokens',
          body,
        });
      } catch (err) {
        reservedOut?.abortAndCleanup();
        throw err;
      }
      if (reservedOut) {
        if (typeof res['token'] === 'string') {
          try {
            reservedOut.writeAndClose(res['token']);
          } catch (writeErr) {
            reservedOut.abortAndCleanup();
            const createdId = String(
              (res['tokenInfo'] as Record<string, unknown> | undefined)?.['id'] ??
                (res['record'] as Record<string, unknown> | undefined)?.['id'] ??
                res['id'] ??
                '',
            );
            if (createdId) {
              await client
                .request({
                  method: 'DELETE',
                  path: `/hub/api/v1/workers/tokens/${encodeURIComponent(createdId)}`,
                  body: {},
                })
                .catch((revokeErr) => {
                  process.stderr.write(
                    `Warning: failed to auto-revoke worker join token ${createdId} after --out-file write error (${sanitizeErrorMessage(revokeErr)}); revoke manually with: t3-hub worker token-revoke ${createdId}\n`,
                  );
                });
            }
            throw writeErr;
          }
          const safeOut: Record<string, unknown> = { ...res, tokenWrittenTo: outFile };
          delete safeOut['token'];
          delete safeOut['dockerComposeEnv'];
          outputResult(safeOut, outOpts);
          return 0;
        }
        reservedOut.abortAndCleanup();
      }
      outputResult(res, outOpts);
      return 0;
    }

    if (normalizedSub === 'token-revoke') {
      const tokenId = sub === 'token' ? pos[3] : pos[2];
      if (!tokenId) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub worker token-revoke <token-id>', 2);
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/workers/tokens/${encodeURIComponent(tokenId)}`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown worker subcommand "${sub ?? ''}"`, 2);
  }

  // ---- Workspace Recipe commands ----
  if (cmd === 'recipe') {
    if (!sub || sub === 'list') {
      const res = await client.request<{ recipes?: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/recipes',
      });
      const recipes = res.recipes ?? [];
      outputResult(res, {
        ...outOpts,
        quietValues: recipes.map((r) => String(r['id'])),
        tableLines: formatTable(
          ['ID', 'NAME', 'TIER', 'EPHEMERAL', 'PROVIDERS', 'REPOS', 'TTL'],
          recipes.map((r) => [
            String(r['id']),
            String(r['name']),
            String(r['trustTier']),
            r['ephemeral'] ? 'yes' : 'no',
            Array.isArray(r['providers']) ? (r['providers'] as string[]).join(',') : '',
            Array.isArray(r['repos']) ? String((r['repos'] as string[]).length) : '0',
            `${String(r['ttlSeconds'])}s`,
          ]),
        ),
      });
      return 0;
    }

    if (sub === 'create') {
      const name = asString(v['name']) ?? pos[2];
      if (!name) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub recipe create --name <name> [--tier worker|sandbox] [--description <text>] [--providers <csv>] [--repos <csv>] [--ttl-seconds <n>] [--persistent|--ephemeral]',
          2,
        );
      }
      const providersCsv = asString(v['providers']);
      const reposCsv = asString(v['repos']);
      const ttlSeconds = asInt(v['ttl-seconds'], 'ttl-seconds');
      const body: Record<string, unknown> = {
        name,
        ...(asString(v['description']) ? { description: asString(v['description']) } : {}),
        ...(asString(v['tier']) ? { trustTier: asString(v['tier']) } : {}),
        ...(v['persistent'] === true
          ? { ephemeral: false }
          : v['ephemeral'] === true
            ? { ephemeral: true }
            : {}),
        ...(providersCsv
          ? { providers: providersCsv.split(',').map((s) => s.trim()).filter(Boolean) }
          : {}),
        ...(reposCsv ? { repos: reposCsv.split(',').map((s) => s.trim()).filter(Boolean) } : {}),
        ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
        ...(dryRun ? { dryRun: true } : {}),
      };
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/recipes',
        body,
      });
      const rec = res['recipe'] as Record<string, unknown> | undefined;
      outputResult(res, {
        ...outOpts,
        quietValues: [String(rec?.['id'] ?? res['target'] ?? '')],
      });
      return 0;
    }

    if (sub === 'delete') {
      const idOrName = pos[2];
      if (!idOrName) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub recipe delete <id-or-name> --yes', 2);
      }
      requireYes(yes, dryRun, `recipe delete ${idOrName}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/recipes/${encodeURIComponent(idOrName)}`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown recipe subcommand "${sub}"`, 2);
  }

  // ---- Worker Pool commands ----
  if (cmd === 'pool') {
    if (!sub || sub === 'list') {
      const res = await client.request<{ pools?: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/pools',
      });
      const pools = res.pools ?? [];
      outputResult(res, {
        ...outOpts,
        quietValues: pools.map((p) => String(p['id'])),
        tableLines: formatTable(
          ['ID', 'NAME', 'RECIPE', 'ENABLED', 'BOUNDS', 'OBSERVED', 'INTENT'],
          pools.map((p) => {
            const recipe = p['recipe'] as Record<string, unknown> | null | undefined;
            const intent = p['scaleIntent'] as Record<string, unknown> | undefined;
            const delta = Number(intent?.['desiredDelta'] ?? 0);
            const action = String(intent?.['action'] ?? 'hold');
            const intentText =
              action === 'hold' ? 'hold' : `${action} ${delta > 0 ? `+${delta}` : String(delta)}`;
            return [
              String(p['id']),
              String(p['name']),
              String(recipe?.['name'] ?? p['recipeId']),
              p['enabled'] ? 'yes' : 'no',
              `${String(p['minIdle'])}..${String(p['maxTotal'])}`,
              `${String(p['observedRunning'])}r/${String(p['observedIdle'])}i`,
              intentText,
            ];
          }),
        ),
      });
      return 0;
    }

    if (sub === 'create') {
      const name = asString(v['name']) ?? pos[2];
      const recipeId = asString(v['recipe']);
      if (!name || !recipeId) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub pool create --name <name> --recipe <id-or-name> [--min-idle <n>] [--max-total <n>] [--disabled]',
          2,
        );
      }
      const minIdle = asInt(v['min-idle'], 'min-idle');
      const maxTotal = asInt(v['max-total'], 'max-total');
      const body: Record<string, unknown> = {
        name,
        recipeId,
        ...(minIdle !== undefined ? { minIdle } : {}),
        ...(maxTotal !== undefined ? { maxTotal } : {}),
        ...(v['disabled'] === true
          ? { enabled: false }
          : v['enabled'] === true
            ? { enabled: true }
            : {}),
        ...(dryRun ? { dryRun: true } : {}),
      };
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: '/hub/api/v1/pools',
        body,
      });
      const pool = res['pool'] as Record<string, unknown> | undefined;
      outputResult(res, {
        ...outOpts,
        quietValues: [String(pool?.['id'] ?? res['target'] ?? '')],
      });
      return 0;
    }

    if (sub === 'scale') {
      const idOrName = pos[2];
      if (!idOrName) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub pool scale <id-or-name> [--min-idle <n>] [--max-total <n>] [--enabled|--disabled]',
          2,
        );
      }
      const minIdle = asInt(v['min-idle'], 'min-idle');
      const maxTotal = asInt(v['max-total'], 'max-total');
      const body: Record<string, unknown> = {
        ...(minIdle !== undefined ? { minIdle } : {}),
        ...(maxTotal !== undefined ? { maxTotal } : {}),
        ...(v['disabled'] === true
          ? { enabled: false }
          : v['enabled'] === true
            ? { enabled: true }
            : {}),
        ...(dryRun ? { dryRun: true } : {}),
      };
      const res = await client.request<Record<string, unknown>>({
        method: 'PATCH',
        path: `/hub/api/v1/pools/${encodeURIComponent(idOrName)}`,
        body,
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'heartbeat') {
      const idOrName = pos[2];
      const observedRunning = asInt(v['running'], 'running');
      const observedIdle = asInt(v['idle'], 'idle');
      if (!idOrName || observedRunning === undefined || observedIdle === undefined) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub pool heartbeat <id-or-name> --running <n> --idle <n> [--node <name>]',
          2,
        );
      }
      const res = await client.request<Record<string, unknown>>({
        method: 'POST',
        path: `/hub/api/v1/pools/${encodeURIComponent(idOrName)}/heartbeat`,
        body: {
          observedRunning,
          observedIdle,
          ...(asString(v['node']) ? { agentNode: asString(v['node']) } : {}),
        },
      });
      outputResult(res, outOpts);
      return 0;
    }

    if (sub === 'delete') {
      const idOrName = pos[2];
      if (!idOrName) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub pool delete <id-or-name> --yes', 2);
      }
      requireYes(yes, dryRun, `pool delete ${idOrName}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/pools/${encodeURIComponent(idOrName)}`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown pool subcommand "${sub}"`, 2);
  }

  // ---- Path 1 Agent Token commands ----
  if (cmd === 'token') {
    if (sub === 'list') {
      const includeRevoked = v['active-only'] === true ? false : true;
      const res = await client.request<{ tokens?: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/tokens',
        query: { includeRevoked },
      });
      const tokens = res.tokens ?? [];
      outputResult(res, {
        ...outOpts,
        quietValues: tokens.map((t) => String(t['id'])),
        tableLines: formatTable(
          ['ID', 'LABEL', 'BINDING', 'SCOPES', 'ACTIVE', 'EXPIRES'],
          tokens.map((t) => [
            String(t['id']),
            String(t['label']),
            `${String(t['bindingType'])}=${String(t['bindingValue'])}`,
            Array.isArray(t['scopes']) ? (t['scopes'] as string[]).join(',') : '',
            t['active'] ? 'yes' : 'no',
            String(t['expiresAt'] ?? 'never'),
          ]),
        ),
      });
      return 0;
    }

    if (sub === 'create' || sub === 'mint') {
      const label = asString(v['label']);
      let bindingType = asString(v['binding-type']);
      let bindingValue = asString(v['binding-value']);
      if (asString(v['bind-stable-id'])) {
        bindingType = 'stable_id';
        bindingValue = asString(v['bind-stable-id']);
      } else if (asString(v['bind-tag'])) {
        bindingType = 'tag';
        bindingValue = asString(v['bind-tag']);
      } else if (asString(v['bind-owner'])) {
        bindingType = 'owner_login';
        bindingValue = asString(v['bind-owner']);
      }
      if (!label || !bindingType || !bindingValue) {
        throw new HubClientError(
          'missing_argument',
          'Usage: t3-hub token create --label <name> (--bind-stable-id <id> | --bind-tag <tag> | --bind-owner <login>) [--preset orchestrator | --scopes <csv>] [--ttl 90d] [--out-file <0600-path>]',
          2,
        );
      }
      const scopesCsv = asString(v['scopes']);
      const body: Record<string, unknown> = {
        label,
        bindingType,
        bindingValue,
        ...(scopesCsv
          ? { scopes: scopesCsv.split(',').map((s) => s.trim()).filter(Boolean) }
          : asString(v['preset'])
            ? { preset: asString(v['preset']) }
            : { preset: 'orchestrator' }),
        ...(asString(v['ttl']) ? { ttl: asString(v['ttl']) } : {}),
        ...(dryRun ? { dryRun: true } : {}),
      };
      const outFile = asString(v['out-file']);
      // H-24: Reserve --out-file exclusively (O_CREAT|O_EXCL, 0600) BEFORE mint POST
      const reservedOut = outFile && !dryRun ? reserveSecretFileExclusive(outFile) : null;
      let res: Record<string, unknown>;
      try {
        res = await client.request<Record<string, unknown>>({
          method: 'POST',
          path: '/hub/api/v1/tokens',
          body,
        });
      } catch (err) {
        reservedOut?.abortAndCleanup();
        throw err;
      }
      if (reservedOut) {
        if (typeof res['token'] === 'string') {
          try {
            reservedOut.writeAndClose(res['token']);
          } catch (writeErr) {
            reservedOut.abortAndCleanup();
            const createdId = String(
              (res['record'] as Record<string, unknown> | undefined)?.['id'] ?? '',
            );
            if (createdId) {
              await client
                .request({
                  method: 'DELETE',
                  path: `/hub/api/v1/tokens/${encodeURIComponent(createdId)}`,
                  body: {},
                })
                .catch(() => {});
            }
            throw writeErr;
          }
          const safeOut: Record<string, unknown> = { ...res, tokenWrittenTo: outFile };
          delete safeOut['token'];
          outputResult(safeOut, {
            ...outOpts,
            quietValues: [String((res['record'] as Record<string, unknown> | undefined)?.['id'] ?? '')],
          });
          return 0;
        }
        reservedOut.abortAndCleanup();
      }
      // P2-7: In quiet mode without --out-file, print the one-time token (never silently discard it!)
      outputResult(res, {
        ...outOpts,
        quietValues: [
          !dryRun && typeof res['token'] === 'string'
            ? res['token']
            : String((res['record'] as Record<string, unknown> | undefined)?.['id'] ?? res['target'] ?? ''),
        ],
      });
      return 0;
    }

    if (sub === 'revoke') {
      const idOrLabel = pos[2];
      if (!idOrLabel) {
        throw new HubClientError('missing_argument', 'Usage: t3-hub token revoke <id-or-label> --yes', 2);
      }
      requireYes(yes, dryRun, `token revoke ${idOrLabel}`);
      const res = await client.request<Record<string, unknown>>({
        method: 'DELETE',
        path: `/hub/api/v1/tokens/${encodeURIComponent(idOrLabel)}`,
        body: dryRun ? { dryRun: true } : {},
      });
      outputResult(res, outOpts);
      return 0;
    }

    throw new HubClientError('unknown_subcommand', `Unknown token subcommand "${sub ?? ''}"`, 2);
  }

  // ---- Audit commands ----
  if (cmd === 'audit') {
    if (sub === 'tail' || sub === 'list' || !sub) {
      const follow = v['follow'] === true;
      const human = v['human'] === true;
      const explicitLimit = asInt(v['limit'], 'limit');
      const limit = explicitLimit ?? (follow ? 20 : 50);
      const beforeId = asInt(v['before-id'], 'before-id');

      if (follow) {
        const formatLine = (entry: Record<string, unknown>): string => {
          if (human && !outOpts.json) {
            const id = String(entry['id'] ?? '');
            const ts = String(entry['ts'] ?? '');
            const outcome = String(entry['outcome'] ?? '');
            const actor = String(entry['actor'] ?? '');
            const action = String(entry['action'] ?? '');
            const target = entry['target'] ? ` target=${String(entry['target'])}` : '';
            return `#${id} ${ts} [${outcome}] ${actor} ${action}${target}`;
          }
          return JSON.stringify(entry);
        };

        let lastId = 0;
        if (limit > 0) {
          const initial = await client.request<{ entries?: Array<Record<string, unknown>> }>({
            method: 'GET',
            path: '/hub/api/v1/audit',
            query: { limit, beforeId },
          });
          const initialEntries = [...(initial.entries ?? [])].reverse();
          for (const entry of initialEntries) {
            const idNum = Number(entry['id'] ?? 0);
            if (Number.isFinite(idNum) && idNum > lastId) lastId = idNum;
            process.stdout.write(`${formatLine(entry)}\n`);
          }
        }

        const controller = new AbortController();
        const onSig = () => {
          controller.abort();
        };
        process.once('SIGINT', onSig);
        process.once('SIGTERM', onSig);
        try {
          await client.streamSse({
            path: '/hub/api/v1/audit/stream',
            query: lastId > 0 ? { sinceId: lastId } : undefined,
            signal: controller.signal,
            onEvent: (ev) => {
              if (ev.event && ev.event !== 'audit') return;
              try {
                const parsed = JSON.parse(ev.data) as Record<string, unknown>;
                const idNum = Number(parsed['id'] ?? 0);
                if (Number.isFinite(idNum) && idNum <= lastId) return;
                if (Number.isFinite(idNum) && idNum > lastId) lastId = idNum;
                process.stdout.write(`${formatLine(parsed)}\n`);
              } catch {
                // ignore malformed SSE event payload
              }
            },
          });
        } finally {
          process.off('SIGINT', onSig);
          process.off('SIGTERM', onSig);
        }
        return 0;
      }

      const res = await client.request<{ entries?: Array<Record<string, unknown>> }>({
        method: 'GET',
        path: '/hub/api/v1/audit',
        query: { limit, beforeId },
      });
      const entries = res.entries ?? [];
      outputResult(res, {
        ...outOpts,
        quietValues: entries.map((e) => String(e['id'])),
        tableLines: formatTable(
          ['ID', 'TIME', 'ACTOR', 'ACTION', 'OUTCOME', 'TARGET'],
          entries.map((e) => [
            String(e['id']),
            String(e['ts']),
            String(e['actor']),
            String(e['action']),
            String(e['outcome']),
            String(e['target'] ?? '—'),
          ]),
        ),
      });
      return 0;
    }
    throw new HubClientError('unknown_subcommand', `Unknown audit subcommand "${sub}"`, 2);
  }

  throw new HubClientError('unknown_command', `Unknown command "${cmd}". Run "t3-hub --help" for usage.`, 2);
}

function tryOpenBrowser(url: string): void {
  try {
    const opener =
      process.platform === 'darwin'
        ? { cmd: 'open', args: [url] }
        : process.platform === 'win32'
          ? { cmd: 'cmd', args: ['/c', 'start', '', url] }
          : { cmd: 'xdg-open', args: [url] };
    const child = spawn(opener.cmd, opener.args, {
      stdio: 'ignore',
      detached: true,
    });
    child.on('error', () => {
      // Headless / SSH environment — URL is already printed to stderr
    });
    child.unref();
  } catch {
    // ignore
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exit(code);
    })
    .catch((err) => {
      const exitCode = err instanceof HubClientError ? err.exitCode : 1;
      const errorCode = err instanceof HubClientError ? err.errorCode : 'internal_error';
      const message = redactString(
        err instanceof Error ? err.message : sanitizeErrorMessage(err),
      );
      if (!process.stdout.isTTY) {
        process.stderr.write(`${JSON.stringify({ error: errorCode, message, exitCode })}\n`);
      } else {
        process.stderr.write(`Error [${errorCode}]: ${message}\n`);
        if (errorCode === 'session_required' || errorCode === 'session_expired') {
          process.stderr.write(
            'Hint: Run "t3-hub login" to authenticate with your passkey (or use --token-file for scoped agent tokens).\n',
          );
        } else if (errorCode === 'step_up_required') {
          process.stderr.write(
            'Hint: Run "t3-hub login --step-up" to re-verify your passkey for this sensitive operation.\n',
          );
        }
      }
      process.exit(exitCode);
    });
}
