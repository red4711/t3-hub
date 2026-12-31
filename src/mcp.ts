#!/usr/bin/env node
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { HubApiClient, HubClientError } from './client.ts';
import type { CatalogDocument, JsonSchema, OperationDescriptor } from './ops/types.ts';
import { validateInput } from './ops/validate.ts';
import { redactString, sanitizeErrorMessage } from './redact.ts';
import { HUB_VERSION } from './version.ts';

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'] as const;
export const MAX_MCP_LINE_BYTES = 1024 * 1024; // 1 MiB (H-27)

export interface McpServerOptions {
  client: HubApiClient;
  allowDestructive?: boolean;
  readOnly?: boolean;
  stdin?: NodeJS.ReadableStream;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface WhoAmIResponse {
  authenticated?: boolean;
  authKind?: string;
  actor?: string;
  scopes?: string[];
}

interface PermittedToolEntry {
  name: string;
  descriptor: OperationDescriptor;
  inputSchema: JsonSchema;
}

function enrichToolSchema(op: OperationDescriptor): JsonSchema {
  // P1-5: NEVER expose pairingCodeFile on MCP tools; MCP must never read arbitrary host files
  return op.inputSchema;
}

/**
 * Layer 2 — Zero-SDK Stdio JSON-RPC 2.0 MCP Server (`t3-hub mcp`).
 *
 * Strictly decoupled from `src/core/`, `src/db.ts`, and `src/ui/`:
 * dynamically fetches `GET /hub/api/v1/schema` and `GET /hub/api/v1/auth/whoami`
 * over `HubApiClient` and dispatches all `tools/call` requests through the exact
 * same HTTP/Unix-socket Control-Plane API as `t3-hub` CLI.
 */
export class HubMcpStdioServer {
  private readonly client: HubApiClient;
  private readonly allowDestructive: boolean;
  private readonly readOnly: boolean;
  private readonly stdin: NodeJS.ReadableStream;
  private readonly stdout: NodeJS.WritableStream;
  private readonly stderr: NodeJS.WritableStream;

  private cachedTools: Map<string, PermittedToolEntry> | null = null;

  constructor(opts: McpServerOptions) {
    this.client = opts.client;
    this.allowDestructive = opts.allowDestructive === true;
    this.readOnly = opts.readOnly === true;
    this.stdin = opts.stdin ?? process.stdin;
    this.stdout = opts.stdout ?? process.stdout;
    this.stderr = opts.stderr ?? process.stderr;
  }

  private logStderr(msg: string): void {
    this.stderr.write(`[t3-hub-mcp] ${redactString(msg)}\n`);
  }

  private writeFrame(frame: Record<string, unknown>): void {
    this.stdout.write(`${JSON.stringify(frame)}\n`);
  }

  private sendResult(id: string | number | null, result: unknown): void {
    this.writeFrame({ jsonrpc: '2.0', id, result });
  }

  private sendError(
    id: string | number | null,
    code: number,
    message: string,
    data?: unknown,
  ): void {
    this.writeFrame({
      jsonrpc: '2.0',
      id,
      error: {
        code,
        message: redactString(message),
        ...(data !== undefined ? { data } : {}),
      },
    });
  }

  private async loadPermittedTools(forceRefresh = false): Promise<Map<string, PermittedToolEntry>> {
    if (this.cachedTools && !forceRefresh) {
      return this.cachedTools;
    }

    const [schemaDoc, whoami] = await Promise.all([
      this.client.request<CatalogDocument>({ method: 'GET', path: '/hub/api/v1/schema' }),
      this.client.request<WhoAmIResponse>({ method: 'GET', path: '/hub/api/v1/auth/whoami' }),
    ]);

    const grantedScopes = new Set<string>(Array.isArray(whoami.scopes) ? whoami.scopes : []);
    const ops = Array.isArray(schemaDoc.operations) ? schemaDoc.operations : [];
    const permitted = new Map<string, PermittedToolEntry>();

    for (const op of ops) {
      if (!op.mcp?.name) continue;
      if (op.ownerOnly) continue;
      if (op.scope !== 'public' && !grantedScopes.has(op.scope)) continue;
      if (this.readOnly && op.mutating) continue;
      if (!this.allowDestructive && op.destructive) continue;
      permitted.set(op.mcp.name, {
        name: op.mcp.name,
        descriptor: op,
        inputSchema: enrichToolSchema(op),
      });
    }

    this.cachedTools = permitted;
    return permitted;
  }

  public async handleMessage(rawLine: string): Promise<void> {
    // H-27: Enforce 1 MiB line cap even when invoked directly
    if (Buffer.byteLength(rawLine, 'utf8') > MAX_MCP_LINE_BYTES) {
      this.sendError(null, -32600, `Request line exceeds ${MAX_MCP_LINE_BYTES} byte limit`);
      return;
    }
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    let msg: JsonRpcRequest;
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        this.sendError(null, -32600, 'Invalid JSON-RPC request');
        return;
      }
      msg = parsed as JsonRpcRequest;
    } catch {
      this.sendError(null, -32700, 'Parse error');
      return;
    }

    const hasId = msg.id !== undefined;
    const id = msg.id ?? null;
    const method = typeof msg.method === 'string' ? msg.method : '';

    // Notifications (no id) require no response
    if (!hasId) {
      if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
        return;
      }
      return;
    }

    if (!method) {
      this.sendError(id, -32600, 'Missing method');
      return;
    }

    try {
      if (method === 'initialize') {
        const reqVersion =
          typeof msg.params?.['protocolVersion'] === 'string'
            ? msg.params['protocolVersion']
            : SUPPORTED_PROTOCOL_VERSIONS[0];
        const protocolVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(
          reqVersion,
        )
          ? reqVersion
          : SUPPORTED_PROTOCOL_VERSIONS[0];
        this.sendResult(id, {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: 't3-hub',
            version: HUB_VERSION,
          },
        });
        return;
      }

      if (method === 'ping') {
        this.sendResult(id, {});
        return;
      }

      if (method === 'tools/list') {
        const toolsMap = await this.loadPermittedTools();
        const tools = [...toolsMap.values()].map((entry) => ({
          name: entry.name,
          description: entry.descriptor.description,
          inputSchema: entry.inputSchema,
          annotations: entry.descriptor.mcp?.annotations ?? {
            readOnlyHint: !entry.descriptor.mutating,
            destructiveHint: entry.descriptor.destructive,
            idempotentHint: !entry.descriptor.mutating,
            openWorldHint: false,
          },
        }));
        this.sendResult(id, { tools });
        return;
      }

      if (method === 'tools/call') {
        const toolName =
          typeof msg.params?.['name'] === 'string' ? msg.params['name'].trim() : '';
        const rawArgs = msg.params?.['arguments'];
        const args: Record<string, unknown> =
          rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
            ? { ...(rawArgs as Record<string, unknown>) }
            : {};

        if (!toolName) {
          this.sendError(id, -32602, 'tools/call requires params.name');
          return;
        }

        const toolsMap = await this.loadPermittedTools();
        const entry = toolsMap.get(toolName);
        if (!entry) {
          const payload = {
            error: 'tool_not_permitted_or_unknown',
            message: `Tool "${toolName}" is unknown, not permitted for your token scopes, or requires --allow-destructive`,
          };
          this.sendResult(id, {
            content: [{ type: 'text', text: JSON.stringify(payload) }],
            isError: true,
          });
          return;
        }

        // P1-5: Explicitly refuse pairingCodeFile in MCP tool calls (never read arbitrary host files)
        if (entry.descriptor.id === 'env.enroll' && Object.hasOwn(args, 'pairingCodeFile')) {
          const payload = {
            error: 'pairing_code_file_forbidden_in_mcp',
            coreCode: 'VALIDATION',
            message:
              'pairingCodeFile is forbidden in MCP tool calls; pass pairingCode directly (MCP never reads local files)',
          };
          this.sendResult(id, {
            content: [{ type: 'text', text: JSON.stringify(payload) }],
            isError: true,
          });
          return;
        }

        const validation = validateInput(entry.descriptor.inputSchema, args);
        if (!validation.ok) {
          const payload = {
            error: 'invalid_arguments',
            message: validation.message,
          };
          this.sendResult(id, {
            content: [{ type: 'text', text: JSON.stringify(payload) }],
            isError: true,
          });
          return;
        }

        try {
          const result = await this.client.invokeOperation(entry.descriptor, args);
          this.sendResult(id, {
            content: [{ type: 'text', text: JSON.stringify(result) }],
            structuredContent: result,
            isError: false,
          });
        } catch (err) {
          const payload =
            err instanceof HubClientError
              ? {
                  error: err.errorCode,
                  message: redactString(err.message),
                  statusCode: err.statusCode,
                  exitCode: err.exitCode,
                }
              : {
                  error: 'tool_execution_error',
                  message: sanitizeErrorMessage(err),
                };
          this.sendResult(id, {
            content: [{ type: 'text', text: JSON.stringify(payload) }],
            isError: true,
          });
        }
        return;
      }

      this.sendError(id, -32601, `Method not found: ${method}`);
    } catch (err) {
      this.logStderr(`Request ${method} failed: ${sanitizeErrorMessage(err)}`);
      if (err instanceof HubClientError) {
        this.sendError(id, -32000, err.message, {
          error: err.errorCode,
          statusCode: err.statusCode,
          exitCode: err.exitCode,
        });
      } else {
        this.sendError(id, -32603, sanitizeErrorMessage(err));
      }
    }
  }

  public start(): Promise<void> {
    return new Promise<void>((resolve) => {
      // H-27: Bounded-memory newline scanner capping stdio lines at 1 MiB (never OOMs on oversized input)
      let chunks: Buffer[] = [];
      let totalBytes = 0;
      let oversized = false;
      let chain = Promise.resolve();

      const flushLine = () => {
        if (oversized) {
          chunks = [];
          totalBytes = 0;
          oversized = false;
          chain = chain.then(() => {
            this.sendError(null, -32600, `Request line exceeds ${MAX_MCP_LINE_BYTES} byte limit`);
          });
          return;
        }
        if (totalBytes === 0) return;
        const line = Buffer.concat(chunks, totalBytes).toString('utf8').replace(/\r$/, '');
        chunks = [];
        totalBytes = 0;
        chain = chain.then(() => this.handleMessage(line));
      };

      const onData = (data: Buffer | string) => {
        const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
        let offset = 0;
        while (offset < buf.length) {
          const nlIdx = buf.indexOf(0x0a, offset);
          const sliceEnd = nlIdx === -1 ? buf.length : nlIdx;
          const sliceLen = sliceEnd - offset;

          if (!oversized && sliceLen > 0) {
            if (totalBytes + sliceLen > MAX_MCP_LINE_BYTES) {
              oversized = true;
              chunks = [];
              totalBytes = 0;
            } else {
              chunks.push(buf.subarray(offset, sliceEnd));
              totalBytes += sliceLen;
            }
          }

          if (nlIdx !== -1) {
            flushLine();
            offset = nlIdx + 1;
          } else {
            offset = buf.length;
          }
        }
      };

      const onEnd = () => {
        if (oversized || totalBytes > 0) {
          flushLine();
        }
        chain.finally(() => resolve());
      };

      this.stdin.on('data', onData);
      this.stdin.once('end', onEnd);
      this.stdin.once('close', () => {
        chain.finally(() => resolve());
      });
    });
  }
}

export async function runMcpServerFromArgs(
  argv: string[],
  clientOpts: {
    socketPath?: string;
    url?: string;
    tokenFile?: string;
    allowInsecurePerms?: boolean;
    allowLocalAdmin?: boolean;
    allowDestructive?: boolean;
    readOnly?: boolean;
    timeoutMs?: number;
  } = {},
): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: false,
    options: {
      socket: { type: 'string' },
      url: { type: 'string' },
      'hub-url': { type: 'string' },
      'token-file': { type: 'string' },
      'allow-insecure-perms': { type: 'boolean' },
      'allow-local-admin': { type: 'boolean' },
      'timeout-ms': { type: 'string' },
      'allow-destructive': { type: 'boolean' },
      'read-only': { type: 'boolean' },
    },
  });

  const allowLocalAdmin = values['allow-local-admin'] === true || clientOpts.allowLocalAdmin === true;
  const timeoutRaw =
    typeof values['timeout-ms'] === 'string' ? Number.parseInt(values['timeout-ms'], 10) : undefined;
  const client = HubApiClient.fromOptions({
    socketPath: (typeof values['socket'] === 'string' ? values['socket'] : undefined) ?? clientOpts.socketPath,
    url:
      (typeof values['hub-url'] === 'string' ? values['hub-url'] : undefined) ??
      (typeof values['url'] === 'string' ? values['url'] : undefined) ??
      clientOpts.url,
    tokenFile: (typeof values['token-file'] === 'string' ? values['token-file'] : undefined) ?? clientOpts.tokenFile,
    allowInsecurePerms: values['allow-insecure-perms'] === true || clientOpts.allowInsecurePerms === true,
    allowAutoAdminSocket: allowLocalAdmin,
    timeoutMs: timeoutRaw ?? clientOpts.timeoutMs,
  });

  // P2-8: Refuse local-admin Unix socket transport in MCP unless --allow-local-admin is explicitly passed
  if (client.transport.kind === 'unix' && !allowLocalAdmin) {
    throw new HubClientError(
      'mcp_local_admin_disabled',
      'MCP refuses local-admin Unix socket (admin.sock) unless --allow-local-admin is explicitly passed. Use --url and --token-file for scoped agent access.',
      2,
    );
  }

  const server = new HubMcpStdioServer({
    client,
    allowDestructive: values['allow-destructive'] === true || clientOpts.allowDestructive === true,
    readOnly: values['read-only'] === true || clientOpts.readOnly === true,
  });

  await server.start();
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  runMcpServerFromArgs(process.argv.slice(2))
    .then((code) => {
      process.exit(code);
    })
    .catch((err) => {
      const code = err instanceof HubClientError ? err.exitCode : 1;
      process.stderr.write(`[t3-hub-mcp] fatal: ${sanitizeErrorMessage(err)}\n`);
      process.exit(code);
    });
}
