import { RedactedError, sanitizeErrorMessage } from '../redact.ts';

export const AGENT_SCOPES = [
  'read',
  'env:write',
  'mesh:operate',
  'worker:manage',
  'onboard:create',
  'security:revoke',
  'security:lockdown',
  'token:admin',
] as const;

export type AgentScope = (typeof AGENT_SCOPES)[number];

export const SCOPE_PRESETS: Readonly<Record<string, readonly AgentScope[]>> = {
  readonly: ['read'],
  orchestrator: ['read', 'env:write', 'mesh:operate', 'worker:manage'],
  'incident-responder': ['read', 'security:revoke', 'security:lockdown'],
};

export type ActorKind = 'passkey' | 'agent-token' | 'local-admin';

export interface Actor {
  kind: ActorKind;
  id: string;
  subject?: string;
  label?: string;
  nodeName?: string;
  scopes?: readonly AgentScope[];
  /**
   * For `passkey` actors: true when backed by a verified WebAuthn passkey session,
   * false for unauthenticated requests (which receive zero operational scopes).
   */
  authenticated?: boolean;
  sessionId?: string;
  sessionKind?: 'browser' | 'cli';
  elevatedUntil?: string | null;
  isElevated?: boolean;
  tokenId?: string;
  nodeStableId?: string;
  peerIp?: string;
}

export type CoreErrorCode =
  | 'VALIDATION'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'UPSTREAM_ERROR';

const CORE_ERROR_HTTP_STATUS: Readonly<Record<CoreErrorCode, number>> = {
  VALIDATION: 400,
  UNAUTHORIZED: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
  UPSTREAM_ERROR: 502,
};

export class CoreError extends RedactedError {
  public readonly coreCode: CoreErrorCode;
  public readonly retryAfterSeconds?: number;
  public readonly details?: Record<string, unknown>;

  constructor(
    coreCode: CoreErrorCode,
    code: string,
    message: string,
    statusCode?: number,
    upstreamStatus?: number,
    retryAfterSeconds?: number,
    details?: Record<string, unknown>,
  ) {
    super(code, message, statusCode ?? CORE_ERROR_HTTP_STATUS[coreCode], upstreamStatus);
    this.name = 'CoreError';
    this.coreCode = coreCode;
    if (retryAfterSeconds !== undefined) {
      this.retryAfterSeconds = retryAfterSeconds;
    }
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export function httpStatusToCoreErrorCode(status: number): CoreErrorCode {
  if (status === 401) return 'UNAUTHORIZED';
  if (status === 403) return 'FORBIDDEN';
  if (status === 404) return 'NOT_FOUND';
  if (status === 409) return 'CONFLICT';
  if (status >= 400 && status < 500) return 'VALIDATION';
  return 'UPSTREAM_ERROR';
}

export function toCoreError(err: unknown): CoreError {
  if (err instanceof CoreError) return err;
  if (err instanceof RedactedError) {
    return new CoreError(
      httpStatusToCoreErrorCode(err.statusCode),
      err.code,
      err.message,
      err.statusCode,
      err.upstreamStatus,
    );
  }
  if (err && typeof err === 'object' && (err as { name?: unknown }).name === 'UrlGuardError') {
    const uge = err as { code?: unknown; message?: unknown };
    return new CoreError(
      'VALIDATION',
      typeof uge.code === 'string' ? uge.code : 'url_guard_denied',
      typeof uge.message === 'string' ? uge.message : 'URL validation failed',
      400,
    );
  }
  return new CoreError('UPSTREAM_ERROR', 'internal_error', sanitizeErrorMessage(err), 500);
}

export type JsonSchemaType = 'object' | 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'null';

export interface JsonSchema {
  type?: JsonSchemaType | readonly JsonSchemaType[];
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: readonly string[];
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  enum?: readonly unknown[];
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  pattern?: string;
}

export interface OperationHttpBinding {
  method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  path: string;
  legacyAliases?: ReadonlyArray<{ method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'; path: string }>;
  successStatus: 200 | 201;
  pathParams?: readonly string[];
  queryParams?: readonly string[];
}

export interface OperationMcpMetadata {
  name: string;
  annotations: {
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
}

export interface OperationDescriptor {
  id: string;
  summary: string;
  description: string;
  scope: AgentScope | 'public';
  ownerOnly?: boolean;
  stepUpRequired?: boolean;
  mutating: boolean;
  destructive: boolean;
  supportsDryRun: boolean;
  http: OperationHttpBinding;
  mcp?: OperationMcpMetadata;
  inputSchema: JsonSchema;
}

export interface DryRunResult {
  dryRun: true;
  operationId: string;
  valid: true;
  target: string | null;
  plan: {
    summary: string;
    changes?: Record<string, unknown>;
    warnings: string[];
  };
}

export type OperationHandler<TResult = unknown> = (
  actor: Actor,
  input: Record<string, unknown>,
) => Promise<TResult> | TResult;

export interface OperationSpec<TResult = unknown> {
  descriptor: OperationDescriptor;
  preValidate?: (input: Record<string, unknown>) => void;
  handler: OperationHandler<TResult>;
  dryRunHandler?: (
    actor: Actor,
    input: Record<string, unknown>,
  ) => Promise<DryRunResult | unknown> | DryRunResult | unknown;
}

export interface CatalogDocument {
  schemaVersion: string;
  hubVersion: string;
  auth: {
    scopes: readonly AgentScope[];
    presets: Readonly<Record<string, readonly AgentScope[]>>;
  };
  operations: readonly OperationDescriptor[];
}
