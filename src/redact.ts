const SENSITIVE_KEY_RE =
  /^(?:access[_-]?token|refresh[_-]?token|subject[_-]?token|id[_-]?token|pairing[_-]?code|credential|dpop|dpop[_-]?proof|authorization|cookie|set-cookie|ticket|enroll[_-]?ticket|x-t3-hub-enroll-ticket|ws[_-]?ticket|join[_-]?token|leave[_-]?token|agent[_-]?token|session[_-]?token|csrf[_-]?token|verifier|raw[_-]?token|bootstrap[_-]?token|master[_-]?key(?:[_-]?base64)?|private[_-]?jwk|dpop_private_jwk(?:_enc)?|dpop_access_token(?:_enc)?|password|passphrase|backup[_-]?passphrase|wrapping[_-]?key|secret|token|d)$/i;

// Matches 3-part JWS/JWTs (e.g. DPoP proofs) or 2-part T3 HMAC tokens starting with base64url JSON ("eyJ...")
const JWT_OR_HMAC_TOKEN_RE =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{8,})?\b/g;

// Matches t3-hub agent, CLI session & worker tokens
const AGENT_TOKEN_RE = /\bt3h_[0-9a-f]{16}\.[A-Za-z0-9_-]{20,}\b/g;
const CLI_SESSION_TOKEN_RE = /\bt3s_[A-Za-z0-9_-]{20,}\b/g;
const WORKER_LEAVE_TOKEN_RE = /t3wl_[A-Za-z0-9_-]{8,}/g;
const WORKER_TOKEN_RE = /t3w_[A-Za-z0-9_-]{8,}/g;

// Matches Authorization header values in raw strings (including ANSI-prefixed logs)
const AUTH_HEADER_VALUE_RE =
  /(^|[\s"':=]|(?:\x1B\[[0-9;]*[A-Za-z]))(DPoP|Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi;

// Matches Enroll-Once ticket header values and #t= URL fragments
const ENROLL_TICKET_HEADER_RE =
  /\b(x-t3-hub-enroll-ticket)\s*[:=]\s*[^\s,"'\}]+/gi;
const ENROLL_FRAGMENT_RE = /([#&]t=)[^&\s"'#]+/gi;

// Matches query params carrying credentials
const SENSITIVE_QUERY_RE =
  /([?&](?:wsTicket|dpop|token|code|credential|pairingCode|ticket)=)[^&\s"']+/gi;

// Matches JSON key/value fragments for secret keys inside raw error strings
const JSON_SECRET_FIELD_RE =
  /("(?:access_token|subject_token|pairingCode|credential|ticket|enrollTicket|dpop|joinToken|join_token|leaveToken|leave_token|agentToken|rawToken|d)"\s*:\s*")[^"]+(")/gi;

export function redactString(input: string): string {
  return input
    .replace(AGENT_TOKEN_RE, '[REDACTED_AGENT_TOKEN]')
    .replace(CLI_SESSION_TOKEN_RE, '[REDACTED_CLI_SESSION_TOKEN]')
    .replace(WORKER_LEAVE_TOKEN_RE, '[REDACTED_WORKER_LEAVE_TOKEN]')
    .replace(WORKER_TOKEN_RE, '[REDACTED_WORKER_TOKEN]')
    .replace(JWT_OR_HMAC_TOKEN_RE, '[REDACTED_TOKEN]')
    .replace(AUTH_HEADER_VALUE_RE, '$1$2 [REDACTED]')
    .replace(ENROLL_TICKET_HEADER_RE, '$1: [REDACTED]')
    .replace(ENROLL_FRAGMENT_RE, '$1[REDACTED]')
    .replace(SENSITIVE_QUERY_RE, '$1[REDACTED]')
    .replace(JSON_SECRET_FIELD_RE, '$1[REDACTED]$2');
}

export function redactValue(value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (depth > 10) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactString(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return `[BINARY:${value.byteLength}B]`;
  }
  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactString(value.message),
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, depth + 1, seen));
  }
  if (typeof value === 'object') {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = redactValue(val, depth + 1, seen);
      }
    }
    return out;
  }
  return String(value);
}

export function sanitizeErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    return redactString(err.message);
  }
  if (typeof err === 'string') {
    return redactString(err);
  }
  try {
    return redactString(JSON.stringify(redactValue(err)));
  } catch {
    return 'Unknown error';
  }
}

export class RedactedError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly upstreamStatus?: number;
  public readonly oauthError?: string;

  constructor(
    code: string,
    message: string,
    statusCode = 500,
    upstreamStatus?: number,
    oauthError?: string,
  ) {
    super(redactString(message));
    this.name = 'RedactedError';
    this.code = code;
    this.statusCode = statusCode;
    if (upstreamStatus !== undefined) {
      this.upstreamStatus = upstreamStatus;
    }
    if (oauthError !== undefined) {
      this.oauthError = oauthError;
    }
  }
}

const MAX_SHORT_ERROR_LEN = 120;

/**
 * Formats an error into a concise structured short reason code (+ HTTP status when available,
 * <= 120 chars), NEVER storing raw upstream HTTP response bodies in DB `last_error` columns
 * (Claude Red-Team Bug 4).
 */
export function formatShortErrorCode(err: unknown): string {
  if (err && typeof err === 'object') {
    const obj = err as {
      name?: unknown;
      code?: unknown;
      upstreamStatus?: unknown;
      message?: unknown;
    };
    const name = typeof obj.name === 'string' ? obj.name : '';
    const code = typeof obj.code === 'string' ? obj.code : '';
    const upstreamStatus =
      typeof obj.upstreamStatus === 'number' && Number.isInteger(obj.upstreamStatus)
        ? obj.upstreamStatus
        : null;

    if (name === 'TimeoutError' || name === 'AbortError' || code === 'ETIMEDOUT' || code === 'rpc_timeout' || code === 'rpc_stream_timeout') {
      return 'timeout';
    }

    if (name === 'UrlGuardError') {
      if (
        code === 'ip_hard_denied' ||
        code === 'ip_operator_denied' ||
        code === 'non_tailnet_ip' ||
        code === 'non_public_ip' ||
        code === 'dns_lookup_failed' ||
        code === 'dns_empty'
      ) {
        return `dns_denied:${code}`.slice(0, MAX_SHORT_ERROR_LEN);
      }
      return (code || 'url_guard_denied').slice(0, MAX_SHORT_ERROR_LEN);
    }

    if (upstreamStatus !== null) {
      return `upstream_http_${upstreamStatus}`;
    }

    if (code) {
      const normalized = code.toLowerCase().replace(/[^a-z0-9_:-]+/g, '_');
      if (normalized.length > 0) {
        return normalized.slice(0, MAX_SHORT_ERROR_LEN);
      }
    }

    if (typeof obj.message === 'string') {
      const m = obj.message;
      if (/timed?\s*out|timeout|aborted/i.test(m)) return 'timeout';
      const httpMatch = /\bHTTP\s+(\d{3})\b/i.exec(m);
      if (httpMatch?.[1]) return `upstream_http_${httpMatch[1]}`;
      if (/ECONNREFUSED/i.test(m)) return 'network_econnrefused';
      if (/ENOTFOUND/i.test(m)) return 'dns_denied';
      if (/EHOSTUNREACH|ENETUNREACH/i.test(m)) return 'network_unreachable';
      if (/ECONNRESET/i.test(m)) return 'network_econnreset';
      if (/certificate|CERT_|TLS|SSL/i.test(m)) return 'tls_error';
    }
  }

  if (typeof err === 'string') {
    const clean = err.trim().replace(/\s+/g, '_').replace(/[^a-zA-Z0-9_:-]+/g, '');
    if (clean.length > 0 && clean.length <= MAX_SHORT_ERROR_LEN) {
      return clean;
    }
  }

  return 'upstream_error';
}
