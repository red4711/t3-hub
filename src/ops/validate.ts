import type { JsonSchema, JsonSchemaType } from './types.ts';

export type ValidationResult = { ok: true } | { ok: false; message: string };

function matchesSingleType(value: unknown, type: JsonSchemaType): boolean {
  switch (type) {
    case 'null':
      return value === null;
    case 'boolean':
      return typeof value === 'boolean';
    case 'string':
      return typeof value === 'string';
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'array':
      return Array.isArray(value);
    case 'object':
      return value !== null && typeof value === 'object' && !Array.isArray(value);
  }
}

function validateNode(schema: JsonSchema, value: unknown, pathStr: string): ValidationResult {
  if (schema.type !== undefined) {
    const allowed = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowed.some((t) => matchesSingleType(value, t))) {
      return {
        ok: false,
        message: `${pathStr} must be of type ${allowed.join(' | ')}`,
      };
    }
  }

  if (schema.enum !== undefined) {
    if (!schema.enum.includes(value)) {
      return {
        ok: false,
        message: `${pathStr} must be one of: ${schema.enum.map(String).join(', ')}`,
      };
    }
  }

  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      return { ok: false, message: `${pathStr} must be at least ${schema.minLength} characters` };
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      return { ok: false, message: `${pathStr} must be at most ${schema.maxLength} characters` };
    }
    if (schema.pattern !== undefined) {
      const re = new RegExp(schema.pattern);
      if (!re.test(value)) {
        return { ok: false, message: `${pathStr} does not match pattern ${schema.pattern}` };
      }
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      return { ok: false, message: `${pathStr} must be >= ${schema.minimum}` };
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      return { ok: false, message: `${pathStr} must be <= ${schema.maximum}` };
    }
  }

  if (Array.isArray(value) && schema.items) {
    for (let i = 0; i < value.length; i++) {
      const itemRes = validateNode(schema.items, value[i], `${pathStr}[${i}]`);
      if (!itemRes.ok) return itemRes;
    }
  }

  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    if (schema.required) {
      for (const reqKey of schema.required) {
        if (obj[reqKey] === undefined) {
          return { ok: false, message: `Missing required field "${reqKey}"` };
        }
      }
    }
    if (schema.properties) {
      for (const [k, propSchema] of Object.entries(schema.properties)) {
        if (obj[k] !== undefined) {
          const propRes = validateNode(propSchema, obj[k], pathStr ? `${pathStr}.${k}` : k);
          if (!propRes.ok) return propRes;
        }
      }
    }
    if (schema.additionalProperties === false && schema.properties) {
      for (const k of Object.keys(obj)) {
        if (!Object.hasOwn(schema.properties, k)) {
          return { ok: false, message: `Unknown field "${k}"` };
        }
      }
    } else if (
      schema.additionalProperties &&
      typeof schema.additionalProperties === 'object' &&
      schema.properties
    ) {
      for (const [k, v] of Object.entries(obj)) {
        if (!Object.hasOwn(schema.properties, k)) {
          const addRes = validateNode(
            schema.additionalProperties,
            v,
            pathStr ? `${pathStr}.${k}` : k,
          );
          if (!addRes.ok) return addRes;
        }
      }
    }
  }

  return { ok: true };
}

export const OVERRIDE_MIN_DURATION_MS = 60_000; // 1 minute
export const OVERRIDE_MAX_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

const OVERRIDE_DURATION_RE = /^(\d+)(m|h|d)$/i;
const ISO_8601_TIMESTAMP_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

export function parseOverrideDurationMs(raw: string): number | null {
  const trimmed = raw.trim();
  const match = OVERRIDE_DURATION_RE.exec(trimmed);
  if (!match) return null;
  const amount = Number.parseInt(match[1]!, 10);
  const unit = match[2]!.toLowerCase();
  if (!Number.isFinite(amount) || amount <= 0) return null;
  const unitMs =
    unit === 'm'
      ? 60_000
      : unit === 'h'
        ? 3_600_000
        : 86_400_000;
  const totalMs = amount * unitMs;
  if (
    !Number.isFinite(totalMs) ||
    totalMs < OVERRIDE_MIN_DURATION_MS ||
    totalMs > OVERRIDE_MAX_DURATION_MS
  ) {
    return null;
  }
  return totalMs;
}

export type OverrideExpiryValidationResult =
  | { ok: true; overrideExpiresAt: string | null }
  | { ok: false; code: 'invalid_override_duration'; message: string };

/**
 * Validates optional time-boxed mesh edge override expiry (`expiresIn` OR `expiresAt`, never both).
 * Enforces min 1m and max 7d for `expiresIn`, and strictly future + <= 7d for ISO-8601 `expiresAt`.
 * Rejects expiry fields when clearing an override (`hasAccessOverride === false`).
 */
export function validateOverrideExpiryInput(params: {
  hasAccessOverride: boolean;
  expiresIn?: unknown;
  expiresAt?: unknown;
  nowMs?: number;
}): OverrideExpiryValidationResult {
  const hasExpiresIn =
    params.expiresIn !== undefined && params.expiresIn !== null && params.expiresIn !== '';
  const hasExpiresAt =
    params.expiresAt !== undefined && params.expiresAt !== null && params.expiresAt !== '';

  if (!hasExpiresIn && !hasExpiresAt) {
    return { ok: true, overrideExpiresAt: null };
  }

  if (!params.hasAccessOverride) {
    return {
      ok: false,
      code: 'invalid_override_duration',
      message: 'expiresIn/expiresAt can only be specified when setting a non-null accessOverride',
    };
  }

  if (hasExpiresIn && hasExpiresAt) {
    return {
      ok: false,
      code: 'invalid_override_duration',
      message: 'Specify either expiresIn or expiresAt, not both',
    };
  }

  const nowMs = params.nowMs ?? Date.now();

  if (hasExpiresIn) {
    if (typeof params.expiresIn !== 'string') {
      return {
        ok: false,
        code: 'invalid_override_duration',
        message: 'expiresIn must be a duration string like "30m", "2h", "8h", "24h", or "7d" (min 1m, max 7d)',
      };
    }
    const ms = parseOverrideDurationMs(params.expiresIn);
    if (ms === null) {
      return {
        ok: false,
        code: 'invalid_override_duration',
        message: `Invalid expiresIn "${params.expiresIn}": expected <n><m|h|d> between 1m and 7d`,
      };
    }
    return {
      ok: true,
      overrideExpiresAt: new Date(nowMs + ms).toISOString(),
    };
  }

  if (typeof params.expiresAt !== 'string') {
    return {
      ok: false,
      code: 'invalid_override_duration',
      message: 'expiresAt must be an ISO-8601 timestamp string in the future (max 7d)',
    };
  }
  const trimmedIso = params.expiresAt.trim();
  if (!ISO_8601_TIMESTAMP_RE.test(trimmedIso)) {
    return {
      ok: false,
      code: 'invalid_override_duration',
      message: `Invalid expiresAt "${trimmedIso}": must be a valid ISO-8601 timestamp with timezone`,
    };
  }
  const parsedMs = Date.parse(trimmedIso);
  if (Number.isNaN(parsedMs)) {
    return {
      ok: false,
      code: 'invalid_override_duration',
      message: `Invalid expiresAt "${trimmedIso}": unparseable timestamp`,
    };
  }
  const deltaMs = parsedMs - nowMs;
  if (deltaMs <= 0 || deltaMs > OVERRIDE_MAX_DURATION_MS) {
    return {
      ok: false,
      code: 'invalid_override_duration',
      message: 'expiresAt must be in the future and at most 7d from now',
    };
  }
  return {
    ok: true,
    overrideExpiresAt: new Date(parsedMs).toISOString(),
  };
}

export function validateInput(schema: JsonSchema, input: unknown): ValidationResult {
  return validateNode(schema, input, 'input');
}
