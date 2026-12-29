/**
 * Zero-dependency HuJSON-lite parser for t3-hub Meshing Policy v1A.
 *
 * Supports standard JSON plus:
 * - Single-line comments (`// ...`)
 * - Block comments (`/* ... *\/`)
 * - Trailing commas before `]` or `}`
 *
 * Preserves 1:1 line and column offsets when stripping comments and trailing commas
 * by replacing stripped bytes with ASCII spaces while keeping `\n` intact, so
 * syntax errors report exact `line:col` positions in the original raw HuJSON source.
 */

export const MAX_POLICY_BYTES = 256 * 1024; // 256 KiB

export interface HuJsonLocation {
  line: number;
  col: number;
  offset: number;
}

export class HuJsonSyntaxError extends Error {
  public readonly code: string;
  public readonly line: number;
  public readonly col: number;
  public readonly offset: number;

  constructor(message: string, loc: HuJsonLocation, code = 'hujson_syntax_error') {
    super(`${message} (line ${loc.line}, col ${loc.col})`);
    this.name = 'HuJsonSyntaxError';
    this.code = code;
    this.line = loc.line;
    this.col = loc.col;
    this.offset = loc.offset;
  }
}

export function offsetToLineCol(source: string, offset: number): HuJsonLocation {
  const clamped = Math.max(0, Math.min(offset, source.length));
  let line = 1;
  let col = 1;
  for (let i = 0; i < clamped; i += 1) {
    if (source.charCodeAt(i) === 10) {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
  }
  return { line, col, offset: clamped };
}

/**
 * Strips `//` comments, `/* ... *\/` comments, and trailing commas before `}` / `]`
 * while preserving exact line & column positions for every remaining character.
 */
export function stripHuJsonToJson(rawSource: string): string {
  const len = rawSource.length;
  const chars = new Array<string>(len);
  let i = 0;
  let line = 1;
  let col = 1;

  while (i < len) {
    const ch = rawSource[i]!;

    // Double-quoted JSON string: copy verbatim (preserving // and /* inside strings)
    if (ch === '"') {
      const startLoc: HuJsonLocation = { line, col, offset: i };
      chars[i] = '"';
      i += 1;
      col += 1;
      let closed = false;
      while (i < len) {
        const sc = rawSource[i]!;
        if (sc === '\n' || sc === '\r') {
          throw new HuJsonSyntaxError('Unterminated string literal', startLoc);
        }
        chars[i] = sc;
        i += 1;
        col += 1;
        if (sc === '\\') {
          if (i >= len) {
            throw new HuJsonSyntaxError('Unterminated escape sequence in string', {
              line,
              col,
              offset: i,
            });
          }
          const next = rawSource[i]!;
          if (next === '\n' || next === '\r') {
            throw new HuJsonSyntaxError('Invalid line break in string escape', {
              line,
              col,
              offset: i,
            });
          }
          chars[i] = next;
          i += 1;
          col += 1;
          continue;
        }
        if (sc === '"') {
          closed = true;
          break;
        }
      }
      if (!closed) {
        throw new HuJsonSyntaxError('Unterminated string literal', startLoc);
      }
      continue;
    }

    // Single-line comment // ...
    if (ch === '/' && i + 1 < len && rawSource[i + 1] === '/') {
      chars[i] = ' ';
      chars[i + 1] = ' ';
      i += 2;
      col += 2;
      while (i < len) {
        const cc = rawSource[i]!;
        if (cc === '\n') {
          chars[i] = '\n';
          i += 1;
          line += 1;
          col = 1;
          break;
        }
        if (cc === '\r') {
          chars[i] = '\r';
          i += 1;
          col += 1;
          continue;
        }
        chars[i] = ' ';
        i += 1;
        col += 1;
      }
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && i + 1 < len && rawSource[i + 1] === '*') {
      const startLoc: HuJsonLocation = { line, col, offset: i };
      chars[i] = ' ';
      chars[i + 1] = ' ';
      i += 2;
      col += 2;
      let closed = false;
      while (i < len) {
        const cc = rawSource[i]!;
        if (cc === '*' && i + 1 < len && rawSource[i + 1] === '/') {
          chars[i] = ' ';
          chars[i + 1] = ' ';
          i += 2;
          col += 2;
          closed = true;
          break;
        }
        if (cc === '\n') {
          chars[i] = '\n';
          i += 1;
          line += 1;
          col = 1;
        } else if (cc === '\r') {
          chars[i] = '\r';
          i += 1;
          col += 1;
        } else {
          chars[i] = ' ';
          i += 1;
          col += 1;
        }
      }
      if (!closed) {
        throw new HuJsonSyntaxError('Unterminated block comment', startLoc);
      }
      continue;
    }

    chars[i] = ch;
    i += 1;
    if (ch === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
  }

  // Second pass: remove trailing commas before `}` or `]` outside strings, replacing `,` with `' '`.
  // P2-2: Only strip a comma that immediately follows a value/closing delimiter — NEVER a lone
  // leading comma like `[,]` or `{,}` or double comma `[1,,]`!
  let inString = false;
  let escaped = false;
  let lastNonWs = '';
  for (let idx = 0; idx < len; idx += 1) {
    const c = chars[idx]!;
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (c === '\\') {
        escaped = true;
      } else if (c === '"') {
        inString = false;
        lastNonWs = '"';
      }
      continue;
    }
    if (c === '"') {
      inString = true;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      continue;
    }
    if (c === ',') {
      const precededByDelimiter =
        lastNonWs === '' || lastNonWs === '{' || lastNonWs === '[' || lastNonWs === ',' || lastNonWs === ':';
      if (!precededByDelimiter) {
        let look = idx + 1;
        while (look < len) {
          const lc = chars[look]!;
          if (lc === ' ' || lc === '\t' || lc === '\n' || lc === '\r') {
            look += 1;
            continue;
          }
          if (lc === '}' || lc === ']') {
            chars[idx] = ' ';
          }
          break;
        }
      }
      lastNonWs = chars[idx] === ' ' ? lastNonWs : ',';
      continue;
    }
    lastNonWs = c;
  }

  return chars.join('');
}

const MAX_LOCATOR_DEPTH = 64;
const VALID_JSON_ESCAPES = new Set(['"', '\\', '/', 'b', 'f', 'n', 'r', 't']);

/**
 * Deterministic lightweight JSON parser used ONLY on the error path when native
 * `JSON.parse` fails (modern V8 omits byte offsets from `SyntaxError.message`).
 * Because `stripHuJsonToJson` preserves exact 1:1 offsets, returning the failing
 * offset gives exact `(line, col)` in the original raw HuJSON source.
 * Bounded recursion depth (MAX_LOCATOR_DEPTH) prevents RangeError stack overflow on
 * deeply nested adversarial inputs (P2-2).
 */
function locateJsonSyntaxErrorOffset(jsonText: string): number {
  const len = jsonText.length;
  let i = 0;

  const skipWs = () => {
    while (i < len) {
      const c = jsonText.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) i += 1;
      else break;
    }
  };

  const parseString = (): boolean => {
    if (jsonText[i] !== '"') return false;
    i += 1;
    while (i < len) {
      const c = jsonText[i]!;
      if (c === '\\') {
        const esc = jsonText[i + 1];
        if (!esc) return false;
        if (esc === 'u') {
          const hex = jsonText.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) return false;
          i += 6;
          continue;
        }
        if (!VALID_JSON_ESCAPES.has(esc)) return false;
        i += 2;
        continue;
      }
      if (c === '"') {
        i += 1;
        return true;
      }
      if (c.charCodeAt(0) < 0x20) return false;
      i += 1;
    }
    return false;
  };

  const parseValue = (depth: number): boolean => {
    if (depth > MAX_LOCATOR_DEPTH) return false;
    skipWs();
    if (i >= len) return false;
    const ch = jsonText[i]!;
    if (ch === '{') {
      i += 1;
      skipWs();
      if (jsonText[i] === '}') {
        i += 1;
        return true;
      }
      while (i < len) {
        skipWs();
        if (!parseString()) return false;
        skipWs();
        if (jsonText[i] !== ':') return false;
        i += 1;
        if (!parseValue(depth + 1)) return false;
        skipWs();
        if (jsonText[i] === ',') {
          i += 1;
          continue;
        }
        if (jsonText[i] === '}') {
          i += 1;
          return true;
        }
        return false;
      }
      return false;
    }
    if (ch === '[') {
      i += 1;
      skipWs();
      if (jsonText[i] === ']') {
        i += 1;
        return true;
      }
      while (i < len) {
        if (!parseValue(depth + 1)) return false;
        skipWs();
        if (jsonText[i] === ',') {
          i += 1;
          continue;
        }
        if (jsonText[i] === ']') {
          i += 1;
          return true;
        }
        return false;
      }
      return false;
    }
    if (ch === '"') return parseString();
    if (ch === 't' && jsonText.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (ch === 'f' && jsonText.startsWith('false', i)) {
      i += 5;
      return true;
    }
    if (ch === 'n' && jsonText.startsWith('null', i)) {
      i += 4;
      return true;
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(jsonText.slice(i));
    if (numMatch) {
      i += numMatch[0].length;
      return true;
    }
    return false;
  };

  if (!parseValue(0)) return i;
  skipWs();
  return i;
}

function extractJsonParseErrorLocation(rawSource: string, jsonText: string, err: unknown): HuJsonLocation {
  const msg = err instanceof Error ? err.message : String(err);

  // V8 format with explicit line/column if present
  const lineColMatch = /\(line\s+(\d+)\s+column\s+(\d+)\)/i.exec(msg);
  if (lineColMatch?.[1] && lineColMatch[2]) {
    const line = Math.max(1, Number.parseInt(lineColMatch[1], 10));
    const col = Math.max(1, Number.parseInt(lineColMatch[2], 10));
    let curLine = 1;
    let offset = 0;
    while (offset < rawSource.length && curLine < line) {
      if (rawSource.charCodeAt(offset) === 10) curLine += 1;
      offset += 1;
    }
    offset = Math.min(rawSource.length, offset + Math.max(0, col - 1));
    return { line, col, offset };
  }

  // V8 older format with explicit byte position if present
  const posMatch = /position\s+(\d+)/i.exec(msg);
  if (posMatch?.[1]) {
    const offset = Number.parseInt(posMatch[1], 10);
    return offsetToLineCol(rawSource, offset);
  }

  // Deterministic locator for modern V8 (Node 22+/26+) where JSON.parse omits offset
  const locatedOffset = locateJsonSyntaxErrorOffset(jsonText);
  return offsetToLineCol(rawSource, locatedOffset);
}

export function parseHuJson(
  rawSource: string,
  opts: { maxBytes?: number } = {},
): unknown {
  if (typeof rawSource !== 'string') {
    throw new HuJsonSyntaxError('Policy source must be a string', { line: 1, col: 1, offset: 0 });
  }
  const maxBytes = opts.maxBytes ?? MAX_POLICY_BYTES;
  const byteLen = Buffer.byteLength(rawSource, 'utf8');
  if (byteLen > maxBytes) {
    throw new HuJsonSyntaxError(
      `Policy source exceeds maximum size of ${maxBytes} bytes (${byteLen} bytes)`,
      { line: 1, col: 1, offset: 0 },
      'policy_size_limit_exceeded',
    );
  }

  const stripped = stripHuJsonToJson(rawSource);
  if (stripped.trim().length === 0) {
    throw new HuJsonSyntaxError('Policy source is empty', { line: 1, col: 1, offset: 0 });
  }

  try {
    return JSON.parse(stripped) as unknown;
  } catch (err) {
    const loc = extractJsonParseErrorLocation(rawSource, stripped, err);
    const rawMsg = err instanceof Error ? err.message : 'Invalid JSON syntax';
    const cleanedMsg = rawMsg.replace(/\s*\(line\s+\d+\s+column\s+\d+\)\s*$/i, '');
    throw new HuJsonSyntaxError(cleanedMsg, loc);
  }
}
