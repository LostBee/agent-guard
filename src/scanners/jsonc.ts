import { stripBom } from './fs-utils.js';

/**
 * Strips `//` line comments, `/* ... *\/` block comments, and trailing commas
 * outside JSON string literals while preserving exact newline counts so 1-based
 * line numbers remain accurate.
 */
export function stripJsonComments(input: string): string {
  const { content } = stripBom(input);
  const len = content.length;
  let out = '';
  let i = 0;
  let inString = false;

  // Pass 1: strip // and /* */ comments while preserving all \r and \n characters
  while (i < len) {
    const ch = content[i]!;
    const next = i + 1 < len ? content[i + 1] : '';

    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < len) {
        out += content[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    // Single-line comment
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && content[i] !== '\n' && content[i] !== '\r') {
        i += 1;
      }
      continue;
    }

    // Multi-line block comment: preserve newlines so line numbers stay exact
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len) {
        const c = content[i]!;
        if (c === '*' && i + 1 < len && content[i + 1] === '/') {
          i += 2;
          break;
        }
        if (c === '\n' || c === '\r') {
          out += c;
        }
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  // Pass 2: remove trailing commas before `}` or `]` outside string literals
  const pass2Len = out.length;
  let cleaned = '';
  let j = 0;
  inString = false;

  while (j < pass2Len) {
    const ch = out[j]!;

    if (inString) {
      cleaned += ch;
      if (ch === '\\' && j + 1 < pass2Len) {
        cleaned += out[j + 1]!;
        j += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      j += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      cleaned += ch;
      j += 1;
      continue;
    }

    if (ch === ',') {
      // Look ahead past whitespace to see if next non-whitespace token is `}` or `]`
      let k = j + 1;
      while (k < pass2Len) {
        const ws = out[k]!;
        if (ws === ' ' || ws === '\t' || ws === '\r' || ws === '\n') {
          k += 1;
        } else {
          break;
        }
      }
      const nextToken = k < pass2Len ? out[k] : '';
      if (nextToken === '}' || nextToken === ']') {
        // Omit the trailing comma, preserving all following whitespace/newlines
        j += 1;
        continue;
      }
    }

    cleaned += ch;
    j += 1;
  }

  return cleaned;
}

export function parseJsonc<T = unknown>(
  input: string,
): { ok: true; value: T } | { ok: false; error: string } {
  try {
    const stripped = stripJsonComments(input);
    const value = JSON.parse(stripped) as T;
    return { ok: true, value };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
