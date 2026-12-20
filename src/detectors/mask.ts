import { createHash } from 'node:crypto';

const PEM_HEADER_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/;
const DB_URI_RE =
  /^((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/)([^:@/\s]*):([^@\s]+)@(.+)$/i;
const PREFIX_RE = /^[A-Za-z][A-Za-z0-9]{1,7}(?:[-_][A-Za-z0-9]{1,7}){0,2}[-_]/;

/**
 * Strictly masks a raw secret value according to §5.1 masking invariants:
 * - PEM private keys: preserve header line prefix up to PRIVATE KEY----- + " [REDACTED]"
 * - Database URIs: mask password portion only (scheme://user:****@host)
 * - Short secrets (<= 8 chars): '*'.repeat(Math.max(4, len))
 * - Medium secrets (9..15 chars): first 2 + '...' + last 2
 * - Long secrets (>= 16 chars): at most min(prefixEnd, 8) (or 4 without recognizable prefix)
 *   + '...' + last 4, enforcing at least 8 hidden middle chars (otherwise fallback to 2...2).
 */
export function maskSecret(raw: string): string {
  const pemMatch = PEM_HEADER_RE.exec(raw);
  if (pemMatch !== null) {
    return `${pemMatch[0]} [REDACTED]`;
  }

  const dbMatch = DB_URI_RE.exec(raw);
  if (dbMatch !== null) {
    const scheme = dbMatch[1] ?? '';
    const user = dbMatch[2] ?? '';
    const rest = dbMatch[4] ?? '';
    return `${scheme}${user}:****@${rest}`;
  }

  const len = raw.length;
  if (len <= 8) {
    return '*'.repeat(Math.max(4, len));
  }

  if (len <= 15) {
    return `${raw.slice(0, 2)}...${raw.slice(-2)}`;
  }

  const prefixMatch = PREFIX_RE.exec(raw);
  const lead = prefixMatch !== null ? Math.min(prefixMatch[0].length, 8) : 4;
  const suffix = 4;
  const hiddenCount = len - lead - suffix;

  if (hiddenCount < 8) {
    return `${raw.slice(0, 2)}...${raw.slice(-2)}`;
  }

  return `${raw.slice(0, lead)}...${raw.slice(-suffix)}`;
}

export interface MaskSpan {
  start: number;
  end: number;
  masked: string;
}

/**
 * Replaces all secret spans on a line right-to-left with their masked values,
 * trims whitespace, and truncates to <= maxLength (default 140) centered around
 * the focused span (defaults to span index 0).
 */
export function maskLineSnippet(
  line: string,
  spans: ReadonlyArray<MaskSpan>,
  maxLength = 140,
): string {
  return maskLineSnippetFocused(line, spans, 0, maxLength);
}

export function maskLineSnippetFocused(
  line: string,
  spans: ReadonlyArray<MaskSpan>,
  focusSpanIndex = 0,
  maxLength = 140,
): string {
  const cleanLine = line.replace(/\r?\n$/, '');
  const limit = Math.max(4, maxLength);

  // Normalize and clamp spans to valid non-overlapping intervals sorted ascending
  const indexed = spans
    .map((span, originalIndex) => ({
      start: Math.max(0, Math.min(cleanLine.length, span.start)),
      end: Math.max(0, Math.min(cleanLine.length, span.end)),
      masked: span.masked,
      originalIndex,
    }))
    .filter((span) => span.start < span.end)
    .sort((a, b) => a.start - b.start || b.end - a.end);

  const nonOverlapping: Array<{
    start: number;
    end: number;
    masked: string;
    originalIndex: number;
  }> = [];

  for (const span of indexed) {
    const prev = nonOverlapping[nonOverlapping.length - 1];
    if (prev !== undefined && span.start < prev.end) {
      continue;
    }
    nonOverlapping.push(span);
  }

  // Apply replacements right-to-left and compute each span's position in the masked string
  let maskedLine = cleanLine;
  for (let i = nonOverlapping.length - 1; i >= 0; i -= 1) {
    const span = nonOverlapping[i];
    if (span === undefined) {
      continue;
    }
    maskedLine =
      maskedLine.slice(0, span.start) + span.masked + maskedLine.slice(span.end);
  }

  // Compute the post-replacement coordinates of the focused span
  let focusStart = 0;
  let focusEnd = 0;
  let delta = 0;
  let foundFocus = false;

  for (const span of nonOverlapping) {
    const newStart = span.start + delta;
    const newEnd = newStart + span.masked.length;
    if (!foundFocus && (span.originalIndex === focusSpanIndex || nonOverlapping.length === 1)) {
      focusStart = newStart;
      focusEnd = newEnd;
      foundFocus = true;
    }
    delta += span.masked.length - (span.end - span.start);
  }

  if (!foundFocus && nonOverlapping.length > 0) {
    const first = nonOverlapping[0];
    if (first !== undefined) {
      focusStart = first.start;
      focusEnd = first.start + first.masked.length;
    }
  }

  // Trim leading/trailing whitespace and adjust focus coordinates
  const leadingWsMatch = /^\s*/.exec(maskedLine);
  const leadingWs = leadingWsMatch !== null ? leadingWsMatch[0].length : 0;
  const trimmed = maskedLine.trim();

  if (trimmed.length <= limit) {
    return trimmed;
  }

  const adjFocusStart = Math.max(0, Math.min(trimmed.length, focusStart - leadingWs));
  const adjFocusEnd = Math.max(adjFocusStart, Math.min(trimmed.length, focusEnd - leadingWs));
  const focusCenter = Math.floor((adjFocusStart + adjFocusEnd) / 2);

  const ellipsis = '...';
  let start = Math.max(0, focusCenter - Math.floor(limit / 2));
  let end = start + limit;
  if (end > trimmed.length) {
    end = trimmed.length;
    start = Math.max(0, end - limit);
  }

  const needPrefix = start > 0;
  const needSuffix = end < trimmed.length;
  const budget = Math.max(
    1,
    limit - (needPrefix ? ellipsis.length : 0) - (needSuffix ? ellipsis.length : 0),
  );

  if (needPrefix && needSuffix) {
    start = Math.max(1, focusCenter - Math.floor(budget / 2));
    end = Math.min(trimmed.length - 1, start + budget);
    start = Math.max(1, end - budget);
  } else if (needPrefix) {
    end = trimmed.length;
    start = Math.max(1, end - budget);
  } else if (needSuffix) {
    start = 0;
    end = Math.min(trimmed.length - 1, budget);
  }

  return `${needPrefix ? ellipsis : ''}${trimmed.slice(start, end)}${needSuffix ? ellipsis : ''}`;
}

/**
 * Deterministic 16-char lowercase hex finding fingerprint.
 * Uses SHA-256 over finding coordinates + raw secret so the raw secret never leaks.
 */
export function computeFindingId(
  ruleId: string,
  displayPath: string,
  line: number,
  column: number,
  rawSecret: string,
): string {
  const hash = createHash('sha256');
  hash.update(`${ruleId}\0${displayPath}\0${line}\0${column}\0${rawSecret}`);
  return hash.digest('hex').slice(0, 16);
}
