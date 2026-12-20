import { createHash } from 'node:crypto';

const PEM_HEADER_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/;
const DB_URI_RE =
  /^((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/)([^:@/\s]*):([^@\s]+)@(.+)$/i;

/**
 * Known public non-secret provider prefixes (longest-first).
 */
const KNOWN_SECRET_PREFIXES: readonly string[] = [
  'sk-ant-admin01-',
  'sk-ant-api03-',
  'sk-ant-oat01-',
  'github_pat_',
  'sk-svcacct-',
  'sb_secret_',
  'sk-or-v1-',
  'sk-admin-',
  'sk-proj-',
  'sk_live_',
  'rk_live_',
  'glpat-',
  'gldt-',
  'glrt-',
  'xoxb-',
  'xoxa-',
  'xoxp-',
  'xoxr-',
  'xoxs-',
  'pypi-',
  'AKIA',
  'ASIA',
  'ABIA',
  'ACCA',
  'AIza',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'npm_',
  'sbp_',
  'gsk_',
  'hf_',
];

/**
 * Strictly masks a raw secret value with bounded character disclosure:
 * - PEM private keys: preserve header line up to PRIVATE KEY----- + " [REDACTED]"
 * - Database URIs: mask password portion only (scheme://user:****@host)
 * - Short secrets (<= 11 chars): '*'.repeat(Math.max(4, Math.min(8, len))) (0 chars revealed)
 * - Known public provider prefixes: at most min(prefix.length, 8) leading chars + '...' + last 3
 *   chars ONLY when the secret body after the prefix has >= 12 hidden chars
 * - Generic / fallback secrets:
 *   - 12..23 chars: first 2 + '...' + last 2 (<= 25% for >= 16-char secrets)
 *   - >= 24 chars: first 3 + '...' + last 3 (<= 25%)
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
  if (len <= 11) {
    return '*'.repeat(Math.max(4, Math.min(8, len)));
  }

  for (const prefix of KNOWN_SECRET_PREFIXES) {
    if (raw.startsWith(prefix)) {
      const bodyLen = len - prefix.length;
      const suffix = 3;
      const hiddenBodyChars = bodyLen - suffix;
      if (hiddenBodyChars >= 12) {
        const lead = Math.min(prefix.length, 8);
        return `${raw.slice(0, lead)}...${raw.slice(-suffix)}`;
      }
      break;
    }
  }

  if (len <= 23) {
    return `${raw.slice(0, 2)}...${raw.slice(-2)}`;
  }

  return `${raw.slice(0, 3)}...${raw.slice(-3)}`;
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
 * Hashes ruleId, displayPath, structural anchor, and occurrenceIndex only —
 * never raw secrets or line numbers — so fingerprints cannot be wordlist-cracked
 * and remain stable across line shifts.
 */
export function computeFindingId(
  ruleId: string,
  displayPath: string,
  anchor: string,
  occurrenceIndex = 0,
): string {
  const hash = createHash('sha256');
  hash.update(`${ruleId}\0${displayPath}\0${anchor}\0${occurrenceIndex}`);
  return hash.digest('hex').slice(0, 16);
}
