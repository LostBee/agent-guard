import { isHexString, shannonEntropy } from './entropy.js';

const INLINE_IGNORE_RE = /agent-guard[:-]ignore/i;

const ENV_REF_PREFIXES: readonly string[] = [
  '$',
  '${',
  '{{',
  'process.env.',
  'os.environ',
  'import.meta.env',
  'Deno.env',
];

const PLACEHOLDER_TERMS: readonly string[] = [
  'example',
  'sample',
  'dummy',
  'fake',
  'mock',
  'placeholder',
  'your-key',
  'your_key',
  'your-api',
  'your_api',
  'your-token',
  'your_token',
  'your-secret',
  'your_secret',
  'changeme',
  'change_me',
  'change-me',
  'change_this',
  'change-this',
  'replace_me',
  'replace-me',
  'replace_with',
  'replace-with',
  'set_me',
  'set-me',
  'fill_in',
  'fill-in',
  'insert_here',
  'insert-here',
  'todo',
  'redacted',
  'masked',
  'xxxx',
  '00000000',
  '12345678',
  'abcdef12',
  'test_only',
  'not_a_real',
];

const PLACEHOLDER_WORDS: ReadonlySet<string> = new Set([
  'replace',
  'insert',
  'paste',
  'enter',
  'here',
  'your',
  'fixme',
  'tbd',
]);

const LOWER_ALPHA_SLUG_RE = /^[a-z]+(?:[-_][a-z]+)+$/;
const UPPER_ALPHA_SLUG_RE = /^[A-Z]+(?:[-_][A-Z]+)+$/;
const ALPHA_CAMEL_CANDIDATE_RE = /^[A-Za-z_-]+$/;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GIT_SHA_OR_HEX_DIGEST_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const SRI_HASH_RE = /^sha(?:256|384|512)-[A-Za-z0-9+/=]+$/;
const DATA_URI_RE = /^data:[a-z]+\/[a-z0-9.+-]+;base64,/i;
const ANGLE_PLACEHOLDER_RE = /^<[^<>]+>$/;
const WINDOWS_ENV_VAR_RE = /^%[A-Za-z0-9_.-]+%$/;
const REPEATED_CHAR_RUN_RE = /(.)\1{7,}/;
const PEM_HEADER_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/;
const STRIPE_PUBLISHABLE_RE = /^pk_(?:live|test)_[0-9a-zA-Z]+$/;

const KNOWN_PROVIDER_PREFIX_RE =
  /^(?:sk-ant-(?:api03|admin01|oat01)-|sk-or-v1-|sk-(?:proj|svcacct|admin)-|sk-|github_pat_|(?:ghp|gho|ghu|ghs|ghr)_|(?:glpat|gldt|glrt)-|(?:sk|rk)_live_|xox[baprs]-|npm_|pypi-AgEIcHlwaS5vcmc|hf_|sbp_|sb_secret_|gsk_|AIza|(?:AKIA|ASIA|ABIA|ACCA)|SK)/;

export function hasInlineIgnore(line: string): boolean {
  return INLINE_IGNORE_RE.test(line);
}

export function isEnvVarOrTemplateRef(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return true;
  }

  for (const prefix of ENV_REF_PREFIXES) {
    if (trimmed.startsWith(prefix)) {
      return true;
    }
  }

  if (WINDOWS_ENV_VAR_RE.test(trimmed)) {
    return true;
  }

  if (ANGLE_PLACEHOLDER_RE.test(trimmed)) {
    return true;
  }

  return false;
}

function countCharClasses(segment: string): number {
  let classes = 0;
  if (/[a-z]/.test(segment)) classes += 1;
  if (/[A-Z]/.test(segment)) classes += 1;
  if (/[0-9]/.test(segment)) classes += 1;
  if (/[^A-Za-z0-9]/.test(segment)) classes += 1;
  return classes;
}

function isRandomHighEntropySegment(segment: string): boolean {
  if (segment.length >= 32 && isHexString(segment) && shannonEntropy(segment) >= 3.0) {
    return true;
  }
  return segment.length >= 16 && countCharClasses(segment) >= 2 && shannonEntropy(segment) >= 3.5;
}

export function isUniformCaseWordSlug(value: string): boolean {
  return LOWER_ALPHA_SLUG_RE.test(value) || UPPER_ALPHA_SLUG_RE.test(value);
}

export function containsPlaceholderVocabulary(
  value: string,
  options?: { isProviderSpecific?: boolean },
): boolean {
  const lower = value.toLowerCase();
  for (const term of PLACEHOLDER_TERMS) {
    if (lower.includes(term)) {
      return true;
    }
  }

  // Word-level placeholder signals on explicit delimiter boundaries.
  // Skip word-level suppression if another segment is long and random
  // (e.g. "HERE_<40 random chars>"), so real vendor/prefixed keys are not missed.
  const rawTokens = value.split(/[-_.\s:/]+/).filter((token) => token.length > 0);
  let hasPlaceholderWord = false;
  let hasRandomSegment = false;
  for (const token of rawTokens) {
    if (PLACEHOLDER_WORDS.has(token.toLowerCase())) {
      hasPlaceholderWord = true;
    } else if (isRandomHighEntropySegment(token)) {
      hasRandomSegment = true;
    }
  }
  if (hasPlaceholderWord && !hasRandomSegment) {
    return true;
  }

  // For non-provider-specific purely alphabetic values (no digits/symbols),
  // also check camelCase words (e.g. "replaceWithOpenrouterKey", "yourApiKey").
  if (!options?.isProviderSpecific && ALPHA_CAMEL_CANDIDATE_RE.test(value)) {
    const camelWords = value
      .replace(/([a-z])([A-Z])/g, '$1-$2')
      .toLowerCase()
      .split(/[-_]+/);
    for (const word of camelWords) {
      if (word.length > 0 && PLACEHOLDER_WORDS.has(word)) {
        return true;
      }
    }
  }

  return false;
}

export function isLikelyFalsePositive(
  value: string,
  options?: {
    line?: string;
    filePath?: string;
    isProviderSpecific?: boolean;
    allowWordSlug?: boolean;
  },
): boolean {
  if (options?.line !== undefined && hasInlineIgnore(options.line)) {
    return true;
  }

  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return true;
  }

  // PEM headers are literal markers and should not be filtered by entropy/format heuristics
  // unless an explicit inline ignore or placeholder term is present.
  if (PEM_HEADER_RE.test(trimmed)) {
    return containsPlaceholderVocabulary(trimmed);
  }

  // 1. Environment variable / template references
  if (isEnvVarOrTemplateRef(trimmed)) {
    return true;
  }

  // 2. Stripe publishable keys are intentionally public (never flag pk_*)
  if (STRIPE_PUBLISHABLE_RE.test(trimmed)) {
    return true;
  }

  // 3. Known non-secret formats
  if (UUID_RE.test(trimmed)) {
    return true;
  }
  if (SRI_HASH_RE.test(trimmed)) {
    return true;
  }
  if (DATA_URI_RE.test(trimmed)) {
    return true;
  }
  if (!options?.isProviderSpecific && GIT_SHA_OR_HEX_DIGEST_RE.test(trimmed)) {
    return true;
  }

  // 4. Placeholder vocabulary (applies even to provider-prefixed tokens!)
  if (containsPlaceholderVocabulary(trimmed, { isProviderSpecific: options?.isProviderSpecific })) {
    return true;
  }

  // 4b. Uniform-case alphabetic kebab/snake-case slugs (e.g. "replace-with-openrouter-key",
  // "GENERATE_RANDOM_STRING") are not random credentials for generic/heuristic detectors,
  // unless the caller opts in to allow passphrases (e.g. password keys outside example files).
  if (!options?.isProviderSpecific && !options?.allowWordSlug && isUniformCaseWordSlug(trimmed)) {
    return true;
  }

  // 5. Repetitive / low-entropy synthetic placeholders (applies even to provider-prefixed tokens!)
  const body = trimmed.replace(KNOWN_PROVIDER_PREFIX_RE, '');
  if (REPEATED_CHAR_RUN_RE.test(body)) {
    return true;
  }

  if (body.length >= 12 && shannonEntropy(body) < 2.5) {
    return true;
  }

  if (trimmed.length >= 12 && shannonEntropy(trimmed) < 2.2) {
    return true;
  }

  // Already-masked values (e.g. "****" or "ab...yz")
  if (/^\*+$/.test(trimmed) || (!options?.isProviderSpecific && trimmed.includes('...'))) {
    return true;
  }

  return false;
}
