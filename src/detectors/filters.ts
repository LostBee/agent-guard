import { shannonEntropy } from './entropy.js';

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
  'replace_me',
  'replace-me',
  'insert_here',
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

export function containsPlaceholderVocabulary(value: string): boolean {
  const lower = value.toLowerCase();
  for (const term of PLACEHOLDER_TERMS) {
    if (lower.includes(term)) {
      return true;
    }
  }
  return false;
}

export function isLikelyFalsePositive(
  value: string,
  options?: { line?: string; filePath?: string; isProviderSpecific?: boolean },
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
  if (containsPlaceholderVocabulary(trimmed)) {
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
