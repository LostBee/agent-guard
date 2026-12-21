import type { Confidence, DetectContext, RuleDefinition, Severity, SourceKind } from '../types.js';
import { isHexString, shannonEntropy } from './entropy.js';
import {
  containsPlaceholderVocabulary,
  hasInlineIgnore,
  isEnvVarOrTemplateRef,
  isLikelyFalsePositive,
} from './filters.js';

export interface SecretMatch {
  start: number; // 0-based inclusive
  end: number; // 0-based exclusive
  rawMatch: string;
  suggestedEnvVar?: string;
  severity?: Severity;
  confidence?: Confidence;
  message?: string;
}

export interface SecretDetectorRule {
  definition: RuleDefinition;
  /**
   * Overlap precedence:
   * - 100: Provider-specific token/key rules (AG-SEC-001..AG-SEC-015, AG-SEC-022..AG-SEC-023)
   * -  90: Structural secret formats (DB URI AG-SEC-016, PEM AG-SEC-017, JWT AG-SEC-018)
   * -  80: HTTP Authorization headers (AG-SEC-019)
   * -  60: Inline CLI credential flags (AG-SEC-020)
   * -  40: Generic high-entropy secret assignments (AG-SEC-021)
   */
  priority: number;
  isProviderSpecific: boolean;
  detect: (line: string, context: DetectContext) => SecretMatch[];
}

const AGENT_AND_MCP_SOURCE_KINDS: ReadonlySet<SourceKind> = new Set<SourceKind>([
  'claude-settings',
  'cursor-config',
  'codex-config',
  'windsurf-config',
  'mcp-config',
  'global-config',
]);

const TRIVIAL_DB_PASSWORDS: ReadonlySet<string> = new Set<string>([
  'password',
  'passwd',
  'pass',
  'secret',
  'postgres',
  'postgresql',
  'mysql',
  'mariadb',
  'mongo',
  'mongodb',
  'redis',
  'amqp',
  'rabbitmq',
  'root',
  'admin',
  'user',
  'guest',
  'dev',
  'development',
  'local',
  'localhost',
  'test',
  'testing',
  'dbpass',
  'dbpassword',
  'changeme',
  'placeholder',
  'example',
  'yourpassword',
  'mypassword',
  '1234',
  '12345',
  '123456',
  '12345678',
  'qwerty',
  'abc123',
  'none',
  'null',
]);

const OBVIOUS_DB_PLACEHOLDER_TERMS: readonly string[] = [
  'your_password',
  'your-password',
  'yourpassword',
  'your_pass',
  'your-pass',
  'your_secret',
  'your-secret',
  'your_token',
  'your-token',
  'your_key',
  'your-key',
  'your_api',
  'your-api',
  'mypassword',
  'my_password',
  'my-password',
  'changeme',
  'change_me',
  'change-me',
  'placeholder',
  'replace_me',
  'replace-me',
  'insert_here',
  'example',
  'sample',
  'dummy',
  'fake',
  'mock',
  'redacted',
  'masked',
  'todo',
  'test_only',
  'not_a_real',
  'xxxx',
];

function isObviousDbPasswordPlaceholder(pass: string): boolean {
  const trimmed = pass.trim();
  if (trimmed.length === 0) {
    return true;
  }
  if (/^\*+$/.test(trimmed) || trimmed.includes('...')) {
    return true;
  }
  if (containsPlaceholderVocabulary(trimmed, { isProviderSpecific: true })) {
    return true;
  }
  const lower = trimmed.toLowerCase();
  for (const term of OBVIOUS_DB_PLACEHOLDER_TERMS) {
    if (lower.includes(term)) {
      return true;
    }
  }
  return false;
}

function extractDbHost(hostPart: string): string {
  const authority = hostPart.split(/[/?#]/)[0] ?? '';
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    return (closeIdx >= 0 ? authority.slice(0, closeIdx + 1) : authority).toLowerCase();
  }
  const firstColon = authority.indexOf(':');
  const lastColon = authority.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    return authority.slice(0, firstColon).toLowerCase();
  }
  return authority.toLowerCase();
}

function isLocalDbHost(hostOnly: string): boolean {
  if (
    hostOnly === 'localhost' ||
    hostOnly === '127.0.0.1' ||
    hostOnly === '0.0.0.0' ||
    hostOnly === '::1' ||
    hostOnly === '[::1]' ||
    hostOnly === 'host.docker.internal' ||
    hostOnly.endsWith('.local')
  ) {
    return true;
  }
  // Single-label local container/service hostnames (e.g. db, postgres, mysql, redis, mongo)
  return hostOnly.length > 0 && !hostOnly.includes('.') && !hostOnly.includes(':');
}

const BENIGN_KEY_SUFFIX_RE =
  /(?:^|[_-])(?:url|uri|endpoint|path|file|dir|directory|name|ref|env|var|variable|header|type|format|length|len|count|max|min|timeout|ttl|expiry|expires|label|prompt|hint|desc|description|placeholder|pattern|regex|schema|field|column|prefix|suffix|version|mode|alg|algorithm|issuer|audience|scope|scopes|enabled|disabled|required|optional|source|target|provider|driver|strategy|policy|rule|rules)$/i;

const BENIGN_KEY_CAMEL_SUFFIX_RE =
  /(?:Url|Uri|Endpoint|Path|File|Dir|Directory|Name|Ref|Env|Var|Variable|Header|Type|Format|Length|Len|Count|Timeout|Ttl|Expiry|Expires|Label|Prompt|Hint|Desc|Description|Placeholder|Pattern|Regex|Schema|Field|Column|Prefix|Suffix|Version|Mode|Alg|Algorithm|Issuer|Audience|Scope|Scopes|Enabled|Disabled|Required|Optional|Provider|Driver|Strategy|Policy)$/;

const NON_SECRET_KEY_WORDS_RE =
  /(?:tokenizer|(?:max|min|num|total|input|output|prompt|completion|context|cached|estimated|used|remaining|avg|average|billable|reasoning)[_-]?tokens(?:$|[^A-Za-z])|tokens?[_-]?(?:count|limit|budget|usage|used|estimate|estimated|remaining|per[_-]?(?:sec|second|min|minute)))/i;

const URL_OR_PATH_VALUE_RE = /^(?:https?:\/\/|mailto:|\/|\.\/|\.\.\/|[A-Za-z]:\\)/i;
const DOTTED_IDENTIFIER_RE =
  /^[A-Za-z_$][A-Za-z0-9_$]*(?:(?:\?\.|!\.|\.|::|->)[A-Za-z_$][A-Za-z0-9_$]*)+$/;
const SOURCE_CODE_EXT_RE =
  /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|astro|vue|svelte|mdx|py|go|rs|java|rb|php|cs|cpp|cc|cxx|c|h|hpp|swift|kt|kts|scala|dart|ex|exs|lua|zig)$/i;
const TEMPLATE_INTERP_RE = /\$\{[^}]+\}/;

export function deriveEnvVarName(rawKey: string, fallback = 'API_TOKEN'): string {
  const cleaned = rawKey
    .trim()
    .replace(/^['"`]+|['"`]+$/g, '')
    .replace(/^\$env:/i, '')
    .replace(/^\$+/, '')
    .replace(/^-+/, '');

  const lower = cleaned.toLowerCase();
  if (lower === 'apikey' || lower === 'api-key' || lower === 'x-api-key') {
    return 'API_KEY';
  }
  if (lower === 'passwd' || lower === 'password') {
    return 'PASSWORD';
  }
  if (lower === 'token') {
    return 'API_TOKEN';
  }
  if (lower === 'secret') {
    return 'API_SECRET';
  }

  const snake = cleaned
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();

  if (snake.length === 0 || snake.length > 64) {
    return fallback;
  }

  return /^[A-Z]/.test(snake) ? snake : `SECRET_${snake}`;
}

function collectRegexMatches(
  line: string,
  regex: RegExp,
  context: DetectContext,
  isProviderSpecific: boolean,
  extraValidate?: (value: string, match: RegExpExecArray) => boolean,
): SecretMatch[] {
  const matches: SecretMatch[] = [];
  regex.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(line)) !== null) {
    const rawMatch = m[0];
    if (rawMatch.length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    if (isLikelyFalsePositive(rawMatch, { line, filePath: context.filePath, isProviderSpecific })) {
      continue;
    }
    if (extraValidate !== undefined && !extraValidate(rawMatch, m)) {
      continue;
    }
    matches.push({
      start: m.index,
      end: m.index + rawMatch.length,
      rawMatch,
    });
  }
  return matches;
}

function findCapturedValueStart(fullMatch: string, matchIndex: number, captured: string): number {
  const offset = fullMatch.lastIndexOf(captured);
  return offset >= 0 ? matchIndex + offset : matchIndex;
}

function isValidJwtHeader(segment0: string): boolean {
  try {
    const decoded = Buffer.from(segment0, 'base64url').toString('utf8');
    const parsed: unknown = JSON.parse(decoded);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return false;
    }
    const obj = parsed as Record<string, unknown>;
    return typeof obj['alg'] === 'string' || typeof obj['typ'] === 'string';
  } catch {
    return false;
  }
}

// --- Secret Rules (AG-SEC-001 through AG-SEC-023) ---

const ANTHROPIC_RE =
  /(?<![A-Za-z0-9_-])sk-ant-(?:api03|admin01|oat01)-[A-Za-z0-9_-]{20,160}(?![A-Za-z0-9_-])/g;
const OPENROUTER_KEY_RE = /\bsk-or-v1-[0-9a-fA-F]{64}\b/g;
const GROQ_KEY_RE = /\bgsk_[A-Za-z0-9]{48,64}\b/g;
const OPENAI_NEW_RE = /(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,160}(?![A-Za-z0-9_-])/g;
const OPENAI_LEGACY_RE = /(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}(?![A-Za-z0-9])/g;
const AWS_ACCESS_KEY_RE = /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g;
const AWS_SECRET_ASSIGN_RE =
  /(?:aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|secretAccessKey)(?:\\?["'])?\s*(?:=|:)\s*(?:\\?["'])?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi;
const GOOGLE_API_KEY_RE = /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g;
const GITHUB_CLASSIC_RE = /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/g;
const GITHUB_FINE_GRAINED_RE = /\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b/g;
const GITLAB_TOKEN_RE = /(?<![A-Za-z0-9_-])(?:glpat|gldt|glrt)-[A-Za-z0-9_-]{20,64}(?![A-Za-z0-9_-])/g;
const STRIPE_LIVE_RE = /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,99}\b/g;
const SLACK_TOKEN_RE = /(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{10,128}(?![A-Za-z0-9_-])/g;
const SLACK_WEBHOOK_RE =
  /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/([A-Za-z0-9]{20,})/g;
const NPM_TOKEN_RE = /\bnpm_[A-Za-z0-9]{36}\b/g;
const PYPI_TOKEN_RE = /(?<![A-Za-z0-9_-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])/g;
const HF_TOKEN_RE = /\bhf_[A-Za-z0-9]{30,64}\b/g;
const SUPABASE_PAT_RE = /\bsbp_[a-f0-9]{40}\b/g;
const SUPABASE_SECRET_RE = /(?<![A-Za-z0-9_-])sb_secret_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g;
const DISCORD_WEBHOOK_RE =
  /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/([A-Za-z0-9_-]{60,68})/g;
const DISCORD_BOT_TOKEN_RE =
  /(?<![A-Za-z0-9_.-])[MN][A-Za-z\d]{23,28}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}(?![A-Za-z0-9_.-])/g;
const TWILIO_API_KEY_RE = /\bSK[0-9a-fA-F]{32}\b/g;
const TWILIO_AUTH_ASSIGN_RE =
  /(?:TWILIO[_-]?AUTH[_-]?TOKEN|twilioAuthToken)(?:\\?["'])?\s*(?:=|:)\s*(?:\\?["'])?([0-9a-fA-F]{32})\b/gi;
const DB_URI_DETECT_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/([^:@/\s"'`<>]*):([^@\s"'`<>]+)@([A-Za-z0-9._:[\]-]+(?:\/[^\s"'`<>)\]]*)?)/gi;
const PEM_PRIVATE_KEY_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g;
const PEM_END_PRIVATE_KEY_RE =
  /-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/;
const JWT_RE =
  /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{10,})\.(eyJ[A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]{10,})(?![A-Za-z0-9_-])/g;
const AUTH_HEADER_RE =
  /\b(?:Proxy-)?Authorization(?:\\?["'])?\s*:\s*(?:\\?["'])?(?:Bearer|Basic|Token)\s+([^\s"'`\\,;)\]}]+)/gi;
const CLI_FLAG_RE =
  /(?:^|[\s(\[;,])--(token|api-key|apikey|password|passwd|secret|auth-token|access-token)(=|\s+)(?:\\?["'])?([^\s"'`\\)\]}]+)(?:\\?["'])?/gi;
const CLI_HEADER_FLAG_RE =
  /(?:^|[\s(\[;,])(?:-H|--header)(?:=|\s+)(?:\\?["'])\s*(X-API-Key|X-Auth-Token|Api-Key|Authorization)\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?([^\s"'`\\)\]}]+)\s*(?:\\?["'])/gi;
const GENERIC_SECRET_ASSIGN_RE =
  /(?<![A-Za-z0-9_])([A-Za-z0-9_.-]{0,40}(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|CLIENT[_-]?SECRET|SIGNING[_-]?SECRET|ENCRYPTION[_-]?KEY|WEBHOOK[_-]?SECRET)[A-Za-z0-9_.-]{0,30})(?:\\?["'])?\s*(?:=|:)\s*(?:\\?"([^"\\\r\n]{16,})\\?"|'([^'\\\r\n]{16,})'|`([^`\\\r\n]{16,})`|([^\s"'`\\,;()\[\]{}<>]{16,}))/gi;

const PASSWORD_KEY_RE = /(?:^|[_.-])(?:PASSWORD|PASSWD|PASSPHRASE)(?:$|[_.-])/i;

function isPasswordNamedKey(keyName: string): boolean {
  const normalized = keyName
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2');
  return PASSWORD_KEY_RE.test(normalized);
}

export const SECRET_DETECTOR_RULES: readonly SecretDetectorRule[] = [
  {
    definition: {
      id: 'AG-SEC-001',
      name: 'Anthropic API / Claude Code OAuth Key',
      provider: 'Anthropic',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'Anthropic API, Admin, or Claude Code OAuth key detected in plaintext.',
      remediation:
        'Revoke the exposed key in the Anthropic Console, rotate it, and reference it via $ANTHROPIC_API_KEY.',
      suggestedEnvVar: 'ANTHROPIC_API_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, ANTHROPIC_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-002',
      name: 'OpenAI API Key',
      provider: 'OpenAI',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'OpenAI project, service account, admin, or legacy API key detected in plaintext.',
      remediation:
        'Revoke the exposed key in OpenAI Platform settings, rotate it, and reference it via $OPENAI_API_KEY.',
      suggestedEnvVar: 'OPENAI_API_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => [
      ...collectRegexMatches(line, OPENAI_NEW_RE, context, true),
      ...collectRegexMatches(line, OPENAI_LEGACY_RE, context, true),
    ],
  },
  {
    definition: {
      id: 'AG-SEC-003',
      name: 'AWS Access Key ID',
      provider: 'AWS',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'AWS IAM or STS Access Key ID detected in plaintext.',
      remediation:
        'Deactivate and rotate the IAM access key in AWS IAM and use environment variables ($AWS_ACCESS_KEY_ID) or short-lived IAM roles.',
      suggestedEnvVar: 'AWS_ACCESS_KEY_ID',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, AWS_ACCESS_KEY_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-004',
      name: 'AWS Secret Access Key',
      provider: 'AWS',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'AWS Secret Access Key assignment detected in plaintext.',
      remediation:
        'Rotate the AWS IAM key pair immediately and load credentials from $AWS_SECRET_ACCESS_KEY or an AWS credential provider.',
      suggestedEnvVar: 'AWS_SECRET_ACCESS_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => {
      const matches: SecretMatch[] = [];
      AWS_SECRET_ASSIGN_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = AWS_SECRET_ASSIGN_RE.exec(line)) !== null) {
        const val = m[1];
        if (val === undefined) {
          continue;
        }
        const start = findCapturedValueStart(m[0], m.index, val);
        const end = start + val.length;
        const prevChar = start > 0 ? line.charAt(start - 1) : '';
        const isQuoted = prevChar === '"' || prevChar === "'" || prevChar === '`';
        if (!isQuoted) {
          const nextChar = end < line.length ? line.charAt(end) : '';
          if (nextChar === '(' || nextChar === '[' || SOURCE_CODE_EXT_RE.test(context.filePath)) {
            continue;
          }
        }
        if (isLikelyFalsePositive(val, { line, filePath: context.filePath, isProviderSpecific: true })) {
          continue;
        }
        if (shannonEntropy(val) < 3.2) {
          continue;
        }
        matches.push({
          start,
          end,
          rawMatch: val,
        });
      }
      return matches;
    },
  },
  {
    definition: {
      id: 'AG-SEC-005',
      name: 'Google / GCP API Key',
      provider: 'Google Cloud',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'Google / GCP API key (AIza...) detected in plaintext.',
      remediation:
        'Restrict or regenerate the API key in Google Cloud Console and reference it via $GOOGLE_API_KEY.',
      suggestedEnvVar: 'GOOGLE_API_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, GOOGLE_API_KEY_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-006',
      name: 'GitHub Token',
      provider: 'GitHub',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'GitHub Personal Access Token, OAuth token, or Fine-Grained PAT detected in plaintext.',
      remediation:
        'Revoke the token in GitHub Developer Settings, generate a new least-privilege token, and pass it via $GITHUB_TOKEN.',
      suggestedEnvVar: 'GITHUB_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => [
      ...collectRegexMatches(line, GITHUB_CLASSIC_RE, context, true),
      ...collectRegexMatches(line, GITHUB_FINE_GRAINED_RE, context, true),
    ],
  },
  {
    definition: {
      id: 'AG-SEC-007',
      name: 'GitLab Token',
      provider: 'GitLab',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'GitLab Personal Access, Deploy, or Runner token detected in plaintext.',
      remediation:
        'Revoke the token in GitLab Access Tokens settings, rotate it, and reference it via $GITLAB_TOKEN.',
      suggestedEnvVar: 'GITLAB_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, GITLAB_TOKEN_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-008',
      name: 'Stripe Live/Restricted Key',
      provider: 'Stripe',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'Stripe live secret or restricted API key detected in plaintext.',
      remediation:
        'Roll the live key immediately in the Stripe Dashboard and store it in $STRIPE_SECRET_KEY.',
      suggestedEnvVar: 'STRIPE_SECRET_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, STRIPE_LIVE_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-009',
      name: 'Slack Token / Webhook',
      provider: 'Slack',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'Slack API token or Incoming Webhook URL detected in plaintext.',
      remediation:
        'Revoke or regenerate the Slack token/webhook in Slack App settings and reference it via $SLACK_TOKEN.',
      suggestedEnvVar: 'SLACK_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => {
      const tokens = collectRegexMatches(line, SLACK_TOKEN_RE, context, true);
      const webhooks: SecretMatch[] = [];
      SLACK_WEBHOOK_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = SLACK_WEBHOOK_RE.exec(line)) !== null) {
        const secretSeg = m[1];
        if (secretSeg === undefined) {
          continue;
        }
        if (
          isLikelyFalsePositive(secretSeg, {
            line,
            filePath: context.filePath,
            isProviderSpecific: true,
          })
        ) {
          continue;
        }
        webhooks.push({
          start: m.index,
          end: m.index + m[0].length,
          rawMatch: m[0],
        });
      }
      return [...tokens, ...webhooks];
    },
  },
  {
    definition: {
      id: 'AG-SEC-010',
      name: 'npm Access Token',
      provider: 'npm',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'npm registry access token detected in plaintext.',
      remediation:
        'Revoke the token at npmjs.com/settings/tokens and configure npm to read from $NPM_TOKEN.',
      suggestedEnvVar: 'NPM_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, NPM_TOKEN_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-011',
      name: 'PyPI API Token',
      provider: 'PyPI',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'PyPI upload API token detected in plaintext.',
      remediation:
        'Remove and regenerate the API token in PyPI Account Settings and use $PYPI_TOKEN or Trusted Publishers.',
      suggestedEnvVar: 'PYPI_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, PYPI_TOKEN_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-012',
      name: 'HuggingFace Token',
      provider: 'HuggingFace',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'HuggingFace Hub access token detected in plaintext.',
      remediation:
        'Revoke the token in HuggingFace Settings -> Access Tokens and provide it via $HF_TOKEN.',
      suggestedEnvVar: 'HF_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, HF_TOKEN_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-013',
      name: 'Supabase Secret Key',
      provider: 'Supabase',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'Supabase personal access token or secret API key detected in plaintext.',
      remediation:
        'Rotate the secret key in the Supabase Dashboard and store it in $SUPABASE_SERVICE_ROLE_KEY.',
      suggestedEnvVar: 'SUPABASE_SERVICE_ROLE_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => [
      ...collectRegexMatches(line, SUPABASE_PAT_RE, context, true),
      ...collectRegexMatches(line, SUPABASE_SECRET_RE, context, true),
    ],
  },
  {
    definition: {
      id: 'AG-SEC-014',
      name: 'Discord Token / Webhook',
      provider: 'Discord',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'Discord webhook URL or bot token detected in plaintext.',
      remediation:
        'Reset the Discord bot token or regenerate the webhook URL and supply it via $DISCORD_TOKEN.',
      suggestedEnvVar: 'DISCORD_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => {
      const hasDiscordContext = /discord/i.test(line) || /discord/i.test(context.filePath);
      const webhooks: SecretMatch[] = [];
      DISCORD_WEBHOOK_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = DISCORD_WEBHOOK_RE.exec(line)) !== null) {
        const secretSeg = m[1];
        if (secretSeg === undefined) {
          continue;
        }
        if (
          isLikelyFalsePositive(secretSeg, {
            line,
            filePath: context.filePath,
            isProviderSpecific: true,
          })
        ) {
          continue;
        }
        webhooks.push({
          start: m.index,
          end: m.index + m[0].length,
          rawMatch: m[0],
        });
      }
      const tokens = collectRegexMatches(
        line,
        DISCORD_BOT_TOKEN_RE,
        context,
        true,
        (token) => hasDiscordContext || shannonEntropy(token) >= 3.8,
      );
      return [...webhooks, ...tokens];
    },
  },
  {
    definition: {
      id: 'AG-SEC-015',
      name: 'Twilio Key / Auth Token',
      provider: 'Twilio',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'Twilio API key or Auth Token detected in plaintext.',
      remediation:
        'Revoke the Twilio API key or rotate the Auth Token in the Twilio Console and supply it via $TWILIO_AUTH_TOKEN.',
      suggestedEnvVar: 'TWILIO_AUTH_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => {
      const results: SecretMatch[] = [];
      const hasTwilioContext = /twilio/i.test(line) || /twilio/i.test(context.filePath);

      if (hasTwilioContext) {
        results.push(
          ...collectRegexMatches(
            line,
            TWILIO_API_KEY_RE,
            context,
            true,
            (token) => shannonEntropy(token.slice(2)) >= 3.0,
          ),
        );
      }

      TWILIO_AUTH_ASSIGN_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = TWILIO_AUTH_ASSIGN_RE.exec(line)) !== null) {
        const val = m[1];
        if (val === undefined) {
          continue;
        }
        if (isLikelyFalsePositive(val, { line, filePath: context.filePath, isProviderSpecific: true })) {
          continue;
        }
        if (shannonEntropy(val) < 3.0) {
          continue;
        }
        const start = findCapturedValueStart(m[0], m.index, val);
        results.push({
          start,
          end: start + val.length,
          rawMatch: val,
        });
      }

      return results;
    },
  },
  {
    definition: {
      id: 'AG-SEC-016',
      name: 'Database URI with Credentials',
      provider: 'Database',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'Database or message-broker connection URI with embedded plaintext password detected.',
      remediation:
        'Rotate the database password and inject the connection string at runtime via $DATABASE_URL.',
      suggestedEnvVar: 'DATABASE_URL',
      cwe: 'CWE-798',
    },
    priority: 90,
    isProviderSpecific: true,
    detect: (line, context) => {
      if (hasInlineIgnore(line)) {
        return [];
      }
      const results: SecretMatch[] = [];
      DB_URI_DETECT_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = DB_URI_DETECT_RE.exec(line)) !== null) {
        const fullUri = m[0];
        const user = m[1] ?? '';
        const pass = m[2] ?? '';
        const hostPart = m[3] ?? '';

        if (pass.length === 0 || isEnvVarOrTemplateRef(pass)) {
          continue;
        }

        // Suppress embedded template variables inside password segment (e.g. ${DB_PASS}, {{PASS}}, <password>)
        if (/\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>/.test(pass)) {
          continue;
        }

        if (isObviousDbPasswordPlaceholder(pass)) {
          continue;
        }

        const passLower = pass.toLowerCase();
        const hostOnly = extractDbHost(hostPart);
        const isLocalHost = isLocalDbHost(hostOnly);

        if (isLocalHost) {
          if (TRIVIAL_DB_PASSWORDS.has(passLower)) {
            continue;
          }
          if (user.length > 0 && passLower === user.toLowerCase()) {
            continue;
          }
          if (isLikelyFalsePositive(pass, { line, filePath: context.filePath, isProviderSpecific: true })) {
            continue;
          }
          if (pass.length < 12 || shannonEntropy(pass) < 3.5) {
            continue;
          }
        }

        results.push({
          start: m.index,
          end: m.index + fullUri.length,
          rawMatch: fullUri,
        });
      }
      return results;
    },
  },
  {
    definition: {
      id: 'AG-SEC-017',
      name: 'PEM Private Key',
      provider: 'Private Key',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'PEM-encoded private key header detected in plaintext.',
      remediation:
        'Remove the private key from configuration/repository files, revoke and regenerate the key pair, and load it from a secure key store or $PRIVATE_KEY.',
      suggestedEnvVar: 'PRIVATE_KEY',
      cwe: 'CWE-321',
    },
    priority: 90,
    isProviderSpecific: true,
    detect: (line, context) => {
      const results: SecretMatch[] = [];
      PEM_PRIVATE_KEY_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = PEM_PRIVATE_KEY_RE.exec(line)) !== null) {
        const headerStart = m.index;
        const headerEnd = headerStart + m[0].length;

        let spanEnd = headerEnd;
        const trailing = line.slice(headerEnd);

        if (trailing.trim().length > 0) {
          // Determine if this PEM header begins inside a single-line string literal
          const prevChar = headerStart > 0 ? line.charAt(headerStart - 1) : '';
          const prevPrevChar = headerStart > 1 ? line.charAt(headerStart - 2) : '';
          const quoteDelimiter =
            (prevChar === '"' || prevChar === "'") && prevPrevChar === '\\'
              ? `\\${prevChar}`
              : prevChar === '"' || prevChar === "'"
                ? prevChar
                : null;

          // Find boundary of the enclosing string literal (if quoted) or shell/line boundary
          let maxEnd = line.length;
          if (quoteDelimiter !== null) {
            if (quoteDelimiter.length === 2) {
              const closeIdx = line.indexOf(quoteDelimiter, headerEnd);
              if (closeIdx !== -1) {
                maxEnd = closeIdx;
              }
            } else {
              for (let i = headerEnd; i < line.length; i += 1) {
                const ch = line.charAt(i);
                if (ch === '\\') {
                  i += 1; // skip escaped char (e.g. \n, \r, \")
                  continue;
                }
                if (ch === quoteDelimiter) {
                  maxEnd = i;
                  break;
                }
              }
            }
          } else {
            const delimMatch = /["';|&><)\]}]/.exec(trailing);
            if (delimMatch !== null) {
              maxEnd = headerEnd + delimMatch.index;
            }
          }

          const boundedTrailing = line.slice(headerEnd, maxEnd);
          const endMarkerMatch = PEM_END_PRIVATE_KEY_RE.exec(boundedTrailing);
          if (endMarkerMatch !== null) {
            let afterEndMarker = headerEnd + endMarkerMatch.index + endMarkerMatch[0].length;
            // Consume any immediately trailing escaped newlines (\r, \n) before closing quote
            const postEnd = line.slice(afterEndMarker, maxEnd);
            const escapedEolMatch = /^(?:\\r|\\n)+/.exec(postEnd);
            if (escapedEolMatch !== null) {
              afterEndMarker += escapedEolMatch[0].length;
            }
            spanEnd = afterEndMarker;
          } else if (boundedTrailing.trim().length > 0) {
            // Single-line truncated/unescaped PEM body with no END marker on this line:
            // extend through the entire trailing key material up to the closing quote / delimiter / EOL
            let trimmedEnd = maxEnd;
            while (trimmedEnd > headerEnd && /\s/.test(line.charAt(trimmedEnd - 1))) {
              trimmedEnd -= 1;
            }
            spanEnd = Math.max(headerEnd, trimmedEnd);
          }
        }

        const rawMatch = line.slice(headerStart, spanEnd);
        if (
          isLikelyFalsePositive(rawMatch, {
            line,
            filePath: context.filePath,
            isProviderSpecific: true,
          })
        ) {
          PEM_PRIVATE_KEY_RE.lastIndex = spanEnd;
          continue;
        }

        results.push({
          start: headerStart,
          end: spanEnd,
          rawMatch,
        });
        PEM_PRIVATE_KEY_RE.lastIndex = spanEnd;
      }
      return results;
    },
  },
  {
    definition: {
      id: 'AG-SEC-018',
      name: 'JSON Web Token (JWT)',
      provider: 'JWT',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'Signed JSON Web Token (JWT) detected in plaintext.',
      remediation:
        'Revoke or expire the token if long-lived and supply bearer tokens at runtime via $JWT_TOKEN.',
      suggestedEnvVar: 'JWT_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 90,
    isProviderSpecific: true,
    detect: (line, context) =>
      collectRegexMatches(line, JWT_RE, context, true, (_token, m) => {
        const seg0 = m[1];
        const seg2 = m[3];
        if (seg0 === undefined || seg2 === undefined) {
          return false;
        }
        if (!isValidJwtHeader(seg0)) {
          return false;
        }
        if (isLikelyFalsePositive(seg2, { line, filePath: context.filePath, isProviderSpecific: true })) {
          return false;
        }
        return true;
      }),
  },
  {
    definition: {
      id: 'AG-SEC-019',
      name: 'Authorization Bearer/Basic Header',
      provider: 'HTTP Auth',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'HTTP Authorization or Proxy-Authorization header with a hardcoded credential detected.',
      remediation:
        'Replace the literal header token with an environment variable reference (e.g. $API_TOKEN) and rotate the exposed credential.',
      suggestedEnvVar: 'API_TOKEN',
      cwe: 'CWE-798',
    },
    priority: 80,
    isProviderSpecific: false,
    detect: (line, context) => {
      const results: SecretMatch[] = [];
      AUTH_HEADER_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = AUTH_HEADER_RE.exec(line)) !== null) {
        const token = m[1];
        if (token === undefined || token.length < 16) {
          continue;
        }
        if (isLikelyFalsePositive(token, { line, filePath: context.filePath, isProviderSpecific: false })) {
          continue;
        }
        if (shannonEntropy(token) < 3.3) {
          continue;
        }
        const start = findCapturedValueStart(m[0], m.index, token);
        results.push({
          start,
          end: start + token.length,
          rawMatch: token,
          suggestedEnvVar: 'API_TOKEN',
        });
      }
      return results;
    },
  },
  {
    definition: {
      id: 'AG-SEC-020',
      name: 'Inline CLI Credential Flag',
      provider: 'CLI Credential',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'Command-line flag or HTTP header flag with an inline plaintext secret detected.',
      remediation:
        'Pass credentials via environment variables (e.g. $API_TOKEN) or stdin instead of inline CLI flags.',
      suggestedEnvVar: 'API_TOKEN',
      cwe: 'CWE-214',
    },
    priority: 60,
    isProviderSpecific: false,
    detect: (line, context) => {
      const results: SecretMatch[] = [];

      CLI_FLAG_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = CLI_FLAG_RE.exec(line)) !== null) {
        const flagName = m[1] ?? 'token';
        const separator = m[2] ?? ' ';
        const val = m[3];
        if (val === undefined || val.length < 12) {
          continue;
        }
        if (val.startsWith('--') || (separator.trim().length === 0 && val.startsWith('-'))) {
          continue;
        }
        const allowWordSlug = isPasswordNamedKey(flagName) && !context.isExampleFile;
        if (
          isLikelyFalsePositive(val, {
            line,
            filePath: context.filePath,
            isProviderSpecific: false,
            allowWordSlug,
          })
        ) {
          continue;
        }
        if (shannonEntropy(val) < 3.2) {
          continue;
        }
        const start = findCapturedValueStart(m[0], m.index, val);
        results.push({
          start,
          end: start + val.length,
          rawMatch: val,
          suggestedEnvVar: deriveEnvVarName(flagName, 'API_TOKEN'),
        });
      }

      CLI_HEADER_FLAG_RE.lastIndex = 0;
      while ((m = CLI_HEADER_FLAG_RE.exec(line)) !== null) {
        const headerName = m[1] ?? 'API_TOKEN';
        const val = m[2];
        if (val === undefined || val.length < 12) {
          continue;
        }
        if (isLikelyFalsePositive(val, { line, filePath: context.filePath, isProviderSpecific: false })) {
          continue;
        }
        if (shannonEntropy(val) < 3.2) {
          continue;
        }
        const start = findCapturedValueStart(m[0], m.index, val);
        const suggested =
          headerName.toLowerCase() === 'authorization'
            ? 'API_TOKEN'
            : deriveEnvVarName(headerName, 'API_KEY');
        results.push({
          start,
          end: start + val.length,
          rawMatch: val,
          suggestedEnvVar: suggested,
        });
      }

      return results;
    },
  },
  {
    definition: {
      id: 'AG-SEC-021',
      name: 'Generic High-Entropy Secret Assignment',
      provider: 'Generic',
      category: 'secret',
      defaultSeverity: 'medium',
      description: 'A secret-named key or environment variable is assigned a high-entropy literal value.',
      remediation:
        'Move the secret value to a runtime environment variable or secret manager and reference it symbolically.',
      cwe: 'CWE-798',
    },
    priority: 40,
    isProviderSpecific: false,
    detect: (line, context) => {
      const results: SecretMatch[] = [];
      GENERIC_SECRET_ASSIGN_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = GENERIC_SECRET_ASSIGN_RE.exec(line)) !== null) {
        const keyName = m[1];
        const isBacktick = m[4] !== undefined;
        const isUnquoted =
          m[2] === undefined && m[3] === undefined && m[4] === undefined && m[5] !== undefined;
        const val = m[2] ?? m[3] ?? m[4] ?? m[5];
        if (keyName === undefined || val === undefined || val.length < 16) {
          continue;
        }

        // Skip benign metadata keys (e.g. token_url, secret_name, max_tokens, password_label)
        if (
          NON_SECRET_KEY_WORDS_RE.test(keyName) ||
          BENIGN_KEY_SUFFIX_RE.test(keyName) ||
          BENIGN_KEY_CAMEL_SUFFIX_RE.test(keyName)
        ) {
          continue;
        }

        // Skip multi-word strings, URLs, file paths, or template string interpolations
        if (/\s/.test(val) || URL_OR_PATH_VALUE_RE.test(val)) {
          continue;
        }
        if (isBacktick && TEMPLATE_INTERP_RE.test(val)) {
          continue;
        }

        const start = findCapturedValueStart(m[0], m.index, val);
        const end = start + val.length;

        // Skip unquoted source-code expressions (function calls, index lookups, member access,
        // or any unquoted RHS in programming-language source files)
        if (isUnquoted) {
          if (SOURCE_CODE_EXT_RE.test(context.filePath)) {
            continue;
          }
          const nextChar = end < line.length ? line.charAt(end) : '';
          if (nextChar === '(' || nextChar === '[') {
            continue;
          }
          if (context.sourceKind !== 'env-file' && DOTTED_IDENTIFIER_RE.test(val)) {
            continue;
          }
        }

        const allowWordSlug = isPasswordNamedKey(keyName) && !context.isExampleFile;
        if (
          isLikelyFalsePositive(val, {
            line,
            filePath: context.filePath,
            isProviderSpecific: false,
            allowWordSlug,
          })
        ) {
          continue;
        }

        const entropy = shannonEntropy(val);
        const passesEntropy =
          val.length >= 32 && isHexString(val) ? entropy >= 3.0 : entropy >= 3.5;
        if (!passesEntropy) {
          continue;
        }

        const elevated = AGENT_AND_MCP_SOURCE_KINDS.has(context.sourceKind);
        results.push({
          start,
          end,
          rawMatch: val,
          suggestedEnvVar: deriveEnvVarName(keyName, 'API_SECRET'),
          severity: elevated ? 'high' : 'medium',
          confidence: 'medium',
        });
      }
      return results;
    },
  },
  {
    definition: {
      id: 'AG-SEC-022',
      name: 'OpenRouter API Key',
      provider: 'OpenRouter',
      category: 'secret',
      defaultSeverity: 'critical',
      description: 'OpenRouter API key detected in plaintext.',
      remediation:
        'Revoke the exposed key in OpenRouter Keys settings, rotate it, and reference it via $OPENROUTER_API_KEY.',
      suggestedEnvVar: 'OPENROUTER_API_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, OPENROUTER_KEY_RE, context, true),
  },
  {
    definition: {
      id: 'AG-SEC-023',
      name: 'Groq API Key',
      provider: 'Groq',
      category: 'secret',
      defaultSeverity: 'high',
      description: 'Groq API key detected in plaintext.',
      remediation:
        'Revoke the exposed key in the Groq Console, rotate it, and reference it via $GROQ_API_KEY.',
      suggestedEnvVar: 'GROQ_API_KEY',
      cwe: 'CWE-798',
    },
    priority: 100,
    isProviderSpecific: true,
    detect: (line, context) => collectRegexMatches(line, GROQ_KEY_RE, context, true),
  },
];

// --- Config & Hygiene Rules (AG-CFG-001..AG-CFG-002, AG-HYG-001..AG-HYG-006) ---

export const CONFIG_AND_HYGIENE_RULES: readonly RuleDefinition[] = [
  {
    id: 'AG-CFG-001',
    name: 'Claude Allowlist Inline Secret',
    provider: 'Claude Code',
    category: 'agent-config',
    defaultSeverity: 'critical',
    description:
      'A Claude Code permissions.allow entry in .claude/settings*.json contains a raw inline secret or credential (anthropics/claude-code#13106).',
    remediation:
      'Parameterize the secret with an environment variable (e.g. $API_TOKEN) or remove the allowlist entry. Auto-fixable via `agent-guard fix`.',
    cwe: 'CWE-798',
  },
  {
    id: 'AG-CFG-002',
    name: 'MCP Config Hardcoded Secret',
    provider: 'MCP',
    category: 'agent-config',
    defaultSeverity: 'high',
    description:
      'An MCP server configuration (mcp.json / .mcp.json / .cursor/mcp.json / .windsurf/mcp.json) contains a hardcoded secret in env or args instead of an environment variable reference.',
    remediation:
      'Replace the hardcoded secret with ${env:VAR_NAME} (or $VAR_NAME) and provide it from your shell environment. Auto-fixable via `agent-guard fix`.',
    cwe: 'CWE-798',
  },
  {
    id: 'AG-HYG-001',
    name: 'Tracked .claude/settings.local.json',
    provider: 'Claude Code',
    category: 'config-hygiene',
    defaultSeverity: 'critical',
    description:
      '.claude/settings.local.json is tracked in the Git index. Local Claude Code settings frequently persist personal command allowlists and credentials.',
    remediation:
      'Untrack the file with `git rm --cached .claude/settings.local.json`, add it to .gitignore (or run `agent-guard harden`), and rotate any exposed credentials.',
    cwe: 'CWE-200',
  },
  {
    id: 'AG-HYG-002',
    name: 'Unignored .claude/settings.local.json',
    provider: 'Claude Code',
    category: 'config-hygiene',
    defaultSeverity: 'high',
    description:
      '.claude/settings.local.json exists in a Git repository and is not ignored by .gitignore, risking accidental commits of local AI agent credentials.',
    remediation:
      'Add `.claude/settings.local.json` to `.gitignore` (auto-fixable via `agent-guard fix` or `agent-guard harden`).',
    cwe: 'CWE-200',
  },
  {
    id: 'AG-HYG-003',
    name: 'Git-Tracked .env File',
    provider: 'Environment',
    category: 'config-hygiene',
    defaultSeverity: 'critical',
    description:
      'A non-example .env file (.env or .env.*) is tracked in the Git index, exposing local secrets in version control.',
    remediation:
      'Untrack with `git rm --cached <file>`, add `.env` and `.env.*` to `.gitignore`, and rotate all exposed secrets.',
    cwe: 'CWE-200',
  },
  {
    id: 'AG-HYG-004',
    name: 'Missing AI Agent .env Deny Protection',
    provider: 'AI Agent',
    category: 'config-hygiene',
    defaultSeverity: 'medium',
    description:
      'A local .env file exists alongside .claude/ or .cursor/, but .claude/settings.json lacks .env deny rules or .cursorignore lacks .env entries.',
    remediation:
      'Run `agent-guard harden` to add Read/Edit/Bash .env deny rules to .claude/settings.json and add .env entries to .cursorignore.',
    cwe: 'CWE-200',
  },
  {
    id: 'AG-HYG-005',
    name: 'Real Secret in .env.example',
    provider: 'Environment',
    category: 'config-hygiene',
    defaultSeverity: 'high',
    description:
      'An example/template environment file (.env.example, .env.sample, .env.template) contains an apparent live secret instead of a placeholder.',
    remediation:
      'Replace the live value with a safe placeholder (e.g. your_api_key_here) and rotate the exposed credential.',
    cwe: 'CWE-798',
  },
  {
    id: 'AG-HYG-006',
    name: 'Permissive Credential Store Permissions',
    provider: 'Codex',
    category: 'config-hygiene',
    defaultSeverity: 'medium',
    description: 'Global AI tool credential store file is readable by group or other local users.',
    remediation: 'Restrict file permissions (for example: chmod 600 ~/.codex/auth.json).',
    cwe: 'CWE-732',
  },
];

export const RULE_REGISTRY: readonly RuleDefinition[] = Object.freeze([
  ...SECRET_DETECTOR_RULES.map((rule) => rule.definition),
  ...CONFIG_AND_HYGIENE_RULES,
]);

const RULE_BY_ID: ReadonlyMap<string, RuleDefinition> = new Map(
  RULE_REGISTRY.map((rule) => [rule.id, rule]),
);

export function getRuleById(id: string): RuleDefinition | undefined {
  return RULE_BY_ID.get(id);
}

export function getAllRules(): readonly RuleDefinition[] {
  return RULE_REGISTRY;
}
