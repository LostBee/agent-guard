import { SEVERITY_RANK } from '../types.js';
import type { Confidence, DetectContext, RawDetection, Severity } from '../types.js';
import { shannonEntropy } from './entropy.js';
import { hasInlineIgnore, isLikelyFalsePositive } from './filters.js';
import { computeFindingId, maskLineSnippet, maskLineSnippetFocused, maskSecret } from './mask.js';
import type { SecretDetectorRule, SecretMatch } from './patterns.js';
import {
  deriveEnvVarName,
  getAllRules,
  getRuleById,
  RULE_REGISTRY,
  SECRET_DETECTOR_RULES,
} from './patterns.js';

export {
  RULE_REGISTRY,
  getRuleById,
  getAllRules,
  maskSecret,
  maskLineSnippet,
  computeFindingId,
  shannonEntropy,
  isLikelyFalsePositive,
};

interface CandidateDetection {
  rule: SecretDetectorRule;
  match: SecretMatch;
  severity: Severity;
  confidence: Confidence;
  maskedMatch: string;
}

const PEM_STANDALONE_BEGIN_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----\s*$/;
const PEM_END_RE = /-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/;
const PEM_BODY_LINE_RE = /^[A-Za-z0-9+/=\s]+$/;

// Claude Code allowlist wrappers like Bash(...), WebFetch(...), Shell(...), PowerShell(...)
const CLAUDE_WRAPPER_RE = /^((?:Bash|Shell|Exec|Cmd|PowerShell|WebFetch)\()([\s\S]*)\)$/;

// Fish shell `set -x KEY VALUE` / `set -gx KEY VALUE` / `set --export KEY VALUE`
const FISH_SET_SECRET_RE =
  /(?:^|[;&|]\s*)set\s+(?:-[a-zA-Z]*x[a-zA-Z]*|--export)(?:\s+-[a-zA-Z]+)*\s+([A-Za-z0-9_.-]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|CLIENT[_-]?SECRET|SIGNING[_-]?SECRET|ENCRYPTION[_-]?KEY|WEBHOOK[_-]?SECRET)[A-Za-z0-9_.-]*)\s+(?:"([^"\\\r\n]{16,})"|'([^'\\\r\n]{16,})'|([^\s"'`\\,;)\]}]{16,}))/gi;

// curl -u user:password / --user user:password
const CURL_BASIC_USER_RE =
  /(?:^|[\s(\[;,])(?:-u|--user)(?:=|\s+)(?:\\?["'])?([^:\s"'`\\]+):([^\s"'`\\)\]}]+)(?:\\?["'])?/gi;

// Canonical secret value extraction patterns for remediation & post-processing
const EXTRACT_AUTH_HEADER_RE =
  /^((?:Proxy-)?Authorization\s*:\s*)(['"]?)(?:Bearer|Basic|Token)\s+(.+?)(\2)$/i;
const EXTRACT_BEARER_PREFIX_RE = /^((?:Bearer|Basic|Token)\s+)(.+)$/i;
const EXTRACT_HEADER_FLAG_RE =
  /^(?:(?:-H|--header)(?:=|\s+))(['"]?)\s*([A-Za-z0-9-]+)\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?(.+?)\s*(\1)$/i;
const EXTRACT_CLI_FLAG_RE =
  /^(--?(?:token|api-key|apikey|password|passwd|secret|auth-token|access-token)(?:=|\s+))(['"]?)(.+?)(\2)$/i;
const EXTRACT_ASSIGNMENT_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*([:=])\s*(['"]?)(.+?)(\3)$/;
const EXTRACT_HEADER_VALUE_RE =
  /^([A-Za-z0-9-]+)\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?(['"]?)(.+?)(\2)$/i;

/**
 * Unwraps common wrapper formats (`Authorization:` / `Proxy-Authorization:` headers,
 * `-H "Header: ..."`, CLI flags, `KEY=value` / `KEY: value` assignments, or `Header: value`
 * strings) from a detection's `rawMatch` so remediators replace only the credential token.
 */
export function extractSecretValueFromMatch(detection: RawDetection): {
  rawValue: string;
  derivedEnvVar?: string;
} {
  const raw = detection.rawMatch;

  const authMatch = EXTRACT_AUTH_HEADER_RE.exec(raw);
  if (authMatch !== null && authMatch[3] !== undefined && authMatch[3].trim().length > 0) {
    return { rawValue: authMatch[3].trim() };
  }

  const bearerMatch = EXTRACT_BEARER_PREFIX_RE.exec(raw);
  if (bearerMatch !== null && bearerMatch[2] !== undefined && bearerMatch[2].trim().length > 0) {
    return { rawValue: bearerMatch[2].trim() };
  }

  const headerFlagMatch = EXTRACT_HEADER_FLAG_RE.exec(raw);
  if (headerFlagMatch !== null && headerFlagMatch[3] !== undefined) {
    const value = headerFlagMatch[3].trim();
    if (value.length > 0) {
      const headerName = headerFlagMatch[2]?.trim();
      return headerName !== undefined && headerName.length > 0
        ? { rawValue: value, derivedEnvVar: headerName }
        : { rawValue: value };
    }
  }

  const cliFlagMatch = EXTRACT_CLI_FLAG_RE.exec(raw);
  if (cliFlagMatch !== null && cliFlagMatch[3] !== undefined) {
    const value = cliFlagMatch[3].trim();
    if (value.length > 0) {
      const flagPart = cliFlagMatch[1] ?? '';
      const flagName = flagPart.replace(/^-+/, '').replace(/[=\s]+$/, '');
      return flagName.length > 0
        ? { rawValue: value, derivedEnvVar: flagName }
        : { rawValue: value };
    }
  }

  const assignMatch = EXTRACT_ASSIGNMENT_RE.exec(raw);
  if (assignMatch !== null && assignMatch[1] !== undefined && assignMatch[4] !== undefined) {
    const sep = assignMatch[2];
    const value = assignMatch[4];
    if (!(sep === ':' && value.startsWith('//')) && value.length > 0) {
      return {
        rawValue: value,
        derivedEnvVar: assignMatch[1],
      };
    }
  }

  if (!raw.includes('://')) {
    const headerValMatch = EXTRACT_HEADER_VALUE_RE.exec(raw);
    if (headerValMatch !== null && headerValMatch[3] !== undefined) {
      const value = headerValMatch[3].trim();
      if (value.length > 0) {
        const headerName = headerValMatch[1]?.trim();
        return headerName !== undefined && headerName.length > 0
          ? { rawValue: value, derivedEnvVar: headerName }
          : { rawValue: value };
      }
    }
  }

  return { rawValue: raw };
}

function spansOverlap(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
  return aStart < bEnd && bStart < aEnd;
}

function deduplicateCandidates(candidates: CandidateDetection[]): CandidateDetection[] {
  const sorted = [...candidates].sort((a, b) => {
    if (b.rule.priority !== a.rule.priority) {
      return b.rule.priority - a.rule.priority;
    }
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }
    const lenDiff = (b.match.end - b.match.start) - (a.match.end - a.match.start);
    if (lenDiff !== 0) {
      return lenDiff;
    }
    if (a.match.start !== b.match.start) {
      return a.match.start - b.match.start;
    }
    return a.rule.definition.id.localeCompare(b.rule.definition.id);
  });

  const selected: CandidateDetection[] = [];
  for (const candidate of sorted) {
    const overlapsExisting = selected.some((kept) =>
      spansOverlap(candidate.match.start, candidate.match.end, kept.match.start, kept.match.end),
    );
    if (!overlapsExisting) {
      selected.push(candidate);
    }
  }

  selected.sort((a, b) => a.match.start - b.match.start || a.match.end - b.match.end);
  return selected;
}

function finalizeDetections(
  sourceLine: string,
  lineNumber: number,
  selected: CandidateDetection[],
): RawDetection[] {
  const allSpans = selected.map((c) => ({
    start: c.match.start,
    end: c.match.end,
    masked: c.maskedMatch,
  }));

  return selected.map((c, idx) => {
    const snippet = maskLineSnippetFocused(sourceLine, allSpans, idx, 140);
    const suggestedEnvVar = c.match.suggestedEnvVar ?? c.rule.definition.suggestedEnvVar;
    const message = c.match.message ?? `${c.rule.definition.name} detected (${c.maskedMatch})`;

    const detection: RawDetection = {
      ruleId: c.rule.definition.id,
      ruleName: c.rule.definition.name,
      provider: c.rule.definition.provider,
      category: c.rule.definition.category,
      severity: c.severity,
      confidence: c.confidence,
      line: lineNumber,
      column: c.match.start + 1,
      endColumn: c.match.end + 1,
      rawMatch: c.match.rawMatch,
      maskedMatch: c.maskedMatch,
      maskedSnippet: snippet,
      message,
      remediation: c.rule.definition.remediation,
    };

    if (suggestedEnvVar !== undefined) {
      detection.suggestedEnvVar = suggestedEnvVar;
    }

    return detection;
  });
}

function collectLineCandidates(line: string, context: DetectContext): CandidateDetection[] {
  const candidates: CandidateDetection[] = [];

  for (const rule of SECRET_DETECTOR_RULES) {
    const matches = rule.detect(line, context);
    for (const match of matches) {
      const severity = match.severity ?? rule.definition.defaultSeverity;
      const confidence: Confidence =
        match.confidence ?? (rule.isProviderSpecific ? 'high' : 'medium');
      const maskedMatch = maskSecret(match.rawMatch);
      candidates.push({
        rule,
        match,
        severity,
        confidence,
        maskedMatch,
      });
    }
  }

  return candidates;
}

function collectCommandExtraCandidates(
  cmdLine: string,
  context: DetectContext,
): CandidateDetection[] {
  const candidates: CandidateDetection[] = [];
  const genericRule = SECRET_DETECTOR_RULES.find((r) => r.definition.id === 'AG-SEC-021');
  const cliRule = SECRET_DETECTOR_RULES.find((r) => r.definition.id === 'AG-SEC-020');

  // Fish shell `set -gx KEY <secret>`
  if (genericRule !== undefined) {
    FISH_SET_SECRET_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = FISH_SET_SECRET_RE.exec(cmdLine)) !== null) {
      const keyName = m[1];
      const val = m[2] ?? m[3] ?? m[4];
      if (keyName === undefined || val === undefined || val.length < 16) {
        continue;
      }
      if (isLikelyFalsePositive(val, { line: cmdLine, filePath: context.filePath, isProviderSpecific: false })) {
        continue;
      }
      if (shannonEntropy(val) < 3.5) {
        continue;
      }
      const offset = m[0].lastIndexOf(val);
      const start = offset >= 0 ? m.index + offset : m.index;
      const maskedMatch = maskSecret(val);
      const isAgentConfig =
        context.sourceKind === 'claude-settings' ||
        context.sourceKind === 'mcp-config' ||
        context.sourceKind === 'cursor-config' ||
        context.sourceKind === 'codex-config' ||
        context.sourceKind === 'windsurf-config' ||
        context.sourceKind === 'global-config';
      candidates.push({
        rule: genericRule,
        match: {
          start,
          end: start + val.length,
          rawMatch: val,
          suggestedEnvVar: deriveEnvVarName(keyName, 'API_SECRET'),
          severity: isAgentConfig ? 'high' : 'medium',
          confidence: 'medium',
        },
        severity: isAgentConfig ? 'high' : 'medium',
        confidence: 'medium',
        maskedMatch,
      });
    }
  }

  // `curl -u user:password` / `--user user:password`
  if (cliRule !== undefined) {
    CURL_BASIC_USER_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = CURL_BASIC_USER_RE.exec(cmdLine)) !== null) {
      const pass = m[2];
      if (pass === undefined || pass.length < 12) {
        continue;
      }
      if (isLikelyFalsePositive(pass, { line: cmdLine, filePath: context.filePath, isProviderSpecific: false })) {
        continue;
      }
      if (shannonEntropy(pass) < 3.2) {
        continue;
      }
      const offset = m[0].lastIndexOf(pass);
      const start = offset >= 0 ? m.index + offset : m.index;
      candidates.push({
        rule: cliRule,
        match: {
          start,
          end: start + pass.length,
          rawMatch: pass,
          suggestedEnvVar: 'API_PASSWORD',
        },
        severity: cliRule.definition.defaultSeverity,
        confidence: 'high',
        maskedMatch: maskSecret(pass),
      });
    }
  }

  return candidates;
}

export function detectSecretsInLine(
  line: string,
  lineNumber: number,
  context: DetectContext,
): RawDetection[] {
  if (line.length === 0 || hasInlineIgnore(line)) {
    return [];
  }

  const candidates = collectLineCandidates(line, context);
  if (candidates.length === 0) {
    return [];
  }

  const selected = deduplicateCandidates(candidates);
  return finalizeDetections(line, lineNumber, selected);
}

export function detectSecretsInText(text: string, context: DetectContext): RawDetection[] {
  const normalized = text.startsWith('\uFEFF') ? text.slice(1) : text;
  if (normalized.length === 0) {
    return [];
  }

  const lines = normalized.split(/\r?\n/);
  const results: RawDetection[] = [];
  let inPemBlock = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === undefined) {
      continue;
    }

    if (inPemBlock) {
      if (PEM_END_RE.test(line)) {
        inPemBlock = false;
        continue;
      }
      if (line.trim().length === 0 || PEM_BODY_LINE_RE.test(line)) {
        continue;
      }
      // Non-base64 content encountered: exit PEM block defensively and scan line normally
      inPemBlock = false;
    }

    const lineDetections = detectSecretsInLine(line, i + 1, context);
    if (lineDetections.length > 0) {
      results.push(...lineDetections);
    }

    if (PEM_STANDALONE_BEGIN_RE.test(line) && !PEM_END_RE.test(line)) {
      inPemBlock = true;
    }
  }

  return results;
}

export function detectSecretsInCommand(
  command: string,
  context: DetectContext,
  lineNumber = 1,
): RawDetection[] {
  if (command.length === 0 || hasInlineIgnore(command)) {
    return [];
  }

  let inner = command;
  let innerOffset = 0;

  const wrapperMatch = CLAUDE_WRAPPER_RE.exec(command);
  if (wrapperMatch !== null) {
    const prefix = wrapperMatch[1] ?? '';
    const body = wrapperMatch[2] ?? '';
    innerOffset = prefix.length;
    // Strip Claude Code trailing wildcard suffix `:*` without altering start offsets
    inner = body.endsWith(':*') ? body.slice(0, -2) : body;
  }

  const lines = inner.split(/\r?\n/);
  const commandLines = command.split(/\r?\n/);
  const results: RawDetection[] = [];
  let inPemBlock = false;

  for (let i = 0; i < lines.length; i += 1) {
    const subLine = lines[i];
    if (subLine === undefined) {
      continue;
    }
    if (hasInlineIgnore(subLine)) {
      continue;
    }

    if (inPemBlock) {
      if (PEM_END_RE.test(subLine)) {
        inPemBlock = false;
        continue;
      }
      if (subLine.trim().length === 0 || PEM_BODY_LINE_RE.test(subLine)) {
        continue;
      }
      inPemBlock = false;
    }

    const colOffset = i === 0 ? innerOffset : 0;
    const rawCandidates = [
      ...collectLineCandidates(subLine, context),
      ...collectCommandExtraCandidates(subLine, context),
    ];

    if (rawCandidates.length > 0) {
      const shiftedCandidates: CandidateDetection[] = rawCandidates.map((c) => ({
        ...c,
        match: {
          ...c.match,
          start: c.match.start + colOffset,
          end: c.match.end + colOffset,
        },
      }));
      const selected = deduplicateCandidates(shiftedCandidates);
      const displayLine = commandLines[i] ?? subLine;
      results.push(...finalizeDetections(displayLine, lineNumber + i, selected));
    }

    if (PEM_STANDALONE_BEGIN_RE.test(subLine) && !PEM_END_RE.test(subLine)) {
      inPemBlock = true;
    }
  }

  return results;
}
