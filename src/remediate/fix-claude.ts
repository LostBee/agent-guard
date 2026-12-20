import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  detectSecretsInCommand,
  detectSecretsInText,
  maskSecret,
} from '../detectors/index.js';
import {
  discoverGlobalTargets,
  discoverLocalTargets,
  parseJsonc,
  safeReadTextFile,
} from '../scanners/index.js';
import type {
  DetectContext,
  FixAction,
  FixOptions,
  RawDetection,
  ScanWarning,
} from '../types.js';
import {
  createBackup,
  detectEol,
  formatDisplayPath,
  hasJsonComments,
  isPlainObject,
  sanitizeEnvVarName,
  writeTextFileAtomic,
} from './backup.js';

export interface FixModuleOutput {
  actions: FixAction[];
  warnings: ScanWarning[];
  backupPaths: string[];
}

interface SecretSpan {
  start: number;
  end: number;
  rawValue: string;
  envVar: string;
  ruleId: string;
  priority: number;
}

interface TargetCandidate {
  absolutePath: string;
  displayPath: string;
  isGlobal: boolean;
}

const PEM_HEADER_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/;

const AUTH_HEADER_RE = /^((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)(.+)$/i;
const BEARER_PREFIX_RE = /^((?:Bearer|Basic|Token)\s+)(.+)$/i;
const CLI_FLAG_RE =
  /^(--?(?:token|api-key|apikey|password|passwd|secret|auth-token|access-token)(?:=|\s+))(['"]?)(.+?)(\2)$/i;
const HEADER_FLAG_RE =
  /^(-H\s+['"]?([A-Za-z0-9-]+)\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?)(.+?)(['"]?)$/i;
const ASSIGNMENT_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*([:=])\s*(['"]?)(.+?)(\3)$/;

function canonicalPathKey(filePath: string): string {
  const resolved = path.resolve(filePath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isClaudeSettingsBasename(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  return base === 'settings.local.json' || base === 'settings.json';
}

function collectClaudeTargets(rootPath: string, options: FixOptions): TargetCandidate[] {
  const seen = new Set<string>();
  const targets: TargetCandidate[] = [];

  const addCandidate = (absolutePath: string, isGlobal: boolean): void => {
    const resolved = path.resolve(absolutePath);
    const key = canonicalPathKey(resolved);
    if (seen.has(key) || !fs.existsSync(resolved)) {
      return;
    }
    try {
      if (!fs.statSync(resolved).isFile()) {
        return;
      }
    } catch {
      return;
    }
    seen.add(key);
    targets.push({
      absolutePath: resolved,
      displayPath: formatDisplayPath(rootPath, resolved, isGlobal, options.homeDir),
      isGlobal,
    });
  };

  addCandidate(path.join(rootPath, '.claude', 'settings.local.json'), false);
  addCandidate(path.join(rootPath, '.claude', 'settings.json'), false);

  for (const target of discoverLocalTargets(rootPath)) {
    if (target.sourceKind === 'claude-settings' && isClaudeSettingsBasename(target.absolutePath)) {
      addCandidate(target.absolutePath, false);
    }
  }

  if (options.global) {
    const homeDir = options.homeDir ?? os.homedir();
    addCandidate(path.join(homeDir, '.claude', 'settings.local.json'), true);
    addCandidate(path.join(homeDir, '.claude', 'settings.json'), true);

    for (const target of discoverGlobalTargets(homeDir, options.env)) {
      if (isClaudeSettingsBasename(target.absolutePath)) {
        const parent = path.basename(path.dirname(target.absolutePath)).toLowerCase();
        if (parent === '.claude') {
          addCandidate(target.absolutePath, true);
        }
      }
    }
  }

  return targets;
}

/**
 * Unwrap prefix structures that generic detectors (`AG-SEC-019`, `AG-SEC-020`,
 * `AG-SEC-021`, `AG-SEC-004`, `AG-SEC-015`) may include in `rawMatch`, so only
 * the actual credential token is replaced/masked.
 */
function extractSecretValueFromMatch(detection: RawDetection): {
  rawValue: string;
  derivedEnvVar?: string;
} {
  const raw = detection.rawMatch;

  const authMatch = AUTH_HEADER_RE.exec(raw);
  if (authMatch && authMatch[2]) {
    return { rawValue: authMatch[2].trim() };
  }

  const bearerMatch = BEARER_PREFIX_RE.exec(raw);
  if (bearerMatch && bearerMatch[2]) {
    return { rawValue: bearerMatch[2].trim() };
  }

  const headerFlagMatch = HEADER_FLAG_RE.exec(raw);
  if (headerFlagMatch && headerFlagMatch[3]) {
    return {
      rawValue: headerFlagMatch[3].trim(),
      derivedEnvVar: headerFlagMatch[2],
    };
  }

  const cliFlagMatch = CLI_FLAG_RE.exec(raw);
  if (cliFlagMatch && cliFlagMatch[3]) {
    const flagPart = cliFlagMatch[1] ?? '';
    const flagName = flagPart.replace(/^-+/, '').replace(/[=\s]+$/, '');
    return {
      rawValue: cliFlagMatch[3],
      derivedEnvVar: flagName,
    };
  }

  const assignMatch = ASSIGNMENT_RE.exec(raw);
  if (assignMatch && assignMatch[1] && assignMatch[4]) {
    return {
      rawValue: assignMatch[4],
      derivedEnvVar: assignMatch[1],
    };
  }

  return { rawValue: raw };
}

function detectionPriority(detection: RawDetection): number {
  const isGeneric =
    detection.ruleId === 'AG-SEC-019' ||
    detection.ruleId === 'AG-SEC-020' ||
    detection.ruleId === 'AG-SEC-021';
  return isGeneric ? 1 : 2;
}

function locateSecretSpans(entry: string, detections: readonly RawDetection[]): SecretSpan[] {
  const rawSpans: SecretSpan[] = [];

  for (const detection of detections) {
    const { rawValue, derivedEnvVar } = extractSecretValueFromMatch(detection);
    if (!rawValue) {
      continue;
    }
    const envVar = sanitizeEnvVarName(detection.suggestedEnvVar ?? derivedEnvVar, 'API_TOKEN');
    const priority = detectionPriority(detection);

    let searchFrom = 0;
    let foundAny = false;
    while (searchFrom < entry.length) {
      const idx = entry.indexOf(rawValue, searchFrom);
      if (idx === -1) {
        break;
      }
      foundAny = true;
      rawSpans.push({
        start: idx,
        end: idx + rawValue.length,
        rawValue,
        envVar,
        ruleId: detection.ruleId,
        priority,
      });
      searchFrom = idx + rawValue.length;
    }

    if (!foundAny && detection.rawMatch !== rawValue) {
      let fallbackFrom = 0;
      while (fallbackFrom < entry.length) {
        const idx = entry.indexOf(detection.rawMatch, fallbackFrom);
        if (idx === -1) {
          break;
        }
        rawSpans.push({
          start: idx,
          end: idx + detection.rawMatch.length,
          rawValue: detection.rawMatch,
          envVar,
          ruleId: detection.ruleId,
          priority,
        });
        fallbackFrom = idx + detection.rawMatch.length;
      }
    }
  }

  // Prefer higher priority (provider-specific), then longer spans, then earlier start.
  rawSpans.sort((a, b) => {
    if (b.priority !== a.priority) {
      return b.priority - a.priority;
    }
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) {
      return lenDiff;
    }
    return a.start - b.start;
  });

  const nonOverlapping: SecretSpan[] = [];
  for (const span of rawSpans) {
    const overlaps = nonOverlapping.some(
      (kept) => span.start < kept.end && span.end > kept.start,
    );
    if (!overlaps) {
      nonOverlapping.push(span);
    }
  }

  nonOverlapping.sort((a, b) => a.start - b.start);
  return nonOverlapping;
}

/**
 * Determine quote context at `index` inside a shell command string.
 */
function getQuoteContext(entry: string, index: number): 'none' | 'double' | 'single' {
  let quote: 'none' | 'double' | 'single' = 'none';
  let escaped = false;

  for (let i = 0; i < index; i += 1) {
    const ch = entry[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== 'single') {
      escaped = true;
      continue;
    }
    if (quote === 'none') {
      if (ch === '"') {
        quote = 'double';
      } else if (ch === "'") {
        quote = 'single';
      }
    } else if (quote === 'double' && ch === '"') {
      quote = 'none';
    } else if (quote === 'single' && ch === "'") {
      quote = 'none';
    }
  }

  return quote;
}

/**
 * Check whether `[start, end)` lies inside a URI or immediately adjacent to
 * characters that require `${ENV_VAR}` bracing.
 */
function needsBracedEnvVar(entry: string, start: number, end: number): boolean {
  const quote = getQuoteContext(entry, start);
  if (quote === 'double' || quote === 'single') {
    return true;
  }

  const nextChar = entry[end];
  if (nextChar !== undefined && /[A-Za-z0-9_@:/?&=#.-]/.test(nextChar)) {
    return true;
  }

  // Check if token is part of a URI token (look back to whitespace/quote/paren)
  let tokenStart = start;
  while (tokenStart > 0) {
    const prev = entry[tokenStart - 1];
    if (prev === undefined || /[\s"'()]/.test(prev)) {
      break;
    }
    tokenStart -= 1;
  }
  const tokenPrefix = entry.slice(tokenStart, start);
  if (tokenPrefix.includes('://')) {
    return true;
  }

  return false;
}

function buildMaskedEntry(entry: string, spans: readonly SecretSpan[]): string {
  // Always redact PEM blocks completely first.
  const pemMatch = PEM_HEADER_RE.exec(entry);
  if (pemMatch) {
    const prefix = entry.slice(0, pemMatch.index + pemMatch[0].length);
    return `${prefix} [REDACTED]`;
  }

  if (spans.length === 0) {
    return entry;
  }

  let masked = entry;
  for (let i = spans.length - 1; i >= 0; i -= 1) {
    const span = spans[i];
    if (!span) {
      continue;
    }
    masked =
      masked.slice(0, span.start) + maskSecret(span.rawValue) + masked.slice(span.end);
  }

  return masked.length > 200 ? `${masked.slice(0, 197)}...` : masked;
}

function containsAnyRawSecret(text: string, spans: readonly SecretSpan[]): boolean {
  for (const span of spans) {
    if (span.rawValue.length >= 6 && text.includes(span.rawValue)) {
      return true;
    }
  }
  return false;
}

function parameterizeEntry(entry: string, spans: readonly SecretSpan[]): string {
  let result = entry;

  for (let i = spans.length - 1; i >= 0; i -= 1) {
    const span = spans[i];
    if (!span) {
      continue;
    }

    const prevChar = result[span.start - 1];
    const nextChar = result[span.end];

    // If the secret is the sole content of a single-quoted literal `'secret'`,
    // switch to double quotes `"${ENV_VAR}"` so POSIX shells actually expand it.
    if (prevChar === "'" && nextChar === "'") {
      result =
        result.slice(0, span.start - 1) +
        `"\${${span.envVar}}"` +
        result.slice(span.end + 1);
      continue;
    }

    const replacement = needsBracedEnvVar(result, span.start, span.end)
      ? `\${${span.envVar}}`
      : `$${span.envVar}`;

    result = result.slice(0, span.start) + replacement + result.slice(span.end);
  }

  return result;
}

function detectAllSecretsInEntry(entry: string, context: DetectContext): RawDetection[] {
  const detections: RawDetection[] = detectSecretsInCommand(entry, context, 1);
  if (!entry.includes('\n') && !entry.includes('\r')) {
    return detections;
  }

  const textDetections: RawDetection[] = detectSecretsInText(entry, context);
  if (detections.length === 0) {
    return textDetections;
  }

  const seen = new Set(detections.map((d) => `${d.ruleId}:${d.rawMatch}`));
  const merged = [...detections];
  for (const d of textDetections) {
    const key = `${d.ruleId}:${d.rawMatch}`;
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(d);
    }
  }
  return merged;
}

export function fixClaudeConfigs(rootPath: string, options: FixOptions): FixModuleOutput {
  const actions: FixAction[] = [];
  const warnings: ScanWarning[] = [];
  const backupPaths: string[] = [];
  const dryRun = Boolean(options.dryRun);
  const noBackup = Boolean(options.noBackup);

  const targets = collectClaudeTargets(rootPath, options);

  for (const target of targets) {
    const read = safeReadTextFile(target.absolutePath);
    if (!read.ok || read.content === undefined) {
      if (read.warning) {
        warnings.push(read.warning);
      }
      continue;
    }

    const commentsPresent = hasJsonComments(read.content);
    const parsed = parseJsonc<unknown>(read.content);
    if (!parsed.ok) {
      warnings.push({
        code: 'INVALID_JSON',
        file: target.displayPath,
        message: `Skipping ${target.displayPath}: ${parsed.error}`,
      });
      continue;
    }

    if (!isPlainObject(parsed.value)) {
      continue;
    }

    const permissions = parsed.value['permissions'];
    if (!isPlainObject(permissions) || !Array.isArray(permissions['allow'])) {
      continue;
    }

    const allowList = permissions['allow'];
    const context: DetectContext = {
      filePath: target.displayPath,
      sourceKind: target.isGlobal ? 'global-config' : 'claude-settings',
    };

    const fileActions: FixAction[] = [];
    const updatedAllow: unknown[] = [];
    let modified = false;

    for (let idx = 0; idx < allowList.length; idx += 1) {
      const entry = allowList[idx];
      if (typeof entry !== 'string') {
        updatedAllow.push(entry);
        continue;
      }

      const detections = detectAllSecretsInEntry(entry, context);
      const hasPem = PEM_HEADER_RE.test(entry) || detections.some((d) => d.ruleId === 'AG-SEC-017');

      if (detections.length === 0 && !hasPem) {
        updatedAllow.push(entry);
        continue;
      }

      const spans = locateSecretSpans(entry, detections);
      let beforeMasked = buildMaskedEntry(entry, spans);

      // Strict masking invariant: guarantee no raw secret escapes into beforeMasked.
      if (containsAnyRawSecret(beforeMasked, spans)) {
        beforeMasked = '(redacted unsafe allowlist entry)';
      }

      const isMultiline = entry.includes('\n') || entry.includes('\r');
      const unparameterizable = hasPem || isMultiline || spans.length === 0;

      if (!unparameterizable) {
        const parameterized = parameterizeEntry(entry, spans);
        const residual = detectAllSecretsInEntry(parameterized, context);
        const stillHasRaw = containsAnyRawSecret(parameterized, spans);

        if (residual.length === 0 && !stillHasRaw && parameterized !== entry) {
          modified = true;
          updatedAllow.push(parameterized);
          const envVars = Array.from(new Set(spans.map((s) => `$${s.envVar}`))).join(', ');
          fileActions.push({
            file: target.displayPath,
            absolutePath: target.absolutePath,
            kind: 'claude-allowlist-parameterize',
            description: `Parameterize inline secret in permissions.allow[${idx}] using ${envVars}`,
            beforeMasked,
            afterMasked: parameterized,
            applied: !dryRun,
            ruleId: 'AG-CFG-001',
          });
          continue;
        }
      }

      // Remove entry if it contains PEM key or cannot be safely parameterized.
      modified = true;
      fileActions.push({
        file: target.displayPath,
        absolutePath: target.absolutePath,
        kind: 'claude-allowlist-remove',
        description: hasPem
          ? `Remove permissions.allow[${idx}] containing embedded private key`
          : `Remove unparameterizable secret entry permissions.allow[${idx}]`,
        beforeMasked,
        afterMasked: '(removed)',
        applied: !dryRun,
        ruleId: 'AG-CFG-001',
      });
    }

    if (!modified) {
      continue;
    }

    // Deduplicate resulting allowlist entries preserving first-seen order.
    const seenStrings = new Set<string>();
    const dedupedAllow: unknown[] = [];
    for (const item of updatedAllow) {
      if (typeof item === 'string') {
        if (seenStrings.has(item)) {
          continue;
        }
        seenStrings.add(item);
      }
      dedupedAllow.push(item);
    }

    permissions['allow'] = dedupedAllow;

    if (commentsPresent) {
      warnings.push({
        code: 'INVALID_JSON',
        file: target.displayPath,
        message: `JSONC comments in ${target.displayPath} were stripped when writing remediated JSON.`,
      });
    }

    let backupPath: string | undefined;
    if (!dryRun) {
      if (!noBackup) {
        backupPath = createBackup(target.absolutePath);
        if (backupPath) {
          backupPaths.push(backupPath);
        }
      }
      const eol = read.eol ?? detectEol(read.content);
      const serialized = `${JSON.stringify(parsed.value, null, 2)}\n`;
      writeTextFileAtomic(target.absolutePath, serialized, eol);
    }

    for (const action of fileActions) {
      if (backupPath) {
        action.backupPath = backupPath;
      }
      actions.push(action);
    }
  }

  return { actions, warnings, backupPaths };
}
