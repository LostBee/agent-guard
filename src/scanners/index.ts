import fs from 'node:fs';
import path from 'node:path';
import type {
  AgentGuardConfig,
  Category,
  Finding,
  RawDetection,
  ScanOptions,
  ScanResult,
  ScanSummary,
  ScanTarget,
  ScanWarning,
  Severity,
} from '../types.js';
import { SEVERITY_RANK, VERSION } from '../types.js';
import { computeFindingId, detectSecretsInText, getRuleById } from '../detectors/index.js';
import {
  auditClaudeSettings,
  auditMcpConfig,
  hasClaudeEnvDenyRules,
  hasCursorEnvIgnore,
  isEnvVarReference,
  isHardcodedMcpEnvSecret,
  isSecretEnvKey,
  SECRET_ENV_KEY_RE,
} from './config-audit.js';
import {
  canonicalizePath,
  createOccurrenceCounter,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  isBinaryBuffer,
  safeReadTextFile,
  toPosixPath,
  toPosixRelative,
} from './fs-utils.js';
import {
  getGitTrackedFiles,
  isGitIgnored,
  resolveGitDir,
  resolveGitHooksDir,
  resolveGitRoot,
  scanGitHistory,
  scanGitStaged,
} from './git.js';
import { parseJsonc, stripJsonComments } from './jsonc.js';
import { scanShellHistory } from './shell-history.js';
import { discoverTranscriptTargets, scanClaudeTranscripts } from './transcripts.js';
import {
  analyzeEnvDrift,
  discoverGlobalTargets,
  discoverLocalTargets,
  isBakFile,
  isClaudeLocalSettingsPath,
  isClaudeSettingsPath,
  isEnvExampleFile,
  isMcpConfigPath,
} from './targets.js';

export {
  canonicalizePath,
  safeReadTextFile,
  toPosixRelative,
  isBinaryBuffer,
  stripJsonComments,
  parseJsonc,
  discoverLocalTargets,
  discoverGlobalTargets,
  discoverTranscriptTargets,
  scanClaudeTranscripts,
  analyzeEnvDrift,
  resolveGitRoot,
  resolveGitDir,
  resolveGitHooksDir,
  getGitTrackedFiles,
  isGitIgnored,
  SECRET_ENV_KEY_RE,
  isSecretEnvKey,
  isEnvVarReference,
  isHardcodedMcpEnvSecret,
};

function getHygieneRuleMeta(
  ruleId: string,
  fallback: { name: string; provider: string; severity: Severity },
): { ruleName: string; provider: string; severity: Severity } {
  const def = getRuleById(ruleId);
  if (def) {
    return {
      ruleName: def.name,
      provider: def.provider,
      severity: def.defaultSeverity,
    };
  }
  return {
    ruleName: fallback.name,
    provider: fallback.provider,
    severity: fallback.severity,
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isExistingDirectory(dirPath: string): boolean {
  try {
    return fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function isExistingFile(filePath: string): boolean {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isGlobalCodexAuthTarget(target: ScanTarget): boolean {
  if (!target.isGlobal) return false;
  const lower = toPosixPath(target.displayPath).toLowerCase();
  return lower === '~/.codex/auth.json' || lower.endsWith('/.codex/auth.json');
}

function extractStringArrayField(
  obj: Record<string, unknown>,
  fieldName: string,
  displayPath: string,
  warnings: ScanWarning[],
): string[] | undefined {
  const raw = obj[fieldName];
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    warnings.push({
      code: 'INVALID_JSON',
      file: displayPath,
      message: `Ignoring invalid "${fieldName}" in ${displayPath}: expected an array of strings.`,
    });
    return undefined;
  }
  const strings: string[] = [];
  let hadNonString = false;
  for (const item of raw) {
    if (typeof item === 'string' && item.trim().length > 0) {
      strings.push(item.trim());
    } else if (typeof item !== 'string') {
      hadNonString = true;
    }
  }
  if (hadNonString) {
    warnings.push({
      code: 'INVALID_JSON',
      file: displayPath,
      message: `Some non-string entries in "${fieldName}" in ${displayPath} were ignored.`,
    });
  }
  return strings;
}

/**
 * Loads `.agent-guard.json` (or a custom ignore config path) using JSONC parsing.
 */
export function loadIgnoreConfig(
  rootPath: string,
  customPath?: string,
): { config: AgentGuardConfig; warnings: ScanWarning[] } {
  const warnings: ScanWarning[] = [];
  const resolvedRoot = path.resolve(rootPath);
  const configPath = customPath
    ? path.resolve(resolvedRoot, customPath)
    : path.join(resolvedRoot, '.agent-guard.json');
  const displayPath = customPath ? toPosixPath(customPath) : '.agent-guard.json';

  let exists = false;
  try {
    exists = fs.statSync(configPath).isFile();
  } catch {
    exists = false;
  }

  if (!exists) {
    if (customPath) {
      warnings.push({
        code: 'PATH_NOT_FOUND',
        file: displayPath,
        message: `Ignore config file not found: ${displayPath}`,
      });
    }
    return { config: {}, warnings };
  }

  const read = safeReadTextFile(configPath);
  if (!read.ok || read.content === undefined) {
    if (read.warning) {
      warnings.push({ ...read.warning, file: displayPath });
    }
    return { config: {}, warnings };
  }

  const parsed = parseJsonc<unknown>(read.content);
  if (!parsed.ok) {
    warnings.push({
      code: 'INVALID_JSON',
      file: displayPath,
      message: `Failed to parse ignore config ${displayPath}: ${parsed.error}`,
    });
    return { config: {}, warnings };
  }

  if (!isPlainObject(parsed.value)) {
    warnings.push({
      code: 'INVALID_JSON',
      file: displayPath,
      message: `Invalid ignore config ${displayPath}: expected a JSON object.`,
    });
    return { config: {}, warnings };
  }

  const config: AgentGuardConfig = {};
  const ignoreIds = extractStringArrayField(parsed.value, 'ignoreIds', displayPath, warnings);
  const ignorePaths = extractStringArrayField(parsed.value, 'ignorePaths', displayPath, warnings);
  const ignoreRules = extractStringArrayField(parsed.value, 'ignoreRules', displayPath, warnings);

  if (ignoreIds !== undefined) config.ignoreIds = ignoreIds;
  if (ignorePaths !== undefined) config.ignorePaths = ignorePaths;
  if (ignoreRules !== undefined) config.ignoreRules = ignoreRules;

  return { config, warnings };
}

function globToRegExp(glob: string): RegExp {
  let regexStr = '^';
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i]!;
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        // Consume `**/` or `**`
        if (glob[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 3;
        } else {
          regexStr += '.*';
          i += 2;
        }
      } else {
        regexStr += '[^/]*';
        i += 1;
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regexStr += `\\${ch}`;
      i += 1;
    } else {
      regexStr += ch;
      i += 1;
    }
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

function matchesIgnorePath(filePath: string, pattern: string): boolean {
  const normFile = toPosixPath(filePath).replace(/^\.\//, '');
  const normPattern = toPosixPath(pattern).replace(/^\.\//, '');
  if (!normPattern) return false;

  if (normPattern.includes('*') || normPattern.includes('?')) {
    return globToRegExp(normPattern).test(normFile);
  }

  if (normFile === normPattern) return true;
  const dirPrefix = normPattern.endsWith('/') ? normPattern : `${normPattern}/`;
  if (normFile.startsWith(dirPrefix)) return true;
  return normFile.includes(normPattern);
}

function applyIgnoreConfig(findings: readonly Finding[], config: AgentGuardConfig): Finding[] {
  const ignoreIdSet = config.ignoreIds ? new Set(config.ignoreIds) : null;
  const ignoreRuleSet = config.ignoreRules ? new Set(config.ignoreRules) : null;
  const ignorePaths = config.ignorePaths && config.ignorePaths.length > 0 ? config.ignorePaths : null;

  if (!ignoreIdSet && !ignoreRuleSet && !ignorePaths) {
    return [...findings];
  }

  return findings.filter((f) => {
    if (ignoreIdSet && ignoreIdSet.has(f.id)) return false;
    if (ignoreRuleSet && ignoreRuleSet.has(f.ruleId)) return false;
    if (ignorePaths && ignorePaths.some((p) => matchesIgnorePath(f.file, p))) return false;
    return true;
  });
}

function detectionToFinding(
  d: RawDetection,
  target: ScanTarget,
  nextOcc: (key: string) => number,
  gitTracked?: boolean,
): Finding {
  const anchor = d.maskedMatch;
  const occ = nextOcc(`${d.ruleId}\0${target.displayPath}\0${anchor}`);
  return {
    id: computeFindingId(d.ruleId, target.displayPath, anchor, occ),
    ruleId: d.ruleId,
    ruleName: d.ruleName,
    provider: d.provider,
    category: d.category,
    severity: d.severity,
    confidence: d.confidence,
    file: target.displayPath,
    absolutePath: target.absolutePath,
    sourceKind: target.sourceKind,
    line: d.line,
    column: d.column,
    endColumn: d.endColumn,
    maskedMatch: d.maskedMatch,
    maskedSnippet: d.maskedSnippet,
    message: d.message,
    remediation: d.remediation,
    autoFixable: false,
    suggestedEnvVar: d.suggestedEnvVar,
    gitTracked,
  };
}

function scanRegularTarget(
  target: ScanTarget,
  maxBytes: number,
  findings: Finding[],
  warnings: ScanWarning[],
  gitTracked?: boolean,
): { scanned: boolean; skipped: boolean } {
  const read = safeReadTextFile(target.absolutePath, maxBytes);
  if (!read.ok || read.content === undefined) {
    if (read.warning) {
      warnings.push({ ...read.warning, file: target.displayPath });
    }
    return { scanned: false, skipped: true };
  }

  const content = read.content;
  const posixPath = target.displayPath;

  if (target.sourceKind === 'claude-settings' || isClaudeSettingsPath(posixPath)) {
    const audited = auditClaudeSettings(content, target, gitTracked);
    findings.push(...audited.findings);
    warnings.push(...audited.warnings);
    return { scanned: true, skipped: false };
  }

  if (
    target.sourceKind === 'mcp-config' ||
    target.sourceKind === 'claude-desktop-config' ||
    isMcpConfigPath(posixPath)
  ) {
    const audited = auditMcpConfig(content, target, gitTracked);
    findings.push(...audited.findings);
    warnings.push(...audited.warnings);
    return { scanned: true, skipped: false };
  }

  const nextOcc = createOccurrenceCounter();
  const detections = detectSecretsInText(content, {
    filePath: target.displayPath,
    sourceKind: target.sourceKind,
  });
  for (const d of detections) {
    findings.push(detectionToFinding(d, target, nextOcc, gitTracked));
  }

  return { scanned: true, skipped: false };
}

function deduplicateAndSortFindings(rawFindings: Finding[]): Finding[] {
  const byId = new Map<string, Finding>();
  for (const f of rawFindings) {
    const existing = byId.get(f.id);
    if (!existing || SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.severity]) {
      byId.set(f.id, f);
    }
  }

  return Array.from(byId.values()).sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;

    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;

    const lineDiff = a.line - b.line;
    if (lineDiff !== 0) return lineDiff;

    return a.column - b.column;
  });
}

function buildSummary(
  findings: readonly Finding[],
  filesScanned: number,
  filesSkipped: number,
  durationMs: number,
): ScanSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const byCategory: Record<Category, number> = {
    secret: 0,
    'agent-config': 0,
    'config-hygiene': 0,
    'shell-history': 0,
  };
  let autoFixableCount = 0;

  for (const f of findings) {
    bySeverity[f.severity] += 1;
    byCategory[f.category] += 1;
    if (f.autoFixable) {
      autoFixableCount += 1;
    }
  }

  return {
    total: findings.length,
    bySeverity,
    byCategory,
    filesScanned,
    filesSkipped,
    autoFixableCount,
    durationMs,
  };
}

export async function scan(options: ScanOptions): Promise<ScanResult> {
  const startMs = Date.now();
  const rootPath = canonicalizePath(options.targetPath);
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;

  const staged = Boolean(options.staged);
  const local = !staged;
  const globalMode = Boolean(options.global);
  const shouldScanShellHistory =
    !staged && Boolean(options.shellHistory || (options.global && !options.noShellHistory));
  const gitHistory = Boolean(options.gitHistory);
  const shouldScanTranscripts =
    !staged && Boolean(options.transcripts || (options.global && !options.noTranscripts));

  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  const targetExists = fs.existsSync(rootPath);
  if (!targetExists && (local || staged || gitHistory)) {
    warnings.push({
      code: 'PATH_NOT_FOUND',
      file: toPosixPath(rootPath),
      message: `Target path does not exist: ${rootPath}`,
    });
  }

  // Load .agent-guard.json (or custom ignoreConfigPath)
  const ignoreRoot = targetExists && isExistingDirectory(rootPath) ? rootPath : path.dirname(rootPath);
  const loadedIgnore = loadIgnoreConfig(ignoreRoot, options.ignoreConfigPath);
  warnings.push(...loadedIgnore.warnings);

  const hyg001 = getHygieneRuleMeta('AG-HYG-001', {
    name: 'Tracked .claude/settings.local.json',
    provider: 'Claude Code',
    severity: 'critical',
  });
  const hyg002 = getHygieneRuleMeta('AG-HYG-002', {
    name: 'Unignored .claude/settings.local.json',
    provider: 'Claude Code',
    severity: 'high',
  });
  const hyg003 = getHygieneRuleMeta('AG-HYG-003', {
    name: 'Git-Tracked .env File',
    provider: 'Environment',
    severity: 'critical',
  });
  const hyg004 = getHygieneRuleMeta('AG-HYG-004', {
    name: 'Missing AI Agent .env Deny Protection',
    provider: 'AI Agent',
    severity: 'medium',
  });
  const hyg005 = getHygieneRuleMeta('AG-HYG-005', {
    name: 'Real Secret in .env.example',
    provider: 'Environment',
    severity: 'high',
  });
  const hyg006 = getHygieneRuleMeta('AG-HYG-006', {
    name: 'Overly Permissive Codex Auth File',
    provider: 'OpenAI Codex',
    severity: 'medium',
  });

  // 1. Local target scanning
  let envDrift: ScanResult['envDrift'];
  if (local && targetExists) {
    const gitRoot = resolveGitRoot(rootPath);
    const trackedFiles = gitRoot ? getGitTrackedFiles(gitRoot) : new Set<string>();

    const isTrackedInGit = (absPath: string): boolean => {
      if (!gitRoot) return false;
      const relFromGit = toPosixRelative(gitRoot, absPath);
      return trackedFiles.has(relFromGit);
    };

    const isIgnoredInGit = (absPath: string): boolean => {
      if (!gitRoot) return false;
      const relFromGit = toPosixRelative(gitRoot, absPath);
      return isGitIgnored(gitRoot, relFromGit);
    };

    const targets = discoverLocalTargets(rootPath, warnings, { allFiles: options.allFiles });
    const localNonExampleEnvFiles: string[] = [];

    for (const target of targets) {
      const baseName = path.basename(target.absolutePath);
      const tracked = isTrackedInGit(target.absolutePath);

      // Hygiene checks for .claude/settings.local.json
      if (isClaudeLocalSettingsPath(target.displayPath) && gitRoot) {
        if (tracked) {
          findings.push({
            id: computeFindingId('AG-HYG-001', target.displayPath, target.displayPath, 0),
            ruleId: 'AG-HYG-001',
            ruleName: hyg001.ruleName,
            provider: hyg001.provider,
            category: 'config-hygiene',
            severity: hyg001.severity,
            confidence: 'high',
            file: target.displayPath,
            absolutePath: target.absolutePath,
            sourceKind: 'claude-settings',
            line: 1,
            column: 1,
            endColumn: 1,
            maskedMatch: target.displayPath,
            maskedSnippet: `${target.displayPath} is tracked in Git`,
            message: `${target.displayPath} is tracked in Git; local Claude settings often contain inline credentials.`,
            remediation:
              'Untrack with `git rm --cached .claude/settings.local.json` and add it to `.gitignore` (`agent-guard harden`).',
            autoFixable: false,
            gitTracked: true,
          });
        } else if (!isIgnoredInGit(target.absolutePath)) {
          findings.push({
            id: computeFindingId('AG-HYG-002', target.displayPath, target.displayPath, 0),
            ruleId: 'AG-HYG-002',
            ruleName: hyg002.ruleName,
            provider: hyg002.provider,
            category: 'config-hygiene',
            severity: hyg002.severity,
            confidence: 'high',
            file: target.displayPath,
            absolutePath: target.absolutePath,
            sourceKind: 'claude-settings',
            line: 1,
            column: 1,
            endColumn: 1,
            maskedMatch: target.displayPath,
            maskedSnippet: `${target.displayPath} is not ignored by .gitignore`,
            message: `${target.displayPath} exists in a Git repository and is not ignored by .gitignore.`,
            remediation:
              'Add `.claude/settings.local.json` to `.gitignore` (auto-fixable via `agent-guard fix` or `agent-guard harden`).',
            autoFixable: true,
            gitTracked: false,
          });
        }
      }

      // .env* file hygiene rules per spec §5.2 (leftover .env*.bak copies fall through and are scanned)
      if (target.sourceKind === 'env-file' && !isBakFile(baseName)) {
        if (isEnvExampleFile(baseName)) {
          const read = safeReadTextFile(target.absolutePath, maxBytes);
          if (!read.ok || read.content === undefined) {
            if (read.warning) {
              warnings.push({ ...read.warning, file: target.displayPath });
            }
            filesSkipped += 1;
            continue;
          }
          filesScanned += 1;
          const nextOcc = createOccurrenceCounter();
          const detections = detectSecretsInText(read.content, {
            filePath: target.displayPath,
            sourceKind: 'env-file',
            isExampleFile: true,
          });
          for (const d of detections) {
            const occ = nextOcc(`AG-HYG-005\0${target.displayPath}\0${d.maskedMatch}`);
            findings.push({
              id: computeFindingId('AG-HYG-005', target.displayPath, d.maskedMatch, occ),
              ruleId: 'AG-HYG-005',
              ruleName: hyg005.ruleName,
              provider: d.provider || hyg005.provider,
              category: 'config-hygiene',
              severity: d.confidence === 'high' ? hyg005.severity : 'medium',
              confidence: d.confidence,
              file: target.displayPath,
              absolutePath: target.absolutePath,
              sourceKind: 'env-file',
              line: d.line,
              column: d.column,
              endColumn: d.endColumn,
              maskedMatch: d.maskedMatch,
              maskedSnippet: d.maskedSnippet,
              message: `Apparent live secret (${d.ruleName}: ${d.maskedMatch}) in example file ${target.displayPath}.`,
              remediation:
                'Replace the real secret with a clear placeholder value (e.g., `YOUR_API_KEY_HERE`).',
              autoFixable: false,
              suggestedEnvVar: d.suggestedEnvVar,
              gitTracked: tracked,
            });
          }
          continue;
        }

        // Non-example .env file
        localNonExampleEnvFiles.push(target.displayPath);
        if (gitRoot && tracked) {
          findings.push({
            id: computeFindingId('AG-HYG-003', target.displayPath, target.displayPath, 0),
            ruleId: 'AG-HYG-003',
            ruleName: hyg003.ruleName,
            provider: hyg003.provider,
            category: 'config-hygiene',
            severity: hyg003.severity,
            confidence: 'high',
            file: target.displayPath,
            absolutePath: target.absolutePath,
            sourceKind: 'env-file',
            line: 1,
            column: 1,
            endColumn: 1,
            maskedMatch: target.displayPath,
            maskedSnippet: `${target.displayPath} is tracked in Git`,
            message: `${target.displayPath} is tracked in Git; committing .env files exposes plaintext credentials.`,
            remediation: `Run \`git rm --cached ${target.displayPath}\`, add \`.env\` to \`.gitignore\`, and rotate exposed keys.`,
            autoFixable: false,
            gitTracked: true,
          });

          const read = safeReadTextFile(target.absolutePath, maxBytes);
          if (!read.ok || read.content === undefined) {
            if (read.warning) {
              warnings.push({ ...read.warning, file: target.displayPath });
            }
            filesSkipped += 1;
            continue;
          }
          filesScanned += 1;
          const nextOcc = createOccurrenceCounter();
          const detections = detectSecretsInText(read.content, {
            filePath: target.displayPath,
            sourceKind: 'env-file',
          });
          for (const d of detections) {
            findings.push(detectionToFinding(d, target, nextOcc, true));
          }
        } else {
          // Properly gitignored (or non-git local dev) .env: do NOT spam line-level secrets
          filesScanned += 1;
        }
        continue;
      }

      // Regular AI config / instruction / backup / --all-files target
      const outcome = scanRegularTarget(target, maxBytes, findings, warnings, tracked);
      if (outcome.scanned) filesScanned += 1;
      if (outcome.skipped) filesSkipped += 1;
    }

    // AG-HYG-004: Missing AI Agent .env Deny Protection
    if (localNonExampleEnvFiles.length > 0) {
      const hasClaudeMarker =
        isExistingDirectory(path.join(rootPath, '.claude')) ||
        isExistingFile(path.join(rootPath, 'CLAUDE.md')) ||
        isExistingFile(path.join(rootPath, 'CLAUDE.local.md'));
      const hasCursorMarker =
        isExistingDirectory(path.join(rootPath, '.cursor')) ||
        isExistingFile(path.join(rootPath, '.cursorrules'));

      const claudeProtected = hasClaudeEnvDenyRules(rootPath);
      const cursorProtected = hasCursorEnvIgnore(rootPath);

      if (hasClaudeMarker && !claudeProtected) {
        const settingsAbs = path.join(rootPath, '.claude', 'settings.json');
        findings.push({
          id: computeFindingId('AG-HYG-004', '.claude/settings.json', 'claude-env-deny', 0),
          ruleId: 'AG-HYG-004',
          ruleName: hyg004.ruleName,
          provider: hyg004.provider,
          category: 'config-hygiene',
          severity: hyg004.severity,
          confidence: 'high',
          file: '.claude/settings.json',
          absolutePath: settingsAbs,
          sourceKind: 'claude-settings',
          line: 1,
          column: 1,
          endColumn: 1,
          maskedMatch: '.env',
          maskedSnippet: '.claude/settings.json lacks permissions.deny rules for .env',
          message:
            'A local .env file exists alongside .claude/, but .claude/settings.json lacks permissions.deny rules blocking .env reads.',
          remediation: 'Run `agent-guard harden` to add `.env` deny rules to `.claude/settings.json`.',
          autoFixable: false,
        });
      }

      if (hasCursorMarker && !cursorProtected) {
        const cursorIgnoreAbs = path.join(rootPath, '.cursorignore');
        findings.push({
          id: computeFindingId('AG-HYG-004', '.cursorignore', 'cursor-env-ignore', 0),
          ruleId: 'AG-HYG-004',
          ruleName: hyg004.ruleName,
          provider: hyg004.provider,
          category: 'config-hygiene',
          severity: hyg004.severity,
          confidence: 'high',
          file: '.cursorignore',
          absolutePath: cursorIgnoreAbs,
          sourceKind: 'cursor-config',
          line: 1,
          column: 1,
          endColumn: 1,
          maskedMatch: '.env',
          maskedSnippet: '.cursorignore does not exclude .env files',
          message:
            'A local .env file exists alongside .cursor/, but .cursorignore does not exclude .env files from AI indexing.',
          remediation: 'Run `agent-guard harden` to add `.env` rules to `.cursorignore`.',
          autoFixable: false,
        });
      }

      if (!hasClaudeMarker && !hasCursorMarker && !claudeProtected && !cursorProtected) {
        const primaryEnv = localNonExampleEnvFiles[0]!;
        const envList =
          localNonExampleEnvFiles.length <= 3
            ? localNonExampleEnvFiles.join(', ')
            : `${localNonExampleEnvFiles.slice(0, 3).join(', ')} (+${localNonExampleEnvFiles.length - 3} more)`;
        findings.push({
          id: computeFindingId('AG-HYG-004', primaryEnv, 'ai-agent-env-deny', 0),
          ruleId: 'AG-HYG-004',
          ruleName: hyg004.ruleName,
          provider: hyg004.provider,
          category: 'config-hygiene',
          severity: hyg004.severity,
          confidence: 'high',
          file: primaryEnv,
          absolutePath: path.join(rootPath, primaryEnv),
          sourceKind: 'env-file',
          line: 1,
          column: 1,
          endColumn: 1,
          maskedMatch: envList,
          maskedSnippet: `${envList} readable by AI coding agents (no .claude/settings.json or .cursorignore rules)`,
          message: `Local env file(s) (${envList}) exist with no AI agent deny/ignore protection (.claude/settings.json or .cursorignore); coding agents running in this repo can read them off disk.`,
          remediation:
            'Run `agent-guard harden` to add `.env` deny/ignore rules (`.claude/settings.json`, `.cursorignore`).',
          autoFixable: false,
        });
      }
    }

    envDrift = analyzeEnvDrift(rootPath);
  }

  // 2. Global target scanning (--global)
  if (globalMode) {
    const globalTargets = discoverGlobalTargets(options.homeDir, options.env);
    for (const target of globalTargets) {
      // Global ~/.codex/auth.json is an intentional credential store: check POSIX permissions only
      if (isGlobalCodexAuthTarget(target)) {
        filesScanned += 1;
        if (process.platform !== 'win32') {
          try {
            const st = fs.statSync(target.absolutePath);
            if ((st.mode & 0o077) !== 0) {
              const octalMode = (st.mode & 0o777).toString(8).padStart(3, '0');
              findings.push({
                id: computeFindingId('AG-HYG-006', target.displayPath, 'codex-auth-permissions', 0),
                ruleId: 'AG-HYG-006',
                ruleName: hyg006.ruleName,
                provider: hyg006.provider,
                category: 'config-hygiene',
                severity: hyg006.severity,
                confidence: 'high',
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: 'codex-config',
                line: 1,
                column: 1,
                endColumn: 1,
                maskedMatch: `mode ${octalMode}`,
                maskedSnippet: `${target.displayPath} has permissions ${octalMode}`,
                message: `${target.displayPath} is readable by other users (mode ${octalMode}); restrict permissions with \`chmod 600 ${target.displayPath}\`.`,
                remediation: `Restrict permissions to owner-only: \`chmod 600 ${target.displayPath}\`.`,
                autoFixable: false,
              });
            }
          } catch {
            // Unable to stat; skip silently
          }
        }
        continue;
      }

      const outcome = scanRegularTarget(target, maxBytes, findings, warnings);
      if (outcome.scanned) filesScanned += 1;
      if (outcome.skipped) filesSkipped += 1;
    }
  }

  // 3. Git staged scanning (--staged)
  if (staged && targetExists) {
    const stagedRes = scanGitStaged(rootPath, { maxFileSizeBytes: maxBytes });
    findings.push(...stagedRes.findings);
    warnings.push(...stagedRes.warnings);
    filesScanned += stagedRes.filesScanned;
    filesSkipped += stagedRes.filesSkipped;
  }

  // 4. Git history scanning (--git-history)
  if (gitHistory && targetExists) {
    const historyRes = await scanGitHistory(rootPath, { maxCommits: options.maxCommits });
    findings.push(...historyRes.findings);
    warnings.push(...historyRes.warnings);
    filesScanned += historyRes.filesScanned;
    filesSkipped += historyRes.filesSkipped;
  }

  // 5. Shell history scanning (--shell-history, or default with --global)
  if (shouldScanShellHistory) {
    const shellRes = scanShellHistory({
      homeDir: options.homeDir,
      env: options.env,
      maxFileSizeBytes: maxBytes,
    });
    findings.push(...shellRes.findings);
    warnings.push(...shellRes.warnings);
    filesScanned += shellRes.filesScanned;
    filesSkipped += shellRes.filesSkipped;
  }

  // 6. Claude Code transcript scanning (--transcripts, or default with --global)
  if (shouldScanTranscripts) {
    const transcriptRes = await scanClaudeTranscripts({
      homeDir: options.homeDir,
      env: options.env,
      maxFiles: options.maxTranscriptFiles,
      maxBytesPerFile: options.maxTranscriptBytesPerFile,
    });
    findings.push(...transcriptRes.findings);
    warnings.push(...transcriptRes.warnings);
    filesScanned += transcriptRes.filesScanned;
    filesSkipped += transcriptRes.filesSkipped;
  }

  const dedupedFindings = deduplicateAndSortFindings(findings);
  const finalFindings = applyIgnoreConfig(dedupedFindings, loadedIgnore.config);
  const durationMs = Math.max(0, Date.now() - startMs);
  const summary = buildSummary(finalFindings, filesScanned, filesSkipped, durationMs);

  return {
    version: VERSION,
    scannedAt: new Date().toISOString(),
    rootPath,
    mode: {
      local,
      global: globalMode,
      staged,
      shellHistory: shouldScanShellHistory,
      gitHistory,
      transcripts: shouldScanTranscripts,
    },
    findings: finalFindings,
    warnings,
    ...(envDrift ? { envDrift } : {}),
    summary,
  };
}
