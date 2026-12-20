import fs from 'node:fs';
import path from 'node:path';
import type {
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
import { computeFindingId, detectSecretsInText } from '../detectors/index.js';
import {
  auditClaudeSettings,
  auditMcpConfig,
  hasClaudeEnvDenyRules,
  hasCursorEnvIgnore,
} from './config-audit.js';
import {
  DEFAULT_MAX_FILE_SIZE_BYTES,
  safeReadTextFile,
  toPosixPath,
  toPosixRelative,
} from './fs-utils.js';
import {
  getGitTrackedFiles,
  isGitIgnored,
  resolveGitHooksDir,
  resolveGitRoot,
  scanGitHistory,
  scanGitStaged,
} from './git.js';
import { parseJsonc, stripJsonComments } from './jsonc.js';
import { scanShellHistory } from './shell-history.js';
import {
  analyzeEnvDrift,
  discoverGlobalTargets,
  discoverLocalTargets,
  isClaudeLocalSettingsPath,
  isClaudeSettingsPath,
  isEnvExampleFile,
  isMcpConfigPath,
} from './targets.js';

export {
  safeReadTextFile,
  toPosixRelative,
  stripJsonComments,
  parseJsonc,
  discoverLocalTargets,
  discoverGlobalTargets,
  analyzeEnvDrift,
  resolveGitRoot,
  resolveGitHooksDir,
  getGitTrackedFiles,
  isGitIgnored,
};

function isExistingDirectory(dirPath: string): boolean {
  try {
    return fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function detectionToFinding(
  d: RawDetection,
  target: ScanTarget,
  gitTracked?: boolean,
): Finding {
  return {
    id: computeFindingId(d.ruleId, target.displayPath, d.line, d.column, d.rawMatch),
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

  if (target.sourceKind === 'mcp-config' || isMcpConfigPath(posixPath)) {
    const audited = auditMcpConfig(content, target, gitTracked);
    findings.push(...audited.findings);
    warnings.push(...audited.warnings);
    return { scanned: true, skipped: false };
  }

  const detections = detectSecretsInText(content, {
    filePath: target.displayPath,
    sourceKind: target.sourceKind,
  });
  for (const d of detections) {
    findings.push(detectionToFinding(d, target, gitTracked));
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
  const rootPath = path.resolve(options.targetPath);
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;

  const staged = Boolean(options.staged);
  const local = !staged;
  const globalMode = Boolean(options.global);
  const shellHistory = Boolean(options.shellHistory);
  const gitHistory = Boolean(options.gitHistory);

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

    const targets = discoverLocalTargets(rootPath, warnings);
    let hasLocalNonExampleEnv = false;

    for (const target of targets) {
      const baseName = path.basename(target.absolutePath);
      const tracked = isTrackedInGit(target.absolutePath);

      // Hygiene checks for .claude/settings.local.json
      if (isClaudeLocalSettingsPath(target.displayPath) && gitRoot) {
        if (tracked) {
          findings.push({
            id: computeFindingId('AG-HYG-001', target.displayPath, 1, 1, target.displayPath),
            ruleId: 'AG-HYG-001',
            ruleName: 'Tracked .claude/settings.local.json',
            provider: 'claude-code',
            category: 'config-hygiene',
            severity: 'critical',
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
            id: computeFindingId('AG-HYG-002', target.displayPath, 1, 1, target.displayPath),
            ruleId: 'AG-HYG-002',
            ruleName: 'Unignored .claude/settings.local.json',
            provider: 'claude-code',
            category: 'config-hygiene',
            severity: 'high',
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

      // .env* file hygiene rules per spec §5.2
      if (target.sourceKind === 'env-file') {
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
          const detections = detectSecretsInText(read.content, {
            filePath: target.displayPath,
            sourceKind: 'env-file',
            isExampleFile: true,
          });
          for (const d of detections) {
            findings.push({
              id: computeFindingId('AG-HYG-005', target.displayPath, d.line, d.column, d.rawMatch),
              ruleId: 'AG-HYG-005',
              ruleName: 'Real Secret in .env.example',
              provider: d.provider,
              category: 'config-hygiene',
              severity: 'high',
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
        hasLocalNonExampleEnv = true;
        if (gitRoot && tracked) {
          findings.push({
            id: computeFindingId('AG-HYG-003', target.displayPath, 1, 1, target.displayPath),
            ruleId: 'AG-HYG-003',
            ruleName: 'Git-Tracked .env File',
            provider: 'dotenv',
            category: 'config-hygiene',
            severity: 'critical',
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
          const detections = detectSecretsInText(read.content, {
            filePath: target.displayPath,
            sourceKind: 'env-file',
          });
          for (const d of detections) {
            findings.push(detectionToFinding(d, target, true));
          }
        } else {
          // Properly gitignored (or non-git local dev) .env: do NOT spam line-level secrets
          filesScanned += 1;
        }
        continue;
      }

      // Regular AI config / instruction target
      const outcome = scanRegularTarget(target, maxBytes, findings, warnings, tracked);
      if (outcome.scanned) filesScanned += 1;
      if (outcome.skipped) filesSkipped += 1;
    }

    // AG-HYG-004: Missing AI Agent .env Deny Protection
    if (hasLocalNonExampleEnv) {
      const hasClaudeDir = isExistingDirectory(path.join(rootPath, '.claude'));
      const hasCursorDir = isExistingDirectory(path.join(rootPath, '.cursor'));

      if (hasClaudeDir && !hasClaudeEnvDenyRules(rootPath)) {
        const settingsAbs = path.join(rootPath, '.claude', 'settings.json');
        findings.push({
          id: computeFindingId('AG-HYG-004', '.claude/settings.json', 1, 1, 'claude-env-deny'),
          ruleId: 'AG-HYG-004',
          ruleName: 'Missing AI Agent .env Deny Protection',
          provider: 'claude-code',
          category: 'config-hygiene',
          severity: 'medium',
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

      if (hasCursorDir && !hasCursorEnvIgnore(rootPath)) {
        const cursorIgnoreAbs = path.join(rootPath, '.cursorignore');
        findings.push({
          id: computeFindingId('AG-HYG-004', '.cursorignore', 1, 1, 'cursor-env-ignore'),
          ruleId: 'AG-HYG-004',
          ruleName: 'Missing AI Agent .env Deny Protection',
          provider: 'cursor',
          category: 'config-hygiene',
          severity: 'medium',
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
    }

    envDrift = analyzeEnvDrift(rootPath);
  }

  // 2. Global target scanning (--global)
  if (globalMode) {
    const globalTargets = discoverGlobalTargets(options.homeDir, options.env);
    for (const target of globalTargets) {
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
    const historyRes = scanGitHistory(rootPath, { maxCommits: options.maxCommits });
    findings.push(...historyRes.findings);
    warnings.push(...historyRes.warnings);
    filesScanned += historyRes.filesScanned;
    filesSkipped += historyRes.filesSkipped;
  }

  // 5. Shell history scanning (--shell-history)
  if (shellHistory) {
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

  const finalFindings = deduplicateAndSortFindings(findings);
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
      shellHistory,
      gitHistory,
    },
    findings: finalFindings,
    warnings,
    ...(envDrift ? { envDrift } : {}),
    summary,
  };
}
