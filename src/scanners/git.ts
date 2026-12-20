import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Finding, RawDetection, ScanTarget, ScanWarning } from '../types.js';
import {
  computeFindingId,
  detectSecretsInLine,
  detectSecretsInText,
} from '../detectors/index.js';
import { auditClaudeSettings, auditMcpConfig } from './config-audit.js';
import {
  DEFAULT_MAX_FILE_SIZE_BYTES,
  isBinaryBuffer,
  stripBom,
  toPosixPath,
} from './fs-utils.js';
import {
  classifyTargetPath,
  isClaudeLocalSettingsPath,
  isClaudeSettingsPath,
  isEnvExampleFile,
  isEnvFile,
  isMcpConfigPath,
} from './targets.js';

const GIT_MAX_BUFFER = 10 * 1024 * 1024; // 10 MiB

export interface GitScanOutput {
  findings: Finding[];
  warnings: ScanWarning[];
  filesScanned: number;
  filesSkipped: number;
}

function getWorkingDirectory(targetPath: string): string | null {
  const resolved = path.resolve(targetPath);
  try {
    const st = fs.statSync(resolved);
    return st.isDirectory() ? resolved : path.dirname(resolved);
  } catch {
    return null;
  }
}

export function isGitUnavailableError(err: unknown): boolean {
  return (err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT';
}

function runGitText(args: string[], cwd: string): { ok: true; stdout: string } | { ok: false; err: unknown } {
  try {
    const stdout = execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: GIT_MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, stdout };
  } catch (err) {
    return { ok: false, err };
  }
}

function runGitBuffer(args: string[], cwd: string): { ok: true; stdout: Buffer } | { ok: false; err: unknown } {
  try {
    const stdout = execFileSync('git', args, {
      cwd,
      maxBuffer: GIT_MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, stdout };
  } catch (err) {
    return { ok: false, err };
  }
}

export function resolveGitRoot(targetPath: string): string | null {
  const cwd = getWorkingDirectory(targetPath);
  if (!cwd) return null;

  const res = runGitText(['rev-parse', '--show-toplevel'], cwd);
  if (!res.ok) return null;

  const trimmed = res.stdout.trim();
  return trimmed.length > 0 ? path.resolve(trimmed) : null;
}

export function resolveGitHooksDir(targetPath: string): string | null {
  const cwd = getWorkingDirectory(targetPath);
  if (!cwd) return null;

  const res = runGitText(['rev-parse', '--git-path', 'hooks'], cwd);
  if (!res.ok) return null;

  const trimmed = res.stdout.trim();
  if (!trimmed) return null;
  return path.resolve(cwd, trimmed);
}

export function getGitTrackedFiles(repoRoot: string): Set<string> {
  const res = runGitText(['ls-files', '-z'], repoRoot);
  if (!res.ok) return new Set<string>();

  const tracked = new Set<string>();
  const parts = res.stdout.split('\0');
  for (const part of parts) {
    if (part.length > 0) {
      tracked.add(toPosixPath(part));
    }
  }
  return tracked;
}

export function isGitIgnored(repoRoot: string, relativePath: string): boolean {
  const posixRel = toPosixPath(relativePath).replace(/^\.\//, '');
  const res = runGitText(['check-ignore', '-q', '--', posixRel], repoRoot);
  return res.ok;
}

function resolveGitRepoWithWarning(
  targetPath: string,
): { repoRoot: string } | { warning: ScanWarning } {
  const cwd = getWorkingDirectory(targetPath);
  if (!cwd) {
    return {
      warning: {
        code: 'PATH_NOT_FOUND',
        file: toPosixPath(targetPath),
        message: `Target path does not exist: ${targetPath}`,
      },
    };
  }

  const res = runGitText(['rev-parse', '--show-toplevel'], cwd);
  if (!res.ok) {
    if (isGitUnavailableError(res.err)) {
      return {
        warning: {
          code: 'GIT_UNAVAILABLE',
          message: 'Git binary is not available on PATH; skipping git-based scan.',
        },
      };
    }
    return {
      warning: {
        code: 'NOT_GIT_REPO',
        file: toPosixPath(cwd),
        message: `Directory is not inside a Git repository: ${toPosixPath(cwd)}`,
      },
    };
  }

  const trimmed = res.stdout.trim();
  if (!trimmed) {
    return {
      warning: {
        code: 'NOT_GIT_REPO',
        file: toPosixPath(cwd),
        message: `Directory is not inside a Git repository: ${toPosixPath(cwd)}`,
      },
    };
  }

  return { repoRoot: path.resolve(trimmed) };
}

function rawDetectionToStagedFinding(
  d: RawDetection,
  relPath: string,
  absPath: string,
): Finding {
  return {
    id: computeFindingId(d.ruleId, relPath, d.line, d.column, d.rawMatch),
    ruleId: d.ruleId,
    ruleName: d.ruleName,
    provider: d.provider,
    category: d.category,
    severity: d.severity,
    confidence: d.confidence,
    file: relPath,
    absolutePath: absPath,
    sourceKind: 'git-staged',
    line: d.line,
    column: d.column,
    endColumn: d.endColumn,
    maskedMatch: d.maskedMatch,
    maskedSnippet: d.maskedSnippet,
    message: d.message,
    remediation: d.remediation,
    autoFixable: false,
    suggestedEnvVar: d.suggestedEnvVar,
    gitTracked: true,
  };
}

export function scanGitStaged(
  targetPath: string,
  options?: { maxFileSizeBytes?: number },
): GitScanOutput {
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
  let filesScanned = 0;
  let filesSkipped = 0;
  const maxBytes = options?.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;

  const repoCheck = resolveGitRepoWithWarning(targetPath);
  if ('warning' in repoCheck) {
    warnings.push(repoCheck.warning);
    return { findings, warnings, filesScanned, filesSkipped };
  }
  const { repoRoot } = repoCheck;

  const diffRes = runGitText(
    ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'],
    repoRoot,
  );
  if (!diffRes.ok) {
    if (isGitUnavailableError(diffRes.err)) {
      warnings.push({
        code: 'GIT_UNAVAILABLE',
        message: 'Git binary is not available on PATH.',
      });
    } else {
      warnings.push({
        code: 'READ_ERROR',
        message: `Failed to list staged git files: ${
          diffRes.err instanceof Error ? diffRes.err.message : String(diffRes.err)
        }`,
      });
    }
    return { findings, warnings, filesScanned, filesSkipped };
  }

  const stagedPaths = diffRes.stdout
    .split('\0')
    .filter((p) => p.length > 0)
    .map((p) => toPosixPath(p));

  for (const relPath of stagedPaths) {
    const absPath = path.resolve(repoRoot, relPath);
    const baseName = path.posix.basename(relPath);

    // Emit hygiene findings for staged .claude/settings.local.json and non-example .env*
    if (isClaudeLocalSettingsPath(relPath)) {
      findings.push({
        id: computeFindingId('AG-HYG-001', relPath, 1, 1, relPath),
        ruleId: 'AG-HYG-001',
        ruleName: 'Tracked .claude/settings.local.json',
        provider: 'claude-code',
        category: 'config-hygiene',
        severity: 'critical',
        confidence: 'high',
        file: relPath,
        absolutePath: absPath,
        sourceKind: 'git-staged',
        line: 1,
        column: 1,
        endColumn: 1,
        maskedMatch: relPath,
        maskedSnippet: `${relPath} is staged for commit`,
        message: `${relPath} is staged for commit; local Claude settings often contain inline credentials.`,
        remediation:
          'Unstage with `git rm --cached .claude/settings.local.json` and add it to `.gitignore` (`agent-guard harden`).',
        autoFixable: false,
        gitTracked: true,
      });
    } else if (isEnvFile(baseName) && !isEnvExampleFile(baseName)) {
      findings.push({
        id: computeFindingId('AG-HYG-003', relPath, 1, 1, relPath),
        ruleId: 'AG-HYG-003',
        ruleName: 'Git-Tracked .env File',
        provider: 'dotenv',
        category: 'config-hygiene',
        severity: 'critical',
        confidence: 'high',
        file: relPath,
        absolutePath: absPath,
        sourceKind: 'git-staged',
        line: 1,
        column: 1,
        endColumn: 1,
        maskedMatch: relPath,
        maskedSnippet: `${relPath} is staged for commit`,
        message: `${relPath} is staged in Git; committing .env files exposes plaintext credentials.`,
        remediation: `Unstage with \`git rm --cached ${relPath}\` and ensure \`.env\` is listed in \`.gitignore\`.`,
        autoFixable: false,
        gitTracked: true,
      });
    }

    const blobRes = runGitBuffer(['show', `:${relPath}`], repoRoot);
    if (!blobRes.ok) {
      filesSkipped += 1;
      warnings.push({
        code: 'READ_ERROR',
        file: relPath,
        message: `Unable to read staged blob for ${relPath}.`,
      });
      continue;
    }

    const buf = blobRes.stdout;
    if (buf.length > maxBytes) {
      filesSkipped += 1;
      warnings.push({
        code: 'FILE_TOO_LARGE',
        file: relPath,
        message: `Staged file size (${buf.length} bytes) exceeds limit of ${maxBytes} bytes.`,
      });
      continue;
    }

    if (isBinaryBuffer(buf)) {
      filesSkipped += 1;
      warnings.push({
        code: 'BINARY_SKIPPED',
        file: relPath,
        message: 'Skipped binary staged file (NUL byte detected).',
      });
      continue;
    }

    const { content } = stripBom(buf.toString('utf8'));
    filesScanned += 1;

    const classified = classifyTargetPath(relPath);
    const target: ScanTarget = {
      absolutePath: absPath,
      displayPath: relPath,
      sourceKind: 'git-staged',
    };

    if (isClaudeSettingsPath(relPath)) {
      const audited = auditClaudeSettings(content, target, true);
      findings.push(...audited.findings);
      warnings.push(...audited.warnings);
      continue;
    }

    if (isMcpConfigPath(relPath) || classified === 'mcp-config') {
      const audited = auditMcpConfig(content, target, true);
      findings.push(...audited.findings);
      warnings.push(...audited.warnings);
      continue;
    }

    if (isEnvFile(baseName) && isEnvExampleFile(baseName)) {
      const detections = detectSecretsInText(content, {
        filePath: relPath,
        sourceKind: 'git-staged',
        isExampleFile: true,
      });
      for (const d of detections) {
        findings.push({
          id: computeFindingId('AG-HYG-005', relPath, d.line, d.column, d.rawMatch),
          ruleId: 'AG-HYG-005',
          ruleName: 'Real Secret in .env.example',
          provider: d.provider,
          category: 'config-hygiene',
          severity: 'high',
          confidence: d.confidence,
          file: relPath,
          absolutePath: absPath,
          sourceKind: 'git-staged',
          line: d.line,
          column: d.column,
          endColumn: d.endColumn,
          maskedMatch: d.maskedMatch,
          maskedSnippet: d.maskedSnippet,
          message: `Apparent live secret (${d.ruleName}: ${d.maskedMatch}) in example env file ${relPath}.`,
          remediation: 'Replace the real credential with a clear placeholder (e.g. `YOUR_API_KEY_HERE`).',
          autoFixable: false,
          suggestedEnvVar: d.suggestedEnvVar,
          gitTracked: true,
        });
      }
      continue;
    }

    const detections = detectSecretsInText(content, {
      filePath: relPath,
      sourceKind: 'git-staged',
    });
    for (const d of detections) {
      findings.push(rawDetectionToStagedFinding(d, relPath, absPath));
    }
  }

  return { findings, warnings, filesScanned, filesSkipped };
}

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      return toPosixPath(JSON.parse(trimmed) as string);
    } catch {
      return toPosixPath(trimmed.slice(1, -1));
    }
  }
  return toPosixPath(trimmed);
}

export function scanGitHistory(
  targetPath: string,
  options?: { maxCommits?: number },
): GitScanOutput {
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
  let filesScanned = 0;
  const filesSkipped = 0;
  const maxCommits = Math.max(1, options?.maxCommits ?? 50);

  const repoCheck = resolveGitRepoWithWarning(targetPath);
  if ('warning' in repoCheck) {
    warnings.push(repoCheck.warning);
    return { findings, warnings, filesScanned, filesSkipped };
  }
  const { repoRoot } = repoCheck;

  const logArgs = [
    'log',
    '-n',
    String(maxCommits),
    '--pretty=format:__AG_COMMIT__%h',
    '-p',
    '--',
    '.claude',
    '.cursor',
    '.codex',
    '.windsurf',
    '.mcp.json',
    'mcp.json',
    'CLAUDE.md',
    'AGENTS.md',
    '.github/copilot-instructions.md',
    '.env',
    '.env.*',
  ];

  const logRes = runGitText(logArgs, repoRoot);
  if (!logRes.ok) {
    if (isGitUnavailableError(logRes.err)) {
      warnings.push({
        code: 'GIT_UNAVAILABLE',
        message: 'Git binary is not available on PATH.',
      });
      return { findings, warnings, filesScanned, filesSkipped };
    }
    // Empty repo with no commits yet returns non-zero on `git log`; treat gracefully without throwing
    return { findings, warnings, filesScanned, filesSkipped };
  }

  const lines = logRes.stdout.split(/\r?\n/);
  let currentCommit = '';
  let currentFile = '';
  let currentLine = 0;
  const seenFiles = new Set<string>();
  const seenSecretKeys = new Set<string>();

  const hunkRe = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

  for (const line of lines) {
    if (line.startsWith('__AG_COMMIT__')) {
      currentCommit = line.slice('__AG_COMMIT__'.length).trim();
      currentFile = '';
      currentLine = 0;
      continue;
    }

    if (line.startsWith('+++ ')) {
      const targetPart = line.slice(4).trim();
      if (targetPart === '/dev/null') {
        currentFile = '';
      } else {
        const cleaned = targetPart.startsWith('b/') ? targetPart.slice(2) : targetPart;
        currentFile = unquoteGitPath(cleaned);
        if (currentFile && currentCommit) {
          seenFiles.add(`${currentCommit}:${currentFile}`);
        }
      }
      continue;
    }

    if (line.startsWith('@@ ')) {
      const match = hunkRe.exec(line);
      if (match && match[1]) {
        currentLine = Number.parseInt(match[1], 10);
      }
      continue;
    }

    if (!currentCommit || !currentFile || currentLine <= 0) {
      continue;
    }

    if (line.startsWith('+') && !line.startsWith('+++')) {
      const addedText = line.slice(1);
      const baseName = path.posix.basename(currentFile);
      const detections = detectSecretsInLine(addedText, currentLine, {
        filePath: currentFile,
        sourceKind: 'git-history',
        isExampleFile: isEnvExampleFile(baseName),
      });

      for (const d of detections) {
        // Deduplicate identical secrets across commits (git log is newest-first, so keep first/most recent)
        const secretHash = crypto.createHash('sha256').update(d.rawMatch).digest('hex').slice(0, 16);
        const dedupKey = `${d.ruleId}:${currentFile}:${secretHash}`;
        if (seenSecretKeys.has(dedupKey)) {
          continue;
        }
        seenSecretKeys.add(dedupKey);

        findings.push({
          id: computeFindingId(
            d.ruleId,
            `${currentFile}@${currentCommit}`,
            d.line,
            d.column,
            d.rawMatch,
          ),
          ruleId: d.ruleId,
          ruleName: d.ruleName,
          provider: d.provider,
          category: d.category,
          severity: d.severity,
          confidence: d.confidence,
          file: currentFile,
          absolutePath: '',
          sourceKind: 'git-history',
          line: d.line,
          column: d.column,
          endColumn: d.endColumn,
          maskedMatch: d.maskedMatch,
          maskedSnippet: d.maskedSnippet,
          message: `${d.ruleName} found in git commit ${currentCommit} (${d.maskedMatch}).`,
          remediation:
            'Rotate this credential immediately and purge it from Git history (e.g., `git filter-repo`).',
          autoFixable: false,
          suggestedEnvVar: d.suggestedEnvVar,
          gitCommit: currentCommit,
          gitTracked: true,
        });
      }

      currentLine += 1;
    } else if (line.startsWith(' ')) {
      currentLine += 1;
    }
    // Removed lines ('-') do not advance the new-file line counter
  }

  filesScanned = seenFiles.size;
  return { findings, warnings, filesScanned, filesSkipped };
}
