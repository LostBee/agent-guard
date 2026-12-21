import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import type { Finding, RawDetection, ScanTarget, ScanWarning, Severity } from '../types.js';
import {
  computeFindingId,
  detectSecretsInLine,
  detectSecretsInText,
  getRuleById,
} from '../detectors/index.js';
import { auditClaudeSettings, auditMcpConfig } from './config-audit.js';
import {
  canonicalizePath,
  createOccurrenceCounter,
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

const GIT_MAX_BUFFER = 10 * 1024 * 1024; // 10 MiB (only for small metadata/blob commands, never git log)

export interface GitScanOutput {
  findings: Finding[];
  warnings: ScanWarning[];
  filesScanned: number;
  filesSkipped: number;
}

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
  return trimmed.length > 0 ? canonicalizePath(trimmed) : null;
}

export function resolveGitDir(targetPath: string): string | null {
  const cwd = getWorkingDirectory(targetPath);
  if (!cwd) return null;

  const res = runGitText(['rev-parse', '--git-dir'], cwd);
  if (!res.ok) return null;

  const trimmed = res.stdout.trim();
  if (!trimmed) return null;
  return canonicalizePath(path.resolve(cwd, trimmed));
}

export function resolveGitHooksDir(targetPath: string): string | null {
  const cwd = getWorkingDirectory(targetPath);
  if (!cwd) return null;

  const res = runGitText(['rev-parse', '--git-path', 'hooks'], cwd);
  if (!res.ok) return null;

  const trimmed = res.stdout.trim();
  if (!trimmed) return null;
  return canonicalizePath(path.resolve(cwd, trimmed));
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

  return { repoRoot: canonicalizePath(trimmed) };
}

function rawDetectionToStagedFinding(
  d: RawDetection,
  relPath: string,
  absPath: string,
  nextOcc: (key: string) => number,
): Finding {
  const anchor = d.maskedMatch;
  const occ = nextOcc(`${d.ruleId}\0${relPath}\0${anchor}`);
  return {
    id: computeFindingId(d.ruleId, relPath, anchor, occ),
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
        code: 'GIT_ERROR',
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

  const hyg001 = getHygieneRuleMeta('AG-HYG-001', {
    name: 'Tracked .claude/settings.local.json',
    provider: 'Claude Code',
    severity: 'critical',
  });
  const hyg003 = getHygieneRuleMeta('AG-HYG-003', {
    name: 'Git-Tracked .env File',
    provider: 'Environment',
    severity: 'critical',
  });
  const hyg005 = getHygieneRuleMeta('AG-HYG-005', {
    name: 'Real Secret in .env.example',
    provider: 'Environment',
    severity: 'high',
  });

  for (const relPath of stagedPaths) {
    const absPath = path.resolve(repoRoot, relPath);
    const baseName = path.posix.basename(relPath);
    const nextOcc = createOccurrenceCounter();

    // Emit hygiene findings for staged .claude/settings.local.json and non-example .env*
    if (isClaudeLocalSettingsPath(relPath)) {
      findings.push({
        id: computeFindingId('AG-HYG-001', relPath, relPath, 0),
        ruleId: 'AG-HYG-001',
        ruleName: hyg001.ruleName,
        provider: hyg001.provider,
        category: 'config-hygiene',
        severity: hyg001.severity,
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
        id: computeFindingId('AG-HYG-003', relPath, relPath, 0),
        ruleId: 'AG-HYG-003',
        ruleName: hyg003.ruleName,
        provider: hyg003.provider,
        category: 'config-hygiene',
        severity: hyg003.severity,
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
        const occ = nextOcc(`AG-HYG-005\0${relPath}\0${d.maskedMatch}`);
        findings.push({
          id: computeFindingId('AG-HYG-005', relPath, d.maskedMatch, occ),
          ruleId: 'AG-HYG-005',
          ruleName: hyg005.ruleName,
          provider: d.provider || hyg005.provider,
          category: 'config-hygiene',
          severity: d.confidence === 'high' ? hyg005.severity : 'medium',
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
      findings.push(rawDetectionToStagedFinding(d, relPath, absPath, nextOcc));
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

export async function scanGitHistory(
  targetPath: string,
  options?: { maxCommits?: number },
): Promise<GitScanOutput> {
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

  // Check if repository has any commits yet (unborn HEAD) before running `git log`
  const headCheck = runGitText(['rev-parse', '--verify', 'HEAD'], repoRoot);
  if (!headCheck.ok) {
    if (isGitUnavailableError(headCheck.err)) {
      warnings.push({
        code: 'GIT_UNAVAILABLE',
        message: 'Git binary is not available on PATH.',
      });
    }
    return { findings, warnings, filesScanned, filesSkipped };
  }

  const logArgs = [
    '-c',
    'color.ui=never',
    'log',
    '--no-color',
    '--no-ext-diff',
    '--no-textconv',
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

  const child = spawn('git', logArgs, {
    cwd: repoRoot,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderrText = '';
  child.stderr.on('data', (chunk: Buffer) => {
    if (stderrText.length < 4096) {
      stderrText += chunk.toString('utf8').slice(0, 4096 - stderrText.length);
    }
  });

  let spawnErr: Error | null = null;
  const closePromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.once('error', (err) => {
      spawnErr = err;
      resolve({ code: null, signal: null });
    });
    child.once('close', (code, signal) => {
      resolve({ code, signal });
    });
  });

  let currentCommit = '';
  let currentFile = '';
  let currentLine = 0;
  const seenFiles = new Set<string>();
  const seenSecretKeys = new Set<string>();
  const nextOcc = createOccurrenceCounter();

  const hunkRe = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

  const rl = readline.createInterface({
    input: child.stdout,
    crlfDelay: Infinity,
  });

  try {
    for await (const line of rl) {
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

          const commitDisplay = `${currentFile}@${currentCommit}`;
          const occ = nextOcc(`${d.ruleId}\0${commitDisplay}\0${d.maskedMatch}`);

          findings.push({
            id: computeFindingId(d.ruleId, commitDisplay, d.maskedMatch, occ),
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
  } catch (err) {
    if (spawnErr === null) {
      spawnErr = err instanceof Error ? err : new Error(String(err));
    }
  } finally {
    rl.close();
  }

  const { code, signal } = await closePromise;
  if (spawnErr !== null) {
    if (isGitUnavailableError(spawnErr)) {
      warnings.push({
        code: 'GIT_UNAVAILABLE',
        message: 'Git binary is not available on PATH.',
      });
    } else {
      warnings.push({
        code: 'GIT_ERROR',
        message: `Failed to execute git log: ${spawnErr.message}`,
      });
    }
  } else if (code !== 0) {
    const detail =
      stderrText.trim() || (signal ? `terminated by signal ${signal}` : `exit code ${code ?? 'unknown'}`);
    warnings.push({
      code: 'GIT_ERROR',
      message: `git log failed (${detail}).`,
    });
  }

  filesScanned = seenFiles.size;
  return { findings, warnings, filesScanned, filesSkipped };
}
