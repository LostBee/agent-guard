import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  isGitIgnored,
  resolveGitDir,
  resolveGitRoot,
  safeReadTextFile,
  scan,
  toPosixRelative,
} from '../scanners/index.js';
import {
  VERSION,
  type FixAction,
  type FixOptions,
  type FixResult,
  type ScanWarning,
} from '../types.js';
import {
  createBackup,
  detectEol,
  writeTextFileAtomic,
  type LineEnding,
} from './backup.js';
import { fixClaudeConfigs } from './fix-claude.js';
import { fixMcpConfigs } from './fix-mcp.js';
import { GITIGNORE_ENTRIES, GITIGNORE_HEADER, harden } from './harden.js';
import { manageHook } from './hook.js';

export { harden, manageHook };

const EXAMPLE_ENV_FILES = new Set(['.env.example', '.env.sample', '.env.template']);

function findUnignoredSensitiveFiles(
  rootPath: string,
  repoRoot: string,
): { unignoredClaudeLocal: boolean; unignoredEnv: boolean } {
  let unignoredClaudeLocal = false;
  let unignoredEnv = false;

  const claudeLocalPath = path.join(rootPath, '.claude', 'settings.local.json');
  if (fs.existsSync(claudeLocalPath)) {
    const rel = toPosixRelative(repoRoot, claudeLocalPath);
    if (!isGitIgnored(repoRoot, rel)) {
      unignoredClaudeLocal = true;
    }
  }

  try {
    const entries = fs.readdirSync(rootPath, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isFile()) {
        continue;
      }
      const lower = entry.name.toLowerCase();
      if (lower === '.env' || (lower.startsWith('.env.') && !EXAMPLE_ENV_FILES.has(lower))) {
        const fullPath = path.join(rootPath, entry.name);
        const rel = toPosixRelative(repoRoot, fullPath);
        if (!isGitIgnored(repoRoot, rel)) {
          unignoredEnv = true;
          break;
        }
      }
    }
  } catch {
    // Ignore directory read errors here; scanner warnings capture them.
  }

  return { unignoredClaudeLocal, unignoredEnv };
}

function fixGitignore(
  rootPath: string,
  options: FixOptions,
): { actions: FixAction[]; warnings: ScanWarning[]; backupPaths: string[]; fixed: boolean } {
  const actions: FixAction[] = [];
  const warnings: ScanWarning[] = [];
  const backupPaths: string[] = [];

  const repoRoot = resolveGitRoot(rootPath);
  if (!repoRoot) {
    return { actions, warnings, backupPaths, fixed: false };
  }
  const gitDir = resolveGitDir(rootPath);

  const { unignoredClaudeLocal, unignoredEnv } = findUnignoredSensitiveFiles(rootPath, repoRoot);
  if (!unignoredClaudeLocal && !unignoredEnv) {
    return { actions, warnings, backupPaths, fixed: false };
  }

  const gitignorePath = path.join(rootPath, '.gitignore');
  const displayPath = toPosixRelative(rootPath, gitignorePath);
  const exists = fs.existsSync(gitignorePath);

  let existingContent = '';
  let eol: LineEnding = '\n';

  if (exists) {
    const read = safeReadTextFile(gitignorePath);
    if (!read.ok || read.content === undefined) {
      if (read.warning) {
        warnings.push(read.warning);
      }
      return { actions, warnings, backupPaths, fixed: false };
    }
    existingContent = read.content;
    eol = read.eol ?? detectEol(existingContent);
  }

  const existingLines = new Set(existingContent.split(/\r?\n/).map((line) => line.trim()));
  const missing = GITIGNORE_ENTRIES.filter((line) => !existingLines.has(line));

  if (missing.length === 0) {
    return { actions, warnings, backupPaths, fixed: false };
  }

  const dryRun = Boolean(options.dryRun);
  const noBackup = Boolean(options.noBackup);
  const hasHeader = existingLines.has(GITIGNORE_HEADER);
  const linesToAppend = hasHeader ? [...missing] : [GITIGNORE_HEADER, ...missing];

  let nextContent: string;
  if (!exists || existingContent.trim().length === 0) {
    nextContent = `${linesToAppend.join('\n')}\n`;
  } else {
    const normalizedExisting = existingContent.replace(/\r\n/g, '\n').replace(/\n+$/, '');
    nextContent = `${normalizedExisting}\n\n${linesToAppend.join('\n')}\n`;
  }

  let backupPath: string | undefined;
  if (!dryRun) {
    if (exists && !noBackup) {
      backupPath = createBackup(gitignorePath, {
        rootPath,
        repoRoot,
        gitDir,
        backupDir: options.backupDir,
        homeDir: options.homeDir,
      });
      if (backupPath) {
        backupPaths.push(backupPath);
      }
    }
    writeTextFileAtomic(gitignorePath, nextContent, eol);
  }

  const action: FixAction = {
    file: displayPath,
    absolutePath: gitignorePath,
    kind: 'gitignore-add',
    description: `Add missing ignore entries to ${displayPath}: ${missing.join(', ')}`,
    beforeMasked: `(missing: ${missing.join(', ')})`,
    afterMasked: missing.join('\n'),
    applied: !dryRun,
    ruleId: unignoredClaudeLocal ? 'AG-HYG-002' : 'AG-HYG-003',
  };
  if (backupPath) {
    action.backupPath = backupPath;
  }
  actions.push(action);

  return { actions, warnings, backupPaths, fixed: true };
}

export async function fix(options: FixOptions): Promise<FixResult> {
  const rootPath = path.resolve(options.targetPath);
  const dryRun = Boolean(options.dryRun);
  const warnings: ScanWarning[] = [];

  if (!fs.existsSync(rootPath)) {
    warnings.push({
      code: 'PATH_NOT_FOUND',
      file: rootPath,
      message: `Target path does not exist: ${rootPath}`,
    });
    return {
      version: VERSION,
      dryRun,
      actions: [],
      skippedFindings: 0,
      warnings,
      summary: {
        planned: 0,
        applied: 0,
        backupsCreated: 0,
      },
    };
  }

  // Capture pre-fix scan to report non-auto-fixable findings accurately.
  let nonAutoFixableFindings: Array<{ ruleId: string }> = [];
  try {
    const preScan = await scan({
      targetPath: rootPath,
      global: options.global,
      noTranscripts: true,
      noShellHistory: true,
      homeDir: options.homeDir,
      env: options.env,
    });
    nonAutoFixableFindings = preScan.findings
      .filter((finding) => !finding.autoFixable)
      .map((finding) => ({ ruleId: finding.ruleId }));
  } catch {
    nonAutoFixableFindings = [];
  }

  const claudeOut = fixClaudeConfigs(rootPath, options);
  const mcpOut = fixMcpConfigs(rootPath, options);
  const gitignoreOut = fixGitignore(rootPath, options);

  const actions: FixAction[] = [
    ...claudeOut.actions,
    ...mcpOut.actions,
    ...gitignoreOut.actions,
  ];
  warnings.push(...claudeOut.warnings, ...mcpOut.warnings, ...gitignoreOut.warnings);

  const uniqueBackups = new Set<string>([
    ...claudeOut.backupPaths,
    ...mcpOut.backupPaths,
    ...gitignoreOut.backupPaths,
  ]);

  const skippedFindings = nonAutoFixableFindings.filter(
    (f) => !(gitignoreOut.fixed && f.ruleId === 'AG-HYG-002'),
  ).length;

  return {
    version: VERSION,
    dryRun,
    actions,
    skippedFindings,
    warnings,
    summary: {
      planned: actions.length,
      applied: actions.filter((a) => a.applied).length,
      backupsCreated: uniqueBackups.size,
    },
  };
}
