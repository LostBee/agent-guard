import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  isBinaryBuffer,
  resolveGitDir,
  resolveGitHooksDir,
  resolveGitRoot,
} from '../scanners/index.js';
import {
  VERSION,
  type HookOptions,
  type HookResult,
} from '../types.js';
import {
  createBackup,
  stripUtf8Bom,
  writeTextFileAtomic,
  type CreateBackupOptions,
} from './backup.js';

export const HOOK_MARKER_START = '# >>> agent-guard pre-commit >>>';
export const HOOK_MARKER_END = '# <<< agent-guard pre-commit <<<';

export const HOOK_BLOCK = [
  HOOK_MARKER_START,
  'if command -v agent-guard >/dev/null 2>&1; then',
  '  agent-guard scan --staged || exit $?',
  'elif command -v npx >/dev/null 2>&1; then',
  '  npx --no-install agent-guard scan --staged || exit $?',
  'else',
  '  echo "agent-guard: command not found in PATH; install agent-guard or run \'npm i -g @lostbee/agent-guard\'" >&2',
  '  exit 1',
  'fi',
  HOOK_MARKER_END,
].join('\n');

const FRESH_HOOK_CONTENT = `#!/usr/bin/env sh\nset -e\n\n${HOOK_BLOCK}\n`;

const POSIX_SHEBANG_RE =
  /^#!\s*(?:\/bin\/sh|\/usr\/bin\/env\s+sh|\/bin\/bash|\/usr\/bin\/env\s+bash)(?:\s|$)/;

const HUSKY_MARKER_RE = /(?:husky\.sh\b|_\/husky\b|husky\s+run\b|"\$\(dirname\s+(?:--\s+)?"\$0"\)\/_\/h")/i;

function ensureExecutable(filePath: string): void {
  try {
    fs.chmodSync(filePath, 0o755);
  } catch {
    // Ignore EPERM / unsupported chmod on Windows.
  }
}

/**
 * Strip comments and quoted segments from a single shell line to detect
 * top-level `exec` invocations without false positives on strings or comments.
 */
function stripQuotesAndComments(line: string): string {
  let out = '';
  let quote: 'none' | 'single' | 'double' = 'none';
  let escaped = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === undefined) {
      break;
    }
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== 'single') {
      escaped = true;
      continue;
    }
    if (quote === 'none') {
      if (ch === '#') {
        break;
      }
      if (ch === "'") {
        quote = 'single';
        continue;
      }
      if (ch === '"') {
        quote = 'double';
        continue;
      }
      out += ch;
    } else if (quote === 'single' && ch === "'") {
      quote = 'none';
    } else if (quote === 'double' && ch === '"') {
      quote = 'none';
    }
  }

  return out;
}

function hasTopLevelExec(content: string): boolean {
  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const stripped = stripQuotesAndComments(rawLine);
    if (/(?:^|[;&|]\s*)exec(?:\s|$)/.test(stripped.trimStart())) {
      return true;
    }
  }
  return false;
}

function isChainablePosixShellHook(content: string): boolean {
  const lines = content.split(/\r?\n/);
  const firstLine = (lines[0] ?? '').trim();
  if (!POSIX_SHEBANG_RE.test(firstLine)) {
    return false;
  }
  if (HUSKY_MARKER_RE.test(content)) {
    return false;
  }
  if (hasTopLevelExec(content)) {
    return false;
  }
  return true;
}

function hasInstalledMarkers(content: string): boolean {
  return content.includes(HOOK_MARKER_START) && content.includes(HOOK_MARKER_END);
}

/**
 * Insert `HOOK_BLOCK` immediately after line 1 (the shebang line) so an
 * existing hook that ends with `exit 0` cannot bypass `agent-guard`.
 */
function insertHookAfterShebang(content: string): string {
  const normalized = content.replace(/\r\n/g, '\n');
  const firstNewline = normalized.indexOf('\n');
  const shebang = firstNewline === -1 ? normalized : normalized.slice(0, firstNewline);
  const body =
    firstNewline === -1
      ? ''
      : normalized
          .slice(firstNewline + 1)
          .replace(/^\n+/, '')
          .replace(/\n+$/, '');

  return body.length > 0
    ? `${shebang}\n\n${HOOK_BLOCK}\n\n${body}\n`
    : `${shebang}\n\n${HOOK_BLOCK}\n`;
}

function removeMarkerBlock(content: string): { removed: boolean; remaining: string } {
  const lines = content.split(/\r?\n/);
  const startIdx = lines.findIndex((line) => line.trim() === HOOK_MARKER_START);
  if (startIdx === -1) {
    return { removed: false, remaining: content };
  }

  let endIdx = -1;
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    if ((lines[i] ?? '').trim() === HOOK_MARKER_END) {
      endIdx = i;
      break;
    }
  }
  if (endIdx === -1) {
    return { removed: false, remaining: content };
  }

  const before = lines.slice(0, startIdx);
  const after = lines.slice(endIdx + 1);

  // Trim extra blank separator lines immediately adjacent to the removed block.
  while (before.length > 0 && (before[before.length - 1] ?? '').trim() === '') {
    before.pop();
  }
  while (after.length > 0 && (after[0] ?? '').trim() === '') {
    after.shift();
  }

  const isOnlyShebangBefore =
    before.length === 1 && (before[0] ?? '').trim().startsWith('#!');

  const combined =
    before.length > 0 && after.length > 0
      ? isOnlyShebangBefore
        ? [...before, ...after]
        : [...before, '', ...after]
      : [...before, ...after];

  return { removed: true, remaining: combined.join('\n') };
}

function hasMeaningfulHookBody(content: string): boolean {
  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    if (trimmed.startsWith('#!')) {
      continue;
    }
    if (trimmed === 'set -e') {
      continue;
    }
    return true;
  }
  return false;
}

export async function manageHook(options: HookOptions): Promise<HookResult> {
  const targetPath = path.resolve(options.targetPath);
  const hooksDir = resolveGitHooksDir(targetPath);

  if (!hooksDir) {
    return {
      version: VERSION,
      action: options.action,
      status: 'not-git-repo',
      message: `Target path is not inside a Git repository: ${targetPath}`,
    };
  }

  const hookPath = path.join(hooksDir, 'pre-commit');
  const hookExists = fs.existsSync(hookPath);

  if (options.action === 'status') {
    if (!hookExists) {
      return {
        version: VERSION,
        action: 'status',
        status: 'not-installed',
        hookPath,
        message: 'agent-guard pre-commit hook is not installed.',
      };
    }

    const buf = fs.readFileSync(hookPath);
    if (!isBinaryBuffer(buf)) {
      const content = stripUtf8Bom(buf.toString('utf8'));
      if (hasInstalledMarkers(content)) {
        return {
          version: VERSION,
          action: 'status',
          status: 'installed',
          hookPath,
          message: `agent-guard pre-commit hook is installed at ${hookPath}.`,
        };
      }
    }

    return {
      version: VERSION,
      action: 'status',
      status: 'not-installed',
      hookPath,
      message: 'A pre-commit hook exists, but agent-guard is not installed in it.',
    };
  }

  if (options.action === 'uninstall') {
    if (!hookExists) {
      return {
        version: VERSION,
        action: 'uninstall',
        status: 'not-installed',
        hookPath,
        message: 'agent-guard pre-commit hook is not installed.',
      };
    }

    const buf = fs.readFileSync(hookPath);
    if (isBinaryBuffer(buf)) {
      return {
        version: VERSION,
        action: 'uninstall',
        status: 'not-installed',
        hookPath,
        message: 'Existing pre-commit hook is binary and does not contain agent-guard.',
      };
    }

    const content = stripUtf8Bom(buf.toString('utf8'));
    const { removed, remaining } = removeMarkerBlock(content);
    if (!removed) {
      return {
        version: VERSION,
        action: 'uninstall',
        status: 'not-installed',
        hookPath,
        message: 'agent-guard pre-commit hook markers were not found.',
      };
    }

    if (!hasMeaningfulHookBody(remaining)) {
      fs.unlinkSync(hookPath);
      return {
        version: VERSION,
        action: 'uninstall',
        status: 'uninstalled',
        hookPath,
        message: `Removed agent-guard pre-commit hook (${hookPath}).`,
      };
    }

    writeTextFileAtomic(hookPath, `${remaining.trimEnd()}\n`, '\n');
    ensureExecutable(hookPath);
    return {
      version: VERSION,
      action: 'uninstall',
      status: 'uninstalled',
      hookPath,
      message: `Removed agent-guard block from ${hookPath} and preserved existing hook.`,
    };
  }

  // options.action === 'install'
  if (!hookExists) {
    fs.mkdirSync(hooksDir, { recursive: true });
    writeTextFileAtomic(hookPath, FRESH_HOOK_CONTENT, '\n');
    ensureExecutable(hookPath);
    return {
      version: VERSION,
      action: 'install',
      status: 'installed',
      hookPath,
      message: `Installed agent-guard pre-commit hook at ${hookPath}.`,
    };
  }

  const buf = fs.readFileSync(hookPath);
  const isBinary = isBinaryBuffer(buf);
  const content = isBinary ? '' : stripUtf8Bom(buf.toString('utf8'));

  if (!isBinary && (hasInstalledMarkers(content) || content.includes(HOOK_MARKER_START))) {
    return {
      version: VERSION,
      action: 'install',
      status: 'already-installed',
      hookPath,
      message: `agent-guard pre-commit hook is already installed at ${hookPath}.`,
    };
  }

  const gitDir = resolveGitDir(targetPath);
  const repoRoot = resolveGitRoot(targetPath);
  const backupOptions: CreateBackupOptions = {
    rootPath: targetPath,
    repoRoot,
    gitDir,
    ...(gitDir ? { backupDir: path.join(gitDir, 'agent-guard-backups') } : {}),
  };

  if (!isBinary && isChainablePosixShellHook(content)) {
    const backupPath = createBackup(hookPath, backupOptions);
    const chainedContent = insertHookAfterShebang(content);
    writeTextFileAtomic(hookPath, chainedContent, '\n');
    ensureExecutable(hookPath);

    const result: HookResult = {
      version: VERSION,
      action: 'install',
      status: 'chained',
      hookPath,
      message: `Chained agent-guard onto existing shell pre-commit hook at ${hookPath}.`,
    };
    if (backupPath) {
      result.backupPath = backupPath;
    }
    return result;
  }

  if (!options.force) {
    return {
      version: VERSION,
      action: 'install',
      status: 'conflict',
      hookPath,
      message:
        'Existing pre-commit hook cannot be safely chained (non-shell, Husky, binary, or uses exec). Use --force to replace (a backup will be created inside .git/agent-guard-backups/), or add "agent-guard scan --staged" manually to your existing hook.',
    };
  }

  const backupPath = createBackup(hookPath, backupOptions);
  writeTextFileAtomic(hookPath, FRESH_HOOK_CONTENT, '\n');
  ensureExecutable(hookPath);

  const result: HookResult = {
    version: VERSION,
    action: 'install',
    status: 'installed',
    hookPath,
    message: `Replaced existing pre-commit hook at ${hookPath} with agent-guard (--force).`,
  };
  if (backupPath) {
    result.backupPath = backupPath;
  }
  return result;
}
