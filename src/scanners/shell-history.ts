import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Finding, ScanWarning } from '../types.js';
import { computeFindingId, detectSecretsInCommand } from '../detectors/index.js';
import {
  createOccurrenceCounter,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  formatHomeDisplayPath,
  safeReadTailTextFile,
} from './fs-utils.js';

export type ShellKind = 'bash' | 'zsh' | 'fish' | 'powershell';

export interface ShellHistoryTarget {
  shell: ShellKind;
  absolutePath: string;
  displayPath: string;
  isSessionFile?: boolean;
}

export interface ParsedHistoryCommand {
  command: string;
  line: number;
}

export interface ShellHistoryScanOutput {
  findings: Finding[];
  warnings: ScanWarning[];
  filesScanned: number;
  filesSkipped: number;
}

export const MAX_ZSH_SESSION_FILES = 500;
const MAX_HISTORY_COMMANDS = 10_000;
const ZSH_EXTENDED_RE = /^:\s*\d+:\d+;(.*)$/;
const SESSION_HISTORY_RE = /\.history(?:new)?$/i;

const GENERIC_SHELL_HISTORY_REMEDIATION =
  'Remove the sensitive line from shell history, rotate the credential, and avoid passing raw secrets inline on the CLI.';
const ZSH_SESSION_REMEDIATION =
  'Remove the sensitive line from both ~/.zsh_history and ~/.zsh_sessions/ (Apple Terminal restores per-session files), rotate the credential, and optionally set SHELL_SESSION_HISTORY=0 in ~/.zshenv to disable per-session files.';
const BASH_SESSION_REMEDIATION =
  'Remove the sensitive line from both ~/.bash_history and ~/.bash_sessions/ (Apple Terminal restores per-session files), rotate the credential, and optionally set SHELL_SESSION_HISTORY=0 in ~/.bash_profile (or create ~/.bash_sessions_disable) to disable per-session files.';

interface ShellHistoryDiscoveryResult {
  targets: ShellHistoryTarget[];
  warnings: ScanWarning[];
  skippedFiles: number;
}

function discoverShellHistoryInternal(
  homeDir?: string,
  env?: Record<string, string | undefined>,
): ShellHistoryDiscoveryResult {
  const resolvedHome = path.resolve(homeDir ?? os.homedir());
  // Keep tests deterministic when homeDir is overridden without env
  const resolvedEnv = env ?? (homeDir ? {} : process.env);

  const candidates: Array<{ shell: ShellKind; absPath: string }> = [];

  // $HISTFILE (infer zsh vs bash from filename) and ~/.bash_history
  const histFile = resolvedEnv['HISTFILE'];
  if (histFile && histFile.trim().length > 0) {
    const resolvedHistFile = path.resolve(histFile.trim());
    const histShell: ShellKind = path.basename(resolvedHistFile).toLowerCase().includes('zsh')
      ? 'zsh'
      : 'bash';
    candidates.push({ shell: histShell, absPath: resolvedHistFile });
  }
  candidates.push({ shell: 'bash', absPath: path.join(resolvedHome, '.bash_history') });

  // Zsh ($ZDOTDIR/.zsh_history and ~/.zsh_history)
  const zdotdir = resolvedEnv['ZDOTDIR'];
  const trimmedZdotdir = zdotdir && zdotdir.trim().length > 0 ? path.resolve(zdotdir.trim()) : undefined;
  if (trimmedZdotdir) {
    candidates.push({ shell: 'zsh', absPath: path.join(trimmedZdotdir, '.zsh_history') });
  }
  candidates.push({ shell: 'zsh', absPath: path.join(resolvedHome, '.zsh_history') });

  // Fish
  const xdgDataHome = resolvedEnv['XDG_DATA_HOME'];
  if (xdgDataHome && xdgDataHome.trim().length > 0) {
    candidates.push({
      shell: 'fish',
      absPath: path.join(path.resolve(xdgDataHome), 'fish', 'fish_history'),
    });
  }
  candidates.push({
    shell: 'fish',
    absPath: path.join(resolvedHome, '.local', 'share', 'fish', 'fish_history'),
  });

  // PowerShell PSReadLine
  const appData = resolvedEnv['APPDATA'];
  if (appData && appData.trim().length > 0) {
    candidates.push({
      shell: 'powershell',
      absPath: path.join(
        path.resolve(appData),
        'Microsoft',
        'Windows',
        'PowerShell',
        'PSReadLine',
        'ConsoleHost_history.txt',
      ),
    });
  }
  candidates.push({
    shell: 'powershell',
    absPath: path.join(
      resolvedHome,
      'AppData',
      'Roaming',
      'Microsoft',
      'Windows',
      'PowerShell',
      'PSReadLine',
      'ConsoleHost_history.txt',
    ),
  });
  candidates.push({
    shell: 'powershell',
    absPath: path.join(
      resolvedHome,
      '.local',
      'share',
      'powershell',
      'PSReadLine',
      'ConsoleHost_history.txt',
    ),
  });

  const seen = new Set<string>();
  const targets: ShellHistoryTarget[] = [];
  const warnings: ScanWarning[] = [];
  let skippedFiles = 0;

  const normalizeKey = (p: string): string =>
    process.platform === 'win32' ? p.toLowerCase() : p;

  for (const c of candidates) {
    const resolved = path.resolve(c.absPath);
    const key = normalizeKey(resolved);
    if (seen.has(key)) continue;

    try {
      const st = fs.statSync(resolved);
      if (st.isFile()) {
        seen.add(key);
        targets.push({
          shell: c.shell,
          absolutePath: resolved,
          displayPath: formatHomeDisplayPath(resolvedHome, resolved),
        });
      }
    } catch {
      // Silently skip shells/files not present on this machine
    }
  }

  // macOS Apple Terminal ~/.zsh_sessions/, $ZDOTDIR/.zsh_sessions/, ~/.bash_sessions/, and $SHELL_SESSION_DIR
  const sessionDirs: Array<{ dirPath: string; shell: ShellKind }> = [];
  const seenSessionDirs = new Set<string>();
  const pushSessionDir = (dirPath: string, shell: ShellKind): void => {
    const resolvedDir = path.resolve(dirPath);
    const dirKey = normalizeKey(resolvedDir);
    if (seenSessionDirs.has(dirKey)) return;
    seenSessionDirs.add(dirKey);
    sessionDirs.push({ dirPath: resolvedDir, shell });
  };

  const shellSessionDir = resolvedEnv['SHELL_SESSION_DIR'];
  if (shellSessionDir && shellSessionDir.trim().length > 0) {
    const resolvedSessionDir = path.resolve(shellSessionDir.trim());
    const sessionShell: ShellKind = path.basename(resolvedSessionDir).toLowerCase().includes('bash')
      ? 'bash'
      : 'zsh';
    pushSessionDir(resolvedSessionDir, sessionShell);
  }
  if (trimmedZdotdir) {
    pushSessionDir(path.join(trimmedZdotdir, '.zsh_sessions'), 'zsh');
  }
  pushSessionDir(path.join(resolvedHome, '.zsh_sessions'), 'zsh');
  pushSessionDir(path.join(resolvedHome, '.bash_sessions'), 'bash');

  interface SessionEntry {
    shell: ShellKind;
    absolutePath: string;
    fileName: string;
    mtimeMs: number;
  }

  const sessionEntries: SessionEntry[] = [];
  let firstMatchedSessionDir: string | undefined;

  for (const { dirPath: sessionDir, shell: sessionShell } of sessionDirs) {
    let entries: string[];
    try {
      const dirStat = fs.statSync(sessionDir);
      if (!dirStat.isDirectory()) continue;
      entries = fs.readdirSync(sessionDir);
    } catch {
      // Silently skip missing or unreadable session directories
      continue;
    }

    for (const entryName of entries) {
      if (!SESSION_HISTORY_RE.test(entryName)) continue;
      const fullPath = path.resolve(sessionDir, entryName);
      const key = normalizeKey(fullPath);
      if (seen.has(key)) continue;

      try {
        const st = fs.statSync(fullPath);
        if (st.isFile()) {
          seen.add(key);
          if (firstMatchedSessionDir === undefined) {
            firstMatchedSessionDir = sessionDir;
          }
          sessionEntries.push({
            shell: sessionShell,
            absolutePath: fullPath,
            fileName: entryName,
            mtimeMs: st.mtimeMs,
          });
        }
      } catch {
        // Silently skip unreadable or vanished session files
      }
    }
  }

  sessionEntries.sort((a, b) => {
    if (b.mtimeMs !== a.mtimeMs) {
      return b.mtimeMs - a.mtimeMs;
    }
    const nameDiff = a.fileName.localeCompare(b.fileName);
    if (nameDiff !== 0) {
      return nameDiff;
    }
    return a.absolutePath.localeCompare(b.absolutePath);
  });

  if (sessionEntries.length > MAX_ZSH_SESSION_FILES) {
    const totalFound = sessionEntries.length;
    skippedFiles = totalFound - MAX_ZSH_SESSION_FILES;
    sessionEntries.length = MAX_ZSH_SESSION_FILES;
    warnings.push({
      code: 'FILE_LIMIT_REACHED',
      file: firstMatchedSessionDir
        ? formatHomeDisplayPath(resolvedHome, firstMatchedSessionDir)
        : '~/.zsh_sessions',
      message: `Found ${totalFound} shell session history files; capped at the ${MAX_ZSH_SESSION_FILES} most recent files (${skippedFiles} older files skipped).`,
    });
  }

  for (const entry of sessionEntries) {
    targets.push({
      shell: entry.shell,
      absolutePath: entry.absolutePath,
      displayPath: formatHomeDisplayPath(resolvedHome, entry.absolutePath),
      isSessionFile: true,
    });
  }

  return { targets, warnings, skippedFiles };
}

export function discoverShellHistoryTargets(
  homeDir?: string,
  env?: Record<string, string | undefined>,
): ShellHistoryTarget[] {
  return discoverShellHistoryInternal(homeDir, env).targets;
}

export function parseBashOrPowerShellHistory(
  content: string,
  startLine = 1,
): ParsedHistoryCommand[] {
  const lines = content.split(/\r?\n/);
  const commands: ParsedHistoryCommand[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trim().length === 0) continue;
    commands.push({ command: line, line: startLine + i });
  }
  return commands;
}

export function parseZshHistory(content: string, startLine = 1): ParsedHistoryCommand[] {
  const lines = content.split(/\r?\n/);
  const commands: ParsedHistoryCommand[] = [];

  let i = 0;
  while (i < lines.length) {
    const raw = lines[i]!;
    if (raw.trim().length === 0) {
      i += 1;
      continue;
    }

    const cmdStartLine = startLine + i;
    const extMatch = ZSH_EXTENDED_RE.exec(raw);
    let cmd = extMatch && extMatch[1] !== undefined ? extMatch[1] : raw;

    // Handle backslash line continuations in Zsh history
    while (cmd.endsWith('\\') && i + 1 < lines.length) {
      i += 1;
      cmd = `${cmd.slice(0, -1)} ${lines[i]!}`;
    }

    if (cmd.trim().length > 0) {
      commands.push({ command: cmd, line: cmdStartLine });
    }
    i += 1;
  }

  return commands;
}

export function parseFishHistory(content: string, startLine = 1): ParsedHistoryCommand[] {
  const lines = content.split(/\r?\n/);
  const commands: ParsedHistoryCommand[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const match = /^\s*-\s*cmd:\s*(.*)$/.exec(line);
    if (!match || match[1] === undefined) continue;

    // Unescape Fish history escapes (\n and \\)
    const unescaped = match[1].replace(/\\([n\\])/g, (_full, ch: string) =>
      ch === 'n' ? ' ' : '\\',
    );
    if (unescaped.trim().length > 0) {
      commands.push({ command: unescaped, line: startLine + i });
    }
  }

  return commands;
}

function parseCommandsForShell(
  shell: ShellKind,
  content: string,
  startLine = 1,
): ParsedHistoryCommand[] {
  switch (shell) {
    case 'zsh':
      return parseZshHistory(content, startLine);
    case 'fish':
      return parseFishHistory(content, startLine);
    case 'bash':
    case 'powershell':
      return parseBashOrPowerShellHistory(content, startLine);
  }
}

function getShellHistoryRemediation(
  target: ShellHistoryTarget,
  hasZshSessionFiles: boolean,
  hasBashSessionFiles: boolean,
): string {
  if (target.shell === 'zsh' && (target.isSessionFile || hasZshSessionFiles)) {
    return ZSH_SESSION_REMEDIATION;
  }
  if (target.shell === 'bash' && (target.isSessionFile || hasBashSessionFiles)) {
    return BASH_SESSION_REMEDIATION;
  }
  return GENERIC_SHELL_HISTORY_REMEDIATION;
}

export function scanShellHistory(options?: {
  homeDir?: string;
  env?: Record<string, string | undefined>;
  maxFileSizeBytes?: number;
}): ShellHistoryScanOutput {
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  const maxBytes = options?.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;
  const discovered = discoverShellHistoryInternal(options?.homeDir, options?.env);
  warnings.push(...discovered.warnings);
  filesSkipped += discovered.skippedFiles;
  const targets = discovered.targets;
  const hasZshSessionFiles = targets.some((t) => t.isSessionFile && t.shell === 'zsh');
  const hasBashSessionFiles = targets.some((t) => t.isSessionFile && t.shell === 'bash');

  for (const target of targets) {
    const read = safeReadTailTextFile(target.absolutePath, maxBytes);
    if (read.warning) {
      warnings.push({
        ...read.warning,
        file: target.displayPath,
      });
    }

    if (!read.ok || read.content === undefined) {
      filesSkipped += 1;
      continue;
    }

    filesScanned += 1;
    let commands = parseCommandsForShell(target.shell, read.content, read.startLine ?? 1);
    if (commands.length > MAX_HISTORY_COMMANDS) {
      commands = commands.slice(-MAX_HISTORY_COMMANDS);
      if (!read.truncated) {
        warnings.push({
          code: 'FILE_TOO_LARGE',
          file: target.displayPath,
          message: `Shell history exceeded ${MAX_HISTORY_COMMANDS} entries; scanned last ${MAX_HISTORY_COMMANDS} commands only.`,
        });
      }
    }

    const nextOcc = createOccurrenceCounter();
    const seenSecretsInFile = new Set<string>();

    for (const entry of commands) {
      const detections = detectSecretsInCommand(
        entry.command,
        {
          filePath: target.displayPath,
          sourceKind: 'shell-history',
        },
        entry.line,
      );

      for (const d of detections) {
        const secretHash = createHash('sha256').update(d.rawMatch).digest('hex');
        const dedupKey = `${d.ruleId}\0${secretHash}`;
        if (seenSecretsInFile.has(dedupKey)) {
          continue;
        }
        seenSecretsInFile.add(dedupKey);

        const occ = nextOcc(`${d.ruleId}\0${target.displayPath}\0${d.maskedMatch}`);
        findings.push({
          id: computeFindingId(d.ruleId, target.displayPath, d.maskedMatch, occ),
          ruleId: d.ruleId,
          ruleName: d.ruleName,
          provider: d.provider,
          category: 'shell-history',
          severity: d.severity,
          confidence: d.confidence,
          file: target.displayPath,
          absolutePath: target.absolutePath,
          sourceKind: 'shell-history',
          line: d.line,
          column: d.column,
          endColumn: d.endColumn,
          maskedMatch: d.maskedMatch,
          maskedSnippet: d.maskedSnippet,
          message: `${d.ruleName} found in ${target.shell} history (${d.maskedMatch}).`,
          remediation: getShellHistoryRemediation(target, hasZshSessionFiles, hasBashSessionFiles),
          autoFixable: false,
          suggestedEnvVar: d.suggestedEnvVar,
        });
      }
    }
  }

  return { findings, warnings, filesScanned, filesSkipped };
}
