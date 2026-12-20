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

const MAX_HISTORY_COMMANDS = 10_000;
const ZSH_EXTENDED_RE = /^:\s*\d+:\d+;(.*)$/;

export function discoverShellHistoryTargets(
  homeDir?: string,
  env?: Record<string, string | undefined>,
): ShellHistoryTarget[] {
  const resolvedHome = path.resolve(homeDir ?? os.homedir());
  // Keep tests deterministic when homeDir is overridden without env
  const resolvedEnv = env ?? (homeDir ? {} : process.env);

  const candidates: Array<{ shell: ShellKind; absPath: string }> = [];

  // Bash
  const histFile = resolvedEnv['HISTFILE'];
  if (histFile && histFile.trim().length > 0) {
    candidates.push({ shell: 'bash', absPath: path.resolve(histFile) });
  }
  candidates.push({ shell: 'bash', absPath: path.join(resolvedHome, '.bash_history') });

  // Zsh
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

  for (const c of candidates) {
    const resolved = path.resolve(c.absPath);
    const key = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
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

  return targets;
}

export function parseBashOrPowerShellHistory(content: string): ParsedHistoryCommand[] {
  const lines = content.split(/\r?\n/);
  const commands: ParsedHistoryCommand[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trim().length === 0) continue;
    commands.push({ command: line, line: i + 1 });
  }
  return commands;
}

export function parseZshHistory(content: string): ParsedHistoryCommand[] {
  const lines = content.split(/\r?\n/);
  const commands: ParsedHistoryCommand[] = [];

  let i = 0;
  while (i < lines.length) {
    const raw = lines[i]!;
    if (raw.trim().length === 0) {
      i += 1;
      continue;
    }

    const startLine = i + 1;
    const extMatch = ZSH_EXTENDED_RE.exec(raw);
    let cmd = extMatch && extMatch[1] !== undefined ? extMatch[1] : raw;

    // Handle backslash line continuations in Zsh history
    while (cmd.endsWith('\\') && i + 1 < lines.length) {
      i += 1;
      cmd = `${cmd.slice(0, -1)} ${lines[i]!}`;
    }

    if (cmd.trim().length > 0) {
      commands.push({ command: cmd, line: startLine });
    }
    i += 1;
  }

  return commands;
}

export function parseFishHistory(content: string): ParsedHistoryCommand[] {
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
      commands.push({ command: unescaped, line: i + 1 });
    }
  }

  return commands;
}

function parseCommandsForShell(shell: ShellKind, content: string): ParsedHistoryCommand[] {
  switch (shell) {
    case 'zsh':
      return parseZshHistory(content);
    case 'fish':
      return parseFishHistory(content);
    case 'bash':
    case 'powershell':
      return parseBashOrPowerShellHistory(content);
  }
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
  const targets = discoverShellHistoryTargets(options?.homeDir, options?.env);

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
    let commands = parseCommandsForShell(target.shell, read.content);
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
          remediation:
            'Remove the sensitive line from shell history, rotate the credential, and avoid passing raw secrets inline on the CLI.',
          autoFixable: false,
          suggestedEnvVar: d.suggestedEnvVar,
        });
      }
    }
  }

  return { findings, warnings, filesScanned, filesSkipped };
}
