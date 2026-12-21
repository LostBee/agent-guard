import type { HardenTool, HookSubcommand, Severity } from '../types.js';

export interface HelpCommand {
  kind: 'help';
}

export interface VersionCommand {
  kind: 'version';
}

export interface ScanCommand {
  kind: 'scan';
  targetPath: string;
  global: boolean;
  transcripts: boolean;
  noTranscripts: boolean;
  maxTranscripts?: number;
  staged: boolean;
  allFiles: boolean;
  shellHistory: boolean;
  noShellHistory: boolean;
  gitHistory: boolean;
  maxCommits: number;
  json: boolean;
  sarif: boolean;
  failOn: Severity;
  quiet: boolean;
  noColor: boolean;
}

export interface FixCommand {
  kind: 'fix';
  targetPath: string;
  dryRun: boolean;
  yes: boolean;
  noBackup: boolean;
  parameterizeAllowlist: boolean;
  global: boolean;
  json: boolean;
  noColor: boolean;
}

export interface HardenCommand {
  kind: 'harden';
  targetPath: string;
  dryRun: boolean;
  tools?: HardenTool[];
  strict: boolean;
  json: boolean;
  noColor: boolean;
}

export interface HookCommand {
  kind: 'hook';
  subcommand: HookSubcommand;
  targetPath: string;
  force: boolean;
  json: boolean;
  noColor: boolean;
}

export type ParsedCommand =
  | HelpCommand
  | VersionCommand
  | ScanCommand
  | FixCommand
  | HardenCommand
  | HookCommand;

export type ParseResult =
  | { ok: true; command: ParsedCommand }
  | { ok: false; error: string };

const VALID_SEVERITIES: ReadonlySet<string> = new Set<Severity>([
  'critical',
  'high',
  'medium',
  'low',
]);

const VALID_TOOLS: ReadonlySet<string> = new Set<HardenTool>([
  'claude',
  'cursor',
  'windsurf',
  'codex',
]);

const VALID_HOOK_SUBCOMMANDS: ReadonlySet<string> = new Set<HookSubcommand>([
  'install',
  'uninstall',
  'status',
]);

export function getHelpText(): string {
  return [
    'Usage:',
    '  agent-guard scan [path] [options]',
    '  agent-guard fix [path] [options]',
    '  agent-guard harden [path] [options]',
    '  agent-guard hook <install|uninstall|status> [path] [options]',
    '  agent-guard --help | --version',
    '',
    'Commands:',
    '  scan     Audit AI agent configs & .env files by default (pass --all-files for full repo; --staged audits all staged files)',
    '  fix      Surgically remove or parameterize leaked secrets in .claude/settings*.json & MCP configs',
    '  harden   Idempotently add .claude/settings.json deny rules, .cursorignore, .codeiumignore, .gitignore',
    '  hook     Manage git pre-commit hook running `agent-guard scan --staged`',
    '',
    'Scan Options:',
    '  -g, --global              Also scan global user configs (~/.claude, ~/.cursor, ~/.codex, ~/.windsurf, Claude Desktop; includes Claude session transcripts unless --no-transcripts and shell history unless --no-shell-history)',
    '  --transcripts             Scan Claude Code session transcripts (~/.claude/projects/**/*.jsonl) alongside the local scan without --global (#95680)',
    '  --no-transcripts          Skip session transcripts during --global',
    '  --max-transcripts <n|all> Limit Claude session transcript files scanned, newest first (default: all)',
    '  --staged                  Scan all git staged files (for pre-commit hooks)',
    '  --all-files               Scan all non-binary repository files instead of only AI agent configs & .env files',
    '  --shell-history           Also scan Bash (~/.bash_sessions/), Zsh ($ZDOTDIR, ~/.zsh_sessions/), Fish, and PowerShell PSReadLine history',
    '  --no-shell-history        Skip shell history during --global',
    '  --git-history             Also scan recent git commits touching AI config & .env files',
    '  --max-commits <n>         Max commits for --git-history (default: 50)',
    '  --json                    Output structured JSON',
    '  --sarif                   Output SARIF 2.1.0 JSON (GitHub Code Scanning compatible)',
    '  --fail-on <severity>      Exit 1 if findings >= severity: critical|high|medium|low (default: low)',
    '  -q, --quiet               Minimal output (omit banner and tips; critical GIT_ERROR warnings are still shown)',
    '  --no-color                Disable ANSI colors (also honors NO_COLOR=1)',
    '',
    'Fix Options:',
    '  --dry-run                 Preview planned fixes without modifying files',
    '  -y, --yes                 Apply fixes without interactive confirmation',
    '  --no-backup               Skip saving backups (default saves outside working tree in .git/agent-guard-backups/ or ~/.agent-guard/backups/)',
    '  --parameterize-allowlist  Parameterize leaked Claude allowlist entries with $ENV_VAR instead of removing them',
    '  -g, --global              Also remediate global user configs',
    '  --json                    Output structured JSON',
    '  --no-color                Disable ANSI colors',
    '',
    'Harden Options:',
    '  --dry-run                 Preview planned hardening edits without modifying files',
    '  --tools <list>            Comma-separated tools: claude,cursor,windsurf,codex',
    '  --strict                  Also deny broad shell env inspection (Bash(env), Bash(printenv*), Bash(export -p*))',
    '  --json                    Output structured JSON',
    '  --no-color                Disable ANSI colors',
    '',
    'Hook Options:',
    '  --force                   Overwrite an unknown existing pre-commit hook (creates backup in .git/agent-guard-backups/)',
    '  --json                    Output structured JSON',
    '  --no-color                Disable ANSI colors',
    '',
    'Configuration:',
    '  .agent-guard.json         Optional repo-root config with ignoreIds, ignorePaths, and ignoreRules',
    '                            for suppressing false positives (especially in strict JSON files).',
    '',
  ].join('\n');
}

function readOptionValue(
  args: readonly string[],
  index: number,
  flagName: string,
  inlineValue: string | undefined,
): { ok: true; value: string; nextIndex: number } | { ok: false; error: string } {
  if (inlineValue !== undefined) {
    if (inlineValue.length === 0) {
      return { ok: false, error: `Option ${flagName} requires a value.` };
    }
    return { ok: true, value: inlineValue, nextIndex: index };
  }
  const next = args[index + 1];
  if (next === undefined || next.startsWith('-')) {
    return { ok: false, error: `Option ${flagName} requires a value.` };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

function splitFlag(arg: string): { flag: string; inlineValue?: string } {
  const eqIndex = arg.indexOf('=');
  if (eqIndex === -1) {
    return { flag: arg };
  }
  return {
    flag: arg.slice(0, eqIndex),
    inlineValue: arg.slice(eqIndex + 1),
  };
}

function parseScanArgs(rest: readonly string[]): ParseResult {
  const cmd: ScanCommand = {
    kind: 'scan',
    targetPath: '.',
    global: false,
    transcripts: false,
    noTranscripts: false,
    staged: false,
    allFiles: false,
    shellHistory: false,
    noShellHistory: false,
    gitHistory: false,
    maxCommits: 50,
    json: false,
    sarif: false,
    failOn: 'low',
    quiet: false,
    noColor: false,
  };

  let positionalSet = false;
  let endOfFlags = false;

  for (let i = 0; i < rest.length; i += 1) {
    const raw = rest[i];
    if (raw === undefined) {
      continue;
    }

    if (!endOfFlags && raw === '--') {
      endOfFlags = true;
      continue;
    }

    if (!endOfFlags && raw.startsWith('-') && raw !== '-') {
      const { flag, inlineValue } = splitFlag(raw);

      switch (flag) {
        case '-h':
        case '--help':
          return { ok: true, command: { kind: 'help' } };
        case '-g':
        case '--global':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.global = true;
          break;
        case '--transcripts':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.transcripts = true;
          break;
        case '--no-transcripts':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.noTranscripts = true;
          break;
        case '--max-transcripts': {
          const val = readOptionValue(rest, i, '--max-transcripts', inlineValue);
          if (!val.ok) {
            return val;
          }
          i = val.nextIndex;
          if (val.value.toLowerCase() === 'all') {
            cmd.maxTranscripts = undefined;
            break;
          }
          if (!/^\d+$/.test(val.value)) {
            return {
              ok: false,
              error: `Invalid --max-transcripts value "${val.value}". Expected a positive integer or "all".`,
            };
          }
          const parsed = Number.parseInt(val.value, 10);
          if (!Number.isSafeInteger(parsed) || parsed < 1) {
            return {
              ok: false,
              error: `Invalid --max-transcripts value "${val.value}". Expected a positive integer or "all".`,
            };
          }
          cmd.maxTranscripts = parsed;
          break;
        }
        case '--staged':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.staged = true;
          break;
        case '--all-files':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.allFiles = true;
          break;
        case '--shell-history':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.shellHistory = true;
          break;
        case '--no-shell-history':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.noShellHistory = true;
          break;
        case '--git-history':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.gitHistory = true;
          break;
        case '--max-commits': {
          const val = readOptionValue(rest, i, '--max-commits', inlineValue);
          if (!val.ok) {
            return val;
          }
          i = val.nextIndex;
          if (!/^\d+$/.test(val.value)) {
            return {
              ok: false,
              error: `Invalid --max-commits value "${val.value}". Expected a positive integer.`,
            };
          }
          const parsed = Number.parseInt(val.value, 10);
          if (!Number.isSafeInteger(parsed) || parsed < 1) {
            return {
              ok: false,
              error: `Invalid --max-commits value "${val.value}". Expected an integer >= 1.`,
            };
          }
          cmd.maxCommits = parsed;
          break;
        }
        case '--json':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.json = true;
          break;
        case '--sarif':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.sarif = true;
          break;
        case '--fail-on': {
          const val = readOptionValue(rest, i, '--fail-on', inlineValue);
          if (!val.ok) {
            return val;
          }
          i = val.nextIndex;
          const normalized = val.value.toLowerCase();
          if (!VALID_SEVERITIES.has(normalized)) {
            return {
              ok: false,
              error: `Invalid --fail-on value "${val.value}". Expected one of: critical, high, medium, low.`,
            };
          }
          cmd.failOn = normalized as Severity;
          break;
        }
        case '-q':
        case '--quiet':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.quiet = true;
          break;
        case '--no-color':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.noColor = true;
          break;
        default:
          return { ok: false, error: `Unknown option for scan: ${flag}` };
      }
      continue;
    }

    if (positionalSet) {
      return { ok: false, error: `Unexpected extra argument for scan: ${raw}` };
    }
    cmd.targetPath = raw;
    positionalSet = true;
  }

  if (cmd.json && cmd.sarif) {
    return { ok: false, error: 'Options --json and --sarif are mutually exclusive.' };
  }

  if (cmd.transcripts && cmd.noTranscripts) {
    return { ok: false, error: 'Options --transcripts and --no-transcripts are mutually exclusive.' };
  }

  if (cmd.shellHistory && cmd.noShellHistory) {
    return { ok: false, error: 'Options --shell-history and --no-shell-history are mutually exclusive.' };
  }

  if (cmd.transcripts && cmd.staged) {
    return { ok: false, error: 'Options --transcripts and --staged are mutually exclusive.' };
  }

  if (cmd.shellHistory && cmd.staged) {
    return { ok: false, error: 'Options --shell-history and --staged are mutually exclusive.' };
  }

  return { ok: true, command: cmd };
}

function parseFixArgs(rest: readonly string[]): ParseResult {
  const cmd: FixCommand = {
    kind: 'fix',
    targetPath: '.',
    dryRun: false,
    yes: false,
    noBackup: false,
    parameterizeAllowlist: false,
    global: false,
    json: false,
    noColor: false,
  };

  let positionalSet = false;
  let endOfFlags = false;

  for (let i = 0; i < rest.length; i += 1) {
    const raw = rest[i];
    if (raw === undefined) {
      continue;
    }

    if (!endOfFlags && raw === '--') {
      endOfFlags = true;
      continue;
    }

    if (!endOfFlags && raw.startsWith('-') && raw !== '-') {
      const { flag, inlineValue } = splitFlag(raw);

      switch (flag) {
        case '-h':
        case '--help':
          return { ok: true, command: { kind: 'help' } };
        case '--dry-run':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.dryRun = true;
          break;
        case '-y':
        case '--yes':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.yes = true;
          break;
        case '--no-backup':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.noBackup = true;
          break;
        case '--parameterize-allowlist':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.parameterizeAllowlist = true;
          break;
        case '-g':
        case '--global':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.global = true;
          break;
        case '--json':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.json = true;
          break;
        case '--no-color':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.noColor = true;
          break;
        default:
          return { ok: false, error: `Unknown option for fix: ${flag}` };
      }
      continue;
    }

    if (positionalSet) {
      return { ok: false, error: `Unexpected extra argument for fix: ${raw}` };
    }
    cmd.targetPath = raw;
    positionalSet = true;
  }

  return { ok: true, command: cmd };
}

function parseHardenArgs(rest: readonly string[]): ParseResult {
  const cmd: HardenCommand = {
    kind: 'harden',
    targetPath: '.',
    dryRun: false,
    strict: false,
    json: false,
    noColor: false,
  };

  let positionalSet = false;
  let endOfFlags = false;

  for (let i = 0; i < rest.length; i += 1) {
    const raw = rest[i];
    if (raw === undefined) {
      continue;
    }

    if (!endOfFlags && raw === '--') {
      endOfFlags = true;
      continue;
    }

    if (!endOfFlags && raw.startsWith('-') && raw !== '-') {
      const { flag, inlineValue } = splitFlag(raw);

      switch (flag) {
        case '-h':
        case '--help':
          return { ok: true, command: { kind: 'help' } };
        case '--dry-run':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.dryRun = true;
          break;
        case '--tools': {
          const val = readOptionValue(rest, i, '--tools', inlineValue);
          if (!val.ok) {
            return val;
          }
          i = val.nextIndex;
          const parts = val.value
            .split(',')
            .map((part) => part.trim().toLowerCase())
            .filter((part) => part.length > 0);
          if (parts.length === 0) {
            return {
              ok: false,
              error: 'Option --tools requires a comma-separated list of tools: claude,cursor,windsurf,codex.',
            };
          }
          const uniqueTools: HardenTool[] = [];
          for (const part of parts) {
            if (!VALID_TOOLS.has(part)) {
              return {
                ok: false,
                error: `Invalid tool "${part}" in --tools. Expected one of: claude, cursor, windsurf, codex.`,
              };
            }
            const tool = part as HardenTool;
            if (!uniqueTools.includes(tool)) {
              uniqueTools.push(tool);
            }
          }
          cmd.tools = uniqueTools;
          break;
        }
        case '--strict':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.strict = true;
          break;
        case '--json':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.json = true;
          break;
        case '--no-color':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          cmd.noColor = true;
          break;
        default:
          return { ok: false, error: `Unknown option for harden: ${flag}` };
      }
      continue;
    }

    if (positionalSet) {
      return { ok: false, error: `Unexpected extra argument for harden: ${raw}` };
    }
    cmd.targetPath = raw;
    positionalSet = true;
  }

  return { ok: true, command: cmd };
}

function parseHookArgs(rest: readonly string[]): ParseResult {
  let subcommand: HookSubcommand | undefined;
  let targetPath = '.';
  let pathSet = false;
  let force = false;
  let json = false;
  let noColor = false;
  let endOfFlags = false;

  for (let i = 0; i < rest.length; i += 1) {
    const raw = rest[i];
    if (raw === undefined) {
      continue;
    }

    if (!endOfFlags && raw === '--') {
      endOfFlags = true;
      continue;
    }

    if (!endOfFlags && raw.startsWith('-') && raw !== '-') {
      const { flag, inlineValue } = splitFlag(raw);

      switch (flag) {
        case '-h':
        case '--help':
          return { ok: true, command: { kind: 'help' } };
        case '--force':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          force = true;
          break;
        case '--json':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          json = true;
          break;
        case '--no-color':
          if (inlineValue !== undefined) {
            return { ok: false, error: `Option ${flag} does not accept a value.` };
          }
          noColor = true;
          break;
        default:
          return { ok: false, error: `Unknown option for hook: ${flag}` };
      }
      continue;
    }

    if (subcommand === undefined) {
      if (!VALID_HOOK_SUBCOMMANDS.has(raw)) {
        return {
          ok: false,
          error: `Invalid hook subcommand "${raw}". Expected one of: install, uninstall, status.`,
        };
      }
      subcommand = raw as HookSubcommand;
    } else if (!pathSet) {
      targetPath = raw;
      pathSet = true;
    } else {
      return { ok: false, error: `Unexpected extra argument for hook: ${raw}` };
    }
  }

  if (subcommand === undefined) {
    return {
      ok: false,
      error: 'Missing hook subcommand. Expected one of: install, uninstall, status.',
    };
  }

  return {
    ok: true,
    command: {
      kind: 'hook',
      subcommand,
      targetPath,
      force,
      json,
      noColor,
    },
  };
}

export function parseArgs(argv: readonly string[]): ParseResult {
  const first = argv[0];
  if (first === undefined) {
    return {
      ok: false,
      error: 'Missing command. Run "agent-guard --help" for usage.',
    };
  }

  if (first === '-h' || first === '--help') {
    return { ok: true, command: { kind: 'help' } };
  }

  if (first === '-v' || first === '--version') {
    return { ok: true, command: { kind: 'version' } };
  }

  const rest = argv.slice(1);
  switch (first) {
    case 'scan':
      return parseScanArgs(rest);
    case 'fix':
      return parseFixArgs(rest);
    case 'harden':
      return parseHardenArgs(rest);
    case 'hook':
      return parseHookArgs(rest);
    default:
      if (first.startsWith('-')) {
        return {
          ok: false,
          error: `Unknown option: ${first}. Run "agent-guard --help" for usage.`,
        };
      }
      return {
        ok: false,
        error: `Unknown command: ${first}. Run "agent-guard --help" for usage.`,
      };
  }
}
