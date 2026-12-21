import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  analyzeEnvDrift,
  discoverLocalTargets,
  parseJsonc,
  safeReadTextFile,
  toPosixRelative,
} from '../scanners/index.js';
import { isBakFile, isEnvExampleFile } from '../scanners/targets.js';
import {
  VERSION,
  type HardenAction,
  type HardenOptions,
  type HardenResult,
  type HardenTool,
  type ScanWarning,
} from '../types.js';
import {
  detectEol,
  detectJsonIndent,
  hasJsonComments,
  isPlainObject,
  writeTextFileAtomic,
  type LineEnding,
} from './backup.js';

export const CLAUDE_DENY_RULES: readonly string[] = [
  'Read(.env)',
  'Read(.env.local)',
  'Read(.env.development)',
  'Read(.env.development.*)',
  'Read(.env.production)',
  'Read(.env.production.*)',
  'Read(.env.staging)',
  'Read(.env.staging.*)',
  'Read(.env.test.local)',
  'Read(.env.secret*)',
  'Read(**/.env)',
  'Read(**/.env.local)',
  'Read(**/.env.development*)',
  'Read(**/.env.production*)',
  'Read(**/.env.staging*)',
  'Read(**/.env.test.local)',
  'Read(**/.env.secret*)',
  'Edit(.env)',
  'Edit(.env.local)',
  'Edit(.env.production*)',
  'Edit(**/.env)',
  'Edit(**/.env.local)',
  'Edit(**/.env.production*)',
  'Edit(**/.env.staging*)',
  'Edit(**/.env.development*)',
  'Bash(cat .env*)',
  'Bash(head * .env*)',
  'Bash(tail * .env*)',
  'Bash(less .env*)',
  'Bash(grep * .env*)',
  'Bash(Get-Content *.env*)',
  'Bash(type *.env*)',
];

export const CLAUDE_STRICT_DENY_RULES: readonly string[] = [
  'Bash(env)',
  'Bash(printenv*)',
  'Bash(export -p*)',
];

export const GITIGNORE_HEADER = '# agent-guard: protect AI agent local state and env secrets';

export const GITIGNORE_ENTRIES: readonly string[] = [
  '.claude/settings.local.json',
  '.env',
  '.env.*',
  '!.env.example',
  '!.env.sample',
  '!.env.template',
];

export const GITIGNORE_BASE_ENTRIES: readonly string[] = GITIGNORE_ENTRIES;

export const CODEX_GITIGNORE_ENTRIES: readonly string[] = [
  '.codex/.env',
  '.codex/auth.json',
];

export const AI_IGNORE_HEADER = '# agent-guard: prevent AI indexing of local secrets';

export const AI_IGNORE_ENTRIES: readonly string[] = [
  '.env',
  '.env.*',
  '!.env.example',
  '!.env.sample',
  '!.env.template',
  '.claude/settings.local.json',
  '*.pem',
  '*.key',
];

function pathExists(targetPath: string): boolean {
  try {
    fs.accessSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolve which AI tools to harden: explicit `options.tools`, or auto-detected
 * from repo markers, defaulting to `['claude', 'cursor']` when none are present.
 */
export function resolveHardenTools(rootPath: string, requested?: HardenTool[]): HardenTool[] {
  if (requested && requested.length > 0) {
    return Array.from(new Set(requested));
  }

  const detected: HardenTool[] = [];

  if (
    pathExists(path.join(rootPath, '.claude')) ||
    pathExists(path.join(rootPath, 'CLAUDE.md')) ||
    pathExists(path.join(rootPath, 'CLAUDE.local.md'))
  ) {
    detected.push('claude');
  }

  if (
    pathExists(path.join(rootPath, '.cursor')) ||
    pathExists(path.join(rootPath, '.cursorrules')) ||
    pathExists(path.join(rootPath, '.cursorignore'))
  ) {
    detected.push('cursor');
  }

  if (
    pathExists(path.join(rootPath, '.windsurf')) ||
    pathExists(path.join(rootPath, '.windsurfrules')) ||
    pathExists(path.join(rootPath, '.codeiumignore'))
  ) {
    detected.push('windsurf');
  }

  if (pathExists(path.join(rootPath, '.codex'))) {
    detected.push('codex');
  }

  // AGENTS.md is a cross-agent standard (Claude Code, Cursor, Codex, etc.), not Codex-only.
  // When no tool-specific config markers exist, harden the default cross-tool set.
  if (detected.length === 0) {
    return pathExists(path.join(rootPath, 'AGENTS.md'))
      ? ['claude', 'cursor', 'codex']
      : ['claude', 'cursor'];
  }

  return detected;
}

const STANDARD_COVERED_ENV_RE =
  /^(?:.*\/)?\.env(?:\.(?:local|development(?:\..*)?|production(?:\..*)?|staging(?:\..*)?|test\.local|secret.*))?$/i;

function discoverCustomEnvDenyRules(rootPath: string): string[] {
  const targets = discoverLocalTargets(rootPath);
  const extra: string[] = [];
  const seen = new Set<string>();

  for (const target of targets) {
    if (target.sourceKind !== 'env-file') continue;
    const baseName = path.basename(target.absolutePath);
    if (isBakFile(baseName) || isEnvExampleFile(baseName)) continue;
    if (STANDARD_COVERED_ENV_RE.test(target.displayPath)) continue;

    for (const rule of [`Read(${target.displayPath})`, `Edit(${target.displayPath})`]) {
      if (!seen.has(rule)) {
        seen.add(rule);
        extra.push(rule);
      }
    }
  }

  return extra;
}

function hardenLineFile(
  rootPath: string,
  relativeFile: string,
  tool: HardenTool | 'git',
  headerComment: string,
  requiredEntries: readonly string[],
  dryRun: boolean,
  warnings: ScanWarning[],
): HardenAction {
  const absolutePath = path.join(rootPath, relativeFile);
  const displayPath = toPosixRelative(rootPath, absolutePath);
  const exists = fs.existsSync(absolutePath);

  let existingContent = '';
  let eol: LineEnding = '\n';

  if (exists) {
    const read = safeReadTextFile(absolutePath);
    if (!read.ok || read.content === undefined) {
      if (read.warning) {
        warnings.push(read.warning);
      }
      return {
        file: displayPath,
        absolutePath,
        tool,
        kind: 'noop',
        addedEntries: [],
        description: `Skipped ${displayPath} due to read error`,
        applied: false,
      };
    }
    existingContent = read.content;
    eol = read.eol ?? detectEol(existingContent);
  }

  const existingLines = new Set(
    existingContent.split(/\r?\n/).map((line) => line.trim()),
  );

  const missing = requiredEntries.filter((entry) => !existingLines.has(entry));
  if (missing.length === 0) {
    return {
      file: displayPath,
      absolutePath,
      tool,
      kind: 'noop',
      addedEntries: [],
      description: `${displayPath} already contains all required protection rules`,
      applied: false,
    };
  }

  const hasHeader = existingLines.has(headerComment);
  const linesToAppend = hasHeader ? [...missing] : [headerComment, ...missing];

  let nextContent: string;
  if (!exists || existingContent.trim().length === 0) {
    nextContent = `${linesToAppend.join('\n')}\n`;
  } else {
    const normalizedExisting = existingContent.replace(/\r\n/g, '\n');
    const trimmedTrailing = normalizedExisting.replace(/\n+$/, '');
    nextContent = `${trimmedTrailing}\n\n${linesToAppend.join('\n')}\n`;
  }

  const kind = exists ? 'update' : 'create';
  if (!dryRun) {
    writeTextFileAtomic(absolutePath, nextContent, eol);
  }

  return {
    file: displayPath,
    absolutePath,
    tool,
    kind,
    addedEntries: missing,
    description:
      kind === 'create'
        ? `Create ${displayPath} with ${missing.length} secret protection rule(s)`
        : `Add ${missing.length} missing secret protection rule(s) to ${displayPath}`,
    applied: !dryRun,
  };
}

function hardenClaudeSettings(
  rootPath: string,
  dryRun: boolean,
  strict: boolean,
  warnings: ScanWarning[],
): HardenAction {
  const absolutePath = path.join(rootPath, '.claude', 'settings.json');
  const displayPath = toPosixRelative(rootPath, absolutePath);
  const exists = fs.existsSync(absolutePath);
  const customEnvRules = discoverCustomEnvDenyRules(rootPath);
  const requiredRules = strict
    ? [...CLAUDE_DENY_RULES, ...customEnvRules, ...CLAUDE_STRICT_DENY_RULES]
    : [...CLAUDE_DENY_RULES, ...customEnvRules];

  if (!exists) {
    const doc = {
      permissions: {
        deny: requiredRules,
      },
    };
    if (!dryRun) {
      writeTextFileAtomic(absolutePath, `${JSON.stringify(doc, null, 2)}\n`, '\n');
    }
    return {
      file: displayPath,
      absolutePath,
      tool: 'claude',
      kind: 'create',
      addedEntries: requiredRules,
      description: `Create ${displayPath} with ${requiredRules.length} .env deny rules`,
      applied: !dryRun,
    };
  }

  const read = safeReadTextFile(absolutePath);
  if (!read.ok || read.content === undefined) {
    if (read.warning) {
      warnings.push(read.warning);
    }
    return {
      file: displayPath,
      absolutePath,
      tool: 'claude',
      kind: 'noop',
      addedEntries: [],
      description: `Skipped ${displayPath} due to read error`,
      applied: false,
    };
  }

  const commentsPresent = hasJsonComments(read.content);
  const parsed = parseJsonc<unknown>(read.content);
  if (!parsed.ok || !isPlainObject(parsed.value)) {
    warnings.push({
      code: 'INVALID_JSON',
      file: displayPath,
      message: `Cannot harden ${displayPath}: ${parsed.ok ? 'root JSON value is not an object' : parsed.error}`,
    });
    return {
      file: displayPath,
      absolutePath,
      tool: 'claude',
      kind: 'noop',
      addedEntries: [],
      description: `Skipped ${displayPath} because existing JSON is invalid`,
      applied: false,
    };
  }

  const rootObj = parsed.value;
  let permissions: Record<string, unknown>;
  if (isPlainObject(rootObj['permissions'])) {
    permissions = rootObj['permissions'];
  } else {
    permissions = {};
    rootObj['permissions'] = permissions;
  }

  const existingDeny = Array.isArray(permissions['deny']) ? [...permissions['deny']] : [];
  const existingSet = new Set(
    existingDeny.filter((item): item is string => typeof item === 'string'),
  );

  const missing = requiredRules.filter((rule) => !existingSet.has(rule));
  if (missing.length === 0) {
    return {
      file: displayPath,
      absolutePath,
      tool: 'claude',
      kind: 'noop',
      addedEntries: [],
      description: `${displayPath} already contains all required .env deny rules`,
      applied: false,
    };
  }

  permissions['deny'] = [...existingDeny, ...missing];

  if (commentsPresent) {
    warnings.push({
      code: 'COMMENTS_STRIPPED',
      file: displayPath,
      message: `JSONC comments in ${displayPath} were stripped when writing hardened JSON.`,
    });
  }

  if (!dryRun) {
    const eol = read.eol ?? detectEol(read.content);
    const indent = detectJsonIndent(read.content);
    writeTextFileAtomic(absolutePath, `${JSON.stringify(rootObj, null, indent)}\n`, eol);
  }

  return {
    file: displayPath,
    absolutePath,
    tool: 'claude',
    kind: 'update',
    addedEntries: missing,
    description: `Add ${missing.length} .env deny rule(s) to ${displayPath} permissions.deny`,
    applied: !dryRun,
  };
}

export async function harden(options: HardenOptions): Promise<HardenResult> {
  const rootPath = path.resolve(options.targetPath);
  const dryRun = Boolean(options.dryRun);
  const strict = Boolean(options.strict);
  const warnings: ScanWarning[] = [];
  const actions: HardenAction[] = [];

  if (!fs.existsSync(rootPath)) {
    warnings.push({
      code: 'PATH_NOT_FOUND',
      file: rootPath,
      message: `Target path does not exist: ${rootPath}`,
    });
    return {
      version: VERSION,
      dryRun,
      tools: options.tools ? Array.from(new Set(options.tools)) : [],
      actions,
      warnings,
    };
  }

  const tools = resolveHardenTools(rootPath, options.tools);

  // 1. Always harden .gitignore (including Codex entries when codex is enabled).
  const gitignoreEntries = tools.includes('codex')
    ? [...GITIGNORE_ENTRIES, ...CODEX_GITIGNORE_ENTRIES]
    : [...GITIGNORE_ENTRIES];

  actions.push(
    hardenLineFile(
      rootPath,
      '.gitignore',
      'git',
      GITIGNORE_HEADER,
      gitignoreEntries,
      dryRun,
      warnings,
    ),
  );

  // 2. Harden selected AI tools.
  for (const tool of tools) {
    switch (tool) {
      case 'claude':
        actions.push(hardenClaudeSettings(rootPath, dryRun, strict, warnings));
        break;
      case 'cursor':
        actions.push(
          hardenLineFile(
            rootPath,
            '.cursorignore',
            'cursor',
            AI_IGNORE_HEADER,
            AI_IGNORE_ENTRIES,
            dryRun,
            warnings,
          ),
        );
        break;
      case 'windsurf':
        actions.push(
          hardenLineFile(
            rootPath,
            '.codeiumignore',
            'windsurf',
            AI_IGNORE_HEADER,
            AI_IGNORE_ENTRIES,
            dryRun,
            warnings,
          ),
        );
        break;
      case 'codex':
        // Codex protection entries (.codex/.env, .codex/auth.json) are merged into .gitignore above.
        break;
    }
  }

  const envDrift = analyzeEnvDrift(rootPath);

  const result: HardenResult = {
    version: VERSION,
    dryRun,
    tools,
    actions,
    warnings,
  };
  if (envDrift !== undefined) {
    result.envDrift = envDrift;
  }
  return result;
}
