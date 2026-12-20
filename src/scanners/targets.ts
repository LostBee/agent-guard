import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { EnvDriftReport, ScanTarget, ScanWarning, SourceKind } from '../types.js';
import { detectSecretsInLine } from '../detectors/index.js';
import {
  classifyFsErrorCode,
  formatHomeDisplayPath,
  safeReadTextFile,
  toPosixPath,
  toPosixRelative,
} from './fs-utils.js';

export const SKIP_DIRS: ReadonlySet<string> = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  'target',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  '.nuxt',
  'vendor',
  'coverage',
]);

const CURSOR_RULE_EXTS = new Set(['.mdc', '.md', '.txt']);

export function isEnvFile(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return lower === '.env' || lower.startsWith('.env.');
}

export function isEnvExampleFile(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    lower === '.env.example' ||
    lower === '.env.sample' ||
    lower === '.env.template' ||
    /^\.env(?:\.[^.]+)*\.(?:example|sample|template)$/.test(lower)
  );
}

export function isClaudeSettingsPath(posixRelPath: string): boolean {
  const lower = posixRelPath.toLowerCase();
  const base = path.posix.basename(lower);
  if (base === '.claude.json') return true;
  if (
    lower === '.claude/settings.json' ||
    lower === '.claude/settings.local.json' ||
    lower.endsWith('/.claude/settings.json') ||
    lower.endsWith('/.claude/settings.local.json')
  ) {
    return true;
  }
  return false;
}

export function isClaudeLocalSettingsPath(posixRelPath: string): boolean {
  const lower = posixRelPath.toLowerCase();
  return (
    lower === '.claude/settings.local.json' ||
    lower.endsWith('/.claude/settings.local.json')
  );
}

export function isMcpConfigPath(posixRelPath: string): boolean {
  const lower = posixRelPath.toLowerCase();
  const base = path.posix.basename(lower);
  if (base === 'mcp.json' || base === '.mcp.json' || base === 'mcp_config.json') {
    return true;
  }
  return (
    lower === '.cursor/mcp.json' ||
    lower === '.windsurf/mcp.json' ||
    lower === '.claude/mcp.json' ||
    lower === '.vscode/mcp.json' ||
    lower.endsWith('/.cursor/mcp.json') ||
    lower.endsWith('/.windsurf/mcp.json') ||
    lower.endsWith('/.claude/mcp.json') ||
    lower.endsWith('/.vscode/mcp.json')
  );
}

/**
 * Classifies a repo-relative POSIX path into a ScanTarget SourceKind,
 * or returns null if it is not a recognized AI config / env target.
 */
export function classifyTargetPath(posixRelPath: string): SourceKind | null {
  const norm = posixRelPath.replace(/^\.\//, '');
  const parts = norm.split('/');
  const base = parts[parts.length - 1] ?? '';
  const lowerBase = base.toLowerCase();
  const lowerNorm = norm.toLowerCase();

  // Root or nested .claude/*
  if (lowerNorm.startsWith('.claude/') || lowerNorm.includes('/.claude/')) {
    if (lowerBase === 'mcp.json') return 'mcp-config';
    if (lowerBase.endsWith('.json')) return 'claude-settings';
    return null;
  }

  // Root or nested .cursor/*
  if (lowerNorm.startsWith('.cursor/') || lowerNorm.includes('/.cursor/')) {
    if (lowerBase === 'mcp.json') return 'mcp-config';
    if (lowerNorm.includes('.cursor/rules/')) {
      const ext = path.posix.extname(lowerBase);
      if (CURSOR_RULE_EXTS.has(ext)) return 'cursor-config';
      return null;
    }
    if (lowerBase.endsWith('.json')) return 'cursor-config';
    return null;
  }

  // Root or nested .codex/*
  if (lowerNorm.startsWith('.codex/') || lowerNorm.includes('/.codex/')) {
    if (
      lowerBase === 'config.toml' ||
      lowerBase.endsWith('.json') ||
      lowerBase.includes('.env')
    ) {
      return 'codex-config';
    }
    return null;
  }

  // Root or nested .windsurf/*
  if (lowerNorm.startsWith('.windsurf/') || lowerNorm.includes('/.windsurf/')) {
    if (lowerBase === 'mcp.json') return 'mcp-config';
    if (lowerNorm.includes('.windsurf/rules/')) return 'windsurf-config';
    if (lowerBase.endsWith('.json')) return 'windsurf-config';
    return null;
  }

  // .vscode/mcp.json
  if (lowerNorm === '.vscode/mcp.json' || lowerNorm.endsWith('/.vscode/mcp.json')) {
    return 'mcp-config';
  }

  // .github/copilot-instructions.md
  if (lowerNorm === '.github/copilot-instructions.md') {
    return 'agent-instructions';
  }

  // Single files
  if (lowerBase === '.mcp.json' || lowerBase === 'mcp.json') return 'mcp-config';
  if (lowerBase === '.cursorrules') return 'cursor-config';
  if (lowerBase === '.windsurfrules') return 'windsurf-config';
  if (
    lowerBase === 'claude.md' ||
    lowerBase === 'claude.local.md' ||
    lowerBase === 'agents.md'
  ) {
    return 'agent-instructions';
  }

  if (isEnvFile(base)) return 'env-file';

  return null;
}

function safeRealpath(p: string, warnings?: ScanWarning[]): string | null {
  try {
    return fs.realpathSync(p);
  } catch (err) {
    if (warnings) {
      warnings.push({
        code: classifyFsErrorCode(err),
        file: toPosixPath(p),
        message: `Unable to resolve path: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
    return null;
  }
}

function safeReaddir(dirPath: string, warnings?: ScanWarning[]): fs.Dirent[] | null {
  try {
    return fs.readdirSync(dirPath, { withFileTypes: true });
  } catch (err) {
    if (warnings) {
      warnings.push({
        code: classifyFsErrorCode(err),
        file: toPosixPath(dirPath),
        message: `Unable to read directory: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
    return null;
  }
}

function walkSpecialDir(
  rootPath: string,
  dirPath: string,
  visitedDirs: Set<string>,
  results: Map<string, ScanTarget>,
  warnings?: ScanWarning[],
  maxSubDepth: number = 4,
): void {
  const realDir = safeRealpath(dirPath, warnings);
  if (!realDir || visitedDirs.has(realDir)) return;
  visitedDirs.add(realDir);

  const entries = safeReaddir(dirPath, warnings);
  if (!entries) return;

  for (const entry of entries) {
    const abs = path.join(dirPath, entry.name);
    let isDir = entry.isDirectory();
    let isFile = entry.isFile();
    if (entry.isSymbolicLink()) {
      try {
        const st = fs.statSync(abs);
        isDir = st.isDirectory();
        isFile = st.isFile();
      } catch (err) {
        if (warnings) {
          warnings.push({
            code: classifyFsErrorCode(err),
            file: toPosixRelative(rootPath, abs),
            message: `Broken or unreadable symlink: ${err instanceof Error ? err.message : String(err)}`,
          });
        }
        continue;
      }
    }

    if (isDir) {
      if (SKIP_DIRS.has(entry.name)) continue;
      if (maxSubDepth > 0) {
        walkSpecialDir(rootPath, abs, visitedDirs, results, warnings, maxSubDepth - 1);
      }
      continue;
    }

    if (isFile) {
      const rel = toPosixRelative(rootPath, abs);
      const kind = classifyTargetPath(rel);
      if (kind && !results.has(abs)) {
        results.set(abs, {
          absolutePath: abs,
          displayPath: rel,
          sourceKind: kind,
        });
      }
    }
  }
}

export function discoverLocalTargets(rootPath: string, warnings?: ScanWarning[]): ScanTarget[] {
  const resolvedRoot = path.resolve(rootPath);
  let rootStat: fs.Stats;
  try {
    rootStat = fs.statSync(resolvedRoot);
  } catch (err) {
    if (warnings) {
      warnings.push({
        code: classifyFsErrorCode(err),
        file: toPosixPath(resolvedRoot),
        message: `Target path not accessible: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
    return [];
  }

  // If caller pointed directly at a single file
  if (rootStat.isFile()) {
    const base = path.basename(resolvedRoot);
    const kind = classifyTargetPath(base) ?? 'other';
    return [
      {
        absolutePath: resolvedRoot,
        displayPath: base,
        sourceKind: kind,
      },
    ];
  }

  if (!rootStat.isDirectory()) {
    return [];
  }

  const visitedDirs = new Set<string>();
  const results = new Map<string, ScanTarget>();

  const SPECIAL_CONFIG_DIRS = new Set([
    '.claude',
    '.cursor',
    '.codex',
    '.windsurf',
    '.vscode',
    '.github',
  ]);

  function walk(currentDir: string, depth: number): void {
    const realDir = safeRealpath(currentDir, warnings);
    if (!realDir || visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    const entries = safeReaddir(currentDir, warnings);
    if (!entries) return;

    for (const entry of entries) {
      const name = entry.name;
      const abs = path.join(currentDir, name);

      let isDir = entry.isDirectory();
      let isFile = entry.isFile();
      if (entry.isSymbolicLink()) {
        try {
          const st = fs.statSync(abs);
          isDir = st.isDirectory();
          isFile = st.isFile();
        } catch (err) {
          if (warnings) {
            warnings.push({
              code: classifyFsErrorCode(err),
              file: toPosixRelative(resolvedRoot, abs),
              message: `Broken or unreadable symlink: ${err instanceof Error ? err.message : String(err)}`,
            });
          }
          continue;
        }
      }

      if (isDir) {
        if (SKIP_DIRS.has(name)) continue;

        if (SPECIAL_CONFIG_DIRS.has(name)) {
          // Only descend into special config dirs at root (or depth <= 2 for monorepo packages)
          if (depth <= 2) {
            walkSpecialDir(resolvedRoot, abs, visitedDirs, results, warnings, 4);
          }
          continue;
        }

        // Skip other hidden directories (e.g., .idea, .cache) during general walk
        if (name.startsWith('.')) continue;

        // Walk normal subdirectories up to depth 4 (for **/CLAUDE.md, **/AGENTS.md, depth <= 2 .env*)
        if (depth < 4) {
          walk(abs, depth + 1);
        }
        continue;
      }

      if (isFile) {
        const rel = toPosixRelative(resolvedRoot, abs);
        const lower = name.toLowerCase();

        // Depth-aware discovery rules per spec §5.2
        if (lower === 'claude.md' || lower === 'claude.local.md' || lower === 'agents.md') {
          if (depth <= 4 && !results.has(abs)) {
            results.set(abs, {
              absolutePath: abs,
              displayPath: rel,
              sourceKind: 'agent-instructions',
            });
          }
          continue;
        }

        if (isEnvFile(name)) {
          if (depth <= 2 && !results.has(abs)) {
            results.set(abs, {
              absolutePath: abs,
              displayPath: rel,
              sourceKind: 'env-file',
            });
          }
          continue;
        }

        // Root-level (and monorepo package root <= 2) MCP & rule files
        if (depth <= 2) {
          if (lower === '.mcp.json' || lower === 'mcp.json') {
            if (!results.has(abs)) {
              results.set(abs, {
                absolutePath: abs,
                displayPath: rel,
                sourceKind: 'mcp-config',
              });
            }
            continue;
          }
          if (lower === '.cursorrules') {
            if (!results.has(abs)) {
              results.set(abs, {
                absolutePath: abs,
                displayPath: rel,
                sourceKind: 'cursor-config',
              });
            }
            continue;
          }
          if (lower === '.windsurfrules') {
            if (!results.has(abs)) {
              results.set(abs, {
                absolutePath: abs,
                displayPath: rel,
                sourceKind: 'windsurf-config',
              });
            }
            continue;
          }
        }
      }
    }
  }

  walk(resolvedRoot, 0);

  return Array.from(results.values()).sort((a, b) =>
    a.displayPath.localeCompare(b.displayPath),
  );
}

export function discoverGlobalTargets(
  homeDir?: string,
  env?: Record<string, string | undefined>,
): ScanTarget[] {
  const resolvedHome = path.resolve(homeDir ?? os.homedir());
  // If homeDir was explicitly provided without env, avoid leaking host process.env into test runs
  const resolvedEnv = env ?? (homeDir ? {} : process.env);

  const candidates: Array<{ relParts: string[]; sourceKind: SourceKind }> = [
    { relParts: ['.claude', 'settings.json'], sourceKind: 'claude-settings' },
    { relParts: ['.claude', 'settings.local.json'], sourceKind: 'claude-settings' },
    { relParts: ['.claude.json'], sourceKind: 'claude-settings' },
    { relParts: ['.cursor', 'mcp.json'], sourceKind: 'mcp-config' },
    { relParts: ['.cursor', 'settings.json'], sourceKind: 'cursor-config' },
    { relParts: ['.codex', 'config.toml'], sourceKind: 'codex-config' },
    { relParts: ['.codex', 'auth.json'], sourceKind: 'codex-config' },
    { relParts: ['.codeium', 'windsurf', 'mcp_config.json'], sourceKind: 'mcp-config' },
    { relParts: ['.windsurf', 'mcp.json'], sourceKind: 'mcp-config' },
  ];

  const seen = new Set<string>();
  const targets: ScanTarget[] = [];

  for (const c of candidates) {
    const abs = path.join(resolvedHome, ...c.relParts);
    if (seen.has(abs)) continue;
    try {
      const st = fs.statSync(abs);
      if (st.isFile()) {
        seen.add(abs);
        targets.push({
          absolutePath: abs,
          displayPath: formatHomeDisplayPath(resolvedHome, abs),
          sourceKind: c.sourceKind,
          isGlobal: true,
        });
      }
    } catch {
      // File does not exist or not accessible; skip silently
    }
  }

  // Optional Windows APPDATA Claude Desktop config if explicitly present in env
  const appData = resolvedEnv['APPDATA'];
  if (appData) {
    const claudeDesktop = path.join(appData, 'Claude', 'claude_desktop_config.json');
    if (!seen.has(claudeDesktop)) {
      try {
        const st = fs.statSync(claudeDesktop);
        if (st.isFile()) {
          seen.add(claudeDesktop);
          targets.push({
            absolutePath: claudeDesktop,
            displayPath: formatHomeDisplayPath(resolvedHome, claudeDesktop),
            sourceKind: 'mcp-config',
            isGlobal: true,
          });
        }
      } catch {
        // skip
      }
    }
  }

  return targets.sort((a, b) => a.displayPath.localeCompare(b.displayPath));
}

export function parseEnvEntries(
  content: string,
): Map<string, { value: string; line: number; rawLine: string }> {
  const map = new Map<string, { value: string; line: number; rawLine: string }>();
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const withoutExport = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trim()
      : trimmed;

    const eqIdx = withoutExport.indexOf('=');
    if (eqIdx <= 0) continue;

    const key = withoutExport.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;

    let value = withoutExport.slice(eqIdx + 1).trim();
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }

    map.set(key, { value, line: i + 1, rawLine });
  }

  return map;
}

export function analyzeEnvDrift(rootPath: string): EnvDriftReport | undefined {
  const resolvedRoot = path.resolve(rootPath);
  const envPath = path.join(resolvedRoot, '.env');
  const exampleCandidates = ['.env.example', '.env.sample', '.env.template'];

  let exampleName: string | undefined;
  let examplePath: string | undefined;
  for (const name of exampleCandidates) {
    const candidate = path.join(resolvedRoot, name);
    try {
      if (fs.statSync(candidate).isFile()) {
        exampleName = name;
        examplePath = candidate;
        break;
      }
    } catch {
      // continue
    }
  }

  if (!exampleName || !examplePath) {
    return undefined;
  }

  let hasEnv = false;
  try {
    hasEnv = fs.statSync(envPath).isFile();
  } catch {
    hasEnv = false;
  }

  if (!hasEnv) {
    return undefined;
  }

  const envRead = safeReadTextFile(envPath);
  const exampleRead = safeReadTextFile(examplePath);
  if (!envRead.ok || envRead.content === undefined || !exampleRead.ok || exampleRead.content === undefined) {
    return undefined;
  }

  const envMap = parseEnvEntries(envRead.content);
  const exampleMap = parseEnvEntries(exampleRead.content);

  const missingInExample: string[] = [];
  for (const key of envMap.keys()) {
    if (!exampleMap.has(key)) {
      missingInExample.push(key);
    }
  }

  const missingInEnv: string[] = [];
  const suspiciousValuesInExample: string[] = [];
  for (const [key, entry] of exampleMap.entries()) {
    if (!envMap.has(key)) {
      missingInEnv.push(key);
    }
    if (entry.value.length > 0) {
      const detections = detectSecretsInLine(entry.rawLine, entry.line, {
        filePath: exampleName,
        sourceKind: 'env-file',
        isExampleFile: true,
      });
      if (detections.length > 0) {
        suspiciousValuesInExample.push(key);
      }
    }
  }

  missingInExample.sort();
  missingInEnv.sort();
  suspiciousValuesInExample.sort();

  return {
    envFile: '.env',
    exampleFile: exampleName,
    missingInExample,
    missingInEnv,
    suspiciousValuesInExample,
  };
}
