import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { resolveGitDir, resolveGitRoot, toPosixRelative } from '../scanners/index.js';

export type LineEnding = '\r\n' | '\n';

export interface CreateBackupOptions {
  rootPath?: string;
  repoRoot?: string | null;
  gitDir?: string | null;
  backupDir?: string;
  homeDir?: string;
}

/**
 * Detect the dominant line ending of a text string, defaulting to '\n'.
 */
export function detectEol(content: string): LineEnding {
  return content.includes('\r\n') ? '\r\n' : '\n';
}

/**
 * Normalize all line endings in `content` to the target `eol`.
 */
export function normalizeEol(content: string, eol: LineEnding): string {
  const lf = content.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  return eol === '\r\n' ? lf.replace(/\n/g, '\r\n') : lf;
}

/**
 * Strip a leading UTF-8 BOM if present.
 */
export function stripUtf8Bom(content: string): string {
  return content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
}

/**
 * Detect JSON indentation (`'\t'`, `'    '`, or `'  '`) from the first indented
 * non-empty, non-comment line, defaulting to `'  '`.
 */
export function detectJsonIndent(content: string): string {
  const clean = stripUtf8Bom(content);
  const lines = clean.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }
    if (
      trimmed.startsWith('//') ||
      trimmed.startsWith('/*') ||
      trimmed.startsWith('*') ||
      trimmed.startsWith('*/')
    ) {
      continue;
    }
    if (line.startsWith('\t')) {
      return '\t';
    }
    const match = /^( +)\S/.exec(line);
    if (match && match[1]) {
      const spaces = match[1].length;
      if (spaces >= 4) {
        return '    ';
      }
      if (spaces >= 2) {
        return '  ';
      }
    }
  }

  return '  ';
}

function canonicalizePath(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  const realpathFn = fs.realpathSync.native ?? fs.realpathSync;

  try {
    return realpathFn(resolved);
  } catch {
    // Walk up until we find an existing ancestor that can be canonicalized
    // (handles macOS /var -> /private/var and Windows 8.3 short paths even
    // when the target file or directory does not exist yet).
    const trailing: string[] = [];
    let current = resolved;
    while (true) {
      const parent = path.dirname(current);
      if (parent === current) {
        return resolved;
      }
      trailing.unshift(path.basename(current));
      current = parent;
      try {
        const canonicalAncestor = realpathFn(current);
        return path.join(canonicalAncestor, ...trailing);
      } catch {
        // Keep walking up.
      }
    }
  }
}

function isRelativeInside(rel: string): boolean {
  return (
    rel === '' ||
    (rel !== '..' &&
      !rel.startsWith(`..${path.sep}`) &&
      !rel.startsWith('../') &&
      !path.isAbsolute(rel))
  );
}

function isInsideDir(parentDir: string, targetPath: string): boolean {
  const canonicalParent = canonicalizePath(parentDir);
  const canonicalTarget = canonicalizePath(targetPath);
  const rel = path.relative(canonicalParent, canonicalTarget);
  return isRelativeInside(rel);
}

function sanitizeBackupName(rawName: string): string {
  const normalized = rawName
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
    .replace(/\//g, '__')
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .replace(/^_+/, '');

  return normalized.length > 0 ? normalized : 'backup';
}

function resolveBackupDestination(
  resolvedFile: string,
  options?: CreateBackupOptions,
): { destDir: string; stem: string } {
  const canonicalFile = canonicalizePath(resolvedFile);
  const home = canonicalizePath(options?.homeDir ?? os.homedir());

  if (options?.backupDir) {
    const destDir = canonicalizePath(options.backupDir);
    const baseRoot = options.repoRoot ?? options.rootPath;
    const canonicalBaseRoot = baseRoot ? canonicalizePath(baseRoot) : undefined;
    const canonicalGitDir = options.gitDir ? canonicalizePath(options.gitDir) : undefined;
    let rawName: string;
    if (canonicalBaseRoot && isInsideDir(canonicalBaseRoot, canonicalFile)) {
      rawName = toPosixRelative(canonicalBaseRoot, canonicalFile);
    } else if (canonicalGitDir && isInsideDir(canonicalGitDir, canonicalFile)) {
      rawName = toPosixRelative(canonicalGitDir, canonicalFile);
    } else if (isInsideDir(home, canonicalFile)) {
      rawName = toPosixRelative(home, canonicalFile);
    } else {
      rawName = path.basename(canonicalFile);
    }
    return { destDir, stem: sanitizeBackupName(rawName) };
  }

  const probeDir = options?.rootPath
    ? canonicalizePath(options.rootPath)
    : path.dirname(canonicalFile);
  const gitDir =
    options?.gitDir !== undefined ? options.gitDir : resolveGitDir(probeDir);
  const repoRoot =
    options?.repoRoot !== undefined ? options.repoRoot : resolveGitRoot(probeDir);

  if (gitDir) {
    const canonicalGitDir = canonicalizePath(gitDir);
    const canonicalRepoRoot = repoRoot ? canonicalizePath(repoRoot) : null;
    if (canonicalRepoRoot && isInsideDir(canonicalRepoRoot, canonicalFile)) {
      const relPosix = toPosixRelative(canonicalRepoRoot, canonicalFile);
      return {
        destDir: path.join(canonicalGitDir, 'agent-guard-backups'),
        stem: sanitizeBackupName(relPosix),
      };
    }
    if (isInsideDir(canonicalGitDir, canonicalFile)) {
      const relPosix = toPosixRelative(canonicalGitDir, canonicalFile);
      return {
        destDir: path.join(canonicalGitDir, 'agent-guard-backups'),
        stem: sanitizeBackupName(relPosix),
      };
    }
  }

  const canonicalRootPath = options?.rootPath ? canonicalizePath(options.rootPath) : undefined;
  let fallbackName: string;
  if (canonicalRootPath && isInsideDir(canonicalRootPath, canonicalFile)) {
    fallbackName = toPosixRelative(canonicalRootPath, canonicalFile);
  } else if (isInsideDir(home, canonicalFile)) {
    fallbackName = toPosixRelative(home, canonicalFile);
  } else {
    fallbackName = path.basename(canonicalFile);
  }

  return {
    destDir: path.join(home, '.agent-guard', 'backups'),
    stem: sanitizeBackupName(fallbackName),
  };
}

/**
 * Create a safe backup copy of an existing file OUTSIDE the git working tree
 * (in `options.backupDir`, `<gitDir>/agent-guard-backups/`, or
 * `<homeDir>/.agent-guard/backups/`) with restrictive permissions (0o700 dir,
 * 0o600 file), without ever overwriting an existing backup file.
 *
 * Returns the created backup path, or `undefined` if `filePath` does not exist.
 */
export function createBackup(
  filePath: string,
  options?: CreateBackupOptions,
): string | undefined {
  if (!fs.existsSync(filePath)) {
    return undefined;
  }

  const resolvedFile = path.resolve(filePath);
  const { destDir, stem } = resolveBackupDestination(resolvedFile, options);

  fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(destDir, 0o700);
  } catch {
    // Ignore chmod EPERM on Windows or restricted filesystems.
  }

  const payload = fs.readFileSync(resolvedFile);
  const epochMs = Date.now();
  const candidates: string[] = [path.join(destDir, `${stem}.${epochMs}.bak`)];

  for (let i = 1; i <= 100; i += 1) {
    candidates.push(path.join(destDir, `${stem}.${epochMs}.${i}.bak`));
  }

  for (const candidate of candidates) {
    try {
      fs.writeFileSync(candidate, payload, { flag: 'wx', mode: 0o600 });
      try {
        fs.chmodSync(candidate, 0o600);
      } catch {
        // Ignore chmod EPERM on Windows or restricted filesystems.
      }
      return candidate;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EEXIST') {
        continue;
      }
      throw err;
    }
  }

  const fallback = path.join(
    destDir,
    `${stem}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.bak`,
  );
  fs.writeFileSync(fallback, payload, { flag: 'wx', mode: 0o600 });
  try {
    fs.chmodSync(fallback, 0o600);
  } catch {
    // Ignore chmod EPERM on Windows or restricted filesystems.
  }
  return fallback;
}

/**
 * Atomically write clean UTF-8 (no BOM) text to `filePath`, optionally
 * normalizing line endings to `eol` and preserving existing file permissions.
 */
export function writeTextFileAtomic(
  filePath: string,
  content: string,
  eol?: LineEnding,
): void {
  const clean = stripUtf8Bom(content);
  const payload = eol ? normalizeEol(clean, eol) : clean;

  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });

  let existingMode: number | undefined;
  try {
    existingMode = fs.statSync(filePath).mode & 0o777;
  } catch {
    existingMode = undefined;
  }

  const tmpName = `.${path.basename(filePath)}.ag-tmp-${process.pid}-${Date.now()}-${Math.random()
    .toString(36)
    .slice(2, 8)}`;
  const tmpPath = path.join(dir, tmpName);

  try {
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8' });
    if (existingMode !== undefined) {
      try {
        fs.chmodSync(tmpPath, existingMode);
      } catch {
        // Ignore chmod errors on Windows or restricted filesystems.
      }
    }
    try {
      fs.renameSync(tmpPath, filePath);
      return;
    } catch (renameErr) {
      const code = (renameErr as NodeJS.ErrnoException).code;
      if (code === 'EPERM' || code === 'EACCES' || code === 'EBUSY' || code === 'EXDEV') {
        fs.writeFileSync(filePath, payload, { encoding: 'utf8' });
        return;
      }
      throw renameErr;
    }
  } finally {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Best-effort cleanup of temp file.
    }
  }
}

/**
 * Format an absolute path for display: repo-relative POSIX path for local files,
 * or `~/...` POSIX path for global files under the user's home directory.
 */
export function formatDisplayPath(
  rootPath: string,
  absolutePath: string,
  isGlobal = false,
  homeDir?: string,
): string {
  if (isGlobal) {
    const home = canonicalizePath(homeDir ?? os.homedir());
    const resolved = canonicalizePath(absolutePath);
    const rel = path.relative(home, resolved);
    if (rel && isRelativeInside(rel)) {
      return `~/${rel.split(path.sep).join('/')}`;
    }
    return resolved.split(path.sep).join('/');
  }
  return toPosixRelative(canonicalizePath(rootPath), canonicalizePath(absolutePath));
}

/**
 * Detect whether a JSONC string contains `//` line comments or `/* ... *\/`
 * block comments outside of double-quoted string literals.
 */
export function hasJsonComments(input: string): boolean {
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      continue;
    }

    if (ch === '/' && i + 1 < input.length) {
      const next = input[i + 1];
      if (next === '/' || next === '*') {
        return true;
      }
    }
  }

  return false;
}

/**
 * Check if a value is a non-null, non-array plain object record.
 */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Sanitize an arbitrary string into a valid POSIX shell environment variable name.
 */
export function sanitizeEnvVarName(candidate: string | undefined, fallback = 'API_TOKEN'): string {
  if (!candidate) {
    return fallback;
  }
  const normalized = candidate
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '');

  if (!normalized) {
    return fallback;
  }
  if (/^[0-9]/.test(normalized)) {
    return `ENV_${normalized}`;
  }
  return normalized;
}
