import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { toPosixRelative } from '../scanners/index.js';

export type LineEnding = '\r\n' | '\n';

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
 * Create a safe backup copy of an existing file without ever overwriting an
 * existing `.bak` file. Uses `<file>.bak`, or `<file>.bak.<epochMs>` (with a
 * numeric suffix if needed) when `.bak` already exists.
 *
 * Returns the created backup path, or `undefined` if `filePath` does not exist.
 */
export function createBackup(filePath: string): string | undefined {
  if (!fs.existsSync(filePath)) {
    return undefined;
  }

  const baseBackup = `${filePath}.bak`;
  const candidates: string[] = [baseBackup];
  const now = Date.now();
  candidates.push(`${baseBackup}.${now}`);

  for (let i = 1; i <= 100; i += 1) {
    candidates.push(`${baseBackup}.${now}.${i}`);
  }

  for (const candidate of candidates) {
    try {
      fs.copyFileSync(filePath, candidate, fs.constants.COPYFILE_EXCL);
      return candidate;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EEXIST') {
        continue;
      }
      throw err;
    }
  }

  const fallback = `${baseBackup}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}`;
  fs.copyFileSync(filePath, fallback, fs.constants.COPYFILE_EXCL);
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
    const home = path.resolve(homeDir ?? os.homedir());
    const resolved = path.resolve(absolutePath);
    const rel = path.relative(home, resolved);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      return `~/${rel.split(path.sep).join('/')}`;
    }
    return resolved.split(path.sep).join('/');
  }
  return toPosixRelative(rootPath, absolutePath);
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
