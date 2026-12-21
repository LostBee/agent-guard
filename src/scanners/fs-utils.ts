import fs from 'node:fs';
import path from 'node:path';
import type { SafeReadResult, ScanWarning, WarningCode } from '../types.js';

export const DEFAULT_MAX_FILE_SIZE_BYTES = 1_048_576; // 1 MiB
export const BINARY_CHECK_BYTES = 8192;
const NEWLINE_COUNT_CHUNK_BYTES = 65_536; // 64 KiB

export interface SafeReadTailResult extends SafeReadResult {
  truncated?: boolean;
  startLine?: number;
}

export function countNewlinesBeforeOffset(
  fd: number,
  offset: number,
): { newlines: number; prevByteIsNewline: boolean } {
  if (offset <= 0) {
    return { newlines: 0, prevByteIsNewline: false };
  }

  const chunkBuf = Buffer.allocUnsafe(Math.min(NEWLINE_COUNT_CHUNK_BYTES, offset));
  let pos = 0;
  let newlines = 0;
  let lastByte = -1;

  while (pos < offset) {
    const toRead = Math.min(chunkBuf.length, offset - pos);
    const bytesRead = fs.readSync(fd, chunkBuf, 0, toRead, pos);
    if (bytesRead <= 0) {
      break;
    }

    const view = bytesRead === chunkBuf.length ? chunkBuf : chunkBuf.subarray(0, bytesRead);
    let idx = 0;
    while (idx < bytesRead) {
      const found = view.indexOf(0x0a, idx);
      if (found === -1) {
        break;
      }
      newlines += 1;
      idx = found + 1;
    }

    lastByte = view[bytesRead - 1]!;
    pos += bytesRead;
  }

  return {
    newlines,
    prevByteIsNewline: lastByte === 0x0a,
  };
}

export function createOccurrenceCounter(): (key: string) => number {
  const counts = new Map<string, number>();
  return (key: string): number => {
    const idx = counts.get(key) ?? 0;
    counts.set(key, idx + 1);
    return idx;
  };
}

export function isBinaryBuffer(buf: Buffer): boolean {
  const checkLen = Math.min(buf.length, BINARY_CHECK_BYTES);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0x00) {
      return true;
    }
  }
  return false;
}

export function detectEol(text: string): '\r\n' | '\n' {
  return text.includes('\r\n') ? '\r\n' : '\n';
}

export function stripBom(text: string): { content: string; hadBom: boolean } {
  if (text.length > 0 && text.charCodeAt(0) === 0xfeff) {
    return { content: text.slice(1), hadBom: true };
  }
  return { content: text, hadBom: false };
}

export function toPosixPath(filePath: string): string {
  return filePath.replace(/\\/g, '/');
}

function normalizeWin32DriveLetter(p: string): string {
  if (process.platform === 'win32' && /^[a-z]:/.test(p)) {
    return p[0]!.toUpperCase() + p.slice(1);
  }
  return p;
}

export function canonicalizePath(p: string): string {
  const resolved = path.resolve(p);
  try {
    return normalizeWin32DriveLetter(fs.realpathSync.native(resolved));
  } catch {
    const trailingSegments: string[] = [];
    let current = resolved;
    while (true) {
      const parent = path.dirname(current);
      if (parent === current) {
        return normalizeWin32DriveLetter(resolved);
      }
      trailingSegments.unshift(path.basename(current));
      current = parent;
      try {
        const canonicalAncestor = fs.realpathSync.native(current);
        return normalizeWin32DriveLetter(path.join(canonicalAncestor, ...trailingSegments));
      } catch {
        // Continue walking up to the nearest existing ancestor
      }
    }
  }
}

export function toPosixRelative(rootPath: string, absolutePath: string): string {
  const canonicalRoot = canonicalizePath(rootPath);
  const canonicalTarget = canonicalizePath(absolutePath);
  const rel = path.relative(canonicalRoot, canonicalTarget);
  let posix = toPosixPath(rel);
  if (posix.startsWith('./')) {
    posix = posix.slice(2);
  }
  return posix.length > 0 ? posix : '.';
}

export function formatHomeDisplayPath(homeDir: string, absolutePath: string): string {
  const resolvedHome = canonicalizePath(homeDir);
  const resolvedTarget = canonicalizePath(absolutePath);
  const rel = path.relative(resolvedHome, resolvedTarget);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return `~/${toPosixPath(rel)}`;
  }
  return toPosixPath(resolvedTarget);
}

export function classifyFsErrorCode(err: unknown): WarningCode {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  if (code === 'EACCES' || code === 'EPERM' || code === 'EBUSY') {
    return 'PERMISSION_DENIED';
  }
  if (code === 'ENOENT' || code === 'ENOTDIR') {
    return 'PATH_NOT_FOUND';
  }
  return 'READ_ERROR';
}

function makeWarning(code: WarningCode, filePath: string, message: string): ScanWarning {
  return { code, file: toPosixPath(filePath), message };
}

export function safeReadTextFile(
  filePath: string,
  maxBytes: number = DEFAULT_MAX_FILE_SIZE_BYTES,
): SafeReadResult {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    const code = classifyFsErrorCode(err);
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      warning: makeWarning(code, filePath, `Unable to stat file: ${msg}`),
    };
  }

  if (!stat.isFile()) {
    return {
      ok: false,
      warning: makeWarning('READ_ERROR', filePath, 'Target path is not a regular file.'),
    };
  }

  if (stat.size > maxBytes) {
    return {
      ok: false,
      warning: makeWarning(
        'FILE_TOO_LARGE',
        filePath,
        `File size (${stat.size} bytes) exceeds limit of ${maxBytes} bytes.`,
      ),
    };
  }

  let buf: Buffer;
  try {
    buf = fs.readFileSync(filePath);
  } catch (err) {
    const code = classifyFsErrorCode(err);
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      warning: makeWarning(code, filePath, `Unable to read file: ${msg}`),
    };
  }

  if (isBinaryBuffer(buf)) {
    return {
      ok: false,
      warning: makeWarning('BINARY_SKIPPED', filePath, 'Skipped binary file (NUL byte detected).'),
    };
  }

  const rawText = buf.toString('utf8');
  const { content, hadBom } = stripBom(rawText);
  const eol = detectEol(content);

  return {
    ok: true,
    content,
    eol,
    hadBom,
  };
}

export function safeReadTailTextFile(
  filePath: string,
  maxBytes: number = DEFAULT_MAX_FILE_SIZE_BYTES,
): SafeReadTailResult {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    const code = classifyFsErrorCode(err);
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      warning: makeWarning(code, filePath, `Unable to stat file: ${msg}`),
    };
  }

  if (!stat.isFile()) {
    return {
      ok: false,
      warning: makeWarning('READ_ERROR', filePath, 'Target path is not a regular file.'),
    };
  }

  if (stat.size <= maxBytes) {
    const res = safeReadTextFile(filePath, maxBytes);
    return { ...res, truncated: false, startLine: 1 };
  }

  let fd: number | undefined;
  try {
    fd = fs.openSync(filePath, 'r');

    // Check head for binary NUL bytes
    const headLen = Math.min(BINARY_CHECK_BYTES, stat.size);
    const headBuf = Buffer.alloc(headLen);
    fs.readSync(fd, headBuf, 0, headLen, 0);
    if (isBinaryBuffer(headBuf)) {
      return {
        ok: false,
        warning: makeWarning('BINARY_SKIPPED', filePath, 'Skipped binary file (NUL byte detected).'),
      };
    }

    // Read tail chunk
    const offset = Math.max(0, stat.size - maxBytes);
    const tailLen = stat.size - offset;
    const tailBuf = Buffer.alloc(tailLen);
    let totalRead = 0;
    while (totalRead < tailLen) {
      const n = fs.readSync(fd, tailBuf, totalRead, tailLen - totalRead, offset + totalRead);
      if (n <= 0) break;
      totalRead += n;
    }

    const slice = tailBuf.subarray(0, totalRead);
    if (isBinaryBuffer(slice)) {
      return {
        ok: false,
        warning: makeWarning('BINARY_SKIPPED', filePath, 'Skipped binary file (NUL byte detected).'),
      };
    }

    let rawText = slice.toString('utf8');
    let startLine = 1;
    // Compute accurate 1-based starting line number when seeking mid-file
    if (offset > 0) {
      const { newlines, prevByteIsNewline } = countNewlinesBeforeOffset(fd, offset);
      if (prevByteIsNewline) {
        startLine = newlines + 1;
      } else {
        const firstNewline = rawText.indexOf('\n');
        if (firstNewline !== -1) {
          rawText = rawText.slice(firstNewline + 1);
          startLine = newlines + 2;
        } else {
          startLine = newlines + 1;
        }
      }
    }

    const { content, hadBom } = stripBom(rawText);
    const eol = detectEol(content);

    return {
      ok: true,
      content,
      eol,
      hadBom,
      truncated: true,
      startLine,
      warning: makeWarning(
        'FILE_TOO_LARGE',
        filePath,
        `History file (${stat.size} bytes) exceeded ${maxBytes} bytes; scanned last ${maxBytes} bytes (tail) only.`,
      ),
    };
  } catch (err) {
    const code = classifyFsErrorCode(err);
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      warning: makeWarning(code, filePath, `Unable to read file tail: ${msg}`),
    };
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}
