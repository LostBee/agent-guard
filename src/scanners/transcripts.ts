import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import type { DetectContext, Finding, RawDetection, ScanWarning } from '../types.js';
import {
  computeFindingId,
  detectSecretsInCommand,
  detectSecretsInText,
} from '../detectors/index.js';
import {
  BINARY_CHECK_BYTES,
  classifyFsErrorCode,
  countNewlinesBeforeOffset,
  createOccurrenceCounter,
  formatHomeDisplayPath,
  isBinaryBuffer,
} from './fs-utils.js';

export interface TranscriptTarget {
  absolutePath: string;
  displayPath: string;
  mtimeMs: number;
  sizeBytes: number;
}

export interface TranscriptScanOutput {
  findings: Finding[];
  warnings: ScanWarning[];
  filesScanned: number;
  filesSkipped: number;
}

const MAX_WALK_DEPTH = 5;
const MAX_JSON_DEPTH = 32;
const MAX_BASE64_BLOB_LENGTH = 4096;
const MAX_FALLBACK_LINE_LENGTH = 65_536;
const MAX_SNIPPET_LENGTH = 140;

const TRANSCRIPT_REMEDIATION =
  'Rotate this credential and delete the session transcript file (or lower `cleanupPeriodDays` in `~/.claude/settings.json` to shorten retention; see anthropics/claude-code#95680).';

const SHELL_TOOL_NAMES: ReadonlySet<string> = new Set([
  'bash',
  'shell',
  'powershell',
  'exec',
  'cmd',
]);

const SKIPPED_METADATA_KEYS: ReadonlySet<string> = new Set([
  'uuid',
  'parentUuid',
  'sessionId',
  'timestamp',
  'version',
  'requestId',
  'tool_use_id',
  'stop_reason',
  'stop_sequence',
  'type',
  'role',
  'model',
]);

const EXPLICIT_ENV_ASSIGN_RE = /^\s*(?:export\s+|set\s+-[a-z]*x\s+)?[A-Z][A-Z0-9_]{2,}=/;
const BASE64_BLOB_RE = /^[A-Za-z0-9+/=_-]+$/;
const DATA_IMAGE_RE = /data:image\//i;
const INLINE_DATA_IMAGE_RE = /data:image\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=_-]+/gi;

interface ExtractedSegment {
  kind: 'command' | 'text';
  text: string;
  jsonPath?: string;
}

function normalizePathKey(p: string): string {
  return process.platform === 'win32' ? p.toLowerCase() : p;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isBinaryOrImageObject(obj: Record<string, unknown>): boolean {
  const typeVal = obj['type'];
  if (typeVal === 'image' || typeVal === 'base64') {
    return true;
  }
  for (const key of ['media_type', 'mediaType', 'mimeType'] as const) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().toLowerCase().startsWith('image/')) {
      return true;
    }
  }
  return false;
}

function isSkippedBase64String(str: string): boolean {
  const trimmedStart = str.trimStart();
  if (trimmedStart.length === 0) {
    return true;
  }
  if (trimmedStart.slice(0, 11).toLowerCase() === 'data:image/') {
    return true;
  }
  if (str.length > MAX_BASE64_BLOB_LENGTH && !/\s/.test(str) && BASE64_BLOB_RE.test(str)) {
    return true;
  }
  return false;
}

function filterBase64Lines(text: string): string | null {
  if (isSkippedBase64String(text)) {
    return null;
  }
  const hasInlineDataImage = DATA_IMAGE_RE.test(text);
  if (text.length <= MAX_BASE64_BLOB_LENGTH && !hasInlineDataImage) {
    return text;
  }

  const lines = text.split(/\r?\n/);
  let changed = false;
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i]!;
    if (line.length === 0) continue;
    if (isSkippedBase64String(line)) {
      lines[i] = '';
      changed = true;
      continue;
    }
    if (hasInlineDataImage && DATA_IMAGE_RE.test(line)) {
      line = line.replace(INLINE_DATA_IMAGE_RE, '[image-redacted]');
      lines[i] = line;
      changed = true;
    }
  }

  if (!changed) {
    return text;
  }
  const joined = lines.join('\n');
  return joined.trim().length > 0 ? joined : null;
}

function joinJsonPath(base: string | undefined, segment: string): string {
  return base ? `${base}.${segment}` : segment;
}

function extractSegmentsFromJson(
  value: unknown,
  segments: ExtractedSegment[],
  jsonPath?: string,
  depth = 0,
): void {
  if (depth > MAX_JSON_DEPTH || value === null || value === undefined) {
    return;
  }

  if (typeof value === 'string') {
    if (value.length < 8 || isSkippedBase64String(value)) {
      return;
    }
    segments.push(jsonPath !== undefined ? { kind: 'text', text: value, jsonPath } : { kind: 'text', text: value });
    return;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      const itemPath = jsonPath ? `${jsonPath}[${i}]` : `[${i}]`;
      extractSegmentsFromJson(value[i], segments, itemPath, depth + 1);
    }
    return;
  }

  if (!isPlainObject(value)) {
    return;
  }

  if (isBinaryOrImageObject(value)) {
    return;
  }

  // Handle Claude Code tool_use blocks specially
  if (value['type'] === 'tool_use' && typeof value['name'] === 'string') {
    const toolName = value['name'];
    const isShellTool = SHELL_TOOL_NAMES.has(toolName.toLowerCase());
    const input = value['input'];
    const toolBasePath = `tool_use.${toolName}`;

    if (isPlainObject(input)) {
      for (const [key, fieldVal] of Object.entries(input)) {
        if (isShellTool && key === 'command' && typeof fieldVal === 'string') {
          if (fieldVal.length >= 8 && !isSkippedBase64String(fieldVal)) {
            segments.push({
              kind: 'command',
              text: fieldVal,
              jsonPath: `tool_use.${toolName}.command`,
            });
          }
          continue;
        }
        extractSegmentsFromJson(fieldVal, segments, `${toolBasePath}.${key}`, depth + 1);
      }
    } else if (input !== undefined) {
      extractSegmentsFromJson(input, segments, `${toolBasePath}.input`, depth + 1);
    }
    return;
  }

  // Handle tool_result blocks with concise jsonPath
  if (value['type'] === 'tool_result') {
    for (const [key, fieldVal] of Object.entries(value)) {
      if (SKIPPED_METADATA_KEYS.has(key) || key === 'id') continue;
      extractSegmentsFromJson(fieldVal, segments, `tool_result.${key}`, depth + 1);
    }
    return;
  }

  const isThinkingBlock = value['type'] === 'thinking';

  for (const [key, fieldVal] of Object.entries(value)) {
    if (SKIPPED_METADATA_KEYS.has(key)) continue;
    if (isThinkingBlock && key === 'signature') continue;
    extractSegmentsFromJson(fieldVal, segments, joinJsonPath(jsonPath, key), depth + 1);
  }
}

function sanitizeSnippet(snippet: string, rawMatch: string, maskedMatch: string): string {
  let safe = snippet;
  if (rawMatch.length >= 8 && safe.includes(rawMatch)) {
    safe = safe.split(rawMatch).join(maskedMatch);
  }
  if (safe.length > MAX_SNIPPET_LENGTH) {
    safe = `${safe.slice(0, MAX_SNIPPET_LENGTH - 3)}...`;
  }
  return safe;
}

export function discoverTranscriptTargets(
  homeDir?: string,
  env?: Record<string, string | undefined>,
  options?: { maxFiles?: number },
): { targets: TranscriptTarget[]; warnings: ScanWarning[]; skippedFiles: number } {
  const resolvedHome = path.resolve(homeDir ?? os.homedir());
  // Keep tests deterministic when homeDir is overridden without env
  const resolvedEnv = env ?? (homeDir ? {} : process.env);
  const maxFiles =
    options?.maxFiles !== undefined
      ? Math.max(0, Math.floor(options.maxFiles))
      : undefined;

  const warnings: ScanWarning[] = [];
  const candidateRoots: string[] = [path.join(resolvedHome, '.claude', 'projects')];

  const claudeConfigDir = resolvedEnv['CLAUDE_CONFIG_DIR'];
  if (claudeConfigDir && claudeConfigDir.trim().length > 0) {
    candidateRoots.push(path.join(path.resolve(claudeConfigDir.trim()), 'projects'));
  }

  const visitedDirs = new Set<string>();
  const seenFiles = new Set<string>();
  const existingRoots: string[] = [];
  const allTargets: TranscriptTarget[] = [];

  function walkDir(dirPath: string, depth: number): void {
    let realDir: string;
    try {
      realDir = fs.realpathSync(dirPath);
    } catch (err) {
      const code = classifyFsErrorCode(err);
      if (code === 'PERMISSION_DENIED') {
        warnings.push({
          code,
          file: formatHomeDisplayPath(resolvedHome, dirPath),
          message: `Unable to resolve directory: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      return;
    }

    const dirKey = normalizePathKey(realDir);
    if (visitedDirs.has(dirKey)) {
      return;
    }
    visitedDirs.add(dirKey);

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch (err) {
      const code = classifyFsErrorCode(err);
      if (code === 'PERMISSION_DENIED') {
        warnings.push({
          code,
          file: formatHomeDisplayPath(resolvedHome, dirPath),
          message: `Unable to read directory: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      return;
    }

    for (const entry of entries) {
      const absPath = path.join(dirPath, entry.name);
      let isDir = entry.isDirectory();
      let isFile = entry.isFile();
      let stat: fs.Stats | undefined;

      if (entry.isSymbolicLink()) {
        try {
          stat = fs.statSync(absPath);
          isDir = stat.isDirectory();
          isFile = stat.isFile();
        } catch (err) {
          const code = classifyFsErrorCode(err);
          if (code === 'PERMISSION_DENIED') {
            warnings.push({
              code,
              file: formatHomeDisplayPath(resolvedHome, absPath),
              message: `Unable to access symlink target: ${err instanceof Error ? err.message : String(err)}`,
            });
          }
          continue;
        }
      }

      if (isDir) {
        if (depth < MAX_WALK_DEPTH) {
          walkDir(absPath, depth + 1);
        }
        continue;
      }

      if (isFile && entry.name.toLowerCase().endsWith('.jsonl')) {
        if (stat === undefined) {
          try {
            stat = fs.statSync(absPath);
          } catch (err) {
            const code = classifyFsErrorCode(err);
            if (code === 'PERMISSION_DENIED') {
              warnings.push({
                code,
                file: formatHomeDisplayPath(resolvedHome, absPath),
                message: `Unable to stat transcript file: ${err instanceof Error ? err.message : String(err)}`,
              });
            }
            continue;
          }
        }

        if (!stat.isFile()) {
          continue;
        }

        let fileIdentity = path.resolve(absPath);
        try {
          fileIdentity = fs.realpathSync(absPath);
        } catch {
          // Fall back to resolved path if realpath fails
        }
        const fileKey = normalizePathKey(fileIdentity);
        if (seenFiles.has(fileKey)) {
          continue;
        }
        seenFiles.add(fileKey);

        const resolvedAbs = path.resolve(absPath);
        allTargets.push({
          absolutePath: resolvedAbs,
          displayPath: formatHomeDisplayPath(resolvedHome, resolvedAbs),
          mtimeMs: stat.mtimeMs,
          sizeBytes: stat.size,
        });
      }
    }
  }

  for (const rootDir of candidateRoots) {
    let rootStat: fs.Stats;
    try {
      rootStat = fs.statSync(rootDir);
    } catch (err) {
      const code = classifyFsErrorCode(err);
      if (code === 'PERMISSION_DENIED') {
        warnings.push({
          code,
          file: formatHomeDisplayPath(resolvedHome, rootDir),
          message: `Unable to access transcript directory: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      // Silent skip if .claude/projects does not exist
      continue;
    }

    if (!rootStat.isDirectory()) {
      continue;
    }

    existingRoots.push(rootDir);
    walkDir(rootDir, 0);
  }

  // Most recent sessions first, deterministic path tie-break
  allTargets.sort((a, b) => {
    if (b.mtimeMs !== a.mtimeMs) {
      return b.mtimeMs - a.mtimeMs;
    }
    const displayDiff = a.displayPath.localeCompare(b.displayPath);
    if (displayDiff !== 0) {
      return displayDiff;
    }
    return a.absolutePath.localeCompare(b.absolutePath);
  });

  if (maxFiles !== undefined && allTargets.length > maxFiles) {
    const skippedFiles = allTargets.length - maxFiles;
    const warningRoot = existingRoots[0] ?? path.join(resolvedHome, '.claude', 'projects');
    warnings.push({
      code: 'FILE_LIMIT_REACHED',
      file: formatHomeDisplayPath(resolvedHome, warningRoot),
      message: `Found ${allTargets.length} Claude Code transcript files; scanning the ${maxFiles} most recent and skipping ${skippedFiles} older transcript file${skippedFiles === 1 ? '' : 's'} (pass \`--max-transcripts all\` to include older files).`,
    });
    return { targets: allTargets.slice(0, maxFiles), warnings, skippedFiles };
  }

  return { targets: allTargets, warnings, skippedFiles: 0 };
}

function recordDetection(
  d: RawDetection,
  target: TranscriptTarget,
  jsonlLineNum: number,
  jsonPath: string | undefined,
  seenSecrets: Set<string>,
  nextOcc: (key: string) => number,
  findings: Finding[],
): void {
  const rawHash = createHash('sha256').update(d.rawMatch).digest('hex');
  const dedupKey = `${d.ruleId}\0${rawHash}`;
  if (seenSecrets.has(dedupKey)) {
    return;
  }
  seenSecrets.add(dedupKey);

  const anchor = jsonPath ? `${jsonPath}:${d.maskedMatch}` : d.maskedMatch;
  const occ = nextOcc(`${d.ruleId}\0${anchor}`);
  const id = computeFindingId(d.ruleId, target.displayPath, anchor, occ);
  const maskedSnippet = sanitizeSnippet(d.maskedSnippet, d.rawMatch, d.maskedMatch);

  const finding: Finding = {
    id,
    ruleId: d.ruleId,
    ruleName: d.ruleName,
    provider: d.provider,
    category: d.category,
    severity: d.severity,
    confidence: d.confidence,
    file: target.displayPath,
    absolutePath: target.absolutePath,
    sourceKind: 'claude-transcript',
    line: jsonlLineNum,
    column: d.column,
    endColumn: d.endColumn,
    maskedMatch: d.maskedMatch,
    maskedSnippet,
    message: d.message,
    remediation: TRANSCRIPT_REMEDIATION,
    autoFixable: false,
  };

  if (d.suggestedEnvVar !== undefined) {
    finding.suggestedEnvVar = d.suggestedEnvVar;
  }
  if (jsonPath !== undefined) {
    finding.jsonPath = jsonPath;
  }

  findings.push(finding);
}

function scanTranscriptLine(
  line: string,
  jsonlLineNum: number,
  target: TranscriptTarget,
  detectContext: DetectContext,
  seenSecrets: Set<string>,
  nextOcc: (key: string) => number,
  findings: Finding[],
): void {
  if (line.trim().length === 0) {
    return;
  }

  let parsed: unknown;
  let parsedOk = false;
  try {
    parsed = JSON.parse(line);
    parsedOk = true;
  } catch {
    parsedOk = false;
  }

  if (parsedOk && parsed !== null && typeof parsed === 'object') {
    const segments: ExtractedSegment[] = [];
    extractSegmentsFromJson(parsed, segments);

    for (const seg of segments) {
      if (seg.kind === 'command') {
        const filteredCmd = filterBase64Lines(seg.text);
        if (filteredCmd === null) continue;
        const detections = detectSecretsInCommand(filteredCmd, detectContext, jsonlLineNum);
        for (const d of detections) {
          recordDetection(d, target, jsonlLineNum, seg.jsonPath, seenSecrets, nextOcc, findings);
        }
        continue;
      }

      const filteredText = filterBase64Lines(seg.text);
      if (filteredText === null) continue;
      const normalizedText = filteredText.startsWith('\uFEFF')
        ? filteredText.slice(1)
        : filteredText;
      const detections = detectSecretsInText(normalizedText, detectContext);
      if (detections.length === 0) continue;

      let subLines: string[] | undefined;
      for (const d of detections) {
        if (d.ruleId === 'AG-SEC-021') {
          if (subLines === undefined) {
            subLines = normalizedText.split(/\r?\n/);
          }
          const subLine = subLines[d.line - 1] ?? '';
          if (!EXPLICIT_ENV_ASSIGN_RE.test(subLine)) {
            continue;
          }
        }
        recordDetection(d, target, jsonlLineNum, seg.jsonPath, seenSecrets, nextOcc, findings);
      }
    }
    return;
  }

  // Fallback for corrupt / partial JSONL line
  if (!parsedOk && line.length <= MAX_FALLBACK_LINE_LENGTH && !isSkippedBase64String(line)) {
    const detections = detectSecretsInText(line, detectContext);
    for (const d of detections) {
      if (d.ruleId === 'AG-SEC-021') {
        continue;
      }
      recordDetection(d, target, jsonlLineNum, undefined, seenSecrets, nextOcc, findings);
    }
  }
}

interface BinaryPrecheckResult {
  ok: boolean;
  sizeBytes: number;
  isTailOnly: boolean;
  startOffset: number;
  startNewlines: number;
  prevByteIsNewline: boolean;
  warning?: ScanWarning;
}

function precheckTranscriptFile(
  target: TranscriptTarget,
  maxBytesPerFile?: number,
): BinaryPrecheckResult {
  let fd: number | undefined;
  try {
    fd = fs.openSync(target.absolutePath, 'r');
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        sizeBytes: 0,
        isTailOnly: false,
        startOffset: 0,
        startNewlines: 0,
        prevByteIsNewline: false,
        warning: {
          code: 'READ_ERROR',
          file: target.displayPath,
          message: 'Target path is not a regular file.',
        },
      };
    }

    const headLen = Math.min(BINARY_CHECK_BYTES, st.size);
    if (headLen > 0) {
      const headBuf = Buffer.alloc(headLen);
      const bytesRead = fs.readSync(fd, headBuf, 0, headLen, 0);
      if (isBinaryBuffer(headBuf.subarray(0, bytesRead))) {
        return {
          ok: false,
          sizeBytes: st.size,
          isTailOnly: false,
          startOffset: 0,
          startNewlines: 0,
          prevByteIsNewline: false,
          warning: {
            code: 'BINARY_SKIPPED',
            file: target.displayPath,
            message: 'Skipped binary transcript file (NUL byte detected).',
          },
        };
      }
    }

    const isTailOnly = maxBytesPerFile !== undefined && st.size > maxBytesPerFile;
    const startOffset = isTailOnly ? st.size - maxBytesPerFile : 0;
    let startNewlines = 0;
    let prevByteIsNewline = false;
    if (isTailOnly && startOffset > 0) {
      const counted = countNewlinesBeforeOffset(fd, startOffset);
      startNewlines = counted.newlines;
      prevByteIsNewline = counted.prevByteIsNewline;
    }

    return {
      ok: true,
      sizeBytes: st.size,
      isTailOnly,
      startOffset,
      startNewlines,
      prevByteIsNewline,
    };
  } catch (err) {
    return {
      ok: false,
      sizeBytes: 0,
      isTailOnly: false,
      startOffset: 0,
      startNewlines: 0,
      prevByteIsNewline: false,
      warning: {
        code: classifyFsErrorCode(err),
        file: target.displayPath,
        message: `Unable to read transcript file: ${err instanceof Error ? err.message : String(err)}`,
      },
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

export async function scanClaudeTranscripts(options?: {
  homeDir?: string;
  env?: Record<string, string | undefined>;
  maxFiles?: number;
  maxBytesPerFile?: number;
}): Promise<TranscriptScanOutput> {
  const maxBytesPerFile =
    options?.maxBytesPerFile !== undefined
      ? Math.max(1, Math.floor(options.maxBytesPerFile))
      : undefined;

  const discovered = discoverTranscriptTargets(options?.homeDir, options?.env, {
    maxFiles: options?.maxFiles,
  });
  const { targets, warnings } = discovered;

  const findings: Finding[] = [];
  let filesScanned = 0;
  let filesSkipped = discovered.skippedFiles;

  for (const target of targets) {
    const precheck = precheckTranscriptFile(target, maxBytesPerFile);
    if (!precheck.ok) {
      if (precheck.warning) {
        warnings.push(precheck.warning);
      }
      filesSkipped += 1;
      continue;
    }

    const { sizeBytes, isTailOnly, startOffset, startNewlines, prevByteIsNewline } = precheck;

    if (isTailOnly && maxBytesPerFile !== undefined) {
      warnings.push({
        code: 'FILE_TOO_LARGE',
        file: target.displayPath,
        message: `Transcript file (${sizeBytes} bytes) exceeded ${maxBytesPerFile} bytes; scanned last ${maxBytesPerFile} bytes (tail) only.`,
      });
    }

    const detectContext: DetectContext = {
      filePath: target.displayPath,
      sourceKind: 'claude-transcript',
    };
    const seenSecrets = new Set<string>();
    const nextOcc = createOccurrenceCounter();

    const stream = fs.createReadStream(
      target.absolutePath,
      startOffset > 0 ? { start: startOffset, encoding: 'utf8' } : { encoding: 'utf8' },
    );
    const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

    let streamOk = true;
    try {
      let rawLineIndex = isTailOnly ? startNewlines : 0;
      let isFirstStreamedLine = true;
      for await (const rawLine of rl) {
        rawLineIndex += 1;
        const wasFirst = isFirstStreamedLine;
        isFirstStreamedLine = false;
        // Drop potentially partial first line when seeking mid-line
        if (isTailOnly && !prevByteIsNewline && wasFirst) {
          continue;
        }
        const line =
          !isTailOnly && rawLineIndex === 1 && rawLine.charCodeAt(0) === 0xfeff
            ? rawLine.slice(1)
            : rawLine;
        scanTranscriptLine(
          line,
          rawLineIndex,
          target,
          detectContext,
          seenSecrets,
          nextOcc,
          findings,
        );
      }
    } catch (err) {
      streamOk = false;
      warnings.push({
        code: classifyFsErrorCode(err),
        file: target.displayPath,
        message: `Unable to stream transcript file: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      rl.close();
      stream.destroy();
    }

    if (streamOk) {
      filesScanned += 1;
    } else {
      filesSkipped += 1;
    }
  }

  return {
    findings,
    warnings,
    filesScanned,
    filesSkipped,
  };
}
