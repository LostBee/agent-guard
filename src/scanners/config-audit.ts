import fs from 'node:fs';
import path from 'node:path';
import type {
  DetectContext,
  Finding,
  RawDetection,
  ScanTarget,
  ScanWarning,
  Severity,
  SourceKind,
} from '../types.js';
import {
  computeFindingId,
  detectSecretsInCommand,
  detectSecretsInLine,
  detectSecretsInText,
  isLikelyFalsePositive,
  maskLineSnippet,
  maskSecret,
} from '../detectors/index.js';
import { createOccurrenceCounter, safeReadTextFile } from './fs-utils.js';
import { parseJsonc } from './jsonc.js';

export interface ConfigAuditResult {
  findings: Finding[];
  warnings: ScanWarning[];
}

const ENV_VAR_REF_RE =
  /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[^>]+>)$/;

/**
 * Canonical word-boundary secret env key pattern.
 * Bounded by start/end or `_`/`-`/`.` so words like `LOG_PASSTHROUGH` or `AUTHOR` never match.
 * Use `isSecretEnvKey()` to also split camelCase boundaries before testing.
 */
export const SECRET_ENV_KEY_RE =
  /(?:^|[_.-])(?:API[_-]?KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|AUTH[_-]?TOKEN|CLIENT[_-]?SECRET|SIGNING[_-]?SECRET|ENCRYPTION[_-]?KEY|WEBHOOK[_-]?SECRET|BEARER|CREDENTIAL|CREDENTIALS|DATABASE[_-]?URL|CONNECTION[_-]?STRING)(?:$|[_.-])/i;

const PASSWORD_ENV_KEY_RE = /(?:^|[_.-])(?:PASSWORD|PASSWD|PASSPHRASE)(?:$|[_.-])/i;

function isPasswordEnvKey(key: string): boolean {
  const normalized = key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2');
  return PASSWORD_ENV_KEY_RE.test(normalized);
}

const CLI_SECRET_FLAG_RE =
  /^(?:--(?:token|api-key|apikey|password|passwd|secret|auth-token|access-token|bearer|key)|-[kptH])$/i;

const AUTH_HEADER_NAME_RE =
  /^(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|x-secret|x-token)$/i;

const AUTH_SCHEME_PREFIX_RE = /^(?:Bearer|Token|Basic|ApiKey|Digest)\s+(.+)$/i;

const URL_USERINFO_RE = /^([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]+):([^@\s/]+)@/i;

const URL_SECRET_QUERY_RE =
  /[?&](token|api[_-]?key|apikey|key|secret|access[_-]?token|auth[_-]?token|password|passwd)=([^&#\s]+)/gi;

interface ExtraSecretSpan {
  rawMatch: string;
  masked: string;
}

interface PendingFinding {
  finding: Finding;
  rawLine: string;
  fallback: string;
}

export function isSecretEnvKey(key: string): boolean {
  const normalized = key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2');
  return SECRET_ENV_KEY_RE.test(normalized);
}

export function isEnvVarReference(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (ENV_VAR_REF_RE.test(trimmed)) return true;
  if (
    trimmed.startsWith('process.env.') ||
    trimmed.startsWith('os.environ') ||
    trimmed.startsWith('import.meta.env') ||
    trimmed.startsWith('Deno.env')
  ) {
    return true;
  }
  return false;
}

/**
 * Canonical predicate shared between scanner and `fix-mcp.ts` to decide whether
 * an MCP `env` entry contains a hardcoded secret.
 */
export function isHardcodedMcpEnvSecret(
  key: string,
  val: string,
  context: DetectContext,
): boolean {
  if (typeof val !== 'string' || isEnvVarReference(val)) {
    return false;
  }
  const detections = detectSecretsInLine(`${key}=${val}`, 1, context);
  if (detections.length > 0) {
    return true;
  }
  if (
    isSecretEnvKey(key) &&
    val.trim().length >= 12 &&
    !isLikelyFalsePositive(val, {
      line: `${key}=${val}`,
      filePath: context.filePath,
      allowWordSlug: isPasswordEnvKey(key) && !context.isExampleFile,
    })
  ) {
    return true;
  }
  return false;
}

function isClaudeCodeMcpTarget(displayPath: string, sourceKind: SourceKind): boolean {
  const lower = displayPath.toLowerCase();
  const base = path.posix.basename(lower);
  if (sourceKind === 'claude-settings') return true;
  if (base === '.mcp.json' || base === '.claude.json') return true;
  if (lower === '.claude/mcp.json' || lower.endsWith('/.claude/mcp.json')) return true;
  return false;
}

function formatMcpEnvPlaceholder(
  displayPath: string,
  sourceKind: SourceKind,
  varName: string,
): string {
  return isClaudeCodeMcpTarget(displayPath, sourceKind)
    ? `\${${varName}}`
    : `\${env:${varName}}`;
}

function deriveEnvVarFromName(name: string, fallback = 'API_TOKEN'): string {
  const normalized = name
    .trim()
    .replace(/^x-/i, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  if (!normalized || normalized === 'AUTHORIZATION') {
    return fallback;
  }
  return /^[A-Z]/.test(normalized) ? normalized : `API_${normalized}`;
}

function addAllOccurrences(
  line: string,
  needle: string,
  masked: string,
  spans: Array<{ start: number; end: number; masked: string }>,
): void {
  if (!needle) return;
  let fromIndex = 0;
  while (fromIndex < line.length) {
    const idx = line.indexOf(needle, fromIndex);
    if (idx === -1) break;
    spans.push({ start: idx, end: idx + needle.length, masked });
    fromIndex = idx + needle.length;
  }
}

function mergeNonOverlappingSpans(
  rawSpans: Array<{ start: number; end: number; masked: string }>,
): Array<{ start: number; end: number; masked: string }> {
  if (rawSpans.length <= 1) return rawSpans;
  const sorted = [...rawSpans].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return (b.end - b.start) - (a.end - a.start);
  });

  const merged: Array<{ start: number; end: number; masked: string }> = [];
  for (const span of sorted) {
    const prev = merged[merged.length - 1];
    if (!prev || span.start >= prev.end) {
      merged.push(span);
    } else if (span.end > prev.end) {
      // Extend overlapping span conservatively so no trailing secret bytes leak
      prev.end = span.end;
    }
  }
  return merged;
}

/**
 * Masks ALL secrets on `rawLine` (both `extraSpans` and any other secrets detected on the
 * same line, e.g. multi-secret commands or minified JSON) so sibling secrets never leak.
 */
function buildSafeMaskedLineSnippet(
  rawLine: string,
  lineNumber: number,
  context: DetectContext,
  extraSpans: readonly ExtraSecretSpan[],
  fallbackMasked: string,
): string {
  const spans: Array<{ start: number; end: number; masked: string }> = [];

  const lineDetections = detectSecretsInLine(rawLine, lineNumber, context);
  for (const d of lineDetections) {
    const start = Math.max(0, Math.min(rawLine.length, d.column - 1));
    const end = Math.max(start, Math.min(rawLine.length, d.endColumn - 1));
    if (end > start) {
      spans.push({ start, end, masked: d.maskedMatch });
    }
    addAllOccurrences(rawLine, d.rawMatch, d.maskedMatch, spans);
  }

  for (const extra of extraSpans) {
    addAllOccurrences(rawLine, extra.rawMatch, extra.masked, spans);
    const jsonEscaped = JSON.stringify(extra.rawMatch).slice(1, -1);
    if (jsonEscaped !== extra.rawMatch) {
      addAllOccurrences(rawLine, jsonEscaped, extra.masked, spans);
    }
  }

  const nonOverlapping = mergeNonOverlappingSpans(spans);
  if (nonOverlapping.length === 0) {
    return fallbackMasked;
  }

  return maskLineSnippet(rawLine, nonOverlapping);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Finds the 1-based line number and column for a JSON string literal in raw text,
 * starting the search after an optional anchor key (e.g., `"allow"`, `"env"`, `"args"`).
 */
function findStringLocationInJson(
  lines: readonly string[],
  value: string,
  options?: { keyName?: string; afterAnchor?: string; startFromLine?: number },
): { line: number; column: number } {
  const encoded = JSON.stringify(value);
  let startIdx = Math.max(0, (options?.startFromLine ?? 1) - 1);

  if (options?.afterAnchor) {
    const anchorToken = JSON.stringify(options.afterAnchor);
    for (let i = startIdx; i < lines.length; i++) {
      if (lines[i]!.includes(anchorToken)) {
        startIdx = i;
        break;
      }
    }
  }

  // First pass: if keyName is given, prefer a line containing both `"keyName"` and the value
  if (options?.keyName) {
    const keyToken = JSON.stringify(options.keyName);
    for (let i = startIdx; i < lines.length; i++) {
      const line = lines[i]!;
      if (line.includes(keyToken)) {
        const valCol = line.indexOf(encoded);
        if (valCol !== -1) {
          return { line: i + 1, column: valCol + 1 };
        }
        return { line: i + 1, column: Math.max(1, line.indexOf(keyToken) + 1) };
      }
    }
  }

  // Second pass: exact JSON-encoded string match
  for (let i = startIdx; i < lines.length; i++) {
    const col = lines[i]!.indexOf(encoded);
    if (col !== -1) {
      return { line: i + 1, column: col + 1 };
    }
  }

  // Third pass: fallback to raw value substring (for multiline or differently escaped values)
  const probe = value.slice(0, Math.min(value.length, 48));
  if (probe.length > 0) {
    for (let i = startIdx; i < lines.length; i++) {
      const col = lines[i]!.indexOf(probe);
      if (col !== -1) {
        return { line: i + 1, column: col + 1 };
      }
    }
  }

  return { line: 1, column: 1 };
}

function detectionToGenericFinding(
  d: RawDetection,
  target: ScanTarget,
  nextOcc: (key: string) => number,
  gitTracked?: boolean,
): Finding {
  const anchor = d.maskedMatch;
  const occ = nextOcc(`${d.ruleId}\0${target.displayPath}\0${anchor}`);
  return {
    id: computeFindingId(d.ruleId, target.displayPath, anchor, occ),
    ruleId: d.ruleId,
    ruleName: d.ruleName,
    provider: d.provider,
    category: d.category,
    severity: d.severity,
    confidence: d.confidence,
    file: target.displayPath,
    absolutePath: target.absolutePath,
    sourceKind: target.sourceKind,
    line: d.line,
    column: d.column,
    endColumn: d.endColumn,
    maskedMatch: d.maskedMatch,
    maskedSnippet: d.maskedSnippet,
    message: d.message,
    remediation: d.remediation,
    autoFixable: false,
    suggestedEnvVar: d.suggestedEnvVar,
    gitTracked,
  };
}

function collectMcpServerContainers(
  rootObj: Record<string, unknown>,
): Array<{ rootPrefix: string; anchorKey: string; container: Record<string, unknown> }> {
  const containers: Array<{
    rootPrefix: string;
    anchorKey: string;
    container: Record<string, unknown>;
  }> = [];

  if (isPlainObject(rootObj['mcpServers'])) {
    containers.push({
      rootPrefix: 'mcpServers',
      anchorKey: 'mcpServers',
      container: rootObj['mcpServers'],
    });
  }
  if (isPlainObject(rootObj['servers'])) {
    containers.push({
      rootPrefix: 'servers',
      anchorKey: 'servers',
      container: rootObj['servers'],
    });
  }
  if (isPlainObject(rootObj['projects'])) {
    for (const [projPath, projConfig] of Object.entries(rootObj['projects'])) {
      if (isPlainObject(projConfig) && isPlainObject(projConfig['mcpServers'])) {
        containers.push({
          rootPrefix: `projects[${JSON.stringify(projPath)}].mcpServers`,
          anchorKey: projPath,
          container: projConfig['mcpServers'],
        });
      }
    }
  }

  return containers;
}

function buildMcpRemediation(
  target: ScanTarget,
  varName: string,
): string {
  if (target.sourceKind === 'claude-desktop-config') {
    return 'Claude Desktop does not expand environment variable references in claude_desktop_config.json; rotate this credential and manage it manually or via a secret manager.';
  }
  const placeholder = formatMcpEnvPlaceholder(target.displayPath, target.sourceKind, varName);
  return `Replace literal value with ${placeholder} (auto-fixable via \`agent-guard fix\`).`;
}

function auditMcpServerContainers(
  rootObj: Record<string, unknown>,
  lines: readonly string[],
  target: ScanTarget,
  context: DetectContext,
  coveredLines: Set<number>,
  recordLineSpan: (lineNum: number, rawMatch: string, masked: string) => void,
  pendingFindings: PendingFinding[],
  nextOcc: (key: string) => number,
  gitTracked?: boolean,
): void {
  const isClaudeDesktop = target.sourceKind === 'claude-desktop-config';
  const autoFixable = !isClaudeDesktop;
  const serverContainers = collectMcpServerContainers(rootObj);

  for (const { rootPrefix, anchorKey, container } of serverContainers) {
    // Find starting line for this container (helps disambiguate multiple projects in ~/.claude.json)
    const containerLoc = findStringLocationInJson(lines, anchorKey);
    const containerStartLine = containerLoc.line;

    for (const [serverName, serverConfig] of Object.entries(container)) {
      if (!isPlainObject(serverConfig)) continue;

      const serverLoc = findStringLocationInJson(lines, serverName, {
        startFromLine: containerStartLine,
      });
      const serverStartLine = serverLoc.line;

      // 1. Audit <rootPrefix>.<serverName>.env
      const envObj = serverConfig['env'];
      if (isPlainObject(envObj)) {
        for (const [envKey, envVal] of Object.entries(envObj)) {
          if (typeof envVal !== 'string' || isEnvVarReference(envVal)) continue;

          const loc = findStringLocationInJson(lines, envVal, {
            keyName: envKey,
            afterAnchor: serverName,
            startFromLine: serverStartLine,
          });
          const rawLine = lines[loc.line - 1] ?? `"${envKey}": "${envVal}"`;
          const jsonPath = `${rootPrefix}.${serverName}.env.${envKey}`;

          const detections = detectSecretsInLine(`${envKey}=${envVal}`, loc.line, context);
          if (detections.length > 0) {
            coveredLines.add(loc.line);
            for (const det of detections) {
              recordLineSpan(loc.line, det.rawMatch, det.maskedMatch);
            }
            const d = detections[0]!;
            const severity: Severity = d.severity === 'critical' ? 'critical' : 'high';
            const rawIdx = rawLine.indexOf(d.rawMatch);
            const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
            const endCol =
              rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;
            const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

            pendingFindings.push({
              rawLine,
              fallback: `"${envKey}": "${d.maskedMatch}"`,
              finding: {
                id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                ruleId: 'AG-CFG-002',
                ruleName: `Hardcoded ${d.ruleName} in MCP config`,
                provider: d.provider,
                category: 'agent-config',
                severity,
                confidence: d.confidence,
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: target.sourceKind,
                line: loc.line,
                column: col,
                endColumn: endCol,
                maskedMatch: d.maskedMatch,
                maskedSnippet: '',
                message: `Hardcoded secret in ${jsonPath} (${d.maskedMatch}).`,
                remediation: buildMcpRemediation(target, envKey),
                autoFixable,
                suggestedEnvVar: envKey,
                jsonPath,
                gitTracked,
              },
            });
            continue;
          }

          if (isHardcodedMcpEnvSecret(envKey, envVal, context)) {
            coveredLines.add(loc.line);
            const masked = maskSecret(envVal);
            recordLineSpan(loc.line, envVal, masked);
            const rawIdx = rawLine.indexOf(envVal);
            const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
            const endCol = rawIdx !== -1 ? rawIdx + 1 + envVal.length : col + masked.length;
            const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

            pendingFindings.push({
              rawLine,
              fallback: `"${envKey}": "${masked}"`,
              finding: {
                id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                ruleId: 'AG-CFG-002',
                ruleName: 'Hardcoded secret in MCP env config',
                provider: 'generic',
                category: 'agent-config',
                severity: 'high',
                confidence: 'medium',
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: target.sourceKind,
                line: loc.line,
                column: col,
                endColumn: endCol,
                maskedMatch: masked,
                maskedSnippet: '',
                message: `Hardcoded secret value in ${jsonPath} (${masked}).`,
                remediation: buildMcpRemediation(target, envKey),
                autoFixable,
                suggestedEnvVar: envKey,
                jsonPath,
                gitTracked,
              },
            });
          }
        }
      }

      // 2. Audit <rootPrefix>.<serverName>.args
      const argsArr = serverConfig['args'];
      if (Array.isArray(argsArr)) {
        let searchFromLine = serverStartLine;
        for (let idx = 0; idx < argsArr.length; idx++) {
          const arg = argsArr[idx];
          if (typeof arg !== 'string' || isEnvVarReference(arg)) continue;

          const loc = findStringLocationInJson(lines, arg, {
            afterAnchor: idx === 0 ? serverName : undefined,
            startFromLine: searchFromLine,
          });
          searchFromLine = loc.line;

          let detections = detectSecretsInCommand(arg, context, loc.line);
          if (detections.length === 0 && idx > 0) {
            const prevArg = argsArr[idx - 1];
            if (typeof prevArg === 'string' && CLI_SECRET_FLAG_RE.test(prevArg.trim())) {
              detections = detectSecretsInCommand(`${prevArg} ${arg}`, context, loc.line);
            }
          }

          if (detections.length === 0) continue;

          coveredLines.add(loc.line);
          const rawLine = lines[loc.line - 1] ?? arg;
          const jsonPath = `${rootPrefix}.${serverName}.args[${idx}]`;

          for (const d of detections) {
            recordLineSpan(loc.line, d.rawMatch, d.maskedMatch);
            const suggested = d.suggestedEnvVar ?? 'API_TOKEN';
            const severity: Severity = d.severity === 'critical' ? 'critical' : 'high';
            const rawIdx = rawLine.indexOf(d.rawMatch);
            const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
            const endCol =
              rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;
            const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

            pendingFindings.push({
              rawLine,
              fallback: d.maskedSnippet,
              finding: {
                id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                ruleId: 'AG-CFG-002',
                ruleName: `Hardcoded ${d.ruleName} in MCP args`,
                provider: d.provider,
                category: 'agent-config',
                severity,
                confidence: d.confidence,
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: target.sourceKind,
                line: loc.line,
                column: col,
                endColumn: endCol,
                maskedMatch: d.maskedMatch,
                maskedSnippet: '',
                message: `Hardcoded secret in ${jsonPath} (${d.maskedMatch}).`,
                remediation: buildMcpRemediation(target, suggested),
                autoFixable,
                suggestedEnvVar: suggested,
                jsonPath,
                gitTracked,
              },
            });
          }
        }
      }

      // 3. Audit <rootPrefix>.<serverName>.headers
      const headersObj = serverConfig['headers'];
      if (isPlainObject(headersObj)) {
        for (const [headerName, headerVal] of Object.entries(headersObj)) {
          if (typeof headerVal !== 'string') continue;
          const trimmedHeader = headerVal.trim();
          if (isEnvVarReference(trimmedHeader)) continue;

          const schemeMatch = AUTH_SCHEME_PREFIX_RE.exec(trimmedHeader);
          const credValue = schemeMatch && schemeMatch[1] ? schemeMatch[1].trim() : trimmedHeader;
          if (isEnvVarReference(credValue)) continue;

          const loc = findStringLocationInJson(lines, headerVal, {
            keyName: headerName,
            afterAnchor: serverName,
            startFromLine: serverStartLine,
          });
          const rawLine = lines[loc.line - 1] ?? `"${headerName}": "${headerVal}"`;
          const jsonPath = `${rootPrefix}.${serverName}.headers.${headerName}`;
          const defaultVar = deriveEnvVarFromName(headerName, 'API_TOKEN');

          const detections = detectSecretsInLine(`${headerName}: ${headerVal}`, loc.line, context);
          if (detections.length > 0) {
            coveredLines.add(loc.line);
            for (const det of detections) {
              recordLineSpan(loc.line, det.rawMatch, det.maskedMatch);
            }
            const d = detections[0]!;
            const suggested = d.suggestedEnvVar ?? defaultVar;
            const severity: Severity = d.severity === 'critical' ? 'critical' : 'high';
            const rawIdx = rawLine.indexOf(d.rawMatch);
            const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
            const endCol =
              rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;
            const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

            pendingFindings.push({
              rawLine,
              fallback: `"${headerName}": "${d.maskedMatch}"`,
              finding: {
                id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                ruleId: 'AG-CFG-002',
                ruleName: `Hardcoded ${d.ruleName} in MCP headers`,
                provider: d.provider,
                category: 'agent-config',
                severity,
                confidence: d.confidence,
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: target.sourceKind,
                line: loc.line,
                column: col,
                endColumn: endCol,
                maskedMatch: d.maskedMatch,
                maskedSnippet: '',
                message: `Hardcoded secret in ${jsonPath} (${d.maskedMatch}).`,
                remediation: buildMcpRemediation(target, suggested),
                autoFixable,
                suggestedEnvVar: suggested,
                jsonPath,
                gitTracked,
              },
            });
            continue;
          }

          const minLen = schemeMatch !== null ? 8 : 12;
          if (
            (AUTH_HEADER_NAME_RE.test(headerName) || isSecretEnvKey(headerName)) &&
            credValue.length >= minLen &&
            !isLikelyFalsePositive(credValue, {
              line: `${headerName}: ${headerVal}`,
              filePath: target.displayPath,
            })
          ) {
            coveredLines.add(loc.line);
            const masked = maskSecret(credValue);
            recordLineSpan(loc.line, credValue, masked);
            const rawIdx = rawLine.indexOf(credValue);
            const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
            const endCol = rawIdx !== -1 ? rawIdx + 1 + credValue.length : col + masked.length;
            const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

            pendingFindings.push({
              rawLine,
              fallback: `"${headerName}": "${masked}"`,
              finding: {
                id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                ruleId: 'AG-CFG-002',
                ruleName: 'Hardcoded secret in MCP headers',
                provider: 'generic',
                category: 'agent-config',
                severity: 'high',
                confidence: 'medium',
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: target.sourceKind,
                line: loc.line,
                column: col,
                endColumn: endCol,
                maskedMatch: masked,
                maskedSnippet: '',
                message: `Hardcoded secret in ${jsonPath} (${masked}).`,
                remediation: buildMcpRemediation(target, defaultVar),
                autoFixable,
                suggestedEnvVar: defaultVar,
                jsonPath,
                gitTracked,
              },
            });
          }
        }
      }

      // 4. Audit <rootPrefix>.<serverName>.url
      const urlVal = serverConfig['url'];
      if (typeof urlVal === 'string' && !isEnvVarReference(urlVal)) {
        const loc = findStringLocationInJson(lines, urlVal, {
          keyName: 'url',
          afterAnchor: serverName,
          startFromLine: serverStartLine,
        });
        const rawLine = lines[loc.line - 1] ?? `"url": "${urlVal}"`;
        const jsonPath = `${rootPrefix}.${serverName}.url`;

        const detections = detectSecretsInLine(urlVal, loc.line, context);
        if (detections.length > 0) {
          coveredLines.add(loc.line);
          for (const d of detections) {
            recordLineSpan(loc.line, d.rawMatch, d.maskedMatch);
            const suggested = d.suggestedEnvVar ?? 'MCP_API_TOKEN';
            const severity: Severity = d.severity === 'critical' ? 'critical' : 'high';
            const rawIdx = rawLine.indexOf(d.rawMatch);
            const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
            const endCol =
              rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;
            const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

            pendingFindings.push({
              rawLine,
              fallback: d.maskedSnippet,
              finding: {
                id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                ruleId: 'AG-CFG-002',
                ruleName: `Hardcoded ${d.ruleName} in MCP url`,
                provider: d.provider,
                category: 'agent-config',
                severity,
                confidence: d.confidence,
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: target.sourceKind,
                line: loc.line,
                column: col,
                endColumn: endCol,
                maskedMatch: d.maskedMatch,
                maskedSnippet: '',
                message: `Hardcoded secret in ${jsonPath} (${d.maskedMatch}).`,
                remediation: buildMcpRemediation(target, suggested),
                autoFixable,
                suggestedEnvVar: suggested,
                jsonPath,
                gitTracked,
              },
            });
          }
        } else {
          // Check inline user:pass@host credentials in URL
          const userInfoMatch = URL_USERINFO_RE.exec(urlVal);
          if (userInfoMatch && userInfoMatch[3]) {
            const pass = userInfoMatch[3];
            if (
              !isEnvVarReference(pass) &&
              pass.length >= 8 &&
              !isLikelyFalsePositive(pass, { line: urlVal, filePath: target.displayPath })
            ) {
              coveredLines.add(loc.line);
              const masked = maskSecret(pass);
              recordLineSpan(loc.line, pass, masked);
              const rawIdx = rawLine.indexOf(pass);
              const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
              const endCol = rawIdx !== -1 ? rawIdx + 1 + pass.length : col + masked.length;
              const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

              pendingFindings.push({
                rawLine,
                fallback: `"url": "${masked}"`,
                finding: {
                  id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                  ruleId: 'AG-CFG-002',
                  ruleName: 'Hardcoded credentials in MCP url',
                  provider: 'generic',
                  category: 'agent-config',
                  severity: 'high',
                  confidence: 'high',
                  file: target.displayPath,
                  absolutePath: target.absolutePath,
                  sourceKind: target.sourceKind,
                  line: loc.line,
                  column: col,
                  endColumn: endCol,
                  maskedMatch: masked,
                  maskedSnippet: '',
                  message: `Hardcoded URL credentials in ${jsonPath} (${masked}).`,
                  remediation: buildMcpRemediation(target, 'MCP_URL_PASSWORD'),
                  autoFixable,
                  suggestedEnvVar: 'MCP_URL_PASSWORD',
                  jsonPath,
                  gitTracked,
                },
              });
            }
          }

          // Check sensitive query parameters (?token=..., ?api_key=..., ?key=..., ?secret=...)
          URL_SECRET_QUERY_RE.lastIndex = 0;
          let qm: RegExpExecArray | null;
          while ((qm = URL_SECRET_QUERY_RE.exec(urlVal)) !== null) {
            const paramName = qm[1];
            const paramVal = qm[2];
            if (!paramName || !paramVal) continue;
            if (isEnvVarReference(paramVal) || paramVal.length < 8) continue;
            if (isLikelyFalsePositive(paramVal, { line: urlVal, filePath: target.displayPath })) {
              continue;
            }

            coveredLines.add(loc.line);
            const masked = maskSecret(paramVal);
            recordLineSpan(loc.line, paramVal, masked);
            const suggested = deriveEnvVarFromName(paramName, 'MCP_API_KEY');
            const rawIdx = rawLine.indexOf(paramVal);
            const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
            const endCol = rawIdx !== -1 ? rawIdx + 1 + paramVal.length : col + masked.length;
            const occ = nextOcc(`AG-CFG-002\0${target.displayPath}\0${jsonPath}`);

            pendingFindings.push({
              rawLine,
              fallback: `"url": "...${paramName}=${masked}"`,
              finding: {
                id: computeFindingId('AG-CFG-002', target.displayPath, jsonPath, occ),
                ruleId: 'AG-CFG-002',
                ruleName: 'Hardcoded query credential in MCP url',
                provider: 'generic',
                category: 'agent-config',
                severity: 'high',
                confidence: 'medium',
                file: target.displayPath,
                absolutePath: target.absolutePath,
                sourceKind: target.sourceKind,
                line: loc.line,
                column: col,
                endColumn: endCol,
                maskedMatch: masked,
                maskedSnippet: '',
                message: `Hardcoded query secret (${paramName}) in ${jsonPath} (${masked}).`,
                remediation: buildMcpRemediation(target, suggested),
                autoFixable,
                suggestedEnvVar: suggested,
                jsonPath,
                gitTracked,
              },
            });
          }
        }
      }
    }
  }
}

function detectInClaudeAllowEntry(
  entry: string,
  context: DetectContext,
  lineNumber: number,
): RawDetection[] {
  const direct = detectSecretsInCommand(entry, context, lineNumber);
  if (direct.length > 0) {
    return direct;
  }

  // Handle Claude's Bash(...) wrapper if inner command needs unwrapping
  const bashMatch = /^Bash\(([\s\S]+)\)$/.exec(entry.trim());
  if (bashMatch && bashMatch[1]) {
    const inner = bashMatch[1];
    const innerDetections = detectSecretsInCommand(inner, context, lineNumber);
    if (innerDetections.length > 0) {
      return innerDetections;
    }
    return detectSecretsInLine(inner, lineNumber, context);
  }

  return detectSecretsInLine(entry, lineNumber, context);
}

/**
 * Audits `.claude/settings.local.json`, `.claude/settings.json`, `~/.claude.json`, etc.
 * Emits AG-CFG-001 on `permissions.allow[]` entries containing inline secrets,
 * and AG-CFG-002 on `mcpServers` and `projects.<path>.mcpServers` entries.
 * Falls back to line-by-line text scanning on malformed JSON with an INVALID_JSON warning.
 */
export function auditClaudeSettings(
  content: string,
  target: ScanTarget,
  gitTracked?: boolean,
): ConfigAuditResult {
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
  const nextOcc = createOccurrenceCounter();
  const context: DetectContext = {
    filePath: target.displayPath,
    sourceKind: target.sourceKind,
  };

  const parsed = parseJsonc<unknown>(content);
  if (!parsed.ok) {
    warnings.push({
      code: 'INVALID_JSON',
      file: target.displayPath,
      message: `Malformed JSON in ${target.displayPath} (${parsed.error}); falling back to text secret scan.`,
    });
    const fallbackDetections = detectSecretsInText(content, context);
    for (const d of fallbackDetections) {
      findings.push(detectionToGenericFinding(d, target, nextOcc, gitTracked));
    }
    return { findings, warnings };
  }

  const lines = content.split(/\r?\n/);
  const coveredLines = new Set<number>();
  const extraSpansByLine = new Map<number, ExtraSecretSpan[]>();
  const pendingClaudeFindings: PendingFinding[] = [];

  const recordLineSpan = (lineNum: number, rawMatch: string, masked: string): void => {
    const arr = extraSpansByLine.get(lineNum);
    if (arr) {
      arr.push({ rawMatch, masked });
    } else {
      extraSpansByLine.set(lineNum, [{ rawMatch, masked }]);
    }
  };

  if (isPlainObject(parsed.value)) {
    const permissions = parsed.value['permissions'];
    if (isPlainObject(permissions) && Array.isArray(permissions['allow'])) {
      const allowList = permissions['allow'];
      let searchFromLine = 1;

      for (let idx = 0; idx < allowList.length; idx++) {
        const entry = allowList[idx];
        if (typeof entry !== 'string' || entry.trim().length === 0) continue;

        const loc = findStringLocationInJson(lines, entry, {
          afterAnchor: idx === 0 ? 'allow' : undefined,
          startFromLine: searchFromLine,
        });
        searchFromLine = loc.line;

        const detections = detectInClaudeAllowEntry(entry, context, loc.line);
        if (detections.length === 0) continue;

        coveredLines.add(loc.line);
        const rawLine = lines[loc.line - 1] ?? entry;
        const jsonPath = `permissions.allow[${idx}]`;

        for (const d of detections) {
          recordLineSpan(loc.line, d.rawMatch, d.maskedMatch);
          const suggested = d.suggestedEnvVar ?? 'API_TOKEN';
          const rawIdx = rawLine.indexOf(d.rawMatch);
          const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
          const endCol = rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;
          const occ = nextOcc(`AG-CFG-001\0${target.displayPath}\0${jsonPath}`);

          pendingClaudeFindings.push({
            rawLine,
            fallback: d.maskedSnippet,
            finding: {
              id: computeFindingId('AG-CFG-001', target.displayPath, jsonPath, occ),
              ruleId: 'AG-CFG-001',
              ruleName: `${d.ruleName} in Claude allowlist`,
              provider: d.provider,
              category: 'agent-config',
              severity: 'critical',
              confidence: d.confidence,
              file: target.displayPath,
              absolutePath: target.absolutePath,
              sourceKind: target.sourceKind,
              line: loc.line,
              column: col,
              endColumn: endCol,
              maskedMatch: d.maskedMatch,
              maskedSnippet: '',
              message: `${d.ruleName} hardcoded in Claude ${jsonPath} (${d.maskedMatch}).`,
              remediation: `Remove from permissions.allow or parameterize with $${suggested} (auto-fixable via \`agent-guard fix\`).`,
              autoFixable: true,
              suggestedEnvVar: suggested,
              jsonPath,
              gitTracked,
            },
          });
        }
      }
    }

    // Also audit mcpServers and projects.<path>.mcpServers (e.g., in ~/.claude.json)
    auditMcpServerContainers(
      parsed.value,
      lines,
      target,
      context,
      coveredLines,
      recordLineSpan,
      pendingClaudeFindings,
      nextOcc,
      gitTracked,
    );
  }

  for (const item of pendingClaudeFindings) {
    const lineSpans = extraSpansByLine.get(item.finding.line) ?? [];
    item.finding.maskedSnippet = buildSafeMaskedLineSnippet(
      item.rawLine,
      item.finding.line,
      context,
      lineSpans,
      item.fallback,
    );
    findings.push(item.finding);
  }

  // Scan remaining non-allowlist/non-MCP lines without duplicating covered lines
  const textDetections = detectSecretsInText(content, context);
  for (const d of textDetections) {
    if (coveredLines.has(d.line)) continue;
    findings.push(detectionToGenericFinding(d, target, nextOcc, gitTracked));
  }

  return { findings, warnings };
}

/**
 * Audits MCP config files (`mcp.json`, `.mcp.json`, `.cursor/mcp.json`, `.windsurf/mcp.json`,
 * `.claude/mcp.json`, `.vscode/mcp.json`, `~/.codeium/windsurf/mcp_config.json`,
 * `claude_desktop_config.json`, and `~/.claude.json` `projects.*.mcpServers`).
 * Emits AG-CFG-002 on hardcoded secrets in `env`, `args`, `headers`, and `url`.
 * Falls back to line-by-line text scanning on malformed JSON with an INVALID_JSON warning.
 */
export function auditMcpConfig(
  content: string,
  target: ScanTarget,
  gitTracked?: boolean,
): ConfigAuditResult {
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
  const nextOcc = createOccurrenceCounter();
  const context: DetectContext = {
    filePath: target.displayPath,
    sourceKind: target.sourceKind,
  };

  const parsed = parseJsonc<unknown>(content);
  if (!parsed.ok) {
    warnings.push({
      code: 'INVALID_JSON',
      file: target.displayPath,
      message: `Malformed JSON in ${target.displayPath} (${parsed.error}); falling back to text secret scan.`,
    });
    const fallbackDetections = detectSecretsInText(content, context);
    for (const d of fallbackDetections) {
      findings.push(detectionToGenericFinding(d, target, nextOcc, gitTracked));
    }
    return { findings, warnings };
  }

  const lines = content.split(/\r?\n/);
  const coveredLines = new Set<number>();
  const extraSpansByLine = new Map<number, ExtraSecretSpan[]>();
  const pendingMcpFindings: PendingFinding[] = [];

  const recordLineSpan = (lineNum: number, rawMatch: string, masked: string): void => {
    const arr = extraSpansByLine.get(lineNum);
    if (arr) {
      arr.push({ rawMatch, masked });
    } else {
      extraSpansByLine.set(lineNum, [{ rawMatch, masked }]);
    }
  };

  if (isPlainObject(parsed.value)) {
    auditMcpServerContainers(
      parsed.value,
      lines,
      target,
      context,
      coveredLines,
      recordLineSpan,
      pendingMcpFindings,
      nextOcc,
      gitTracked,
    );
  }

  for (const item of pendingMcpFindings) {
    const lineSpans = extraSpansByLine.get(item.finding.line) ?? [];
    item.finding.maskedSnippet = buildSafeMaskedLineSnippet(
      item.rawLine,
      item.finding.line,
      context,
      lineSpans,
      item.fallback,
    );
    findings.push(item.finding);
  }

  // Scan any remaining lines not covered by AG-CFG-002
  const textDetections = detectSecretsInText(content, context);
  for (const d of textDetections) {
    if (coveredLines.has(d.line)) continue;
    findings.push(detectionToGenericFinding(d, target, nextOcc, gitTracked));
  }

  return { findings, warnings };
}

/**
 * Returns true if `<rootPath>/.claude/settings.json` has at least one `.env` deny rule
 * under `permissions.deny`.
 */
export function hasClaudeEnvDenyRules(rootPath: string): boolean {
  const settingsPath = path.join(path.resolve(rootPath), '.claude', 'settings.json');
  try {
    if (!fs.statSync(settingsPath).isFile()) return false;
  } catch {
    return false;
  }

  const read = safeReadTextFile(settingsPath);
  if (!read.ok || read.content === undefined) return false;

  const parsed = parseJsonc<unknown>(read.content);
  if (!parsed.ok || !isPlainObject(parsed.value)) return false;

  const permissions = parsed.value['permissions'];
  if (!isPlainObject(permissions) || !Array.isArray(permissions['deny'])) return false;

  return permissions['deny'].some(
    (entry) => typeof entry === 'string' && entry.toLowerCase().includes('.env'),
  );
}

/**
 * Returns true if `<rootPath>/.cursorignore` exists and contains a non-comment rule matching `.env`.
 */
export function hasCursorEnvIgnore(rootPath: string): boolean {
  const ignorePath = path.join(path.resolve(rootPath), '.cursorignore');
  try {
    if (!fs.statSync(ignorePath).isFile()) return false;
  } catch {
    return false;
  }

  const read = safeReadTextFile(ignorePath);
  if (!read.ok || read.content === undefined) return false;

  const lines = read.content.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) continue;
    if (
      trimmed === '.env' ||
      trimmed === '.env*' ||
      trimmed === '.env.*' ||
      trimmed === '**/.env' ||
      trimmed === '**/.env*' ||
      trimmed === '**/.env.*'
    ) {
      return true;
    }
  }
  return false;
}
