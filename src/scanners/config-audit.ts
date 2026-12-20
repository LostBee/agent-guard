import fs from 'node:fs';
import path from 'node:path';
import type {
  DetectContext,
  Finding,
  RawDetection,
  ScanTarget,
  ScanWarning,
  Severity,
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
import { safeReadTextFile } from './fs-utils.js';
import { parseJsonc } from './jsonc.js';

export interface ConfigAuditResult {
  findings: Finding[];
  warnings: ScanWarning[];
}

const ENV_VAR_REF_RE =
  /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[^>]+>)$/;

const SECRET_ENV_KEY_RE =
  /(?:API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET|SIGNING_SECRET|ENCRYPTION_KEY|WEBHOOK_SECRET|AUTH_TOKEN|ACCESS_TOKEN|BEARER|CREDENTIAL|DATABASE_URL)/i;

const CLI_SECRET_FLAG_RE =
  /^(?:--(?:token|api-key|apikey|password|passwd|secret|auth-token|access-token|bearer|key)|-[kptH])$/i;

interface ExtraSecretSpan {
  rawMatch: string;
  masked: string;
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

function isEnvVarReference(value: string): boolean {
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
  gitTracked?: boolean,
): Finding {
  return {
    id: computeFindingId(d.ruleId, target.displayPath, d.line, d.column, d.rawMatch),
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
 * Emits AG-CFG-001 on `permissions.allow[]` entries containing inline secrets.
 * Falls back to line-by-line text scanning on malformed JSON with an INVALID_JSON warning.
 */
export function auditClaudeSettings(
  content: string,
  target: ScanTarget,
  gitTracked?: boolean,
): ConfigAuditResult {
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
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
      findings.push(detectionToGenericFinding(d, target, gitTracked));
    }
    return { findings, warnings };
  }

  const lines = content.split(/\r?\n/);
  const coveredLines = new Set<number>();
  const extraSpansByLine = new Map<number, ExtraSecretSpan[]>();
  const pendingClaudeFindings: Array<{ finding: Finding; rawLine: string; fallback: string }> = [];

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

        for (const d of detections) {
          recordLineSpan(loc.line, d.rawMatch, d.maskedMatch);
          const suggested = d.suggestedEnvVar ?? 'API_TOKEN';
          const rawIdx = rawLine.indexOf(d.rawMatch);
          const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
          const endCol = rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;

          pendingClaudeFindings.push({
            rawLine,
            fallback: d.maskedSnippet,
            finding: {
              id: computeFindingId('AG-CFG-001', target.displayPath, loc.line, col, d.rawMatch),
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
              message: `${d.ruleName} hardcoded in Claude permissions.allow[${idx}] (${d.maskedMatch}).`,
              remediation: `Parameterize with $${suggested} or remove from permissions.allow (auto-fixable via \`agent-guard fix\`).`,
              autoFixable: true,
              suggestedEnvVar: suggested,
              jsonPath: `permissions.allow[${idx}]`,
              gitTracked,
            },
          });
        }
      }
    }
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

  // Scan remaining non-allowlist lines (e.g., env/hooks/other fields) without duplicating allowlist lines
  const textDetections = detectSecretsInText(content, context);
  for (const d of textDetections) {
    if (coveredLines.has(d.line)) continue;
    findings.push(detectionToGenericFinding(d, target, gitTracked));
  }

  return { findings, warnings };
}

/**
 * Audits MCP config files (`mcp.json`, `.mcp.json`, `.cursor/mcp.json`, `.windsurf/mcp.json`,
 * `.claude/mcp.json`, `.vscode/mcp.json`, `~/.codeium/windsurf/mcp_config.json`).
 * Emits AG-CFG-002 on hardcoded secrets in `mcpServers.*.env.*` and `mcpServers.*.args[]`.
 * Falls back to line-by-line text scanning on malformed JSON with an INVALID_JSON warning.
 */
export function auditMcpConfig(
  content: string,
  target: ScanTarget,
  gitTracked?: boolean,
): ConfigAuditResult {
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];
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
      findings.push(detectionToGenericFinding(d, target, gitTracked));
    }
    return { findings, warnings };
  }

  const lines = content.split(/\r?\n/);
  const coveredLines = new Set<number>();
  const extraSpansByLine = new Map<number, ExtraSecretSpan[]>();
  const pendingMcpFindings: Array<{ finding: Finding; rawLine: string; fallback: string }> = [];

  const recordLineSpan = (lineNum: number, rawMatch: string, masked: string): void => {
    const arr = extraSpansByLine.get(lineNum);
    if (arr) {
      arr.push({ rawMatch, masked });
    } else {
      extraSpansByLine.set(lineNum, [{ rawMatch, masked }]);
    }
  };

  if (isPlainObject(parsed.value)) {
    const serverContainers: Array<{ rootKey: string; container: Record<string, unknown> }> = [];
    if (isPlainObject(parsed.value['mcpServers'])) {
      serverContainers.push({
        rootKey: 'mcpServers',
        container: parsed.value['mcpServers'],
      });
    }
    if (isPlainObject(parsed.value['servers'])) {
      serverContainers.push({
        rootKey: 'servers',
        container: parsed.value['servers'],
      });
    }

    for (const { rootKey, container } of serverContainers) {
      for (const [serverName, serverConfig] of Object.entries(container)) {
        if (!isPlainObject(serverConfig)) continue;

        // 1. Audit mcpServers.<serverName>.env
        const envObj = serverConfig['env'];
        if (isPlainObject(envObj)) {
          for (const [envKey, envVal] of Object.entries(envObj)) {
            if (typeof envVal !== 'string' || isEnvVarReference(envVal)) continue;

            const loc = findStringLocationInJson(lines, envVal, {
              keyName: envKey,
              afterAnchor: serverName,
            });
            const rawLine = lines[loc.line - 1] ?? `"${envKey}": "${envVal}"`;

            const detections = detectSecretsInLine(`${envKey}=${envVal}`, loc.line, context);
            if (detections.length > 0) {
              coveredLines.add(loc.line);
              for (const det of detections) {
                recordLineSpan(loc.line, det.rawMatch, det.maskedMatch);
              }
              // Pick the highest-severity / first provider detection
              const d = detections[0]!;
              const severity: Severity = d.severity === 'critical' ? 'critical' : 'high';
              const rawIdx = rawLine.indexOf(d.rawMatch);
              const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
              const endCol =
                rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;

              pendingMcpFindings.push({
                rawLine,
                fallback: `"${envKey}": "${d.maskedMatch}"`,
                finding: {
                  id: computeFindingId('AG-CFG-002', target.displayPath, loc.line, col, d.rawMatch),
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
                  message: `Hardcoded secret in ${rootKey}.${serverName}.env.${envKey} (${d.maskedMatch}).`,
                  remediation: `Replace literal value with \${env:${envKey}} (auto-fixable via \`agent-guard fix\`).`,
                  autoFixable: true,
                  suggestedEnvVar: envKey,
                  jsonPath: `${rootKey}.${serverName}.env.${envKey}`,
                  gitTracked,
                },
              });
              continue;
            }

            // Secret-looking env key with non-placeholder value >= 12 chars
            if (
              SECRET_ENV_KEY_RE.test(envKey) &&
              envVal.trim().length >= 12 &&
              !isLikelyFalsePositive(envVal, {
                line: `${envKey}=${envVal}`,
                filePath: target.displayPath,
              })
            ) {
              coveredLines.add(loc.line);
              const masked = maskSecret(envVal);
              recordLineSpan(loc.line, envVal, masked);
              const rawIdx = rawLine.indexOf(envVal);
              const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
              const endCol = rawIdx !== -1 ? rawIdx + 1 + envVal.length : col + masked.length;

              pendingMcpFindings.push({
                rawLine,
                fallback: `"${envKey}": "${masked}"`,
                finding: {
                  id: computeFindingId('AG-CFG-002', target.displayPath, loc.line, col, envVal),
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
                  message: `Hardcoded secret value in ${rootKey}.${serverName}.env.${envKey} (${masked}).`,
                  remediation: `Replace literal value with \${env:${envKey}} (auto-fixable via \`agent-guard fix\`).`,
                  autoFixable: true,
                  suggestedEnvVar: envKey,
                  jsonPath: `${rootKey}.${serverName}.env.${envKey}`,
                  gitTracked,
                },
              });
            }
          }
        }

        // 2. Audit mcpServers.<serverName>.args
        const argsArr = serverConfig['args'];
        if (Array.isArray(argsArr)) {
          let searchFromLine = 1;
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

            for (const d of detections) {
              recordLineSpan(loc.line, d.rawMatch, d.maskedMatch);
              const suggested = d.suggestedEnvVar ?? 'API_TOKEN';
              const severity: Severity = d.severity === 'critical' ? 'critical' : 'high';
              const rawIdx = rawLine.indexOf(d.rawMatch);
              const col = rawIdx !== -1 ? rawIdx + 1 : loc.column;
              const endCol =
                rawIdx !== -1 ? rawIdx + 1 + d.rawMatch.length : col + d.maskedMatch.length;

              pendingMcpFindings.push({
                rawLine,
                fallback: d.maskedSnippet,
                finding: {
                  id: computeFindingId('AG-CFG-002', target.displayPath, loc.line, col, d.rawMatch),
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
                  message: `Hardcoded secret in ${rootKey}.${serverName}.args[${idx}] (${d.maskedMatch}).`,
                  remediation: `Replace literal secret with \${env:${suggested}} (auto-fixable via \`agent-guard fix\`).`,
                  autoFixable: true,
                  suggestedEnvVar: suggested,
                  jsonPath: `${rootKey}.${serverName}.args[${idx}]`,
                  gitTracked,
                },
              });
            }
          }
        }
      }
    }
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

  // Scan any remaining lines not covered by AG-CFG-002 (e.g., headers, url with embedded credentials)
  const textDetections = detectSecretsInText(content, context);
  for (const d of textDetections) {
    if (coveredLines.has(d.line)) continue;
    findings.push(detectionToGenericFinding(d, target, gitTracked));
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
