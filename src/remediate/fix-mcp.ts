import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  detectSecretsInCommand,
  detectSecretsInLine,
  detectSecretsInText,
  isLikelyFalsePositive,
  maskSecret,
} from '../detectors/index.js';
import {
  discoverGlobalTargets,
  discoverLocalTargets,
  parseJsonc,
  safeReadTextFile,
} from '../scanners/index.js';
import type {
  DetectContext,
  FixAction,
  FixOptions,
  RawDetection,
  ScanWarning,
} from '../types.js';
import {
  createBackup,
  detectEol,
  formatDisplayPath,
  hasJsonComments,
  isPlainObject,
  sanitizeEnvVarName,
  writeTextFileAtomic,
} from './backup.js';
import type { FixModuleOutput } from './fix-claude.js';

interface TargetCandidate {
  absolutePath: string;
  displayPath: string;
  isGlobal: boolean;
}

interface ArgSecretSpan {
  start: number;
  end: number;
  rawValue: string;
  envVar: string;
  priority: number;
}

const ENV_REF_RE =
  /^(?:\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[^<>]+>)$/;

const SECRET_ENV_KEY_RE =
  /(?:API_?KEY|SECRET|TOKEN|PASS(?:WORD|WD)?|PRIVATE_?KEY|ACCESS_?KEY|AUTH(?:_?KEY|_?TOKEN)?|CLIENT_SECRET|SIGNING_SECRET|ENCRYPTION_KEY|WEBHOOK_SECRET|CREDENTIAL|DATABASE_URL|CONNECTION_STRING|BEARER)/i;

const SECRET_FLAG_ARG_RE =
  /^--?(?:token|api-key|apikey|password|passwd|secret|auth-token|access-token|bearer|key)$/i;

const AUTH_HEADER_RE = /^((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)(.+)$/i;
const BEARER_PREFIX_RE = /^((?:Bearer|Basic|Token)\s+)(.+)$/i;
const CLI_FLAG_INLINE_RE =
  /^(--?(?:token|api-key|apikey|password|passwd|secret|auth-token|access-token)(?:=|\s+))(['"]?)(.+?)(\2)$/i;
const HEADER_VALUE_RE = /^([A-Za-z0-9-]+\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?)(.+)$/i;
const ASSIGNMENT_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*([:=])\s*(['"]?)(.+?)(\3)$/;

function canonicalPathKey(filePath: string): string {
  const resolved = path.resolve(filePath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isEnvVarReference(value: string): boolean {
  const trimmed = value.trim();
  return ENV_REF_RE.test(trimmed);
}

function isMcpFilename(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  return base === 'mcp.json' || base === '.mcp.json' || base === 'mcp_config.json';
}

function collectMcpTargets(rootPath: string, options: FixOptions): TargetCandidate[] {
  const seen = new Set<string>();
  const targets: TargetCandidate[] = [];

  const addCandidate = (absolutePath: string, isGlobal: boolean): void => {
    const resolved = path.resolve(absolutePath);
    const key = canonicalPathKey(resolved);
    if (seen.has(key) || !fs.existsSync(resolved)) {
      return;
    }
    try {
      if (!fs.statSync(resolved).isFile()) {
        return;
      }
    } catch {
      return;
    }
    seen.add(key);
    targets.push({
      absolutePath: resolved,
      displayPath: formatDisplayPath(rootPath, resolved, isGlobal, options.homeDir),
      isGlobal,
    });
  };

  addCandidate(path.join(rootPath, '.mcp.json'), false);
  addCandidate(path.join(rootPath, 'mcp.json'), false);
  addCandidate(path.join(rootPath, '.cursor', 'mcp.json'), false);
  addCandidate(path.join(rootPath, '.windsurf', 'mcp.json'), false);
  addCandidate(path.join(rootPath, '.claude', 'mcp.json'), false);
  addCandidate(path.join(rootPath, '.vscode', 'mcp.json'), false);

  for (const target of discoverLocalTargets(rootPath)) {
    if (target.sourceKind === 'mcp-config' || isMcpFilename(target.absolutePath)) {
      addCandidate(target.absolutePath, false);
    }
  }

  if (options.global) {
    const homeDir = options.homeDir ?? os.homedir();
    addCandidate(path.join(homeDir, '.cursor', 'mcp.json'), true);
    addCandidate(path.join(homeDir, '.windsurf', 'mcp.json'), true);
    addCandidate(path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'), true);
    addCandidate(path.join(homeDir, '.claude', 'mcp.json'), true);
    addCandidate(path.join(homeDir, '.claude.json'), true);

    for (const target of discoverGlobalTargets(homeDir, options.env)) {
      if (isMcpFilename(target.absolutePath) || path.basename(target.absolutePath).toLowerCase() === '.claude.json') {
        addCandidate(target.absolutePath, true);
      }
    }
  }

  return targets;
}

function isHardcodedEnvSecret(
  key: string,
  val: string,
  context: DetectContext,
): boolean {
  const trimmed = val.trim();
  if (!trimmed || isEnvVarReference(trimmed)) {
    return false;
  }

  const line = `${key}=${trimmed}`;
  if (detectSecretsInLine(line, 1, context).length > 0) {
    return true;
  }

  if (detectSecretsInText(trimmed, context).length > 0) {
    return true;
  }

  if (
    SECRET_ENV_KEY_RE.test(key) &&
    trimmed.length >= 12 &&
    !isLikelyFalsePositive(trimmed, {
      line,
      filePath: context.filePath,
      isProviderSpecific: false,
    })
  ) {
    return true;
  }

  return false;
}

function extractArgSecretValue(detection: RawDetection): {
  rawValue: string;
  derivedEnvVar?: string;
} {
  const raw = detection.rawMatch;

  const authMatch = AUTH_HEADER_RE.exec(raw);
  if (authMatch && authMatch[2]) {
    return { rawValue: authMatch[2].trim() };
  }

  const bearerMatch = BEARER_PREFIX_RE.exec(raw);
  if (bearerMatch && bearerMatch[2]) {
    return { rawValue: bearerMatch[2].trim() };
  }

  const cliFlagMatch = CLI_FLAG_INLINE_RE.exec(raw);
  if (cliFlagMatch && cliFlagMatch[3]) {
    const flagName = (cliFlagMatch[1] ?? '').replace(/^-+/, '').replace(/[=\s]+$/, '');
    return { rawValue: cliFlagMatch[3], derivedEnvVar: flagName };
  }

  const assignMatch = ASSIGNMENT_RE.exec(raw);
  if (assignMatch && assignMatch[1] && assignMatch[4]) {
    return { rawValue: assignMatch[4], derivedEnvVar: assignMatch[1] };
  }

  const headerVal = HEADER_VALUE_RE.exec(raw);
  if (headerVal && headerVal[2] && !raw.includes('://')) {
    const headerName = (headerVal[1] ?? '').split(':')[0]?.trim();
    return { rawValue: headerVal[2].trim(), derivedEnvVar: headerName };
  }

  return { rawValue: raw };
}

function locateArgSpans(arg: string, detections: readonly RawDetection[]): ArgSecretSpan[] {
  const rawSpans: ArgSecretSpan[] = [];

  for (const detection of detections) {
    const { rawValue, derivedEnvVar } = extractArgSecretValue(detection);
    if (!rawValue) {
      continue;
    }
    const envVar = sanitizeEnvVarName(detection.suggestedEnvVar ?? derivedEnvVar, 'API_TOKEN');
    const isGeneric =
      detection.ruleId === 'AG-SEC-019' ||
      detection.ruleId === 'AG-SEC-020' ||
      detection.ruleId === 'AG-SEC-021';
    const priority = isGeneric ? 1 : 2;

    let searchFrom = 0;
    while (searchFrom < arg.length) {
      const idx = arg.indexOf(rawValue, searchFrom);
      if (idx === -1) {
        break;
      }
      rawSpans.push({
        start: idx,
        end: idx + rawValue.length,
        rawValue,
        envVar,
        priority,
      });
      searchFrom = idx + rawValue.length;
    }
  }

  rawSpans.sort((a, b) => {
    if (b.priority !== a.priority) {
      return b.priority - a.priority;
    }
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) {
      return lenDiff;
    }
    return a.start - b.start;
  });

  const kept: ArgSecretSpan[] = [];
  for (const span of rawSpans) {
    const overlaps = kept.some((k) => span.start < k.end && span.end > k.start);
    if (!overlaps) {
      kept.push(span);
    }
  }

  kept.sort((a, b) => a.start - b.start);
  return kept;
}

function maskArgSpans(arg: string, spans: readonly ArgSecretSpan[]): string {
  let masked = arg;
  for (let i = spans.length - 1; i >= 0; i -= 1) {
    const span = spans[i];
    if (!span) {
      continue;
    }
    masked = masked.slice(0, span.start) + maskSecret(span.rawValue) + masked.slice(span.end);
  }
  return masked;
}

function parameterizeArgSpans(arg: string, spans: readonly ArgSecretSpan[]): string {
  let updated = arg;
  for (let i = spans.length - 1; i >= 0; i -= 1) {
    const span = spans[i];
    if (!span) {
      continue;
    }
    updated =
      updated.slice(0, span.start) + `\${env:${span.envVar}}` + updated.slice(span.end);
  }
  return updated;
}

function processServerGroup(
  containerKey: string,
  servers: Record<string, unknown>,
  target: TargetCandidate,
  context: DetectContext,
  dryRun: boolean,
  fileActions: FixAction[],
): boolean {
  let modified = false;

  for (const [serverName, rawServer] of Object.entries(servers)) {
    if (!isPlainObject(rawServer)) {
      continue;
    }

    // 1. Inspect mcpServers.<serverName>.env.<KEY>
    const envObj = rawServer['env'];
    if (isPlainObject(envObj)) {
      for (const [envKey, envVal] of Object.entries(envObj)) {
        if (typeof envVal !== 'string') {
          continue;
        }
        if (!isHardcodedEnvSecret(envKey, envVal, context)) {
          continue;
        }

        const replacement = `\${env:${envKey}}`;
        const maskedVal = maskSecret(envVal);
        const beforeMasked = `"${envKey}": "${maskedVal}"`;
        const afterMasked = `"${envKey}": "${replacement}"`;

        envObj[envKey] = replacement;
        modified = true;

        fileActions.push({
          file: target.displayPath,
          absolutePath: target.absolutePath,
          kind: 'mcp-env-parameterize',
          description: `Parameterize hardcoded secret in ${containerKey}.${serverName}.env.${envKey}`,
          beforeMasked: beforeMasked.includes(envVal) ? `"${envKey}": "****"` : beforeMasked,
          afterMasked,
          applied: !dryRun,
          ruleId: 'AG-CFG-002',
        });
      }
    }

    // 2. Inspect mcpServers.<serverName>.args[]
    const args = rawServer['args'];
    if (Array.isArray(args)) {
      const handledIndices = new Set<number>();

      // Pass A: split two-arg CLI secret flags, e.g. ["--token", "<secret>"]
      for (let i = 0; i < args.length - 1; i += 1) {
        const flagArg = args[i];
        const valueArg = args[i + 1];
        if (typeof flagArg !== 'string' || typeof valueArg !== 'string') {
          continue;
        }
        if (!SECRET_FLAG_ARG_RE.test(flagArg.trim())) {
          continue;
        }
        const trimmedVal = valueArg.trim();
        if (!trimmedVal || trimmedVal.startsWith('-') || isEnvVarReference(trimmedVal)) {
          continue;
        }

        const combinedDetections = detectSecretsInCommand(
          `${flagArg} ${valueArg}`,
          context,
          1,
        );
        const directDetections = detectSecretsInCommand(valueArg, context, 1);
        const allDetections =
          directDetections.length > 0 ? directDetections : combinedDetections;

        if (allDetections.length === 0) {
          continue;
        }

        const primary = allDetections[0];
        const flagName = flagArg.replace(/^-+/, '');
        const envVar = sanitizeEnvVarName(primary?.suggestedEnvVar ?? flagName, 'API_TOKEN');
        const replacement = `\${env:${envVar}}`;
        const maskedVal = maskSecret(valueArg);

        args[i + 1] = replacement;
        handledIndices.add(i + 1);
        modified = true;

        fileActions.push({
          file: target.displayPath,
          absolutePath: target.absolutePath,
          kind: 'mcp-arg-parameterize',
          description: `Parameterize inline secret in ${containerKey}.${serverName}.args[${i + 1}] using ${replacement}`,
          beforeMasked: maskedVal.includes(valueArg) ? '****' : maskedVal,
          afterMasked: replacement,
          applied: !dryRun,
          ruleId: 'AG-CFG-002',
        });
      }

      // Pass B: individual args with inline tokens, flags, headers, or DB URIs
      for (let i = 0; i < args.length; i += 1) {
        if (handledIndices.has(i)) {
          continue;
        }
        const arg = args[i];
        if (typeof arg !== 'string' || !arg.trim() || isEnvVarReference(arg)) {
          continue;
        }

        const detections = detectSecretsInCommand(arg, context, 1);
        if (detections.length === 0) {
          continue;
        }

        const spans = locateArgSpans(arg, detections);
        if (spans.length === 0) {
          continue;
        }

        const updatedArg = parameterizeArgSpans(arg, spans);
        const residual = detectSecretsInCommand(updatedArg, context, 1);
        const rawStillPresent = spans.some(
          (s) => s.rawValue.length >= 6 && updatedArg.includes(s.rawValue),
        );
        if (residual.length > 0 || rawStillPresent || updatedArg === arg) {
          continue;
        }

        let beforeMasked = maskArgSpans(arg, spans);
        if (spans.some((s) => s.rawValue.length >= 6 && beforeMasked.includes(s.rawValue))) {
          beforeMasked = '****';
        }

        args[i] = updatedArg;
        modified = true;

        const envVars = Array.from(new Set(spans.map((s) => `\${env:${s.envVar}}`))).join(', ');
        fileActions.push({
          file: target.displayPath,
          absolutePath: target.absolutePath,
          kind: 'mcp-arg-parameterize',
          description: `Parameterize inline secret in ${containerKey}.${serverName}.args[${i}] using ${envVars}`,
          beforeMasked,
          afterMasked: updatedArg,
          applied: !dryRun,
          ruleId: 'AG-CFG-002',
        });
      }
    }
  }

  return modified;
}

export function fixMcpConfigs(rootPath: string, options: FixOptions): FixModuleOutput {
  const actions: FixAction[] = [];
  const warnings: ScanWarning[] = [];
  const backupPaths: string[] = [];
  const dryRun = Boolean(options.dryRun);
  const noBackup = Boolean(options.noBackup);

  const targets = collectMcpTargets(rootPath, options);

  for (const target of targets) {
    const read = safeReadTextFile(target.absolutePath);
    if (!read.ok || read.content === undefined) {
      if (read.warning) {
        warnings.push(read.warning);
      }
      continue;
    }

    const commentsPresent = hasJsonComments(read.content);
    const parsed = parseJsonc<unknown>(read.content);
    if (!parsed.ok) {
      warnings.push({
        code: 'INVALID_JSON',
        file: target.displayPath,
        message: `Skipping ${target.displayPath}: ${parsed.error}`,
      });
      continue;
    }

    if (!isPlainObject(parsed.value)) {
      continue;
    }

    const context: DetectContext = {
      filePath: target.displayPath,
      sourceKind: target.isGlobal ? 'global-config' : 'mcp-config',
    };

    const fileActions: FixAction[] = [];
    let modified = false;

    const mcpServers = parsed.value['mcpServers'];
    if (isPlainObject(mcpServers)) {
      if (processServerGroup('mcpServers', mcpServers, target, context, dryRun, fileActions)) {
        modified = true;
      }
    }

    const servers = parsed.value['servers'];
    if (isPlainObject(servers)) {
      if (processServerGroup('servers', servers, target, context, dryRun, fileActions)) {
        modified = true;
      }
    }

    if (!modified) {
      continue;
    }

    if (commentsPresent) {
      warnings.push({
        code: 'INVALID_JSON',
        file: target.displayPath,
        message: `JSONC comments in ${target.displayPath} were stripped when writing remediated JSON.`,
      });
    }

    let backupPath: string | undefined;
    if (!dryRun) {
      if (!noBackup) {
        backupPath = createBackup(target.absolutePath);
        if (backupPath) {
          backupPaths.push(backupPath);
        }
      }
      const eol = read.eol ?? detectEol(read.content);
      const serialized = `${JSON.stringify(parsed.value, null, 2)}\n`;
      writeTextFileAtomic(target.absolutePath, serialized, eol);
    }

    for (const action of fileActions) {
      if (backupPath) {
        action.backupPath = backupPath;
      }
      actions.push(action);
    }
  }

  return { actions, warnings, backupPaths };
}
