import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  detectSecretsInCommand,
  detectSecretsInLine,
  detectSecretsInText,
  extractSecretValueFromMatch,
  isLikelyFalsePositive,
  maskSecret,
} from '../detectors/index.js';
import {
  discoverGlobalTargets,
  discoverLocalTargets,
  isEnvVarReference,
  isHardcodedMcpEnvSecret,
  parseJsonc,
  resolveGitDir,
  resolveGitRoot,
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
  detectJsonIndent,
  formatDisplayPath,
  hasJsonComments,
  isPlainObject,
  sanitizeEnvVarName,
  writeTextFileAtomic,
} from './backup.js';
import type { FixModuleOutput } from './fix-claude.js';

type EnvPlaceholderSyntax = 'claude' | 'env';

interface TargetCandidate {
  absolutePath: string;
  displayPath: string;
  isGlobal: boolean;
}

interface TextSecretSpan {
  start: number;
  end: number;
  rawValue: string;
  envVar: string;
  priority: number;
}

const SECRET_FLAG_ARG_RE =
  /^--?(?:token|api-key|apikey|password|passwd|secret|auth-token|access-token|bearer|key)$/i;

const AUTH_SCHEME_PREFIX_RE = /^((?:Bearer|Basic|Token|ApiKey|Api-Key|Digest)\s+)(.+)$/i;

const AUTH_HEADER_NAME_RE =
  /^(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|x-secret|x-token)$/i;

const URL_USERINFO_RE =
  /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^:@/\s]+):([^@/\s]+)@([^/?#\s]+)/;

const URL_SECRET_QUERY_RE =
  /([?&](token|access[_-]?token|auth[_-]?token|api[_-]?key|apikey|key|secret|client[_-]?secret|password|passwd|auth|bearer)=)([^&#\s]+)/gi;

const DB_URL_SCHEMES = new Set([
  'postgres',
  'postgresql',
  'mysql',
  'mariadb',
  'mongodb',
  'mongodb+srv',
  'redis',
  'rediss',
  'amqp',
  'amqps',
  'mssql',
  'sqlserver',
]);

const LOCAL_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0.0.0.0',
  'host.docker.internal',
  'db',
  'postgres',
  'postgresql',
  'mysql',
  'mariadb',
  'redis',
  'mongo',
  'mongodb',
]);

const TRIVIAL_LOCAL_PASSWORDS = new Set([
  'postgres',
  'password',
  'passwd',
  'root',
  'admin',
  'test',
  'dev',
  'local',
  '123456',
  '12345678',
  'changeme',
  'secret',
  'example',
]);

const BACKUP_FILE_RE = /\.bak(?:\.\d+(?:\.\d+)?)?$/i;

function canonicalPathKey(filePath: string): string {
  const resolved = path.resolve(filePath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isBackupFilePath(filePath: string): boolean {
  return BACKUP_FILE_RE.test(path.basename(filePath));
}

function isClaudeDesktopConfig(filePath: string): boolean {
  return path.basename(filePath).toLowerCase() === 'claude_desktop_config.json';
}

function isDotClaudeJson(filePath: string): boolean {
  return path.basename(filePath).toLowerCase() === '.claude.json';
}

function isMcpFilename(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  return base === 'mcp.json' || base === '.mcp.json' || base === 'mcp_config.json';
}

/**
 * Determine tool-specific environment variable placeholder syntax:
 * - Claude Code (`.mcp.json`, `.claude/mcp.json`, `~/.claude.json`): `${VAR}`
 * - Cursor / VS Code / Windsurf / generic: `${env:VAR}`
 */
function getEnvPlaceholderSyntax(filePath: string): EnvPlaceholderSyntax {
  const posix = filePath.replace(/\\/g, '/').toLowerCase();
  const base = path.posix.basename(posix);
  const parent = path.posix.basename(path.posix.dirname(posix));

  if (base === '.mcp.json' || base === '.claude.json') {
    return 'claude';
  }
  if (base === 'mcp.json' && parent === '.claude') {
    return 'claude';
  }
  return 'env';
}

function formatEnvPlaceholder(envVar: string, syntax: EnvPlaceholderSyntax): string {
  return syntax === 'claude' ? `\${${envVar}}` : `\${env:${envVar}}`;
}

function containsEnvPlaceholder(value: string): boolean {
  return /\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}/.test(value);
}

function collectMcpTargets(rootPath: string, options: FixOptions): TargetCandidate[] {
  const seen = new Set<string>();
  const targets: TargetCandidate[] = [];

  const addCandidate = (absolutePath: string, isGlobal: boolean): void => {
    if (isClaudeDesktopConfig(absolutePath) || isBackupFilePath(absolutePath)) {
      return;
    }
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
    if (
      !isClaudeDesktopConfig(target.absolutePath) &&
      !isBackupFilePath(target.absolutePath) &&
      (target.sourceKind === 'mcp-config' || isMcpFilename(target.absolutePath))
    ) {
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
      if (isClaudeDesktopConfig(target.absolutePath) || isBackupFilePath(target.absolutePath)) {
        continue;
      }
      if (isMcpFilename(target.absolutePath) || isDotClaudeJson(target.absolutePath)) {
        addCandidate(target.absolutePath, true);
      }
    }
  }

  return targets;
}

function selectNonOverlappingSpans(rawSpans: TextSecretSpan[]): TextSecretSpan[] {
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

  const kept: TextSecretSpan[] = [];
  for (const span of rawSpans) {
    const overlaps = kept.some((k) => span.start < k.end && span.end > k.start);
    if (!overlaps) {
      kept.push(span);
    }
  }

  kept.sort((a, b) => a.start - b.start);
  return kept;
}

function locateDetectionSpans(
  text: string,
  detections: readonly RawDetection[],
  fallbackEnvVar = 'API_TOKEN',
): TextSecretSpan[] {
  const rawSpans: TextSecretSpan[] = [];

  for (const detection of detections) {
    const { rawValue, derivedEnvVar } = extractSecretValueFromMatch(detection);
    if (!rawValue) {
      continue;
    }
    const envVar = sanitizeEnvVarName(
      detection.suggestedEnvVar ?? derivedEnvVar,
      fallbackEnvVar,
    );
    const isGeneric =
      detection.ruleId === 'AG-SEC-019' ||
      detection.ruleId === 'AG-SEC-020' ||
      detection.ruleId === 'AG-SEC-021';
    const priority = isGeneric ? 1 : 2;

    let searchFrom = 0;
    while (searchFrom < text.length) {
      const idx = text.indexOf(rawValue, searchFrom);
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

  return selectNonOverlappingSpans(rawSpans);
}

function maskTextSpans(text: string, spans: readonly TextSecretSpan[]): string {
  let masked = text;
  for (let i = spans.length - 1; i >= 0; i -= 1) {
    const span = spans[i];
    if (!span) {
      continue;
    }
    masked = masked.slice(0, span.start) + maskSecret(span.rawValue) + masked.slice(span.end);
  }
  return masked;
}

function parameterizeTextSpans(
  text: string,
  spans: readonly TextSecretSpan[],
  syntax: EnvPlaceholderSyntax,
): string {
  let updated = text;
  for (let i = spans.length - 1; i >= 0; i -= 1) {
    const span = spans[i];
    if (!span) {
      continue;
    }
    updated =
      updated.slice(0, span.start) +
      formatEnvPlaceholder(span.envVar, syntax) +
      updated.slice(span.end);
  }
  return updated;
}

function hasAnyRawValue(text: string, spans: readonly TextSecretSpan[]): boolean {
  return spans.some((s) => s.rawValue.length >= 6 && text.includes(s.rawValue));
}

function isGenericAuthHeaderName(headerKey: string): boolean {
  const lower = headerKey.trim().toLowerCase();
  return lower === 'authorization' || lower === 'proxy-authorization';
}

function parameterizeHeaderValue(
  headerKey: string,
  headerVal: string,
  context: DetectContext,
  syntax: EnvPlaceholderSyntax,
): { updated: string; beforeMasked: string; envRefs: string[] } | null {
  const trimmed = headerVal.trim();
  if (!trimmed || isEnvVarReference(trimmed)) {
    return null;
  }

  const schemeMatch = AUTH_SCHEME_PREFIX_RE.exec(headerVal);
  const schemePrefix = schemeMatch?.[1] ?? '';
  const tokenPart = schemeMatch?.[2]?.trim() ?? trimmed;

  if (!tokenPart || isEnvVarReference(tokenPart) || containsEnvPlaceholder(tokenPart)) {
    return null;
  }

  const defaultEnvVar = isGenericAuthHeaderName(headerKey)
    ? 'API_TOKEN'
    : sanitizeEnvVarName(headerKey, 'API_TOKEN');

  const directDetections = detectSecretsInText(headerVal, context);
  const headerLineDetections = detectSecretsInLine(`${headerKey}: ${headerVal}`, 1, context);
  const combinedDetections =
    directDetections.length > 0
      ? [...directDetections, ...headerLineDetections]
      : headerLineDetections;

  let spans = locateDetectionSpans(headerVal, combinedDetections, defaultEnvVar);

  // Fallback for secret-named headers or Authorization Bearer/Basic/Token headers
  // carrying opaque non-prefixed secrets that generic detectors may not flag alone.
  if (spans.length === 0) {
    const normalizedKey = headerKey.replace(/-/g, '_');
    const flaggedByKey = isHardcodedMcpEnvSecret(normalizedKey, tokenPart, context);
    const minLen = schemePrefix.length > 0 ? 8 : 12;
    const flaggedByAuthHeader =
      (AUTH_HEADER_NAME_RE.test(headerKey) || schemePrefix.length > 0) &&
      tokenPart.length >= minLen &&
      !isLikelyFalsePositive(tokenPart, {
        line: `${headerKey}: ${headerVal}`,
        filePath: context.filePath,
        isProviderSpecific: false,
      });

    if (flaggedByKey || flaggedByAuthHeader) {
      const start = headerVal.indexOf(tokenPart, schemePrefix.length);
      if (start !== -1) {
        spans = [
          {
            start,
            end: start + tokenPart.length,
            rawValue: tokenPart,
            envVar: defaultEnvVar,
            priority: 1,
          },
        ];
      }
    }
  }

  if (spans.length === 0) {
    return null;
  }

  const updated = parameterizeTextSpans(headerVal, spans, syntax);
  if (updated === headerVal || hasAnyRawValue(updated, spans)) {
    return null;
  }

  const residual = detectSecretsInLine(`${headerKey}: ${updated}`, 1, context);
  if (residual.length > 0) {
    return null;
  }

  let maskedVal = maskTextSpans(headerVal, spans);
  if (hasAnyRawValue(maskedVal, spans)) {
    maskedVal = schemePrefix ? `${schemePrefix}****` : '****';
  }

  const envRefs = Array.from(
    new Set(spans.map((s) => formatEnvPlaceholder(s.envVar, syntax))),
  );

  return {
    updated,
    beforeMasked: `"${headerKey}": "${maskedVal}"`,
    envRefs,
  };
}

function deriveQueryParamEnvVar(paramName: string): string {
  const lower = paramName.toLowerCase();
  if (lower === 'key') {
    return 'API_KEY';
  }
  if (lower === 'token') {
    return 'API_TOKEN';
  }
  if (lower === 'secret') {
    return 'API_SECRET';
  }
  if (lower === 'password' || lower === 'passwd') {
    return 'API_PASSWORD';
  }
  if (lower === 'auth' || lower === 'bearer') {
    return 'API_TOKEN';
  }
  return sanitizeEnvVarName(paramName, 'API_TOKEN');
}

function isLocalHost(hostWithPort: string): boolean {
  const cleanHost = hostWithPort.replace(/:\d+$/, '').toLowerCase();
  if (LOCAL_HOSTS.has(cleanHost)) {
    return true;
  }
  return !cleanHost.includes('.') && !cleanHost.includes(':');
}

function parameterizeMcpUrl(
  url: string,
  context: DetectContext,
  syntax: EnvPlaceholderSyntax,
): { updated: string; beforeMasked: string; envRefs: string[] } | null {
  const trimmed = url.trim();
  if (!trimmed || isEnvVarReference(trimmed)) {
    return null;
  }

  const rawSpans: TextSecretSpan[] = [];
  const lineDetections = detectSecretsInLine(url, 1, context);

  // 1. Embedded credentials in userinfo: scheme://user:password@host
  const userinfoMatch = URL_USERINFO_RE.exec(url);
  if (userinfoMatch && userinfoMatch[1] && userinfoMatch[2] && userinfoMatch[3] && userinfoMatch[4]) {
    const scheme = userinfoMatch[1].toLowerCase();
    const user = userinfoMatch[2];
    const password = userinfoMatch[3];
    const host = userinfoMatch[4];

    if (!isEnvVarReference(password) && !containsEnvPlaceholder(password)) {
      const passwordOffset = url.indexOf(`:${password}@`, scheme.length + 3 + user.length) + 1;
      const passwordDetections = detectSecretsInLine(password, 1, context);
      const isTrivialLocal =
        isLocalHost(host) && TRIVIAL_LOCAL_PASSWORDS.has(password.toLowerCase());
      const hasUrlSecretDetection =
        passwordDetections.length > 0 ||
        lineDetections.some((d) => d.ruleId === 'AG-SEC-016');
      const isOpaquePassword =
        !isTrivialLocal &&
        password.length >= 6 &&
        !isLikelyFalsePositive(password, {
          line: url,
          filePath: context.filePath,
          isProviderSpecific: false,
        });

      if (passwordOffset > 0 && (hasUrlSecretDetection || isOpaquePassword)) {
        const defaultPassVar = DB_URL_SCHEMES.has(scheme)
          ? 'DATABASE_PASSWORD'
          : 'API_PASSWORD';
        const envVar = sanitizeEnvVarName(
          passwordDetections[0]?.suggestedEnvVar,
          defaultPassVar,
        );
        rawSpans.push({
          start: passwordOffset,
          end: passwordOffset + password.length,
          rawValue: password,
          envVar,
          priority: 3,
        });
      }
    }
  }

  // 2. Secret query parameters: ?token=..., &api_key=..., &key=..., &secret=...
  URL_SECRET_QUERY_RE.lastIndex = 0;
  let qMatch: RegExpExecArray | null;
  while ((qMatch = URL_SECRET_QUERY_RE.exec(url)) !== null) {
    const prefix = qMatch[1];
    const paramName = qMatch[2];
    const paramVal = qMatch[3];
    if (!prefix || !paramName || !paramVal) {
      continue;
    }
    if (isEnvVarReference(paramVal) || containsEnvPlaceholder(paramVal)) {
      continue;
    }

    const valStart = qMatch.index + prefix.length;
    const directDetections = detectSecretsInLine(paramVal, 1, context);
    const assignDetections = detectSecretsInLine(`${paramName}=${paramVal}`, 1, context);
    const matchedDetections =
      directDetections.length > 0 ? directDetections : assignDetections;

    const isOpaqueQuerySecret =
      paramVal.length >= 8 &&
      !isLikelyFalsePositive(paramVal, {
        line: url,
        filePath: context.filePath,
        isProviderSpecific: false,
      });

    if (matchedDetections.length > 0 || isOpaqueQuerySecret) {
      const envVar = sanitizeEnvVarName(
        matchedDetections[0]?.suggestedEnvVar,
        deriveQueryParamEnvVar(paramName),
      );
      rawSpans.push({
        start: valStart,
        end: valStart + paramVal.length,
        rawValue: paramVal,
        envVar,
        priority: matchedDetections.length > 0 ? 3 : 2,
      });
    }
  }

  // 3. Any other inline detected secrets (e.g., provider-prefixed token in path or username)
  const nonDbDetections = lineDetections.filter((d) => d.ruleId !== 'AG-SEC-016');
  if (nonDbDetections.length > 0) {
    rawSpans.push(...locateDetectionSpans(url, nonDbDetections, 'API_TOKEN'));
  }

  const spans = selectNonOverlappingSpans(rawSpans);
  if (spans.length === 0) {
    return null;
  }

  const updated = parameterizeTextSpans(url, spans, syntax);
  if (updated === url || hasAnyRawValue(updated, spans)) {
    return null;
  }

  const residual = detectSecretsInLine(updated, 1, context);
  if (residual.length > 0) {
    return null;
  }

  let beforeMasked = maskTextSpans(url, spans);
  if (hasAnyRawValue(beforeMasked, spans)) {
    beforeMasked = '****';
  }

  const envRefs = Array.from(
    new Set(spans.map((s) => formatEnvPlaceholder(s.envVar, syntax))),
  );

  return {
    updated,
    beforeMasked,
    envRefs,
  };
}

function processServerGroup(
  containerKey: string,
  servers: Record<string, unknown>,
  target: TargetCandidate,
  context: DetectContext,
  placeholderSyntax: EnvPlaceholderSyntax,
  dryRun: boolean,
  fileActions: FixAction[],
): boolean {
  let modified = false;

  for (const [serverName, rawServer] of Object.entries(servers)) {
    if (!isPlainObject(rawServer)) {
      continue;
    }

    // 1. Inspect <containerKey>.<serverName>.env.<KEY>
    const envObj = rawServer['env'];
    if (isPlainObject(envObj)) {
      for (const [envKey, envVal] of Object.entries(envObj)) {
        if (typeof envVal !== 'string') {
          continue;
        }
        if (!isHardcodedMcpEnvSecret(envKey, envVal, context)) {
          continue;
        }

        const replacement = formatEnvPlaceholder(envKey, placeholderSyntax);
        const maskedVal = maskSecret(envVal);
        const beforeMasked = `"${envKey}": "${maskedVal}"`;
        const afterMasked = `"${envKey}": "${replacement}"`;

        envObj[envKey] = replacement;
        modified = true;

        fileActions.push({
          file: target.displayPath,
          absolutePath: target.absolutePath,
          kind: 'mcp-env-parameterize',
          description: `Parameterize hardcoded secret in ${containerKey}.${serverName}.env.${envKey} using ${replacement}`,
          beforeMasked: beforeMasked.includes(envVal) ? `"${envKey}": "****"` : beforeMasked,
          afterMasked,
          applied: !dryRun,
          ruleId: 'AG-CFG-002',
        });
      }
    }

    // 2. Inspect <containerKey>.<serverName>.args[]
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
        const replacement = formatEnvPlaceholder(envVar, placeholderSyntax);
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

        const spans = locateDetectionSpans(arg, detections, 'API_TOKEN');
        if (spans.length === 0) {
          continue;
        }

        const updatedArg = parameterizeTextSpans(arg, spans, placeholderSyntax);
        const residual = detectSecretsInCommand(updatedArg, context, 1);
        if (residual.length > 0 || hasAnyRawValue(updatedArg, spans) || updatedArg === arg) {
          continue;
        }

        let beforeMasked = maskTextSpans(arg, spans);
        if (hasAnyRawValue(beforeMasked, spans)) {
          beforeMasked = '****';
        }

        args[i] = updatedArg;
        modified = true;

        const envVars = Array.from(
          new Set(spans.map((s) => formatEnvPlaceholder(s.envVar, placeholderSyntax))),
        ).join(', ');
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

    // 3. Inspect <containerKey>.<serverName>.headers.<HEADER>
    const headersObj = rawServer['headers'];
    if (isPlainObject(headersObj)) {
      for (const [headerKey, headerVal] of Object.entries(headersObj)) {
        if (typeof headerVal !== 'string') {
          continue;
        }
        const result = parameterizeHeaderValue(headerKey, headerVal, context, placeholderSyntax);
        if (!result) {
          continue;
        }

        headersObj[headerKey] = result.updated;
        modified = true;

        fileActions.push({
          file: target.displayPath,
          absolutePath: target.absolutePath,
          kind: 'mcp-header-parameterize',
          description: `Parameterize hardcoded secret in ${containerKey}.${serverName}.headers.${headerKey} using ${result.envRefs.join(', ')}`,
          beforeMasked: result.beforeMasked,
          afterMasked: `"${headerKey}": "${result.updated}"`,
          applied: !dryRun,
          ruleId: 'AG-CFG-002',
        });
      }
    }

    // 4. Inspect <containerKey>.<serverName>.url
    const urlVal = rawServer['url'];
    if (typeof urlVal === 'string') {
      const result = parameterizeMcpUrl(urlVal, context, placeholderSyntax);
      if (result) {
        rawServer['url'] = result.updated;
        modified = true;

        fileActions.push({
          file: target.displayPath,
          absolutePath: target.absolutePath,
          kind: 'mcp-url-parameterize',
          description: `Parameterize inline credential in ${containerKey}.${serverName}.url using ${result.envRefs.join(', ')}`,
          beforeMasked: result.beforeMasked,
          afterMasked: result.updated,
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

  const repoRoot = resolveGitRoot(rootPath);
  const gitDir = resolveGitDir(rootPath);
  const targets = collectMcpTargets(rootPath, options);

  for (const target of targets) {
    if (isClaudeDesktopConfig(target.absolutePath)) {
      continue;
    }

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
    const placeholderSyntax = getEnvPlaceholderSyntax(target.absolutePath);

    const fileActions: FixAction[] = [];
    let modified = false;

    const mcpServers = parsed.value['mcpServers'];
    if (isPlainObject(mcpServers)) {
      if (
        processServerGroup(
          'mcpServers',
          mcpServers,
          target,
          context,
          placeholderSyntax,
          dryRun,
          fileActions,
        )
      ) {
        modified = true;
      }
    }

    const servers = parsed.value['servers'];
    if (isPlainObject(servers)) {
      if (
        processServerGroup(
          'servers',
          servers,
          target,
          context,
          placeholderSyntax,
          dryRun,
          fileActions,
        )
      ) {
        modified = true;
      }
    }

    // Support ~/.claude.json -> projects.<projectPath>.mcpServers
    if (isDotClaudeJson(target.absolutePath)) {
      const projects = parsed.value['projects'];
      if (isPlainObject(projects)) {
        for (const [projectPath, rawProject] of Object.entries(projects)) {
          if (!isPlainObject(rawProject)) {
            continue;
          }
          const projectMcpServers = rawProject['mcpServers'];
          if (isPlainObject(projectMcpServers)) {
            const containerKey = `projects[${JSON.stringify(projectPath)}].mcpServers`;
            if (
              processServerGroup(
                containerKey,
                projectMcpServers,
                target,
                context,
                placeholderSyntax,
                dryRun,
                fileActions,
              )
            ) {
              modified = true;
            }
          }
        }
      }
    }

    if (!modified) {
      continue;
    }

    if (commentsPresent) {
      warnings.push({
        code: 'COMMENTS_STRIPPED',
        file: target.displayPath,
        message: `JSONC comments in ${target.displayPath} were stripped when writing remediated JSON.`,
      });
    }

    if (isDotClaudeJson(target.absolutePath)) {
      warnings.push({
        code: 'READ_ERROR',
        file: target.displayPath,
        message:
          'Modifying ~/.claude.json: ensure no concurrent Claude Code session is actively writing ~/.claude.json to avoid lost updates.',
      });
    }

    let backupPath: string | undefined;
    if (!dryRun) {
      if (!noBackup) {
        backupPath = createBackup(target.absolutePath, {
          rootPath,
          repoRoot,
          gitDir,
          backupDir: options.backupDir,
          homeDir: options.homeDir,
        });
        if (backupPath) {
          backupPaths.push(backupPath);
        }
      }
      const eol = read.eol ?? detectEol(read.content);
      const indent = detectJsonIndent(read.content);
      const serialized = `${JSON.stringify(parsed.value, null, indent)}\n`;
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
