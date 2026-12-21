import { createPalette, type Palette } from './colors.js';
import {
  SEVERITY_RANK,
  type EnvDriftReport,
  type Finding,
  type FixActionKind,
  type FixResult,
  type HardenResult,
  type HookResult,
  type ScanResult,
  type ScanWarning,
  type Severity,
} from '../types.js';

function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return count === 1 ? singular : plural;
}

function formatSeverityBadge(severity: Severity, palette: Palette): string {
  const label = severity.toUpperCase().padEnd(8, ' ');
  switch (severity) {
    case 'critical':
      return palette.bold(palette.brightRed(label));
    case 'high':
      return palette.bold(palette.red(label));
    case 'medium':
      return palette.bold(palette.yellow(label));
    case 'low':
      return palette.cyan(label);
  }
}

function formatLocation(finding: Finding): string {
  const line = Math.max(1, finding.line);
  const col = Math.max(1, finding.column);
  return `L${line}:${col}`.padEnd(8, ' ');
}

function compareFindings(a: Finding, b: Finding): number {
  const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  if (sevDiff !== 0) {
    return sevDiff;
  }
  if (a.line !== b.line) {
    return a.line - b.line;
  }
  if (a.column !== b.column) {
    return a.column - b.column;
  }
  return a.ruleId.localeCompare(b.ruleId);
}

type CollapsibleSourceKind = 'shell-history' | 'claude-transcript';

const COLLAPSED_SECTION_LABEL: Readonly<Record<CollapsibleSourceKind, string>> = {
  'shell-history': 'Shell history (repeated across files)',
  'claude-transcript': 'Claude session transcripts (repeated across files)',
};

const SHELL_SESSION_DIR_RE = /(?:^|\/)\.(?:zsh|bash)_sessions\//i;
const SHELL_SESSION_FILE_RE = /\.history(?:new)?$/i;
const SHELL_SESSION_REMEDIATION_RE = /\.(?:zsh|bash)_sessions|SHELL_SESSION_HISTORY/i;
const TRANSCRIPT_SUBAGENT_RE = /(?:^|\/)subagents\//i;
const ALL_STARS_RE = /^\*+$/;

interface DisplayFinding {
  finding: Finding;
  remediation: string;
  collapsedFileCount?: number;
}

interface DisplaySection {
  label: string;
  items: DisplayFinding[];
  maxRank: number;
}

function isCollapsibleSourceKind(
  sourceKind: Finding['sourceKind'],
): sourceKind is CollapsibleSourceKind {
  return sourceKind === 'shell-history' || sourceKind === 'claude-transcript';
}

function getCollapseGroupKey(finding: Finding): string {
  const base = `${finding.sourceKind}\0${finding.ruleId}\0${finding.maskedMatch}`;
  if (!finding.maskedMatch || ALL_STARS_RE.test(finding.maskedMatch)) {
    return `${base}\0${finding.maskedSnippet}`;
  }
  return base;
}

function isShellSessionFile(file: string): boolean {
  const normalized = file.replace(/\\/g, '/');
  return SHELL_SESSION_DIR_RE.test(normalized) || SHELL_SESSION_FILE_RE.test(normalized);
}

function isSubagentTranscriptFile(file: string): boolean {
  const normalized = file.replace(/\\/g, '/');
  return TRANSCRIPT_SUBAGENT_RE.test(normalized);
}

function compareRepresentativeCandidates(
  sourceKind: CollapsibleSourceKind,
  a: Finding,
  b: Finding,
): number {
  const aDeprioritized =
    sourceKind === 'shell-history'
      ? isShellSessionFile(a.file)
      : isSubagentTranscriptFile(a.file);
  const bDeprioritized =
    sourceKind === 'shell-history'
      ? isShellSessionFile(b.file)
      : isSubagentTranscriptFile(b.file);
  if (aDeprioritized !== bDeprioritized) {
    return aDeprioritized ? 1 : -1;
  }
  const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  if (sevDiff !== 0) {
    return sevDiff;
  }
  const fileDiff = a.file.localeCompare(b.file);
  if (fileDiff !== 0) {
    return fileDiff;
  }
  if (a.line !== b.line) {
    return a.line - b.line;
  }
  return a.column - b.column;
}

function resolveGroupedRemediation(
  sourceKind: CollapsibleSourceKind,
  rep: Finding,
  candidates: readonly Finding[],
): string {
  if (sourceKind !== 'shell-history') {
    return rep.remediation;
  }

  const withSessionRemediation = candidates.find(
    (f) => f.remediation && SHELL_SESSION_REMEDIATION_RE.test(f.remediation),
  );
  if (withSessionRemediation) {
    return withSessionRemediation.remediation;
  }

  const fromSessionDir = candidates.find(
    (f) => f.remediation && SHELL_SESSION_DIR_RE.test(f.file.replace(/\\/g, '/')),
  );
  if (fromSessionDir) {
    return fromSessionDir.remediation;
  }

  return rep.remediation;
}

function compareCollapsedDisplayFindings(a: DisplayFinding, b: DisplayFinding): number {
  const base = compareFindings(a.finding, b.finding);
  if (base !== 0) {
    return base;
  }
  const fileDiff = a.finding.file.localeCompare(b.finding.file);
  if (fileDiff !== 0) {
    return fileDiff;
  }
  return a.finding.maskedMatch.localeCompare(b.finding.maskedMatch);
}

function buildDisplaySections(findings: readonly Finding[]): {
  sections: DisplaySection[];
  hasCollapsedGroups: boolean;
} {
  const perFile = new Map<string, DisplayFinding[]>();
  const collapsibleBuckets = new Map<
    string,
    { sourceKind: CollapsibleSourceKind; findings: Finding[] }
  >();

  const pushPerFile = (finding: Finding): void => {
    const entry: DisplayFinding = { finding, remediation: finding.remediation };
    const list = perFile.get(finding.file);
    if (list) {
      list.push(entry);
    } else {
      perFile.set(finding.file, [entry]);
    }
  };

  for (const finding of findings) {
    if (isCollapsibleSourceKind(finding.sourceKind)) {
      const key = getCollapseGroupKey(finding);
      const bucket = collapsibleBuckets.get(key);
      if (bucket) {
        bucket.findings.push(finding);
      } else {
        collapsibleBuckets.set(key, {
          sourceKind: finding.sourceKind,
          findings: [finding],
        });
      }
    } else {
      pushPerFile(finding);
    }
  }

  let hasCollapsedGroups = false;
  const collapsedByKind = new Map<CollapsibleSourceKind, DisplayFinding[]>();

  for (const bucket of collapsibleBuckets.values()) {
    const uniqueFiles = new Set(bucket.findings.map((f) => f.file));
    if (uniqueFiles.size < 2) {
      for (const finding of bucket.findings) {
        pushPerFile(finding);
      }
      continue;
    }

    hasCollapsedGroups = true;
    const sortedCandidates = [...bucket.findings].sort((a, b) =>
      compareRepresentativeCandidates(bucket.sourceKind, a, b),
    );
    const rep = sortedCandidates[0]!;
    const remediation = resolveGroupedRemediation(bucket.sourceKind, rep, sortedCandidates);
    const entry: DisplayFinding = {
      finding: rep,
      remediation,
      collapsedFileCount: uniqueFiles.size,
    };

    const list = collapsedByKind.get(bucket.sourceKind);
    if (list) {
      list.push(entry);
    } else {
      collapsedByKind.set(bucket.sourceKind, [entry]);
    }
  }

  const sections: DisplaySection[] = [];

  for (const [file, items] of perFile.entries()) {
    items.sort((a, b) => compareFindings(a.finding, b.finding));
    const maxRank = items[0] ? SEVERITY_RANK[items[0].finding.severity] : 0;
    sections.push({ label: file, items, maxRank });
  }

  for (const [sourceKind, items] of collapsedByKind.entries()) {
    items.sort(compareCollapsedDisplayFindings);
    const maxRank = items[0] ? SEVERITY_RANK[items[0].finding.severity] : 0;
    sections.push({ label: COLLAPSED_SECTION_LABEL[sourceKind], items, maxRank });
  }

  sections.sort((a, b) => {
    if (b.maxRank !== a.maxRank) {
      return b.maxRank - a.maxRank;
    }
    return a.label.localeCompare(b.label);
  });

  return { sections, hasCollapsedGroups };
}

function formatShellHistoryTip(
  result: ScanResult,
  quiet: boolean,
  palette: Palette,
): string | undefined {
  if (quiet || !result.mode.global || result.mode.shellHistory) {
    return undefined;
  }
  return palette.cyan(
    'Tip: pass --shell-history to also audit Bash, Zsh (~/.zsh_sessions, ~/.bash_sessions), Fish, and PowerShell history.',
  );
}

function formatWarningBadge(code: ScanWarning['code'], palette: Palette): string {
  switch (code as string) {
    case 'GIT_ERROR':
      return palette.bold(palette.red(`[${code}]`));
    case 'COMMENTS_STRIPPED':
    case 'FILE_LIMIT_REACHED':
      return palette.yellow(`[${code}]`);
    default:
      return palette.dim(`[${code}]`);
  }
}

function formatWarnings(warnings: readonly ScanWarning[], palette: Palette): string[] {
  if (warnings.length === 0) {
    return [];
  }
  const hasGitError = warnings.some((w) => w.code === 'GIT_ERROR');
  const header = hasGitError
    ? palette.bold(palette.red(`Warnings (${warnings.length}):`))
    : palette.yellow(`Warnings (${warnings.length}):`);
  const lines: string[] = ['', header];
  for (const warning of warnings) {
    const filePart = warning.file ? `${warning.file}: ` : '';
    lines.push(`  ${formatWarningBadge(warning.code, palette)} ${filePart}${warning.message}`);
  }
  return lines;
}

function selectScanWarnings(warnings: readonly ScanWarning[], quiet: boolean): readonly ScanWarning[] {
  if (!quiet) {
    return warnings;
  }
  // Never bury a GIT_ERROR warning quietly.
  return warnings.filter((warning) => warning.code === 'GIT_ERROR');
}

function formatFixKindLabel(kind: FixActionKind): string {
  switch (kind) {
    case 'claude-allowlist-remove':
      return 'allowlist-remove';
    case 'claude-allowlist-parameterize':
      return 'allowlist-parameterize';
    case 'mcp-env-parameterize':
      return 'mcp-env';
    case 'mcp-arg-parameterize':
      return 'mcp-arg';
    case 'mcp-header-parameterize':
      return 'mcp-header';
    case 'mcp-url-parameterize':
      return 'mcp-url';
    case 'gitignore-add':
      return 'gitignore';
  }
}

function formatEnvDrift(drift: EnvDriftReport, palette: Palette): string[] {
  const hasMissing = drift.missingInExample.length > 0;
  const hasSuspicious = drift.suspiciousValuesInExample.length > 0;
  if (!hasMissing && !hasSuspicious) {
    return [];
  }

  const lines: string[] = [
    '',
    palette.bold(`Env drift (${drift.envFile} vs ${drift.exampleFile}):`),
  ];
  if (hasMissing) {
    const preview = drift.missingInExample.slice(0, 8).join(', ');
    const more =
      drift.missingInExample.length > 8
        ? ` (+${drift.missingInExample.length - 8} more)`
        : '';
    lines.push(
      `  ${palette.yellow('Missing in example:')} ${preview}${more}`,
    );
  }
  if (hasSuspicious) {
    lines.push(
      `  ${palette.red('Suspicious values in example:')} ${drift.suspiciousValuesInExample.join(', ')}`,
    );
  }
  return lines;
}

export function formatScanTerminal(
  result: ScanResult,
  options: { color?: boolean; quiet?: boolean } = {},
): string {
  const palette = createPalette(Boolean(options.color));
  const quiet = Boolean(options.quiet);
  const lines: string[] = [];

  if (!quiet) {
    lines.push(
      `${palette.bold(`agent-guard v${result.version}`)} ${palette.dim('— offline AI agent secret & config audit')}`,
    );
    lines.push('');
  }

  if (result.findings.length === 0) {
    const { filesScanned, durationMs } = result.summary;
    const cleanMsg = `✓ No secrets or AI agent config leaks found (${filesScanned} ${pluralize(filesScanned, 'file')} scanned in ${durationMs}ms).`;
    lines.push(palette.green(cleanMsg));

    if (!quiet && result.envDrift) {
      lines.push(...formatEnvDrift(result.envDrift, palette));
    }
    const visibleWarnings = selectScanWarnings(result.warnings, quiet);
    if (visibleWarnings.length > 0) {
      lines.push(...formatWarnings(visibleWarnings, palette));
    }
    const shellHistoryTip = formatShellHistoryTip(result, quiet, palette);
    if (shellHistoryTip) {
      lines.push(shellHistoryTip);
    }
    return `${lines.join('\n')}\n`;
  }

  const { sections, hasCollapsedGroups } = buildDisplaySections(result.findings);

  for (let g = 0; g < sections.length; g += 1) {
    const group = sections[g];
    if (!group) {
      continue;
    }
    lines.push(palette.bold(group.label));

    for (const entry of group.items) {
      const { finding, remediation, collapsedFileCount } = entry;
      const badge = formatSeverityBadge(finding.severity, palette);
      const loc = palette.dim(formatLocation(finding));
      const ruleId = palette.cyan(finding.ruleId.padEnd(11, ' '));
      const commitTag = finding.gitCommit
        ? ` ${palette.dim(`[commit ${finding.gitCommit}]`)}`
        : '';
      const headlineMessage =
        collapsedFileCount !== undefined
          ? `${finding.message.replace(/\.$/, '')} ${palette.dim(`— in ${collapsedFileCount} files (${finding.file}, +${collapsedFileCount - 1} more)`)}`
          : finding.message;
      lines.push(`  ${badge}  ${loc}${ruleId} ${headlineMessage}${commitTag}`);

      if (finding.maskedMatch) {
        lines.push(`            ${palette.dim('Match:')}  ${palette.yellow(finding.maskedMatch)}`);
      }
      if (finding.maskedSnippet) {
        lines.push(`            ${palette.dim('Line:')}   ${palette.dim(finding.maskedSnippet)}`);
      }
      if (remediation) {
        const autoTag =
          finding.autoFixable && !remediation.includes('agent-guard fix')
            ? ' (auto-fixable via `agent-guard fix`)'
            : '';
        lines.push(`            ${palette.dim('Fix:')}    ${remediation}${palette.green(autoTag)}`);
      }
    }

    if (g < sections.length - 1) {
      lines.push('');
    }
  }

  if (!quiet && result.envDrift) {
    lines.push(...formatEnvDrift(result.envDrift, palette));
  }

  const visibleWarnings = selectScanWarnings(result.warnings, quiet);
  if (visibleWarnings.length > 0) {
    lines.push(...formatWarnings(visibleWarnings, palette));
  }

  const { total, bySeverity, filesScanned, durationMs, autoFixableCount } = result.summary;
  lines.push('');
  const summaryLine = `Found ${total} ${pluralize(total, 'issue')} (${bySeverity.critical} critical, ${bySeverity.high} high, ${bySeverity.medium} medium, ${bySeverity.low} low) across ${filesScanned} ${pluralize(filesScanned, 'file')} in ${durationMs}ms.`;
  lines.push(palette.bold(summaryLine));

  if (!quiet && hasCollapsedGroups) {
    lines.push(
      palette.dim(
        'Note: Repeated findings across multiple shell-history/transcript files were grouped above (pass --json for every file location).',
      ),
    );
  }

  if (!quiet && autoFixableCount > 0) {
    const verb = autoFixableCount === 1 ? 'issue is' : 'issues are';
    lines.push(
      palette.cyan(
        `Tip: ${autoFixableCount} ${verb} auto-fixable. Run 'agent-guard fix --dry-run' to preview or 'agent-guard harden' to add deny rules.`,
      ),
    );
  }

  const shellHistoryTip = formatShellHistoryTip(result, quiet, palette);
  if (shellHistoryTip) {
    lines.push(shellHistoryTip);
  }

  return `${lines.join('\n')}\n`;
}

export function formatFixTerminal(
  result: FixResult,
  options: { color?: boolean } = {},
): string {
  const palette = createPalette(Boolean(options.color));
  const lines: string[] = [];

  const modeLabel = result.dryRun ? 'fix (dry-run)' : 'fix';
  lines.push(`${palette.bold(`agent-guard v${result.version}`)} ${palette.dim(`— ${modeLabel}`)}`);
  lines.push('');

  if (result.actions.length === 0) {
    lines.push(palette.green('✓ No auto-fixable issues found.'));
    if (result.skippedFindings > 0) {
      const verb = result.skippedFindings === 1 ? 'requires' : 'require';
      lines.push(
        palette.dim(
          `${result.skippedFindings} non-auto-fixable ${pluralize(result.skippedFindings, 'finding')} ${verb} manual review.`,
        ),
      );
    }
    if (result.warnings.length > 0) {
      lines.push(...formatWarnings(result.warnings, palette));
    }
    return `${lines.join('\n')}\n`;
  }

  for (const action of result.actions) {
    const statusBadge = action.applied
      ? palette.green('[APPLIED]')
      : palette.yellow('[PLANNED]');
    const kindTag = palette.dim(`(${formatFixKindLabel(action.kind)})`);
    lines.push(`${statusBadge} ${palette.bold(action.file)} ${palette.cyan(action.ruleId)} ${kindTag} — ${action.description}`);
    if (action.beforeMasked) {
      lines.push(`  ${palette.dim('Before:')} ${palette.red(action.beforeMasked)}`);
    }
    if (action.afterMasked) {
      lines.push(`  ${palette.dim('After:')}  ${palette.green(action.afterMasked)}`);
    }
    if (action.backupPath) {
      lines.push(`  ${palette.dim('Backup:')} ${palette.cyan(action.backupPath)}`);
    }
  }

  if (result.warnings.length > 0) {
    lines.push(...formatWarnings(result.warnings, palette));
  }

  lines.push('');
  const { planned, applied, backupsCreated } = result.summary;
  if (result.dryRun) {
    lines.push(
      palette.bold(
        `Dry-run: ${planned} ${pluralize(planned, 'fix', 'fixes')} planned (0 files modified).`,
      ),
    );
  } else {
    const backupNote =
      backupsCreated > 0
        ? `, ${backupsCreated} ${pluralize(backupsCreated, 'backup')} created`
        : '';
    lines.push(
      palette.bold(
        `Applied ${applied} of ${planned} ${pluralize(planned, 'fix', 'fixes')}${backupNote}.`,
      ),
    );
    if (backupsCreated > 0) {
      lines.push(
        palette.dim(
          'Backups are stored outside the working tree (.git/agent-guard-backups/ or ~/.agent-guard/backups/) so raw secrets cannot be committed.',
        ),
      );
    }
  }

  if (result.skippedFindings > 0) {
    const verb = result.skippedFindings === 1 ? 'requires' : 'require';
    lines.push(
      palette.dim(
        `${result.skippedFindings} additional ${pluralize(result.skippedFindings, 'finding')} ${verb} manual remediation.`,
      ),
    );
  }

  return `${lines.join('\n')}\n`;
}

export function formatHardenTerminal(
  result: HardenResult,
  options: { color?: boolean } = {},
): string {
  const palette = createPalette(Boolean(options.color));
  const lines: string[] = [];

  const modeLabel = result.dryRun ? 'harden (dry-run)' : 'harden';
  lines.push(`${palette.bold(`agent-guard v${result.version}`)} ${palette.dim(`— ${modeLabel}`)}`);
  lines.push(palette.dim(`Tools: ${result.tools.join(', ')}`));
  lines.push('');

  for (const action of result.actions) {
    let badge: string;
    if (action.kind === 'noop') {
      badge = palette.green('[OK]    ');
    } else if (action.kind === 'create') {
      badge = action.applied ? palette.green('[CREATE]') : palette.yellow('[CREATE]');
    } else {
      badge = action.applied ? palette.cyan('[UPDATE]') : palette.yellow('[UPDATE]');
    }

    lines.push(`${badge} ${palette.bold(action.file)} — ${action.description}`);
    if (action.addedEntries.length > 0) {
      const count = action.addedEntries.length;
      const preview = action.addedEntries.slice(0, 5).join(', ');
      const more = count > 5 ? ` (+${count - 5} more)` : '';
      lines.push(`         ${palette.dim(`+${count} ${pluralize(count, 'entry', 'entries')}:`)} ${preview}${more}`);
    }
  }

  if (result.envDrift) {
    lines.push(...formatEnvDrift(result.envDrift, palette));
  }

  if (result.warnings.length > 0) {
    lines.push(...formatWarnings(result.warnings, palette));
  }

  const changed = result.actions.filter((a) => a.kind !== 'noop').length;
  lines.push('');
  if (changed === 0) {
    lines.push(palette.green('✓ Repository is already hardened (no changes needed).'));
  } else if (result.dryRun) {
    lines.push(
      palette.bold(
        `Dry-run: ${changed} ${pluralize(changed, 'file')} would be created or updated.`,
      ),
    );
  } else {
    lines.push(
      palette.green(
        `✓ Hardened ${changed} ${pluralize(changed, 'file')}.`,
      ),
    );
  }

  return `${lines.join('\n')}\n`;
}

export function formatHookTerminal(
  result: HookResult,
  options: { color?: boolean } = {},
): string {
  const palette = createPalette(Boolean(options.color));
  const lines: string[] = [];

  let badge: string;
  switch (result.status) {
    case 'installed':
    case 'chained':
    case 'already-installed':
    case 'uninstalled':
      badge = palette.green(`[${result.status.toUpperCase()}]`);
      break;
    case 'not-installed':
      badge = palette.yellow('[NOT-INSTALLED]');
      break;
    case 'conflict':
    case 'not-git-repo':
      badge = palette.red(`[${result.status.toUpperCase()}]`);
      break;
  }

  lines.push(`${badge} ${result.message}`);
  if (result.hookPath) {
    lines.push(`  ${palette.dim('Hook:')}   ${result.hookPath}`);
  }
  if (result.backupPath) {
    lines.push(`  ${palette.dim('Backup:')} ${result.backupPath}`);
  }

  return `${lines.join('\n')}\n`;
}
