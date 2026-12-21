export const VERSION = '0.2.1';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export type Category = 'secret' | 'agent-config' | 'config-hygiene' | 'shell-history';

export type Confidence = 'high' | 'medium';

export type SourceKind =
  | 'claude-settings'
  | 'claude-desktop-config'
  | 'claude-transcript'
  | 'cursor-config'
  | 'codex-config'
  | 'windsurf-config'
  | 'mcp-config'
  | 'agent-instructions'
  | 'env-file'
  | 'gitignore'
  | 'git-staged'
  | 'git-history'
  | 'global-config'
  | 'shell-history'
  | 'other';

export interface RuleDefinition {
  id: string;
  name: string;
  provider: string;
  category: Category;
  defaultSeverity: Severity;
  description: string;
  remediation: string;
  suggestedEnvVar?: string;
  cwe?: string;
}

/**
 * Internal-only raw match produced by core-detectors before masking into a Finding.
 * Raw values MUST NEVER escape into Finding, stdout, JSON, or SARIF.
 */
export interface RawDetection {
  ruleId: string;
  ruleName: string;
  provider: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  line: number;          // 1-based
  column: number;        // 1-based inclusive
  endColumn: number;     // 1-based exclusive
  rawMatch: string;      // Sensitive! For internal hashing/parameterization only
  maskedMatch: string;
  maskedSnippet: string;
  message: string;
  remediation: string;
  suggestedEnvVar?: string;
}

export interface Finding {
  id: string;            // Deterministic 16-char hex fingerprint (never leaks raw secret)
  ruleId: string;
  ruleName: string;
  provider: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  file: string;          // Display path (repo-relative POSIX path, or ~/... for global/history)
  absolutePath: string;  // Resolved OS path (empty string if historical-only)
  sourceKind: SourceKind;
  line: number;          // 1-based
  column: number;        // 1-based inclusive
  endColumn: number;     // 1-based exclusive
  maskedMatch: string;   // ALWAYS masked
  maskedSnippet: string; // ALWAYS masked, <= 140 chars
  message: string;
  remediation: string;
  autoFixable: boolean;
  suggestedEnvVar?: string;
  jsonPath?: string;     // e.g. "permissions.allow[2]" or "mcpServers.github.env.GITHUB_TOKEN"
  gitCommit?: string;    // Short commit SHA when sourceKind === 'git-history'
  gitTracked?: boolean;
}

export type WarningCode =
  | 'PERMISSION_DENIED'
  | 'FILE_TOO_LARGE'
  | 'FILE_LIMIT_REACHED'
  | 'BINARY_SKIPPED'
  | 'INVALID_JSON'
  | 'COMMENTS_STRIPPED'
  | 'GIT_UNAVAILABLE'
  | 'GIT_ERROR'
  | 'NOT_GIT_REPO'
  | 'PATH_NOT_FOUND'
  | 'READ_ERROR';

export interface ScanWarning {
  code: WarningCode;
  file?: string;
  message: string;
}

export interface ScanTarget {
  absolutePath: string;
  displayPath: string;
  sourceKind: SourceKind;
  isGlobal?: boolean;
}

export interface EnvDriftReport {
  envFile: string;
  exampleFile: string;
  missingInExample: string[];
  missingInEnv: string[];
  suspiciousValuesInExample: string[];
}

export interface ScanOptions {
  targetPath: string;
  global?: boolean;
  staged?: boolean;
  shellHistory?: boolean;
  noShellHistory?: boolean;
  gitHistory?: boolean;
  transcripts?: boolean;
  noTranscripts?: boolean;
  maxTranscriptFiles?: number;
  maxTranscriptBytesPerFile?: number;
  maxCommits?: number;        // Default: 50
  maxFileSizeBytes?: number;  // Default: 1_048_576 (1 MiB)
  failOn?: Severity;          // Default: 'low'
  allFiles?: boolean;
  ignoreConfigPath?: string;
  homeDir?: string;           // Optional override for tests
  env?: Record<string, string | undefined>;
}

export interface ScanSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<Category, number>;
  filesScanned: number;
  filesSkipped: number;
  autoFixableCount: number;
  durationMs: number;
}

export interface ScanResult {
  version: string;
  scannedAt: string;
  rootPath: string;
  mode: {
    local: boolean;
    global: boolean;
    staged: boolean;
    shellHistory: boolean;
    gitHistory: boolean;
    transcripts: boolean;
  };
  findings: Finding[];
  warnings: ScanWarning[];
  envDrift?: EnvDriftReport;
  summary: ScanSummary;
}

export interface FixOptions {
  targetPath: string;
  dryRun?: boolean;
  yes?: boolean;
  noBackup?: boolean;
  parameterizeAllowlist?: boolean;
  backupDir?: string;
  global?: boolean;
  homeDir?: string;
  env?: Record<string, string | undefined>;
}

export type FixActionKind =
  | 'claude-allowlist-parameterize'
  | 'claude-allowlist-remove'
  | 'mcp-env-parameterize'
  | 'mcp-arg-parameterize'
  | 'mcp-header-parameterize'
  | 'mcp-url-parameterize'
  | 'gitignore-add';

export interface FixAction {
  file: string;
  absolutePath: string;
  kind: FixActionKind;
  description: string;
  beforeMasked: string;
  afterMasked: string;
  backupPath?: string;
  applied: boolean;
  ruleId: string;
}

export interface FixResult {
  version: string;
  dryRun: boolean;
  actions: FixAction[];
  skippedFindings: number;
  warnings: ScanWarning[];
  summary: {
    planned: number;
    applied: number;
    backupsCreated: number;
  };
}

export type HardenTool = 'claude' | 'cursor' | 'windsurf' | 'codex';

export interface HardenOptions {
  targetPath: string;
  dryRun?: boolean;
  tools?: HardenTool[];
  strict?: boolean;
}

export interface HardenAction {
  file: string;
  absolutePath: string;
  tool: HardenTool | 'git';
  kind: 'create' | 'update' | 'noop';
  addedEntries: string[];
  description: string;
  applied: boolean;
}

export interface HardenResult {
  version: string;
  dryRun: boolean;
  tools: HardenTool[];
  actions: HardenAction[];
  envDrift?: EnvDriftReport;
  warnings: ScanWarning[];
}

export type HookSubcommand = 'install' | 'uninstall' | 'status';

export interface HookOptions {
  targetPath: string;
  action: HookSubcommand;
  force?: boolean;
}

export type HookStatus =
  | 'installed'
  | 'chained'
  | 'already-installed'
  | 'uninstalled'
  | 'not-installed'
  | 'conflict'
  | 'not-git-repo';

export interface HookResult {
  version: string;
  action: HookSubcommand;
  status: HookStatus;
  hookPath?: string;
  backupPath?: string;
  message: string;
}

export interface DetectContext {
  filePath: string;
  sourceKind: SourceKind;
  isExampleFile?: boolean;
  isTestFile?: boolean;
}

export interface SafeReadResult {
  ok: boolean;
  content?: string;
  eol?: '\r\n' | '\n';
  hadBom?: boolean;
  warning?: ScanWarning;
}

export interface AgentGuardConfig {
  ignoreIds?: string[];
  ignorePaths?: string[];
  ignoreRules?: string[];
}

export interface CliIO {
  stdout: { write(chunk: string): boolean | void; isTTY?: boolean };
  stderr: { write(chunk: string): boolean | void; isTTY?: boolean };
  stdin?: NodeJS.ReadableStream & { isTTY?: boolean };
  cwd?: () => string;
  env?: Record<string, string | undefined>;
}
