export * from './types.js';

export {
  RULE_REGISTRY,
  computeFindingId,
  detectSecretsInCommand,
  detectSecretsInLine,
  detectSecretsInText,
  extractSecretValueFromMatch,
  getAllRules,
  getRuleById,
  isLikelyFalsePositive,
  maskLineSnippet,
  maskSecret,
  shannonEntropy,
} from './detectors/index.js';

export {
  analyzeEnvDrift,
  discoverGlobalTargets,
  discoverLocalTargets,
  getGitTrackedFiles,
  isBinaryBuffer,
  isGitIgnored,
  isHardcodedMcpEnvSecret,
  loadIgnoreConfig,
  parseJsonc,
  resolveGitDir,
  resolveGitHooksDir,
  resolveGitRoot,
  safeReadTextFile,
  scan,
  stripJsonComments,
  toPosixRelative,
} from './scanners/index.js';

export { fix, harden, manageHook } from './remediate/index.js';

export {
  formatFixTerminal,
  formatHardenTerminal,
  formatHookTerminal,
  formatJson,
  formatSarif,
  formatScanTerminal,
  runCli,
} from './cli/run.js';
