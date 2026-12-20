import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  analyzeEnvDrift,
  discoverLocalTargets,
  parseJsonc,
  resolveGitRoot,
  safeReadTextFile,
  scan,
  stripJsonComments,
  toPosixRelative,
} from '../src/scanners/index.js';
import {
  SYNTHETIC,
  createTempDir,
  gitCommitAll,
  initGitRepo,
  runGit,
  sampleBashHistory,
  sampleClaudeMd,
  sampleClaudeSettingsLocal,
  sampleCursorMcpJsonc,
  sampleEnvFile,
  sampleFishHistory,
  samplePowerShellHistory,
  sampleZshHistory,
} from './fixtures.js';

describe('JSONC and file reading utilities', () => {
  it('strips line comments, block comments, and trailing commas while preserving newlines', () => {
    const raw = sampleCursorMcpJsonc(SYNTHETIC.githubToken(), SYNTHETIC.cliToken());
    const stripped = stripJsonComments(raw);
    assert.equal(stripped.split('\n').length, raw.split('\n').length);

    const parsed = parseJsonc<{ mcpServers: { github: { env: Record<string, string> } } }>(raw);
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal(parsed.value.mcpServers.github.env.SAFE_TOKEN, '${env:SAFE_TOKEN}');
    }
  });

  it('strips UTF-8 BOM and detects CRLF line endings', () => {
    const tmp = createTempDir();
    try {
      const file = tmp.write('bom.json', '\uFEFF{\r\n  "ok": true\r\n}\r\n');
      const res = safeReadTextFile(file);
      assert.equal(res.ok, true);
      assert.equal(res.hadBom, true);
      assert.equal(res.eol, '\r\n');
      assert.ok(res.content?.startsWith('{'));
    } finally {
      tmp.cleanup();
    }
  });

  it('skips binary files containing NUL bytes', () => {
    const tmp = createTempDir();
    try {
      const file = tmp.write('binary.bin', Buffer.from([0x41, 0x42, 0x00, 0x43]));
      const res = safeReadTextFile(file);
      assert.equal(res.ok, false);
      assert.equal(res.warning?.code, 'BINARY_SKIPPED');
    } finally {
      tmp.cleanup();
    }
  });

  it('skips files larger than maxBytes', () => {
    const tmp = createTempDir();
    try {
      const file = tmp.write('big.txt', 'a'.repeat(2048));
      const res = safeReadTextFile(file, 1024);
      assert.equal(res.ok, false);
      assert.equal(res.warning?.code, 'FILE_TOO_LARGE');
    } finally {
      tmp.cleanup();
    }
  });

  it('normalizes Windows-style paths to POSIX relative paths', () => {
    const root = path.resolve('repo');
    const nested = path.join(root, '.claude', 'settings.local.json');
    assert.equal(toPosixRelative(root, nested), '.claude/settings.local.json');
  });
});

describe('Local target discovery and config auditing', () => {
  it('discovers AI agent configs while skipping node_modules and dist', () => {
    const tmp = createTempDir();
    try {
      tmp.write('.claude/settings.local.json', '{}');
      tmp.write('.cursor/mcp.json', '{}');
      tmp.write('CLAUDE.md', '# Guide\n');
      tmp.write('AGENTS.md', '# Agents\n');
      tmp.write('.env.example', 'API_KEY=\n');
      tmp.write('node_modules/pkg/CLAUDE.md', '# Ignored\n');
      tmp.write('dist/CLAUDE.md', '# Ignored\n');

      const targets = discoverLocalTargets(tmp.dir);
      const display = targets.map((t) => t.displayPath);
      assert.ok(display.includes('.claude/settings.local.json'));
      assert.ok(display.includes('.cursor/mcp.json'));
      assert.ok(display.includes('CLAUDE.md'));
      assert.ok(display.includes('AGENTS.md'));
      assert.ok(display.includes('.env.example'));
      assert.ok(!display.some((p) => p.includes('node_modules')));
      assert.ok(!display.some((p) => p.startsWith('dist/')));
    } finally {
      tmp.cleanup();
    }
  });

  it('detects AG-CFG-001 in .claude/settings.local.json and AG-CFG-002 in JSONC mcp.json', async () => {
    const tmp = createTempDir();
    try {
      const anthropicKey = SYNTHETIC.anthropicKey();
      const githubToken = SYNTHETIC.githubToken();
      const cliToken = SYNTHETIC.cliToken();

      tmp.write('.claude/settings.local.json', sampleClaudeSettingsLocal(anthropicKey));
      tmp.write('.cursor/mcp.json', sampleCursorMcpJsonc(githubToken, cliToken));

      const result = await scan({ targetPath: tmp.dir });
      const cfg001 = result.findings.find((f) => f.ruleId === 'AG-CFG-001');
      assert.ok(cfg001, 'Expected AG-CFG-001');
      assert.equal(cfg001.autoFixable, true);
      assert.equal(cfg001.severity, 'critical');
      assert.ok(cfg001.jsonPath?.startsWith('permissions.allow['));

      const cfg002 = result.findings.filter((f) => f.ruleId === 'AG-CFG-002');
      assert.ok(cfg002.length >= 2, `Expected >= 2 AG-CFG-002 findings, got ${cfg002.length}`);
      assert.ok(cfg002.some((f) => f.jsonPath === 'mcpServers.github.env.GITHUB_TOKEN'));
      assert.ok(cfg002.some((f) => f.jsonPath?.startsWith('mcpServers.github.args[')));

      const serialized = JSON.stringify(result);
      assert.ok(!serialized.includes(anthropicKey), 'Must not leak anthropicKey');
      assert.ok(!serialized.includes(githubToken), 'Must not leak githubToken');
      assert.ok(!serialized.includes(cliToken), 'Must not leak cliToken');
    } finally {
      tmp.cleanup();
    }
  });

  it('falls back to text scanning on malformed JSON files', async () => {
    const tmp = createTempDir();
    try {
      const key = SYNTHETIC.anthropicKey();
      tmp.write('.claude/settings.local.json', `{ "broken": "${key}"`);

      const result = await scan({ targetPath: tmp.dir });
      assert.ok(
        result.warnings.some((w) => w.code === 'INVALID_JSON'),
        'Expected INVALID_JSON warning',
      );
      assert.ok(
        result.findings.some((f) => f.ruleId === 'AG-SEC-001'),
        'Expected fallback text detection for AG-SEC-001',
      );
      assert.ok(!JSON.stringify(result).includes(key));
    } finally {
      tmp.cleanup();
    }
  });

  it('masks ALL sibling secrets in multi-secret Claude allowlist entry and minified MCP JSON', async () => {
    const tmp = createTempDir();
    try {
      const anthropicKey = SYNTHETIC.anthropicKey();
      const dbUri = SYNTHETIC.databaseUri();
      const ghToken = SYNTHETIC.githubToken();
      const openaiKey = SYNTHETIC.openaiKey();

      tmp.write(
        '.claude/settings.local.json',
        JSON.stringify(
          {
            permissions: {
              allow: [
                `Bash(ANTHROPIC_API_KEY=${anthropicKey} DATABASE_URL=${dbUri} npm run migrate)`,
              ],
            },
          },
          null,
          2,
        ),
      );
      // Minified single-line mcp.json with two distinct secrets on line 1
      tmp.write(
        '.cursor/mcp.json',
        JSON.stringify({
          mcpServers: {
            gh: { env: { GITHUB_TOKEN: ghToken } },
            ai: { env: { OPENAI_API_KEY: openaiKey } },
          },
        }),
      );

      const result = await scan({ targetPath: tmp.dir });
      const claudeFindings = result.findings.filter(
        (f) => f.file === '.claude/settings.local.json' && f.ruleId === 'AG-CFG-001',
      );
      assert.ok(claudeFindings.length >= 2, `Expected >= 2 Claude findings, got ${claudeFindings.length}`);
      for (const f of claudeFindings) {
        assert.ok(!f.maskedSnippet.includes(anthropicKey), 'Claude snippet leaked anthropicKey');
        assert.ok(!f.maskedSnippet.includes(dbUri), 'Claude snippet leaked dbUri');
      }

      const mcpFindings = result.findings.filter(
        (f) => f.file === '.cursor/mcp.json' && f.ruleId === 'AG-CFG-002',
      );
      assert.ok(mcpFindings.length >= 2, `Expected >= 2 MCP findings, got ${mcpFindings.length}`);
      for (const f of mcpFindings) {
        assert.ok(!f.maskedSnippet.includes(ghToken), 'MCP snippet leaked ghToken');
        assert.ok(!f.maskedSnippet.includes(openaiKey), 'MCP snippet leaked openaiKey');
      }
    } finally {
      tmp.cleanup();
    }
  });
});

describe('Git hygiene and .env behavior', () => {
  it('emits AG-HYG-001 when .claude/settings.local.json is tracked in git', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      tmp.write('.claude/settings.local.json', JSON.stringify({ permissions: { allow: [] } }));
      gitCommitAll(tmp.dir, 'track local settings');

      const result = await scan({ targetPath: tmp.dir });
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-HYG-001'));
    } finally {
      tmp.cleanup();
    }
  });

  it('emits AG-HYG-002 when .claude/settings.local.json is unignored in git', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      tmp.write('.gitignore', 'node_modules/\n');
      gitCommitAll(tmp.dir, 'initial');
      tmp.write('.claude/settings.local.json', JSON.stringify({ permissions: { allow: [] } }));

      const result = await scan({ targetPath: tmp.dir });
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-HYG-002'));
    } finally {
      tmp.cleanup();
    }
  });

  it('emits AG-HYG-004 without spamming secret findings for gitignored .env', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      tmp.write('.gitignore', '.env\n.claude/settings.local.json\n');
      tmp.write('.claude/settings.json', JSON.stringify({ permissions: { allow: [] } }));
      tmp.write(
        '.env',
        sampleEnvFile({
          ANTHROPIC_API_KEY: SYNTHETIC.anthropicKey(),
          OPENAI_API_KEY: SYNTHETIC.openaiKey(),
          GITHUB_TOKEN: SYNTHETIC.githubToken(),
        }),
      );
      gitCommitAll(tmp.dir, 'initial');

      const result = await scan({ targetPath: tmp.dir });
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-HYG-004'));
      assert.ok(!result.findings.some((f) => f.ruleId === 'AG-HYG-003'));
      const envSecretFindings = result.findings.filter(
        (f) => f.file === '.env' && f.category === 'secret',
      );
      assert.equal(envSecretFindings.length, 0, 'Should not spam secret findings for gitignored .env');
    } finally {
      tmp.cleanup();
    }
  });

  it('emits AG-HYG-003 and secret findings for git-tracked .env', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const key = SYNTHETIC.anthropicKey();
      tmp.write('.env', sampleEnvFile({ ANTHROPIC_API_KEY: key }));
      gitCommitAll(tmp.dir, 'oops committed env');

      const result = await scan({ targetPath: tmp.dir });
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-HYG-003'));
      assert.ok(result.findings.some((f) => f.file === '.env' && f.ruleId === 'AG-SEC-001'));
      assert.ok(!JSON.stringify(result).includes(key));
    } finally {
      tmp.cleanup();
    }
  });

  it('emits AG-HYG-005 for real secret in .env.example and produces envDrift report', async () => {
    const tmp = createTempDir();
    try {
      const leaked = SYNTHETIC.githubToken();
      tmp.write(
        '.env',
        sampleEnvFile({
          GITHUB_TOKEN: SYNTHETIC.githubToken(),
          ONLY_IN_ENV: 'dev-val',
        }),
      );
      tmp.write(
        '.env.example',
        sampleEnvFile({
          GITHUB_TOKEN: leaked,
          ONLY_IN_EXAMPLE: 'placeholder',
        }),
      );

      const drift = analyzeEnvDrift(tmp.dir);
      assert.ok(drift, 'Expected envDrift report');
      assert.ok(drift.missingInExample.includes('ONLY_IN_ENV'));
      assert.ok(drift.missingInEnv.includes('ONLY_IN_EXAMPLE'));

      const result = await scan({ targetPath: tmp.dir });
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-HYG-005'));
      assert.ok(!JSON.stringify(result).includes(leaked));
    } finally {
      tmp.cleanup();
    }
  });

  it('works cleanly on non-git directories without git-tracking false alarms', async () => {
    const tmp = createTempDir();
    try {
      assert.equal(resolveGitRoot(tmp.dir), null);
      tmp.write('CLAUDE.md', sampleClaudeMd());
      tmp.write('.claude/settings.local.json', JSON.stringify({ permissions: { allow: [] } }));

      const result = await scan({ targetPath: tmp.dir });
      assert.equal(result.findings.length, 0);
      assert.ok(!result.warnings.some((w) => w.code === 'NOT_GIT_REPO'));

      const stagedResult = await scan({ targetPath: tmp.dir, staged: true });
      assert.ok(stagedResult.warnings.some((w) => w.code === 'NOT_GIT_REPO'));
    } finally {
      tmp.cleanup();
    }
  });
});

describe('Global configs, shell history, staged, and git history', () => {
  it('scans global configs under provided homeDir', async () => {
    const project = createTempDir();
    const home = createTempDir('agent-guard-home-');
    try {
      const token = SYNTHETIC.githubToken();
      home.write(
        '.cursor/mcp.json',
        JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: token } } } }),
      );

      const result = await scan({ targetPath: project.dir, global: true, homeDir: home.dir });
      assert.equal(result.mode.global, true);
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-CFG-002' && f.file.startsWith('~/')));
      assert.ok(!JSON.stringify(result).includes(token));
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('scans Bash, Zsh, Fish, and PowerShell history files', async () => {
    const project = createTempDir();
    const home = createTempDir('agent-guard-hist-');
    try {
      const bashKey = SYNTHETIC.anthropicKey();
      const zshKey = SYNTHETIC.bearerToken();
      const fishKey = SYNTHETIC.githubToken();
      const psKey = SYNTHETIC.openaiKey();

      home.write('.bash_history', sampleBashHistory(bashKey));
      home.write('.zsh_history', sampleZshHistory(zshKey));
      home.write('.local/share/fish/fish_history', sampleFishHistory(fishKey));
      const appData = path.join(home.dir, 'AppData', 'Roaming');
      home.write(
        'AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt',
        samplePowerShellHistory(psKey),
      );
      home.write(
        '.local/share/powershell/PSReadLine/ConsoleHost_history.txt',
        samplePowerShellHistory(psKey),
      );

      const result = await scan({
        targetPath: project.dir,
        shellHistory: true,
        homeDir: home.dir,
        env: { APPDATA: appData, XDG_DATA_HOME: path.join(home.dir, '.local', 'share') },
      });

      assert.equal(result.mode.shellHistory, true);
      const histFindings = result.findings.filter((f) => f.sourceKind === 'shell-history');
      assert.ok(histFindings.length >= 4, `Expected >= 4 shell-history findings, got ${histFindings.length}`);

      const serialized = JSON.stringify(result);
      for (const secret of [bashKey, zshKey, fishKey, psKey]) {
        assert.ok(!serialized.includes(secret), 'Shell history scan must not leak raw secret');
      }
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('scans staged files via --staged', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      tmp.write('README.md', '# Hello\n');
      gitCommitAll(tmp.dir, 'init');

      const key = SYNTHETIC.anthropicKey();
      tmp.write('.env', sampleEnvFile({ ANTHROPIC_API_KEY: key }));
      runGit(tmp.dir, ['add', '.env']);

      const result = await scan({ targetPath: tmp.dir, staged: true });
      assert.equal(result.mode.staged, true);
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-HYG-003'));
      assert.ok(result.findings.some((f) => f.ruleId === 'AG-SEC-001'));
      assert.ok(!JSON.stringify(result).includes(key));
    } finally {
      tmp.cleanup();
    }
  });

  it('scans recent commits via --git-history', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const key = SYNTHETIC.anthropicKey();
      tmp.write('CLAUDE.md', sampleClaudeMd(key));
      gitCommitAll(tmp.dir, 'add secret in claude.md');

      // Remove secret in a subsequent commit
      tmp.write('CLAUDE.md', sampleClaudeMd());
      gitCommitAll(tmp.dir, 'remove secret');

      const result = await scan({ targetPath: tmp.dir, gitHistory: true, maxCommits: 20 });
      assert.equal(result.mode.gitHistory, true);
      const histFinding = result.findings.find(
        (f) => f.sourceKind === 'git-history' && f.ruleId === 'AG-SEC-001',
      );
      assert.ok(histFinding, 'Expected git-history finding for removed secret');
      assert.ok(histFinding.gitCommit && histFinding.gitCommit.length >= 4);
      assert.ok(!JSON.stringify(result).includes(key));
    } finally {
      tmp.cleanup();
    }
  });
});
