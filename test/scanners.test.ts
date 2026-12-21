import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  analyzeEnvDrift,
  discoverGlobalTargets,
  discoverLocalTargets,
  discoverTranscriptTargets,
  parseJsonc,
  resolveGitRoot,
  safeReadTextFile,
  scan,
  scanClaudeTranscripts,
  stripJsonComments,
  toPosixRelative,
} from '../src/scanners/index.js';
import { discoverShellHistoryTargets, scanShellHistory } from '../src/scanners/shell-history.js';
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

  it('emits AG-HYG-004 for custom .env.* files even when no .claude/ or .cursor/ folder exists', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      tmp.write('.gitignore', '.env.*\n');
      tmp.write('AGENTS.md', '# Agents\n');
      tmp.write('.env.hetzner', 'HETZNER_TOKEN=dummy\n');
      tmp.write('.env.mail-credentials', 'SMTP_PASS=dummy\n');
      gitCommitAll(tmp.dir, 'initial');

      const before = await scan({ targetPath: tmp.dir });
      const hyg004 = before.findings.filter((f) => f.ruleId === 'AG-HYG-004');
      assert.equal(
        hyg004.length,
        1,
        `Expected AG-HYG-004 for unprotected .env.hetzner/.env.mail-credentials, got: ${JSON.stringify(before.findings)}`,
      );
      assert.ok(hyg004[0]?.message.includes('.env.hetzner'));
      assert.ok(hyg004[0]?.message.includes('.env.mail-credentials'));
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
      const hyg005 = result.findings.find((f) => f.ruleId === 'AG-HYG-005');
      assert.ok(hyg005, 'Expected AG-HYG-005 finding');
      assert.equal(hyg005.severity, 'high', 'Known provider key in .env.example should stay high severity');
      assert.ok(!JSON.stringify(result).includes(leaked));
    } finally {
      tmp.cleanup();
    }
  });

  it('keeps AG-HYG-005 medium for generic heuristic secrets and silent for replace-* placeholders in .env.example', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const genericSecret = SYNTHETIC.genericSecret();
      const openRouterKey = SYNTHETIC.openRouterKey();

      tmp.write(
        '.env.example',
        sampleEnvFile({
          TDB_OPENROUTER_API_KEY: 'replace-with-openrouter-key',
          ALT_OPENROUTER_KEY: 'openrouter-key-goes-here',
          GENERIC_API_KEY: genericSecret,
          REAL_OPENROUTER_API_KEY: openRouterKey,
        }),
      );
      runGit(tmp.dir, ['add', '.env.example']);

      for (const staged of [false, true]) {
        const result = await scan({ targetPath: tmp.dir, staged });
        const hyg005 = result.findings.filter((f) => f.ruleId === 'AG-HYG-005');
        assert.equal(
          hyg005.length,
          2,
          `Expected exactly 2 AG-HYG-005 findings (staged=${staged}), got: ${JSON.stringify(hyg005)}`,
        );

        const providerFinding = hyg005.find((f) => f.line === 4);
        const genericFinding = hyg005.find((f) => f.line === 3);
        assert.equal(providerFinding?.severity, 'high', 'Known provider format in .env.example must be high');
        assert.equal(genericFinding?.severity, 'medium', 'Generic heuristic match in .env.example must be medium');
        assert.ok(!JSON.stringify(result).includes(genericSecret));
        assert.ok(!JSON.stringify(result).includes(openRouterKey));
      }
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

describe('v0.2 security & audit regressions (scanners)', () => {
  it('Bug #1: audits claude_desktop_config.json with autoFixable: false and discovers across Windows/macOS/Linux', async () => {
    const project = createTempDir();
    const home = createTempDir('agent-guard-desktop-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      const desktopJson = JSON.stringify({
        mcpServers: {
          github: {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-github'],
            env: { GITHUB_TOKEN: ghToken },
          },
        },
      });

      const appData = path.join(home.dir, 'CustomAppData');
      const xdgConfig = path.join(home.dir, 'CustomXdgConfig');
      home.write('AppData/Roaming/Claude/claude_desktop_config.json', desktopJson);
      home.write('Library/Application Support/Claude/claude_desktop_config.json', desktopJson);
      home.write('.config/Claude/claude_desktop_config.json', desktopJson);
      home.write('CustomAppData/Claude/claude_desktop_config.json', desktopJson);
      home.write('CustomXdgConfig/Claude/claude_desktop_config.json', desktopJson);

      const discovered = discoverGlobalTargets(home.dir, {
        APPDATA: appData,
        XDG_CONFIG_HOME: xdgConfig,
      });
      const desktopPaths = discovered
        .filter((t) => t.sourceKind === 'claude-desktop-config')
        .map((t) => t.displayPath);
      assert.ok(desktopPaths.some((p) => p.includes('AppData/Roaming/Claude/claude_desktop_config.json')));
      assert.ok(
        desktopPaths.some((p) => p.includes('Library/Application Support/Claude/claude_desktop_config.json')),
      );
      assert.ok(desktopPaths.some((p) => p.includes('.config/Claude/claude_desktop_config.json')));
      assert.ok(desktopPaths.some((p) => p.includes('CustomAppData/Claude/claude_desktop_config.json')));
      assert.ok(desktopPaths.some((p) => p.includes('CustomXdgConfig/Claude/claude_desktop_config.json')));

      const result = await scan({
        targetPath: project.dir,
        global: true,
        homeDir: home.dir,
        env: { APPDATA: appData, XDG_CONFIG_HOME: xdgConfig },
      });
      const desktopFindings = result.findings.filter((f) =>
        f.file.endsWith('claude_desktop_config.json'),
      );
      assert.ok(desktopFindings.length >= 1, 'Expected findings for claude_desktop_config.json');
      assert.ok(
        desktopFindings.every((f) => f.autoFixable === false),
        'All claude_desktop_config.json findings must have autoFixable: false',
      );
      assert.ok(!JSON.stringify(result).includes(ghToken));
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('Bug #2: scans leftover working-tree .mcp.json.bak files', async () => {
    const tmp = createTempDir();
    try {
      const token = SYNTHETIC.githubToken();
      tmp.write(
        '.mcp.json.bak',
        JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: token } } } }),
      );
      const result = await scan({ targetPath: tmp.dir });
      assert.ok(
        result.findings.some((f) => f.file === '.mcp.json.bak'),
        'Expected leftover .mcp.json.bak to be scanned',
      );
      assert.ok(!JSON.stringify(result).includes(token));
    } finally {
      tmp.cleanup();
    }
  });

  it('Bug #3: LOG_PASSTHROUGH in .mcp.json produces 0 findings', async () => {
    const tmp = createTempDir();
    try {
      tmp.write(
        '.mcp.json',
        JSON.stringify({
          mcpServers: {
            logger: {
              command: 'node',
              args: ['server.js'],
              env: {
                LOG_PASSTHROUGH: 'stdout-and-stderr-v2',
              },
            },
          },
        }),
      );
      const result = await scan({ targetPath: tmp.dir });
      assert.equal(
        result.findings.length,
        0,
        `Expected 0 findings for LOG_PASSTHROUGH, got: ${JSON.stringify(result.findings)}`,
      );
    } finally {
      tmp.cleanup();
    }
  });

  it('Bug #5: --git-history finds committed secret with color.ui=always and streams past 11+ MiB commit', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      runGit(tmp.dir, ['config', '--local', 'color.ui', 'always']);

      const earlyKey = SYNTHETIC.anthropicKey();
      tmp.write('CLAUDE.md', sampleClaudeMd(earlyKey));
      gitCommitAll(tmp.dir, 'early secret commit');

      // Add an 11+ MiB CLAUDE.md commit to verify streaming past any 10 MiB buffer cap
      const largeContent = '# Large doc\n' + 'x'.repeat(11 * 1024 * 1024) + '\n';
      tmp.write('CLAUDE.md', largeContent);
      gitCommitAll(tmp.dir, 'large claude md commit');

      tmp.write('CLAUDE.md', sampleClaudeMd());
      gitCommitAll(tmp.dir, 'cleanup');

      const result = await scan({ targetPath: tmp.dir, gitHistory: true, maxCommits: 20 });
      const gitErrors = result.warnings.filter((w) => w.code === 'GIT_ERROR');
      assert.equal(gitErrors.length, 0, `Unexpected GIT_ERROR warnings: ${JSON.stringify(gitErrors)}`);

      const found = result.findings.find(
        (f) => f.sourceKind === 'git-history' && f.ruleId === 'AG-SEC-001',
      );
      assert.ok(found, 'Expected git-history finding past 11+ MiB commit with color.ui=always');
      assert.ok(!JSON.stringify(result).includes(earlyKey));
    } finally {
      tmp.cleanup();
    }
  });

  it('Bug #6: Finding.id is line-independent and independent of rawSecret when jsonPath is used', async () => {
    const tmpA = createTempDir();
    const tmpB = createTempDir();
    try {
      const key1 = SYNTHETIC.anthropicKey();
      const key2 = SYNTHETIC.anthropicOAuthKey();

      tmpA.write('CLAUDE.md', sampleClaudeMd(key1));
      tmpB.write('CLAUDE.md', '\n\n\n\n\n' + sampleClaudeMd(key1));

      const resA = await scan({ targetPath: tmpA.dir });
      const resB = await scan({ targetPath: tmpB.dir });
      const fA = resA.findings.find((f) => f.ruleId === 'AG-SEC-001');
      const fB = resB.findings.find((f) => f.ruleId === 'AG-SEC-001');
      assert.ok(fA && fB);
      assert.notEqual(fA.line, fB.line, 'Secret should be shifted down by 5 lines');
      assert.equal(fA.id, fB.id, 'Finding.id must remain identical across line shifts');

      tmpA.write(
        '.cursor/mcp.json',
        JSON.stringify({ mcpServers: { s: { env: { ANTHROPIC_API_KEY: key1 } } } }),
      );
      tmpB.write(
        '.cursor/mcp.json',
        JSON.stringify({ mcpServers: { s: { env: { ANTHROPIC_API_KEY: key2 } } } }),
      );

      const jsonA = await scan({ targetPath: tmpA.dir });
      const jsonB = await scan({ targetPath: tmpB.dir });
      const jfA = jsonA.findings.find((f) => f.jsonPath === 'mcpServers.s.env.ANTHROPIC_API_KEY');
      const jfB = jsonB.findings.find((f) => f.jsonPath === 'mcpServers.s.env.ANTHROPIC_API_KEY');
      assert.ok(jfA && jfB);
      assert.equal(jfA.id, jfB.id, 'Finding.id must be independent of rawSecret for same jsonPath');
    } finally {
      tmpA.cleanup();
      tmpB.cleanup();
    }
  });

  it('audits ~/.claude.json projects.<path>.mcpServers', async () => {
    const project = createTempDir();
    const home = createTempDir('agent-guard-claude-home-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      home.write(
        '.claude.json',
        JSON.stringify({
          projects: {
            '/tmp/my-app': {
              mcpServers: {
                github: {
                  command: 'npx',
                  args: ['-y', '@modelcontextprotocol/server-github'],
                  env: { GITHUB_TOKEN: ghToken },
                },
              },
            },
          },
        }),
      );

      const result = await scan({ targetPath: project.dir, global: true, homeDir: home.dir });
      const found = result.findings.find(
        (f) =>
          f.file === '~/.claude.json' &&
          f.jsonPath === 'projects./tmp/my-app.mcpServers.github.env.GITHUB_TOKEN',
      );
      assert.ok(
        found || result.findings.some((f) => f.file === '~/.claude.json' && f.jsonPath?.includes('mcpServers.github.env.GITHUB_TOKEN')),
        `Expected finding in ~/.claude.json projects.<path>.mcpServers, got: ${JSON.stringify(result.findings)}`,
      );
      assert.ok(!JSON.stringify(result).includes(ghToken));
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('audits .claude/{hooks,commands,agents} and MCP headers & url', async () => {
    const tmp = createTempDir();
    try {
      const slackWebhook = SYNTHETIC.slackWebhook();
      const deployKey = SYNTHETIC.openRouterKey();
      const reviewerKey = SYNTHETIC.groqKey();
      const headerToken = SYNTHETIC.bearerToken();
      const urlToken = SYNTHETIC.cliToken();

      tmp.write('.claude/hooks/notify.sh', `#!/bin/sh\ncurl -X POST ${slackWebhook}\n`);
      tmp.write('.claude/commands/deploy.md', `Use OPENROUTER_API_KEY=${deployKey}\n`);
      tmp.write('.claude/agents/reviewer.md', `GROQ_API_KEY=${reviewerKey}\n`);
      tmp.write(
        '.mcp.json',
        JSON.stringify({
          mcpServers: {
            remote: {
              url: `https://mcp.example.com/sse?api_key=${urlToken}`,
              headers: {
                Authorization: `Bearer ${headerToken}`,
              },
            },
          },
        }),
      );

      const result = await scan({ targetPath: tmp.dir });
      assert.ok(result.findings.some((f) => f.file === '.claude/hooks/notify.sh' && f.ruleId === 'AG-SEC-009'));
      assert.ok(result.findings.some((f) => f.file === '.claude/commands/deploy.md' && f.ruleId === 'AG-SEC-022'));
      assert.ok(result.findings.some((f) => f.file === '.claude/agents/reviewer.md' && f.ruleId === 'AG-SEC-023'));
      assert.ok(result.findings.some((f) => f.file === '.mcp.json' && f.jsonPath === 'mcpServers.remote.headers.Authorization'));
      assert.ok(result.findings.some((f) => f.file === '.mcp.json' && f.jsonPath === 'mcpServers.remote.url'));

      const serialized = JSON.stringify(result);
      for (const secret of [slackWebhook, deployKey, reviewerKey, headerToken, urlToken]) {
        assert.ok(!serialized.includes(secret), 'Scan output must not leak raw secret');
      }
    } finally {
      tmp.cleanup();
    }
  });

  it('does NOT flag global ~/.codex/auth.json as leaked tokens, while project-local .codex/auth.json IS flagged', async () => {
    const project = createTempDir();
    const home = createTempDir('agent-guard-codex-');
    try {
      const globalToken = SYNTHETIC.openaiKey();
      const localToken = SYNTHETIC.openaiKey();

      home.write('.codex/auth.json', JSON.stringify({ OPENAI_API_KEY: globalToken }));
      project.write('.codex/auth.json', JSON.stringify({ OPENAI_API_KEY: localToken }));

      const result = await scan({ targetPath: project.dir, global: true, homeDir: home.dir });
      const globalSecretFindings = result.findings.filter(
        (f) => f.file === '~/.codex/auth.json' && f.category === 'secret',
      );
      assert.equal(globalSecretFindings.length, 0, 'Global ~/.codex/auth.json must not be flagged as leaked tokens');

      const localSecretFindings = result.findings.filter(
        (f) => f.file === '.codex/auth.json' && f.category === 'secret',
      );
      assert.ok(localSecretFindings.length >= 1, 'Project-local .codex/auth.json MUST be flagged');
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('honors .agent-guard.json ignoreIds, ignorePaths, and ignoreRules', async () => {
    const tmp = createTempDir();
    try {
      const key = SYNTHETIC.anthropicKey();
      const gh = SYNTHETIC.githubToken();
      const groq = SYNTHETIC.groqKey();

      tmp.write('CLAUDE.md', sampleClaudeMd(key));
      tmp.write('.claude/commands/ignored.md', `GITHUB_TOKEN=${gh}\n`);
      tmp.write('AGENTS.md', `GROQ_API_KEY=${groq}\n`);

      const baseline = await scan({ targetPath: tmp.dir });
      const keyFinding = baseline.findings.find((f) => f.file === 'CLAUDE.md' && f.ruleId === 'AG-SEC-001');
      assert.ok(keyFinding, 'Baseline must detect CLAUDE.md key');

      tmp.write(
        '.agent-guard.json',
        JSON.stringify({
          ignoreIds: [keyFinding.id],
          ignorePaths: ['.claude/commands/ignored.md'],
          ignoreRules: ['AG-SEC-023'],
        }),
      );

      const filtered = await scan({ targetPath: tmp.dir });
      assert.equal(filtered.findings.length, 0, `Expected 0 findings after .agent-guard.json, got: ${JSON.stringify(filtered.findings)}`);
    } finally {
      tmp.cleanup();
    }
  });

  it('--all-files finds secrets in source files outside AI configs without flagging .astro optional chaining', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const key = SYNTHETIC.openRouterKey();
      tmp.write('src/app.ts', `export const key = "${key}";\n`);
      tmp.write(
        'src/components/ContextScalingAnatomy.astro',
        '---\nconst tokens = doc.variants?.L?.estimated_tokens;\n---\n<div>{tokens}</div>\n',
      );
      runGit(tmp.dir, ['add', 'src/components/ContextScalingAnatomy.astro']);

      const defaultScan = await scan({ targetPath: tmp.dir });
      assert.equal(defaultScan.findings.length, 0, 'Default scan should skip src/app.ts and .astro');

      const stagedScan = await scan({ targetPath: tmp.dir, staged: true });
      assert.equal(
        stagedScan.findings.length,
        0,
        `Staged .astro expression must produce 0 findings, got: ${JSON.stringify(stagedScan.findings)}`,
      );

      const allScan = await scan({ targetPath: tmp.dir, allFiles: true });
      assert.ok(
        allScan.findings.some((f) => f.file === 'src/app.ts' && f.ruleId === 'AG-SEC-022'),
        'Expected --all-files to detect secret in src/app.ts',
      );
      assert.ok(
        !allScan.findings.some((f) => f.file.endsWith('ContextScalingAnatomy.astro')),
        'Expected --all-files not to flag optional chaining in .astro',
      );
      assert.ok(!JSON.stringify(allScan).includes(key));
    } finally {
      tmp.cleanup();
    }
  });
});

describe('v0.2.0 macOS ~/.zsh_sessions/ and $SHELL_SESSION_DIR', () => {
  it('discovers .history and .historynew (case-insensitive) alongside ~/.zsh_history and $SHELL_SESSION_DIR', () => {
    const home = createTempDir('agent-guard-zsh-disc-');
    const customSessionDir = createTempDir('agent-guard-zsh-env-');
    try {
      home.write('.zsh_history', ': 1700000001:0;ls\n');
      home.write('.zsh_sessions/11111111-2222-3333-4444-555555555555.history', 'echo hi\n');
      home.write('.zsh_sessions/66666666-7777-8888-9999-000000000000.HISTORYNEW', 'echo new\n');
      home.write('.zsh_sessions/ignored.session', 'echo ignore\n');
      customSessionDir.write('AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE.History', 'echo custom\n');

      const targets = discoverShellHistoryTargets(home.dir, {
        SHELL_SESSION_DIR: customSessionDir.dir,
      });
      const display = targets.map((t) => t.displayPath);
      const abs = targets.map((t) => t.absolutePath);

      assert.ok(display.includes('~/.zsh_history'), 'Expected ~/.zsh_history');
      assert.ok(
        display.includes('~/.zsh_sessions/11111111-2222-3333-4444-555555555555.history'),
        'Expected .history session file',
      );
      assert.ok(
        display.includes('~/.zsh_sessions/66666666-7777-8888-9999-000000000000.HISTORYNEW'),
        'Expected case-insensitive .HISTORYNEW session file',
      );
      assert.ok(
        !display.some((p) => p.endsWith('ignored.session')),
        'Must ignore non-history .session files',
      );
      assert.ok(
        abs.some((p) => p.endsWith('AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE.History')),
        'Expected $SHELL_SESSION_DIR .History file',
      );
    } finally {
      home.cleanup();
      customSessionDir.cleanup();
    }
  });

  it('deduplicates repeated identical tokens per file while reporting distinct secrets', () => {
    const home = createTempDir('agent-guard-zsh-dedup-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      const anthropicKey = SYNTHETIC.anthropicKey();
      const lines = [
        ...Array.from({ length: 10 }, (_, i) => `: 17000000${i < 10 ? `0${i}` : i}:0;export GITHUB_TOKEN=${ghToken}`),
        `: 1700000099:0;export ANTHROPIC_API_KEY=${anthropicKey}`,
      ];
      home.write('.zsh_sessions/1111-aaaa.history', lines.join('\n') + '\n');

      const result = scanShellHistory({ homeDir: home.dir });
      assert.equal(result.findings.length, 2, `Expected 2 deduped findings, got ${result.findings.length}`);
      assert.equal(
        result.findings.filter((f) => f.ruleId === 'AG-SEC-006').length,
        1,
        'Same GitHub token exported 10 times in one file must yield 1 finding',
      );
      assert.equal(
        result.findings.filter((f) => f.ruleId === 'AG-SEC-001').length,
        1,
        'Second distinct Anthropic key in the same file must yield a 2nd finding',
      );

      const serialized = JSON.stringify(result);
      assert.ok(!serialized.includes(ghToken), 'Must not leak raw GitHub token');
      assert.ok(!serialized.includes(anthropicKey), 'Must not leak raw Anthropic key');
      for (const f of result.findings) {
        assert.ok(!f.maskedMatch.includes(ghToken));
        assert.ok(!f.maskedMatch.includes(anthropicKey));
        assert.ok(!f.maskedSnippet.includes(ghToken));
        assert.ok(!f.maskedSnippet.includes(anthropicKey));
      }
    } finally {
      home.cleanup();
    }
  });
});

describe('v0.2.0 Claude Code session transcripts (~/.claude/projects/**/*.jsonl)', () => {
  it('detects user text, tool_use.Bash.command, tool_result webhook, and subagent transcripts with strict masking', async () => {
    const home = createTempDir('agent-guard-transcripts-');
    try {
      const anthropicKey = SYNTHETIC.anthropicKey();
      const ghToken = SYNTHETIC.githubToken();
      const slackWebhook = SYNTHETIC.slackWebhook();
      const subagentKey = SYNTHETIC.openRouterKey();

      const mainSessionLines = [
        JSON.stringify({
          type: 'user',
          uuid: 'u-1',
          message: { role: 'user', content: `Here is my key: ${anthropicKey}` },
        }),
        JSON.stringify({
          type: 'assistant',
          uuid: 'a-1',
          message: {
            role: 'assistant',
            content: [
              {
                type: 'tool_use',
                name: 'Bash',
                input: { command: `curl -H "Authorization: token ${ghToken}" https://api.github.com/user` },
              },
            ],
          },
        }),
        JSON.stringify({
          type: 'user',
          uuid: 'u-2',
          message: {
            role: 'user',
            content: [
              {
                type: 'tool_result',
                tool_use_id: 'tu-1',
                content: `Posted to ${slackWebhook}`,
              },
            ],
          },
        }),
      ];
      home.write('.claude/projects/demo-app/session-1.jsonl', mainSessionLines.join('\n') + '\n');
      home.write(
        '.claude/projects/demo-app/subagents/agent-sub1.jsonl',
        JSON.stringify({
          type: 'user',
          message: { role: 'user', content: `OPENROUTER_API_KEY=${subagentKey}` },
        }) + '\n',
      );

      const discovered = discoverTranscriptTargets(home.dir);
      assert.equal(discovered.targets.length, 2, 'Expected main + subagent transcript discovery');

      const result = await scanClaudeTranscripts({ homeDir: home.dir });
      assert.equal(result.filesScanned, 2);

      assert.ok(
        result.findings.some((f) => f.ruleId === 'AG-SEC-001' && f.sourceKind === 'claude-transcript'),
        'Expected Anthropic key in user message',
      );
      assert.ok(
        result.findings.some(
          (f) =>
            f.ruleId === 'AG-SEC-006' &&
            f.jsonPath === 'tool_use.Bash.command' &&
            f.sourceKind === 'claude-transcript',
        ),
        'Expected GitHub PAT with jsonPath === tool_use.Bash.command',
      );
      assert.ok(
        result.findings.some(
          (f) =>
            f.ruleId === 'AG-SEC-009' &&
            f.jsonPath?.startsWith('tool_result.') &&
            f.sourceKind === 'claude-transcript',
        ),
        'Expected Slack webhook in tool_result',
      );
      assert.ok(
        result.findings.some(
          (f) =>
            f.ruleId === 'AG-SEC-022' &&
            f.file.includes('subagents/agent-sub1.jsonl'),
        ),
        'Expected OpenRouter key in subagent transcript',
      );
      assert.ok(result.findings.every((f) => f.autoFixable === false));

      const serialized = JSON.stringify(result);
      for (const secret of [anthropicKey, ghToken, slackWebhook, subagentKey]) {
        assert.ok(!serialized.includes(secret), 'Transcript scan must not leak raw secret');
      }
      for (const f of result.findings) {
        assert.equal('rawMatch' in f, false);
        for (const secret of [anthropicKey, ghToken, slackWebhook, subagentKey]) {
          assert.ok(!f.maskedMatch.includes(secret));
          assert.ok(!f.maskedSnippet.includes(secret));
        }
      }
    } finally {
      home.cleanup();
    }
  });

  it('deduplicates the same key repeated across 5 turns in one JSONL file to 1 finding', async () => {
    const home = createTempDir('agent-guard-transcript-dedup-');
    try {
      const key = SYNTHETIC.anthropicKey();
      const lines = Array.from({ length: 5 }, (_, i) =>
        JSON.stringify({
          type: 'user',
          uuid: `turn-${i}`,
          message: { role: 'user', content: `Turn ${i}: ANTHROPIC_API_KEY=${key}` },
        }),
      );
      home.write('.claude/projects/demo/repeat.jsonl', lines.join('\n') + '\n');

      const result = await scanClaudeTranscripts({ homeDir: home.dir });
      assert.equal(result.findings.length, 1, `Expected 1 deduped finding, got ${result.findings.length}`);
      assert.equal(result.findings[0]?.ruleId, 'AG-SEC-001');
      assert.ok(!JSON.stringify(result).includes(key));
    } finally {
      home.cleanup();
    }
  });

  it('skips a 200 KiB base64 image block with 0 false positives and fast runtime', async () => {
    const home = createTempDir('agent-guard-transcript-img-');
    try {
      // Deterministic pseudo-base64 payload (~200 KiB)
      const chunk = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
      const base64Data = chunk.repeat(Math.ceil((200 * 1024) / chunk.length)).slice(0, 200 * 1024);

      const line = JSON.stringify({
        type: 'user',
        message: {
          role: 'user',
          content: [
            {
              type: 'image',
              source: {
                type: 'base64',
                media_type: 'image/png',
                data: base64Data,
              },
            },
          ],
        },
      });
      home.write('.claude/projects/demo/image.jsonl', line + '\n');

      const start = Date.now();
      const result = await scanClaudeTranscripts({ homeDir: home.dir });
      const elapsedMs = Date.now() - start;

      assert.equal(result.findings.length, 0, '200 KiB base64 image block must produce 0 findings');
      assert.ok(elapsedMs < 5000, `Expected fast image skip, took ${elapsedMs}ms`);
    } finally {
      home.cleanup();
    }
  });

  it('tail-streams a transcript exceeding maxBytesPerFile, emits FILE_TOO_LARGE, and detects secret in tail', async () => {
    const home = createTempDir('agent-guard-transcript-tail-');
    try {
      const tailKey = SYNTHETIC.anthropicKey();
      const paddingLines = Array.from({ length: 40 }, (_, i) =>
        JSON.stringify({
          type: 'user',
          message: { role: 'user', content: `filler message ${i} ${'lorem ipsum '.repeat(10)}` },
        }),
      );
      const tailLine = JSON.stringify({
        type: 'user',
        message: { role: 'user', content: `last turn key=${tailKey}` },
      });
      home.write('.claude/projects/demo/large.jsonl', [...paddingLines, tailLine].join('\n') + '\n');

      const result = await scanClaudeTranscripts({ homeDir: home.dir, maxBytesPerFile: 1024 });
      assert.ok(
        result.warnings.some((w) => w.code === 'FILE_TOO_LARGE'),
        `Expected FILE_TOO_LARGE warning, got: ${JSON.stringify(result.warnings)}`,
      );
      assert.ok(
        result.findings.some((f) => f.ruleId === 'AG-SEC-001'),
        'Expected secret in transcript tail to be detected',
      );
      assert.ok(!JSON.stringify(result).includes(tailKey));
    } finally {
      home.cleanup();
    }
  });

  it('respects global / noTranscripts / transcripts scan modes and .agent-guard.json ignoreIds', async () => {
    const project = createTempDir('agent-guard-tr-proj-');
    const home = createTempDir('agent-guard-tr-home-');
    try {
      const key = SYNTHETIC.anthropicKey();
      home.write(
        '.claude/projects/demo/s1.jsonl',
        JSON.stringify({
          type: 'user',
          message: { role: 'user', content: `ANTHROPIC_API_KEY=${key}` },
        }) + '\n',
      );

      // global: true -> includes transcripts
      const globalRes = await scan({ targetPath: project.dir, global: true, homeDir: home.dir });
      assert.equal(globalRes.mode.transcripts, true);
      const trFinding = globalRes.findings.find((f) => f.sourceKind === 'claude-transcript');
      assert.ok(trFinding, 'Expected transcript finding in global scan');

      // global: true, noTranscripts: true -> skips transcripts
      const noTrRes = await scan({
        targetPath: project.dir,
        global: true,
        noTranscripts: true,
        homeDir: home.dir,
      });
      assert.equal(noTrRes.mode.transcripts, false);
      assert.equal(
        noTrRes.findings.filter((f) => f.sourceKind === 'claude-transcript').length,
        0,
        'Expected no transcript findings when noTranscripts is true',
      );

      // transcripts: true standalone -> includes transcripts
      const standaloneRes = await scan({
        targetPath: project.dir,
        transcripts: true,
        homeDir: home.dir,
      });
      assert.equal(standaloneRes.mode.transcripts, true);
      assert.equal(
        standaloneRes.findings.filter((f) => f.sourceKind === 'claude-transcript').length,
        1,
      );

      // .agent-guard.json ignoreIds silences transcript finding cleanly
      project.write('.agent-guard.json', JSON.stringify({ ignoreIds: [trFinding.id] }));
      const ignoredRes = await scan({
        targetPath: project.dir,
        transcripts: true,
        homeDir: home.dir,
      });
      assert.equal(
        ignoredRes.findings.filter((f) => f.sourceKind === 'claude-transcript').length,
        0,
        'Expected ignoreIds in .agent-guard.json to silence transcript finding',
      );
      assert.ok(!JSON.stringify(globalRes).includes(key));
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });
});
