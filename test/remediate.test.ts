import assert from 'node:assert/strict';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fix, harden, manageHook } from '../src/remediate/index.js';
import { SYNTHETIC, createTempDir, initGitRepo, runGit, sampleCursorMcpJsonc } from './fixtures.js';

describe('fix remediation', () => {
  it('dry-run plans actions without modifying files', async () => {
    const tmp = createTempDir();
    try {
      const key = SYNTHETIC.anthropicKey();
      const original = JSON.stringify(
        {
          permissions: {
            allow: [`Bash(curl -H "x-api-key: ${key}" https://api.anthropic.com/v1/messages)`],
          },
        },
        null,
        2,
      );
      const file = tmp.write('.claude/settings.local.json', original);

      const res = await fix({ targetPath: tmp.dir, dryRun: true });
      assert.equal(res.dryRun, true);
      assert.ok(res.summary.planned >= 1);
      assert.equal(res.summary.applied, 0);
      assert.equal(readFileSync(file, 'utf8'), original);
      assert.equal(existsSync(`${file}.bak`), false);
      assert.ok(!JSON.stringify(res).includes(key), 'dry-run result must not leak raw secret');
    } finally {
      tmp.cleanup();
    }
  });

  it('default fix removes leaked Claude allowlist entries, writes backup out-of-tree, preserves CRLF, and masks beforeMasked', async () => {
    const tmp = createTempDir();
    const backupDir = createTempDir('agent-guard-backups-');
    try {
      const key = SYNTHETIC.anthropicKey();
      const pem = SYNTHETIC.pemPrivateKeyBlock();
      const rawJson = JSON.stringify(
        {
          permissions: {
            allow: [
              'Bash(npm test)',
              `Bash(ANTHROPIC_API_KEY=${key} npm run start)`,
              `Bash(echo "${pem}")`,
            ],
          },
        },
        null,
        2,
      ).replace(/\n/g, '\r\n');
      const file = tmp.write('.claude/settings.local.json', rawJson);

      const res = await fix({ targetPath: tmp.dir, yes: true, backupDir: backupDir.dir });
      assert.equal(res.dryRun, false);
      assert.ok(res.summary.applied >= 2);
      assert.ok(res.summary.backupsCreated >= 1);
      assert.equal(existsSync(`${file}.bak`), false, 'Backup must NOT be written in working tree');
      const backupPath = res.actions.find((a) => a.backupPath)?.backupPath;
      assert.ok(backupPath && existsSync(backupPath), 'Expected out-of-tree backup file to exist');
      assert.ok(
        realpathSync.native(path.resolve(backupPath)).startsWith(realpathSync.native(path.resolve(backupDir.dir))),
        `Expected backup in backupDir, got ${backupPath}`,
      );

      const updated = readFileSync(file, 'utf8');
      assert.ok(updated.includes('\r\n'), 'Should preserve CRLF line endings');
      assert.ok(!updated.includes(key), 'Raw secret should be removed from file');
      assert.ok(updated.includes('Bash(npm test)'), 'Clean allowlist entry should be preserved');
      assert.ok(!updated.includes('PRIVATE KEY-----'), 'PEM allowlist entry should be removed');

      const removeActions = res.actions.filter((a) => a.kind === 'claude-allowlist-remove');
      assert.ok(removeActions.length >= 2, `Expected >= 2 claude-allowlist-remove actions, got ${removeActions.length}`);
      for (const action of removeActions) {
        assert.ok(!action.beforeMasked.includes(key), 'beforeMasked must not leak raw key');
      }
      assert.ok(!JSON.stringify(res).includes(key), 'FixResult must not leak raw key');
    } finally {
      tmp.cleanup();
      backupDir.cleanup();
    }
  });

  it('parameterizes Claude allowlist secret when parameterizeAllowlist: true is passed', async () => {
    const tmp = createTempDir();
    const backupDir = createTempDir('agent-guard-backups-');
    try {
      const key = SYNTHETIC.anthropicKey();
      const pem = SYNTHETIC.pemPrivateKeyBlock();
      const rawJson = JSON.stringify(
        {
          permissions: {
            allow: [
              'Bash(npm test)',
              `Bash(ANTHROPIC_API_KEY=${key} npm run start)`,
              `Bash(echo "${pem}")`,
            ],
          },
        },
        null,
        2,
      );
      const file = tmp.write('.claude/settings.local.json', rawJson);

      const res = await fix({
        targetPath: tmp.dir,
        yes: true,
        parameterizeAllowlist: true,
        backupDir: backupDir.dir,
      });
      assert.equal(res.dryRun, false);
      assert.ok(res.summary.applied >= 2);
      const updated = readFileSync(file, 'utf8');
      assert.ok(!updated.includes(key), 'Raw secret should be removed from file');
      assert.ok(updated.includes('$ANTHROPIC_API_KEY'), 'Should parameterize with $ANTHROPIC_API_KEY');
      assert.ok(!updated.includes('PRIVATE KEY-----'), 'PEM allowlist entry should still be removed');

      const paramAction = res.actions.find((a) => a.kind === 'claude-allowlist-parameterize');
      const removeAction = res.actions.find((a) => a.kind === 'claude-allowlist-remove');
      assert.ok(paramAction, 'Expected claude-allowlist-parameterize action');
      assert.ok(removeAction, 'Expected claude-allowlist-remove action');
      assert.ok(!paramAction.beforeMasked.includes(key), 'beforeMasked must not leak raw key');
      assert.ok(!JSON.stringify(res).includes(key), 'FixResult must not leak raw key');
    } finally {
      tmp.cleanup();
      backupDir.cleanup();
    }
  });

  it('parameterizes hardcoded MCP env and args secrets with ${env:KEY} and emits COMMENTS_STRIPPED', async () => {
    const tmp = createTempDir();
    const backupDir = createTempDir('agent-guard-backups-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      const cliToken = SYNTHETIC.cliToken();
      const file = tmp.write('.cursor/mcp.json', sampleCursorMcpJsonc(ghToken, cliToken));

      const res = await fix({ targetPath: tmp.dir, yes: true, backupDir: backupDir.dir });
      assert.ok(res.summary.applied >= 2);
      assert.ok(res.actions.some((a) => a.kind === 'mcp-env-parameterize'));
      assert.ok(res.actions.some((a) => a.kind === 'mcp-arg-parameterize'));
      assert.ok(
        res.warnings.some((w) => w.code === 'COMMENTS_STRIPPED'),
        `Expected COMMENTS_STRIPPED warning, got: ${JSON.stringify(res.warnings)}`,
      );

      const updated = readFileSync(file, 'utf8');
      assert.ok(!updated.includes(ghToken));
      assert.ok(!updated.includes(cliToken));
      assert.ok(updated.includes('${env:GITHUB_TOKEN}'));
      assert.ok(!JSON.stringify(res).includes(ghToken));
      assert.ok(!JSON.stringify(res).includes(cliToken));
    } finally {
      tmp.cleanup();
      backupDir.cleanup();
    }
  });

  it('Bug #1: .mcp.json uses ${GITHUB_TOKEN}, .cursor/mcp.json uses ${env:GITHUB_TOKEN}, claude_desktop_config.json skipped', async () => {
    const tmp = createTempDir();
    const home = createTempDir('agent-guard-home-');
    try {
      const ghToken1 = SYNTHETIC.githubToken();
      const ghToken2 = SYNTHETIC.githubToken();
      const ghToken3 = SYNTHETIC.githubToken();

      const claudeMcp = tmp.write(
        '.mcp.json',
        JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: ghToken1 } } } }, null, 2),
      );
      const cursorMcp = tmp.write(
        '.cursor/mcp.json',
        JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: ghToken2 } } } }, null, 2),
      );
      const desktopCfg = home.write(
        '.config/Claude/claude_desktop_config.json',
        JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: ghToken3 } } } }, null, 2),
      );

      const res = await fix({
        targetPath: tmp.dir,
        yes: true,
        global: true,
        homeDir: home.dir,
      });

      assert.ok(readFileSync(claudeMcp, 'utf8').includes('${GITHUB_TOKEN}'));
      assert.ok(!readFileSync(claudeMcp, 'utf8').includes('${env:GITHUB_TOKEN}'));
      assert.ok(readFileSync(cursorMcp, 'utf8').includes('${env:GITHUB_TOKEN}'));
      assert.ok(
        readFileSync(desktopCfg, 'utf8').includes(ghToken3),
        'claude_desktop_config.json must be skipped and untouched by fix',
      );
      assert.ok(
        res.skippedFindings >= 1,
        `Skipped claude_desktop_config.json findings should be recorded in skippedFindings (got ${res.skippedFindings})`,
      );
    } finally {
      tmp.cleanup();
      home.cleanup();
    }
  });

  it('Bug #2: fix --yes in a git repo leaves zero untracked .bak files and stores backup in .git/agent-guard-backups/', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const ghToken = SYNTHETIC.githubToken();
      const mcpFile = tmp.write(
        '.mcp.json',
        JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: ghToken } } } }, null, 2),
      );

      const res = await fix({ targetPath: tmp.dir, yes: true });
      assert.ok(res.summary.backupsCreated >= 1);
      assert.equal(existsSync(`${mcpFile}.bak`), false, 'No working-tree .bak file allowed');

      const status = runGit(tmp.dir, ['status', '--short']);
      assert.ok(!status.includes('.bak'), `git status must not contain .bak, got: ${status}`);

      const backupPath = res.actions.find((a) => a.backupPath)?.backupPath;
      assert.ok(backupPath && existsSync(backupPath));
      const normalized = backupPath.replace(/\\/g, '/');
      assert.ok(
        normalized.includes('.git/agent-guard-backups/'),
        `Expected backup inside .git/agent-guard-backups/, got: ${normalized}`,
      );
    } finally {
      tmp.cleanup();
    }
  });

  it('Bug #3: LOG_PASSTHROUGH in .mcp.json produces 0 fix actions and leaves file untouched', async () => {
    const tmp = createTempDir();
    try {
      const original = JSON.stringify(
        {
          mcpServers: {
            logger: {
              command: 'node',
              args: ['server.js'],
              env: { LOG_PASSTHROUGH: 'stdout-and-stderr-v2' },
            },
          },
        },
        null,
        2,
      );
      const file = tmp.write('.mcp.json', original);

      const res = await fix({ targetPath: tmp.dir, yes: true });
      assert.equal(res.actions.length, 0, `Expected 0 actions, got: ${JSON.stringify(res.actions)}`);
      assert.equal(readFileSync(file, 'utf8'), original);
    } finally {
      tmp.cleanup();
    }
  });

  it('preserves 4-space indentation on JSONC rewrite and emits COMMENTS_STRIPPED', async () => {
    const tmp = createTempDir();
    const backupDir = createTempDir('agent-guard-backups-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      const jsonc = [
        '{',
        '    // 4-space indented config',
        '    "mcpServers": {',
        '        "github": {',
        '            "env": {',
        `                "GITHUB_TOKEN": "${ghToken}"`,
        '            }',
        '        }',
        '    }',
        '}',
        '',
      ].join('\n');
      const file = tmp.write('.mcp.json', jsonc);

      const res = await fix({ targetPath: tmp.dir, yes: true, backupDir: backupDir.dir });
      assert.ok(res.warnings.some((w) => w.code === 'COMMENTS_STRIPPED'));
      const updated = readFileSync(file, 'utf8');
      assert.ok(updated.includes('\n    "mcpServers": {'), 'Expected 4-space indentation preserved');
      assert.ok(updated.includes('${GITHUB_TOKEN}'));
    } finally {
      tmp.cleanup();
      backupDir.cleanup();
    }
  });

  it('fixes ~/.claude.json projects.<path>.mcpServers with ${VAR} syntax', async () => {
    const project = createTempDir();
    const home = createTempDir('agent-guard-claude-home-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      const file = home.write(
        '.claude.json',
        JSON.stringify(
          {
            projects: {
              '/tmp/my-app': {
                mcpServers: {
                  github: { env: { GITHUB_TOKEN: ghToken } },
                },
              },
            },
          },
          null,
          2,
        ),
      );

      const res = await fix({
        targetPath: project.dir,
        yes: true,
        global: true,
        homeDir: home.dir,
      });
      assert.ok(res.summary.applied >= 1);
      const updated = readFileSync(file, 'utf8');
      assert.ok(!updated.includes(ghToken));
      assert.ok(updated.includes('${GITHUB_TOKEN}'));
      assert.ok(!updated.includes('${env:GITHUB_TOKEN}'));
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('fixes MCP headers and url secrets (mcp-header-parameterize, mcp-url-parameterize)', async () => {
    const tmp = createTempDir();
    const backupDir = createTempDir('agent-guard-backups-');
    try {
      const headerToken = SYNTHETIC.bearerToken();
      const urlToken = SYNTHETIC.cliToken();
      const file = tmp.write(
        '.mcp.json',
        JSON.stringify(
          {
            mcpServers: {
              remote: {
                url: `https://mcp.example.com/sse?api_key=${urlToken}`,
                headers: {
                  Authorization: `Bearer ${headerToken}`,
                },
              },
            },
          },
          null,
          2,
        ),
      );

      const res = await fix({ targetPath: tmp.dir, yes: true, backupDir: backupDir.dir });
      assert.ok(
        res.actions.some((a) => a.kind === 'mcp-header-parameterize'),
        `Expected mcp-header-parameterize action, got: ${res.actions.map((a) => a.kind).join(', ')}`,
      );
      assert.ok(
        res.actions.some((a) => a.kind === 'mcp-url-parameterize'),
        `Expected mcp-url-parameterize action, got: ${res.actions.map((a) => a.kind).join(', ')}`,
      );
      const updated = readFileSync(file, 'utf8');
      assert.ok(!updated.includes(headerToken));
      assert.ok(!updated.includes(urlToken));
    } finally {
      tmp.cleanup();
      backupDir.cleanup();
    }
  });

  it('Bonus: fix adds !.env.sample and !.env.template alongside !.env.example to .gitignore', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      tmp.write('.claude/settings.local.json', JSON.stringify({ permissions: { allow: [] } }));
      tmp.write('.gitignore', 'node_modules/\n');

      await fix({ targetPath: tmp.dir, yes: true });
      const gitignore = readFileSync(path.join(tmp.dir, '.gitignore'), 'utf8');
      assert.ok(gitignore.includes('!.env.example'));
      assert.ok(gitignore.includes('!.env.sample'));
      assert.ok(gitignore.includes('!.env.template'));
    } finally {
      tmp.cleanup();
    }
  });

  it('fix --global skips shell history (~/.zsh_history and ~/.zsh_sessions/*.history) without inflating skippedFindings', async () => {
    const project = createTempDir();
    const home = createTempDir('agent-guard-history-home-');
    try {
      const key1 = SYNTHETIC.anthropicKey();
      const key2 = SYNTHETIC.githubToken();
      home.write(
        '.zsh_history',
        `: 1700000000:0;curl -H "x-api-key: ${key1}" https://api.anthropic.com/v1/messages\n`,
      );
      home.write('.zsh_sessions/SESSION1.history', `GITHUB_TOKEN=${key2} gh auth status\n`);

      const res = await fix({
        targetPath: project.dir,
        global: true,
        dryRun: true,
        homeDir: home.dir,
        env: {},
      });
      assert.equal(res.actions.length, 0, `Expected 0 actions, got: ${JSON.stringify(res.actions)}`);
      assert.equal(
        res.skippedFindings,
        0,
        `Expected skippedFindings === 0 when secrets exist only in shell history, got ${res.skippedFindings}`,
      );
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });
});

describe('harden', () => {
  it('creates .claude/settings.json, .gitignore, .cursorignore, and .codeiumignore and is idempotent', async () => {
    const tmp = createTempDir();
    try {
      const first = await harden({
        targetPath: tmp.dir,
        tools: ['claude', 'cursor', 'windsurf', 'codex'],
      });
      assert.ok(first.actions.some((a) => a.kind === 'create' || a.kind === 'update'));

      const claudeSettings = JSON.parse(
        readFileSync(path.join(tmp.dir, '.claude', 'settings.json'), 'utf8'),
      ) as { permissions: { deny: string[] } };
      assert.ok(claudeSettings.permissions.deny.includes('Read(.env)'));
      assert.ok(
        !claudeSettings.permissions.deny.some((d) => d.includes('.env.example')),
        '.env.example must remain readable',
      );

      const gitignore = readFileSync(path.join(tmp.dir, '.gitignore'), 'utf8');
      assert.ok(gitignore.includes('.claude/settings.local.json'));
      assert.ok(gitignore.includes('.env'));
      assert.ok(gitignore.includes('!.env.example'));
      assert.ok(gitignore.includes('!.env.sample'));
      assert.ok(gitignore.includes('!.env.template'));
      assert.ok(gitignore.includes('.codex/auth.json'));

      const cursorIgnore = readFileSync(path.join(tmp.dir, '.cursorignore'), 'utf8');
      assert.ok(cursorIgnore.includes('.env'));
      assert.ok(cursorIgnore.includes('!.env.example'));

      const windsurfIgnore = readFileSync(path.join(tmp.dir, '.codeiumignore'), 'utf8');
      assert.ok(windsurfIgnore.includes('.env'));

      // Second run must be completely idempotent (all noop)
      const second = await harden({
        targetPath: tmp.dir,
        tools: ['claude', 'cursor', 'windsurf', 'codex'],
      });
      assert.ok(second.actions.length > 0);
      assert.ok(
        second.actions.every((a) => a.kind === 'noop'),
        `Expected all noop on second run, got: ${second.actions.map((a) => `${a.file}:${a.kind}`).join(', ')}`,
      );
    } finally {
      tmp.cleanup();
    }
  });

  it('omits Bash(env)/Bash(printenv*) by default and includes them with strict: true', async () => {
    const tmpDefault = createTempDir();
    const tmpStrict = createTempDir();
    try {
      await harden({ targetPath: tmpDefault.dir, tools: ['claude'] });
      const defaultSettings = JSON.parse(
        readFileSync(path.join(tmpDefault.dir, '.claude', 'settings.json'), 'utf8'),
      ) as { permissions: { deny: string[] } };
      assert.ok(!defaultSettings.permissions.deny.includes('Bash(env)'));
      assert.ok(!defaultSettings.permissions.deny.some((r) => r.startsWith('Bash(printenv')));

      await harden({ targetPath: tmpStrict.dir, tools: ['claude'], strict: true });
      const strictSettings = JSON.parse(
        readFileSync(path.join(tmpStrict.dir, '.claude', 'settings.json'), 'utf8'),
      ) as { permissions: { deny: string[] } };
      assert.ok(strictSettings.permissions.deny.includes('Bash(env)'));
      assert.ok(strictSettings.permissions.deny.some((r) => r.startsWith('Bash(printenv')));
    } finally {
      tmpDefault.cleanup();
      tmpStrict.cleanup();
    }
  });

  it('harden preserves 4-space indentation and emits COMMENTS_STRIPPED on JSONC settings', async () => {
    const tmp = createTempDir();
    try {
      const jsonc = [
        '{',
        '    // existing comment',
        '    "permissions": {',
        '        "deny": []',
        '    }',
        '}',
        '',
      ].join('\n');
      const file = tmp.write('.claude/settings.json', jsonc);

      const res = await harden({
        targetPath: tmp.dir,
        tools: ['claude'],
      });
      assert.ok(
        res.warnings?.some((w) => w.code === 'COMMENTS_STRIPPED'),
        `Expected COMMENTS_STRIPPED warning in harden, got: ${JSON.stringify(res.warnings)}`,
      );
      const updated = readFileSync(file, 'utf8');
      assert.ok(updated.includes('\n    "permissions": {'), 'Expected 4-space indentation preserved');
    } finally {
      tmp.cleanup();
    }
  });

  it('harden treats AGENTS.md as cross-agent (not Codex-only) and denies custom .env.* files', async () => {
    const tmp = createTempDir();
    try {
      tmp.write('AGENTS.md', '# Agents\n');
      tmp.write('.env.hetzner', 'HETZNER_TOKEN=dummy\n');
      tmp.write('.env.mail-credentials', 'SMTP_PASS=dummy\n');
      tmp.write('.env.example', 'HETZNER_TOKEN=replace-with-token\n');

      const res = await harden({ targetPath: tmp.dir });
      assert.deepEqual(res.tools, ['claude', 'cursor', 'codex']);
      assert.ok(existsSync(path.join(tmp.dir, '.claude', 'settings.json')));
      assert.ok(existsSync(path.join(tmp.dir, '.cursorignore')));

      const settings = JSON.parse(
        readFileSync(path.join(tmp.dir, '.claude', 'settings.json'), 'utf8'),
      ) as { permissions: { deny: string[] } };
      assert.ok(settings.permissions.deny.includes('Read(.env.hetzner)'));
      assert.ok(settings.permissions.deny.includes('Edit(.env.hetzner)'));
      assert.ok(settings.permissions.deny.includes('Read(.env.mail-credentials)'));
      assert.ok(settings.permissions.deny.includes('Edit(.env.mail-credentials)'));
      assert.ok(
        !settings.permissions.deny.some((rule) => rule.includes('.env.example')),
        '.env.example must remain readable',
      );

      // Idempotent on second run
      const second = await harden({ targetPath: tmp.dir });
      assert.ok(second.actions.every((a) => a.kind === 'noop'));
    } finally {
      tmp.cleanup();
    }
  });
});

describe('manageHook', () => {
  it('returns not-git-repo outside a git repository', async () => {
    const tmp = createTempDir();
    try {
      const res = await manageHook({ targetPath: tmp.dir, action: 'install' });
      assert.equal(res.status, 'not-git-repo');
    } finally {
      tmp.cleanup();
    }
  });

  it('installs, reports status, detects already-installed, and uninstalls cleanly', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);

      const initialStatus = await manageHook({ targetPath: tmp.dir, action: 'status' });
      assert.equal(initialStatus.status, 'not-installed');

      const installed = await manageHook({ targetPath: tmp.dir, action: 'install' });
      assert.equal(installed.status, 'installed');
      assert.ok(installed.hookPath && existsSync(installed.hookPath));
      const installedContent = readFileSync(installed.hookPath, 'utf8');
      assert.ok(
        installedContent.includes('npm i -g @lostbee/agent-guard'),
        'Hook fallback hint must reference scoped @lostbee/agent-guard package',
      );
      assert.ok(
        !installedContent.includes("npm i -g agent-guard'"),
        'Hook fallback hint must not reference unscoped agent-guard package',
      );

      const statusAfter = await manageHook({ targetPath: tmp.dir, action: 'status' });
      assert.equal(statusAfter.status, 'installed');

      const again = await manageHook({ targetPath: tmp.dir, action: 'install' });
      assert.equal(again.status, 'already-installed');

      const uninstalled = await manageHook({ targetPath: tmp.dir, action: 'uninstall' });
      assert.equal(uninstalled.status, 'uninstalled');
      assert.equal(existsSync(installed.hookPath), false);
    } finally {
      tmp.cleanup();
    }
  });

  it('Bug #4: chains onto #!/bin/sh hook with exit 0 BEFORE exit 0 with || exit $? and restores exact original', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const originalHook = '#!/bin/sh\necho ok\nexit 0\n';
      const hookPath = tmp.write('.git/hooks/pre-commit', originalHook);

      const chained = await manageHook({ targetPath: tmp.dir, action: 'install' });
      assert.equal(chained.status, 'chained');
      const content = readFileSync(hookPath, 'utf8');
      assert.ok(content.startsWith('#!/bin/sh\n'), 'Shebang must stay on line 1');
      assert.ok(content.includes('agent-guard scan --staged'), 'agent-guard command missing');
      assert.ok(content.includes('|| exit $?'), 'Expected explicit || exit $? guard');
      const guardIdx = content.indexOf('agent-guard scan --staged');
      const exitIdx = content.indexOf('\nexit 0\n');
      assert.ok(guardIdx > 0 && exitIdx > guardIdx, 'agent-guard block must appear BEFORE exit 0');

      const uninstalled = await manageHook({ targetPath: tmp.dir, action: 'uninstall' });
      assert.equal(uninstalled.status, 'uninstalled');
      assert.equal(existsSync(hookPath), true, 'Original hook should be preserved');
      const restored = readFileSync(hookPath, 'utf8');
      assert.equal(restored, originalHook, 'Uninstall must restore exact original hook');
    } finally {
      tmp.cleanup();
    }
  });

  it('refuses unknown hook without --force and backs up + replaces with --force', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const unknownHook = '#!/usr/bin/env python3\nprint("custom")\n';
      const hookPath = tmp.write('.git/hooks/pre-commit', unknownHook);

      const conflict = await manageHook({ targetPath: tmp.dir, action: 'install' });
      assert.equal(conflict.status, 'conflict');
      assert.equal(readFileSync(hookPath, 'utf8'), unknownHook);

      const forced = await manageHook({ targetPath: tmp.dir, action: 'install', force: true });
      assert.equal(forced.status, 'installed');
      assert.ok(forced.backupPath && existsSync(forced.backupPath));
      assert.equal(readFileSync(forced.backupPath, 'utf8'), unknownHook);
      assert.ok(readFileSync(hookPath, 'utf8').includes('agent-guard scan --staged'));
    } finally {
      tmp.cleanup();
    }
  });
});
