import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fix, harden, manageHook } from '../src/remediate/index.js';
import { SYNTHETIC, createTempDir, initGitRepo, sampleCursorMcpJsonc } from './fixtures.js';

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

  it('parameterizes Claude allowlist secret, removes PEM entry, creates .bak, preserves CRLF, and masks beforeMasked', async () => {
    const tmp = createTempDir();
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

      const res = await fix({ targetPath: tmp.dir, yes: true });
      assert.equal(res.dryRun, false);
      assert.ok(res.summary.applied >= 2);
      assert.ok(res.summary.backupsCreated >= 1);
      assert.equal(existsSync(`${file}.bak`), true);

      const updated = readFileSync(file, 'utf8');
      assert.ok(updated.includes('\r\n'), 'Should preserve CRLF line endings');
      assert.ok(!updated.includes(key), 'Raw secret should be removed from file');
      assert.ok(updated.includes('$ANTHROPIC_API_KEY'), 'Should parameterize with $ANTHROPIC_API_KEY');
      assert.ok(!updated.includes('PRIVATE KEY-----'), 'PEM allowlist entry should be removed');

      const paramAction = res.actions.find((a) => a.kind === 'claude-allowlist-parameterize');
      const removeAction = res.actions.find((a) => a.kind === 'claude-allowlist-remove');
      assert.ok(paramAction, 'Expected claude-allowlist-parameterize action');
      assert.ok(removeAction, 'Expected claude-allowlist-remove action');
      assert.ok(!paramAction.beforeMasked.includes(key), 'beforeMasked must not leak raw key');
      assert.ok(!JSON.stringify(res).includes(key), 'FixResult must not leak raw key');
    } finally {
      tmp.cleanup();
    }
  });

  it('parameterizes hardcoded MCP env and args secrets with ${env:KEY}', async () => {
    const tmp = createTempDir();
    try {
      const ghToken = SYNTHETIC.githubToken();
      const cliToken = SYNTHETIC.cliToken();
      const file = tmp.write('.cursor/mcp.json', sampleCursorMcpJsonc(ghToken, cliToken));

      const res = await fix({ targetPath: tmp.dir, yes: true });
      assert.ok(res.summary.applied >= 2);
      assert.ok(res.actions.some((a) => a.kind === 'mcp-env-parameterize'));
      assert.ok(res.actions.some((a) => a.kind === 'mcp-arg-parameterize'));

      const updated = readFileSync(file, 'utf8');
      assert.ok(!updated.includes(ghToken));
      assert.ok(!updated.includes(cliToken));
      assert.ok(updated.includes('${env:GITHUB_TOKEN}'));
      assert.ok(!JSON.stringify(res).includes(ghToken));
      assert.ok(!JSON.stringify(res).includes(cliToken));
    } finally {
      tmp.cleanup();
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

  it('chains onto an existing POSIX #!/bin/sh hook and restores it on uninstall', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      const originalHook = '#!/bin/sh\necho "existing hook"\n';
      const hookPath = tmp.write('.git/hooks/pre-commit', originalHook);

      const chained = await manageHook({ targetPath: tmp.dir, action: 'install' });
      assert.equal(chained.status, 'chained');
      const content = readFileSync(hookPath, 'utf8');
      assert.ok(content.includes('echo "existing hook"'));
      assert.ok(content.includes('agent-guard scan --staged'));

      const uninstalled = await manageHook({ targetPath: tmp.dir, action: 'uninstall' });
      assert.equal(uninstalled.status, 'uninstalled');
      assert.equal(existsSync(hookPath), true, 'Original hook should be preserved');
      const restored = readFileSync(hookPath, 'utf8');
      assert.ok(restored.includes('echo "existing hook"'));
      assert.ok(!restored.includes('agent-guard pre-commit'));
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
