import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { runCli } from '../src/cli/run.js';
import { VERSION } from '../src/types.js';
import type { CliIO, ScanResult } from '../src/types.js';
import {
  SYNTHETIC,
  createTempDir,
  initGitRepo,
  sampleClaudeMd,
  sampleClaudeSettingsLocal,
} from './fixtures.js';

interface CapturedCli {
  io: CliIO;
  stdout(): string;
  stderr(): string;
}

function createCapturedIO(cwd?: string, isTTY = false): CapturedCli {
  const outChunks: string[] = [];
  const errChunks: string[] = [];
  const io: CliIO = {
    stdout: {
      isTTY,
      write(chunk: string): boolean {
        outChunks.push(chunk);
        return true;
      },
    },
    stderr: {
      isTTY,
      write(chunk: string): boolean {
        errChunks.push(chunk);
        return true;
      },
    },
    cwd: () => cwd ?? process.cwd(),
    env: { NO_COLOR: '1' },
  };
  return {
    io,
    stdout: () => outChunks.join(''),
    stderr: () => errChunks.join(''),
  };
}

describe('CLI help, version, and argument errors', () => {
  it('prints help and exits 0 for --help', async () => {
    const cap = createCapturedIO();
    const code = await runCli(['--help'], cap.io);
    assert.equal(code, 0);
    assert.ok(cap.stdout().includes('agent-guard scan'));
    assert.ok(cap.stdout().includes('agent-guard fix'));
    assert.ok(cap.stdout().includes('agent-guard harden'));
    assert.ok(cap.stdout().includes('agent-guard hook'));
  });

  it('prints version and exits 0 for --version', async () => {
    const cap = createCapturedIO();
    const code = await runCli(['--version'], cap.io);
    assert.equal(code, 0);
    assert.ok(cap.stdout().includes(VERSION));
  });

  it('exits 2 on unknown flag', async () => {
    const cap = createCapturedIO();
    const code = await runCli(['scan', '--definitely-not-a-flag'], cap.io);
    assert.equal(code, 2);
    assert.ok(cap.stderr().length > 0);
  });

  it('exits 2 when --json and --sarif are both specified', async () => {
    const tmp = createTempDir();
    try {
      const cap = createCapturedIO(tmp.dir);
      const code = await runCli(['scan', tmp.dir, '--json', '--sarif'], cap.io);
      assert.equal(code, 2);
      assert.ok(cap.stderr().length > 0);
    } finally {
      tmp.cleanup();
    }
  });

  it('exits 2 on missing target path', async () => {
    const cap = createCapturedIO();
    const code = await runCli(['scan', 'path/that/does/not/exist-agent-guard'], cap.io);
    assert.equal(code, 2);
    assert.ok(cap.stderr().length > 0);
  });
});

describe('CLI scan exit codes, --fail-on, --json, and --sarif', () => {
  it('exits 0 on a clean directory', async () => {
    const tmp = createTempDir();
    try {
      tmp.write('CLAUDE.md', sampleClaudeMd());
      const cap = createCapturedIO(tmp.dir);
      const code = await runCli(['scan', tmp.dir, '--no-color'], cap.io);
      assert.equal(code, 0);
      assert.ok(cap.stdout().toLowerCase().includes('no secrets'));
    } finally {
      tmp.cleanup();
    }
  });

  it('exits 1 when findings meet --fail-on and 0 when below --fail-on', async () => {
    const tmp = createTempDir();
    try {
      initGitRepo(tmp.dir);
      // Unignored .claude/settings.local.json without secrets emits AG-HYG-002 (high)
      tmp.write('.claude/settings.local.json', JSON.stringify({ permissions: { allow: [] } }));

      const capHigh = createCapturedIO(tmp.dir);
      const codeHigh = await runCli(['scan', tmp.dir, '--fail-on', 'high'], capHigh.io);
      assert.equal(codeHigh, 1);

      const capCritical = createCapturedIO(tmp.dir);
      const codeCritical = await runCli(['scan', tmp.dir, '--fail-on', 'critical'], capCritical.io);
      assert.equal(codeCritical, 0);
    } finally {
      tmp.cleanup();
    }
  });

  it('outputs valid JSON with zero raw secret leakage', async () => {
    const tmp = createTempDir();
    try {
      const anthropicKey = SYNTHETIC.anthropicKey();
      tmp.write('.claude/settings.local.json', sampleClaudeSettingsLocal(anthropicKey));

      const cap = createCapturedIO(tmp.dir);
      const code = await runCli(['scan', tmp.dir, '--json'], cap.io);
      assert.equal(code, 1);

      const rawOutput = cap.stdout();
      assert.ok(!rawOutput.includes(anthropicKey), 'JSON output must never contain raw secret');

      const parsed = JSON.parse(rawOutput) as ScanResult;
      assert.equal(parsed.version, VERSION);
      assert.ok(Array.isArray(parsed.findings));
      assert.ok(parsed.findings.length >= 1);
      assert.ok(parsed.summary.total === parsed.findings.length);
      for (const f of parsed.findings) {
        assert.equal('rawMatch' in f, false, 'Finding must not expose rawMatch');
        assert.ok(!f.maskedMatch.includes(anthropicKey));
        assert.ok(!f.maskedSnippet.includes(anthropicKey));
      }
    } finally {
      tmp.cleanup();
    }
  });

  it('outputs valid SARIF 2.1.0 with POSIX URIs, driver rules, and zero raw secret leakage', async () => {
    const tmp = createTempDir();
    try {
      const anthropicKey = SYNTHETIC.anthropicKey();
      tmp.write('.claude/settings.local.json', sampleClaudeSettingsLocal(anthropicKey));

      const cap = createCapturedIO(tmp.dir);
      const code = await runCli(['scan', tmp.dir, '--sarif'], cap.io);
      assert.equal(code, 1);

      const rawOutput = cap.stdout();
      assert.ok(!rawOutput.includes(anthropicKey), 'SARIF output must never contain raw secret');

      const sarif = JSON.parse(rawOutput) as {
        version: string;
        runs: Array<{
          tool: { driver: { name: string; version: string; rules: Array<{ id: string }> } };
          results: Array<{
            ruleId: string;
            level: string;
            locations: Array<{
              physicalLocation: { artifactLocation: { uri: string } };
            }>;
          }>;
        }>;
      };

      assert.equal(sarif.version, '2.1.0');
      const run = sarif.runs[0];
      assert.ok(run, 'Expected at least one SARIF run');
      assert.equal(run.tool.driver.name, 'agent-guard');
      assert.ok(run.tool.driver.rules.length > 0, 'Expected driver rules metadata');
      assert.ok(run.results.length >= 1, 'Expected at least one SARIF result');

      for (const result of run.results) {
        const uri = result.locations[0]?.physicalLocation.artifactLocation.uri ?? '';
        assert.ok(!uri.includes('\\'), `SARIF URI must use POSIX slashes: ${uri}`);
        assert.ok(!uri.startsWith('./'), `SARIF URI must not start with ./: ${uri}`);
      }
    } finally {
      tmp.cleanup();
    }
  });
});

describe('CLI fix, harden, and hook subcommands', () => {
  it('refuses fix in non-TTY mode without --yes or --dry-run (exit 2, zero mutation)', async () => {
    const tmp = createTempDir();
    try {
      const key = SYNTHETIC.anthropicKey();
      const original = sampleClaudeSettingsLocal(key);
      const file = tmp.write('.claude/settings.local.json', original);

      const cap = createCapturedIO(tmp.dir, false);
      const code = await runCli(['fix', tmp.dir], cap.io);
      assert.equal(code, 2);
      assert.ok(cap.stderr().toLowerCase().includes('--yes'));
      assert.equal(readFileSync(file, 'utf8'), original);
      assert.ok(!cap.stdout().includes(key));
    } finally {
      tmp.cleanup();
    }
  });

  it('applies fix with --yes and exits 0', async () => {
    const tmp = createTempDir();
    try {
      const key = SYNTHETIC.anthropicKey();
      const file = tmp.write('.claude/settings.local.json', sampleClaudeSettingsLocal(key));

      const cap = createCapturedIO(tmp.dir, false);
      const code = await runCli(['fix', tmp.dir, '--yes'], cap.io);
      assert.equal(code, 0);
      assert.ok(!readFileSync(file, 'utf8').includes(key));
      assert.ok(!cap.stdout().includes(key));
    } finally {
      tmp.cleanup();
    }
  });

  it('runs harden via CLI and exits 0', async () => {
    const tmp = createTempDir();
    try {
      const cap = createCapturedIO(tmp.dir, false);
      const code = await runCli(['harden', tmp.dir, '--json'], cap.io);
      assert.equal(code, 0);
      const parsed = JSON.parse(cap.stdout()) as { actions: Array<{ file: string }> };
      assert.ok(parsed.actions.some((a) => a.file === '.gitignore'));
    } finally {
      tmp.cleanup();
    }
  });

  it('runs hook install/status/uninstall and returns exit 2 outside git repo', async () => {
    const nonGit = createTempDir();
    const repo = createTempDir();
    try {
      const capNonGit = createCapturedIO(nonGit.dir);
      assert.equal(await runCli(['hook', 'install', nonGit.dir], capNonGit.io), 2);

      initGitRepo(repo.dir);
      const capInstall = createCapturedIO(repo.dir);
      assert.equal(await runCli(['hook', 'install', repo.dir], capInstall.io), 0);

      const capStatus = createCapturedIO(repo.dir);
      assert.equal(await runCli(['hook', 'status', repo.dir], capStatus.io), 0);

      const capUninstall = createCapturedIO(repo.dir);
      assert.equal(await runCli(['hook', 'uninstall', repo.dir], capUninstall.io), 0);
    } finally {
      nonGit.cleanup();
      repo.cleanup();
    }
  });

  it('supports --all-files, --parameterize-allowlist, and --strict CLI flags', async () => {
    const tmp = createTempDir();
    try {
      const key = SYNTHETIC.openRouterKey();
      const claudeKey = SYNTHETIC.anthropicKey();
      tmp.write('src/secret.ts', `export const k = "${key}";\n`);
      const settingsFile = tmp.write(
        '.claude/settings.local.json',
        JSON.stringify({
          permissions: {
            allow: [`Bash(ANTHROPIC_API_KEY=${claudeKey} npm run start)`],
          },
        }),
      );

      const capAll = createCapturedIO(tmp.dir);
      const codeAll = await runCli(['scan', tmp.dir, '--all-files', '--json'], capAll.io);
      assert.equal(codeAll, 1);
      const parsed = JSON.parse(capAll.stdout()) as ScanResult;
      assert.ok(parsed.findings.some((f) => f.file === 'src/secret.ts' && f.ruleId === 'AG-SEC-022'));
      assert.ok(!capAll.stdout().includes(key));

      const capFix = createCapturedIO(tmp.dir);
      const codeFix = await runCli(['fix', tmp.dir, '--yes', '--parameterize-allowlist'], capFix.io);
      assert.equal(codeFix, 0);
      const updatedSettings = readFileSync(settingsFile, 'utf8');
      assert.ok(updatedSettings.includes('$ANTHROPIC_API_KEY'));
      assert.ok(!updatedSettings.includes(claudeKey));

      const capHarden = createCapturedIO(tmp.dir);
      const codeHarden = await runCli(['harden', tmp.dir, '--strict', '--tools', 'claude'], capHarden.io);
      assert.equal(codeHarden, 0);
      const hardened = JSON.parse(
        readFileSync(`${tmp.dir}/.claude/settings.json`, 'utf8'),
      ) as { permissions: { deny: string[] } };
      assert.ok(hardened.permissions.deny.includes('Bash(env)'));
      assert.ok(hardened.permissions.deny.some((r) => r.startsWith('Bash(printenv')));
    } finally {
      tmp.cleanup();
    }
  });
});
