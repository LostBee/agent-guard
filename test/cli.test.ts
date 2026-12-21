import assert from 'node:assert/strict';
import { readFileSync, utimesSync } from 'node:fs';
import { describe, it } from 'node:test';
import { parseArgs } from '../src/cli/args.js';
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
    const out = cap.stdout();
    assert.ok(out.includes('agent-guard scan'));
    assert.ok(out.includes('agent-guard fix'));
    assert.ok(out.includes('agent-guard harden'));
    assert.ok(out.includes('agent-guard hook'));
    assert.ok(out.includes('--no-shell-history'));
    assert.ok(out.includes('--max-transcripts <n|all>'));
    assert.ok(out.includes('~/.bash_sessions/'));
    assert.ok(out.includes('$ZDOTDIR'));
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

function withTempHome<T>(homeDir: string, fn: () => Promise<T>): Promise<T> {
  const prevHome = process.env['HOME'];
  const prevUserProfile = process.env['USERPROFILE'];
  process.env['HOME'] = homeDir;
  process.env['USERPROFILE'] = homeDir;
  return fn().finally(() => {
    if (prevHome === undefined) delete process.env['HOME'];
    else process.env['HOME'] = prevHome;
    if (prevUserProfile === undefined) delete process.env['USERPROFILE'];
    else process.env['USERPROFILE'] = prevUserProfile;
  });
}

describe('CLI v0.2.0 transcripts, shell-history tip, and masking', () => {
  it('supports --transcripts, --global --no-transcripts, and rejects --transcripts --no-transcripts (exit 2)', async () => {
    const project = createTempDir('agent-guard-cli-tr-proj-');
    const home = createTempDir('agent-guard-cli-tr-home-');
    try {
      const key = SYNTHETIC.anthropicKey();
      home.write(
        '.claude/projects/demo/session.jsonl',
        JSON.stringify({
          type: 'user',
          message: { role: 'user', content: `ANTHROPIC_API_KEY=${key}` },
        }) + '\n',
      );

      // Mutual exclusion -> exit 2
      const capErr = createCapturedIO(project.dir);
      const errCode = await runCli(
        ['scan', project.dir, '--transcripts', '--no-transcripts'],
        capErr.io,
      );
      assert.equal(errCode, 2);
      assert.ok(capErr.stderr().length > 0);

      await withTempHome(home.dir, async () => {
        // Standalone --transcripts
        const capTr = createCapturedIO(project.dir);
        const trCode = await runCli(['scan', project.dir, '--transcripts', '--json'], capTr.io);
        assert.equal(trCode, 1);
        const trParsed = JSON.parse(capTr.stdout()) as ScanResult;
        assert.equal(trParsed.mode.transcripts, true);
        assert.ok(trParsed.findings.some((f) => f.sourceKind === 'claude-transcript'));
        assert.ok(!capTr.stdout().includes(key));

        // --global --no-transcripts
        const capNoTr = createCapturedIO(project.dir);
        const noTrCode = await runCli(
          ['scan', project.dir, '--global', '--no-transcripts', '--json'],
          capNoTr.io,
        );
        assert.equal(noTrCode, 0);
        const noTrParsed = JSON.parse(capNoTr.stdout()) as ScanResult;
        assert.equal(noTrParsed.mode.global, true);
        assert.equal(noTrParsed.mode.transcripts, false);
        assert.equal(
          noTrParsed.findings.filter((f) => f.sourceKind === 'claude-transcript').length,
          0,
        );
      });
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('detects shell-history-only leaks during scan --global by default and exits 1', async () => {
    const project = createTempDir('agent-guard-cli-gsh-proj-');
    const home = createTempDir('agent-guard-cli-gsh-home-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      const openAiKey = SYNTHETIC.openRouterKey();
      home.write('.zsh_history', `: 1700000001:0;export GITHUB_TOKEN=${ghToken}\n`);
      home.write('.zsh_sessions/session-a.history', `: 1700000002:0;export OPENROUTER_API_KEY=${openAiKey}\n`);

      await withTempHome(home.dir, async () => {
        const capTerm = createCapturedIO(project.dir);
        const termCode = await runCli(['scan', project.dir, '--global'], capTerm.io);
        assert.equal(termCode, 1);
        assert.ok(!capTerm.stdout().toLowerCase().includes('no secrets'));
        assert.ok(!capTerm.stdout().includes('--shell-history'), 'Tip should not show when --global includes shell history');
        assert.ok(!capTerm.stdout().includes(ghToken));
        assert.ok(!capTerm.stdout().includes(openAiKey));

        const capJson = createCapturedIO(project.dir);
        const jsonCode = await runCli(['scan', project.dir, '--global', '--json'], capJson.io);
        assert.equal(jsonCode, 1);
        const parsed = JSON.parse(capJson.stdout()) as ScanResult;
        assert.equal(parsed.mode.global, true);
        assert.equal(parsed.mode.shellHistory, true);
        assert.ok(parsed.findings.some((f) => f.sourceKind === 'shell-history' && f.file === '~/.zsh_history'));
        assert.ok(
          parsed.findings.some(
            (f) => f.sourceKind === 'shell-history' && f.file === '~/.zsh_sessions/session-a.history',
          ),
        );
      });
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('skips shell history on --global --no-shell-history, shows tip on clean and dirty runs, and hides it with --quiet', async () => {
    const project = createTempDir('agent-guard-cli-tip-proj-');
    const home = createTempDir('agent-guard-cli-tip-home-');
    try {
      const zshToken = SYNTHETIC.githubToken();
      home.write('.zsh_history', `: 1700000001:0;export GITHUB_TOKEN=${zshToken}\n`);

      await withTempHome(home.dir, async () => {
        // Clean run (0 findings because shell history is skipped) still shows the --shell-history tip
        const capClean = createCapturedIO(project.dir);
        const cleanCode = await runCli(
          ['scan', project.dir, '--global', '--no-shell-history'],
          capClean.io,
        );
        assert.equal(cleanCode, 0);
        assert.ok(capClean.stdout().toLowerCase().includes('no secrets'));
        assert.ok(
          capClean.stdout().includes('--shell-history'),
          `Expected --shell-history tip on clean --global --no-shell-history output, got:\n${capClean.stdout()}`,
        );

        const capCleanQuiet = createCapturedIO(project.dir);
        const cleanQuietCode = await runCli(
          ['scan', project.dir, '--global', '--no-shell-history', '--quiet'],
          capCleanQuiet.io,
        );
        assert.equal(cleanQuietCode, 0);
        assert.ok(!capCleanQuiet.stdout().includes('--shell-history'));

        // Dirty run (local findings exist, shell history skipped) also shows the --shell-history tip
        const key = SYNTHETIC.anthropicKey();
        project.write('.claude/settings.local.json', sampleClaudeSettingsLocal(key));

        const capLoud = createCapturedIO(project.dir);
        const loudCode = await runCli(
          ['scan', project.dir, '--global', '--no-shell-history'],
          capLoud.io,
        );
        assert.equal(loudCode, 1);
        assert.ok(
          capLoud.stdout().includes('--shell-history'),
          `Expected --shell-history tip in --global --no-shell-history output, got:\n${capLoud.stdout()}`,
        );
        assert.ok(!capLoud.stdout().includes(key));
        assert.ok(!capLoud.stdout().includes(zshToken));

        const capQuiet = createCapturedIO(project.dir);
        const quietCode = await runCli(
          ['scan', project.dir, '--global', '--no-shell-history', '--quiet'],
          capQuiet.io,
        );
        assert.equal(quietCode, 1);
        assert.ok(
          !capQuiet.stdout().includes('--shell-history'),
          `Expected --shell-history tip to be hidden with --quiet, got:\n${capQuiet.stdout()}`,
        );
        assert.ok(!capQuiet.stdout().includes(key));
      });
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('parses --max-transcripts <n|all> and caps transcript scanning end-to-end', async () => {
    // Unit-level parse checks
    const pNum = parseArgs(['scan', '--max-transcripts', '50']);
    assert.equal(pNum.ok, true);
    if (pNum.ok && pNum.command.kind === 'scan') {
      assert.equal(pNum.command.maxTranscripts, 50);
    }

    const pEq = parseArgs(['scan', '--max-transcripts=12']);
    assert.equal(pEq.ok, true);
    if (pEq.ok && pEq.command.kind === 'scan') {
      assert.equal(pEq.command.maxTranscripts, 12);
    }

    const pAll = parseArgs(['scan', '--max-transcripts', 'all']);
    assert.equal(pAll.ok, true);
    if (pAll.ok && pAll.command.kind === 'scan') {
      assert.equal(pAll.command.maxTranscripts, undefined);
    }

    const pAllUpper = parseArgs(['scan', '--max-transcripts=ALL']);
    assert.equal(pAllUpper.ok, true);
    if (pAllUpper.ok && pAllUpper.command.kind === 'scan') {
      assert.equal(pAllUpper.command.maxTranscripts, undefined);
    }

    for (const badArgs of [
      ['scan', '--max-transcripts', '0'],
      ['scan', '--max-transcripts=-5'],
      ['scan', '--max-transcripts', 'abc'],
      ['scan', '--max-transcripts=1.5'],
      ['scan', '--max-transcripts'],
    ]) {
      const capBad = createCapturedIO();
      const badCode = await runCli(badArgs, capBad.io);
      assert.equal(badCode, 2, `Expected exit 2 for ${badArgs.join(' ')}`);
      assert.ok(capBad.stderr().length > 0);
    }

    // End-to-end capping and FILE_LIMIT_REACHED warning
    const project = createTempDir('agent-guard-cli-maxtr-proj-');
    const home = createTempDir('agent-guard-cli-maxtr-home-');
    try {
      const olderKey = SYNTHETIC.anthropicKey();
      const newerKey = SYNTHETIC.githubToken();
      const olderPath = home.write(
        '.claude/projects/demo/older.jsonl',
        JSON.stringify({ type: 'user', message: { role: 'user', content: `key=${olderKey}` } }) + '\n',
      );
      const newerPath = home.write(
        '.claude/projects/demo/newer.jsonl',
        JSON.stringify({ type: 'user', message: { role: 'user', content: `token=${newerKey}` } }) + '\n',
      );
      utimesSync(olderPath, new Date('2025-01-01T00:00:00Z'), new Date('2025-01-01T00:00:00Z'));
      utimesSync(newerPath, new Date('2025-02-01T00:00:00Z'), new Date('2025-02-01T00:00:00Z'));

      await withTempHome(home.dir, async () => {
        const capCapped = createCapturedIO(project.dir);
        const cappedCode = await runCli(
          ['scan', project.dir, '--transcripts', '--max-transcripts', '1', '--json'],
          capCapped.io,
        );
        assert.equal(cappedCode, 1);
        const capped = JSON.parse(capCapped.stdout()) as ScanResult;
        const cappedFiles = new Set(
          capped.findings.filter((f) => f.sourceKind === 'claude-transcript').map((f) => f.file),
        );
        assert.equal(cappedFiles.size, 1);
        assert.ok(cappedFiles.has('~/.claude/projects/demo/newer.jsonl'));
        const limitWarning = capped.warnings.find((w) => w.code === 'FILE_LIMIT_REACHED');
        assert.ok(limitWarning, 'Expected FILE_LIMIT_REACHED warning when capped');
        assert.ok(limitWarning.message.includes('--max-transcripts all'));

        const capAll = createCapturedIO(project.dir);
        const allCode = await runCli(
          ['scan', project.dir, '--transcripts', '--max-transcripts', 'all', '--json'],
          capAll.io,
        );
        assert.equal(allCode, 1);
        const allParsed = JSON.parse(capAll.stdout()) as ScanResult;
        const allFiles = new Set(
          allParsed.findings.filter((f) => f.sourceKind === 'claude-transcript').map((f) => f.file),
        );
        assert.equal(allFiles.size, 2);
        assert.equal(
          allParsed.warnings.filter((w) => w.code === 'FILE_LIMIT_REACHED').length,
          0,
        );
      });
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('rejects mutually exclusive flag combinations with exit 2 and clear stderr messages', async () => {
    const cases: Array<{ args: string[]; expectedSubstrings: string[] }> = [
      {
        args: ['scan', '--transcripts', '--staged'],
        expectedSubstrings: ['--transcripts', '--staged', 'mutually exclusive'],
      },
      {
        args: ['scan', '--shell-history', '--staged'],
        expectedSubstrings: ['--shell-history', '--staged', 'mutually exclusive'],
      },
      {
        args: ['scan', '--shell-history', '--no-shell-history'],
        expectedSubstrings: ['--shell-history', '--no-shell-history', 'mutually exclusive'],
      },
      {
        args: ['scan', '--no-shell-history=true'],
        expectedSubstrings: ['--no-shell-history', 'does not accept a value'],
      },
    ];

    for (const tc of cases) {
      const cap = createCapturedIO();
      const code = await runCli(tc.args, cap.io);
      assert.equal(code, 2, `Expected exit 2 for ${tc.args.join(' ')}`);
      const err = cap.stderr();
      for (const substr of tc.expectedSubstrings) {
        assert.ok(
          err.includes(substr),
          `Expected stderr for "${tc.args.join(' ')}" to include "${substr}", got: ${err}`,
        );
      }
    }
  });

  it('groups repeated shell-history secrets in terminal output while retaining every per-file finding in --json and --sarif', async () => {
    const project = createTempDir('agent-guard-cli-shgrp-proj-');
    const home = createTempDir('agent-guard-cli-shgrp-home-');
    try {
      const ghToken = SYNTHETIC.githubToken();
      home.write('.zsh_history', `: 1700000001:0;export GITHUB_TOKEN=${ghToken}\n`);
      home.write('.zsh_sessions/1111.history', `: 1700000002:0;export GITHUB_TOKEN=${ghToken}\n`);
      home.write('.zsh_sessions/2222.history', `: 1700000003:0;export GITHUB_TOKEN=${ghToken}\n`);

      await withTempHome(home.dir, async () => {
        // Terminal output collapses into one grouped line with promoted Apple Terminal remediation
        const capTerm = createCapturedIO(project.dir);
        const termCode = await runCli(['scan', project.dir, '--shell-history'], capTerm.io);
        assert.equal(termCode, 1);
        const termOut = capTerm.stdout();
        assert.ok(!termOut.includes(ghToken), 'Terminal output leaked raw secret');
        assert.ok(
          termOut.includes('Shell history (repeated across files)'),
          `Expected collapsed shell-history section, got:\n${termOut}`,
        );
        assert.ok(
          termOut.includes('in 3 files (~/.zsh_history, +2 more)'),
          `Expected representative ~/.zsh_history with +2 more, got:\n${termOut}`,
        );
        assert.ok(
          termOut.includes('~/.zsh_sessions/') && termOut.includes('SHELL_SESSION_HISTORY=0'),
          `Expected promoted Apple Terminal session remediation, got:\n${termOut}`,
        );
        assert.ok(
          termOut.includes('Repeated findings across multiple shell-history/transcript files were grouped above'),
          `Expected dim grouping note, got:\n${termOut}`,
        );

        // JSON retains every individual per-file finding
        const capJson = createCapturedIO(project.dir);
        const jsonCode = await runCli(['scan', project.dir, '--shell-history', '--json'], capJson.io);
        assert.equal(jsonCode, 1);
        assert.ok(!capJson.stdout().includes(ghToken));
        const parsed = JSON.parse(capJson.stdout()) as ScanResult;
        const shFiles = parsed.findings
          .filter((f) => f.sourceKind === 'shell-history')
          .map((f) => f.file)
          .sort();
        assert.deepEqual(shFiles, [
          '~/.zsh_history',
          '~/.zsh_sessions/1111.history',
          '~/.zsh_sessions/2222.history',
        ]);

        // SARIF also retains every individual per-file finding
        const capSarif = createCapturedIO(project.dir);
        const sarifCode = await runCli(['scan', project.dir, '--shell-history', '--sarif'], capSarif.io);
        assert.equal(sarifCode, 1);
        assert.ok(!capSarif.stdout().includes(ghToken));
        const sarif = JSON.parse(capSarif.stdout()) as {
          version: string;
          runs: Array<{ results: Array<{ locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }> }> }>;
        };
        assert.equal(sarif.version, '2.1.0');
        assert.equal(sarif.runs[0]?.results.length, 3);
      });
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('prefers the main Claude transcript path when grouping repeated secrets across main and subagent transcripts', async () => {
    const project = createTempDir('agent-guard-cli-trgrp-proj-');
    const home = createTempDir('agent-guard-cli-trgrp-home-');
    try {
      const key = SYNTHETIC.anthropicKey();
      const line = JSON.stringify({
        type: 'user',
        message: { role: 'user', content: `ANTHROPIC_API_KEY=${key}` },
      }) + '\n';
      // Put subagent at a lexicographically earlier path to verify main transcript is still preferred
      home.write('.claude/projects/demo/subagents/agent-a.jsonl', line);
      home.write('.claude/projects/demo/zzz-main.jsonl', line);

      await withTempHome(home.dir, async () => {
        const capTerm = createCapturedIO(project.dir);
        const termCode = await runCli(['scan', project.dir, '--transcripts'], capTerm.io);
        assert.equal(termCode, 1);
        const termOut = capTerm.stdout();
        assert.ok(!termOut.includes(key));
        assert.ok(
          termOut.includes('Claude session transcripts (repeated across files)'),
          `Expected collapsed transcript section, got:\n${termOut}`,
        );
        assert.ok(
          termOut.includes('in 2 files (~/.claude/projects/demo/zzz-main.jsonl, +1 more)'),
          `Expected main transcript path to be preferred over subagent, got:\n${termOut}`,
        );
      });
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });

  it('masks all secrets in --json and --sarif output for ~/.zsh_sessions and ~/.claude/projects/**/*.jsonl', async () => {
    const project = createTempDir('agent-guard-cli-mask-proj-');
    const home = createTempDir('agent-guard-cli-mask-home-');
    try {
      const zshGh = SYNTHETIC.githubToken();
      const trAnthropic = SYNTHETIC.anthropicKey();
      const trSlack = SYNTHETIC.slackWebhook();

      home.write(
        '.zsh_sessions/1111.history',
        `: 1700000001:0;export GITHUB_TOKEN=${zshGh}\n`,
      );
      home.write(
        '.claude/projects/demo/session-1.jsonl',
        [
          JSON.stringify({
            type: 'user',
            message: { role: 'user', content: `key=${trAnthropic}` },
          }),
          JSON.stringify({
            type: 'user',
            message: {
              role: 'user',
              content: [{ type: 'tool_result', content: `webhook=${trSlack}` }],
            },
          }),
        ].join('\n') + '\n',
      );

      await withTempHome(home.dir, async () => {
        const capJson = createCapturedIO(project.dir);
        const jsonCode = await runCli(
          ['scan', project.dir, '--global', '--shell-history', '--json'],
          capJson.io,
        );
        assert.equal(jsonCode, 1);
        const jsonOut = capJson.stdout();
        for (const secret of [zshGh, trAnthropic, trSlack]) {
          assert.ok(!jsonOut.includes(secret), 'JSON output leaked raw secret');
        }
        const parsed = JSON.parse(jsonOut) as ScanResult;
        assert.ok(parsed.findings.some((f) => f.sourceKind === 'shell-history'));
        assert.ok(parsed.findings.some((f) => f.sourceKind === 'claude-transcript'));

        const capSarif = createCapturedIO(project.dir);
        const sarifCode = await runCli(
          ['scan', project.dir, '--global', '--shell-history', '--sarif'],
          capSarif.io,
        );
        assert.equal(sarifCode, 1);
        const sarifOut = capSarif.stdout();
        for (const secret of [zshGh, trAnthropic, trSlack]) {
          assert.ok(!sarifOut.includes(secret), 'SARIF output leaked raw secret');
        }
        const sarif = JSON.parse(sarifOut) as { version: string; runs: Array<{ results: unknown[] }> };
        assert.equal(sarif.version, '2.1.0');
        assert.ok((sarif.runs[0]?.results.length ?? 0) >= 3);
      });
    } finally {
      project.cleanup();
      home.cleanup();
    }
  });
});
