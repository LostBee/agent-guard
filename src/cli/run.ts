import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';

import { fix, harden, manageHook } from '../remediate/index.js';
import { scan } from '../scanners/index.js';
import {
  SEVERITY_RANK,
  VERSION,
  type CliIO,
} from '../types.js';
import { getHelpText, parseArgs } from './args.js';
import { shouldUseColor } from './colors.js';
import { formatJson } from './format-json.js';
import { formatSarif } from './format-sarif.js';
import {
  formatFixTerminal,
  formatHardenTerminal,
  formatHookTerminal,
  formatScanTerminal,
} from './format-terminal.js';

export {
  formatFixTerminal,
  formatHardenTerminal,
  formatHookTerminal,
  formatJson,
  formatSarif,
  formatScanTerminal,
};

function createDefaultIO(): Required<Pick<CliIO, 'stdout' | 'stderr' | 'cwd' | 'env'>> & {
  stdin?: NodeJS.ReadableStream & { isTTY?: boolean };
} {
  return {
    stdout: process.stdout,
    stderr: process.stderr,
    stdin: process.stdin,
    cwd: () => process.cwd(),
    env: process.env,
  };
}

function promptConfirm(
  question: string,
  stdin: NodeJS.ReadableStream,
  stdout: { write(chunk: string): boolean | void },
): Promise<boolean> {
  return new Promise((resolve) => {
    stdout.write(question);
    const rl = readline.createInterface({
      input: stdin,
      terminal: false,
    });
    let settled = false;
    const finish = (answer: boolean) => {
      if (settled) {
        return;
      }
      settled = true;
      rl.close();
      resolve(answer);
    };
    rl.once('line', (line: string) => {
      const normalized = line.trim().toLowerCase();
      finish(normalized === 'y' || normalized === 'yes');
    });
    rl.once('close', () => {
      finish(false);
    });
  });
}

export async function runCli(argv: string[], io?: CliIO): Promise<number> {
  const defaults = createDefaultIO();
  const stdout = io?.stdout ?? defaults.stdout;
  const stderr = io?.stderr ?? defaults.stderr;
  const stdin = io ? io.stdin : defaults.stdin;
  const cwd = io?.cwd ?? defaults.cwd;
  const env = io?.env ?? defaults.env;

  const parsed = parseArgs(argv);
  if (!parsed.ok) {
    stderr.write(`Error: ${parsed.error}\n`);
    return 2;
  }

  const command = parsed.command;
  if (command.kind === 'help') {
    stdout.write(getHelpText());
    return 0;
  }

  if (command.kind === 'version') {
    stdout.write(`agent-guard v${VERSION}\n`);
    return 0;
  }

  const targetPath = path.resolve(cwd(), command.targetPath);
  if (!fs.existsSync(targetPath)) {
    stderr.write(`Error: Target path does not exist: ${command.targetPath}\n`);
    return 2;
  }

  const color = shouldUseColor({
    noColorFlag: command.noColor,
    isTTY: stdout.isTTY,
    env,
  });

  switch (command.kind) {
    case 'scan': {
      const result = await scan({
        targetPath,
        global: command.global,
        transcripts: command.transcripts,
        noTranscripts: command.noTranscripts,
        maxTranscriptFiles: command.maxTranscripts,
        staged: command.staged,
        allFiles: command.allFiles,
        shellHistory: command.shellHistory,
        noShellHistory: command.noShellHistory,
        gitHistory: command.gitHistory,
        maxCommits: command.maxCommits,
        failOn: command.failOn,
        env,
      });

      if (command.sarif) {
        stdout.write(formatSarif(result));
      } else if (command.json) {
        stdout.write(formatJson(result));
      } else {
        stdout.write(
          formatScanTerminal(result, {
            color,
            quiet: command.quiet,
          }),
        );
      }

      const threshold = SEVERITY_RANK[command.failOn];
      const hasBlockingFinding = result.findings.some(
        (finding) => SEVERITY_RANK[finding.severity] >= threshold,
      );
      return hasBlockingFinding ? 1 : 0;
    }

    case 'fix': {
      if (command.dryRun) {
        const result = await fix({
          targetPath,
          dryRun: true,
          noBackup: command.noBackup,
          parameterizeAllowlist: command.parameterizeAllowlist,
          global: command.global,
          env,
        });
        stdout.write(command.json ? formatJson(result) : formatFixTerminal(result, { color }));
        return 0;
      }

      if (command.yes) {
        const result = await fix({
          targetPath,
          dryRun: false,
          yes: true,
          noBackup: command.noBackup,
          parameterizeAllowlist: command.parameterizeAllowlist,
          global: command.global,
          env,
        });
        stdout.write(command.json ? formatJson(result) : formatFixTerminal(result, { color }));
        return 0;
      }

      const preview = await fix({
        targetPath,
        dryRun: true,
        noBackup: command.noBackup,
        parameterizeAllowlist: command.parameterizeAllowlist,
        global: command.global,
        env,
      });

      if (preview.actions.length === 0) {
        stdout.write(command.json ? formatJson(preview) : formatFixTerminal(preview, { color }));
        return 0;
      }

      const isInteractive = Boolean(stdin?.isTTY && stdout.isTTY);
      if (!isInteractive || !stdin) {
        stdout.write(command.json ? formatJson(preview) : formatFixTerminal(preview, { color }));
        stderr.write(
          'Refusing to modify files in non-interactive mode without --yes (use --dry-run to preview or --yes to apply).\n',
        );
        return 2;
      }

      stdout.write(formatFixTerminal(preview, { color }));
      const count = preview.actions.length;
      const confirmed = await promptConfirm(
        `Apply ${count} fix(es)? [y/N] `,
        stdin,
        stdout,
      );

      if (!confirmed) {
        stdout.write('Aborted. No files were modified.\n');
        return 0;
      }

      const applied = await fix({
        targetPath,
        dryRun: false,
        yes: true,
        noBackup: command.noBackup,
        parameterizeAllowlist: command.parameterizeAllowlist,
        global: command.global,
        env,
      });
      stdout.write(command.json ? formatJson(applied) : formatFixTerminal(applied, { color }));
      return 0;
    }

    case 'harden': {
      const result = await harden({
        targetPath,
        dryRun: command.dryRun,
        tools: command.tools,
        strict: command.strict,
      });
      stdout.write(command.json ? formatJson(result) : formatHardenTerminal(result, { color }));
      return 0;
    }

    case 'hook': {
      const result = await manageHook({
        targetPath,
        action: command.subcommand,
        force: command.force,
      });
      stdout.write(command.json ? formatJson(result) : formatHookTerminal(result, { color }));
      if (result.status === 'conflict' || result.status === 'not-git-repo') {
        return 2;
      }
      return 0;
    }
  }
}
