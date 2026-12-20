#!/usr/bin/env node
import { runCli } from './cli/run.js';

async function main(): Promise<void> {
  try {
    const code = await runCli(process.argv.slice(2));
    process.exitCode = code;
  } catch (error: unknown) {
    const errorName = error instanceof Error && error.name ? error.name : 'Error';
    process.stderr.write(`agent-guard: unexpected fatal error (${errorName}).\n`);
    process.exitCode = 2;
  }
}

void main();
