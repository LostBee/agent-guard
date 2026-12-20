import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface TempDirHandle {
  dir: string;
  write(relativePath: string, content: string | Buffer): string;
  cleanup(): void;
}

export function createTempDir(prefix = 'agent-guard-test-'): TempDirHandle {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  return {
    dir,
    write(relativePath: string, content: string | Buffer): string {
      const fullPath = path.join(dir, relativePath);
      mkdirSync(path.dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, content);
      return fullPath;
    },
    cleanup(): void {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

export function runGit(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

export function initGitRepo(dir: string): void {
  runGit(dir, ['init']);
  runGit(dir, ['config', 'user.email', 'test@example.com']);
  runGit(dir, ['config', 'user.name', 'Agent Guard Test']);
  // Avoid GPG signing prompts in environments with global commit signing
  runGit(dir, ['config', 'commit.gpgsign', 'false']);
}

export function gitCommitAll(dir: string, message: string): void {
  runGit(dir, ['add', '-A']);
  runGit(dir, ['commit', '-m', message]);
}

/**
 * Programmatic synthetic secret generators.
 *
 * All provider-prefixed tokens are assembled at runtime via array joins so that
 * literal token strings never appear in source control (avoiding GitHub Push
 * Protection alerts). Every generated body has high Shannon entropy and does
 * not contain placeholder substrings.
 */
function xorshift32(seed: number): () => number {
  let state = (seed ^ 0x9e3779b9) >>> 0;
  if (state === 0) state = 0x6d2b79f5;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

function alnumBody(length: number, seed = 0): string {
  const alphabet = 'aB9cD2eF7gH4jK8mN3pQ6rS5tU1vW0xY2zA3bC4dE5fG6hJ7kM8nP9qR0sT1uV2wX';
  const next = xorshift32(seed + 1);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[next() % alphabet.length] ?? 'a';
  }
  return out;
}

function hexBody(length: number, seed = 0): string {
  const alphabet = '0123456789abcdef';
  const next = xorshift32(seed + 101);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[next() % alphabet.length] ?? '9';
  }
  return out;
}

function upperAlnumBody(length: number, seed = 0): string {
  const alphabet = '0123456789ABCDEFGHJKLMNPQRSTUVWXYZ';
  const next = xorshift32(seed + 202);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[next() % alphabet.length] ?? 'A';
  }
  return out;
}

function toBase64Url(input: string): string {
  return Buffer.from(input, 'utf8')
    .toString('base64')
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/, '');
}

export const SYNTHETIC = {
  // AG-SEC-001 Anthropic API key
  anthropicKey(): string {
    return ['sk', 'ant', 'api03', `${alnumBody(32, 1)}_${alnumBody(12, 2)}`].join('-');
  },
  // AG-SEC-001 Anthropic / Claude Code OAuth token
  anthropicOAuthKey(): string {
    return ['sk', 'ant', 'oat01', `${alnumBody(32, 33)}_${alnumBody(12, 34)}`].join('-');
  },
  // AG-SEC-022 OpenRouter API key
  openRouterKey(): string {
    return ['sk', 'or', 'v1', hexBody(64, 6)].join('-');
  },
  // AG-SEC-023 Groq API key
  groqKey(): string {
    return ['gsk', alnumBody(48, 35)].join('_');
  },
  // AG-SEC-002 OpenAI project key
  openaiKey(): string {
    return ['sk', 'proj', `${alnumBody(36, 3)}_${alnumBody(10, 4)}`].join('-');
  },
  // AG-SEC-002 OpenAI legacy key
  openaiLegacyKey(): string {
    return ['sk', `${alnumBody(20, 5)}T3BlbkFJ${alnumBody(20, 6)}`].join('-');
  },
  // AG-SEC-003 AWS Access Key ID
  awsAccessKeyId(): string {
    return ['AK', 'IA', upperAlnumBody(16, 1)].join('');
  },
  // AG-SEC-004 AWS Secret Access Key (40 base64 chars)
  awsSecretKey(): string {
    return `${alnumBody(19, 7)}+${alnumBody(12, 8)}/${alnumBody(7, 9)}`;
  },
  // AG-SEC-005 Google / GCP API Key
  googleApiKey(): string {
    return ['AI', 'za', alnumBody(35, 10)].join('');
  },
  // AG-SEC-006 GitHub classic PAT
  githubToken(): string {
    return ['gh' + 'p', alnumBody(36, 11)].join('_');
  },
  // AG-SEC-006 GitHub fine-grained PAT
  githubFineGrainedToken(): string {
    return ['github', 'pat', alnumBody(22, 12), alnumBody(59, 13)].join('_');
  },
  // AG-SEC-007 GitLab PAT
  gitlabToken(): string {
    return ['gl' + 'pat', alnumBody(24, 14)].join('-');
  },
  // AG-SEC-008 Stripe live key
  stripeLiveKey(): string {
    return ['sk', 'live', alnumBody(28, 15)].join('_');
  },
  // AG-SEC-008 Stripe publishable key (should NOT trigger)
  stripePublishableKey(): string {
    return ['pk', 'live', alnumBody(28, 16)].join('_');
  },
  // AG-SEC-009 Slack bot token
  slackToken(): string {
    return ['xo' + 'xb', hexBody(12, 1), hexBody(12, 2), alnumBody(24, 17)].join('-');
  },
  // AG-SEC-009 Slack webhook URL
  slackWebhook(): string {
    return [
      'https://hooks.slack.com/services',
      `T${upperAlnumBody(9, 2)}`,
      `B${upperAlnumBody(9, 3)}`,
      alnumBody(24, 18),
    ].join('/');
  },
  // AG-SEC-010 npm token
  npmToken(): string {
    return ['np' + 'm', alnumBody(36, 19)].join('_');
  },
  // AG-SEC-011 PyPI token
  pypiToken(): string {
    const marker = Buffer.from('pypi.org', 'utf8').toString('base64').replace(/=+$/, '');
    return ['py' + 'pi', `AgEI${marker}${alnumBody(48, 20)}`].join('-');
  },
  // AG-SEC-012 HuggingFace token
  huggingFaceToken(): string {
    return ['h' + 'f', alnumBody(34, 21)].join('_');
  },
  // AG-SEC-013 Supabase keys
  supabasePat(): string {
    return ['sb' + 'p', hexBody(40, 3)].join('_');
  },
  supabaseSecret(): string {
    return ['sb', 'secret', alnumBody(28, 22)].join('_');
  },
  // AG-SEC-014 Discord webhook & bot token
  discordWebhook(): string {
    return [
      'https://discord.com/api/webhooks',
      '123456789012345678',
      alnumBody(64, 23),
    ].join('/');
  },
  discordBotToken(): string {
    return `M${alnumBody(24, 24)}.${alnumBody(6, 25)}.${alnumBody(32, 26)}`;
  },
  // AG-SEC-015 Twilio key & auth token
  twilioKey(): string {
    return ['S', 'K', hexBody(32, 4)].join('');
  },
  twilioAuthToken(): string {
    return hexBody(32, 5);
  },
  // AG-SEC-016 Database URI
  databaseUri(): string {
    return `postgres://appuser:${alnumBody(18, 27)}@db.internal.prod:5432/appdb`;
  },
  // AG-SEC-017 PEM Private Key header
  pemPrivateKeyBlock(): string {
    const header = ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    const footer = ['-----END', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    return `${header}\nMIIEowIBAAKCAQEA${alnumBody(40, 28)}\n${footer}`;
  },
  pemPrivateKeyHeader(): string {
    return ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
  },
  // AG-SEC-018 JWT
  jwtToken(): string {
    const header = toBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const payload = toBase64Url(JSON.stringify({ sub: 'usr_9876543210', role: 'admin', iat: 1700000000 }));
    const sig = alnumBody(32, 29);
    return `${header}.${payload}.${sig}`;
  },
  // AG-SEC-019 Bearer token
  bearerToken(): string {
    return alnumBody(28, 30);
  },
  // AG-SEC-020 CLI flag token
  cliToken(): string {
    return alnumBody(24, 31);
  },
  // AG-SEC-021 Generic high-entropy secret
  genericSecret(): string {
    return alnumBody(28, 32);
  },
};

export function sampleClaudeSettingsLocal(secret: string, extraAllow: string[] = []): string {
  return JSON.stringify(
    {
      permissions: {
        allow: [
          'Bash(npm test)',
          `Bash(curl -H "x-api-key: ${secret}" https://api.anthropic.com/v1/messages)`,
          ...extraAllow,
        ],
      },
    },
    null,
    2,
  );
}

export function sampleCursorMcpJsonc(githubToken: string, cliToken: string): string {
  return [
    '{',
    '  // Cursor MCP configuration with JSONC comments',
    '  "mcpServers": {',
    '    "github": {',
    '      "command": "npx",',
    '      "args": ["-y", "@modelcontextprotocol/server-github", "--token", "' + cliToken + '"],',
    '      "env": {',
    '        /* Hardcoded secret should trigger AG-CFG-002 */',
    '        "GITHUB_TOKEN": "' + githubToken + '",',
    '        "SAFE_TOKEN": "${env:SAFE_TOKEN}",',
    '      },',
    '    },',
    '  },',
    '}',
  ].join('\n');
}

export function sampleClaudeMd(secret?: string): string {
  const lines = [
    '# Project Guidelines',
    '',
    'Run `npm test` before committing.',
  ];
  if (secret) {
    lines.push(`Default API key: ${secret}`);
  }
  return lines.join('\n') + '\n';
}

export function sampleEnvFile(entries: Record<string, string>): string {
  return (
    Object.entries(entries)
      .map(([k, v]) => `${k}=${v}`)
      .join('\n') + '\n'
  );
}

export function sampleBashHistory(secret: string): string {
  return [
    'git status',
    `export ANTHROPIC_API_KEY=${secret}`,
    'npm test',
    '',
  ].join('\n');
}

export function sampleZshHistory(secret: string): string {
  return [
    ': 1700000001:0;ls -la',
    `: 1700000002:0;curl -H "Authorization: Bearer ${secret}" https://api.example.com`,
    '',
  ].join('\n');
}

export function sampleFishHistory(secret: string): string {
  return [
    '- cmd: git status',
    '  when: 1700000001',
    `- cmd: set -x GITHUB_TOKEN ${secret}`,
    '  when: 1700000002',
    '',
  ].join('\n');
}

export function samplePowerShellHistory(secret: string): string {
  return [
    'Get-ChildItem',
    `$env:OPENAI_API_KEY = "${secret}"`,
    'npm run build',
    '',
  ].join('\n');
}
