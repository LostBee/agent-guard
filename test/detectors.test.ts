import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  RULE_REGISTRY,
  computeFindingId,
  detectSecretsInCommand,
  detectSecretsInLine,
  detectSecretsInText,
  getAllRules,
  getRuleById,
  isLikelyFalsePositive,
  maskLineSnippet,
  maskSecret,
  shannonEntropy,
} from '../src/detectors/index.js';
import type { DetectContext } from '../src/types.js';
import { SYNTHETIC } from './fixtures.js';

const DEFAULT_CTX: DetectContext = {
  filePath: 'config.txt',
  sourceKind: 'other',
};

describe('Rule registry', () => {
  it('registers all 23 secret rules and 8 config/hygiene rules', () => {
    const rules = getAllRules();
    assert.equal(rules.length, RULE_REGISTRY.length);

    for (let i = 1; i <= 23; i++) {
      const id = `AG-SEC-${String(i).padStart(3, '0')}`;
      const rule = getRuleById(id);
      assert.ok(rule, `Expected rule ${id} to be registered`);
      assert.equal(rule.category, 'secret');
      assert.ok(rule.name.length > 0);
      assert.ok(rule.remediation.length > 0);
    }

    for (const id of [
      'AG-CFG-001',
      'AG-CFG-002',
      'AG-HYG-001',
      'AG-HYG-002',
      'AG-HYG-003',
      'AG-HYG-004',
      'AG-HYG-005',
      'AG-HYG-006',
    ]) {
      const rule = getRuleById(id);
      assert.ok(rule, `Expected rule ${id} to be registered`);
    }
  });
});

describe('Shannon entropy', () => {
  it('returns 0 for empty or uniform strings', () => {
    assert.equal(shannonEntropy(''), 0);
    assert.equal(shannonEntropy('aaaaaaaaaa'), 0);
  });

  it('returns higher entropy for varied strings than repetitive strings', () => {
    const low = shannonEntropy('abababababababab');
    const high = shannonEntropy(SYNTHETIC.genericSecret());
    assert.ok(low < 2.0, `Expected low entropy < 2.0, got ${low}`);
    assert.ok(high > 3.5, `Expected high entropy > 3.5, got ${high}`);
  });
});

describe('All 23 secret rules (AG-SEC-001..023)', () => {
  const cases: Array<{ ruleId: string; line: string; rawSecret: string; ctx?: DetectContext }> = [
    {
      ruleId: 'AG-SEC-001',
      line: `ANTHROPIC_API_KEY=${SYNTHETIC.anthropicKey()}`,
      rawSecret: SYNTHETIC.anthropicKey(),
    },
    {
      ruleId: 'AG-SEC-001',
      line: `CLAUDE_CODE_OAUTH_TOKEN=${SYNTHETIC.anthropicOAuthKey()}`,
      rawSecret: SYNTHETIC.anthropicOAuthKey(),
    },
    {
      ruleId: 'AG-SEC-002',
      line: `OPENAI_API_KEY=${SYNTHETIC.openaiKey()}`,
      rawSecret: SYNTHETIC.openaiKey(),
    },
    {
      ruleId: 'AG-SEC-002',
      line: `OPENAI_API_KEY=${SYNTHETIC.openaiLegacyKey()}`,
      rawSecret: SYNTHETIC.openaiLegacyKey(),
    },
    {
      ruleId: 'AG-SEC-003',
      line: `AWS_ACCESS_KEY_ID=${SYNTHETIC.awsAccessKeyId()}`,
      rawSecret: SYNTHETIC.awsAccessKeyId(),
    },
    {
      ruleId: 'AG-SEC-004',
      line: `aws_secret_access_key = "${SYNTHETIC.awsSecretKey()}"`,
      rawSecret: SYNTHETIC.awsSecretKey(),
    },
    {
      ruleId: 'AG-SEC-005',
      line: `GOOGLE_API_KEY=${SYNTHETIC.googleApiKey()}`,
      rawSecret: SYNTHETIC.googleApiKey(),
    },
    {
      ruleId: 'AG-SEC-006',
      line: `GITHUB_TOKEN=${SYNTHETIC.githubToken()}`,
      rawSecret: SYNTHETIC.githubToken(),
    },
    {
      ruleId: 'AG-SEC-006',
      line: `GITHUB_TOKEN=${SYNTHETIC.githubFineGrainedToken()}`,
      rawSecret: SYNTHETIC.githubFineGrainedToken(),
    },
    {
      ruleId: 'AG-SEC-007',
      line: `GITLAB_TOKEN=${SYNTHETIC.gitlabToken()}`,
      rawSecret: SYNTHETIC.gitlabToken(),
    },
    {
      ruleId: 'AG-SEC-008',
      line: `STRIPE_SECRET_KEY=${SYNTHETIC.stripeLiveKey()}`,
      rawSecret: SYNTHETIC.stripeLiveKey(),
    },
    {
      ruleId: 'AG-SEC-009',
      line: `SLACK_BOT_TOKEN=${SYNTHETIC.slackToken()}`,
      rawSecret: SYNTHETIC.slackToken(),
    },
    {
      ruleId: 'AG-SEC-009',
      line: `SLACK_WEBHOOK_URL=${SYNTHETIC.slackWebhook()}`,
      rawSecret: SYNTHETIC.slackWebhook(),
    },
    {
      ruleId: 'AG-SEC-010',
      line: `//registry.npmjs.org/:_authToken=${SYNTHETIC.npmToken()}`,
      rawSecret: SYNTHETIC.npmToken(),
    },
    {
      ruleId: 'AG-SEC-011',
      line: `PYPI_TOKEN=${SYNTHETIC.pypiToken()}`,
      rawSecret: SYNTHETIC.pypiToken(),
    },
    {
      ruleId: 'AG-SEC-012',
      line: `HF_TOKEN=${SYNTHETIC.huggingFaceToken()}`,
      rawSecret: SYNTHETIC.huggingFaceToken(),
    },
    {
      ruleId: 'AG-SEC-013',
      line: `SUPABASE_ACCESS_TOKEN=${SYNTHETIC.supabasePat()}`,
      rawSecret: SYNTHETIC.supabasePat(),
    },
    {
      ruleId: 'AG-SEC-013',
      line: `SUPABASE_SECRET_KEY=${SYNTHETIC.supabaseSecret()}`,
      rawSecret: SYNTHETIC.supabaseSecret(),
    },
    {
      ruleId: 'AG-SEC-014',
      line: `DISCORD_WEBHOOK=${SYNTHETIC.discordWebhook()}`,
      rawSecret: SYNTHETIC.discordWebhook(),
    },
    {
      ruleId: 'AG-SEC-014',
      line: `DISCORD_BOT_TOKEN=${SYNTHETIC.discordBotToken()}`,
      rawSecret: SYNTHETIC.discordBotToken(),
    },
    {
      ruleId: 'AG-SEC-015',
      line: `TWILIO_API_KEY=${SYNTHETIC.twilioKey()}`,
      rawSecret: SYNTHETIC.twilioKey(),
    },
    {
      ruleId: 'AG-SEC-015',
      line: `TWILIO_AUTH_TOKEN=${SYNTHETIC.twilioAuthToken()}`,
      rawSecret: SYNTHETIC.twilioAuthToken(),
    },
    {
      ruleId: 'AG-SEC-016',
      line: `DATABASE_URL=${SYNTHETIC.databaseUri()}`,
      rawSecret: SYNTHETIC.databaseUri(),
    },
    {
      ruleId: 'AG-SEC-017',
      line: SYNTHETIC.pemPrivateKeyHeader(),
      rawSecret: SYNTHETIC.pemPrivateKeyHeader(),
    },
    {
      ruleId: 'AG-SEC-018',
      line: `ID_TOKEN=${SYNTHETIC.jwtToken()}`,
      rawSecret: SYNTHETIC.jwtToken(),
    },
    {
      ruleId: 'AG-SEC-019',
      line: `Authorization: Bearer ${SYNTHETIC.bearerToken()}`,
      rawSecret: SYNTHETIC.bearerToken(),
    },
    {
      ruleId: 'AG-SEC-020',
      line: `mycli --api-key ${SYNTHETIC.cliToken()} --verbose`,
      rawSecret: SYNTHETIC.cliToken(),
    },
    {
      ruleId: 'AG-SEC-021',
      line: `SERVICE_API_KEY="${SYNTHETIC.genericSecret()}"`,
      rawSecret: SYNTHETIC.genericSecret(),
    },
    {
      ruleId: 'AG-SEC-022',
      line: `OPENROUTER_API_KEY=${SYNTHETIC.openRouterKey()}`,
      rawSecret: SYNTHETIC.openRouterKey(),
    },
    {
      ruleId: 'AG-SEC-023',
      line: `GROQ_API_KEY=${SYNTHETIC.groqKey()}`,
      rawSecret: SYNTHETIC.groqKey(),
    },
  ];

  for (const tc of cases) {
    it(`detects ${tc.ruleId} and masks the raw secret`, () => {
      const detections = detectSecretsInLine(tc.line, 1, tc.ctx ?? DEFAULT_CTX);
      const match = detections.find((d) => d.ruleId === tc.ruleId);
      assert.ok(
        match,
        `Expected ${tc.ruleId} for line; got: [${detections.map((d) => d.ruleId).join(', ')}]`,
      );
      if (tc.ruleId === 'AG-SEC-017') {
        assert.ok(match.maskedMatch.includes('[REDACTED]'), 'PEM maskedMatch must include [REDACTED]');
      } else {
        assert.ok(!match.maskedMatch.includes(tc.rawSecret), 'maskedMatch must not leak raw secret');
        assert.ok(!match.maskedSnippet.includes(tc.rawSecret), 'maskedSnippet must not leak raw secret');
      }
      assert.ok(match.maskedSnippet.length <= 140, 'maskedSnippet must be <= 140 chars');
      assert.ok(match.line === 1);
      assert.ok(match.column >= 1);
      assert.ok(match.endColumn > match.column);
    });
  }

  it('detects multiline PEM private key via detectSecretsInText', () => {
    const text = `prefix line\n${SYNTHETIC.pemPrivateKeyBlock()}\nsuffix line\n`;
    const detections = detectSecretsInText(text, DEFAULT_CTX);
    const pem = detections.find((d) => d.ruleId === 'AG-SEC-017');
    assert.ok(pem, 'Expected AG-SEC-017 detection');
    assert.equal(pem.line, 2);
  });

  it('masks single-line JSON-escaped PEM body and still scans subsequent lines', () => {
    const pemBody = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ9xK2mP7qR4tV8wY1';
    const header = ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ');
    const footer = ['-----END', 'PRIVATE', 'KEY-----'].join(' ');
    const siblingKey = SYNTHETIC.anthropicKey();
    const text = [
      `  "private_key": "${header}\\n${pemBody}\\n${footer}",`,
      `  "api_key": "${siblingKey}"`,
    ].join('\n');

    const detections = detectSecretsInText(text, DEFAULT_CTX);
    const pem = detections.find((d) => d.ruleId === 'AG-SEC-017');
    const sec001 = detections.find((d) => d.ruleId === 'AG-SEC-001');
    assert.ok(pem, 'Expected AG-SEC-017 for single-line JSON-escaped PEM');
    assert.ok(sec001, 'Expected subsequent line to still be scanned for AG-SEC-001');
    assert.ok(!pem.maskedMatch.includes(pemBody), 'maskedMatch must not leak PEM body');
    assert.ok(!pem.maskedSnippet.includes(pemBody), 'maskedSnippet must not leak PEM body');
    assert.ok(pem.maskedMatch.includes('[REDACTED]'));
    assert.ok(!sec001.maskedSnippet.includes(siblingKey));
  });

  it('masks double-escaped Claude allowlist PEM without leaking base64 body', () => {
    const pemBody = 'MIIEowIBAAKCAQEA9xK2mP7qR4tV8wY1zB5cD6fG3hJ0kL9nM2pQ4rS6tU8v';
    const header = ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    const footer = ['-----END', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    const line = `      "Bash(echo \\"${header}\\\\n${pemBody}\\\\n${footer}\\")"`;

    const detections = detectSecretsInCommand(line, {
      filePath: '.claude/settings.local.json',
      sourceKind: 'claude-settings',
    });
    const pem = detections.find((d) => d.ruleId === 'AG-SEC-017');
    assert.ok(pem, 'Expected AG-SEC-017 for double-escaped Claude allowlist PEM');
    assert.ok(!pem.maskedMatch.includes(pemBody), 'maskedMatch must not leak PEM body');
    assert.ok(!pem.maskedSnippet.includes(pemBody), 'maskedSnippet must not leak PEM body');
    assert.ok(pem.maskedMatch.includes('[REDACTED]'));
  });

  it('detects inline credentials in shell commands via detectSecretsInCommand', () => {
    const token = SYNTHETIC.cliToken();
    const detections = detectSecretsInCommand(
      `curl -H "X-API-Key: ${token}" https://api.example.com/data`,
      { filePath: '~/.zsh_history', sourceKind: 'shell-history' },
      7,
    );
    assert.ok(detections.length >= 1, 'Expected detection in command');
    assert.equal(detections[0]?.line, 7);
    assert.ok(!detections[0]?.maskedSnippet.includes(token));
  });
});

describe('False-positive suppression', () => {
  it('suppresses placeholder provider-like strings', () => {
    const fakeAnthropic = ['sk', 'ant', 'your', 'key', 'here', '00000000000000'].join('-');
    const fakeGithub = ['gh', 'p', 'x'.repeat(36)].join('_');
    assert.equal(detectSecretsInLine(`ANTHROPIC_API_KEY=${fakeAnthropic}`, 1, DEFAULT_CTX).length, 0);
    assert.equal(detectSecretsInLine(`GITHUB_TOKEN=${fakeGithub}`, 1, DEFAULT_CTX).length, 0);
  });

  it('never flags Stripe publishable keys', () => {
    const pk = SYNTHETIC.stripePublishableKey();
    assert.equal(detectSecretsInLine(`STRIPE_PUBLISHABLE_KEY=${pk}`, 1, DEFAULT_CTX).length, 0);
  });

  it('suppresses UUIDs, 40-char git SHAs, SRI hashes, and env var references', () => {
    const lines = [
      'API_KEY=550e8400-e29b-41d4-a716-446655440000',
      'COMMIT_TOKEN=0123456789abcdef0123456789abcdef01234567',
      'INTEGRITY_KEY=sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC',
      'ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY',
      'GITHUB_TOKEN=${env:GITHUB_TOKEN}',
      'API_KEY={{SECRET_VALUE}}',
      'API_TOKEN=<YOUR_API_TOKEN>',
      'API_KEY=process.env.MY_API_KEY',
    ];
    for (const line of lines) {
      const found = detectSecretsInLine(line, 1, DEFAULT_CTX);
      assert.equal(found.length, 0, `Expected 0 detections for: ${line}`);
    }
  });

  it('honors inline agent-guard:ignore directive', () => {
    const key = SYNTHETIC.anthropicKey();
    const line = `ANTHROPIC_API_KEY=${key} # agent-guard:ignore`;
    assert.equal(detectSecretsInLine(line, 1, DEFAULT_CTX).length, 0);
    const line2 = `ANTHROPIC_API_KEY=${key} // agent-guard-ignore`;
    assert.equal(detectSecretsInLine(line2, 1, DEFAULT_CTX).length, 0);
  });

  it('suppresses localhost dev default database URIs but flags weak passwords on remote hosts', () => {
    const devUri = 'postgres://postgres:postgres@localhost:5432/mydb';
    assert.equal(detectSecretsInLine(`DATABASE_URL=${devUri}`, 1, DEFAULT_CTX).length, 0);

    const localWeak = 'postgres://postgres:postgres@localhost/app';
    assert.equal(detectSecretsInLine(`DATABASE_URL=${localWeak}`, 1, DEFAULT_CTX).length, 0);

    const remoteWeak = ['postgres://admin', 'password@prod.rds.amazonaws.com/app'].join(':');
    const found = detectSecretsInLine(`DATABASE_URL=${remoteWeak}`, 1, DEFAULT_CTX);
    assert.ok(
      found.some((d) => d.ruleId === 'AG-SEC-016'),
      `Expected AG-SEC-016 for remote weak DB URI, got [${found.map((d) => d.ruleId).join(', ')}]`,
    );
  });

  it('identifies obvious false positives via isLikelyFalsePositive', () => {
    assert.equal(isLikelyFalsePositive('your-api-key-here'), true);
    assert.equal(isLikelyFalsePositive('550e8400-e29b-41d4-a716-446655440000'), true);
    assert.equal(isLikelyFalsePositive('${env:GITHUB_TOKEN}'), true);
    assert.equal(isLikelyFalsePositive('data:image/png;base64,iVBORw0KGgo='), true);
  });

  it('suppresses unquoted code expressions in .ts while still detecting quoted .ts and unquoted .env secrets', () => {
    const tsCtx: DetectContext = { filePath: 'src/client.ts', sourceKind: 'other' };
    const envCtx: DetectContext = { filePath: '.env', sourceKind: 'env-file' };
    const secret = SYNTHETIC.genericSecret();

    const fpLines = [
      'const token = SYNTHETIC_SECRETS.anthropicKey();',
      'apiKey: config.auth.secretKey',
      'const apiKey = defaultClientSecret;',
      'const apiKey = `Bearer ${token}`;',
    ];
    for (const line of fpLines) {
      const found = detectSecretsInLine(line, 1, tsCtx);
      assert.equal(found.length, 0, `Expected 0 detections for .ts line: ${line}`);
    }

    const quotedTs = detectSecretsInLine(`const apiKey = "${secret}";`, 1, tsCtx);
    assert.ok(
      quotedTs.some((d) => d.ruleId === 'AG-SEC-021'),
      'Expected AG-SEC-021 for quoted literal in .ts',
    );

    const unquotedEnv = detectSecretsInLine(`API_KEY=${secret}`, 1, envCtx);
    assert.ok(
      unquotedEnv.some((d) => d.ruleId === 'AG-SEC-021'),
      'Expected AG-SEC-021 for unquoted literal in .env',
    );
  });

  it('suppresses word-level placeholders and uniform-case alpha slugs while still catching real keys', () => {
    const envCtx: DetectContext = {
      filePath: '.env.example',
      sourceKind: 'env-file',
      isExampleFile: true,
    };
    const placeholders = [
      'TDB_OPENROUTER_API_KEY=replace-with-openrouter-key',
      'TDB_OPENROUTER_API_KEY=openrouter-key-goes-here',
      'TDB_OPENROUTER_API_KEY=your-openrouter-key',
      'TDB_OPENROUTER_API_KEY=your-openrouter-api-key-here',
      'TDB_OPENROUTER_API_KEY=set-me',
      'TDB_OPENROUTER_API_KEY=set-me-to-openrouter-key',
      'TDB_OPENROUTER_API_KEY=replace-with-v2-key',
      'TDB_OPENROUTER_API_KEY=REPLACE_WITH_OPENROUTER_KEY',
      'TDB_OPENROUTER_API_KEY=replaceWithOpenrouterKey',
      'TDB_OPENROUTER_API_KEY=insert-openrouter-api-key-here',
      'TDB_OPENROUTER_API_KEY=paste-client-secret-from-dashboard',
      'AUTH_SECRET=generate-a-random-string',
      'AUTH_SECRET=CONFIGURE_SECRET_IN_VAULT',
      'DATABASE_URL=postgres://admin:replace-with-db-pass@prod.rds.amazonaws.com/app',
    ];
    for (const line of placeholders) {
      const found = detectSecretsInLine(line, 2, envCtx);
      assert.equal(found.length, 0, `Expected 0 detections for placeholder: ${line}`);
    }

    const realOpenRouter = detectSecretsInLine(
      `TDB_OPENROUTER_API_KEY=${SYNTHETIC.openRouterKey()}`,
      2,
      envCtx,
    );
    assert.ok(
      realOpenRouter.some((d) => d.ruleId === 'AG-SEC-022'),
      'Real OpenRouter key must still be detected',
    );

    const realGeneric = detectSecretsInLine(
      `TDB_OPENROUTER_API_KEY=${SYNTHETIC.genericSecret()}`,
      2,
      envCtx,
    );
    assert.ok(
      realGeneric.some((d) => d.ruleId === 'AG-SEC-021'),
      'Real high-entropy generic secret must still be detected',
    );

    // Real key prefixed with a placeholder word (e.g. HERE_<random 40 chars>) must NOT be suppressed
    const herePrefixedSecret = `HERE_${SYNTHETIC.genericSecret()}x9K2mPq7vL4w`;
    const realHerePrefixed = detectSecretsInLine(
      `MAPS_API_KEY=${herePrefixedSecret}`,
      2,
      { filePath: '.env', sourceKind: 'env-file' },
    );
    assert.ok(
      realHerePrefixed.some((d) => d.ruleId === 'AG-SEC-021'),
      'HERE_<random 40 chars> must not be suppressed by placeholder word matching',
    );

    // Diceware-style passphrase on a password key outside example files must still be detected,
    // while example-file placeholders and password placeholders remain suppressed
    const diceware = detectSecretsInLine(
      'DB_PASSWORD=velvet-quartz-falcon-prism',
      2,
      { filePath: '.env', sourceKind: 'env-file' },
    );
    assert.ok(
      diceware.some((d) => d.ruleId === 'AG-SEC-021'),
      'High-entropy Diceware passphrase on PASSWORD key in non-example file must be detected',
    );
    assert.equal(
      detectSecretsInLine('DB_PASSWORD=replace-with-db-password', 2, {
        filePath: '.env',
        sourceKind: 'env-file',
      }).length,
      0,
      'Placeholder password must still be suppressed',
    );
    assert.equal(
      detectSecretsInLine('DB_PASSWORD=velvet-quartz-falcon-prism', 2, envCtx).length,
      0,
      'Uniform-case alpha slug in .env.example remains suppressed',
    );
  });

  it('suppresses optional chaining, .astro/.vue/.svelte expressions, and LLM token metrics', () => {
    const astroCtx: DetectContext = {
      filePath: 'src/components/ContextScalingAnatomy.astro',
      sourceKind: 'other',
    };
    const unknownExtCtx: DetectContext = {
      filePath: 'docs/notes.txt',
      sourceKind: 'other',
    };

    const benignLines: Array<{ line: string; ctx: DetectContext }> = [
      { line: 'const tokens = doc.variants?.L?.estimated_tokens;', ctx: astroCtx },
      { line: 'const api_token = doc.variants?.L?.estimated_tokens;', ctx: astroCtx },
      { line: 'estimated_tokens: doc.variants?.L?.estimated_tokens', ctx: astroCtx },
      { line: 'api_token = doc.variants?.L?.estimated_tokens', ctx: unknownExtCtx },
      { line: 'estimated_tokens = "aB9cD2eF7gH4jK8mN3pQ6rS5tU1v"', ctx: astroCtx },
      { line: 'prompt_tokens = "aB9cD2eF7gH4jK8mN3pQ6rS5tU1v"', ctx: astroCtx },
      { line: 'token_budget = "aB9cD2eF7gH4jK8mN3pQ6rS5tU1v"', ctx: astroCtx },
    ];
    for (const tc of benignLines) {
      const found = detectSecretsInLine(tc.line, 88, tc.ctx);
      assert.equal(found.length, 0, `Expected 0 detections for: ${tc.line}`);
    }

    // Quoted secret in .astro must still be caught
    const secret = SYNTHETIC.genericSecret();
    const quotedAstro = detectSecretsInLine(`const api_token = "${secret}";`, 88, astroCtx);
    assert.ok(
      quotedAstro.some((d) => d.ruleId === 'AG-SEC-021'),
      'Expected AG-SEC-021 for quoted secret literal in .astro',
    );
  });
});

describe('Overlapping-span deduplication', () => {
  it('keeps the provider-specific rule when generic rule overlaps the same span', () => {
    const key = SYNTHETIC.anthropicKey();
    const detections = detectSecretsInLine(`ANTHROPIC_API_KEY="${key}"`, 1, DEFAULT_CTX);
    const sec001 = detections.filter((d) => d.ruleId === 'AG-SEC-001');
    const sec021 = detections.filter((d) => d.ruleId === 'AG-SEC-021');
    assert.equal(sec001.length, 1, 'Expected AG-SEC-001 to win');
    assert.equal(sec021.length, 0, 'Expected AG-SEC-021 to be deduplicated');
  });
});

describe('Strict masking invariants', () => {
  it('never leaks raw secrets through maskSecret', () => {
    const secrets = [
      'abcd',
      '12345678',
      'abcdefghijkl',
      SYNTHETIC.anthropicKey(),
      SYNTHETIC.githubToken(),
      SYNTHETIC.awsAccessKeyId(),
      SYNTHETIC.databaseUri(),
      SYNTHETIC.pemPrivateKeyBlock(),
      SYNTHETIC.jwtToken(),
    ];
    for (const secret of secrets) {
      const masked = maskSecret(secret);
      assert.ok(masked.length > 0);
      assert.ok(!masked.includes(secret), `maskSecret leaked raw value for length ${secret.length}`);
    }
  });

  it('masks database URI password while preserving scheme, user, and host', () => {
    const uri = SYNTHETIC.databaseUri();
    const masked = maskSecret(uri);
    assert.ok(masked.startsWith('postgres://appuser:'), `Unexpected masked URI: ${masked}`);
    assert.ok(masked.includes('****@db.internal.prod:5432/appdb'));
    assert.ok(!masked.includes(uri));
  });

  it('masks PEM private key header with [REDACTED]', () => {
    const header = SYNTHETIC.pemPrivateKeyHeader();
    const masked = maskSecret(header);
    assert.ok(masked.includes('PRIVATE KEY-----'));
    assert.ok(masked.includes('[REDACTED]'));
  });

  it('maskLineSnippet replaces spans and caps output at 140 chars', () => {
    const secret = SYNTHETIC.githubToken();
    const prefix = 'x'.repeat(90);
    const suffix = 'y'.repeat(90);
    const line = `${prefix} token=${secret} ${suffix}`;
    const start = line.indexOf(secret);
    const masked = maskSecret(secret);
    const snippet = maskLineSnippet(line, [{ start, end: start + secret.length, masked }], 140);
    assert.ok(snippet.length <= 140, `Expected snippet <= 140, got ${snippet.length}`);
    assert.ok(!snippet.includes(secret), 'maskLineSnippet must not leak raw secret');
    assert.ok(snippet.includes(masked), 'maskLineSnippet should include masked token');
  });

  it('tighter maskSecret caps (Bug #7): 0 chars for <=11, 2...2 for 12..23, 3...3 for >=24, bounded provider prefix', () => {
    const short10 = 'a1B2c3D4e5';
    assert.equal(short10.length, 10);
    const maskedShort = maskSecret(short10);
    assert.match(maskedShort, /^\*+$/, `Expected asterisks only for 10-char secret, got ${maskedShort}`);
    assert.ok(!maskedShort.includes('a') && !maskedShort.includes('5'));

    const pass16 = 'A9kP2mX7qL4vR8wZ';
    assert.equal(pass16.length, 16);
    const masked16 = maskSecret(pass16);
    assert.equal(masked16, 'A9...wZ', '16-char generic secret must mask to 2...2 (4/16 = 25% shown)');

    const gen24 = 'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8';
    assert.equal(gen24.length, 24);
    assert.equal(maskSecret(gen24), 'Ab1...Op8');

    const anthropic = SYNTHETIC.anthropicKey();
    const maskedAnthropic = maskSecret(anthropic);
    const [lead, tail] = maskedAnthropic.split('...');
    assert.ok(lead && tail, `Expected lead...tail format, got ${maskedAnthropic}`);
    assert.ok(lead.length <= 8, `Expected provider prefix <= 8 chars, got ${lead.length} (${lead})`);
    assert.equal(tail.length, 3, `Expected 3 trailing chars, got ${tail.length} (${tail})`);
    assert.ok(!maskedAnthropic.includes(anthropic));
  });

  it('computeFindingId is deterministic, secret-free, and returns 16 hex chars (Bug #6)', () => {
    const id1 = computeFindingId('AG-SEC-001', '.claude/settings.local.json', 'permissions.allow[0]', 0);
    const id2 = computeFindingId('AG-SEC-001', '.claude/settings.local.json', 'permissions.allow[0]', 0);
    const id3 = computeFindingId('AG-SEC-001', '.claude/settings.local.json', 'permissions.allow[1]', 0);
    const id4 = computeFindingId('AG-SEC-001', '.claude/settings.local.json', 'permissions.allow[0]', 1);
    assert.match(id1, /^[0-9a-f]{16}$/);
    assert.equal(id1, id2);
    assert.notEqual(id1, id3);
    assert.notEqual(id1, id4);
  });
});
