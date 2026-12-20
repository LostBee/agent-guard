# agent-guard

Offline CLI, Git pre-commit hook, and GitHub Action that detects and surgically remediates plaintext secrets leaked in AI coding agent configs (`.claude/`, `.cursor/`, `.codex/`, `.windsurf/`, `mcp.json`, `.env*`, git history, and shell history).

**0 runtime dependencies · 100% offline · 0 telemetry · Node >=20 (Windows / macOS / Linux)**

## Quick Audit (10 seconds)

```sh
# Once published to npm:
npx agent-guard scan

# Until published to npm, run directly from GitHub or a local build:
npx github:LostBee/agent-guard scan
```

From a local clone:

```sh
git clone https://github.com/LostBee/agent-guard.git
cd agent-guard
npm ci --ignore-scripts && npm run build
node dist/bin.js scan /path/to/your-repo
```

## Demo Output

Verbatim output captured against a disposable repository containing a raw Anthropic key in `.claude/settings.local.json` (`permissions.allow`), a hardcoded GitHub token in `.mcp.json`, an unignored `.claude/settings.local.json`, and a `.env` file without Claude deny rules:

### `agent-guard scan . --no-color`

```text
agent-guard v0.1.0 — offline AI agent secret & config audit

.claude/settings.local.json
  CRITICAL  L4:34   AG-CFG-001  Anthropic API Key hardcoded in Claude permissions.allow[0] (sk-ant-a...9kQz).
            Match:  sk-ant-a...9kQz
            Line:   "Bash(curl -H \"x-api-key: sk-ant-a...9kQz\" https://api.anthropic.com/v1/messages)"
            Fix:    Parameterize with $ANTHROPIC_API_KEY or remove from permissions.allow (auto-fixable via `agent-guard fix`).
  HIGH      L1:1    AG-HYG-002  .claude/settings.local.json exists in a Git repository and is not ignored by .gitignore.
            Match:  .claude/settings.local.json
            Line:   .claude/settings.local.json is not ignored by .gitignore
            Fix:    Add `.claude/settings.local.json` to `.gitignore` (auto-fixable via `agent-guard fix` or `agent-guard harden`).

.mcp.json
  CRITICAL  L10:26  AG-CFG-002  Hardcoded secret in mcpServers.github.env.GITHUB_TOKEN (ghp_...xY8z).
            Match:  ghp_...xY8z
            Line:   "GITHUB_TOKEN": "ghp_...xY8z"
            Fix:    Replace literal value with ${env:GITHUB_TOKEN} (auto-fixable via `agent-guard fix`).

.claude/settings.json
  MEDIUM    L1:1    AG-HYG-004  A local .env file exists alongside .claude/, but .claude/settings.json lacks permissions.deny rules blocking .env reads.
            Match:  .env
            Line:   .claude/settings.json lacks permissions.deny rules for .env
            Fix:    Run `agent-guard harden` to add `.env` deny rules to `.claude/settings.json`.

Found 4 issues (2 critical, 1 high, 1 medium, 0 low) across 3 files in 106ms.
Tip: 3 issues are auto-fixable. Run 'agent-guard fix --dry-run' to preview or 'agent-guard harden' to add deny rules.
```

### `agent-guard fix --dry-run --no-color`

```text
agent-guard v0.1.0 — fix (dry-run)

[PLANNED] .claude/settings.local.json AG-CFG-001 — Parameterize inline secret in permissions.allow[0] using $ANTHROPIC_API_KEY
  Before: Bash(curl -H "x-api-key: sk-ant-a...9kQz" https://api.anthropic.com/v1/messages)
  After:  Bash(curl -H "x-api-key: ${ANTHROPIC_API_KEY}" https://api.anthropic.com/v1/messages)
[PLANNED] .mcp.json AG-CFG-002 — Parameterize hardcoded secret in mcpServers.github.env.GITHUB_TOKEN
  Before: "GITHUB_TOKEN": "ghp_...xY8z"
  After:  "GITHUB_TOKEN": "${env:GITHUB_TOKEN}"
[PLANNED] .gitignore AG-HYG-002 — Add missing ignore entries to .gitignore: .claude/settings.local.json, .env.*, !.env.example
  Before: (missing: .claude/settings.local.json, .env.*, !.env.example)
  After:  .claude/settings.local.json
.env.*
!.env.example

Dry-run: 3 fixes planned (0 files modified).
1 additional finding requires manual remediation.
```

### `agent-guard harden --dry-run --no-color`

```text
agent-guard v0.1.0 — harden (dry-run)
Tools: claude

[UPDATE] .gitignore — Add 5 missing secret protection rule(s) to .gitignore
         +5 entries: .claude/settings.local.json, .env.*, !.env.example, !.env.sample, !.env.template
[CREATE] .claude/settings.json — Create .claude/settings.json with 26 .env deny rules
         +26 entries: Read(.env), Read(.env.local), Read(.env.development), Read(.env.development.*), Read(.env.production) (+21 more)

Dry-run: 2 files would be created or updated.
```

## The Problem

AI coding agents introduce credential leak surfaces that standard git-only secret scanners miss:

1. **Approval allowlist persistence (`anthropics/claude-code#13106`):** Clicking "Yes, and don't ask again" on a command that contains an inline key (`curl -H "x-api-key: ..."`, `ANTHROPIC_API_KEY=... npm test`) writes the raw command string into `.claude/settings.local.json` under `permissions.allow`.
2. **Hardcoded MCP configs:** `mcp.json`, `.mcp.json`, `.cursor/mcp.json`, and `.windsurf/mcp.json` routinely store literal tokens inside `mcpServers.*.env` or CLI `args` instead of `${env:VAR}` references.
3. **`.gitignore` does not stop local agent reads:** Putting `.env` in `.gitignore` keeps it out of commits, not out of the context window. Without explicit deny/ignore rules in `.claude/settings.json`, `.cursorignore`, or `.codeiumignore`, agents can still read `.env` files directly off disk.
4. **Shell history credential leaks:** One-off CLI flags (`--token`, `--api-key`, `Authorization: Bearer ...`) persist in Bash, Zsh, Fish, and Windows PowerShell `PSReadLine` history files outside any repository.

## How It Compares

`agent-guard` complements general-purpose secret scanners rather than replacing them:

| Capability | `agent-guard` | Gitleaks / TruffleHog | `.gitignore` |
| :--- | :--- | :--- | :--- |
| Primary focus | AI coding agent configs, MCP, `.env` hygiene, shell history | Full-repo & git history secret scanning | Excluding files from git tracking |
| Parses `.claude/settings*.json` allowlists (`#13106`) | Yes (`AG-CFG-001`) | Text/regex only | No |
| Parses `mcp.json` `env` and `args` (with JSONC support) | Yes (`AG-CFG-002`) | Text/regex only | No |
| Detects missing agent `.env` deny rules | Yes (`AG-HYG-004`) | No | No |
| Surgical auto-fix (`${env:VAR}`, `.bak` backups) | Yes (`fix`) | No | No |
| Proactive agent hardening (`.claude`, `.cursor`, `.windsurf`, `.codex`) | Yes (`harden`) | No | No |
| Shell history scanning (Bash/Zsh/Fish/PowerShell) | Yes (`--shell-history`) | No | No |
| Broad enterprise rule catalog & live verification | 21 secret + 7 hygiene rules, offline only | Hundreds of rules; TruffleHog supports live verification | N/A |

Use `agent-guard` for AI-agent config auditing, local remediation, and deny-rule hardening. Pair it with Gitleaks or TruffleHog in CI if you need full-repository historical scanning across arbitrary source files and hundreds of SaaS token formats.

## Commands & Flags

```text
agent-guard scan [path] [options]
agent-guard fix [path] [options]
agent-guard harden [path] [options]
agent-guard hook <install|uninstall|status> [path] [options]
agent-guard --help | --version
```

### `scan`

Audit AI agent configs, `.env` files, git history, and shell history for leaked secrets.

| Flag | Description |
| :--- | :--- |
| `-g, --global` | Also scan global user configs (`~/.claude`, `~/.cursor`, `~/.codex`, `~/.windsurf`) |
| `--staged` | Scan only git staged files from the index (used by pre-commit hooks) |
| `--shell-history` | Also scan Bash, Zsh, Fish, and PowerShell `PSReadLine` history (reads last 1 MiB tail for large files) |
| `--git-history` | Also scan recent git commits touching AI config and `.env` files |
| `--max-commits <n>` | Max commits for `--git-history` (default: `50`) |
| `--json` | Output structured JSON (`ScanResult`). Mutually exclusive with `--sarif` |
| `--sarif` | Output SARIF 2.1.0 JSON for GitHub Code Scanning. Mutually exclusive with `--json` |
| `--fail-on <severity>` | Exit `1` if any finding is `>= severity`: `critical\|high\|medium\|low` (default: `low`) |
| `-q, --quiet` | Omit banner and tips |
| `--no-color` | Disable ANSI colors (also honors `NO_COLOR`) |

### `fix`

Surgically parameterize inline secrets in `.claude/settings*.json` (`permissions.allow`) and MCP configs (`mcpServers.*.env` / `args`), remove unparameterizable entries (such as PEM private keys), and add missing `.gitignore` entries.

| Flag | Description |
| :--- | :--- |
| `--dry-run` | Preview planned changes without modifying files |
| `-y, --yes` | Apply fixes without interactive confirmation |
| `--no-backup` | Skip creating `.bak` backup files before editing |
| `-g, --global` | Also remediate global user configs |
| `--json` | Output structured JSON (`FixResult`) |
| `--no-color` | Disable ANSI colors |

### `harden`

Idempotently add `.env` deny rules to `.claude/settings.json`, ignore rules to `.cursorignore` / `.codeiumignore`, and protection entries to `.gitignore` (keeping `.env.example`, `.env.sample`, and `.env.template` readable). Running `harden` a second time reports `noop` for already-hardened files.

| Flag | Description |
| :--- | :--- |
| `--dry-run` | Preview planned edits without modifying files |
| `--tools <list>` | Comma-separated tools: `claude,cursor,windsurf,codex` (auto-detected if omitted) |
| `--json` | Output structured JSON (`HardenResult`) |
| `--no-color` | Disable ANSI colors |

### `hook <install|uninstall|status>`

Manage a git `pre-commit` hook that runs `agent-guard scan --staged`. Resolves hooks via `git rev-parse --git-path hooks` so submodules, `core.hooksPath`, and git worktrees work properly. Chains cleanly onto existing POSIX shell hooks and refuses to clobber unknown hooks without `--force`.

| Flag | Description |
| :--- | :--- |
| `--force` | Overwrite an unknown existing `pre-commit` hook (creates `pre-commit.bak`) |
| `--json` | Output structured JSON (`HookResult`) |
| `--no-color` | Disable ANSI colors |

## What Gets Audited

### Scan Targets

- **Local repository:** `.claude/` (`settings.local.json`, `settings.json`, `mcp.json`, `*.json`), `CLAUDE.md`, `CLAUDE.local.md`, `.cursor/` (`mcp.json`, `*.json`, `rules/**`), `.cursorrules`, `.codex/` (`config.toml`, `*.json`, `*.env*`), `AGENTS.md`, `.windsurf/` (`mcp.json`, `rules/**`, `*.json`), `.windsurfrules`, `.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `.github/copilot-instructions.md`, and `.env` / `.env.*` (root and depth `<= 2`).
  - Properly gitignored `.env` files are not flagged line-by-line as secret leaks; instead, `AG-HYG-004` warns if `.claude/` or `.cursor/` lacks `.env` deny/ignore protection.
  - Git-tracked `.env` files trigger `AG-HYG-003` (`critical`) and are scanned line by line.
  - `.env.example` / `.env.sample` / `.env.template` are scanned for real-looking values (`AG-HYG-005`).
- **Global (`--global`):** `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.claude.json`, `~/.cursor/mcp.json`, `~/.cursor/settings.json`, `~/.codex/config.toml`, `~/.codex/auth.json`, `~/.codeium/windsurf/mcp_config.json`, `~/.windsurf/mcp.json`.
- **Staged (`--staged`):** Reads directly from the git index (`git show :<path>`) so unstaged working-tree changes do not interfere with pre-commit checks.
- **Git history (`--git-history`):** Scans added lines in recent commits touching AI config and `.env` files (up to `--max-commits`, default `50`).
- **Shell history (`--shell-history`):** Bash (`$HISTFILE` or `~/.bash_history`), Zsh (`~/.zsh_history`), Fish (`$XDG_DATA_HOME/fish/fish_history` or `~/.local/share/fish/fish_history`), and PowerShell `PSReadLine` (`ConsoleHost_history.txt` on Windows/macOS/Linux).

### Rule Coverage (21 Secret Rules + 7 Config/Hygiene Rules)

- **Secret rules (`AG-SEC-001` to `AG-SEC-021`):** Anthropic, OpenAI, AWS Access Key ID, AWS Secret Access Key, Google/GCP API Key, GitHub token (`ghp_`/`github_pat_`), GitLab token, Stripe live/restricted key, Slack token/webhook, npm token, PyPI token, HuggingFace token, Supabase secret key, Discord token/webhook, Twilio key/auth token, database URIs with credentials, PEM private keys, JWTs (with header validation), `Authorization` Bearer/Basic/Token headers, inline CLI credential flags (`--token`, `--api-key`, `--password`, etc.), and generic high-entropy secret assignments.
- **AI-config & hygiene rules:**
  - `AG-CFG-001`: Inline secret in `.claude/settings*.json` `permissions.allow[]`
  - `AG-CFG-002`: Hardcoded secret in `mcpServers.*.env` or `mcpServers.*.args`
  - `AG-HYG-001`: `.claude/settings.local.json` tracked in git
  - `AG-HYG-002`: `.claude/settings.local.json` exists in a git repo and is not gitignored
  - `AG-HYG-003`: Non-example `.env` file tracked in git
  - `AG-HYG-004`: `.env` exists alongside `.claude/` or `.cursor/` without deny/ignore protection
  - `AG-HYG-005`: Real-looking secret inside `.env.example` / `.env.sample` / `.env.template`

## False-Positive Controls

- **Inline ignore comment:** Add `agent-guard:ignore` (or `agent-guard-ignore`) anywhere on a line to suppress all detections on that line.
- **Env var & template references:** Values starting with `$`, `${`, `{{`, `process.env.`, `os.environ`, `import.meta.env`, `Deno.env`, `%...%`, or wrapped in `<...>` are ignored.
- **Placeholder suppression:** Common placeholders (`example`, `sample`, `dummy`, `fake`, `mock`, `placeholder`, `your-key`, `changeme`, `redacted`, `xxxx`, etc.) and low-entropy tokens are suppressed even when prefixed like a real key.
- **Non-secret formats:** UUIDs, bare 40/64-char hex commit SHAs/digests (for generic rules), Subresource Integrity hashes (`sha256-...`), and `data:` URIs are ignored.
- **Span deduplication:** When a provider-specific rule and a generic rule match the same span, only the higher-priority match is reported.

## GitHub Action & SARIF Code Scanning

Uses the composite action defined in [`action.yml`](action.yml). Available inputs: `path` (default `.`), `fail-on` (default `high`), `sarif-file` (default `''`), and `git-history` (default `'false'`).

```yaml
name: agent-guard
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  secret-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # Needed only when git-history is 'true'

      - name: Run agent-guard
        id: guard
        continue-on-error: true
        uses: LostBee/agent-guard@main
        with:
          path: '.'
          fail-on: 'high'
          sarif-file: 'agent-guard.sarif'
          git-history: 'false'

      - name: Upload SARIF report
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: agent-guard.sarif

      - name: Enforce exit status
        if: steps.guard.outcome == 'failure'
        run: exit 1
```

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean scan (no findings `>= --fail-on`), successful `fix`/`harden`/`hook`, or `--help`/`--version` |
| `1` | `scan` found at least one issue meeting or exceeding `--fail-on` |
| `2` | Invalid CLI usage/unknown flag, missing target path, `--json` + `--sarif` together, hook `conflict` without `--force`, `hook` run outside a git repo, or non-interactive `fix` without `--yes`/`--dry-run` |

## Security & Privacy Guarantees

- **Zero runtime dependencies:** `"dependencies": {}` in `package.json`. Nothing is fetched at runtime.
- **Zero network calls, zero telemetry:** No `fetch`, `http`, `https`, `net`, `tls`, `dns`, or `dgram` imports in `src/`.
- **Strict secret masking:** Raw secret values are never printed, logged, or serialized to `stdout`, `stderr`, `--json`, or `--sarif`. Only masked matches (`sk-ant-a...9kQz`, `ghp_...xY8z`, `scheme://user:****@host`, or redacted PEM headers) leave the detector.
- **Safe backups before edits:** `fix` creates `<file>.bak` (or `<file>.bak.<timestamp>` if `.bak` already exists) before modifying files unless `--no-backup` is passed. Line endings (`CRLF`/`LF`) are preserved.
- **Non-TTY refusal for `fix`:** When run in CI, pipes, or scripts without `--yes` or `--dry-run`, `fix` refuses to mutate files, prints the planned preview, and exits `2`.
- **Safe git invocation:** All git calls use `execFileSync('git', args)` with no shell interpolation.

## Development & License

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build/test commands and rule authoring conventions, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

Released under the [MIT License](LICENSE).
