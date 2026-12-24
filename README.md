# agent-guard

[![Reviewed by HOL Guard](https://img.shields.io/badge/HOL_Guard%20|%20agent_guard_command_protection-2E5AAC?logo=shield&logoColor=white)](https://hol.org/guard/extensions/command.agent-guard)

Offline CLI, Git pre-commit hook, and GitHub Action that detects and automatically remediates plaintext secrets leaked in AI coding agent configs (`.claude/`, `.cursor/`, `.codex/`, `.windsurf/`, `mcp.json`, Claude Desktop, `.env*`, git history, and shell history). Remediation rewrites JSON with indentation and line endings preserved, saves out-of-tree backups before editing, and emits a `COMMENTS_STRIPPED` warning if JSONC comments are removed.

**0 runtime dependencies · 100% offline · 0 telemetry · Node >=20 (Windows / macOS / Linux)**

## Quick Audit (10 seconds)

```sh
# Run directly via npx (zero install):
npx @lostbee/agent-guard scan

# Or install globally:
npm i -g @lostbee/agent-guard
agent-guard scan

# Or run directly from GitHub:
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

Verbatim output captured against a disposable repository containing a synthetic Anthropic key in `.claude/settings.local.json` (`permissions.allow`), a synthetic GitHub token in `.mcp.json`, an unignored `.claude/settings.local.json`, and a `.env` file without Claude deny rules:

### `agent-guard scan . --no-color`

```text
agent-guard v0.2.1 — offline AI agent secret & config audit

.claude/settings.local.json
  CRITICAL  L4:34   AG-CFG-001  Anthropic API / Claude Code OAuth Key hardcoded in Claude permissions.allow[0] (sk-ant-a...kQz).
            Match:  sk-ant-a...kQz
            Line:   "Bash(curl -H \"x-api-key: sk-ant-a...kQz\" https://api.anthropic.com/v1/messages)"
            Fix:    Remove from permissions.allow or parameterize with $ANTHROPIC_API_KEY (auto-fixable via `agent-guard fix`).
  HIGH      L1:1    AG-HYG-002  .claude/settings.local.json exists in a Git repository and is not ignored by .gitignore.
            Match:  .claude/settings.local.json
            Line:   .claude/settings.local.json is not ignored by .gitignore
            Fix:    Add `.claude/settings.local.json` to `.gitignore` (auto-fixable via `agent-guard fix` or `agent-guard harden`).

.mcp.json
  CRITICAL  L10:26  AG-CFG-002  Hardcoded secret in mcpServers.github.env.GITHUB_TOKEN (ghp_...Y8z).
            Match:  ghp_...Y8z
            Line:   "GITHUB_TOKEN": "ghp_...Y8z"
            Fix:    Replace literal value with ${GITHUB_TOKEN} (auto-fixable via `agent-guard fix`).

.claude/settings.json
  MEDIUM    L1:1    AG-HYG-004  A local .env file exists alongside .claude/, but .claude/settings.json lacks permissions.deny rules blocking .env reads.
            Match:  .env
            Line:   .claude/settings.json lacks permissions.deny rules for .env
            Fix:    Run `agent-guard harden` to add `.env` deny rules to `.claude/settings.json`.

Found 4 issues (2 critical, 1 high, 1 medium, 0 low) across 3 files in 91ms.
Tip: 3 issues are auto-fixable. Run 'agent-guard fix --dry-run' to preview or 'agent-guard harden' to add deny rules.
```

### `agent-guard fix --dry-run --no-color`

```text
agent-guard v0.2.1 — fix (dry-run)

[PLANNED] .claude/settings.local.json AG-CFG-001 (allowlist-remove) — Remove permissions.allow[0] containing hardcoded secret
  Before: Bash(curl -H "x-api-key: sk-ant-a...kQz" https://api.anthropic.com/v1/messages)
  After:  (removed)
[PLANNED] .mcp.json AG-CFG-002 (mcp-env) — Parameterize hardcoded secret in mcpServers.github.env.GITHUB_TOKEN using ${GITHUB_TOKEN}
  Before: "GITHUB_TOKEN": "ghp_...Y8z"
  After:  "GITHUB_TOKEN": "${GITHUB_TOKEN}"
[PLANNED] .gitignore AG-HYG-002 (gitignore) — Add missing ignore entries to .gitignore: .claude/settings.local.json, .env.*, !.env.example, !.env.sample, !.env.template
  Before: (missing: .claude/settings.local.json, .env.*, !.env.example, !.env.sample, !.env.template)
  After:  .claude/settings.local.json
.env.*
!.env.example
!.env.sample
!.env.template

Dry-run: 3 fixes planned (0 files modified).
1 additional finding requires manual remediation.
```

### `agent-guard harden --dry-run --no-color`

```text
agent-guard v0.2.1 — harden (dry-run)
Tools: claude

[UPDATE] .gitignore — Add 5 missing secret protection rule(s) to .gitignore
         +5 entries: .claude/settings.local.json, .env.*, !.env.example, !.env.sample, !.env.template
[CREATE] .claude/settings.json — Create .claude/settings.json with 32 .env deny rules
         +32 entries: Read(.env), Read(.env.local), Read(.env.development), Read(.env.development.*), Read(.env.production) (+27 more)

Dry-run: 2 files would be created or updated.
```

## The Problem

AI coding agents introduce credential leak surfaces that standard git-only secret scanners miss:

1. **Approval allowlist persistence ([#113150](https://github.com/anthropics/claude-code/issues/113150), [#5544](https://github.com/anthropics/claude-code/issues/5544), [#13106](https://github.com/anthropics/claude-code/issues/13106)):** Clicking "Yes, and don't ask again" on a command that contains an inline key (`curl -H "x-api-key: ..."`, `ANTHROPIC_API_KEY=... npm test`) writes the raw command string into `.claude/settings.local.json` under `permissions.allow`.
2. **Hardcoded MCP configs:** `.mcp.json`, `.claude/mcp.json`, `~/.claude.json`, `.cursor/mcp.json`, `.windsurf/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json` routinely store literal tokens inside `mcpServers.*.env`, `args`, `headers`, or `url` instead of environment variable references (`${VAR}` or `${env:VAR}`).
3. **`.gitignore` does not stop local agent reads:** Putting `.env` in `.gitignore` keeps it out of commits, not out of the context window. Without explicit deny/ignore rules in `.claude/settings.json`, `.cursorignore`, or `.codeiumignore`, agents can still read `.env` files directly off disk.
4. **Shell history credential leaks:** One-off CLI flags (`--token`, `--api-key`, `Authorization: Bearer ...`) persist in Bash (including macOS Apple Terminal's `~/.bash_sessions/` files), Zsh (including `$ZDOTDIR/.zsh_history` / `~/.zsh_history` and macOS Apple Terminal's per-session `~/.zsh_sessions/` files), Fish, and Windows PowerShell `PSReadLine` history files outside any repository.
5. **Claude Code session transcripts (`~/.claude/projects/**/*.jsonl`, [`#95680`](https://github.com/anthropics/claude-code/issues/95680)):** Keys pasted into chat or returned by tool calls persist in plaintext JSONL transcript files and reload on session resume.

## How It Compares

`agent-guard` complements general-purpose secret scanners rather than replacing them:

| Capability | `agent-guard` | Gitleaks / TruffleHog | `.gitignore` |
| :--- | :--- | :--- | :--- |
| Primary focus | AI coding agent configs, MCP, Claude session transcripts, `.env` hygiene, shell history | Full-repo & git history secret scanning | Excluding files from git tracking |
| Parses `.claude/settings*.json` allowlists (#113150 / #5544) | Yes (`AG-CFG-001`) | Text/regex only | No |
| Parses MCP `env`, `args`, `headers`, `url` (with JSONC support) | Yes (`AG-CFG-002`) | Text/regex only | No |
| Detects missing agent `.env` deny rules | Yes (`AG-HYG-004`) | No | No |
| Automated remediation (out-of-tree backups, tool-aware `${VAR}` / `${env:VAR}`) | Yes (`fix`) | No | No |
| Proactive agent guardrails (`.claude`, `.cursor`, `.windsurf`, `.codex`) | Yes (`harden`) | No | No |
| Shell history scanning (Bash/`~/.bash_sessions/`/Zsh/`~/.zsh_sessions/`/Fish/PowerShell) | Yes (`--shell-history` / `--global`) | No | No |
| Claude Code session transcripts (`~/.claude/projects/**/*.jsonl`) | Yes (`--transcripts` / `--global`) | No | No |
| Broad enterprise rule catalog & live verification | 23 secret + 8 config/hygiene rules, offline only | Hundreds of rules; TruffleHog supports live verification | N/A |

Use `agent-guard` for AI-agent config auditing, local remediation, and deny-rule guardrails. Pair it with Gitleaks or TruffleHog in CI if you need full-repository historical scanning across arbitrary source files and hundreds of SaaS token formats.

## Commands & Flags

```text
agent-guard scan [path] [options]
agent-guard fix [path] [options]
agent-guard harden [path] [options]
agent-guard hook <install|uninstall|status> [path] [options]
agent-guard --help | --version
```

### `scan`

By default, `scan` targets AI agent configs and `.env` files for fast, low-noise audits. Pass `--all-files` to scan every non-binary repository file, or `--staged` to scan all staged files in pre-commit.

| Flag | Description |
| :--- | :--- |
| `-g, --global` | Also scan global user configs (`~/.claude`, `~/.claude.json`, `~/.cursor`, `~/.codex`, `~/.windsurf`, Claude Desktop), Claude Code session transcripts (`~/.claude/projects/**/*.jsonl`, unless `--no-transcripts`), and shell history (unless `--no-shell-history`) |
| `--transcripts` | Scan Claude Code session transcripts (`~/.claude/projects/**/*.jsonl`) alongside the local scan without requiring `--global`. Mutually exclusive with `--no-transcripts` and `--staged` |
| `--no-transcripts` | Skip Claude Code session transcripts during `--global`. Mutually exclusive with `--transcripts` |
| `--max-transcripts <n\|all>` | Limit Claude Code session transcripts scanned to the `<n>` most recent files, or `all` for no limit (default: `all`) |
| `--staged` | Scan all git staged files from the index (used by pre-commit hooks) |
| `--all-files` | Scan all non-binary repository files instead of only AI agent configs & `.env` files |
| `--shell-history` | Also scan Bash (including macOS `~/.bash_sessions/*.history` / `*.historynew`), Zsh (`$ZDOTDIR/.zsh_history` / `~/.zsh_history`, plus macOS `~/.zsh_sessions/*.history` / `*.historynew` and `$SHELL_SESSION_DIR`), Fish, and PowerShell `PSReadLine` history (reads last 1 MiB tail for large files, deduped per file; repeated secrets across files are grouped in terminal output while `--json` and `--sarif` retain every per-file finding). Mutually exclusive with `--no-shell-history` and `--staged` |
| `--no-shell-history` | Skip shell history scanning during `--global`. Mutually exclusive with `--shell-history` |
| `--git-history` | Also scan recent git commits touching AI config and `.env` files |
| `--max-commits <n>` | Max commits for `--git-history` (default: `50`) |
| `--json` | Output structured JSON (`ScanResult`). Mutually exclusive with `--sarif` |
| `--sarif` | Output SARIF 2.1.0 JSON for GitHub Code Scanning. Mutually exclusive with `--json` |
| `--fail-on <severity>` | Exit `1` if any finding is `>= severity`: `critical\|high\|medium\|low` (default: `low`) |
| `-q, --quiet` | Omit banner and tips (critical `GIT_ERROR` warnings are still shown) |
| `--no-color` | Disable ANSI colors (also honors `NO_COLOR=1`) |

### `fix`

Automatically remediates leaked secrets in `.claude/settings*.json` (`permissions.allow`) and supported MCP configs (`env`, `args`, `headers`, `url`), and adds missing `.gitignore` entries. JSON is rewritten with indentation and line endings preserved; if a file contains JSONC comments, they are removed and a `COMMENTS_STRIPPED` warning is emitted.

- **Claude `permissions.allow[]`:** By default, `fix` **removes** leaked allowlist entries instead of parameterizing them, so a one-off secret approval is not widened into a standing `$ENV_VAR` pre-approval rule. Pass `--parameterize-allowlist` to opt into `$ENV_VAR` rewriting for single-line parameterizable entries (PEM private keys and multiline entries are always removed).
- **Tool-aware MCP syntax:** Uses `${VAR}` for Claude Code configs (`.mcp.json`, `.claude/mcp.json`, `~/.claude.json`) and `${env:VAR}` for Cursor, VS Code, Windsurf, and generic `mcp.json` files.
- **Claude Desktop (`claude_desktop_config.json`):** Scanned for leaks, but **manual-only (not auto-fixed)** because Claude Desktop does not expand environment variable placeholders.
- **Concurrent-write caution (`~/.claude.json`):** Close running Claude Code sessions before running `fix --global` so edits to `~/.claude.json` are not overwritten by a concurrent write.
- **Out-of-tree backups:** Before modifying a file, `fix` saves a backup outside the git working tree—in `.git/agent-guard-backups/` inside git repos (so `git status` stays clean and backups cannot be accidentally committed), or in `~/.agent-guard/backups/` (`0o700` directory / `0o600` file permissions on POSIX) for non-git or global configs.

| Flag | Description |
| :--- | :--- |
| `--dry-run` | Preview planned changes without modifying files |
| `-y, --yes` | Apply fixes without interactive confirmation |
| `--no-backup` | Skip saving out-of-tree backups before editing |
| `--parameterize-allowlist` | Parameterize leaked Claude `permissions.allow[]` entries with `$ENV_VAR` instead of removing them |
| `-g, --global` | Also remediate global user configs (except manual-only `claude_desktop_config.json`) |
| `--json` | Output structured JSON (`FixResult`) |
| `--no-color` | Disable ANSI colors |

### `harden`

Idempotently adds `.env` deny rules to `.claude/settings.json`, ignore rules to `.cursorignore` / `.codeiumignore`, and protection entries to `.gitignore` (keeping `.env.example`, `.env.sample`, and `.env.template` readable; adds `.codex/.env` and `.codex/auth.json` when `codex` is enabled). Running `harden` a second time reports `noop` for already-hardened files.

> **Guardrails, not a sandbox:** Deny rules in `.claude/settings.json` are speed bumps against accidental reads, **not** a security boundary. `Bash(...)` deny patterns can be bypassed via alternative commands or prompt injection. For untrusted repositories or autonomous workflows, use OS-level or container sandboxing and avoid placing real credentials in the workspace.

| Flag | Description |
| :--- | :--- |
| `--dry-run` | Preview planned edits without modifying files |
| `--tools <list>` | Comma-separated tools: `claude,cursor,windsurf,codex` (auto-detected if omitted) |
| `--strict` | Also deny broad shell env inspection (`Bash(env)`, `Bash(printenv*)`, `Bash(export -p*)`) |
| `--json` | Output structured JSON (`HardenResult`) |
| `--no-color` | Disable ANSI colors |

### `hook <install|uninstall|status>`

Manages a git `pre-commit` hook that runs `agent-guard scan --staged`. Resolves hooks via `git rev-parse --git-path hooks` so submodules, `core.hooksPath`, and git worktrees work properly. Chains cleanly onto existing POSIX shell hooks and refuses to clobber unknown hooks without `--force`.

| Flag | Description |
| :--- | :--- |
| `--force` | Overwrite an unknown existing `pre-commit` hook (creates a backup in `.git/agent-guard-backups/`) |
| `--json` | Output structured JSON (`HookResult`) |
| `--no-color` | Disable ANSI colors |

## What Gets Audited

### Scan Targets

- **Local repository (default):** `.claude/` (`settings.local.json`, `settings.json`, `mcp.json`, `*.json`, and `hooks/**`, `commands/**`, `agents/**`), `CLAUDE.md`, `CLAUDE.local.md`, `.cursor/` (`mcp.json`, `*.json`, `rules/**`), `.cursorrules`, `.codex/` (`config.toml`, `*.json`, `*.env*`), `AGENTS.md`, `.windsurf/` (`mcp.json`, `rules/**`, `*.json`), `.windsurfrules`, `.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `.github/copilot-instructions.md`, and `.env` / `.env.*` (root and depth `<= 2`).
  - Properly gitignored `.env*` files are not flagged line-by-line as secret leaks; instead, `AG-HYG-004` warns if the repo lacks AI agent `.env` deny/ignore protection (`.claude/settings.json` / `.cursorignore`).
  - Git-tracked `.env` files trigger `AG-HYG-003` (`critical`) and are scanned line by line.
  - `.env.example` / `.env.sample` / `.env.template` are scanned for real-looking values (`AG-HYG-005`).
- **Full repository (`--all-files`):** Scans all non-binary files in the repository in addition to AI-config and `.env` checks.
- **Global (`--global`):** `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.claude.json` (including `projects.*.mcpServers`), `~/.cursor/mcp.json`, `~/.cursor/settings.json`, `~/.codex/config.toml`, `~/.codex/auth.json` (checked for permissive POSIX modes via `AG-HYG-006`), `~/.codeium/windsurf/mcp_config.json`, `~/.windsurf/mcp.json`, and Claude Desktop `claude_desktop_config.json` on Windows (`%APPDATA%\Claude\`), macOS (`~/Library/Application Support/Claude/`), and Linux (`$XDG_CONFIG_HOME/Claude/` or `~/.config/Claude/`). Also includes Claude Code session transcripts (unless `--no-transcripts`) and shell history (unless `--no-shell-history`).
- **Claude Code session transcripts (`--transcripts` / `--global`):** `~/.claude/projects/**/*.jsonl` (including `subagents/*.jsonl`, plus `$CLAUDE_CONFIG_DIR/projects` if set) — streamed line-by-line across whole files by default (no 10 MiB tail limit or 200-file default cap; pass `--max-transcripts <n>` to cap to the most recent `<n>` sessions), skipping base64 image blocks, deduplicated per file, grouped across files in terminal output (`--json` and `--sarif` retain every per-file finding), and scan-only (never auto-edited).
- **Staged (`--staged`):** Scans all staged files directly from the git index (`git show :<path>`) so unstaged working-tree changes do not interfere with pre-commit checks.
- **Git history (`--git-history`):** Scans added lines in recent commits touching AI config and `.env` files (up to `--max-commits`, default `50`).
- **Shell history (`--shell-history` / `--global`):** Bash (`$HISTFILE` or `~/.bash_history`, plus macOS Apple Terminal's `~/.bash_sessions/*.history` / `*.historynew` and `$SHELL_SESSION_DIR`), Zsh (`$ZDOTDIR/.zsh_history` or `~/.zsh_history`, plus macOS Apple Terminal's `$ZDOTDIR/.zsh_sessions/` / `~/.zsh_sessions/*.history` / `*.historynew` and `$SHELL_SESSION_DIR`, capped at the 500 most recent session files), Fish (`$XDG_DATA_HOME/fish/fish_history` or `~/.local/share/fish/fish_history`), and PowerShell `PSReadLine` (`ConsoleHost_history.txt` on Windows/macOS/Linux). Repeated secrets across multiple shell-history files are grouped in terminal output (`--json` and `--sarif` retain every per-file finding).

### Rule Coverage (23 Secret Rules + 8 Config/Hygiene Rules)

- **Secret rules (`AG-SEC-001` to `AG-SEC-023`):** Anthropic API & Claude Code OAuth (`sk-ant-api03-`, `sk-ant-admin01-`, `sk-ant-oat01-`), OpenAI, AWS Access Key ID, AWS Secret Access Key, Google/GCP API Key, GitHub token (`ghp_`/`github_pat_`), GitLab token, Stripe live/restricted key, Slack token/webhook, npm token, PyPI token, HuggingFace token, Supabase secret key, Discord token/webhook, Twilio key/auth token, database URIs with credentials (including remote DB weak passwords), PEM private keys, JWTs (with header validation), `Authorization` Bearer/Basic/Token headers, inline CLI credential flags (`--token`, `--api-key`, `--password`, etc.), generic high-entropy secret assignments, OpenRouter (`sk-or-v1-`, `AG-SEC-022`), and Groq (`gsk_`, `AG-SEC-023`).
- **AI-config & hygiene rules:**
  - `AG-CFG-001`: Inline secret in `.claude/settings*.json` `permissions.allow[]`
  - `AG-CFG-002`: Hardcoded secret in MCP `env`, `args`, `headers`, or `url` (including `~/.claude.json` `projects.*.mcpServers` and `claude_desktop_config.json`)
  - `AG-HYG-001`: `.claude/settings.local.json` tracked in git
  - `AG-HYG-002`: `.claude/settings.local.json` exists in a git repo and is not gitignored
  - `AG-HYG-003`: Non-example `.env` file tracked in git
  - `AG-HYG-004`: Local `.env*` file(s) exist without AI agent deny/ignore protection (`.claude/settings.json` / `.cursorignore`)
  - `AG-HYG-005`: Real-looking secret inside `.env.example` / `.env.sample` / `.env.template` (`high` for known provider/structural secret formats; `medium` for generic heuristic matches)
  - `AG-HYG-006`: `~/.codex/auth.json` has overly permissive POSIX file permissions (group/other readable)

## False-Positive Controls

- **Config file (`.agent-guard.json`):** Create an optional repo-root `.agent-guard.json` (JSONC supported) to suppress false positives—especially in strict JSON files that cannot hold comments—using `ignoreIds`, `ignorePaths`, and `ignoreRules`:

  ```json
  {
    "ignoreIds": ["0123456789abcdef"],
    "ignorePaths": ["docs/examples/**"],
    "ignoreRules": ["AG-HYG-004"]
  }
  ```

- **Inline ignore comment:** Add `agent-guard:ignore` (or `agent-guard-ignore`) anywhere on a line to suppress all detections on that line.
- **Env var & template references:** Values starting with `$`, `${`, `{{`, `process.env.`, `os.environ`, `import.meta.env`, `Deno.env`, `%...%`, or wrapped in `<...>` are ignored.
- **Placeholder suppression:** Common placeholders (`example`, `sample`, `dummy`, `fake`, `mock`, `placeholder`, `changeme`, `redacted`, `xxxx`, plus word-level signals like `replace`, `insert`, `here`, `your`, `set-me`, etc.), low-entropy tokens, and uniform-case alphabetic kebab/snake-case slugs (for generic rules) are suppressed.
- **Non-secret formats:** UUIDs, bare 40/64-char hex commit SHAs/digests (for generic rules), Subresource Integrity hashes (`sha256-...`), and `data:` URIs are ignored.
- **Span deduplication:** When a provider-specific rule and a generic rule match the same span, only the higher-priority match is reported.

## GitHub Action & SARIF Code Scanning

Uses the composite action defined in [`action.yml`](action.yml). Available inputs: `path` (default `.`), `fail-on` (default `high`), `sarif-file` (default `''`), and `git-history` (default `'false'`).

Pin security actions to an immutable release tag (`@v0.2.1`) or a full commit SHA rather than a moving branch like `@main`, so upstream branch changes cannot silently alter what executes in CI with access to your repository.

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
        # Prefer pinning to a full commit SHA in high-security repos
        uses: LostBee/agent-guard@v0.2.1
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

## HOL Guard Extension

[HOL Guard](https://hol.org/guard) checks what an AI agent is about to run. Its [`command.agent-guard` extension](https://hol.org/guard/extensions/command.agent-guard) asks you before an agent runs an `agent-guard` command that changes files: `fix --yes`, `harden`, `hook install`, or `hook uninstall`.

The extension is a community contribution and is off until you turn it on in a HOL Guard version that includes it. See [`integrations/hol-guard`](integrations/hol-guard/README.md) for setup, coverage, and known gaps.

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean scan (no findings `>= --fail-on`), successful `fix`/`harden`/`hook`, or `--help`/`--version` |
| `1` | `scan` found at least one issue meeting or exceeding `--fail-on` |
| `2` | Invalid CLI usage/unknown flag, missing target path, mutually exclusive flags (`--json` + `--sarif`, `--transcripts` + `--no-transcripts`/`--staged`, `--shell-history` + `--no-shell-history`/`--staged`), hook `conflict` without `--force`, `hook` run outside a git repo, or non-interactive `fix` without `--yes`/`--dry-run` |

> **Note:** `scan --global` includes Claude Code session transcripts and shell history by default, so it can exit `1` on findings in those files. Scripts running `scan --global` that only want config checks can pass `--no-transcripts --no-shell-history`.

## Security & Privacy Guarantees

- **Zero runtime dependencies:** `"dependencies": {}` in `package.json`. Nothing is fetched at runtime.
- **Zero network calls, zero telemetry:** No `fetch`, `http`, `https`, `net`, `tls`, `dns`, or `dgram` imports in `src/`.
- **Bounded secret masking:** Raw secret values are not printed, logged, or serialized to `stdout`, `stderr`, `--json`, or `--sarif`. `maskSecret` in `src/detectors/mask.ts` applies:
  - `<= 11` chars: fully masked (`4`–`8` `*`, `0` chars revealed)
  - `12`–`23` non-prefixed chars: first `2` + `...` + last `2`
  - `>= 24` non-prefixed chars: first `3` + `...` + last `3`
  - Known public provider prefixes: capped at `min(prefix.length, 8)` leading chars + `...` + last `3` chars, only when `>= 12` secret body chars remain hidden
  - PEM private keys preserve the header line + `[REDACTED]`; database URIs mask the password (`scheme://user:****@host`)
  - Discloses at most 25% of the secret body for non-prefixed secrets `>= 16` chars (short secrets `<= 11` chars reveal nothing).
- **Secret-free, line-independent fingerprints:** `computeFindingId` hashes `ruleId`, `displayPath`, a structural anchor, and `occurrenceIndex` (16-char lowercase hex SHA-256 prefix). It never hashes raw secrets or line numbers, so SARIF/JSON fingerprints cannot be wordlist-cracked and stay stable across line shifts.
- **Out-of-tree backups before edits:** `fix` (and `hook install --force`) writes backups outside the working tree in `.git/agent-guard-backups/` (for git repos) or `~/.agent-guard/backups/` (for non-git/global configs) with `0o700` dir / `0o600` file permissions on POSIX, unless `--no-backup` is passed. Line endings (`CRLF`/`LF`) and indentation are preserved; JSONC comments are stripped with a `COMMENTS_STRIPPED` warning.
- **Non-TTY refusal for `fix`:** When run in CI, pipes, or scripts without `--yes` or `--dry-run`, `fix` refuses to mutate files, prints the planned preview, and exits `2`.
- **Safe git invocation:** All git calls use `execFileSync('git', args)` with no shell interpolation.

## Development & License

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build/test commands and rule authoring conventions, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

Released under the [MIT License](LICENSE).
