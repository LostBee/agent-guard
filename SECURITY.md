# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` (current) | Yes |

## Reporting a Vulnerability

Do not open public GitHub issues for security vulnerabilities, secret-masking bypasses, or command-injection bugs.

Report vulnerabilities privately via **GitHub Security Advisories** for this repository:

- `https://github.com/LostBee/agent-guard/security/advisories/new`

Please include:

1. Affected version and OS / Node.js version.
2. Minimal reproduction steps (use programmatically generated synthetic tokens, never real credentials).
3. Impact description (for example, raw secret leakage in `--json`/`--sarif`, unintended file mutation, or hook conflict bypass).

## Design & Privacy Guarantees

- **Zero runtime dependencies:** No third-party runtime packages are installed or executed.
- **Zero telemetry and zero network access:** `agent-guard` runs entirely offline and never transmits code, configs, paths, or findings off the local machine.
- **Bounded secret masking:** Raw detected secret values are not written to `stdout`, `stderr`, JSON, SARIF, or error messages. `maskSecret` fully masks secrets `<= 11` chars, reveals `2...2` for `12`–`23` non-prefixed chars and `3...3` for `>= 24` non-prefixed chars, and caps known public prefixes at `8` chars + last `3` only when `>= 12` secret body chars remain hidden.
- **Secret-free, line-independent fingerprints:** `computeFindingId` hashes `ruleId`, `displayPath`, a structural anchor, and `occurrenceIndex` only—never raw secrets or line numbers—so fingerprints cannot be wordlist-cracked.
- **Out-of-tree backups:** Backups created by `fix` and `hook install --force` are stored outside the working tree in `.git/agent-guard-backups/` (git repos) or `~/.agent-guard/backups/` (non-git/global configs) with `0o700` directory / `0o600` file permissions on POSIX.
- **Scope of `harden` deny rules:** Rules written to `.claude/settings.json` are guardrails against accidental secret reads, not a security sandbox. Use OS or container sandboxing for untrusted repositories or autonomous runs.
- **Verification:** Run `node dist/bin.js scan . --all-files` to audit all non-binary repository files offline.
