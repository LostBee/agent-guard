# Contributing to agent-guard

Thanks for contributing. `agent-guard` is intentionally small, offline-only, and zero-dependency.

## Prerequisites

- Node.js `>=20.0.0`
- Git

## Local Development Workflow

```sh
npm ci --ignore-scripts
npm run typecheck
npm run build
npm test
```

- `npm run typecheck`: Type-checks both `src/` (`tsconfig.json`) and `test/` (`tsconfig.test.json`) with `strict: true` and `noUncheckedIndexedAccess: true`.
- `npm run build`: Compiles `src/` to `dist/` using ESM (`NodeNext`). All relative imports in `src/` must use `.js` extensions.
- `npm test`: Compiles and runs the `node:test` suite in `dist-test/test`.

Before opening a pull request, run the full-repo self-scan to confirm zero false positives across the repository (including docs and tests):

```sh
node dist/bin.js scan . --all-files
```

## Non-Negotiable Constraints

1. **Zero runtime dependencies:** Do not add packages to `"dependencies"` in `package.json`. Only TypeScript and Node type definitions belong in `"devDependencies"`.
2. **Offline only:** Do not import `http`, `https`, `net`, `tls`, `dns`, `dgram`, or call `fetch` anywhere in `src/`.
3. **Never emit raw secrets:** Raw matches must stay internal to `src/detectors/`. Findings, terminal output, JSON, SARIF, and errors may only contain bounded masked values produced by `maskSecret`.
4. **Secret-free, line-independent fingerprints:** `computeFindingId` must hash only `ruleId`, `displayPath`, a structural anchor, and `occurrenceIndex`—never raw secret values or line numbers.
5. **Out-of-tree backups:** Remediation code must write backups via `createBackup` outside the working tree (`.git/agent-guard-backups/` inside git repos, `~/.agent-guard/backups/` with `0o700`/`0o600` POSIX permissions otherwise), never as in-tree `.bak` files.
6. **No shell interpolation:** Invoke `git` using `execFileSync('git', args, ...)` rather than `execSync`.
7. **Cross-platform parity:** Use `node:path` for OS paths, normalize display/SARIF paths to POSIX `/`, handle UTF-8 BOM and `CRLF`/`LF` line endings, and catch permission errors cleanly.

## Authoring Detection Rules

When adding or modifying a rule in `src/detectors/patterns.ts`:

1. Register the rule metadata in `RULE_REGISTRY` with a unique ID (`AG-SEC-XXX`, `AG-CFG-XXX`, or `AG-HYG-XXX`), severity, remediation guidance, and `suggestedEnvVar` when applicable.
2. Add placeholder and low-entropy false-positive guards so example/template tokens do not trigger alerts.
3. Add positive, negative, and masking tests in `test/`.
4. **GitHub Push Protection rule:** Never commit literal provider-prefixed secret strings (real or fake) in `test/`, `README.md`, or fixtures. Construct synthetic secrets programmatically at runtime, for example:

   ```ts
   const syntheticKey = ['sk', 'ant', 'api03', 'Zx9K2mPqR7vL4wNc8TbY1hJdF5gSuE3aX6oW0iV9kQz'].join('-');
   ```
