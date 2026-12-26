# HOL Guard extension for agent-guard

[HOL Guard](https://hol.org/guard) checks what an AI coding agent is about to run. This folder holds a
command extension that tells Guard which agent-guard commands change files, so Guard asks before an
agent runs them.

HOL merged the extension as `command.agent-guard` in
[hashgraph-online/hol-guard#10891](https://github.com/hashgraph-online/hol-guard/pull/10891). It is a
community extension, so it stays off until you turn it on. With a Guard release that includes it:

```sh
hol-guard command controls apply command.agent-guard --target-kind extension --state enabled
```

| Rule | Command | Why Guard asks | Not flagged |
| --- | --- | --- | --- |
| `fix-apply` | `agent-guard fix --yes` / `-y` | Rewrites `.claude/settings*.json` and MCP configs (with `--global`: user-level ones too; `--no-backup`: no backup) | `fix --dry-run`, plain `fix` (refuses to write without `--yes` in a non-interactive shell) |
| `harden` | `agent-guard harden` | Adds deny rules to `.claude/settings.json` and entries to `.cursorignore`, `.codeiumignore`, `.gitignore` | `harden --dry-run` |
| `hook-uninstall` | `agent-guard hook uninstall` | Removes the pre-commit hook that blocks commits containing secrets | `hook status` |
| `hook-install` | `agent-guard hook install` | Writes the pre-commit hook. It chains into an existing shell hook (backup, rewrite, executable bit) even without `--force`, and with `--force` replaces a hook it cannot chain (backed up, but no longer run) | `hook status` |

`scan`, `--help` and `--version` are read-only and not flagged. Each rule matches `agent-guard` directly
and through `npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `npm exec` and `bun x`, as
`@lostbee/agent-guard`, `@lostbee/agent-guard@latest`, each published version
(`PUBLISHED_VERSIONS` in `build_extension.py`), `github:LostBee/agent-guard`, its shorthand
`LostBee/agent-guard`, or `--package @lostbee/agent-guard agent-guard`.

A `--dry-run` after `--` is not a dry run (agent-guard stops reading options there), so
`fix --yes -- --dry-run` stays reviewed. `hook install` and `hook uninstall` are matched with
and without the runner's `--`, with `--force`, `--json` or `--no-color` in any order between the words. A
runner's own `--dry-run` placed before the package (`npx --dry-run @lostbee/agent-guard fix --yes`) does not
reach agent-guard and does not count as a preview.

A preview in one command of a chain does not clear another: in
`npx @lostbee/agent-guard fix --yes --dry-run && npx @lostbee/agent-guard fix --yes` the second command is
still reviewed. Each safe variant is a single matcher for this reason, since Guard's `all.v1` joins the
commands its children matched.

Known gaps, where Guard's default review for unmodeled commands still applies:

- A version pinned by name that is newer than `PUBLISHED_VERSIONS` (HOL's versioned-package matcher
  rejects scoped names). Add each release to `PUBLISHED_VERSIONS`, rebuild and send HOL an update.
- A GitHub launch pinned to a branch or tag, such as `npx github:LostBee/agent-guard#v0.2.1`.
- agent-guard run from a local clone (`node dist/bin.js`) or inside another script.
- `bun exec "agent-guard ..."`: Bun runs that operand as a shell string, which the extension does not
  parse.

Conservative cases, reviewed although they only preview:

- A preview after the runner's own `--`, such as `npm exec @lostbee/agent-guard -- fix --yes --dry-run` or
  `npm exec @lostbee/agent-guard -- harden --dry-run`. Telling it apart from the writing
  `-- fix --yes -- --dry-run` would take a conjunction of matchers, which could mix commands in a chain.
  Use `npx @lostbee/agent-guard fix --yes --dry-run` (no runner `--`) for a preview that is not flagged.
- Any preview with a runner `--dry-run` before the package.

## Files

- `build_extension.py`: the rules and 153 test cases. It writes the three files below and runs the cases
  through Guard's native policy engine, which never runs agent-guard.
- `cli-surface.json`: agent-guard's command list in HOL's `guard.cli-surface.v1` format, for
  `hol-guard extensions generate --from cli`.

The script writes these next to itself, at the paths they have in the
[hol-guard](https://github.com/hashgraph-online/hol-guard) repository. They are not committed here:

- `contributions/command-sources/command.agent-guard.json`: the extension source.
- `tests/fixtures/command-source-agent-guard.v1.json`: the test cases.
- `contracts/extensions/trust/command.agent-guard.v1.json`: the trust binding (`external`).

## Rebuild after a release or CLI change

Add every new npm version to `PUBLISHED_VERSIONS`. When commands or flags change, also update the rules and
cases in `build_extension.py`, and `cli-surface.json`. Then, from the repository root:

```sh
uv venv .venv-hol
uv pip install --python .venv-hol hol-guard==3.62.0
.venv-hol/Scripts/python integrations/hol-guard/build_extension.py   # Windows
.venv-hol/bin/python integrations/hol-guard/build_extension.py       # macOS/Linux
```

It prints `153 fixture cases passed; target commands executed: 0` and writes the JSON files.

The script stops if the source file passes 1 MiB, because HOL's directory export refuses larger ones. Each
name in `PACKAGE_NAMES` adds about 70 KB, so drop the oldest versions when space runs out.

## Send HOL an update

Follows HOL's
[contribution guide](https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/extensions/contributing.md).

1. Sync your fork of `hashgraph-online/hol-guard` with upstream `main` and start a branch.
2. Rebuild, then copy the three JSON files into the checkout at the same paths.
3. From the checkout root, install its dev environment and prepare the contribution. On Windows, use
   PowerShell with the Visual Studio C++ build tools (Git Bash's `link` hides the MSVC linker).

   ```sh
   uv sync --frozen --extra dev
   uv run --no-sync python scripts/prepare_extension_contribution.py --source contributions/command-sources/command.agent-guard.json --fixture tests/fixtures/command-source-agent-guard.v1.json
   uv run --no-sync hol-guard extensions handoff --repo . --source contributions/command-sources/command.agent-guard.json --fixture tests/fixtures/command-source-agent-guard.v1.json
   ```

4. Commit the three files and `contributions/extensions/command.agent-guard.json`, which the prepare step
   writes. Do not commit the generated descriptor, native program or catalog files.
5. Open a pull request with the **Command extension** template.
