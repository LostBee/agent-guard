"""Build and test the HOL Guard command extension for agent-guard.

Writes the three files a HOL Guard command-extension PR contains, at the same
paths they take in a hol-guard checkout:

  contributions/command-sources/command.agent-guard.json
  tests/fixtures/command-source-agent-guard.v1.json
  contracts/extensions/trust/command.agent-guard.v1.json

and runs every fixture case through HOL Guard's native compiler. Nothing here
runs agent-guard itself.

Requires the `hol-guard` package (HOL's own CLI) in the Python environment:

  uv venv .venv && uv pip install --python .venv hol-guard==3.62.0
  .venv/Scripts/python integrations/hol-guard/build_extension.py   (Windows)
  .venv/bin/python integrations/hol-guard/build_extension.py       (macOS/Linux)
"""

from __future__ import annotations

import sys
from pathlib import Path

from codex_plugin_scanner.guard.extension_builder.io import canonical_json
from codex_plugin_scanner.guard.extension_builder.kit import _trust_map
from codex_plugin_scanner.guard.extension_builder.native_source_compiler import (
    NativeSourceCompilerError,
    compile_source,
    run_source_compiler,
)

HERE = Path(__file__).resolve().parent
EXT = "command.agent-guard"
VERSION = "1.0.0"
# HOL keeps the extension version and introduced_version, and raises the rule version when an
# existing rule's coverage changes.
RULE_VERSION = "1.1.0"
HOMEPAGE = "https://github.com/LostBee/agent-guard"
README = HOMEPAGE + "#readme"
PACKAGE = "@lostbee/agent-guard"
BIN = "agent-guard"
# Published npm versions, from `npm view @lostbee/agent-guard versions`. HOL's
# versioned-package-subcommand.v1 rejects scoped names, so pinned spellings are listed.
PUBLISHED_VERSIONS = ["0.0.0-stage", "0.1.2", "0.1.3", "0.2.0", "0.2.1"]
# `npx github:LostBee/agent-guard` and its shorthand run the default branch from GitHub. Guard
# lowercases arguments before matching. Forms with a branch or tag (`#v0.2.1`) are a known gap.
GITHUB_NAMES = ["github:lostbee/agent-guard", "lostbee/agent-guard"]
PACKAGE_NAMES = [
    PACKAGE,
    PACKAGE + "@latest",
    *(f"{PACKAGE}@{v}" for v in PUBLISHED_VERSIONS),
    *GITHUB_NAMES,
]
# HOL's directory export (scripts/export_extension_directory.py) refuses larger source files.
MAX_SOURCE_BYTES = 1_048_576

EXECUTABLES = ["agent-guard", "agent-guard.cmd", "agent-guard.exe"]
HELP_FLAGS = ["--help", "-h"]

# Package-runner flags, from HOL's own command.skills-check-updates source. --help and -h are
# left out so they reach the forbidden-flag check: `npx @lostbee/agent-guard fix --yes --help`
# is a help request, not a fix.
RUNNER_FLAGS = [
    "--force", "--json", "--no", "--no-install", "--package", "--silent",
    "--version", "--yes", "-v", "-y",
]
RUNNER_OPTIONS = ["--cache", "--call", "--cwd", "--dir", "--filter", "--package", "--workspace", "-c", "-p", "-w"]
LAUNCHERS = [
    (["npx", "npx.cmd", "npx.exe", "bunx", "bunx.cmd", "bunx.exe", "pnpx", "pnpx.cmd", "pnpx.exe"], []),
    (["pnpm", "pnpm.cmd", "pnpm.exe", "yarn", "yarn.cmd", "yarn.exe"], ["dlx"]),
    (["npm", "npm.cmd", "npm.exe"], ["exec"]),
    (["npm", "npm.cmd", "npm.exe", "bun", "bun.cmd", "bun.exe"], ["x"]),
]


def direct(subcommands, required=(), options=(), interspersed=(), in_all=False):
    """agent-guard <subcommands...> invoked directly."""
    return {
        "op": "executable.v1",
        "config": {
            "allow_leading_options": False,
            "executables": EXECUTABLES,
            "fail_secure_unknown_options": True,
            "forbidden_flags": HELP_FLAGS,
            # A flag listed here is consumed as a pass-through, so required flags stay out.
            "interspersed_flags": [f for f in interspersed if f not in required],
            "interspersed_options_with_values": [],
            "inverse_flag_pairs": [],
            "leading_options_with_values": [],
            "options_with_values": list(options),
            "required_flags": list(required),
            "required_flags_in_all_arguments": in_all,
            "required_option_values": [],
            "subcommands": list(subcommands),
        },
    }


def via_runner(subcommands, required=(), options=(), interspersed=(), in_all=False, forbidden=HELP_FLAGS,
               allow_leading=True, keep=()):
    """npx/bunx/pnpm dlx/yarn dlx/npm exec/bun x @lostbee/agent-guard <subcommands...>.

    `subcommands` is one word list, or a list of alternative word lists. Flags in `keep` are not
    skipped as pass-through flags, so they block or take part in a path. With allow_leading False,
    a runner flag that is not skipped (one in `keep`) before the package stops the path matching.
    """
    # versioned-package-subcommand.v1 would accept `pkg@<version>`, but HOL's compiler
    # rejects scoped package names there, so match the package path explicitly.
    # The runner's own flags (npx -y) are skipped as interspersed flags, except one that is
    # required: `npx -y ... fix -y` still matches because the flag is present.
    # `npx --package @lostbee/agent-guard agent-guard ...` names the bin after the package
    # option, so the bare bin name is a path too. Known gap: versions published after the
    # PUBLISHED_VERSIONS list are not matched by name until this list is updated.
    alternatives = subcommands if subcommands and isinstance(subcommands[0], list) else [subcommands]
    return [
        {
            "op": "executable-path-set.v1",
            "config": {
                "allow_leading_options": allow_leading,
                "executables": executables,
                "fail_secure_unknown_options": False,
                "forbidden_flags": list(forbidden),
                # With in_all, required flags may sit between subcommand words, so keep them.
                "interspersed_flags": sorted(
                    (set(RUNNER_FLAGS) | set(interspersed))
                    - (set() if in_all else set(required))
                    - set(keep)
                ),
                "interspersed_options_with_values": sorted(set(RUNNER_OPTIONS) | set(options)),
                "inverse_flag_pairs": [],
                "leading_options_with_values": RUNNER_OPTIONS,
                "options_with_values": list(options),
                "paths": [
                    # Guard drops the first `--`, so `npx -- pkg fix` and `npx pkg -- fix` match the
                    # plain path. The path with `--` is for a second one: `npx -- pkg -- fix`.
                    [*prefix, name, *sep, *words]
                    for words in alternatives
                    for name in (*PACKAGE_NAMES, BIN)
                    for sep in ([], ["--"])
                ],
                "required_flags": list(required),
                "required_flags_in_all_arguments": in_all,
                "required_option_values": [],
            },
        }
        for executables, prefix in LAUNCHERS
    ]


def any_of(*matchers):
    flat = []
    for m in matchers:
        flat.extend(m if isinstance(m, list) else [m])
    return {"op": "any.v1", "config": {}, "matchers": flat}


def both(subcommands, required_sets, options=(), interspersed=(), in_all=False, dry_run_safe=False):
    """Direct and package-runner matchers for each alternative set of required flags.

    With dry_run_safe, each runner matcher also proves that no `--dry-run` sits before the package
    (`npx --dry-run pkg fix --yes` is npx's own flag): `--dry-run` is not a pass-through flag and
    leading options are not skipped, so a `--dry-run` before the package stops the path matching.
    Both conditions sit in one matcher on purpose. Guard's `all.v1` joins the segments each child
    matched, so a conjunction could exempt one segment of `a && b` because of the other.
    """
    parts = []
    for required in required_sets:
        parts.append(direct(subcommands, required, options, interspersed, in_all=in_all))
        if dry_run_safe:
            parts.append(via_runner(subcommands, required, options, interspersed, in_all=in_all,
                                    allow_leading=False, keep=["--dry-run"]))
        else:
            parts.append(via_runner(subcommands, required, options, interspersed, in_all=in_all))
    return any_of(*parts)


FIX_FLAGS = ["--dry-run", "--yes", "-y", "--no-backup", "--parameterize-allowlist", "--global", "-g", "--json", "--no-color"]
HARDEN_FLAGS = ["--dry-run", "--strict", "--json", "--no-color"]
HOOK_FLAGS = ["--force", "--json", "--no-color"]
# agent-guard stops reading options at `--`, so `fix --yes -- --dry-run` writes (into a folder
# named `--dry-run`). Guard's flag reader also stops at `--`, but only sees it in the raw
# argument list, so dry-run safe variants read the raw arguments.
DRY_RUN_RAW = True


def hook_paths(action):
    """`hook [flags...] <action>` word lists, for the tail after a runner's `--`.

    Guard keeps that tail as written, so agent-guard's own hook flags can sit between `hook` and
    the action word in any order.
    """
    from itertools import permutations
    return [["hook", *combo, action] for n in range(len(HOOK_FLAGS) + 1) for combo in permutations(HOOK_FLAGS, n)]


def hook_rule_matcher(action):
    return any_of(
        direct(["hook", action], interspersed=HOOK_FLAGS),
        via_runner(hook_paths(action), interspersed=HOOK_FLAGS),
    )


RULES = [
    {
        "key": "fix-apply",
        "label": "agent-guard fix --yes",
        "risk_tier": "medium",
        "risk_classes": ["local_write"],
        "action_class": "agent-guard config rewrite",
        "description": (
            "Identifies `agent-guard fix --yes` (or `-y`), which rewrites `.claude/settings*.json` and MCP "
            "config files to remove or parameterize plaintext secrets it found. With `--global` it also "
            "rewrites user-level configs under the home directory; with `--no-backup` it skips the timestamped "
            "backup it otherwise writes first. Without `--yes`, agent-guard refuses to write in a "
            "non-interactive shell, so agent runs of plain `agent-guard fix` change nothing."
        ),
        "example": "agent-guard fix --yes",
        "safer": [
            "Run `agent-guard fix --dry-run` first; it prints every planned change and writes nothing.",
            "Keep backups on (omit `--no-backup`) and avoid `--global` unless user-level configs need fixing.",
        ],
        "matcher": both(["fix"], [["--yes"], ["-y"]], interspersed=FIX_FLAGS),
        "safe": [
            ("dry-run", "Preview the fix with --dry-run",
             both(["fix"], [["--yes", "--dry-run"], ["-y", "--dry-run"]], interspersed=FIX_FLAGS,
                  in_all=DRY_RUN_RAW, dry_run_safe=True)),
        ],
    },
    {
        "key": "harden",
        "label": "agent-guard harden",
        "risk_tier": "low",
        "risk_classes": ["local_write", "permission_change"],
        "action_class": "agent-guard agent permission hardening",
        "description": (
            "Identifies `agent-guard harden`, which edits agent permission and ignore files: it adds deny "
            "rules to `.claude/settings.json` and entries to `.cursorignore`, `.codeiumignore` and "
            "`.gitignore`. The changes only add restrictions and are idempotent, but they alter how coding "
            "agents may read files in the project."
        ),
        "example": "agent-guard harden --tools claude,cursor",
        "safer": ["Run `agent-guard harden --dry-run` first to see each file and entry it would add."],
        "matcher": both(["harden"], [[]], options=["--tools"], interspersed=HARDEN_FLAGS),
        "safe": [
            ("dry-run", "Preview hardening with --dry-run",
             both(["harden"], [["--dry-run"]], options=["--tools"], interspersed=HARDEN_FLAGS,
                  in_all=DRY_RUN_RAW, dry_run_safe=True)),
        ],
    },
    {
        "key": "hook-uninstall",
        "label": "agent-guard hook uninstall",
        "risk_tier": "medium",
        "risk_classes": ["policy_bypass"],
        "action_class": "agent-guard pre-commit hook removal",
        "description": (
            "Identifies `agent-guard hook uninstall`, which removes the git pre-commit hook that blocks "
            "commits containing plaintext secrets. An agent running it turns off that check for every "
            "later commit in the repository."
        ),
        "example": "agent-guard hook uninstall",
        "safer": ["Use `agent-guard hook status` to inspect the hook without changing it."],
        "matcher": hook_rule_matcher("uninstall"),
        "safe": [],
    },
    {
        "key": "hook-install",
        "label": "agent-guard hook install",
        "risk_tier": "medium",
        "risk_classes": ["local_write"],
        "action_class": "agent-guard pre-commit hook install",
        "description": (
            "Identifies `agent-guard hook install`, which writes the git pre-commit hook. With no hook it "
            "creates one. With an existing shell hook it backs the hook up, rewrites it to chain agent-guard "
            "and marks it executable, without `--force`. With `--force` it replaces a hook it cannot chain "
            "(Husky, non-shell, binary or exec hooks); the old hook is backed up under "
            "`.git/agent-guard-backups/` but stops running."
        ),
        "example": "agent-guard hook install",
        "safer": [
            "Use `agent-guard hook status` to see whether a hook is installed without changing it.",
            "Add `agent-guard scan --staged` to the existing hook by hand.",
        ],
        "matcher": hook_rule_matcher("install"),
        "safe": [],
    },
]


def build_source():
    permissions, rules = [], []
    for r in RULES:
        pid = f"{EXT}.permission.{r['key']}"
        permissions.append({
            "action_classes": [r["action_class"]],
            "baseline_floor": "review",
            "configurable": True,
            "conflicts": [],
            "default_enabled": True,
            "dependencies": [],
            "deprecated": False,
            "description": r["description"],
            "example_command": r["example"],
            "family": None,
            "fixed_reason": None,
            "implementation_version": RULE_VERSION,
            "implied_permissions": [],
            "introduced_version": VERSION,
            "label": r["label"],
            "permission_id": pid,
            "replacement_permission_id": None,
            "risk_tier": r["risk_tier"],
            "safer_guidance": r["safer"],
            "typed_capabilities": [],
        })
        rules.append({
            "action_classes": [r["action_class"]],
            "default_mode": "review",
            "description": r["description"],
            "family": None,
            "matcher": r["matcher"],
            "native_capability": None,
            "permission_id": pid,
            "risk_classes": r["risk_classes"],
            "rule_id": f"{EXT}.{r['key']}",
            "rule_version": RULE_VERSION,
            "safe_variants": [
                {"variant_id": vid, "title": title, "matcher": m} for vid, title, m in r["safe"]
            ],
            "safer_alternatives": r["safer"],
            "severity": r["risk_tier"],
            "title": r["label"],
        })
    return {
        "schema": "guard.command-extension-source.v1",
        "extension": {
            "action_classes": [r["action_class"] for r in RULES],
            "aliases": [],
            "conflicts": [],
            "delegated_protection": None,
            "dependencies": [],
            "description": (
                "Reviews agent-guard commands that change files: `fix --yes` rewrites agent and MCP configs, "
                "`harden` edits agent permission and ignore files, `hook uninstall` removes the secret-scanning "
                "pre-commit hook, and `hook install` writes, chains into or (with `--force`) replaces the pre-commit hook. Read-only `scan`, "
                "`hook status`, `--help`, `--version` and `--dry-run` previews are not flagged. Package-runner "
                "launches match `@lostbee/agent-guard`, `@latest`, each version published up to 0.2.1, "
                "`github:LostBee/agent-guard`, `LostBee/agent-guard`, and `--package @lostbee/agent-guard "
                "agent-guard`. Known gaps: a version pinned by name after 0.2.1 is not matched until this "
                "extension lists it, a GitHub launch pinned to a branch or tag is not matched, and a "
                "`bun exec \"agent-guard ...\"` shell string is not parsed (Guard's review floor for unmodeled "
                "commands still applies)."
            ),
            "ecosystem_ids": ["agent-guard"],
            "executables": ["agent-guard"],
            "extension_id": EXT,
            "homepage": HOMEPAGE,
            "icon": {"background": "#0F172A", "kind": "react-icon", "name": "HiMiniCommandLine"},
            "license": "MIT",
            "name": "agent-guard command protection",
            "permissions": permissions,
            "project_markers": [],
            "publisher": {"display_name": "LostBee", "id": "community.agent-guard", "url": HOMEPAGE},
            "reference_urls": [README],
            "required": False,
            "risk_classes": sorted({c for r in RULES for c in r["risk_classes"]}),
            "rules": rules,
            "safer_alternatives": [
                "Preview `fix` and `harden` with `--dry-run` before letting an agent apply them.",
                "Keep the pre-commit hook installed; check it with `agent-guard hook status`.",
            ],
            "source": "built-in",
            "version": VERSION,
        },
    }


ON = [EXT]

def case(cid, command, key, action="review", segments=(), enabled=ON, disabled=()):
    return {
        "command": command,
        "disabled_permissions": [f"{EXT}.permission.{d}" for d in disabled],
        "enabled_extensions": list(enabled),
        "expected_action": action,
        "expected_effective_segments": list(segments),
        "id": cid,
        "rule_id": f"{EXT}.{key}",
    }


CASES = [
    # fix --yes
    case("fix-yes", "agent-guard fix --yes", "fix-apply", segments=[0]),
    case("fix-y", "agent-guard fix -y", "fix-apply", segments=[0]),
    case("fix-yes-path", "agent-guard fix ./my-project --yes", "fix-apply", segments=[0]),
    case("fix-yes-global-no-backup", "agent-guard fix --global --no-backup --yes", "fix-apply", segments=[0]),
    case("fix-yes-exe", "agent-guard.exe fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npx", f"npx {PACKAGE} fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npx-latest", f"npx -y {PACKAGE}@latest fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npx-runner-yes", f"npx --yes {PACKAGE} fix --yes", "fix-apply", segments=[0]),
    case("fix-y-bunx", f"bunx {PACKAGE} fix -y", "fix-apply", segments=[0]),
    case("fix-yes-pnpm-dlx", f"pnpm dlx {PACKAGE} fix -y", "fix-apply", segments=[0]),
    case("fix-yes-npm-exec", f"npm exec {PACKAGE} -- fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-compound", "agent-guard scan && agent-guard fix --yes", "fix-apply", segments=[1]),
    case("fix-yes-pipeline", "agent-guard fix --yes --json | tee fix.json", "fix-apply", segments=[0]),
    case("fix-yes-exec", "exec agent-guard fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-xargs", "xargs -n 1 agent-guard fix --yes", "fix-apply", action="block"),
    case("fix-yes-disabled", "agent-guard fix --yes", "fix-apply", action="block", segments=[0], disabled=["fix-apply"]),
    case("fix-yes-inactive", "agent-guard fix --yes", "fix-apply", enabled=[]),
    case("fix-dry-run", "agent-guard fix --dry-run", "fix-apply"),
    case("fix-yes-dry-run", "agent-guard fix --yes --dry-run", "fix-apply"),
    case("fix-yes-help", "agent-guard fix --yes --help", "fix-apply"),
    case("fix-plain", "agent-guard fix", "fix-apply"),
    case("fix-npx-dry-run", f"npx -y {PACKAGE} fix --dry-run", "fix-apply"),
    case("fix-yes-npx-pinned", f"npx {PACKAGE}@0.2.1 fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npx-package-bin", f"npx --package {PACKAGE} agent-guard fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npx-p-pinned-bin", f"npx -y -p {PACKAGE}@0.2.1 agent-guard fix -y", "fix-apply", segments=[0]),
    case("fix-yes-npx-package-sep-bin", f"npx --package={PACKAGE} -- agent-guard fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npx-help", f"npx {PACKAGE} fix --yes --help", "fix-apply"),
    case("fix-yes-npx-short-help", f"npx -y {PACKAGE} fix -y -h", "fix-apply"),
    case("fix-yes-terminator-dry-run", "agent-guard fix --yes -- --dry-run", "fix-apply", segments=[0]),
    case("fix-yes-npx-terminator-dry-run", f"npx {PACKAGE} fix --yes -- --dry-run", "fix-apply", segments=[0]),
    case("fix-yes-npx-dry-run", f"npx -y {PACKAGE} fix --yes --dry-run", "fix-apply"),
    # Conservative: after the runner's `--`, Guard cannot tell a preview from `fix --yes -- --dry-run`
    # within one matcher, and a conjunction of matchers would mix segments of `a && b`.
    case("fix-yes-npm-exec-sep-dry-run", f"npm exec {PACKAGE} -- fix --yes --dry-run", "fix-apply", segments=[0]),
    case("fix-y-npm-exec-sep-dry-run", f"npm exec {PACKAGE} -- fix -y --dry-run", "fix-apply", segments=[0]),
    case("fix-yes-npx-sep-dry-run", f"npx {PACKAGE} -- fix --yes --dry-run", "fix-apply", segments=[0]),
    case("fix-yes-bun-x-sep-dry-run", f"bun x {PACKAGE} -- fix --dry-run --yes", "fix-apply", segments=[0]),
    case("fix-yes-npm-exec-sep-terminator-dry-run", f"npm exec {PACKAGE} -- fix --yes -- --dry-run", "fix-apply",
         segments=[0]),
    case("fix-yes-pnpm-dlx-terminator-dry-run", f"pnpm dlx {PACKAGE} fix -y -- --dry-run", "fix-apply", segments=[0]),
    case("fix-yes-npm-exec-sep-no-dry-run", f"npm exec {PACKAGE} -- fix --yes", "fix-apply", segments=[0]),
    # Conservative: a runner --yes before the runner's `--` cannot be told apart from agent-guard's.
    case("fix-yes-npx-runner-yes-sep-dry-run", f"npx --yes {PACKAGE} -- fix --yes --dry-run", "fix-apply",
         segments=[0]),
    # A runner's own --dry-run, before the package, does not reach agent-guard.
    case("fix-yes-npx-runner-dry-run", f"npx --dry-run {PACKAGE} fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-pnpm-runner-dry-run", f"pnpm --dry-run dlx {PACKAGE} fix --yes", "fix-apply", segments=[0]),
    case("fix-y-bunx-runner-dry-run", f"bunx --dry-run {PACKAGE} fix -y", "fix-apply", segments=[0]),
    case("fix-yes-npx-runner-dry-run-terminator", f"npx --dry-run {PACKAGE} fix --yes -- --dry-run", "fix-apply",
         segments=[0]),
    case("fix-yes-npx-runner-dry-run-sep", f"npx --dry-run {PACKAGE} -- fix --yes", "fix-apply", segments=[0]),
    # Conservative: any --dry-run before the package keeps the preview reviewed.
    case("fix-yes-npx-runner-dry-run-and-target", f"npx --dry-run {PACKAGE} fix --yes --dry-run", "fix-apply",
         segments=[0]),
    case("fix-yes-expansion", "agent-guard fix $FLAGS", "fix-apply"),
    # A preview in one segment does not exempt a write in another, in either order.
    case("fix-chain-preview-then-write-npx", f"npx {PACKAGE} fix --yes --dry-run && npx {PACKAGE} fix --yes",
         "fix-apply", segments=[1]),
    case("fix-chain-write-then-preview-npx", f"npx {PACKAGE} fix --yes && npx {PACKAGE} fix --yes --dry-run",
         "fix-apply", segments=[0]),
    case("fix-chain-preview-then-write-direct", "agent-guard fix --yes --dry-run && agent-guard fix --yes",
         "fix-apply", segments=[1]),
    case("fix-chain-write-then-preview-direct", "agent-guard fix -y; agent-guard fix -y --dry-run",
         "fix-apply", segments=[0]),
    case("fix-chain-preview-then-sep-write", f"npx {PACKAGE} fix --yes --dry-run && npm exec {PACKAGE} -- fix --yes",
         "fix-apply", segments=[1]),
    case("fix-chain-sep-write-then-preview", f"npm exec {PACKAGE} -- fix --yes && npx {PACKAGE} fix --yes --dry-run",
         "fix-apply", segments=[0]),
    case("fix-chain-runner-dry-run-then-preview",
         f"npx --dry-run {PACKAGE} fix --yes && npx {PACKAGE} fix --yes --dry-run", "fix-apply", segments=[0]),
    case("fix-chain-two-previews", f"npx {PACKAGE} fix --yes --dry-run && agent-guard fix -y --dry-run", "fix-apply"),
    # harden
    case("harden", "agent-guard harden", "harden", segments=[0]),
    case("harden-tools", "agent-guard harden --tools claude,cursor --strict", "harden", segments=[0]),
    case("harden-tools-inline", "agent-guard harden --tools=codex", "harden", segments=[0]),
    case("harden-npx", f"npx {PACKAGE} harden", "harden", segments=[0]),
    case("harden-pnpm-tools", f"pnpm dlx {PACKAGE} harden --tools claude", "harden", segments=[0]),
    case("harden-npx-dry-run", f"npx {PACKAGE} harden --dry-run", "harden"),
    case("harden-npx-pinned", f"npx {PACKAGE}@0.1.3 harden", "harden", segments=[0]),
    case("harden-npx-help", f"npx {PACKAGE} harden --help", "harden"),
    case("harden-terminator-dry-run", "agent-guard harden -- --dry-run", "harden", segments=[0]),
    case("harden-dry-run", "agent-guard harden --dry-run", "harden"),
    case("harden-npx-runner-dry-run", f"npx --dry-run {PACKAGE} harden", "harden", segments=[0]),
    case("harden-npx-runner-dry-run-tools", f"npx --dry-run {PACKAGE} harden --tools claude", "harden",
         segments=[0]),
    # Conservative: after the runner's `--`, a harden preview is reviewed (see the fix cases above).
    case("harden-npm-exec-sep-dry-run", f"npm exec {PACKAGE} -- harden --dry-run", "harden", segments=[0]),
    case("harden-help", "agent-guard harden -h", "harden"),
    case("harden-chain-preview-then-write", f"npx {PACKAGE} harden --dry-run && npx {PACKAGE} harden", "harden",
         segments=[1]),
    case("harden-chain-write-then-preview", f"npx {PACKAGE} harden && npx {PACKAGE} harden --dry-run", "harden",
         segments=[0]),
    case("harden-chain-direct-preview-then-write", "agent-guard harden --dry-run && agent-guard harden", "harden",
         segments=[1]),
    case("harden-disabled", "agent-guard harden", "harden", action="block", segments=[0], disabled=["harden"]),
    # hook uninstall
    case("hook-uninstall", "agent-guard hook uninstall", "hook-uninstall", segments=[0]),
    case("hook-uninstall-path", "agent-guard hook uninstall ../repo --json", "hook-uninstall", segments=[0]),
    case("hook-uninstall-npx", f"npx {PACKAGE} hook uninstall", "hook-uninstall", segments=[0]),
    case("hook-uninstall-disabled", "agent-guard hook uninstall", "hook-uninstall", action="block", segments=[0],
         disabled=["hook-uninstall"]),
    case("hook-uninstall-npx-yes", f"npx --yes {PACKAGE} hook uninstall", "hook-uninstall", segments=[0]),
    case("hook-uninstall-npx-pinned", f"pnpm dlx {PACKAGE}@0.2.0 hook uninstall", "hook-uninstall", segments=[0]),
    case("hook-uninstall-npx-package-bin", f"npx --package {PACKAGE} -- agent-guard hook uninstall", "hook-uninstall",
         segments=[0]),
    case("hook-uninstall-npx-help", f"npx {PACKAGE} hook uninstall -h", "hook-uninstall"),
    case("hook-uninstall-npx-sep-json-before-sub", f"npx {PACKAGE} -- hook --json uninstall", "hook-uninstall",
         segments=[0]),
    case("hook-uninstall-direct-json-before-sub", "agent-guard hook --json uninstall", "hook-uninstall",
         segments=[0]),
    case("hook-status", "agent-guard hook status", "hook-uninstall"),
    case("hook-uninstall-help", "agent-guard hook uninstall --help", "hook-uninstall"),
    # hook install, with and without --force
    case("hook-install", "agent-guard hook install --force", "hook-install", segments=[0]),
    case("hook-force-before-sub", "agent-guard hook --force install", "hook-install", segments=[0]),
    case("hook-install-force-npx", f"npx {PACKAGE} hook install --force", "hook-install", segments=[0]),
    case("hook-install-force-yarn-before-sub", f"yarn dlx {PACKAGE} hook --force install", "hook-install",
         segments=[0]),
    case("hook-install-force-npx-sep-before-sub", f"npx {PACKAGE} -- hook --force install", "hook-install",
         segments=[0]),
    case("hook-install-force-npm-exec-sep-before-sub", f"npm exec {PACKAGE} -- hook --force install",
         "hook-install", segments=[0]),
    case("hook-install-force-pnpm-dlx-sep-before-sub", f"pnpm dlx {PACKAGE} -- hook --force install",
         "hook-install", segments=[0]),
    case("hook-install-force-yarn-dlx-sep-before-sub", f"yarn dlx {PACKAGE} -- hook --force install",
         "hook-install", segments=[0]),
    case("hook-install-force-bun-x-sep-before-sub", f"bun x {PACKAGE} -- hook --force install", "hook-install",
         segments=[0]),
    case("hook-install-force-npx-lead-sep-before-sub", f"npx -- {PACKAGE} hook --force install", "hook-install",
         segments=[0]),
    case("hook-install-force-npx-sep-after-sub", f"npx {PACKAGE} -- hook install --force", "hook-install",
         segments=[0]),
    case("hook-install-force-npx-sep-help", f"npx {PACKAGE} -- hook --force install --help", "hook-install"),
    case("hook-install-npx-sep-plain", f"npx {PACKAGE} -- hook install", "hook-install", segments=[0]),
    # Other hook flags between the words after a runner `--`, which Guard keeps as written.
    case("hook-install-force-npx-sep-force-json", f"npx {PACKAGE} -- hook --force --json install",
         "hook-install", segments=[0]),
    case("hook-install-force-npx-sep-json-force", f"npx {PACKAGE} -- hook --json --force install",
         "hook-install", segments=[0]),
    case("hook-install-force-pnpm-sep-force-json", f"pnpm dlx {PACKAGE} -- hook --force --json install",
         "hook-install", segments=[0]),
    case("hook-install-force-bunx-sep-json-force", f"bunx {PACKAGE} -- hook --json --force install",
         "hook-install", segments=[0]),
    case("hook-install-force-yarn-sep-three-flags", f"yarn dlx {PACKAGE} -- hook --no-color --force --json install",
         "hook-install", segments=[0]),
    case("hook-install-force-npm-exec-sep-json-after", f"npm exec {PACKAGE} -- hook --json install --force",
         "hook-install", segments=[0]),
    case("hook-install-force-npx-json-force-no-sep", f"npx {PACKAGE} hook --json --force install",
         "hook-install", segments=[0]),
    case("hook-install-force-direct-json-force", "agent-guard hook --json --force install", "hook-install",
         segments=[0]),
    case("hook-install-npx-sep-json-plain", f"npx {PACKAGE} -- hook --json install", "hook-install", segments=[0]),
    case("hook-install-force-npx-sep-json-force-help", f"npx {PACKAGE} -- hook --json --force install -h",
         "hook-install"),
    # A runner's own --force, before the package: still an install, so still reviewed.
    case("hook-install-npx-runner-force", f"npx --force {PACKAGE} hook install", "hook-install", segments=[0]),
    case("hook-install-npx-runner-force-sep", f"npx --force {PACKAGE} -- hook install", "hook-install", segments=[0]),
    case("hook-install-force-npx-runner-force-and-target", f"npx --force {PACKAGE} hook install --force",
         "hook-install", segments=[0]),
    case("hook-install-force-npx-help", f"npx {PACKAGE} hook install --force --help", "hook-install"),
    case("hook-install-plain", "agent-guard hook install", "hook-install", segments=[0]),
    # agent-guard 0.2.1 chains into an existing shell pre-commit hook without --force: it backs the
    # hook up, rewrites it and marks it executable. The command is the same whether a hook exists,
    # so every install is reviewed.
    case("hook-install-existing-shell-hook-chain", "agent-guard hook install ./repo-with-shell-hook", "hook-install",
         segments=[0]),
    case("hook-install-json", "agent-guard hook install --json", "hook-install", segments=[0]),
    case("hook-install-npx-plain", f"npx {PACKAGE} hook install", "hook-install", segments=[0]),
    case("hook-install-pnpm-dlx-plain", f"pnpm dlx {PACKAGE} hook install", "hook-install", segments=[0]),
    case("hook-install-npm-exec-sep-plain", f"npm exec {PACKAGE} -- hook install", "hook-install", segments=[0]),
    case("hook-install-chain-status-then-install", "agent-guard hook status && agent-guard hook install",
         "hook-install", segments=[1]),
    case("hook-install-plain-help", "agent-guard hook install --help", "hook-install"),
    case("hook-install-npx-sep-plain-help", f"npx {PACKAGE} -- hook install -h", "hook-install"),
    case("hook-status-not-install", "agent-guard hook status", "hook-install"),
    case("hook-status-npx-sep-json", f"npx {PACKAGE} -- hook --json status", "hook-install"),
    case("hook-install-plain-disabled", "agent-guard hook install", "hook-install", action="block", segments=[0],
         disabled=["hook-install"]),
    case("hook-install-force-disabled", "agent-guard hook install --force", "hook-install", action="block",
         segments=[0], disabled=["hook-install"]),
    # read-only commands stay unflagged by this extension
    case("scan", "agent-guard scan", "fix-apply"),
    case("scan-global-json", "agent-guard scan --global --json", "fix-apply"),
    case("scan-npx", f"npx -y {PACKAGE} scan --global", "fix-apply"),
    case("scan-staged", "agent-guard scan --staged --fail-on high", "fix-apply"),
    case("version", "agent-guard --version", "fix-apply"),
    case("unrelated-echo", "echo agent-guard fix --yes", "fix-apply", action="allow"),
    # Launched from GitHub, as agent-guard's README shows.
    case("fix-yes-npx-github", "npx github:LostBee/agent-guard fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npx-github-lowercase", "npx -y github:lostbee/agent-guard fix --yes", "fix-apply", segments=[0]),
    case("fix-y-npx-github-shorthand", "npx LostBee/agent-guard fix -y", "fix-apply", segments=[0]),
    case("fix-yes-pnpm-dlx-github", "pnpm dlx github:LostBee/agent-guard fix --yes", "fix-apply", segments=[0]),
    case("fix-yes-npm-exec-github-sep", "npm exec github:LostBee/agent-guard -- fix --yes", "fix-apply",
         segments=[0]),
    case("fix-yes-npx-package-github-bin", "npx --package github:LostBee/agent-guard agent-guard fix --yes",
         "fix-apply", segments=[0]),
    case("fix-yes-npx-github-terminator-dry-run", "npx github:LostBee/agent-guard fix --yes -- --dry-run",
         "fix-apply", segments=[0]),
    case("fix-yes-npx-github-dry-run", "npx github:LostBee/agent-guard fix --yes --dry-run", "fix-apply"),
    case("fix-yes-npx-github-help", "npx github:LostBee/agent-guard fix --yes --help", "fix-apply"),
    case("fix-chain-github-preview-then-write",
         "npx github:LostBee/agent-guard fix --yes --dry-run && npx github:LostBee/agent-guard fix --yes",
         "fix-apply", segments=[1]),
    case("harden-npx-github", "npx github:LostBee/agent-guard harden", "harden", segments=[0]),
    case("harden-npx-github-dry-run", "npx github:LostBee/agent-guard harden --dry-run", "harden"),
    case("hook-install-bunx-github", "bunx github:LostBee/agent-guard hook install", "hook-install", segments=[0]),
    case("hook-install-npx-github-sep-force", "npx github:LostBee/agent-guard -- hook --force install",
         "hook-install", segments=[0]),
    case("hook-uninstall-npx-github", "npx github:LostBee/agent-guard hook uninstall", "hook-uninstall",
         segments=[0]),
    case("hook-status-npx-github", "npx github:LostBee/agent-guard hook status", "hook-uninstall"),
    case("scan-npx-github", "npx github:LostBee/agent-guard scan", "fix-apply"),
    case("fix-yes-npx-other-github-repo", "npx github:someone-else/agent-guard fix --yes", "fix-apply"),
    # Known gap: a GitHub launch pinned to a branch or tag. Guard's floor still asks for review.
    case("fix-yes-npx-github-tag-gap", "npx github:LostBee/agent-guard#v0.2.1 fix --yes", "fix-apply"),
    # A `--` before the package and another before agent-guard's words.
    case("fix-yes-npx-double-sep", f"npx -- {PACKAGE} -- fix --yes", "fix-apply", segments=[0]),
    case("hook-install-npx-lead-sep", f"npx -- {PACKAGE} hook install", "hook-install", segments=[0]),
    # Known gap: `bun exec` runs its operand as a Bun Shell string, which this extension does not
    # parse. Guard's floor for unmodeled commands still asks for review.
    case("bun-exec-string-gap", 'bun exec "agent-guard fix --yes"', "fix-apply"),
    case("bun-exec-package-gap", f"bun exec {PACKAGE} fix --yes", "fix-apply"),
]


def main() -> int:
    source = build_source()
    build = {
        "schema": "guard.command-extension-build.v1",
        "sources": [source],
        "trust": _trust_map(),
        "base": "packaged",
    }
    source_text = canonical_json(source)
    size = len(source_text.encode("utf-8"))
    if size > MAX_SOURCE_BYTES:
        print(f"source is {size} bytes; HOL accepts at most {MAX_SOURCE_BYTES}", file=sys.stderr)
        return 1
    compile_source(build)
    fixture = {"schema": "guard.command-extension-fixtures.v1", "build": build, "cases": CASES}
    try:
        result = run_source_compiler("test", fixture)
    except NativeSourceCompilerError as exc:
        # Exit 1 from the runner means a fixture expectation failed; 2 means invalid input.
        print(f"HOL Guard fixture run failed (exit {exc.returncode}): {exc}", file=sys.stderr)
        return 1

    src_path = HERE / "contributions/command-sources/command.agent-guard.json"
    fix_path = HERE / "tests/fixtures/command-source-agent-guard.v1.json"
    trust_path = HERE / "contracts/extensions/trust/command.agent-guard.v1.json"
    for p in (src_path, fix_path, trust_path):
        p.parent.mkdir(parents=True, exist_ok=True)
    src_path.write_text(source_text, encoding="utf-8", newline="\n")
    fix_path.write_text(canonical_json(fixture), encoding="utf-8", newline="\n")
    trust_path.write_text(
        canonical_json({"extension": EXT, "schemaVersion": "guard.extension-trust-binding.v1", "trustClass": "external"}),
        encoding="utf-8",
        newline="\n",
    )
    print(f"{len(CASES)} fixture cases passed; target commands executed: {result.get('target_commands_executed')}")
    print(f"source size: {size} of {MAX_SOURCE_BYTES} bytes")
    print(f"wrote {src_path.relative_to(HERE)}\nwrote {fix_path.relative_to(HERE)}\nwrote {trust_path.relative_to(HERE)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
