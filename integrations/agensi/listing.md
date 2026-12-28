# Agensi listing

Status: version 1.0 submitted to Agensi for review on 2026-12-28.

Agensi does not allow links to other websites in listing text, so there are none below. This file is for reference and does not go in the ZIP.

## Name (max 60 characters)

Agent Config Secret Scan and Fix

## Summary (max 300 characters)

Finds API keys and tokens left in AI coding agent settings, previews the cleanup, and changes files only after you approve.

## Price and version

Free. Version 1.0.

## Categories

1. Security
2. Agents & Orchestration
3. DevOps & Cloud

## Tags

security, secrets, mcp, claude-code, cursor, codex, windsurf, api-keys

## What it does

- Finds API keys and tokens in Claude Code, Cursor, Codex, Windsurf and MCP settings
- Spots keys saved inside "don't ask again" command approvals
- Reports each finding by file and line without repeating the key
- Previews every change and waits for your approval
- Swaps keys in MCP settings for environment variables and keeps a backup
- Adds rules that help stop agents reading .env files, if you want them

## Who it's for

- **Developers using AI coding agents:** Find keys your agent saved without you noticing. Try: "Check my agent settings for leaked keys."
- **Teams sharing a repository:** Catch a key in a shared MCP config before you commit it. Try: "Scan this project's MCP config before I push."
- **People new to MCP servers:** Move pasted keys out of config files. Try: "Help me move the keys in my MCP config to environment variables."

## Description

AI coding agents can save your keys in places you do not expect. If you choose "don't ask again" for a command that contains a key, the whole command can be saved to a settings file. MCP setup guides often have you paste a token straight into a config. This skill helps you find those keys and clean them up.

### How it works

1. Your agent scans the project. This step only reads files.
2. It tells you which files have a problem, how serious it is and what to do.
3. It shows a preview of the changes it can make.
4. If you say yes, it makes the changes and tells you where the backups are.
5. It scans again and lists what is left for you to do, such as replacing a leaked key.

### Frameworks & tools

Checks settings for Claude Code, Cursor, Codex, Windsurf and VS Code MCP servers, plus .env files and agent instruction files. It runs agent-guard, a free open-source command-line tool made by the same author, through npm.

### Why this beats prompting it yourself

If you ask an agent to look for keys, it may open the files and repeat the keys in the chat. This skill uses a scanner that masks them. It uses the same rules each time and follows a fixed order: scan, preview, ask, then change.

### Use cases

- Check a project before you share or commit it
- Clean up saved command approvals that contain a key
- Move MCP keys into environment variables
- Add rules that help keep agents out of .env files

### Known limitations

See the list below.

## Known limitations

- By default it checks agent settings and .env files, not all source code.
- It can miss unusual key formats and can report false alarms. A clean result does not prove there are no secrets.
- It cannot revoke a leaked key. You need to do that with the provider.
- Claude Desktop settings, chat sessions, shell history and .env files are not fixed automatically.
- Backups contain the original keys until you delete them.
- Rules that block .env reads help prevent accidents. They are not a security boundary.

## Requires

- Node.js 20 or newer
- npm package @lostbee/agent-guard 0.2.1 (free, downloaded by npx on first use)

## Permissions

- **Terminal:** yes, to run the scanner
- **Read files:** yes, the current project. Home folder files only if you agree.
- **Write files:** yes, only after you approve
- **Network:** the npm registry, to download the scanner. The scan makes no network calls.

## Technical details

Runs `npx --yes @lostbee/agent-guard@0.2.1` with a pinned version. The package has no runtime dependencies and is MIT licensed. Works on Windows, macOS and Linux.

Files it can change after approval: `.claude/settings*.json`, supported MCP config files, `.gitignore`, `.cursorignore`, `.codeiumignore` and, if you ask for the commit check, the git pre-commit hook.

## See it in action

This example comes from a test project with fake keys.

**Request:** Check my agent settings for leaked keys.

**Result:**

Found 5 issues: 3 critical, 1 high and 1 medium.

| Severity | Where | Problem |
| --- | --- | --- |
| Critical | .claude/settings.local.json, line 4 | An Anthropic key is saved in a command approval |
| Critical | .mcp.json, line 6 | A GitHub token is written in the MCP config |
| Critical | CLAUDE.md, line 1 | A GitHub token is written in the instructions |
| High | .claude/settings.local.json | Git does not ignore this file |
| Medium | .claude/settings.json | No rules stop the agent reading .env |

I can fix three of these. I would remove the saved approval, change the token in .mcp.json to an environment variable, and update .gitignore. The GitHub MCP server will stop working until you set GITHUB_TOKEN. Nothing has changed yet.

You need to revoke and replace all three keys, and remove the token from CLAUDE.md yourself.

Shall I apply these changes?

## FAQ

**Will it show my keys?** The scanner masks keys in its output, and the skill tells your agent not to repeat them.

**Does it change files without asking?** The skill tells your agent to preview changes and get your approval first.

**Is my code sent anywhere?** The scanner runs on your computer and makes no network calls. npx contacts the npm registry to download it. Your AI agent sees the scan results, with keys masked.
