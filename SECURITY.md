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
- **Secret masking invariant:** Raw detected secret values are never written to `stdout`, `stderr`, JSON, SARIF, or error messages.
