# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `v2026.29.x` / `dsh-ctf 1.10.x` | ✅ |
| Earlier snapshots | ❌ |

## Security Boundaries & Design

- **Credential Vault (`dsh-ctf/lib/vault.js`)**: Contest credentials are encrypted at rest with AES-256-GCM under `<DSH_HOME>/vanguard-ctf-vault.enc.json` with a separate key file.
- **RAM-only Runtime Auth**: Live platform `adapter.auth` stays in RAM only and is stripped before writing `adapter.enc.json`.
- **Solver Isolation**: Challenge solver sessions receive `tools.guard()` rules blocking vault keys, encrypted secret stores, and direct platform container/submission endpoints.
- **No Unconsented Flag Submission**: Auto-submit is gated by an explicit user toggle (default `false`).

## Reporting a Vulnerability

Please **do not** open a public Issue with live credentials, exploit payloads against unauthorized targets, or unpatched vulnerabilities affecting the credential vault or solver isolation boundary.

Instead, report responsibly via GitHub **Private Vulnerability Reporting** (Security Advisories tab on this repository), including:
1. Affected component (`dsh-ctf`, `dsh-guosai-preset`, or installer script) and version;
2. DSH runtime version (e.g., `0.4.0-rc.1`);
3. Minimal reproduction steps and suggested remediation.

We aim to acknowledge reports within 72 hours.
