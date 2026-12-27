# Contributing Guide

Thank you for contributing to **VANGUARD CTF for DeepSeek Harness**!

## Development Workflow

1. Fork and clone the repository.
2. Make focused changes inside `dsh-guosai-preset/` (solver preset, skills, tools) or `dsh-ctf/` (workbench plugin derived from [CarpSec/awesome_dshCTF](https://github.com/CarpSec/awesome_dshCTF/)).
3. Keep the core invariants intact:
   - **Single-model lock**: Do not re-introduce automatic model switching or `modelSelection: true` inside `dsh-guosai-preset/`.
   - **Zero personal data**: Never commit API keys, cookies, tokens, vault files (`*.enc.json`, `*.key`), local drive paths, or private contest artifacts.
   - **DSH compatibility**: Preserve `engines.dsh: "^0.3.0-rc.2 || ^0.4.0-rc.1"` behavior (`resolveByPath`/`mainDirectory`/`Workspace.path` fallback, `deleteSession`/`archiveSession` fallback).
   - **No `window.confirm()`** inside `dsh-ctf/client.js`; use in-DOM confirmation components.
   - **Persona budget**: Keep rendered `dsh-guosai-preset/persona.md` under `4,200` characters; put deep domain material in `skills/guosai-2026/references/`.
4. Run both test suites before opening a Pull Request:
   ```bash
   python3 -X utf8 tests/smoke_oss.py
   node tests/test_ctf_plugin.mjs
   ```

## Commit Style

Use concise [Conventional Commits](https://www.conventionalcommits.org/), e.g.:
- `feat(misc): add PNG chunk crc repair helper`
- `fix(plugin): guard cold session rename failure`
- `docs(compat): update DSH 0.4.x migration notes`

## Third-Party Attribution

If you incorporate code or methodology from an external open-source project, disclose its license and attribution in `NOTICE.md` and keep upstream license headers intact.
