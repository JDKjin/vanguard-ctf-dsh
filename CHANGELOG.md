# Changelog

All notable changes to **VANGUARD CTF for DeepSeek Harness** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [v2026.29.0] - 2026-12-27

### Added
- **Mature GitHub Open-Source Release**: Added bilingual `README.md` / `README.en.md`, `NOTICE.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, GitHub Actions CI (`.github/workflows/ci.yml`), Issue/PR templates, `docs/DSH_COMPATIBILITY.md`, `docs/ARCHITECTURE.md`, and standalone `tests/smoke_oss.py`.
- **Real-World Contest Evidence**: Embedded CISCN 2026 / 4th Great Wall Cup prelims scoreboard (`34/45`), full-day API telemetry (`¥451.07 CNY`, `30,893 requests`, `9.48B tokens`), and live DSH CTF Workbench screenshots.
- **DSH `0.4.0-rc.1` Native Capabilities** (`@local/dsh-guosai-preset` & `@local/dsh-ctf`):
  - `engines.dsh` updated to `"^0.3.0-rc.2 || ^0.4.0-rc.1"`.
  - Added `progress-updates`, `command-goal`, `tool-goal` (`blockedAfterConsecutiveRounds: 5`), and `tool-document` (zero prompt overhead until `office` skill is activated).
  - Enabled `enableRunInBackground: true` and `promoteOnTimeout: true` on `tool-bash`/`tool-pwsh`, with `tool-jobs` configured to `completionDelivery: wakeup` and `inlineOutputBytes: 16384`.
  - Migrated `compaction-basic` to DSH `0.4.0` checkpoint quote mode (`thresholdRatio: 0.78`, `headroomTokens: 32768`, `minSummaryTokens: 8192`, `retainTail: false`, `quoteRatio: 0.20`, `quoteTokens: 49152`, `includeFailedToolCalls: true`).
  - Added `closeTimeoutMs: 5000` on `mcp-vanguard-ctf`.
  - Subscribed to `workspace/session-stop` (`onWorkspaceSessionsStop`) and upgraded `deleteChallenge()` to prefer `workspaceRegistry.deleteSession` with fallback to `archiveSession(..., { stopActivity: true })`.
- **All-CTF Generalization & 13 Categories**: Expanded to `Web`, `Pwn`, `Re`, `Crypto`, `Misc`, `Forensics`, `AI`, `Mobile`, `OSINT`, `Blockchain`, `Hardware`, `Cloud`, `AWDP`.
- **6-Layer Anti-Contention**: RAM-only `adapter.auth`, runtime solver `tools.guard()` blocking secret paths and direct platform APIs, `excludeFromAuto` freeze flag, per-category container quota (`categoryQuotaLimits`), quota backoff retry, and read-only `sync-live` container discovery.
- **Full Challenge CRUD**: Full edit form (title, category, description rewrite, attachment add/remove, freeze) and safe delete with zero `window.confirm()` calls (replaced by in-DOM React confirm controls).
- **Deep MISC Upgrade**: Added ZIP comment / PCAPNG option comment / Sysmon JSONL triage hints, `imgdeep --gilbert` unscrambler, `audio --enhance` / `--asr`, `pcap --frames` repeated binary C2 framing detector, and `forensics --kind sysmon_ir` with DNS Base32 reassembly.

### Fixed
- `ensureWorkspaces()` now uses DSH `0.4.0` Environment-v3 (`resolveByPath` / `environments.mainDirectory`) instead of removed `Workspace.path`.
- `updateChallenge()` now passes live `agent.session` to `sessionTitle.rename` and falls back to `sessionController.rename({ sessionId, title })` for cold sessions.

## [1.10.0-vanguard] - 2026-12-26
- Enhanced inferred container templates, quota retry/grace scheduling, zombie slot cleanup, `agent0` circuit breaker, reasoning effort selector, and dynamic local resource governor (`auto`/`eco`/`balanced`/`turbo`).

## [1.9.0-vanguard] - 2026-12-25
- Real DSH model catalog integration, live connectivity probing (`llm.prepareCall().stream()`), cold+live session inspection, `429 routing_cooldown` reset timestamp parsing, and automatic failover chain.

## [1.8.0-vanguard] - 2026-12-24
- Zero-dependency Rust native acceleration core (`dsh-ctf-core.exe`), SSE event-driven updates with `46B` `?rev=` short-circuit heartbeat, 24 cloud-drive link detectors, and dual Linux/Windows SSH/SFTP compute integration.
