<div align="center">

# VANGUARD CTF for DeepSeek Harness (DSH)

**Universal All-Format CTF Solver Preset + Automated Competition Workbench Plugin**

[简体中文](README.md) | English

[![Release](https://img.shields.io/badge/release-v2026.29.0-2563eb)](#)
[![Plugin](https://img.shields.io/badge/dsh--ctf-1.10.0--vanguard-0ea5e9)](#attribution--upstream)
[![DSH Compatibility](https://img.shields.io/badge/DSH-0.4.0--rc.1%20%7C%200.3.0--rc.2%2B-10b981)](docs/DSH_COMPATIBILITY.md)
[![MCP Tools](https://img.shields.io/badge/MCP-28%20Eager%20Tools-8b5cf6)](docs/ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b)](LICENSE)
[![Based on CarpSec/awesome_dshCTF](https://img.shields.io/badge/based%20on-CarpSec%2Fawesome__dshCTF-111827)](https://github.com/CarpSec/awesome_dshCTF/)
[![CI](https://img.shields.io/badge/CI-smoke%20%2B%20plugin%20tests-22c55e)](.github/workflows/ci.yml)

</div>

> [!IMPORTANT]
> **Secondary Development Notice (Derived From)**  
> The workbench plugin in **`dsh-ctf/`** (`@local/dsh-ctf`) is **deeply derived from [CarpSec/awesome_dshCTF](https://github.com/CarpSec/awesome_dshCTF/)** (MIT License, Copyright © 2026 CarpSec). Building on its clean DSH CTF-mode workflow, we added an AES-256-GCM credential vault, 6-layer anti-contention container scheduling, per-category quotas, read-only live scene sync, a zero-dependency Rust core, SSE event-driven updates, live DSH model control with failover probing, dual Linux/Windows SSH compute integration, 24 cloud-drive link detectors, and the companion **`dsh-guosai-preset/`** solver bundle. See **[NOTICE.md](NOTICE.md)** for full third-party credits and license texts.

> [!TIP]
> **DSH Version Compatibility**  
> - **Recommended / Verified**: **DeepSeek Harness (DSH) `0.4.0-rc.1`** (native `promoteOnTimeout`, `/goal` continuation, `tool-document`, `compaction-basic` 0.4.0 quote mode, `workspaceRegistry.deleteSession`, Environment-v3 `resolveByPath`/`mainDirectory`, `workspace/session-stop`).  
> - **Backward Compatible**: **DSH `0.3.0-rc.2` – `0.3.0-rc.4`** (`engines.dsh: "^0.3.0-rc.2 || ^0.4.0-rc.1"` with graceful fallback to `Workspace.path` and `archiveSession`).  
> - **Unsupported**: `< 0.3.0-rc.2`. Details: **[docs/DSH_COMPATIBILITY.md](docs/DSH_COMPATIBILITY.md)**.

---

## Real-World Competition Results

Recorded from a single-day live run of the **20th National College Information Security Contest (CISCN 2026) / 4th Great Wall Cup Prelims** (unfiltered, real scoreboard & billing telemetry):

| Metric | Live Result | Notes |
| :--- | :--- | :--- |
| **Total Solved** | **34 / 45 (75.6%)** | Single-model lock throughout the contest |
| **Crypto** | **3 / 3 (100% AK)** | Cleared all crypto challenges |
| **Reverse** | **7 / 8 (87.5%)** | Includes high-point challenges |
| **PWN** | **12 / 14 (85.7%)** | Stack, heap, sandbox, VM/escape scenarios |
| **AI Security** | **4 / 6 (66.7%)** | Forensics, adversarial, black-box analysis |
| **Web** | **8 / 13 (61.5%)** | Multi-stage exploit chains & code audit |
| **Misc** | **0 / 1** | Post-contest `v2026.29.0` added Sysmon IR, frame analysis, Gilbert unscramble, audio enhancement/ASR & comment triage |
| **API Requests** | **30,893** | Continuous high-concurrency daytime run |
| **Total Tokens** | **9,482,610,608 (~9.48B)** | Live UI showed **99.6% KV cache hit**, 270 tok/s, 120 turns / 990 steps |
| **Total API Cost** | **¥451.07 CNY** | ~**¥13.27 CNY** per solved challenge |

### 1. Live Contest Scoreboard (34 / 45)

![CISCN 2026 / Great Wall Cup Prelims Scoreboard 34/45](docs/images/ciscn2026-scoreboard-34of45.jpg)

### 2. Full-Day API Usage & Token Telemetry (¥451.07 · 30,893 Requests · 9.48B Tokens)

![API cost, requests, and 9.48B token usage telemetry](docs/images/api-usage-9.48b-tokens.png)

### 3. Live DSH CTF Workbench UI (`Agent0`, Sync-Only Anti-Contention, Rust Core, 29 WP Index)

![VANGUARD DSH CTF Workbench running inside DeepSeek Harness](docs/images/workbench-live-ui.jpg)

### 4. DSH Model Control & Failover Center (Live Catalog · Reasoning Effort · One-Click Migration)

![DSH Model Control and Failover Center live UI](docs/images/model-control-center.png)

### 5. Compute Linkage Center (Dynamic Governor · WSL-Kali · Linux/Windows SSH & WinRM)

![Compute Linkage Center live UI (dynamic governor, WSL-Kali, remote servers)](docs/images/compute-linkage-center.png)

### 6. AES-256-GCM Credential Vault (Zero Plaintext Echo · Solver-Isolated)

![AES-256-GCM Platform Credential Vault live UI](docs/images/credential-vault-aes256.png)

---

## Comparison vs. Upstream `CarpSec/awesome_dshCTF`

| Area | Upstream `CarpSec/awesome_dshCTF` | `VANGUARD CTF (v2026.29.0)` |
| :--- | :--- | :--- |
| **Packaging** | Single CTF-mode plugin | **Dual-bundle**: `@local/dsh-guosai-preset` + `@local/dsh-ctf` |
| **DSH Target** | Earlier DSH releases | **DSH `0.4.0-rc.1` native + `0.3.0-rc.2+` compatible** |
| **Solver Arsenal** | Relies on default session tools | **18 on-demand references + 42 `ctfkit` + 32 `lattice_math` + 28 eager MCP tools** |
| **Secret Isolation** | Standard storage | **AES-256-GCM vault + RAM-only `adapter.auth` + solver `tools.guard()` boundary** |
| **Concurrency** | Basic queue | **Unlimited 1-challenge-1-agent + 6-layer anti-contention + per-category quotas + live sync** |
| **UI & Performance** | Polling JS | **Zero-dep Rust core (`dsh-ctf-core.exe`) + SSE + `46B` `?rev=` heartbeat + zero `window.confirm`** |
| **Model Control** | Host default | **Live DSH catalog read, probe, reasoning effort control, 429 cooldown parsing & failover** |
| **Compute & Drives** | Local only | **WSL-Kali + Linux/Windows SSH/SFTP compute + 24 cloud-drive detectors** |
| **Challenge CRUD** | Basic create/list | **Full edit (title/category/desc/attachments/freeze) & clean delete (`deleteSession`)** |
| **Write-up Export** | Basic export | **Markdown / Word (`.docx` template) / PDF export + live sidebar WP index** |

---

## Quickstart (30 Seconds)

- **Windows**: Extract/clone the repo and double-click **`一键安装.bat`** (or run `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -SetDefault`).
- **macOS / Linux**:
  ```bash
  python3 -X utf8 install.py --dsh-home ~/.dsh --profile desktop --set-default
  ```
  Append `--install-deps` to install optional Python libraries from `requirements.txt`.
- **After install**: Fully quit and restart DSH Desktop (from the tray). If `@local/dsh-ctf` was disabled during a DSH upgrade, re-enable it in Plugins Manager. Create a session with **`VANGUARD · 全赛制 CTF 通用版（DSH 原生）`**, click **`⚑ CTF 模式`**, and point to an empty contest folder.

See the full guide (Chinese) in **[docs/INSTALL_AND_USAGE.md](docs/INSTALL_AND_USAGE.md)** and architecture details in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Local Verification

```bash
python3 -X utf8 tests/smoke_oss.py
node tests/test_ctf_plugin.mjs
```

---

## Legal & Disclaimer

For **authorized CTF competitions, security research, education, and lawful defensive testing only**. Always comply with applicable laws and contest rules.

## Attribution & License

- **Primary Upstream**: **[CarpSec/awesome_dshCTF](https://github.com/CarpSec/awesome_dshCTF/)** (MIT License).
- **Architectural References**: **[Minglink/dsh-infinite-gen-n](https://github.com/Minglink/dsh-infinite-gen-n)** (full required notice in [NOTICE.md](NOTICE.md)), **[ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills)**, **[ookini-kawaii/ctf-skills](https://github.com/ookini-kawaii/ctf-skills)**.
- **License**: [MIT License](LICENSE) — Copyright © 2026 CarpSec & VANGUARD-CTF Contributors.
