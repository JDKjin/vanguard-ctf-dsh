# 系统架构说明

## 1. 双包解耦设计

VANGUARD CTF 采用 **解题内核 + 工作台插件** 双包架构，两包均以标准 DSH bundle 形态加载：

| 包名 | 目录 | 职责 |
| :--- | :--- | :--- |
| **`@local/dsh-guosai-preset`** | `dsh-guosai-preset/` | Agent 人设（`<4,200` 字符薄常驻）、`guosai-2026`（18 份按需参考卡）+ `ctf-mobile` 技能、9 个纯 Python 工具脚本、28 个 `eager` MCP 工具、单模型全程锁定 |
| **`@local/dsh-ctf`** | `dsh-ctf/` | 基于 [CarpSec/awesome_dshCTF](https://github.com/CarpSec/awesome_dshCTF/) 二开的全自动竞赛工作台：凭据托管、平台对接、6 层防环境争抢调度、Rust 原生加速核心、SSE 推送、模型调控容灾、算力与网盘联动、WP 导出 |

```text
[DSH Desktop Host (0.4.0-rc.1)]
  ├── @local/dsh-ctf (index.js)
  │     ├── HTTP/SSE API (/ctf-plugin/api/*, 46B ?rev= 短路心跳)
  │     ├── CtfController (lib/controller.js)
  │     │     ├── CredentialVault (AES-256-GCM)
  │     │     ├── PlatformAdapter (CTFd / GZCTF / CyberRange / H1ve / Generic)
  │     │     ├── ModelControl (lib/model_control.js: 直读/测活/冷却解析/容灾)
  │     │     ├── ComputeStore (WSL-Kali + Linux/Windows SSH/WinRM)
  │     │     └── NativeCore (dsh-ctf-core.exe / 纯 JS 无感回落)
  │     └── Client UI (client.js: DSH 原生槽位与样式变量, 零 window.confirm)
  └── @local/dsh-guosai-preset (guosai2026)
        ├── persona.md (<4,200 chars, modelSelection=false, modelDiscovery=false)
        ├── skills/ (按需加载，不污染常驻上下文)
        └── mcp-vanguard-ctf (vanguard_mcp.py -> vanguard_worker.py 常驻预热池, 28 工具)
```

---

## 2. 安全边界与 6 层防环境争抢机制

1. **静态加密与最小权限**：所有比赛平台密码、Token、Cookie 以及远程 SSH 凭据均以 **AES-256-GCM** 加密存储于 `<DSH_HOME>`；前端永不回显明文。
2. **内存态 `adapter.auth`**：运行态认证凭据仅保留在 Node 进程内存，落盘 `adapter.enc.json` 自动剥离。
3. **解题会话 `tools.guard()` 硬边界**：每个 `challenge-solver` 会话挂载运行时守卫，拦截对 `.vanguard-ctf-vault.key`、`adapter.enc.json`、`challenges.enc.json`、`relogin.mjs` 以及平台开关容器/提交 Flag/登录 API 的直接调用，强制统一走 `ctf_wait_for_remote` 与 `ctf_report_flag`。
4. **三档容器调度模式**：支持 `仅同步(防抢)`、`自动调度`、`手动控制`；配额满报错自动识别中英文提示并进入冷却退避队列。
5. **按方向容器配额与冻结**：支持 `categoryQuotaLimits` 与 `excludeFromAuto` 单题冻结隔离，防止高耗时题霸占全部场景槽。
6. **先交 Flag 再关容器轮转**：容器释放严格等待提交队列回执后再执行；提供只读「一键同步在线」端点（`POST /challenge/containers/sync-live`）对齐平台实际存活场景。

---

## 3. 轻量性能与跨平台兼容

- **Rust 原生加速核心（`dsh-ctf/native/dsh_ctf_core.rs`）**：Windows 预编 `dsh-ctf-core.exe`（约 204 KB，零外部 crate、无调试符号），提供快速目录树扫描、SHA-256 计算与系统状态读取；macOS / Linux 或无二进制环境自动无感回落纯 JS 实现。
- **动态资源调控（`perf_governor.py`）**：通过 `auto` / `eco` / `balanced` / `turbo` 档位实时采样内存压力，动态调整本地并发线程并在高压力下自动回收闲置 Python worker。
- **MCP 预热池（`vanguard_worker.py`）**：通过 `vanguard_mcp.py` 惰性拉起常驻工作进程，消除高频工具调用的冷启动开销，保持 28 项工具 `eager` 直调。
