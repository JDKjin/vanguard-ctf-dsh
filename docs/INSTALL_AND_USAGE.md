# VANGUARD CTF 全套 — 使用与安装手册

> 发行版本：**`v2026.29.0`**（Agent 本体 `@local/dsh-guosai-preset`）+ **`1.10.0-vanguard`**（工作台插件 `@local/dsh-ctf`）  
> 二次开发声明：工作台插件 `@local/dsh-ctf` 基于 **[CarpSec/awesome_dshCTF](https://github.com/CarpSec/awesome_dshCTF/)**（MIT License）深度二次开发  
> 适用平台：**DeepSeek Harness (DSH) `0.4.0-rc.1`（推荐，原生适配）**，向下兼容 **`0.3.0-rc.2 ~ 0.3.0-rc.4`**（Windows 10/11 主推，兼容 macOS / Linux）  
> 隐私承诺：**零个人数据、零 API Key / Token / Cookie / 账号密码、零解题记录、零调试符号（`.pdb`）、零本机路径泄露**。

---

## 第 1 章：工具包组成与核心能力

本发行包把 **Agent 解题本体** 和 **CTF 工作台插件** 整合在一起，目录结构如下：

```text
VANGUARD-CTF-AllInOne/
├── 一键安装.bat              # Windows 双击一键安装入口
├── install.ps1               # PowerShell 安装启动脚本
├── install.py                # 跨平台安装核心（自动渲染路径、注册 profile、自检）
├── uninstall.py              # 一键卸载（可选 --purge-data 清空本插件数据）
├── requirements.txt          # 可选 Python 增强依赖清单（核心功能零第三方依赖）
├── README.md                 # 30 秒速查卡片
├── 使用与安装手册.md          # 本手册
├── RELEASE_MANIFEST.json     # 文件清单、SHA-256 与隐私审计证明
├── dsh-guosai-preset/        # 【Agent 解题本体】
│   ├── package.json          # @local/dsh-guosai-preset@2026.29.0
│   ├── build.py              # 可移植配置生成器（按接收者本机路径生成 cordis.patch.yml）
│   ├── persona.md            # 薄常驻精简人设（<4,200 字符，单模型锁定）
│   ├── cordis.patch.template.yml
│   ├── cordis.patch.yml
│   ├── skills/guosai-2026/   # SKILL.md + 18 份分域按需参考卡
│   └── tools/                # 9 个核心 Python 工具（42 子命令 ctfkit + 32 子命令 lattice_math + 28 工具 eager MCP）
└── dsh-ctf/                  # 【CTF 自动化工作台插件】
    ├── package.json          # @local/dsh-ctf@1.10.0-vanguard
    ├── index.js              # Host 服务与 HTTP/SSE API（已正确声明 llm/agentDefaultModel 注入）
    ├── client.js             # DSH 原生风格前端 UI（侧栏、模型调控中心、Flag 弹窗、设置中心）
    ├── bin/dsh-ctf-core.exe  # 零依赖纯 Rust 原生加速核心（约 204 KB，无 .pdb）
    ├── native/dsh_ctf_core.rs# Rust 源码（Linux/macOS 可自行重编，否则自动回落 JS）
    ├── lib/                  # vault / model_control / controller / platform_adapter / baidupan / compute / router / export 等
    └── scripts/export_docx.py# Word 总题解导出脚本
```

### 核心能力速览
- **五域 + 全赛制覆盖**：密码学与杂项、Web 安全（含白盒审计/CVE/WAF）、逆向工程、PWN、AI 安全（模型取证/水印/Tokenizer），以及 OSINT/Web3/Mobile/AWDP。
- **28 个 eager MCP 工具 + 42 个 `ctfkit.py` 子命令 + 32 个 `lattice_math.py` 子命令**（无 SageMath 环境下也可处理 LLL/CVP/Coppersmith/LWE/Wiener/Pollard/batch-gcd/mod-sqrt 等）。
- **DSH `0.4.0-rc.1` 原生适配**：支持 `engines.dsh: "^0.3.0-rc.2 || ^0.4.0-rc.1"`、Environment-v3 `resolveByPath`/`mainDirectory`、`deleteSession`、`workspace/session-stop`、`promoteOnTimeout` 自动转后台 + `wakeup` 回投、`/goal` 长程续跑、`tool-document` 按需渲染、`compaction-basic` 0.4.0 检查点引用模式。
- **单模型全程锁定**：预设层显式配置 `modelSelection: false` / `modelDiscovery: false`，默认全程使用你在 DSH 里选定的同一模型。
- **全自动竞赛工作台**：加密账号托管、自动拉题/直链与 24 类网盘联动、自动技能路由、6 层防环境争抢与按方向配额调度、只读一键同步平台在线环境、完整题目增删改、一题一 Agent 不限并发、容器槽并发轮转（严格先交 Flag 再关容器）、秒级常驻 Flag 弹窗、DSH 模型直读调控与测活容灾、WSL-Kali 与 Linux/Windows SSH/SFTP 算力联动、总题解 Markdown/Word/PDF 导出。

---

## 第 2 章：如何发给别人（发布者指南）

1. **直接发送单个压缩包**：`VANGUARD-CTF-AllInOne-v2026.29.0.zip`（建议同时附上单独导出的 `VANGUARD-使用与安装手册.md` 方便对方先看）。
2. **发送前已自动清理的内容（可放心外发）**：
   - 不包含你的 `DSH_HOME/.credentials.yaml`、API Key、Token、Cookie 或比赛平台账号密码。
   - 不包含 `vanguard-ctf-vault.enc.json`、`.vanguard-ctf-vault.key`、`vanguard-ctf-nodes.enc.json`、`ctf-plugin.json`。
   - 不包含任何比赛题目目录、`.ctf/state.json` 或 DSH 会话日志（`sessions/`）。
   - 不包含调试符号文件（`*.pdb`）、字节码缓存（`__pycache__` / `*.pyc`）、内部分析草稿（`ANALYSIS-*.md`、`VALIDATION.md`）。
   - 已自动将 `bundle/` 与 `dsh-ctf/` 中涉及作者本机的绝对路径替换为可移植占位符或环境变量，打包前已通过正则隐私审计与全文件语法校验（结果见包内 `RELEASE_MANIFEST.json`）。
3. **绝对不要外发的文件**：你自己的 `DSH_HOME` 整个目录、`profiles/desktop/cordis.patch.yml`、`.credentials.yaml`、任何比赛目录（如包含 `.ctf/` 的文件夹）。

---

## 第 3 章：环境准备与一键安装（接收者指南）

### 3.1 环境要求
- **DeepSeek Harness (DSH) `0.4.0-rc.1`（推荐）** 或 **`0.3.0-rc.2 ~ 0.3.0-rc.4`**（至少已打开过一次，确认 `DSH_HOME` 存在）。
- **Python 3.10 或更高版本**（Windows 安装时请勾选 `Add Python to PATH`）。
- （可选）`git` / `WSL-Kali` / `IDA Pro` / `JADX` / `Chrome 或 Edge`（用于 PDF 导出）/ `rustc`（仅非 Windows 平台想编原生核心时需要）。

### 3.2 Windows 一键安装（推荐）
1. **先完整解压** `VANGUARD-CTF-AllInOne-v2026.29.0.zip` 到任意英文或无特殊符号目录（如 `D:\VANGUARD-CTF-AllInOne`）。
   > ⚠️ 不要在压缩软件里直接双击运行。
2. 双击 **`一键安装.bat`**。
   - 安装器会自动检测 `DSH_HOME`（优先环境变量 `DSH_HOME`，否则 `%USERPROFILE%\.dsh`），并提示你回车确认或手动输入自定义路径（例如 `D:\dsh`）。
   - 自动复制文件、渲染本机 `cordis.patch.yml` 与 `persona.md`、备份原 `package.json`、注册两个 `@local/*` 包并创建目录联接（Junction），最后自动执行 `ctfkit.py doctor`、`vanguard_mcp.py` 28 工具探测与 `dsh-ctf-core.exe` 版本自检。

如果你想用 PowerShell 带参数安装（比如指定 `DSH_HOME`、同时设为默认预设并安装增强 Python 库）：
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 `
  -DshHome "D:\dsh" `
  -Profile desktop `
  -SetDefault `
  -InstallDeps `
  -Yes
```

### 3.3 macOS / Linux 安装
```bash
unzip VANGUARD-CTF-AllInOne-v2026.29.0.zip
cd VANGUARD-CTF-AllInOne
python3 -X utf8 install.py --dsh-home ~/.dsh --profile desktop --set-default --install-deps
```
> 提示：非 Windows 平台未预编 Rust 原生二进制，插件会自动回落轻量 JS 模式，功能完全一致；如需原生加速，可按安装结束提示用 `rustc` 自行编译 `dsh-ctf/native/dsh_ctf_core.rs`。

### 3.4 可选参数一览（`install.py`）
| 参数 | 说明 |
|---|---|
| `--dsh-home <路径>` | 自定义 DSH 数据目录（默认读取 `$DSH_HOME` 或 `~/.dsh`） |
| `--profile <名称>` | 目标 profile（默认 `desktop`） |
| `--python <路径>` | 指定绑定的 Python 3 虚拟环境（强烈推荐指向装好 CTF 库的 venv） |
| `--set-default` | 将 `guosai2026` 写入 `agent-preset-registry.selectedDefault` |
| `--install-deps` | 安装 `requirements.txt` 中的可选增强包（离线失败不影响核心功能） |
| `--yes` / `-y` | 非交互模式，自动确认默认路径 |

### 3.5 安装完成后的必做动作
**请完全退出并重启 DSH Desktop**（右键系统托盘图标 → 退出，再重新打开），否则后台不会加载新插件和新 MCP 服务。

---

## 第 4 章：首次启动与模型配置

1. 打开 DSH Desktop → **设置 → 模型**，填入**你自己的**模型供应商（API BaseURL、API Key、模型名）或登录你的 DeepSeek 账号。
2. 新建会话时，确认预设选择 **`VANGUARD · 全赛制 CTF 通用版（DSH 原生）`**（`guosai2026`）。
3. 点击左侧栏底部 **`⚑ CTF 模式`** 进入工作台。
4. 点击 **「选择根目录并初始化」**，挑选一个**全新的空白文件夹**作为本场比赛根目录（插件会自动创建 `理论题/`、`CTF/`、`最终题解wp/` 与 `.ctf/`）。

---

## 第 5 章：CTF 工作台全功能实战手册

### 5.1 账号加密托管（`托管`）
- 支持 `账号+密码`、`API Token`、`Session Cookie`、`账号+密码+Token`。
- 所有凭据均以 **AES-256-GCM** 加密保存在 `<DSH_HOME>/vanguard-ctf-vault.enc.json`（密钥在同级 `.vanguard-ctf-vault.key`），前端永不回显明文；解题子会话无权读取凭据，仅平台主控 `agent0` 可通过同源受限工具使用。
- 支持 JSON 或 `|` 分隔批量导入。

### 5.2 自动拉题、直链下载与 24 类网盘联动
- 点击 **「接入平台」** 选择托管账号或临时输入平台 URL，插件会派发 `agent0` 自动识别平台指纹（CTFd / GZCTF / CyberRange / H1ve / Generic）并只读拉题。
- **自动下载附件**：默认开启；同源鉴权自动带 Cookie/Token，遇 OSS/S3/CDN 跨域重定向自动剥离凭据防泄露。
- **24 类网盘识别**：自动识别百度/夸克/阿里/123云盘/蓝奏/微云/天翼/MEGA/OneDrive 等链接与提取码；在「`网盘`」中心可一键复制提取码、唤起本地客户端并监听下载目录自动归档进对应题目 `附件/`。

### 5.3 最优技能路由、一题一 Agent 与「一键开始 / 一键结束」
- 每道题根据文件前 64B 魔数 + 题面关键词自动匹配方向、首选技能、MCP 入口工具与算力建议。
- **默认不限并发（一题一独立 Agent）**；若想先人工检查再发车，在「设置」关闭「自动发车解题」，题目将停在 `待调` 供你在 `⋯` 详情中手动调整。
- 侧栏主操作区常驻 **「▶ 一键开始」** 与 **「⏹ 一键结束」**：一键开始会同时启动新题并续跑暂停/报错/停滞的会话（已有历史会话自动使用精简续跑指令，不重复粘贴大题面）。

### 5.4 动态容器槽并发轮转与秒级 Flag 弹窗
- 侧栏内置 **`容器 X/Y` 动态步进器**（`0` 或 `∞` 表示不限），随时调大/调小立即触发队列调度。
- **严格轮转顺序**：`关闭已解题容器`（必须等该题 Flag 提交完成后！）→ `提交队列` → `开启下一优先级容器`。
- **Flag 弹窗（右上角常驻）**：解出即通过 SSE 秒级弹出（即使退出 CTF 侧栏回到普通聊天仍会弹出），支持一键复制、标记正确/不正确、手动「交给 agent0 提交」。
- **自动提交 Flag 硬开关**：可在「设置」随时开/关（关闭时三层硬拦截，绝不私自提交）。

### 5.5 DSH 模型调控与容灾中心（重点推荐）
点击侧栏顶部 **CPU 图标** 或 **模型调控条** 打开（打开时自动直读 DSH 实时模型目录并扫描全部在线+休眠会话）：
- **前后台版本检测**：若替换插件后未重启 DSH Desktop，顶部会弹出黄色警告条提醒重启。
- **真实测活（Probe）**：点「测活」或「一键测活全部备用」，通过 DSH 原生 `llm.prepareCall().stream()` 发送极简探测请求，实时返回绿色 `✓ xxxms` 或红色 `✗ 401/429 冷却`。
- **实际会话分布 & 按供应商一键迁移**：汇总全部未解题的实际记录模型（含重启后的休眠会话！）；点击任意分布胶囊即可将该供应商下的所有未解题一键迁移到新模型。
- **供应商健康 / 冷却状态**：解析 `429 routing_cooldown` 内嵌 `reset_at` 时间戳，实时显示剩余冷却秒数；自动容灾会主动跳过冷却中供应商。
- **三种策略模式**：
  - `跟随 DSH 默认`：**直接显示可编辑的 DSH 默认模型下拉框**，保存时同步写回 DSH 并可一并切走全部旧的在线+休眠会话。
  - `统一指定模型`：主控 + 全部未解题统一切换。
  - `分角色指定`：分别指定 `agent0`、实战解题、理论题、总题解。
- **实时会话模型明细表**：逐题展示在线/运行/休眠状态、真实模型、报错/退避重试标签，右侧可单题一键切换（支持直接切 `agent0`）。
- **自动备用模型容灾**：开启后，遇 `429`/`401`/`5xx`/超时，或在 `dsh-llm-retry` 长退避重试（≥15s 或 ≥2 次）时，会按 **`cancel -> whenIdle -> model.select -> followup`** 顺序安全切换到下一个未冷却备用模型并续跑。

### 5.6 算力联动中心（`算力`）
- **WSL-Kali**：一键探测发行版与工具链（`gdb`/`r2`/`vol`/`fpylll`/`hashcat` 等），支持单题附件一键同步到 `/tmp/ctf-work/<cid>` 与产物拉回。
- **远程 Linux / Windows 服务器**：共享 AES-256-GCM 节点加密库（`vanguard-ctf-nodes.enc.json`），支持自动发现 `~/.ssh/config` 主机、密码或私钥认证、Windows PowerShell `-EncodedCommand`；默认带有总开关门控。

### 5.7 理论题与总题解（Word / PDF）导出
- 底部 Dock 提供「理论题」与「总题解」入口；可上传 `.docx` 模板生成 `总WP.md`、`总WP.docx`、`总WP.pdf`（Word 需安装 `python-docx`，PDF 需本机 Chrome 或 Edge）。

---

## 第 6 章：可选外部工具环境变量配置

工具箱默认只依赖内置纯 Python 实现；如果你本机额外装了以下工具/离线库，可在系统环境变量中配置（不配也不报错）：

| 环境变量 | 用途 |
|---|---|
| `DSH_CTF_PYTHON` | 指定 `export_docx.py` 使用的 Python 路径 |
| `VANGUARD_IDA_EXE` | 指定 IDA Pro 无头版 `idat.exe` / `idat64` 路径 |
| `VANGUARD_ARTEX_ROOT` | 离线 `cve.db` / `knowledge.db` / PoC 库根目录 |
| `VANGUARD_NUCLEI_TEMPLATES` | 本地 `nuclei-templates` 目录（默认 `~/.config` 或 `~/nuclei-templates`） |
| `VANGUARD_CORPUS_ROOT` | 离线知识语料目录（默认 `<DSH_HOME>/offline-corpus`） |
| `VANGUARD_WORDLIST_DIR` | 自定义字典目录 |
| `VANGUARD_MITAN_FINGER_DB` | 可选只读指纹 SQLite 库路径 |
| `VANGUARD_TSCAN_FINGER_DIRS` | 可选 `FingerDir.yaml` 路径 |
| `VANGUARD_REMOTE_DISABLED` | 设为 `1` 时强制全局禁用远程 SSH 执行 |

---

## 第 7 章：数据位置、清理个人数据与卸载

### 7.1 数据存放在哪里？
| 路径 | 内容 |
|---|---|
| `<DSH_HOME>/vanguard-ctf-vault.enc.json` + `.vanguard-ctf-vault.key` | 加密的比赛平台账号与密钥 |
| `<DSH_HOME>/vanguard-ctf-nodes.enc.json` | 加密的远程 SSH 算力节点与密钥 |
| `<DSH_HOME>/vanguard-ctf-compute.json` | WSL-Kali 与算力联动开关配置 |
| `<DSH_HOME>/ctf-plugin.json` | 上次打开的比赛根目录指针 |
| `<比赛根目录>/.ctf/` | 该场比赛的题目状态、队列与单场加密凭据 |
| `<DSH_HOME>/sessions/` | DSH 原生会话历史记录 |

### 7.2 仅清理本插件数据 / 重置（保留安装）
关闭 DSH Desktop 后，运行以下命令即可彻底卸载并连带清除插件加密托管库/节点/指针（**不会删除你的 DSH 模型 API Key 与比赛目录文件**）：
```bash
python -X utf8 uninstall.py --purge-data
```
若只想移除插件本体、保留加密托管库：
```bash
python -X utf8 uninstall.py
```
> 若还想清空某场比赛的本地记录，退出 DSH 后手动删除对应比赛根目录下的 `.ctf/` 文件夹即可（题目附件与 WP 仍会保留）。

---

## 第 8 章：常见问题排查（FAQ）

1. **打开「模型调控与容灾中心」提示“后台仍运行旧版插件”或报 404**  
   → 你只刷新了界面而没有彻底重启 DSH Desktop。请从系统托盘完全退出 DSH 后重新打开。
2. **模型下拉框为空，或提示“DSH llm 服务未挂载”**  
   → 请先在 DSH 原生「设置 → 模型」里配置至少一个有效供应商并填好 Key；确认重启过 DSH Desktop。
3. **之前用旧模型跑的题，切了 DSH 默认模型还是报错 429/401**  
   → 在「模型调控与容灾中心」中打开 `跟随 DSH 默认` 或 `统一指定模型`，**勾选「立即应用到全部未解题（含休眠/暂停会话）」与「清除单题模型覆盖」**，点击「保存并应用」即可（或直接点击分布胶囊按供应商一键迁移）。
4. **Word 导出失败或中文乱码**  
   → 执行 `python -m pip install python-docx`（或重跑安装器加 `--install-deps`）；若要导出 PDF，请确保本机安装有 Google Chrome 或 Microsoft Edge。
5. **macOS / Linux 下能用吗？**  
   → 核心解题 Agent、28 个 MCP 工具、工作台前端与 Node 控制器均跨平台可用；`bin/dsh-ctf-core.exe` 仅限 Windows，其他平台会自动无感回落 JS 模式。
6. **Windows 双击 `一键安装.bat` 一闪而过或报找不到 Python**  
   → 请先安装 Python 3.10+ 并勾选 `Add python.exe to PATH`，或者在解压目录打开 PowerShell 运行 `.\install.ps1 -PythonExe "你的python.exe路径"` 查看完整报错。
7. **怎样确认当前安装的是干净版本且确实加载了 `guosai2026` 与 `dsh-ctf`？**  
   → 在终端运行：`dsh --profile desktop --dump-config`，确认输出中同时包含 `guosai2026`、`dsh-ctf`、`vanguard_ctf`、`modelSelection: false` 与 `modelDiscovery: false` 且无报错。
