# DeepSeek Harness (DSH) 版本适配说明

## 适配总览

| DSH 版本 | 支持状态 | `engines.dsh` 校验 | 说明 |
| :--- | :---: | :---: | :--- |
| **`0.4.0-rc.1`** | ✅ 推荐 / 实测 | 通过 | 原生启用全部 0.4.0 新特性 |
| **`0.3.0-rc.2 ~ 0.3.0-rc.4`** | ✅ 向下兼容 | 通过 | 插件对 0.4.0 新 API 自动回退；preset 见下方差异提示 |
| **`< 0.3.0-rc.2`** | ❌ 不支持 | 拒绝加载 | 缺少必要 Host 服务与预设插件契约 |

当前 `dsh-ctf/package.json` 声明：

```json
{
  "engines": {
    "dsh": "^0.3.0-rc.2 || ^0.4.0-rc.1"
  }
}
```

---

## `dsh-ctf/` 对 DSH `0.4.0-rc.1` 的兼容性改造

1. **`engines.dsh` 放行 `0.4.0-rc.1`**：修复 DSH 升级后因旧约束 `^0.3.0-rc.2` 触发 `incompatible-version` 拒绝加载插件的问题。
2. **Workspace Environment-v3（`Workspace.path` 已移除）**：
   - `ensureWorkspaces()` 不再直接假设 `workspace.path` 存在；
   - 优先调用 `workspaceRegistry.resolveByPath(real)`；
   - 其次回退至 `workspaceRegistry.environments.mainDirectory(workspace.defaultEnvironmentId)`；
   - 最后保留 `workspace.path === real` 兜底以兼容 `0.3.0-rc.x`。
3. **`sessionTitle.rename` 契约修复**：
   - 在线会话传入 `liveAgent.session` 对象（而非字符串 `sessionId`）；
   - 休眠会话改走 `sessionController.rename({ sessionId, title })`。
4. **会话永久删除与停止事件**：
   - `deleteChallenge()` 优先调用 `0.4.0` 新增的 `workspaceRegistry.deleteSession(solverSid)`，不可用或失败时回退至 `archiveSession(solverSid, { stopActivity: true })`；
   - 在 `index.js` 中订阅 `workspace/session-stop`（携带 `{ sessionIds }`），触发 `controller.onWorkspaceSessionsStop(sessionIds)` 取消运行中会话、清理启动令牌并置为 `paused`。
5. **经核验保持兼容的表面**：
   - `agent.ctx.tools.guard(exec)` 仍传递 `exec.name` / `exec.arguments`；
   - `llm`、`agentDefaultModel`、`workingDirectory`、`approval`；
   - 客户端 4 个插槽：`sidebar.footer.action`、`conversation.session.header.utilities`、`shell.overlay`、`sidebar`，以及 `uiWorkspace.openSession/pickDirectory`、`layout.toggleSidebar`、`--dsw-alias-*` CSS 变量。

---

## `dsh-guosai-preset/` 对 DSH `0.4.0-rc.1` 的原生升级

| 模块 | 配置变化 | 作用 |
| :--- | :--- | :--- |
| `progress-updates` | 新增 | 在自然检查点输出 1–2 句进度汇报 |
| `tool-bash` / `tool-pwsh` | `enableRunInBackground: true` + `promoteOnTimeout: true` | 长命令超时不再强杀，自动转后台任务 |
| `tool-jobs` | `waitTimeoutMs: 45000`、`maxWaitTimeoutMs: 600000`、`completionDelivery: wakeup`、`inlineOutputBytes: 16384` | 后台任务完成时自动唤醒当前解题会话 |
| `command-goal` / `tool-goal` | 新增（`blockedAfterConsecutiveRounds: 5`） | 支持 `/goal` 长程目标自动续跑 |
| `tool-document` | 新增 | 日常零提示词开销，按需加载 `office` 技能后激活文档/PDF 渲染 |
| `tool-skill` | `catalogDescriptionMaxLength: 320` | 更清晰展示技能路由描述 |
| `compaction-basic` | 切换 0.4.0 检查点引用模式：`thresholdRatio: 0.78`、`headroomTokens: 32768`、`minSummaryTokens: 8192`、`retainTail: false`、`quoteRatio: 0.20`、`quoteTokens: 49152`、`includeFailedToolCalls: true` | 修复 `retainTail` 默认 `false` 后忽略 `retainRatio` 以及压缩输出空间不足校验问题 |
| `mcp-vanguard-ctf` | 新增 `closeTimeoutMs: 5000` | 优雅关闭 MCP 子进程，保持 28 工具 `eager` |

> **不重复挂载 Host 层组件**：DSH `0.4.0-rc.1` 的 Host 组合已内置 `image-offload`、`repeat-tool-reminder`、`agent-team`、`timeout-policy`、`spill-policy`，预设内刻意不重复注册，避免冲突与上下文浪费；同时不挂载 `agent-instructions` 以防 CTF 附件中的恶意 `AGENTS.md`/`CLAUDE.md` 注入。

---

## 仍停留在 DSH `0.3.0-rc.2 ~ 0.3.0-rc.4` 的用户注意

- `@local/dsh-ctf` 工作台插件可**零改动直接运行**（内置运行时特性探测与回退）。
- `@local/dsh-guosai-preset` 中新增的 `compaction-basic`（`retainTail` / `quoteRatio` / `quoteTokens`）与 `promoteOnTimeout` / `tool-document` 面向 `0.4.0-rc.1` 调优；若旧版 `0.3.0-rc.2` 报错未知配置键，建议升级 DSH Desktop 至 `0.4.0-rc.1`，或在本地 `cordis.patch.template.yml` 中移除对应字段后重跑 `build.py`。
- 升级 DSH Desktop 后若 `@local/dsh-ctf` 曾在旧约束下被自动禁用，请**彻底退出并重启 Desktop**，再在插件管理页重新启用即可。
