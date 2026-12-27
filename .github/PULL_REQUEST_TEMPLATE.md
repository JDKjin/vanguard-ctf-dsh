## 变更摘要
- 

## 涉及模块
- [ ] `dsh-guosai-preset/`（预设 / 技能 / 工具）
- [ ] `dsh-ctf/`（工作台插件）
- [ ] `docs/` 或 README
- [ ] `tests/` 或 CI

## 检查清单
- [ ] 未引入硬编码个人路径、API Key、Cookie、账号密码或 `.enc.json` 文件
- [ ] 保持 `dsh-guosai-preset/` 单模型锁定与 `persona.md < 4200` 字符
- [ ] `dsh-ctf/client.js` 未使用 `window.confirm()`
- [ ] 兼容 DSH `0.4.0-rc.1` 与 `0.3.0-rc.2+`（如改到宿主 API 已提供回退）
- [ ] 如借鉴第三方项目，已更新 `NOTICE.md`
- [ ] 本地已通过：
  - `python3 -X utf8 tests/smoke_oss.py`
  - `node tests/test_ctf_plugin.mjs`
