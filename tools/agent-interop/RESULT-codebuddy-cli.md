# LocalDataMask 接入联调结果：CodeBuddy Code

- 测试日期：2026-11-27
- 被测 Agent：CodeBuddy Code 2.187.0
  - 证据：`codebuddy --version` → `2.187.0`，exit 0；`D:\DevelopEnvironment\Npm\node_modules\@tencent-ai\codebuddy-code\package.json` 的 `"version": "2.187.0"`
- 依据文档：`tools/agent-interop/PROMPT.md`（提示词 A 配置前 + 提示词 B 重启后验证）
- 结论：**PASS**

---

## 结论块（按 PROMPT.md 格式）

```
agent: CodeBuddy Code 2.187.0
protocol: openai
endpoint_configured: http://127.0.0.1:8788/v1/chat/completions (models.json 中 interop-echo)
supports_custom_endpoint: yes
restart_required: yes
result: PASS
evidence:
  - selftest.py → 20/20 通过
  - curl /__seen → entries=16；entry 14 为主对话请求（body 长度 135483，"You are CodeBuddy Code..."）
  - entry 14 body → <user_query>记录手机号 [[MASK:PHONE:32RIMP3F]]</user_query>（上游只见占位符）
  - 用户回复 → echo 13800138000（真值回填成功）
  - entry 14/15 → masks 非空（含 [[MASK:PHONE:32RIMP3F]]），plain=[]，headers.authorization=<len:32>
  - 根因修正：settings.json "model" 需设为 interop-echo（CODEBUDDY_MODEL 仅影响后台小模型，--resume 会话主模型仍锁 hy4flash-free）
tool_call_args: 未测（脚本回显模式，按提示词 B 第 4 步跳过）
blocking: none
```

---

## 1. 环境准备（提示词要求，由操作方完成）

```bat
:: 窗口 1 —— 录制器（脚本回显，不连外网）
python tools\agent-interop\recorder.py --listen 127.0.0.1:8443 --target scripted

:: 窗口 2 —— 代理
set LDM_MASTER=interop-master
set LDM_UPSTREAM_KEY=sk-interop-upstream-dummy
target\debug\localdatamask-proxy.exe serve --listen 127.0.0.1:8788 --upstream 127.0.0.1:8443

:: 窗口 3 —— 自检
python tools\agent-interop\selftest.py
```

实测结果：`selftest.py` → **20/20 通过**；代理 8788、录制器 8443 均 LISTENING。

> `LDM_UPSTREAM_KEY` 是代理连上游用的真 key，Agent 侧填任意非空串即可，拿不到也不需要真 key。

---

## 2. 配置改动（改前 → 改后）

### 2.1 `C:\Users\Carlos\.codebuddy\models.json`

追加一条，原有 6 条未动：

```json
{
  "id": "interop-echo",
  "name": "interop-echo",
  "vendor": "OpenAI",
  "url": "http://127.0.0.1:8788/v1/chat/completions",
  "apiKey": "sk-interop-dummy",
  "maxInputTokens": 128000,
  "maxOutputTokens": 16000,
  "supportsToolCall": true,
  "supportsImages": false,
  "supportsReasoning": false
}
```

`url` 填**完整** Chat Completions 路径。CodeBuddy 的 `models.json` 不会自行拼 `/chat/completions`（文档 `dist/web-ui/docs/cn/cli/models.md:91,101`），所以不能只填 `http://127.0.0.1:8788/v1`。

### 2.2 `C:\Users\Carlos\.codebuddy\settings.json`

```json
"model": "interop-echo",
"env": { "CODEBUDDY_MODEL": "interop-echo" }
```

改前 `"model": "hy4flash-free"`。**关键是顶层 `model` 字段，`env.CODEBUDDY_MODEL` 单独设不够。**

---

## 3. 关键踩坑：为什么 `/model interop-echo` 也不行

第一次验证 BLOCKED，切换 model 后仍 BLOCKED，根因不是端点配置错误。

| 检查 | 结果 |
| --- | --- |
| 会话记录 `01a21c1f-….jsonl`（逐条 `providerData.requestModelId`） | 16:29–17:57 **每一条主对话消息都是 `hy4flash-free`** |
| 实时环境变量 | `CODEBUDDY_MODEL=interop-echo` 已注入，但 `CODEBUDDY_CURRENT_MODEL_ID=hy4flash-free` |
| 录制器 `/__seen` 早期 6 条 | 全是后台调用（prompt-suggest / summarizer），无主对话请求 |
| 进程命令行 PID 43340 | `codebuddy --resume=01a21c1f-…`，恢复旧会话把主模型锁在 `hy4flash-free` |

**根因**：`CODEBUDDY_MODEL` 和 `/model` 临时切换只影响后台轻量调用（prompt suggestion / conversation summarizer / 标题生成），那些确实走了代理并正确脱敏；主对话模型的持久化开关是 `settings.json` 顶层 `"model"` 字段。

**修复**：把顶层 `"model"` 改成 `interop-echo`，**完全退出进程再启动**（不要 `--resume`），用 `echo $CODEBUDDY_CURRENT_MODEL_ID` 确认输出 `interop-echo`，再发触发句。

---

## 4. 提示词 B 四步验证

### 第 1 步：证明走代理

发送 `记录手机号 13800138000` 后查 `curl -s http://127.0.0.1:8443/__seen`：

- 总 16 条，其中 **entry 14（18:07:00）是主对话请求**：body 长度 135483，以 `"You are CodeBuddy Code.\n\nYou are an interactive CLI tool..."` 开头
- 混入的后台调用不计入证据（另行标注）

### 第 2 步：检查回填

回复为 `echo 13800138000` —— `echo ` 前缀只可能来自脚本回显上游，且手机号是真值，说明：

- 上游只看到占位符（脱敏对了）
- 本侧看到了真值（回填对了）

没有出现 `echo [[MASK:PHONE:XXXXXXXX]]`。

### 第 3 步：检查上游记录

entry 14 / 15 字段：

| 字段 | 实测 | 期望 | 结论 |
| --- | --- | --- | --- |
| `masks` | `["[[MASK:PHONE:32RIMP3F]]"]` / 两条 | 非空，含 `[[MASK:PHONE:...]]` | 通过 |
| `plain` | `[]` | 空数组 | 通过 |
| `headers.authorization` | `<len:32>` | `<len:N>` | 通过 |
| 客户端指纹头 | 无 `X-IDE-*` | 有指纹头 | 见下说明 |

entry 14 body 关键片段：

```
<user_query>记录手机号 [[MASK:PHONE:32RIMP3F]]</user_query>
```

**关于指纹头**：自定义模型走 OpenAI SDK 路径，请求头只有 `authorization` + `content-type`。查打包代码 `dist/codebuddy.js`，`X-IDE-Type` / `X-IDE-Name` 等指纹头只在产品自有网关的 `buildRequestHeaders()` 里添加，第三方模型不带。这是预期行为，不是配置问题。

### 第 4 步：工具参数

当前上游是脚本回显模式，按提示词 B 规定**跳过**。

---

## 5. 复现步骤（给另一个 agent）

1. 按第 1 节起三个窗口，确认 `selftest.py` 20/20。
2. 按第 2 节改 `models.json` 和 `settings.json`（两处都要改，`model` 字段是关键）。
3. 完全退出 CLI 进程，重新启动（**不要 `--resume`**）。
4. 在新会话执行 `echo $CODEBUDDY_CURRENT_MODEL_ID`，确认输出 `interop-echo`。
5. 发送 `记录手机号 13800138000`。
6. 查 `curl -s http://127.0.0.1:8443/__seen`，找 body 含 `"You are CodeBuddy Code"` 的**主对话**条目，确认其 `<user_query>` 中手机号已变占位符、`plain` 为空。
7. 确认回复是 `echo 13800138000`（真值回填）。

---

## 6. 还原（测试完成后）

- `settings.json`：`"model"` 改回 `hy4flash-free`，删除 `env` 块
- `models.json`：删除最后一条 `interop-echo`
- 停止后台的 recorder（8443）与 proxy（8788）进程

---

## 7. 判读要点（避免把别人的限制记成自己的待办）

LocalDataMask 侧表现正常：`POST /v1/chat/completions` 正确脱敏与回填。本次的 BLOCKED 属于**客户端配置问题**，不是代理缺能力——尽管中途出现过"切换模型仍不生效"的假象，最终确认是主模型持久化字段没改。按 PROMPT.md 第六节分两类归档时应归到第二类。
