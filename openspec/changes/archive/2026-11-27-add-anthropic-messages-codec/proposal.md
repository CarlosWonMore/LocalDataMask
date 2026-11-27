# 提案：Anthropic Messages 协议支持（协议抽象 + codec）

## 为什么

serve 目前只认 OpenAI Chat Completions，路径硬编码 `/v1/chat/completions`。
Claude Code、CodeBuddy CLI 这类真实 Agent 走 Anthropic Messages（`POST /v1/messages`），
接不进来。首发的核心主张是「第三方 Agent 无改造接入」，缺这一半就等于只对 OpenAI 生态成立。

上一轮 C（opencode 联调）已确认阻塞在 opencode 客户端侧的模型解析，与产品无关；
它只证明 OpenAI 兼容路径可用，不解决 Anthropic 协议。因此本轮直接做协议支持。

## 变更内容

一个 change，三个阶段，三个阶段都通过才归档。

### 阶段 1：协议抽象（行为零变化）

把 `pipeline.rs` / `tools.rs` 里散落的 `openai::` 调用收进统一入口：

- 新增 `ldm_codec::protocol::Protocol { OpenAi, Anthropic }`；
- 新增无状态分派层（同名同签名）：
  `ensure_request_shape` / `request_blocks` / `tool_definition_strings` /
  `response_text_blocks` / `tool_calls` / `finish_reasons` / SSE 五件套；
- 现有 `openai::*` 实现原样保留，分派层在 `Protocol::OpenAi` 下直接转调；
- `Engine::chat` / `mask_request` / `process_response_json` 增加 `protocol` 入参；
- serve 按路径分派：`/v1/chat/completions` → `OpenAi`，`/v1/messages` → `Anthropic`。

验收：167 项测试全绿、零行为变化；新增分派层单测（同一输入两条路径输出一致）。

### 阶段 2：Anthropic Messages 非流式

请求侧：

| 结构 | 处理 |
| --- | --- |
| `system`（字符串或 text 块数组） | 提取为 Text 块脱敏 |
| `messages[].content` 字符串 | Text 块 |
| `content[]` 的 `{type:"text"}` | Text 块 |
| `content[]` 的 `{type:"tool_use", input: {...}}` | **对象参数载体**：逐字符串叶子脱敏 |
| `content[]` 的 `{type:"tool_result", content: ...}` | ToolResult 块 |
| `content[]` 的 `{type:"image"}` | 仅登记 Multimodal，不检测 |
| `tools[].input_schema` | 凭据闸门扫描（与 OpenAI 同规则） |

响应侧：

| 结构 | 处理 |
| --- | --- |
| `content[].text` | 回填文本 |
| `content[].input`（tool_use 的对象参数） | 按字段策略恢复；鉴权槽只给标签 |
| `stop_reason` | `tool_use` 视为有工具调用 |

新增 `POST /v1/messages` 路由、`x-api-key` 鉴权头、`anthropic-version` 透传；
`max_tokens` 缺失按 Anthropic 口径返回 400，不兜底。

### 阶段 3：Anthropic SSE

- 文本增量：`content_block_delta` + `delta.type=text_delta`；
- 工具参数增量：`content_block_start`(tool_use) + `content_block_delta`(input_json_delta.partial_json)
  + `content_block_stop`，按 `index` 独立缓冲；
- 恢复后的可执行参数用合成帧下发，语义与 OpenAI 的 `synth_tool_delta` 等价；
- 错误帧用 Anthropic 格式：`{"type":"error","error":{"type":...,"message":...}}`；
- `ping` / `message_start` / `message_delta` 原样透传，未触碰字节不变。

## 关键设计决定

**1. 用枚举分派，不用 trait object。**
`Protocol` 是 `Copy` 的两值枚举，分派层是一个 `match`。理由：`WireBlock` 带生命周期，
trait object 会把生命周期签名复杂化；两协议不需要运行时插件。将来加第三协议时再评估 trait。

**2. 工具参数载体分两类，不强行序列化。**
OpenAI 的 `function.arguments` 是 JSON **字符串**，Anthropic 的 `tool_use.input` 是 JSON **对象**。
新增 `ArgsCarrier::{ JsonString(&Node), Object(&Node) }`：脱敏时对象逐叶子打补丁，
恢复时直接走 `restore_walk`（它本来就接受 `Value`）。**不把对象序列化成字符串再解析**，
否则字节保真与 span 补丁都会失效。

**3. SSE 合成帧由协议自己产出。**
现有 `synth_text_delta` / `synth_tool_delta` 直接拼 OpenAI 的 `choices[].delta`。
Anthropic 需要的帧结构完全不同，因此把「合成帧」上升为分派层职责，
`tools.rs` 只负责决定「何时该合成」，不再拼字节。

## 不做

- OpenAI Responses API（`/v1/responses`）；
- Google Gemini / Bedrock 协议；
- Anthropic 的 `thinking` / `cache_control` 语义（原样透传，不解释）；
- 多模态内容检测（仍只登记）；
- 代理托管执行（serve 仍为客户端执行）。

## 验收判据

1. 阶段 1 后 167 项测试全绿，OpenAI 路径输出字节不变（同一夹具前后 diff 为空）；
2. 新增 Anthropic 夹具：请求脱敏后上游零明文、响应回填后客户端拿到可执行参数、
   鉴权槽只给 `cred/...`；
3. `POST /v1/messages` 非流式两轮工具闭环通过；
4. `stream:true` 的 Anthropic SSE 两轮闭环通过，合成帧可被客户端解析；
5. 变异负对照：摘掉协议分派、摘掉 `input` 对象叶子脱敏、摘掉 SSE 按 index 缓冲，
   三者必须各自变红；
6. fmt / clippy / workspace test / OpenSpec strict 全绿，记录退出码。

## 回退

阶段 1 是纯重构，可单独回退；阶段 2/3 各自独立 commit。
`/v1/messages` 路由未启用时，行为与当前完全一致。

## 风险

- **SSE 状态机是主要风险**：Anthropic 的参数增量需要 start/delta/stop 三帧配合，
  写错会表现为客户端收到半截 JSON。用逐帧字节夹具锁定。
- `tool_use.input` 的对象补丁需要 `json_span` 支持叶子级定位；若现有 span 机制不足，
  阶段 2 可能膨胀。先做只读可行性验证再动手。
