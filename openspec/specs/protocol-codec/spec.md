# protocol-codec Specification

## Purpose

在既有「一个代理、两套恢复口径」的契约上，补齐协议维度：同一套脱敏/回填能力必须同时服务
OpenAI Chat Completions 与 Anthropic Messages，且两条路径共享同一份安全判定。

## Requirements

### Requirement: 协议按路径分派

系统 SHALL 按入站请求路径选择协议：`/v1/chat/completions` 使用 OpenAI Chat Completions，
`/v1/messages` 使用 Anthropic Messages。未知路径 SHALL 返回 404，不得回退到任一协议解析。
协议的请求解析、响应回填与流式合成 MUST 由同一分派层选择，不得在调用点各自判断。

#### Scenario: OpenAI 请求走 OpenAI 路径

- **WHEN** 客户端 POST `/v1/chat/completions`
- **THEN** 请求脱敏与响应回填结果与引入分派层之前逐字节一致

#### Scenario: Anthropic 请求走 Anthropic 路径

- **WHEN** 客户端 POST `/v1/messages`，请求体为 Anthropic Messages 形状
- **THEN** 代理按 Anthropic 结构提取内容块，不得把 `content[]` 当作 OpenAI 的 `messages[]`

#### Scenario: 未知路径被拒绝

- **WHEN** 客户端 POST 到未声明的路径
- **THEN** 代理返回 404 `unknown_endpoint`，不尝试解析请求体

### Requirement: Anthropic 请求脱敏

系统 SHALL 对 Anthropic Messages 请求的以下位置执行与 OpenAI 同规则的脱敏：
`system`（字符串或 text 块数组）、`messages[].content`（字符串或内容块数组中的 `text`）、
`tool_use.input` 的每个字符串叶子、`tool_result.content`（字符串或 text 块数组）。
`image` 块 SHALL 仅登记不检测。`tools[].input_schema` SHALL 接受与 OpenAI 工具定义相同的
凭据闸门扫描。

#### Scenario: 系统提示中的手机号被脱敏

- **WHEN** `system` 包含手机号，模型上游收到请求
- **THEN** 上游只看到 `[[MASK:PHONE:...]]`，原始手机号零出现

#### Scenario: 工具参数对象中的敏感值被脱敏

- **WHEN** 历史 `tool_use.input` 的嵌套对象或数组中含有敏感值
- **THEN** 该字符串叶子被替换为占位符，对象的其余字节与键序不变

#### Scenario: 工具定义包含凭据被阻断

- **WHEN** `tools[].input_schema` 中出现高置信度凭据
- **THEN** 请求被阻断并记录 `UpstreamBlocked` 审计，不转发上游

### Requirement: Anthropic 响应回填

系统 SHALL 对 Anthropic 响应的 `content[].text` 回填文本占位符，对 `tool_use.input`
按字段策略回填：普通 PII 恢复为可执行值，鉴权槽只下发 `cred/...` 引用标签，目标服务或受众
不匹配时保留占位符并记录 `ToolRejected`。`stop_reason` 为 `tool_use` 时 SHALL 视为存在工具调用。
未触碰的字节 MUST 保持不变。

#### Scenario: 工具调用参数回填为可执行值

- **WHEN** 响应含 `tool_use.input.receiver_phone` 且策略声明为 `pii`
- **THEN** 客户端收到恢复后的值，文本其余部分与键序不变

#### Scenario: 鉴权槽只下发引用标签

- **WHEN** 响应含 `tool_use.input.headers.authorization` 且策略声明为 `auth`
- **THEN** 客户端收到 `cred/...` 标签，绝不收到真实秘密

#### Scenario: 必填字段缺失按协议拒绝

- **WHEN** Anthropic 请求缺少 `max_tokens`
- **THEN** 代理返回 400，不注入默认值继续转发

### Requirement: Anthropic 流式回填

系统 SHALL 在 Anthropic SSE 中按 `content_block` 的 `index` 独立缓冲：文本增量只替换
`text_delta.text`；工具参数增量累积 `input_json_delta.partial_json`，参数完整后合成
`content_block_start`（tool_use）、`content_block_delta`（完整可执行 JSON）、`content_block_stop`
三帧。并行工具调用 MUST NOT 串参数。错误帧 SHALL 使用 Anthropic 的
`{"type":"error","error":{...}}` 形状。

#### Scenario: 文本跨帧回填

- **WHEN** 一个占位符被拆到多个 `text_delta` 帧
- **THEN** 拼接后的客户端文本恢复为原值，且每个帧仍是合法 SSE

#### Scenario: 并行工具调用不串参数

- **WHEN** 同一响应内两个 `tool_use` 块的 `input_json_delta` 交错到达
- **THEN** 每个 `index` 各自累积，合成帧的参数互不污染

#### Scenario: 参数完整后下发可执行帧

- **WHEN** 某个 `tool_use` 的参数累积完成
- **THEN** 客户端收到 start / delta / stop 三帧，能拼出可执行 JSON，不必等待流结束
