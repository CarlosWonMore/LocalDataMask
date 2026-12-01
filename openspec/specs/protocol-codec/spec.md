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
`tool_use.input` 的每个**成员**（含成员键上下文）、`tool_result.content`（字符串、text 块数组或对象成员）。
`image` 块 SHALL 仅登记不检测。`tools[].input_schema` SHALL 接受与 OpenAI 工具定义相同的
凭据闸门扫描。

#### Scenario: 系统提示中的手机号被脱敏

- **WHEN** `system` 包含手机号，模型上游收到请求
- **THEN** 上游只看到 `[[MASK:PHONE:...]]`，原始手机号零出现

#### Scenario: 工具参数对象中的敏感值被脱敏

- **WHEN** 历史 `tool_use.input` 的嵌套对象或数组中含有敏感值
- **THEN** 该字符串叶子被替换为占位符，对象的其余字节与键序不变

#### Scenario: 对象成员的键名上下文参与判定

- **WHEN** `tool_use.input` 含 `{"password":"hunter2"}`，键与值是分离的 JSON 节点
- **THEN** 系统按成员键命中断言，遮蔽值 `hunter2`；上游 body 零出现原值，
  键 `password` 与对象其余字节逐字节不变

#### Scenario: 对象成员键未命名单

- **WHEN** `tool_use.input` 含 `{"note":"hunter2"}`，`note` 不在键名清单内且值无敏感形态
- **THEN** 系统不产出实体，该成员逐字节原样转发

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

### Requirement: 对象成员块的边界与键不作为数据

对 Anthropic `tool_use.input` 与 `tool_result.content` 的对象成员，系统 SHALL 以「键 + 值」为一组
上下文传给检测逻辑：键 MUST NOT 进入检测文本、MUST NOT 进入占位符 token 的派生输入、
MUST NOT 出现在审计事件中；值 SHALL 按其自身形态与键名上下文共同判定。
对象成员在审计中的定位别名 SHALL 以**下标**表达，不得包含成员键——
键本身可能是敏感值（例如键是手机号），而审计契约要求定位别名只含结构信息、不含内容。

#### Scenario: 键本身形似敏感值不被遮蔽

- **WHEN** `tool_use.input` 含 `{"13800000001":"note"}`（键是手机号形态，值不是敏感值）
- **THEN** 系统不改写该成员，键与值均原样转发

#### Scenario: 敏感形态的成员键不进审计

- **WHEN** 同一请求内既有键为手机号的成员，又有键名命中的成员
- **THEN** 审计事件中零出现该手机号与任何成员键，定位别名只含 `input[0]` 这类下标

#### Scenario: 键名命中但值为空

- **WHEN** `tool_use.input` 含 `{"password":""}` 或 `{"password":null}`
- **THEN** 系统不产出实体、不改写该成员
