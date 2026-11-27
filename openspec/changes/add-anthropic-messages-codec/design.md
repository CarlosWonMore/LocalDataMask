# 设计：协议分派层与 Anthropic Messages codec

## 1. 现状耦合点（实测）

| 位置 | 调用 | 协议假设 |
| --- | --- | --- |
| `pipeline.rs:196` | `openai::ensure_request_shape` | `messages[]` + `model` |
| `pipeline.rs:199` | `openai::tool_definition_strings` | `tools[].function.parameters` |
| `pipeline.rs:214` | `openai::request_blocks` | `messages[].content` / `tool_calls[].function.arguments` |
| `tools.rs:230` | `openai::response_text_blocks` | `choices[].message.content` |
| `tools.rs:248` | `openai::tool_calls_nodes` | `choices[].message.tool_calls[]` |
| `tools.rs:300` | `openai::tool_calls_nodes` | 同上（`collect_calls`） |
| `tools.rs:480` | `openai::finish_reasons` | `choices[].finish_reason` |
| `tools.rs:336+` | `SseAssembler` + `delta_tool_call_nodes` + `synth_*` | `choices[].delta` |
| `proxy.rs:242` | 路径判定 | `/v1/chat/completions` |

## 2. 分派层

新增 `crates/codec-openai/src/protocol.rs`（crate 名已是 `ldm-codec`，无需改名）：

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol { OpenAi, Anthropic }

pub enum ArgsCarrier<'a> {
    /// OpenAI：function.arguments 是 JSON 字符串
    JsonString(&'a Node<'a>),
    /// Anthropic：tool_use.input 是 JSON 对象
    Object(&'a Node<'a>),
}

pub struct ToolCallView<'a> {
    pub index: u64,
    pub call_id: Option<&'a Node<'a>>,
    pub name: Option<&'a str>,
    pub args: Option<ArgsCarrier<'a>>,
}
```

分派函数（全部 `match protocol`，`OpenAi` 分支直接转调现有实现，零行为变化）：

```rust
ensure_request_shape(p, root) -> Result<(), MaskError>
request_blocks<'a>(p, root) -> Vec<WireBlock<'a>>
tool_definition_strings<'a>(p, root) -> Vec<&'a str>
response_text_blocks<'a>(p, root) -> Vec<WireBlock<'a>>
tool_calls<'a>(p, root) -> Vec<ToolCallView<'a>>
finish_reasons<'a>(p, root) -> Vec<&'a str>
```

SSE 四件套：

```rust
pub enum SseDelta<'a> {
    Text(&'a Node<'a>),
    ToolArgs(Vec<ToolArgFragment<'a>>),
    Other,
}
pub struct ToolArgFragment<'a> { pub index: u64, pub call_id: Option<&'a str>,
                                 pub name: Option<&'a str>, pub args: Option<&'a Node<'a>> }

sse_delta(p, root) -> SseDelta<'_>
synth_text_delta(p, id: Option<&str>, text: &str) -> Vec<u8>
synth_tool_delta(p, id: Option<&str>, index: u64, call_id: &str, name: &str, args: &[u8]) -> Vec<u8>
sse_error(p, code: &str) -> String
```

`tools.rs` 只保留「何时该合成」的判断，字节拼装全部下沉到分派层。

## 3. 对象参数载体

OpenAI 的参数是字符串，整段替换可行；Anthropic 的 `input` 是对象，**不能整段重序列化**
（键序与空白会变，违背字节保真）。

- **脱敏**：`request_blocks(Anthropic, ...)` 把 `input` 的每个字符串叶子各产出一个
  `WireBlock { kind: ToolCallArgs }`，`location` 形如
  `messages[0].content[1].input.receiver_phone`。现有补丁机制直接复用。
- **回填**：`restore_walk` 接收 `serde_json::Value`。先由 `input` 节点构造 Value，
  走同一套策略得到新 Value；再用并行递归把「值有变化的叶子」映射回 `Node` 的 raw span，
  逐叶子打补丁。未变化的字节一律不动。
- 数值叶子保持数值字面量（与现有 `json_number_literal` 行为一致）。

新增函数（`tools.rs` 内部）：

```rust
fn restore_object_leaves(node: &Node<'_>, value: &Value, patches: &mut Vec<RawPatch>)
```

## 4. Anthropic 结构映射

请求：

| Anthropic | 块类型 |
| --- | --- |
| `system`（string） | Text |
| `system[]` 的 `{type:"text"}` | Text |
| `messages[].content`（string） | Text（role=tool 不存在于 Anthropic） |
| `content[]` 的 `{type:"text"}` | Text |
| `content[]` 的 `{type:"tool_use"}` | ToolCallArgs（`input` 逐叶子） |
| `content[]` 的 `{type:"tool_result", content}` | ToolResult（string 或 text 数组） |
| `content[]` 的 `{type:"image"}` | Multimodal（仅登记） |
| `tools[].input_schema` | 凭据闸门扫描字符串叶子 |

响应：

| Anthropic | 块类型 |
| --- | --- |
| `content[].text` | Text |
| `content[].input`（tool_use） | ToolCallArgs（回填） |
| `stop_reason == "tool_use"` | 有工具调用 |
| `error.type/message` | 错误帧 |

## 5. SSE

Anthropic 流事件序列（工具调用）：

```text
content_block_start  {"index":1,"content_block":{"type":"tool_use","id":"toolu_x","name":"crm.push","input":{}}}
content_block_delta  {"index":1,"delta":{"type":"input_json_delta","partial_json":"{\"receiver_"}}
content_block_delta  {"index":1,"delta":{"type":"input_json_delta","partial_json":"phone\":\"[[MASK:PHONE:...]]\"}"}}
content_block_stop   {"index":1}
message_delta        {"delta":{"stop_reason":"tool_use"}}
message_stop
```

代理侧的缓冲单位从 OpenAI 的 `choices[].delta.tool_calls[].index` 改为
`content_block` 的 `index`；参数完整后合成三帧（start / 单条 delta 携带完整可执行 JSON / stop）。
文本增量走 `text_delta`，只替换 `text` 字段。

错误帧：`{"type":"error","error":{"type":"api_error","message":"<code>"}}`。

## 6. 分派位置

- **协议挂在 `RequestCtx` 上**，不进 `Engine` 配置：serve 同一进程同时服务两条路径，协议是请求属性。
  `RequestCtx` 增加 `pub protocol: Protocol`，`open_request` 默认 `OpenAi`；
  serve 在 `/v1/messages` 分支把它改成 `Anthropic`。
  这样 `chat` / `mask_request` 的签名都不变，避免改动 97 个调用点。
- `process_response_json_with` 增加 `protocol` 入参（仅 1 处内部调用）；
  公开的 `process_response_json` 保持原签名、固定 `OpenAi`，既有测试无需改动。
- `Snapshot` 不携带协议：它只承载 token 映射，协议由调用方显式传入。
- `proxy.rs` 路由：`/v1/chat/completions` → `OpenAi`，`/v1/messages` → `Anthropic`，
  其他 → 404（保持现状）。
- 鉴权头：Anthropic 用 `x-api-key`；`HeaderAuth` 需要按协议选择头名，
  `anthropic-version` 原样透传。

## 7. 测试矩阵

| 编号 | 层 | 断言 |
| --- | --- | --- |
| P1 | 分派 | 同一 OpenAI 夹具经分派层与直调 `openai::*` 输出逐字节相同 |
| P2 | 分派 | `Protocol::Anthropic` 对 OpenAI 形状请求返回 `MalformedRequest` |
| A1 | 请求 | `system` 字符串与 text 数组都被脱敏，上游零明文 |
| A2 | 请求 | `tool_use.input` 的字符串叶子被脱敏，嵌套对象/数组同样命中 |
| A3 | 请求 | `tool_result` 字符串与 text 数组都被脱敏 |
| A4 | 请求 | `tools[].input_schema` 含凭据 → 阻断（`ConfigSafetyError`） |
| A5 | 响应 | `content[].text` 回填；`tool_use.input` 按字段策略恢复 |
| A6 | 响应 | 鉴权槽只给 `cred/...`；受众/目标不符保留占位符 |
| A7 | 协议 | `max_tokens` 缺失 → 400，不兜底 |
| S1 | SSE | `text_delta` 跨 chunk 拼接后正确回填 |
| S2 | SSE | `input_json_delta` 按 index 独立缓冲，两个并行 tool_use 不串参数 |
| S3 | SSE | 参数完整后合成 start/delta/stop 三帧，客户端可拼出可执行 JSON |
| S4 | SSE | 错误帧是 Anthropic 形状 |

## 8. 风险与缓解

- **对象叶子补丁**：若 `json_span` 无法定位叶子 span，退化为「整对象重序列化」，
  但必须在测试里显式接受键序变化。首选叶子补丁。
- **SSE 三帧顺序**：用逐帧字节夹具锁定，不用「解析后断言」代替。
- **回归**：阶段 1 完成即全量复跑；阶段 2/3 各自再跑，任何阶段红都不进入下一阶段。
