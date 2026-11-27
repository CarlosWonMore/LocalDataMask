# 任务

> 一个 change，三次派发。阶段 1 全绿才进阶段 2，阶段 2 全绿才进阶段 3。
> 每个阶段都先写失败测试（RED），再实现（GREEN），禁止先改实现再补测试。

## 阶段 1：协议分派层（行为零变化）

### 1.1 RED

- [x] 1.1.1 新增 `crates/codec-openai/src/protocol.rs` 的空分派骨架（函数签名齐全、
      一律 `unimplemented!()`），编译通过。
- [x] 1.1.2 在 `crates/proxy/src/pipeline.rs` 或 `codec` crate 增加 P1：
      `request_blocks(Protocol::OpenAi, root)` 与 `openai::request_blocks(root)` 对同一夹具
      输出逐项相等（kind/role/location/decoded）。当前 `unimplemented!` → panic，必须 RED。
- [x] 1.1.3 增加 P2：`ensure_request_shape(Protocol::Anthropic, openai_root)` 返回
      `MalformedRequest`。当前 panic → RED。
- [x] 1.1.4 记录 RED 输出与退出码。

### 1.2 GREEN

- [x] 1.2.1 `protocol.rs` 实现 `Protocol`、`ArgsCarrier`、`ToolCallView` 与全部分派函数；
      `OpenAi` 分支直接转调 `crate::openai::*`，不得复制逻辑。
- [x] 1.2.2 `tools.rs` 的 SSE 与 `collect_calls` 改走分派层；本阶段不实现
      `restore_object_leaves`（留给阶段 2，避免无用代码）。
- [x] 1.2.3 `pipeline.rs` 的 3 处 `openai::` 改走分派层；`RequestCtx` 增加
      `pub protocol: Protocol`（`open_request` 默认 `OpenAi`），`mask_request` 从 `ctx` 读取，
      **不改签名**。
- [x] 1.2.4 `tools.rs` 的 4 处 `openai::` 改走分派层；`process_response_json_with` 增加
      `protocol` 入参，公开的 `process_response_json` 固定传 `OpenAi`（既有测试零改动）；
      `collect_calls` 改用 `ToolCallView`。
- [x] 1.2.5 `chat` 内部调用 `process_response_json_with` 时传 `ctx.protocol`；
      serve 在阶段 2 接路由，本阶段所有请求仍是 `OpenAi`。
- [x] 1.2.6 SSE 四件套下沉：`tools.rs` 只调用 `sse_delta` / `synth_*` / `sse_error`，
      不再直接拼 OpenAI 帧字节。合成帧的字节必须与现状逐字节一致（既有 SSE 测试即判据）。
- [x] 1.2.7 P1/P2 变绿。

### 1.3 门禁

- [x] 1.3.1 `cargo fmt --all -- --check` 退出码 0。
- [x] 1.3.2 `cargo clippy --workspace --all-targets -- -D warnings` 退出码 0。
- [x] 1.3.3 `cargo test --workspace` 全绿（基线 167），且**不改动任何既有断言**。
- [x] 1.3.4 OpenAI 夹具回归：同一请求经 serve 前后 `client_bytes` 逐字节相同（阶段 2 前先记基线）。

## 阶段 2：Anthropic Messages 非流式

### 2.1 RED

- [x] 2.1.1 `fixtures/requests/anthropic_tool.json`：含 `system`（手机号）、
      `tool_use.input`（嵌套对象含手机号）、`tool_result`、`tools[].input_schema`。
- [x] 2.1.2 `fixtures/responses/anthropic_tool.json`：`content[]` 含 `text` 与
      `tool_use.input`（占位符），`stop_reason=tool_use`。
- [x] 2.1.3 A1–A7、P2 测试先写，当前 `unimplemented!()` 或结构不识别 → RED。

### 2.2 GREEN

- [x] 2.2.1 `anthropic::ensure_request_shape`：`messages` 数组 + `max_tokens` 必填；
      缺失返回 `MalformedRequest`（由 serve 映射 400）。
- [x] 2.2.2 `anthropic::request_blocks`：按 design §4 映射，`input` 逐字符串叶子。
- [x] 2.2.3 `anthropic::tool_definition_strings`：返回 `input_schema` 内的字符串叶子。
- [x] 2.2.4 `anthropic::response_text_blocks`：`content[].text`。
- [x] 2.2.5 `anthropic::tool_calls`：`content[]` 中 `type=tool_use`，args 为 `ArgsCarrier::Object`。
- [x] 2.2.6 `anthropic::finish_reasons`：返回 `stop_reason`。
- [x] 2.2.7 响应回填走 `restore_object_leaves`；鉴权槽/受众判定复用
      `authorize_auth_slot`，不得另写一套。
- [x] 2.2.8 serve 路由：`/v1/messages` → `Protocol::Anthropic`；鉴权头按协议选择
      `x-api-key` / `authorization`，`anthropic-version` 原样透传。

### 2.3 门禁

- [x] 2.3.1 四道门禁同上，全绿。
- [x] 2.3.2 真实进程：外部 HTTP 客户端对 `/v1/messages` 两轮工具闭环，
      上游零明文、客户端参数可执行、鉴权槽只给标签。

## 阶段 3：Anthropic SSE

### 3.1 RED

- [x] 3.1.1 `fixtures/sse/anthropic_text.sse`：文本占位符跨两个 `text_delta`。
- [x] 3.1.2 `fixtures/sse/anthropic_tools.sse`：两个 `tool_use` 的 `input_json_delta` 交错，
      其中一个参数完整、另一个仍需继续。
- [x] 3.1.3 S1–S4 先写，当前按 OpenAI 帧解析 → RED。

### 3.2 GREEN

- [x] 3.2.1 `anthropic::sse_delta`：识别 `text_delta` 与 `input_json_delta`，按 `index` 返回片段。
- [x] 3.2.2 `tools.rs` 的 SSE 状态机按协议分支：Anthropic 用 `index` 作缓冲键，
      参数完整后调用 `synth_tool_delta` 产出三帧。
- [x] 3.2.3 `anthropic::synth_text_delta` / `synth_tool_delta` / `sse_error` 按 design §5 实现。
- [x] 3.2.4 `ping` / `message_start` / `message_delta` / `message_stop` 原样透传；
      未触碰帧逐字节不变。
- [x] 3.2.5 S1–S4 变绿。

### 3.3 门禁

- [x] 3.3.1 四道门禁全绿。
- [x] 3.3.2 真实进程：`stream:true` 两轮闭环，逐帧可解析，客户端拼出的参数可执行。

## 4. 变异负对照（每项改完立即还原 + md5 校验）

- [x] 4.1 把 `Protocol::Anthropic` 分派改成 `Protocol::OpenAi` → P2/A1 必红。
- [x] 4.2 摘掉 `input` 对象叶子脱敏（只处理顶层键）→ A2 必红。
- [x] 4.3 摘掉 SSE 按 `index` 缓冲（全局单缓冲）→ S2 必红。
- [x] 4.4 摘掉 `authorize_auth_slot` 在 Anthropic 回填中的调用 → A6 必红。
- [x] 4.5 摘掉 `max_tokens` 必填校验 → A7 必红。

## 5. 文档与追踪

- [x] 5.1 `docs/usage.md`：新增 `/v1/messages` 接入段（`x-api-key`、`anthropic-version`、
      `max_tokens` 必填、工具策略与凭据标签同 OpenAI）。
- [x] 5.2 `docs/implementation-report.md`：记录协议分派设计与 Anthropic 差异。
- [x] 5.3 归档后重跑 `tools/extract_scenarios.py` + `tools/gen_traceability.py`，
      按 `(capability, scenario)` 补 `protocol-codec` 的映射。

## 6. 交付

- [x] 6.1 阶段 1 / 2 / 3 各自独立 commit，message 写明阶段与门禁计数。
- [x] 6.2 三阶段全部通过后由项目方独立核验并归档，实施侧不得自行 archive。

## 7. 阶段 1/2 实施记录（2026-11-27）

### 7.1 阶段 1（协议分派）

```text
RED:   cargo test -p ldm-codec protocol  -> 2 failed (unimplemented), EXIT=101
GREEN: fmt 0; clippy 0; workspace 169 passed; strict valid
偏差:  SSE 文本分支保留按 choices 回填（避免改变多 choice 字节行为）；
       缺 index 的片段兜底先按「本 chunk 序号」，已在阶段 2 修正为「已累积调用数」。
```

### 7.2 阶段 2（Anthropic 非流式）

```text
RED:   cargo test -p ldm-itest anthropic::  -> 9 failed, EXIT=101
GREEN: fmt 0; clippy 0; workspace 179 passed; strict valid
```

真实进程（项目方执行，外部 HTTP 客户端）：

```text
round1 status 200 / round2 status 200
client args: {"receiver_phone": "13800000001", "headers": {"authorization": "cred/local/crm"}}
upstream system: "客服助手，联系 [[MASK:PHONE:XQGQOWJR]]。"
checks: 路径 /v1/messages、x-api-key、无 authorization、两轮零明文、流式 400 —— 全部 true
```

### 7.3 已知限制

- ~~Anthropic `stream:true` 暂返回 400 `streaming_not_supported`。~~（阶段 3 已撤除）
- 代理执行分支（`extract_schemas` 与 tool 结果回填）仍只认 OpenAI 形状；serve 默认客户端执行。
- 新增夹具尚未登记 `fixtures/manifest.json`。

### 7.4 阶段 3（Anthropic SSE）实施记录（2026-11-27）

```text
RED:   cargo test -p ldm-itest anthropic::  -> 4 failed (S1–S4), EXIT=101
       S5/S6 在旧实现下已绿（无合成帧时顺序与字节本就不变），保留为回归护栏。
GREEN: fmt 0; clippy 0; workspace 185 passed; strict valid
```

改动要点：

- 工具块 start / `input_json_delta` / stop 全部扣住；`message_delta` / `message_stop`
  在存在缓冲调用时暂存，`finish()` 按 `残留文本 -> 合成块(index 升序) -> 暂存尾帧` 输出。
- 恢复失败时清空暂存尾帧与完成事件，错误帧之后不再出现任何正常帧。
- A8 用例由「stream:true 返回 400」改为「stream:true 正常进入流式路径」（本轮唯一允许的既有测试改动）。


## 8. 阶段 3 实施记录（2026-11-27）

### 8.1 RED / GREEN

```text
RED:   cargo test -p ldm-itest anthropic::  -> 4 failed / 12 passed, EXIT=101
       s1 跨帧占位符未回填；s2 合成 delta 数 5 != 2；s3 partial_json 非法；
       s4 恢复失败无 Anthropic 错误帧
GREEN: fmt 0; clippy 0; workspace 185 passed; strict valid
```

### 8.2 真实进程（项目方执行，外部 HTTP 客户端，两轮流式）

```text
client text: 已准备 13800000001
types: message_start, content_block_start, 3×content_block_delta, content_block_stop,
       content_block_start, content_block_delta, content_block_stop, message_delta, message_stop
args: {"headers":{"authorization":"cred/local/crm"},"receiver_phone":"13800000001"}
checks: 文本跨帧回填 / 唯一 tool start / 尾帧顺序 / 两轮 / 上游零明文 —— 全部 true
```

### 8.3 变异负对照（项目方执行，逐项还原 + md5 校验）

| 摘除 | 变红 |
| --- | --- |
| Anthropic 分派改为 OpenAI | `anthropic::a1_...` @ `anthropic.rs:59` |
| `input` 只处理顶层（嵌套不递归） | `anthropic::a2_...` @ `anthropic.rs:86` |
| Anthropic 参数全局单缓冲（忽略 index） | `anthropic::s2_...` @ `anthropic.rs:489` |
| 受众比较 | `anthropic::a6_...` @ `anthropic.rs:263` |
| `max_tokens` 必填 | `anthropic::a7_...` @ `anthropic.rs:292` |

首轮把「全局单缓冲」误打在 OpenAI 分支（`on_openai_event`）上，S2 未红；
改打 `on_anthropic_event` 后精确变红。记录此点，避免把「测试无效」误判成「保护无效」。

### 8.4 文档与夹具

- `docs/usage.md` 增加 §2.3 Anthropic 接入与协议边界行；
- `docs/implementation-report.md` 增加 §4.4；
- `fixtures/manifest.json` 只登记 `fixtures/requests/anthropic_tool.json` 并补
  `13800000001` 的账本归属；响应/SSE 夹具不含真实 PII，且清单校验要求每个登记文件是
  `messages`/`jsonrpc` 结构，故不登记。首次登记时误把四份都写入，导致
  `manifest_files_all_parseable` 与 `provenance_ledger_matches_detector` 变红，已回退为最小改动。
