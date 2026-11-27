## 1. 改动点

两处同构修改，把「消息必须有 content 才能继续」改成「content 与工具调用各自独立处理」。

`crates/codec-openai/src/openai.rs`：

```rust
// 改前
let Some(content) = msg.get("content") else {
    continue;
};
match content.kind { /* ... */ }
if let Some(tcs) = msg.get("tool_calls") { /* ... */ }

// 改后
if let Some(content) = msg.get("content") {
    match content.kind { /* ... */ }
}
if let Some(tcs) = msg.get("tool_calls") { /* ... */ }
```

`crates/codec-openai/src/anthropic.rs` 同样处理：`tool_use` 在 `content[]` 数组里，
理论上不会缺 `content`，但把提前 `continue` 去掉可避免将来出现同构缺陷，
且不改变现有分支行为。

## 2. 为什么不选其他改法

**方案 B：把 `msg.get("content")` 换成 `msg.get("content").unwrap_or_null()`。**
能给后续代码一个空节点，但 `match content.kind` 会把 null 当未处理分支，
需要额外的 `_ => {}` 语义解释，读代码的人容易以为 null 是特例。改 `if let` 更直白。

**方案 C：在网关层对整个 body 做一次"兜底扫描"。**
即在脱敏后对整串 body 再搜一遍 PII。这会破坏逐字节稳定性（未变更部分被重写）、
让 `location` 审计失去意义，而且和现有的 span 补丁机制冲突。否决。

## 3. 幂等性为什么能保证

脱敏内核的保护区规则（`masking-core` 的「脱敏幂等与占位符保护」）要求合法占位符内部不再检测。
对本来就带 `content` 的请求，新增的 `ToolCallArgs` 块里可能已经含占位符（上一轮下发的），
再次脱敏时命中保护区，输出逐字节不变。

这条不是假设，验收判据 1 会用「同一原始值在带 content 与不带 content 两种形态下
产生相同占位符」来验证。

## 4. 测试设计

**引擎级**（`crates/itest/src/`，放在最贴近的位置）：

- `assistant_tool_args_without_content_field_is_masked`
  构造 `messages: [user, {role:assistant, tool_calls:[...]}, {role:tool, ...}]`，
  断言 `arguments` 中的手机号变成占位符、且 vault 有对应映射。
- `assistant_tool_args_masking_is_idempotent`
  同一原始值分别放在「有 content」与「无 content」两条消息里，断言占位符后缀相同。

**端到端**（`tools/agent-interop/tool_loop_test.py` 已有）：
正向用例的 `plain` 必须为空数组。这条之前是红的，修复后转绿。

## 5. 变异负对照

| 摘除 | 期望变红 |
| --- | --- |
| 把 `if let` 改回 `let ... else { continue }` | `assistant_tool_args_without_content_field_is_masked` |
| `ToolCallArgs` 的 `number_literal` 改 `true` | 数字叶子用例（若有）；否则仅记录不适用 |
| 跳过幂等断言 | `assistant_tool_args_masking_is_idempotent` |

## 6. 边界

`tool` 角色消息的 `content` 走 `BlockKind::ToolResult`，本次不动。
如果将来发现工具**结果**里也会回传真值导致泄露，那是另一个问题（需要判断该不该脱敏工具输出），
不在本次范围。
