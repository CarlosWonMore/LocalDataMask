# 修复：历史工具调用参数未脱敏

## 为什么现在做

真实 CodeBuddy CLI 接入联调（`tools/agent-interop/tool_loop_test.py`）暴露的：
客户端执行模式把工具参数恢复成真值交给客户端，客户端执行后把这段调用历史回传到下一轮请求，
而代理**没有再次脱敏**——真值原样发给了上游。

这直接击穿「模型只看到占位符」的核心主张，定级 P0。

## 根因

`crates/codec-openai/src/openai.rs:41`：

```rust
let Some(content) = msg.get("content") else {
    continue;          // 消息没有 content 字段 → 整条跳过
};
```

处理 `tool_calls[].function.arguments` 的代码在同一个循环里、位于这句之后（第 88-99 行），
逻辑本身是对的，也专门定义了 `BlockKind::ToolCallArgs`。但只要 assistant 消息不带 `content`
字段（OpenAI 协议里工具调用消息的常见形态），这句 `continue` 就让后面整段失效。

实测三种形态（同一段 `arguments`，只改 `content`）：

| assistant 消息 | 上游是否见到明文 |
| --- | --- |
| `{"role":"assistant","tool_calls":[...]}` | **是** `plain=['13800138000']` |
| `{"role":"assistant","content":null,"tool_calls":[...]}` | 否 |
| `{"role":"assistant","content":"我来写入","tool_calls":[...]}` | 否 |

`crates/codec-openai/src/anthropic.rs:82` 有同样的提前 `continue`。Anthropic 协议的 assistant
消息通常必须带 `content` 数组，实际触发概率低，但同属一个缺陷模式，一并修掉。

## 为什么既有 185 项测试没抓到

所有夹具里的 assistant 消息都带 `content` 字段。测试只覆盖了「有 content」这一半，
而真实客户端恰好走的是另一半。

## 范围

**范围内**

- OpenAI 与 Anthropic 两条路径的请求块提取：消息是否携带 `content` 不得影响
  `tool_calls[].function.arguments` / `tool_use.input` 的登记。
- 回归测试：无 `content` 字段的 assistant + 工具调用，断言上游零明文。
- 端到端对照：三种 `content` 形态的脱敏结果一致。

**范围外**

- 不改脱敏规则、不改 vault 语义、不改占位符派生。
- 不改回填逻辑（回填侧本来就是对的）。
- 不处理 `tool` 角色消息结果里的内容——那条路径已走 `BlockKind::ToolResult`。
- 不引入新配置项。

## 验收判据

1. 新增引擎级测试：`{"role":"assistant","tool_calls":[...]}` 形态下，`arguments` 里的手机号
   被替换为占位符，且与带 `content` 时的占位符一致（幂等）。
2. 端到端：`tools/agent-interop/tool_loop_test.py` 的正向用例 `plain` 必须为空。
3. 变异负对照：把 `if let` 改回 `let ... else { continue }`，上述测试必须变红。
4. 全量 `cargo test --workspace` 不回归；fmt / clippy / `openspec validate --strict` 通过。

## 回退

单点改动，回退即恢复原行为。但原行为是泄露，不建议回退。

## 影响面

- 只影响请求脱敏的**覆盖范围**（变大），不改变任何已覆盖路径的行为。
- 脱敏是幂等的（`mask(mask(x)) == mask(x)`），所以对本来就带 `content` 的请求，
  新增的 `ToolCallArgs` 登记不会造成二次脱敏或占位符变化。
  这一点由验收判据 1 的「同一占位符」断言保证。
