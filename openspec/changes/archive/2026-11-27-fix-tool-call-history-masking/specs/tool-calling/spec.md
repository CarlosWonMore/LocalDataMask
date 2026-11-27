# Spec Delta

## Purpose

把「请求中历史助手工具调用的参数必须与普通消息同规则脱敏」明确成契约。现有规格只覆盖了
「处理 `tool_calls[].function.arguments` 时保留控制字段、只改允许的数据字段」，但没有明确
请求侧历史回传这条路径，也没有要求「消息是否携带 `content` 不得影响工具参数的处理」。
实现因此在缺 `content` 字段时整条跳过，导致真值外发。

## ADDED Requirements

### Requirement: 历史工具调用参数纳入请求脱敏

系统 SHALL 把请求 `messages[]` 中历史助手工具调用的参数纳入脱敏范围，与普通消息文本同规则处理：
OpenAI 路径为 `tool_calls[].function.arguments`（JSON 字符串内的数据字段），
Anthropic 路径为 `content[].input`（对象叶子）。

消息是否携带 `content` 字段 MUST NOT 影响上述处理。工具名称、调用 ID、参数键名和结构 SHALL 保持不变。

#### Scenario: 助手消息只带工具调用

- **WHEN** 历史 assistant 消息只有 `tool_calls` 而没有 `content` 字段，且参数中含未脱敏的手机号
- **THEN** 系统对该参数执行脱敏，上游请求体中不出现手机号原文

#### Scenario: 工具执行后的历史被再次上送

- **WHEN** 客户端执行工具后把含真值的调用历史回传到下一轮请求
- **THEN** 系统重新脱敏为占位符，且与同值在普通消息中产生的占位符一致

#### Scenario: 带 content 的助手消息行为不变

- **WHEN** assistant 消息同时带 `content` 和 `tool_calls`
- **THEN** 两处均按同一规则脱敏，输出与修复前逐字节一致
