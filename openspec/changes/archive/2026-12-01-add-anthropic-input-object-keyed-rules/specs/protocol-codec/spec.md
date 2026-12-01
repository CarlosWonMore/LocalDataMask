# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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
