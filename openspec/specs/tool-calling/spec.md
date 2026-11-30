# tool-calling Specification

## Purpose

定义模型工具调用从占位符参数到本地安全执行、再将结果脱敏送回模型的完整闭环，确保流式分片、并行调用和 JSON 类型变化不会造成误执行或秘密泄露。

## Requirements

### Requirement: 工具控制字段保持原义
系统 SHALL 保持工具名称、工具调用 ID、JSON-RPC `id` / `method`、MCP `params.name`、参数键及关联关系不变；脱敏与回填 SHALL 仅作用于明确允许的数据内容。

#### Scenario: OpenAI 工具调用
- **WHEN** 系统处理 `tool_calls[].function.arguments`
- **THEN** 系统保留对应 `id`、工具名称和参数结构，仅处理允许的数据字段

#### Scenario: MCP 工具调用
- **WHEN** 系统处理 `tools/call`
- **THEN** 系统保留 JSON-RPC 控制字段和 `params.name`，仅按策略处理 `params.arguments` 的数据字段

### Requirement: 工具定义默认不进入普通脱敏
系统 SHALL 默认保持工具 Schema、名称、枚举和示例不变；若工具定义包含真实秘密，系统 SHALL 将其视为配置安全错误并要求移除或改为引用，不得通过可逆占位符掩盖错误配置。

#### Scenario: 普通工具定义随请求发送
- **WHEN** 工具定义只包含公开描述、Schema 和合成示例
- **THEN** 系统逐字节保留工具定义，不重新排序或改写字段

#### Scenario: 工具定义包含真实 API Key
- **WHEN** 系统在工具描述、默认值或示例中检测到高置信度真实凭据
- **THEN** 系统拒绝该配置并给出不含原值的错误，不把它作为正常缓存前缀继续发送

### Requirement: 流式参数按调用独立累积
系统 SHALL 按工具调用索引或调用 ID 独立累积参数片段，支持占位符、转义序列和 JSON 令牌跨任意 SSE 边界；在参数完整、可解析且通过执行策略前 MUST NOT 执行工具。

#### Scenario: 占位符被拆到多个 chunk
- **WHEN** 工具参数中的占位符被拆分为三个连续 SSE 片段
- **THEN** 系统完整识别后再恢复目标值，不向执行器输出残缺参数

#### Scenario: 并行工具调用交错到达
- **WHEN** 两个工具调用的参数片段按不同索引交错到达
- **THEN** 系统分别形成两份完整参数，不得串用值、调用 ID 或 vault 状态

#### Scenario: JSON 在字符串或转义中间切断
- **WHEN** 分片边界位于引号、反斜杠转义或 Unicode 序列内部
- **THEN** 系统不得提前解析失败片段为有效参数，也不得把非法 JSON 交给执行器

### Requirement: 执行前恢复并校验参数
系统 SHALL 在本地执行前仅恢复目标工具和目标字段允许的普通敏感值，按凭据规格处理 `credential_ref`，随后重新解析并按工具 JSON Schema 校验完整参数。

#### Scenario: 手机号字段需要真实值
- **WHEN** 受信任工具的手机号字段包含当前作用域可解析的占位符
- **THEN** 系统恢复正确手机号、通过 Schema 校验后才执行，模型上游仅见过占位符

#### Scenario: 数值类型字段包含占位符
- **WHEN** Schema 要求数值而模型以字符串占位符表示原数值
- **THEN** 系统按受控类型规则恢复原类型并重新校验，不得简单字符串替换后执行

#### Scenario: 非白名单自由文本包含秘密占位符
- **WHEN** 工具的非授权字段包含密钥占位符或凭据展开请求
- **THEN** 系统拒绝恢复与执行，不得将秘密传给工具

### Requirement: 下行结构化内容安全透传
系统 SHALL 对思考签名、签名 delta、工具调用 ID 和不支持解析的 opaque 内容保持原样；对工具 JSON 参数 SHALL 保证恢复后的结果仍为合法 JSON，不得使用未转义的原始秘密直接替换片段。

#### Scenario: 原值包含引号或换行
- **WHEN** 待恢复的字符串包含双引号、反斜杠、换行或控制字符
- **THEN** 系统通过结构化构造或正确 JSON 转义生成合法参数，并再次完成解析校验

#### Scenario: 签名与思考块经过代理
- **WHEN** 下行流包含签名或其他 opaque 内容
- **THEN** 系统逐字节透传该内容，不尝试普通文本回填

### Requirement: 工具结果再次进入模型前脱敏
系统 SHALL 在工具结果进入模型上下文前按当前策略脱敏，保持工具调用 ID 和结果关联不变，并确保相同敏感值在兼容作用域中使用相同 token。

#### Scenario: 工具返回客户资料
- **WHEN** 工具成功返回包含客户姓名和手机号的结构化结果
- **THEN** 系统在发往模型的内容中替换允许检测的敏感值，同时保留结果结构和调用关联

#### Scenario: 下一轮模型引用工具结果中的占位符
- **WHEN** 模型基于已脱敏工具结果生成普通答复或另一工具调用
- **THEN** 系统按输出目标分别执行允许的回填，不因跨越一轮而产生不同 token

### Requirement: 工具执行原子失败语义
系统 SHALL 在参数不完整、占位符未知、凭据不允许、JSON 无效或 Schema 校验失败时拒绝整个工具调用，不得执行部分参数、使用默认值替代秘密或把失败调用伪装为成功。

#### Scenario: 并行调用中一项校验失败
- **WHEN** 多个并行工具调用中至少一项未通过安全或 Schema 校验
- **THEN** 系统拒绝该项执行并返回可关联的清理后错误；其他项是否执行 SHALL 由客户端明确的事务策略决定，不得隐式宣称整体成功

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

### Requirement: 工具定义中的键名秘密属于配置错误

系统 SHALL 在转发前扫描工具定义中的字符串内容；检出键名规则命中的明文秘密时，
MUST 拒绝该请求并给出不含原值的错误，MUST NOT 用可逆占位符替换后继续发送。

#### Scenario: 工具默认值含明文密码

- **WHEN** 工具定义的某字段默认值或示例中出现 `"password": "hunter2"` 或 `password=hunter2`
- **THEN** 系统拒绝该配置，审计记录阻断事件，错误信息不含 `hunter2`

#### Scenario: 工具 Schema 只声明字段名

- **WHEN** 工具定义仅包含 `properties.password.type = "string"` 这类结构声明，不含具体值
- **THEN** 系统逐字节保留工具定义并正常转发

#### Scenario: 工具定义含高置信度凭据

- **WHEN** 工具描述中出现 `sk-`、`ghp_`、`AKIA` 等已支持的高置信度凭据形态
- **THEN** 系统仍按既有规则拒绝该配置，行为较本变更前不变
