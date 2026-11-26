# Proposal

## Why

LocalDataMask 已完成方案调研与两轮设计审查，但尚无可供实现与验收共同遵循的正式行为契约。首发必须先证明“模型看不到原始敏感值，本地工具仍能安全、正确地执行”，并防止弱会话识别、凭据误回填和流式工具参数处理造成泄密或业务误操作。

## What Changes

- 建立脱敏、值派生占位符、vault 隔离及普通文本回填的核心行为契约。
- 建立可信会话标头与无标头请求级隔离规则；禁止根据内容或连接猜测并共享会话。
- 建立 content-block 级内容哈希与 `masked_bytes` 复用契约，禁止把旧偏移直接套到变化后的明文。
- 建立凭据引用、传输鉴权旁路及按执行目标恢复敏感值的安全边界。
- 建立 OpenAI 兼容 function calling、SSE 分片、并行工具调用、JSON 校验和工具结果再次脱敏契约。
- 建立公开合成 CI 数据与私有真实金标准的评测数据准入规则；暂缓引入 FedPII。
- 首发实现范围限定为 Rust 核心、OpenAI 兼容代理、L0 规则、内存存储及 mock 上游/工具验收；不包含 NER、Anthropic codec、独立 MCP 中间件、Redis 和持久化 vault。

## Capabilities

### New Capabilities

- `masking-core`: 定义确定性脱敏、占位符、vault 映射、幂等和普通文本回填行为。
- `session-isolation`: 定义会话识别、请求级隔离、VaultScope 及跨接入形态的作用域规则。
- `cache-reuse`: 定义 content-block 内容身份、已脱敏结果复用及检测器升级时的处理行为。
- `credential-execution`: 定义传输凭据、`credential_ref`、执行前注入和按目标恢复敏感值的安全边界。
- `tool-calling`: 定义 function calling / MCP 工具参数、流式分片、并行调用、Schema 校验和工具结果闭环。
- `evaluation-data`: 定义合成公开数据、私有真实金标准和第三方数据集的准入与存放规则。

### Modified Capabilities

无。本仓库尚无已归档的主规格。

## Impact

- 新增核心 Rust crate、OpenAI 兼容 codec、HTTP 代理、L0 检测器、内存 vault/session store 与测试夹具。
- 影响上行请求体、下行普通文本和工具调用参数、SSE 流、mock MCP 执行边界及审计事件。
- 真实 LLM 鉴权头与 MCP 启动凭据属于受保护传输配置，不进入文本检测链路。
- 本 change 只建立契约和实施任务；实现由 DSH 按任务执行，最终由项目方独立验收。
- 回退方式：未归档前可整体移出本 change；实施后通过关闭代理或禁用新接入路径回退，不得通过透传明文绕过安全失败策略。
