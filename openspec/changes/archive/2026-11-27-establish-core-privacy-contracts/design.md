# Design

## Context

仓库目前只有方案、QA 与 ADR，没有实现代码。首个实现需要同时验证请求脱敏、下行回填、工具参数执行和内容复用，但本机主要 Agent 均无可信会话标头。实现必须优先形成可测试的垂直切片，不能先铺开所有协议与检测档位。

## Goals / Non-Goals

**Goals:**

- 建立 Rust workspace 和零厂商结构依赖的核心模型。
- 支持 OpenAI Chat Completions 的非流式与 SSE 工具调用闭环。
- 用内存实现验证请求级隔离、可信标头复合键和 content-block 复用。
- 用 mock LLM、mock 工具和 mock MCP `tools/call` 验证真实执行语义，不依赖外部服务。
- 所有秘密、分片、并发和隔离场景均有负对照。

**Non-Goals:**

- 不支持 OpenAI Responses、Anthropic、NER、Redis、加密落盘或独立 MCP 中间件。
- 不承诺未改造的第三方工具能够理解 `credential_ref`；首发由受控执行器演示解析。
- 不引入 FedPII 或任何真实业务语料到仓库，不执行外部网络基准。
- 不实现多实例、自动档位、动态降级或生产级密钥管理系统。

## Decisions

### 1. Workspace 与依赖方向

采用以下单向依赖：

```text
bin/proxy ─┬─ codec-openai ─┐
bin/cli   ─┤                ├─ core
mock/*    ─┴─ store-memory ─┤
             detector-rules ─┘
```

- `core`：自有请求、块、实体、Patch、作用域、恢复目标和错误类型；不得包含 HTTP、OpenAI/MCP JSON 结构或 SDK。
- `codec-openai`：Chat Completions 请求/响应、SSE 和 JSON 字符串转义。
- `detector-rules`：固定版本 L0 规则与校验和。
- `store-memory`：HMAC token 派生、映射、受信任会话状态和 content-block 复用记录。
- `mock/*`：上游、工具、MCP 与故障注入，只用于测试。

`core` 保持无第三方运行时依赖。HMAC-SHA256 与 Base32 由 `store-memory` 使用成熟密码学依赖实现，避免自写密码学，也避免为核心新增第六个 port。

### 2. 三类作用域数据模型

```text
TokenScope       = tenant + client + token_policy_namespace
StateScope       = TrustedSession(tenant, client, header_type, value)
                   | Request(request_uuid)
VaultVisibility  = TrustedSession(StateScope) | Request(request_uuid)
```

- TokenScope 决定同值是否生成同 token，默认在固定租户/客户端内稳定。
- StateScope 决定能否读取跨请求前缀和 segment 记录。
- VaultVisibility 决定 token 可以解析到哪个原值集合。
- 无标头请求使用随机 request_uuid，仅作隔离，不参与 token 派生，避免每轮 token 改变。
- API Key 指纹在读取客户端凭据后、替换为上游凭据前计算；只保存带域分隔的 HMAC 指纹。

**替代方案**：用单一 SessionId 派生所有状态，已否决；无标头时按请求派生 token 也已否决，因为会破坏 L0 的前缀稳定性。

### 3. 原始字节与 content-block 映射

Codec 解码时为每个 content block 保存：

```text
block_kind / role / raw_json_span / raw_bytes / decoded_text
original_content_identity / optional masked_raw_bytes
normalization_version / detector_revision / policy_revision
spans（审计与调试）
```

- `original_content_identity` 使用隔离域、块类型、角色和原始字节的带钥哈希。
- 复用的是 `masked_raw_bytes`，不是脱离 JSON 语境的偏移列表。
- 无实体命中时直接返回原始接收 buffer。
- 有补丁时只对对应 raw span 做替换；JSON 字符串替换由 codec 转义，其余 key 顺序、空白和未改字节不动。
- 无标头模式不查询跨请求 segment store；可信标头模式才可复用。
- 每次仍发送完整请求，SALVAGE/REBUILD 只用于状态处理、指标和事件分类。

### 4. 脱敏与 vault 操作模型

核心 `mask` 是显式输入输出、可重放的确定性领域操作，但 vault 写入不是纯函数。接口必须返回 `Result`，禁止通过空值静默忽略冲突：

- token 派生取 HMAC-SHA256 的前 5 字节，Base32 编码为 8 字符。
- `token_for` 在同一 TokenScope 中检查已有映射；冲突返回错误，禁止覆盖。
- 同一 VaultVisibility 中 token 到原值必须唯一；允许多个 token 指向同一个原值。
- 请求结束时销毁请求级映射；可信会话映射按显式生命周期管理。
- `rehydrate` 需要额外输入 RestoreTarget，普通文本与工具执行使用不同权限。

### 5. 凭据注册与执行器

首发使用进程内 `CredentialRegistry` 和 mock `ExecutionAdapter`：

- 注册表由本地受保护配置预先写入 `credential_ref → secret + tenant + allowed_tools + allowed_fields + audience`。
- 未注册的高置信度 API Key、私钥或令牌出现在模型绑定文本时，默认以 `unregistered_credential` 阻断，不自动转换成普通占位符，也不自动授予工具权限。
- mock 执行器按工具、字段、租户和目标服务解析引用，真实秘密只在单次调用的局部变量中存在。
- 普通 PII 可以由代理在工具响应中恢复；凭据引用只能由执行器处理。
- 禁止普通 assistant 文本展开凭据，禁止日志记录注册表值。

**替代方案**：在任意工具参数中白名单回填真实密钥，保留为后续单独安全评审，不在本 change 实现。

### 6. Chat Completions 与 SSE 状态机

- 请求侧处理 messages 文本、历史 assistant tool calls 和 tool 角色结果；工具定义默认原样保留。
- 下行普通文本使用有界占位符缓冲。
- 下行工具调用按 `tool_call.index + id` 建独立缓冲；保留请求中的工具 Schema 供执行前校验。
- 工具参数块在完整前不向执行器交付。代理若需向客户端转发，可缓冲同一工具块并在完成后发送合法 JSON delta，不得改变不同调用之间的关联。
- 对普通人名/电话等允许字段，恢复后重新解析并做 JSON Schema 校验；数值类型通过结构化构造恢复，不做盲目字符串替换。
- thinking/signature/opaque 不属于首发 Chat Completions 文本路径；未知 delta 类型默认不修改，无法保证语义时拒绝而非猜测。

### 7. 评测与测试先行

测试数据分两层：

- 仓库内：合成 JSON fixtures、生成种子、人工复核记录和负对照。
- 私有金标准：本 change 只定义目录外存储接口和报告格式，不创建真实样本。

DSH 按 fixtures 先写失败测试，再实现功能。每个关键场景至少有一个“去掉保护后必须变红”的变异测试，例如：

- 禁用作用域隔离 → 同首条提示的会话串状态测试必须失败。
- 禁用 JSON 转义 → 引号/换行恢复测试必须失败。
- 跳过凭据字段白名单 → 非授权字段秘密恢复测试必须失败。
- 使用旧 span 而非内容哈希 → 前插字符测试必须失败。

### 8. 错误与审计

统一使用可分类错误：`vault_miss`、`mapping_collision`、`isolation_violation`、`unregistered_credential`、`credential_policy_denied`、`invalid_tool_json`、`schema_validation_failed` 和 `unsafe_detector_upgrade`。

审计只记录类型、块标识、不可逆关联 ID、动作和结果。测试必须扫描日志与错误输出，确保 fixtures 中的原始秘密从未出现。

## Risks / Trade-offs

- [无标头模式无法省去跨请求检测计算] → 首发仅承诺固定 L0 的输出稳定，不宣称 NER 重算稳定。
- [content-block 精确字节匹配会降低跨不同 JSON 编码的复用率] → 优先保证线上字节正确；后续可另提规范化缓存研究，不改变当前安全契约。
- [常规升级保留旧漏检可能持续暴露敏感值] → 以安全修复标志强制重扫或阻断，版本元数据不可省略。
- [工具参数缓冲增加首工具调用延迟] → 首发接受，以正确执行为先；不得通过提前执行不完整参数优化。
- [`credential_ref` 需要执行器配合] → 首发只声明 mock 执行器能力，真实 MCP 接入另开 change。
- [合成 CI 高估真实能力] → 业务上线和 L3 判断必须等待私有金标准。

## Migration Plan

1. 本 change 评审通过后再由 DSH 开始实现，禁止边写规格边改行为。
2. 实现按 tasks.md 小步提交，每个阶段附测试证据，不修改已确认规格；需要改行为时先回到本 change 评审。
3. 部署仅新增本地代理与 mock 配置，不修改数据库、系统配置或真实 MCP 配置。
4. 回退时停止代理并恢复原上游地址，删除新增本地配置即可；无数据迁移。
5. 最终由项目方独立复跑 strict validate、workspace 测试、变异负对照和端到端验收；未通过不得 archive。

## Open Questions

无。Responses、真实 MCP 中间件、NER 与生产凭据系统均会改变范围，必须另开 change，不作为本 change 的隐含待办。
