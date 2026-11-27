# Proposal

## Why

`serve` 是首发唯一的真实接入形态，但它的凭据注册表恒为空（`proxy.rs:100`）。客户端执行模式下，
`FieldPolicy::AuthSlot` 字段必须先在注册表里校验标签、租户、工具、字段与目标服务
（`tools.rs:792-818`），注册表为空时一律 `unknown-ref`，恢复失败 → 参数保留占位符 → 客户端无法执行。

后果：任何带鉴权槽的工具调用，在 serve 上**必然不可用**，且是静默降级（只有一条 `ToolRejected` 审计）。
目前要装凭据只能调代码内 `CredentialRegistry::register`，serve 没有配置入口。

## What Changes

- 凭据支持**仅标签注册**：`Credential.secret` 改为可选，新增 `register_label_only`
  （标签 / 租户 / 受众 / 目标服务 / 允许工具 / 允许字段，不含秘密材料）。
- `serve` 新增 `--credentials <file>` 或 `LDM_CREDENTIALS`（二选一，同设即 `exit 2`），
  严格解析：未知键、缺必填字段、类型不符、出现任何秘密类键（`secret`、`secret_env`、`password`、`token`）
  一律启动失败，不静默忽略。
- 执行器路径（`RestoreMode::Executor`）遇到仅标签凭据时失败关闭（`no-secret-material`），
  绝不把空值当秘密注入。
- 使用文档写明：客户端执行模式下客户端必须自行持有真值，并按 `cred/...` 标签做映射。

## Capabilities

### Modified Capabilities

- `credential-execution`：新增「服务形态的凭据标签装载」需求——允许代理只装载标签元数据完成鉴权槽校验，
  并禁止秘密材料出现在该配置中。

## Non-Goals

- 不做秘密材料装载（文件/环境变量/keychain），不做密钥轮换入口——属于「代理托管执行」变更。
- 不做代理执行（serve 仍无本地工具 runtime，`ToolExecutor::Client` 不变）。
- 不改 `credential_ref` 标签格式，不改现有校验顺序与拒绝原因码。

## Security Boundaries

- 配置**只含标签**：解析器白名单化，任何未知键（含一切秘密类键）直接拒绝，避免把秘密写进可提交的配置文件。
- 仅标签凭据**不能**用于执行器解析：`resolve_secret` 在该情况下返回 `CredentialPolicyDenied { reason: "no-secret-material" }`。
- 标签校验保持不变：租户、工具、字段、目标服务、受众五道判定全部沿用现有实现，不放宽任何一条。
- 客户端执行出口仍然只下发 `cred/...` 标签，真实秘密永不进入客户端参数。

## Impact

- 代码：`crates/proxy/src/credentials.rs`（结构 + 新构造 + 失败关闭）、
  `crates/proxy/src/credential_file.rs`（新，严格解析）、`crates/proxy/src/bin/proxy.rs`（装载入口）、
  调用点 `crates/proxy/src/tools.rs:822`（`secret_view` 变 `Option`）。
- 规格：`credential-execution` 增加 1 条 requirement、4 个 scenario。
- 文档：`docs/usage.md` 增加凭据标签配置段。
- 兼容性：现有 `register`（含秘密）签名不变，既有测试与 demo 不受影响。

## Rollback

不启动 `--credentials` / `LDM_CREDENTIALS` 即回到当前行为（AuthSlot 失败关闭、参数保留占位符）；
代码侧可整体回退本次 commit，无数据迁移、无格式变更。
