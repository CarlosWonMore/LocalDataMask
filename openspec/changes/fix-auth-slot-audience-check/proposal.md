# 提案：修复鉴权槽受众校验的真实路径缺口

## 为什么

主规格 `credential-execution` 要求：标签未授权当前工具、字段、目标服务或受众时，恢复必须失败关闭
（L92）；系统不得把颁发给其他受众的令牌未经受众校验转发给下游（L62）。

实现里有两套鉴权槽判定：

| 路径 | 位置 | 目标服务缺失 | 目标与受众比较 |
| --- | --- | --- | --- |
| 执行器参考适配器 | `ExecutionAdapter::resolve_secret`（`credentials.rs:187`） | 拒绝（`unknown-target`） | 比较 `target_service` 与 `audience` |
| 客户端聊天恢复（真实路径） | `restore_walk` 的 `AuthSlot` 分支（`tools.rs:812`） | **跳过整段校验** | **从不比较 `audience`** |

后果分两级：

- 当前 serve 只下发标签（`RestoreMode::Client`），缺口不会泄露秘密，但会把**不该下发的引用标签**
  交给客户端，让下游误以为该凭据已被授权用于这个目标；
- 一旦接入执行器出口（`RestoreMode::Executor`），同一缺口会直接注入真值，
  正是规格 L62 禁止的跨受众透传。

这是实现未对齐既有规格，不是规格变更。

## 变更内容

1. 在 `credentials.rs` 抽出纯判定函数 `authorize_auth_slot`，覆盖五道判定：
   租户一致、工具白名单、字段白名单、目标服务必填、目标 == 凭据目标、目标 == 凭据受众。
2. `ExecutionAdapter::resolve_secret` 改调用该函数（保留 `is_auth_field` 前置检查与秘密取用）。
3. `restore_walk` 的 `AuthSlot` 分支改调用该函数，不再各自维护一套判定。
4. `parse_policy` 增加启动期校验：某工具的 `fields` 含 `auth` 但工具缺少 `target_service` 时，
   解析失败并指出具体工具路径。

## 关键取舍

**受众比较要求完全相等，不引入包含/前缀语义。**
跟随现有参考适配器与规格口径：受众与目标分离即拒绝。若要支持"受众为多个目标的集合"，
那是对外契约变更，另开 change，不在修复里放宽。

**为什么在配置解析期拒绝"含 auth 却无 target_service"。**
只在运行期拒绝会让所有鉴权调用静默保留占位符——这正是上一个 P0（serve 未装配策略）
的故障形态：接入方只看到业务系统参数非法，不知道是配置缺项。启动期报错是唯一能让
配置错误立刻可见的位置。这是有意的收紧，错误信息带具体工具路径。

**兼容性影响。** 现有 `policies.json` 若把某字段声明为 `auth` 却没写 `target_service`，
升级后启动失败。仓库内示例与测试夹具均已显式声明 `target_service`，无迁移数据。

## 不做

- 不改标签形状、凭据配置格式、`RestoreMode` 语义、策略三态取值；
- 不引入秘密装载或代理执行；
- 不做 Anthropic codec（另案 B1/B2）；
- 不处理 opencode 联调（另案 C）。

## 验收判据

1. 新增 6 条测试：`restore_walk` 路径的目标缺失、目标不符、受众不符三条拒绝，
   一条三值一致的正向放行，一条 `parse_policy` 启动期拒绝，一条两路径结论一致。
2. 三项变异负对照必红：摘除目标必填、摘除目标比较、摘除受众比较。
3. `cargo fmt`、`clippy -D warnings`、`cargo test --workspace`、`openspec validate --strict` 全绿，
   记录真实退出码。
4. 真实 serve 联调：配置一份受众与目标不一致的标签，客户端拿不到 `cred/...`，参数保留占位符。

## 回退

单 commit 可回退；无数据迁移、无配置格式变更。回退后行为回到"客户端路径跳过受众校验"，
即本提案描述的缺陷状态。
