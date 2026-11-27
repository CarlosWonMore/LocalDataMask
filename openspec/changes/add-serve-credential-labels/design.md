# Design

## 1. 现状与缺口

| 位置 | 现状 | 影响 |
| --- | --- | --- |
| `crates/proxy/src/credentials.rs:17-30` | `Credential.secret: Zeroizing<Vec<u8>>` 必填 | 无法表达「只有标签、没有秘密」的凭据 |
| `crates/proxy/src/tools.rs:792-818` | `AuthSlot` 分支用 `registry.get(label)` 校验租户/工具/字段/目标 | 注册表为空时一律 `unknown-ref`，恢复失败 |
| `crates/proxy/src/bin/proxy.rs:100` | `CredentialRegistry::new()` 后从未装载 | serve 的鉴权槽 100% 不可用 |

关键点：**客户端执行模式不需要代理持有秘密**——它只需要判断「这个标签是否存在、是否允许用于该工具与字段」。
秘密只在小写路径 `RestoreMode::Executor` 里被读取（`tools.rs:822`），而 serve 恒为 `Client`。

## 2. 方案对比

### 方案 A：`Credential.secret` 变 `Option`，新增 `register_label_only`（选定）

- `CredentialRegistry` 保持单一数据源，标签校验与执行器解析查同一张表；
- `secret_view()` 改为 `Option<Vec<u8>>`，执行器调用点在 `None` 时返回
  `CredentialPolicyDenied { reason: "no-secret-material" }`；
- 现有 `register`（含秘密）签名与行为不变，demo/测试不受影响。

代价：改动核心结构，需要覆盖「含秘密」与「仅标签」两条路径的回归。

### 方案 B：另建标签表（否决）

`CredentialRegistry` 旁边再放一张 `labels: HashMap<..>`，鉴权槽先查标签表。
否决理由：两套数据源必然漂移（注册了秘密但忘了标签、或反之），且校验逻辑要复制一遍，
违背后续「代理执行」演进方向。

### 方案 C：配置文件携带秘密（否决）

`--credentials` 里直接写 `secret` 或 `secret_env`，供将来的代理执行使用。
否决理由：把密钥管理提前到本期，超出 change 范围；且配置文件一旦可提交就会泄露秘密。
本期用「解析器白名单化」把这条路彻底封死——出现秘密类键即启动失败。

## 3. 配置格式

```json
{
  "credentials": [
    {
      "label": "cred/local/crm",
      "tenant": "local",
      "audience": "crm",
      "target_service": "crm",
      "allowed_tools": ["crm.push"],
      "allowed_fields": ["headers.authorization"]
    }
  ]
}
```

- 六个键全部必填，值类型严格校验；
- 顶层只允许 `credentials`；每项只允许上述六个键；
- 任何未知键（含 `secret` / `secret_env` / `password` / `token`）→ 错误信息指明路径，
  例如 `credentials[0].secret: 不允许的字段（配置只允许标签，不含秘密）`；
- 重复 `label` → 报错，不后者覆盖前者。

## 4. 失败关闭矩阵

| 情形 | 行为 |
| --- | --- |
| 未配置 `--credentials` 且无 `LDM_CREDENTIALS` | 正常启动；AuthSlot 保持现有失败关闭（保留占位符 + `ToolRejected` 审计） |
| 两者同时设置 / 路径缺值 / 文件读不到 / JSON 非法 / 未知键 / 重复标签 | `exit 2`，错误指出具体路径 |
| 标签存在但工具/字段/目标/受众不匹配 | 恢复失败，保留占位符，记审计（沿用现有判定） |
| 执行器路径要求仅标签凭据的秘密 | `CredentialPolicyDenied { reason: "no-secret-material" }` |

## 5. 测试策略（TDD + 变异）

先写失败测试（RED），再实现（GREEN）：

1. `credentials::label_only_cannot_yield_secret` —— 仅标签凭据经 `resolve_secret` 必须拒绝；
2. `credential_file::parses_labels` —— 合法配置解析出 6 个字段；
3. `credential_file::rejects_secret_field` —— `secret` 键被拒绝且错误路径精确；
4. `credential_file::rejects_duplicate_label`；
5. `executor::label_only_credential_restores_auth_slot` —— 客户端执行模式下，鉴权槽恢复为
   `cred/local/crm` 标签，不含秘密、不含占位符，代理零执行。

变异负对照（摘除保护必须变红）：

| 摘除 | 期望变红的测试 |
| --- | --- |
| `resolve_secret` 在 `secret=None` 时返回空 `Vec` 而非报错 | `credentials::label_only_cannot_yield_secret` |
| 解析器允许未知键 | `credential_file::rejects_secret_field` |
| 鉴权槽跳过注册表校验 | `executor::label_only_credential_restores_auth_slot` |

## 6. 与既有契约的关系

- 不改「按目标和权限解析引用」的五道判定顺序；
- 不改 `cred/...` 标签格式与 `credential_ref` 语义；
- 与已归档的 §7.3（serve 工具策略装载）互补：策略决定「哪些字段可恢复」，标签决定「该标签是否可用」。
