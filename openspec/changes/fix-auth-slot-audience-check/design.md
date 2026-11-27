# 设计：鉴权槽判定的单一实现

## 现状问题

`restore_walk` 与 `resolve_secret` 各自实现了一遍鉴权槽校验，且细节不同步：

```rust
// tools.rs:812（真实路径）
if let Some(target) = &policy.target_service {
    if target != &cred.target_service {
        return Err(... "audience-mismatch");
    }
}
// 没有 cred.audience 比较
```

```rust
// credentials.rs:187（参考适配器）
let Some(target) = ctx.target_service else { return Err(... "unknown-target") };
if target != c.target_service { return Err(... "audience-mismatch") }
if target != c.audience       { return Err(... "audience-mismatch") }
```

两条路径的输入结构不同（一个是 `ToolPolicy` + token，一个是 `ExecContext`），但判定规则完全一致。
复制实现必然再次漂移，因此把规则收进一个函数。

## 目标形态

```rust
// credentials.rs
pub fn authorize_auth_slot(
    cred: &Credential,
    tenant: &str,
    tool: &str,
    field_path: &str,
    target_service: Option<&str>,
) -> Result<(), MaskError> {
    if cred.tenant != tenant { return Err(deny("cross-tenant")) }
    if !cred.allowed_tools.iter().any(|t| t == tool) { return Err(deny("tool-not-allowed")) }
    if !cred.allowed_fields.iter().any(|f| f == field_path) { return Err(deny("field-not-allowed")) }
    let Some(target) = target_service else { return Err(deny("unknown-target")) };
    if target != cred.target_service { return Err(deny("audience-mismatch")) }
    if target != cred.audience { return Err(deny("audience-mismatch")) }
    Ok(())
}
```

调用方：

- `resolve_secret`：先查 `ctx.is_auth_field`，再 `authorize_auth_slot(c, ctx.tenant, ctx.tool, ctx.field_path, ctx.target_service)?`，
  最后按 `secret` 是否 `Some` 取用或拒绝。
- `restore_walk`：先做 `is_ref_label_shape` 与 `registry.get`，再
  `authorize_auth_slot(cred, &ctx.token.tenant, tool, path, policy.target_service.as_deref())?`，
  再按 `mode` 分派（Executor 取秘密 / Client 写标签）。

判定顺序固定为：租户 → 工具 → 字段 → 目标必填 → 目标一致 → 受众一致。
顺序变化不影响结论，但固定顺序让审计 reason 可预期。

## 配置解析期校验

`parse_policy` 在构造 `ToolPolicy` 后增加：

```rust
if fields.values().any(|p| *p == FieldPolicy::AuthSlot) && target_service.is_none() {
    return Err(format!("{base}.target_service: 含 auth 字段时必须声明目标服务"));
}
```

这样 `serve --tool-policy bad.json` 在启动阶段 `exit 2`，不会等到第一次工具调用才暴露。

## 为什么不是"给 ToolPolicy 的 target_service 一个默认值"

默认值会让判定失去意义：目标服务的作用就是证明"这次调用要去哪"，由配置代填等于自我授权。
缺失时唯一安全的选择是拒绝。

## 测试设计

| 编号 | 场景 | 断言 |
| --- | --- | --- |
| T1 | 策略无 `target_service`，模型引用已注册标签 | 客户端输出保留占位符、不含标签；审计含 `ToolRejected` |
| T2 | 策略 `target_service=crm`，凭据 `target_service=billing` | 同上 |
| T3 | 策略 `target_service=crm`，凭据 `target_service=crm`、`audience=crm-api` | 同上（本缺口的核心用例） |
| T4 | 三值一致（crm/crm/crm） | 客户端拿到 `cred/local/crm`，PII 字段恢复为真值 |
| T5 | `parse_policy` 收到含 `auth` 但无 `target_service` 的工具 | 返回 Err，错误含 `tools.crm.push.target_service` |
| T6 | 同一凭据同一目标，两条路径结论一致 | `resolve_secret` 与 `restore_walk` 同时 Ok 或同时 Denied |

T3 与 T6 是防止复发的关键：前者锁定受众参与判定，后者锁定两条路径不漂移。

## 变异负对照

| 摘除 | 预期 |
| --- | --- |
| `let Some(target) = ... else { deny }` 改成 `if let Some` | T1 红 |
| `target != cred.target_service` 整段删除 | T2 红 |
| `target != cred.audience` 整段删除 | T3 红 |
| `parse_policy` 的 auth/target 校验删除 | T5 红 |

## 风险

- 现有 `policies.json` 若含 `auth` 但无 `target_service`，升级后启动失败。仓库内示例全部合规；
  外部无用户（首发未发布），可接受。
- 判定抽函数后，`resolve_secret` 的 reason 可能与既有测试断言的名字不同：
  `acceptance_unknown_credential_target_is_denied` 只匹配 `CredentialPolicyDenied { .. }`，
  不校验 reason，不会红。
