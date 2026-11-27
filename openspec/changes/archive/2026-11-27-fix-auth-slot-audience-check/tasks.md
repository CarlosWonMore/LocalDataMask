# 任务

## 1. RED：先写会失败的测试

- [x] 1.1 在 `crates/itest/src/executor.rs` 增加 T1：策略无 `target_service` 时，模型引用已注册标签，
      客户端输出必须保留占位符、不得出现 `cred/local/crm`，且审计含 `ToolRejected`。
      完成判据：当前实现下该测试失败（缺口复现）。
- [x] 1.2 增加 T2：`target_service=crm`、凭据目标 `billing` → 拒绝且保留占位符。
      该行为当前已正确，属回归保护，**不要求 RED**。
- [x] 1.3 增加 T3：`target_service=crm`、凭据目标 `crm`、受众 `crm-api` → 拒绝且保留占位符。
      当前会放行，必须观察到 RED。
- [x] 1.4 在 `crates/proxy/src/policy.rs` 增加 T5：`fields` 含 `auth` 但工具缺 `target_service` →
      `parse_policy` 返回 Err，错误文本含 `tools.crm.push.target_service`。当前返回 Ok，必须观察到 RED。
- [x] 1.5 记录 T1 / T3 / T5 的失败输出与退出码，作为 RED 证据；T2 只记录为通过。

## 2. GREEN：单一判定实现

- [x] 2.1 在 `crates/proxy/src/credentials.rs` 新增 `pub fn authorize_auth_slot(...) -> Result<(), MaskError>`，
      判定顺序：租户 → 工具 → 字段 → 目标必填（`unknown-target`）→ 目标一致（`audience-mismatch`）
      → 受众一致（`audience-mismatch`）。
- [x] 2.2 `ExecutionAdapter::resolve_secret` 改为调用该函数，保留 `is_auth_field` 前置检查与秘密取用分支，
      不改变 `no-secret-material` 语义。
- [x] 2.3 `crates/proxy/src/tools.rs` 的 `restore_walk` `AuthSlot` 分支改为调用该函数，
      传入 `policy.target_service.as_deref()`；删除原有的局部 `if let Some(target)` 判定。
- [x] 2.4 `parse_policy` 增加启动期校验：字段含 `AuthSlot` 且 `target_service` 为 `None` 时报错，
      错误定位到 `tools.<name>.target_service`。
- [x] 2.5 T6：同一凭据同一目标经 `resolve_secret` 与 `restore_walk` 结论一致（允许与拒绝各一组）。

## 3. 门禁

- [x] 3.1 `cargo fmt --all -- --check` 退出码 0。
- [x] 3.2 `cargo clippy --workspace --all-targets -- -D warnings` 退出码 0。
- [x] 3.3 `cargo test --workspace` 全绿，记录 passed / failed 计数（基线 163）。
- [x] 3.4 `openspec validate fix-auth-slot-audience-check --strict` passed。
- [x] 3.5 既有 `acceptance_unknown_credential_target_is_denied`、
      `mutation_missing_target_skips_audience_check_leaks_secret`、
      `label_only_credential_restores_auth_slot` 仍通过，确认未破坏参考适配器与正向路径。

## 4. 变异负对照

- [x] 4.1 把 `authorize_auth_slot` 的目标必填改成 `if let Some` → T1 必红，还原后复绿。
- [x] 4.2 删除 `target != cred.target_service` 比较 → T2 必红，还原后复绿。
- [x] 4.3 删除 `target != cred.audience` 比较 → T3 必红，还原后复绿。
- [x] 4.4 删除 `parse_policy` 的 auth/target 校验 → T5 必红，还原后复绿。
- [x] 4.5 每项变异后 `git checkout` 还原并核对工作区干净，禁止变异残留。

## 5. 真实进程联调

- [x] 5.1 用受众与目标不一致的标签配置启动 serve，发一轮工具调用请求：
      客户端输出保留占位符、不含 `cred/...`，服务端日志/审计含拒绝事件。
- [x] 5.2 用三值一致的配置复跑同一请求：客户端拿到标签，PII 字段恢复为真值，上游零明文。

## 6. 文档

- [x] 6.1 `docs/usage.md`：说明"含 `auth` 字段的工具必须声明 `target_service`"，
      并修正第 74 行"serve 尚未装载凭据注册表"的过期描述。
- [x] 6.2 `docs/implementation-report.md`：记录缺口成因、修复方式、变异结果。
- [x] 6.3 若 `docs/scenarios.json` / `docs/traceability.md` 需要同步，重跑
      `tools/extract_scenarios.py` 与 `tools/gen_traceability.py`，并按 `(capability, scenario)` 补映射。

## 7. 交付

- [x] 7.1 提交实现 commit，message 写明缺口与修复，附门禁计数。
- [x] 7.2 由项目方独立核验后归档，实施侧不得自行 archive。

## 8. 实施与核验记录（2026-11-27）

### 8.1 RED（实施侧，CLI 派发）

```text
cargo test -p ldm-itest auth_slot_        exit 101   2 passed / 2 failed
  auth_slot_without_target_service_is_denied  FAILED @ executor.rs:321
  auth_slot_audience_mismatch_is_denied       FAILED @ executor.rs:385
  auth_slot_target_service_mismatch_is_denied ok（回归保护，预期通过）
cargo test -p ldm-proxy policy::tests::rejects_auth_field_without_target_service
  exit 101   panicked @ policy.rs:136
```

### 8.2 GREEN（项目方独立复跑）

```text
cargo fmt --all -- --check                              EXIT=0
cargo clippy --workspace --all-targets -- -D warnings   EXIT=0
cargo test --workspace                                  167 passed / 0 failed   EXIT=0
openspec validate fix-auth-slot-audience-check --strict passed=1 failed=0
```

### 8.3 变异负对照（项目方独立执行，逐项还原并校验 md5）

| 摘除 | 变红的测试 | 失败位置 |
| --- | --- | --- |
| 目标必填改为跳过（`return Ok(())`） | `auth_slot_without_target_service_is_denied` | `executor.rs:333` |
| 删除受众比较 | `auth_slot_audience_mismatch_is_denied` | `executor.rs:417` |
| 删除配置期 auth/target 校验 | `rejects_auth_field_without_target_service` | `policy.rs:136` |

每项还原后 md5 与备份一致，全量复跑 167 passed。

### 8.4 真实进程联调（项目方执行）

```text
配置期（含 auth 无 target_service）:
  exit 2
  tools.crm.push.target_service: 含 auth 字段时必须声明目标服务
正向（audience=crm, target_service=crm）两轮闭环:
  client args: {"headers":{"authorization":"cred/local/crm"},"receiver_phone":"13800000001"}
  upstream seats with phone: []
  VERDICT: PASS
```

**5.1 的口径调整（如实记录）**：serve 不持有秘密，客户端参数里的 `cred/...` 只能由模型直接回显；
拒绝与放行得到的字符串相同，进程外无法区分。因此 5.1 改为验证「配置期失败关闭」，
运行期拒绝由引擎级测试（8.1/8.3）覆盖。

### 8.5 与提案的偏差

- T2 增补「受众匹配但凭据目标不同」的隔离子用例：否则删除目标比较后会被受众比较兜住，
  变异 4.2 无法变红。
- `resolve_secret` 中「是鉴权字段但不在 allowed_fields」的 reason 由 `field-not-auth-slot`
  变为 `field-not-allowed`（与客户端路径对齐）；无测试断言该字符串。
- 变异还原用精确回写 + md5 校验，未用 `git checkout`（修复尚未提交，checkout 会一并清掉）。
