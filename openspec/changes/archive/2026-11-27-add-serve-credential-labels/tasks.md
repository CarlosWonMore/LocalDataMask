# Tasks

实施约束：按组顺序执行，先写失败测试（RED）再改实现（GREEN）；不得修改 `specs/` 迎合实现；
不得放宽既有断言；不得引入新依赖；遇到需要改变安全边界的情况停止并回 change 评审。

需求映射：全部任务对应 `credential-execution` 的
「Requirement: 服务形态的凭据标签装载」及其 4 个 Scenario（下称 S1–S4）。

## 1. RED：先写失败测试

- [x] 1.1 `credentials::label_only_cannot_yield_secret`：仅标签凭据经 `resolve_secret` 必须返回
  `CredentialPolicyDenied { reason: "no-secret-material" }`，不得返回空值或占位符。（S3）
- [x] 1.2 `credential_file::parses_labels`：合法配置解析出 label/tenant/audience/target_service/
  allowed_tools/allowed_fields 六项。（S1）
- [x] 1.3 `credential_file::rejects_secret_field`：配置含 `secret` 键 → `Err`，错误信息包含
  `credentials[0].secret`。（S2）
- [x] 1.4 `credential_file::rejects_duplicate_label`：重复 label → `Err`，不后者覆盖。（S2）
- [x] 1.5 `executor::label_only_credential_restores_auth_slot`：客户端执行模式下，鉴权槽恢复为
  `cred/t1/crm-push` 标签；客户端输出不含秘密原文、不含原占位符；代理零执行。（S1、S4）

RED 证据：提交前贴出上述测试在实现前的失败输出（`cargo test` 退出码非 0 或编译失败）。

## 2. GREEN：最小实现

- [x] 2.1 `Credential.secret` 改为 `Option<Zeroizing<Vec<u8>>>`；新增
  `register_label_only(label, tenant, audience, allowed_tools, allowed_fields, target_service)`；
  `secret_view()` 返回 `Option<&[u8]>`；`resolve_secret` 在 `None` 时返回
  `CredentialPolicyDenied { reason: "no-secret-material" }`；`tools.rs` 执行器出口在 `None` 时失败关闭。
  现有 `register`（含秘密）签名与行为不变。（S3）
- [x] 2.2 新增 `crates/proxy/src/credential_file.rs`：`parse_credentials(text) -> Result<Vec<LabelSpec>, String>`，
  白名单键（六项），未知键/缺字段/类型不符/重复标签一律 `Err`，错误信息带具体路径。纯函数，不读文件。（S1、S2）
- [x] 2.3 `serve` 新增 `--credentials <file>` 与 `LDM_CREDENTIALS`（二选一，同设 `exit 2`），
  读/解析失败 `exit 2`；成功打印「已装载 N 个凭据标签（来源：…）」；未配置时不打印警告
  （AuthSlot 保持既有失败关闭）。（S1、S2）
- [x] 2.4 装载后把标签注册进 `CredentialRegistry`，`Engine::chat` 使用该注册表；其余装配不动。（S1）

## 3. 文档

- [x] 3.1 `docs/usage.md`：新增凭据标签配置段，写明「配置只含标签、秘密由客户端持有并自行映射」、
  「执行器路径对仅标签凭据失败关闭」、「未配置时 AuthSlot 保留占位符」。（S1–S4）

## 4. 变异负对照与门禁

- [x] 4.1 变异一：`resolve_secret` 在 `secret=None` 时返回 `Vec::new()` → `1.1` 必须变红，还原后复绿。
- [x] 4.2 变异二：解析器放行未知键 → `1.3` 必须变红，还原后复绿。
- [x] 4.3 变异三：`restore_walk` 的 `AuthSlot` 分支跳过注册表校验 → `1.5` 必须变红，还原后复绿。
- [x] 4.4 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
  `cargo test --workspace`、`openspec validate add-serve-credential-labels --strict` 全部通过，
  保留命令、退出码与计数。
- [x] 4.5 外部联调：`serve --tool-policy ... --credentials ...` + 外部 OpenAI 客户端两轮闭环，
  客户端收到 `cred/...` 标签而非秘密，上游两轮零明文。

## 5. 交付

- [x] 5.1 提交交付 commit 并在本会话复验；`openspec archive add-serve-credential-labels` 由项目方在核验通过后执行。

## 6. 实施与核验记录（2026-11-27）

### 6.1 RED（实施侧，CLI 派发）

```text
cargo test -p ldm-proxy credentials::label_only_cannot_yield_secret
  error[E0599]: no method named `register_label_only` ... EXIT=101
cargo test -p ldm-proxy credential_file::
  error[E0425]: cannot find function `parse_credentials` ... EXIT=101
cargo test -p ldm-itest executor::
  error[E0599]: no method named `register_label_only` ... EXIT=101
```

### 6.2 GREEN（项目方独立复跑）

```text
cargo test --workspace            163 passed / 0 failed   EXIT=0
cargo fmt --all -- --check        EXIT=0
cargo clippy --workspace --all-targets -- -D warnings   EXIT=0
openspec validate add-serve-credential-labels --strict  passed=1 failed=0
```

### 6.3 变异负对照（项目方独立执行，逐项还原后复绿）

| 摘除 | 结果 |
| --- | --- |
| `resolve_secret` 对 `None` 返回空向量 | 红：`credentials::tests::label_only_cannot_yield_secret` panic @ `credentials.rs:452` |
| 解析器放行未知键（含 `secret`） | 红：`credential_file::tests::rejects_secret_field` panic @ `credential_file.rs:156` |
| 鉴权槽跳过注册表校验 | 红：`executor::label_only_credential_restores_auth_slot` panic @ `executor.rs:342` |

### 6.4 配置边界（项目方实测，均 `exit 2`）

```text
含 secret          → 错误: 凭据标签解析失败: credentials[0].secret: 不允许的字段（配置只允许标签，不含秘密）
租户不一致          → 错误: 凭据标签 cred/t9/crm 的租户 "t9" 与 serve 租户 "local" 不一致
重复标签            → 错误: 凭据标签解析失败: credentials[1].label: 重复标签 "cred/local/crm"
未配置凭据          → 正常监听，不打印凭据相关警告（仅工具策略未配置时打印其自身警告）
```

### 6.5 外部联调（真实 HTTP 进程，非 harness）

```text
serve_args: ['--tool-policy', '.cli-runs\policy.demo.json', '--credentials', '.cli-runs\credentials.demo.json']
round1 args: {"headers":{"authorization":"cred/local/crm"},"receiver_phone":"13800000002"}
client_got_executable_phone: True      ← 普通 PII 恢复为可执行值
client_got_ref_label_for_auth: True    ← 鉴权槽只拿到引用标签
upstream_rounds_with_plain_phone: []   ← 上游两轮零明文
VERDICT: PASS
```

### 6.6 核验中发现并修复的基线问题

- `crates/itest/src/matrix_check.rs` 硬编码 `openspec/changes/establish-core-privacy-contracts/specs`，
  上一个 change 归档后该路径消失 → 两个矩阵校验测试在 `49affef` 基线即红。
  已改为对齐主规格 `openspec/specs`（归档后的真相源），校验强度不变（仍逐条双向核对）。
- `crates/itest/src/mutation.rs:435` 因 `secret_view()` 改返回 `Option` 需要机械适配
  （`map` → `and_then`），断言未改动。
