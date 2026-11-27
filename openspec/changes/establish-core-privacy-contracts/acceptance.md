# 独立验收报告

> 验收时间：2026-11-26 ｜ 验收对象：Loomy 实施交付  
> 结论：**不通过，禁止 archive，需修复后重新验收。**

## 1. 已独立通过的关卡

| 检查 | 独立实测结果 |
|---|---|
| OpenSpec strict | `openspec validate establish-core-privacy-contracts --strict --json`：valid=true，issues=[] |
| 格式 | `cargo fmt --all -- --check`：通过 |
| 静态检查 | `cargo clippy --workspace --all-targets -- -D warnings`：通过 |
| 原有测试 | `cargo test --workspace`：136 passed，0 failed |
| 追踪矩阵 | 74 个 Scenario 均有状态；2 个 Hook 场景标为非首发阻塞，1 个 L3 场景为 N/A |

上述结果证明原交付自洽，但原测试未覆盖下述外部行为，不能据此接受实施完成结论。

## 2. 新增独立验收测试

新增 `crates/itest/src/acceptance.rs`，并在 `crates/itest/src/lib.rs` 注册。执行：

```text
cargo test -p ldm-itest acceptance_
结果：0 passed，6 failed，退出码 101
```

| 编号 | 严重度 | 失败测试 | 已证实问题 |
|---|---|---|---|
| A1 | P0 | `acceptance_nonstream_client_receives_executable_tool_arguments` | 非流式返回给客户端的 tool_call 参数仍含占位符；只有内部 mock 执行器拿到恢复值，真实 Agent 无法据此正确执行。 |
| A2 | P0 | `acceptance_stream_client_receives_executable_tool_arguments` | SSE 合成工具事件仍发送 masked 参数；流式客户端路径存在同样问题。 |
| A3 | P0 | `acceptance_unknown_credential_target_is_denied` | `ExecutionAdapter::resolve_secret` 在 target_service=None 时跳过目标校验并返回秘密；Credential.audience 未参与判定。 |
| A4 | P1 | `acceptance_compaction_invalidates_actual_reuse_records` | 压缩仅递增 generation，复用记录未绑定或失效；压缩后同内容仍出现 CacheHit，属于只改计数、不改行为。 |
| A5 | P1 | `acceptance_tool_without_schema_does_not_execute` | 请求未提供工具 Schema 时仍直接执行对象参数，未满足恢复后 JSON Schema 校验契约。 |
| A6 | P1 | `acceptance_upstream_error_body_is_sanitized_at_engine_boundary` | 公共 chat 引擎原样转发 UpstreamOutcome::Status.body；自定义 Upstream 可让上游错误回显敏感值。 |

## 3. 关键源码依据

- `crates/proxy/src/tools.rs`：非流式只补丁普通文本；流式 `synth_tool_delta` 使用 masked `c.args`。
- `crates/proxy/src/bin/proxy.rs`：serve 明示没有本地 runtime，却仍走内部工具循环并生成失败工具结果；客户端工具参数未恢复。
- `crates/proxy/src/credentials.rs`：目标为 None 时不执行目标比较，audience 字段未读取。
- `crates/store-memory/src/sessions.rs` 与 `pipeline.rs`：prefix_generation 未参与复用查询或记录键。
- `crates/proxy/src/tools.rs`：schema=None 时只检查参数为对象；Status 分支直接复制 err_body。

## 4. 修复验收要求

1. 明确唯一执行者：客户端执行或代理受控执行器执行，不得把同一 tool_call 同时交给双方造成双执行。
2. 客户端执行时，非流式与 SSE 返回参数必须在各自出口完成受控恢复和校验；代理执行时，不得把同一调用当作待客户端执行的调用再次下发。
3. 凭据目标未知必须拒绝；audience 与 target_service 都必须有明确、可测试的判定语义。
4. 压缩信号必须使命中路径实际失效，同时保留合法 vault；测试需证明事件与行为一致。
5. 缺失 Schema 时失败关闭；上游错误在公共引擎边界清理，不能仅依赖某个 HTTP Upstream 实现。
6. 六项新增测试全部通过，原有 136 项保持通过，再复跑 fmt、clippy、workspace test、变异负对照和 OpenSpec strict。
7. 同步更新使用文档与实施报告，不得继续把“mock 执行器成功”等同于“真实 Agent 工具调用可用”。

## 5. 当前状态

- 本 change 保持活动状态，不归档。
- 本报告只新增验收测试与验收记录，未修改功能实现，也未放宽任何规格。
- 私有金标准、Hook、L3 等原定非目标不因本次验收而自动转为已实现。

## 6. 实施侧复验结果（2026-11-26，待项目方独立复核）

> 本节由实施方追加，**不改变**第 1–5 节的原始不通过结论，也不构成验收通过声明。
> 验收结论仍由项目方独立执行后给出。

### 6.1 六项失败测试复验

命令：`cargo test -p ldm-itest acceptance_`

```text
test acceptance::acceptance_compaction_invalidates_actual_reuse_records ... ok
test acceptance::acceptance_nonstream_client_receives_executable_tool_arguments ... ok
test acceptance::acceptance_stream_client_receives_executable_tool_arguments ... ok
test acceptance::acceptance_unknown_credential_target_is_denied ... ok
test acceptance::acceptance_upstream_error_body_is_sanitized_at_engine_boundary ... ok
test acceptance::acceptance_tool_without_schema_does_not_execute ... ok
test result: ok. 6 passed; 0 failed; ...; exit code 0
```

对照修复前：同一条命令 `0 passed; 6 failed; exit 101`。

### 6.2 三项关卡

```text
cargo fmt --all -- --check                              exit 0
cargo clippy --workspace --all-targets -- -D warnings   exit 0
cargo test --workspace                                  exit 0   151 passed, 0 failed
openspec validate establish-core-privacy-contracts --strict --json   passed=1, failed=0
```

原有 136 项全部保持通过；新增 15 项为 7 个修复相关回归/负对照测试（6 项验收 + `executor` 3 项 + `credentials` 2 项 + `mutation` 4 项）。

### 6.3 修复未触碰验收测试

六项验收测试的断言、函数名、`.unwrap()`/`assert!` 数量均未改变；
`crates/itest/src/acceptance.rs` 的唯一改动是 `cargo fmt` 产生的换行排版（同文件内
`assert` 计数 6→6、`fn acceptance_` 计数 6→6，可由 diff 复核）。

### 6.4 实施侧发现的额外缺陷（已修复，项目方已复核）

修复 A1/A2 时发现：客户端执行出口若按执行器口径恢复，会把 `AuthSlot` 展开成真实秘密，
导致凭据经客户端参数外泄。已引入 `RestoreMode::{Executor, Client}` 分离两条恢复口径：
执行器出口写真实秘密（仅单次执行的局部副本），客户端出口写 `cred/...` 引用标签。

**项目方更正（2026-11-27）**：原复核建议「跑 `demo` 看客户端参数为 `cred/demo/crm`」不成立——
`demo` 走 `with_proxy_executor()`（代理执行），客户端收到的是 `[[MASK:...]]` 占位符，
`RestoreMode::Client` 分支根本不会触发。该项改由客户端执行模式的回归测试覆盖：
`ldm-itest executor::client_executor_mode_auth_slot_gets_ref_label_not_secret`
（四条断言：含 `cred/t1/crm-push`、不含秘密原文、不含原占位符、代理零执行）。
项目方变异验证：把 `RestoreMode::Client` 改为写 `secret_view()` → 该测试在
`executor.rs:187` 变红（3 passed / 1 failed）；还原后复绿。

### 6.5 唯一执行者默认值（项目方已确认）

**确认结论（2026-11-27）**：保持默认 `ToolExecutor::Client`（代理不本地执行）。
理由：首发目标是让既有第三方 Agent 以 `base_url` 零改造接入；默认代理执行会让未声明 Schema 的
接入直接失败关闭，兼容性代价过高。代理执行仍可按接入方显式开启
（`with_proxy_executor()` + 请求声明工具 Schema）。

**随之确认的安全边界**（须写进使用说明，不得含糊）：
- 客户端执行模式下，普通 PII 会以明文进入客户端工具参数——客户端必须持有真值才能调通业务接口；
  本 release 的安全前提是「客户端运行在可信本机」。
- `AuthSlot` 类凭据只下发 `cred/...` 引用标签，真实秘密永不出代理进程；客户端必须自行实现
  「用标签换真值」这一步，否则无法鉴权（`credential_ref` 对执行器的依赖）。
- 云端托管的第三方客户端不适用上述边界：其收到的明文 PII 会离开本机，接入前须另行评估。

## 7. 项目方第三轮独立联调（2026-11-27）：serve 形态工具闭环缺口

### 7.1 变异负对照补齐（剩余 5 项，逐项摘除保护后复跑）

| 项 | 摘除的保护 | 复跑结果 |
| --- | --- | --- |
| M1 | `SecurityFix` 当 Routine 处理 | 红：`e2e::security_fix_upgrade_blocks_stale_hits` FAILED |
| M2 | 非白名单字段放行（不拒绝） | 红：`e2e::unauthorized_tool_and_non_whitelisted_field_denied` FAILED |
| M3 | `deny_secrets` 分支短路 | 红：`mutation_allowing_text_secret_expansion_leaks_key` FAILED |
| M4 | 摘除恢复后 `schema::validate` 调用 | **全绿 152 passed → 该调用点此前无任何守卫** |
| M5 | 摘除复用查询的代次比较（`reuse.rs:140`） | 红：`acceptance_compaction_invalidates_actual_reuse_records` FAILED |

两项口径更正：

- **M4 是真缺口**：已补 `executor::restored_args_must_pass_declared_schema`（commit `4dc061e`）。
  项目方复验：摘掉校验 → `executor.rs:196` 变红；还原 → 5 passed。
- **M5 的保护点在 `reuse.rs`，不在 `pipeline.rs`**：摘除 `Engine::note_compaction` 里的
  `invalidate_stale_generations` **不会**让任何测试变红——它是内存清理；阻止复用的真正判据是
  `reuse.rs:140` 的 `record.prefix_generation != prefix_generation`，该判据有守卫（摘除必红）。
  原实施报告 §5.1 把前者列为安全负对照，表述不准，已更正。

### 7.2 外部客户端联调（真实 HTTP 进程，非 harness）

用外部 OpenAI 客户端（Python，两轮工具闭环）对 `serve` + `mini_upstream` 实测：

```text
修复前：client got {"receiver_phone":"[[MASK:PHONE:OZUSY72Q]]"}  → 客户端无法执行
根因  ：proxy.rs 的 policies 为空 → ClientArgsRestorer 对所有字段走 Forbidden
        → 恢复失败 → tools.rs:263 静默保留占位符（仅记审计）
实验  ：临时塞入 crm.push.receiver_phone=RestorePii 后，同一客户端拿到 "13800000002"，VERDICT PASS
```

**为什么测试没抓到**：`Harness` 自带 `seed_policies()`，所有 Engine 测试都在「已有策略」前提下跑；
serve 的装配层没有等价覆盖，A1/A2 的修复只在 Engine 层被验证过。

**影响**：不是泄露，是可用性硬伤——proposal 的核心主张（模型看不到原值、本地工具仍能正确执行）
在 serve 上只成立一半，且是静默降级。

### 7.3 修复：serve 工具策略装载入口（tasks 8.9）

| 改动 | 内容 |
| --- | --- |
| 新增 | `crates/proxy/src/policy.rs::parse_policy`（纯函数；未知键/未知取值/畸形 JSON 一律报错，4 条单测） |
| `proxy.rs` | `--tool-policy <file>` 与 `LDM_TOOL_POLICY`（二选一，同设即 exit 2）；读/解析失败 exit 2；未配置打印明确警告 |
| 测试 | `executor::policy_json_drives_client_arg_restore`（配置驱动恢复；`parse_policy` 恒返回空表时该测试在 `executor.rs:300` 变红） |
| 边界 | 未知策略值 / 双配置 / 文件不存在 → 均 `exit 2` 且错误信息定位到具体键；未配置 → 警告后正常监听 |

实测证据：

```text
policy_arg: ['--tool-policy', '.cli-runs\policy.demo.json']
round1 tool_call args: {"receiver_phone":"13800000002"}     ← 客户端可执行
upstream_rounds_with_plain_phone: []                        ← 上游两轮零明文
VERDICT: PASS
```

### 7.4 结论

serve 形态下的工具闭环（普通 PII 恢复）已可用；`AuthSlot` 仍失败关闭——serve 未装载凭据注册表，
凭据装载涉及密钥管理，保持为下一 change 的范围。门禁终值：`cargo test --workspace` 158 passed / 0 failed，
fmt 0、clippy 0、`openspec validate --strict` passed。

