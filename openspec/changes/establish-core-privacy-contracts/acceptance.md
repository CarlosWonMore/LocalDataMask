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
