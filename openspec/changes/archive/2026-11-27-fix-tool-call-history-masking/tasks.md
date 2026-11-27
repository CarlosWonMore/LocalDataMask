# Tasks

## 1. RED

- [x] 1.1 在 `crates/itest/` 增加 `assistant_tool_args_without_content_field_is_masked`：
      `messages[1]` 为 `{"role":"assistant","tool_calls":[{"id":"c1","type":"function",
      "function":{"name":"Write","arguments":"{\"content\":\"13800138000\"}"}}]}`（**无 content 字段**），
      断言脱敏后上游请求体不含 `13800138000`、含 `[[MASK:PHONE:`。
- [x] 1.2 增加 `assistant_tool_args_masking_is_idempotent`：同一手机号分别出现在
      「无 content 的 tool_calls」与「user 消息正文」里，断言两者产生**相同**占位符后缀。
- [x] 1.3 记录 1.1 / 1.2 运行失败输出与退出码（预期 exit 101，1.1 断言失败）。

## 2. GREEN

- [x] 2.1 `crates/codec-openai/src/openai.rs`：把 `let Some(content) = msg.get("content") else { continue }`
      改为 `if let Some(content) = msg.get("content")`，使 `tool_calls` 的处理独立于 `content`。
- [x] 2.2 `crates/codec-openai/src/anthropic.rs`：同样处理，去掉提前 `continue`，
      保持 `tool_use` / `tool_result` / 多模态分支行为不变。
- [x] 2.3 1.1 / 1.2 转绿；`cargo test --workspace` 全绿。

## 3. 边界与回归

- [x] 3.1 断言「带 content 的 assistant 消息」输出与修复前逐字节一致（可用现有夹具快照对比）。
- [x] 3.2 `tool` 角色消息结果路径不受影响（现有 `BlockKind::ToolResult` 测试保持绿）。

## 4. 变异负对照

- [x] 4.1 把 `if let` 改回 `let ... else { continue }` → `assistant_tool_args_without_content_field_is_masked` 必须变红。
- [x] 4.2 去掉 `ToolCallArgs` 分支 → 同一测试必须变红。
- [x] 4.3 每项还原后校验 md5 一致并复跑全量。

## 5. 端到端

- [x] 5.1 `python tools/agent-interop/tool_loop_test.py` 正向用例 `plain` 为空数组（修复前为 `['13800138000']`）。
- [x] 5.2 该脚本的负对照仍按预期失败（不配策略时参数保持占位符），确认修复没有改变恢复语义。

## 6. 文档与校验

- [x] 6.1 `docs/implementation-report.md` 追加本节：根因、影响面、为什么既有测试没抓到。
- [x] 6.2 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
      `openspec validate fix-tool-call-history-masking --strict` 全部通过。

## 7. 实施与核验记录（2026-11-27）

### 7.1 RED（实施侧，CLI 派发）

```text
cargo test -p ldm-itest assistant_tool_args_   exit=101  0 passed / 2 failed
  assistant_tool_args_without_content_field_is_masked  @ e2e.rs:151
  assistant_tool_args_masking_is_idempotent            @ e2e.rs:198
```

失败证据原文：`arguments` 仍为 `"{\"file_path\":\"a.txt\",\"content\":\"13800138000\"}"`；
幂等用例里 user 正文已变成 `[[MASK:PHONE:BMHYOTTW]]`，而 assistant 的 arguments 仍是明文。

### 7.2 GREEN（项目方独立复跑）

```text
cargo fmt --all -- --check                              EXIT=0
cargo clippy --workspace --all-targets -- -D warnings   EXIT=0
cargo test --workspace                                  187 passed / 0 failed   EXIT=0
```

改动实质（`git diff -w`）：两份文件各只有两处——`let ... else { continue }` 改为
`if let Some(content)`，以及补一个闭合花括号。`tool_calls` / `tool_use` 分支一字未改。

### 7.3 变异负对照（项目方独立执行，逐项还原 + md5）

| 摘除 | 结果 |
| --- | --- |
| 恢复 `let ... else { continue }` | 红：`e2e.rs:151` 与 `e2e.rs:201`，exit=101，0 passed / 2 failed |
| `tool_calls` 键改为不可能命中的名字（等价摘除 ToolCallArgs 登记） | 同上，两条均红 |

两项还原后 md5 均为 `c090e86f2c4662f8ba1ca5d1be5ff683`，与基线一致。

### 7.4 端到端（真实 CodeBuddy，项目方执行）

```text
正向（--tool-policy Write.content=pii）:
  records=2  masks=3  plain=[]        ← 修复前 plain=['13800138000']
  文件内容: '13800138000'             ← 客户端拿到可执行参数
负对照（不配 --tool-policy）:
  records=1  masks=1  plain=[]
  文件内容: None（客户端拿不到可执行参数，未执行工具）
工具闭环成立：参数恢复是代理做的
```

`masks` 由 2 增至 3，多出的一项正是第二轮历史 tool_call 的参数——修复前它被跳过。

### 7.5 核验中踩到的一个坑（记录，避免复发）

首次跑端到端仍报泄露，原因不是修复失败，而是 `target/debug/localdatamask-proxy.exe`
仍是 16:22 的旧构建（`cargo test` 只编测试目标）。重新 `cargo build` 后转绿。
已在 `tools/agent-interop/tool_loop_test.py` 里加自动构建步骤，避免再次用过期二进制下结论。

### 7.6 与任务的偏差

- 3.1「带 content 时输出逐字节一致」没有单独的字节级断言，由 187 项全量回归覆盖
  （既有请求脱敏测试的输入均带 content，全部保持绿）。如实记录，不声称做了没做的事。
