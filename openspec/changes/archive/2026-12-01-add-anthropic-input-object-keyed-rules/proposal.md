# Proposal

## Why

Anthropic `/v1/messages` 请求里，`tool_use.input` 是 **JSON 对象**，而键名规则需要「标签 + 值」同处一段文本。
当前 codec 把 `input` 逐叶子拆成独立块（`collect_input_leaves`），每个叶子的检测文本**只有值、没有键**，
于是 `{"password":"hunter2"}` 这个最常见的密码载体形态在上游请求里**原样外发**。

已用探针实测确认（临时测试，运行后已删）：

```
请求：{"type":"tool_use","input":{"password":"hunter2","account":"a"}}
上游：{"type":"tool_use","input":{"password":"hunter2","account":"a"}}   ← LEAKED = true
```

`docs/implementation-report.md` §4.5 已把该缺口记为已知限制；`e2e::e2` 只能靠「把结构化键值塞进序列化 JSON 字符串」
绕过它。也就是说：**同一份数据换个载体就漏**，这是安全缺口而不是便利性问题。add-keyed-context-rules 归档时
明确要求「另立 change 做 codec 层块粒度设计」——即本次。

## What Changes

- **块粒度从「叶子」升到「对象成员」**：`tool_use.input` 的每个成员（键 + 值）产出一个带**成员键**的块，
  而不是只把值当独立文本块。键不进入检测文本（键不是数据），但作为**上下文**随块一起传给检测器。
- **检测器新增「结构化成员上下文」入口**：给定 `(key, value)` 时，先按键名归一化判断是否命中键名清单，
  命中则整值遮蔽；未命中再退回按值形态规则检测。该入口与既有「文本内找容器」路径**互不复用逻辑**，
  因为输入形态不同（一个已知边界、一个需要扫描）。
- **`WireBlock` 增加成员键字段**：`member_key: Option<&'a str>`。只有 `ToolCallArgs` 的成员块会填，
  其余块（Text / ToolResult / Multimodal）保持 `None`，行为逐字节不变。
- **复用身份纳入成员键**：`content_identity` 把 member_key 并入哈希输入，否则
  `{"password":"x"}` 与 `{"note":"x"}` 会被判成同一复用单元，凭旧记录跳过检测 → 漏检复发。
- **`DETECTOR_VERSION 2 -> 3`**，并把 3 加入 `SECURITY_FIX_RELEASES`：v2 记录对对象成员形态无感知，
  其 masked 字节仍含明文，跨版本必须重扫（与 v1→v2 的判据同源）。
- **`tool_result.content` 的对象形态同样覆盖**：当前只处理字符串与 `{type:"text"}` 数组，
  本次为对象成员形态补齐同一路径。

## Capabilities

### New Capabilities

（无。本次不引入新能力，改的是既有能力的覆盖范围。）

### Modified Capabilities

- `protocol-codec`：「Anthropic 请求脱敏」由「`tool_use.input` 的每个字符串叶子」放宽为
  「`tool_use.input` 的每个**成员**（含键上下文）」，新增对象成员形态的验收场景。
- `masking-core`：「键名上下文识别与整值遮蔽」的识别输入由「文本内扫描」扩展出
  「已知边界的结构化成员」这一形态；新增对应场景与负例。
- `cache-reuse`：「Content block 内容身份」的组成要素增加「成员键」，新增场景证明键不同的两块不被判为同一单元。

## Impact

**代码**
- `crates/codec-openai/src/openai.rs`：`WireBlock` 增字段。
- `crates/codec-openai/src/anthropic.rs`：`collect_input_leaves` 改为产出带 member_key 的成员块；
  `tool_result` 对象形态补路径。
- `crates/detector-rules/src/lib.rs`：新增结构化成员入口；`DETECTOR_VERSION` 与校验和。
- `crates/store-memory/src/reuse.rs`：`content_identity` 与 `check`/`record` 传 member_key。
- `crates/proxy/src/pipeline.rs`：块循环把 member_key 传给检测器与复用层。

**测试影响（已知且可预期）**
- 所有产出占位符的测试：因 `DETECTOR_VERSION` 进 `policy_namespace`，token 全部重算。
  既有做法是「改期望值、不降断言强度」，本次沿用。
- `e2e::e5_v1_record_rebuilt_under_routine` 的版本链需要补 v2→v3 一段。

**兼容性**
- 上游 wire 字节：除被新规则命中的对象成员外**逐字节不变**（键序、转义、空白都不动）。
- 客户端可见行为：新命中的 `SECRET` 不可恢复（sealed），这是刻意的安全边界；
  需要可恢复的凭据请走 `cred/<tenant>/<name>` 引用。

**非目标**
- 不做 `username`/`IP`/`NAME`/`DIAG` 的键名支持（设计明确不做）。
- 不改 Anthropic 的 SSE 路径：流式参数增量是 `partial_json` 字符串，键名上下文在拼接完成前不可判定，
  本次只覆盖非流式的完整对象。
- 不做 Node 层或客户端侧方案（design §8 已否决）。

**回滚**
- 单次 revert 即可：`member_key` 为 `Option`，置 `None` 时全链路回到 v2 行为；
  版本号回退会让 v3 记录变成「未来版本」，需要 `admin_rescan` 清域。建议回滚时一并清域。

**安全边界**
- 键名清单仍是编译期常量，MUST NOT 运行时配置。
- 成员键只用于匹配，不进检测文本、不进审计；进入复用身份哈希是必要的（见上）。
- 本次不引入任何第三方依赖。
