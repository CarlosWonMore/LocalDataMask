# 设计：add-anthropic-input-object-keyed-rules

## Context

动机见 `proposal.md`。当前实现的相关事实（全部经代码核实）：

- `crates/codec-openai/src/anthropic.rs` 的 `collect_input_leaves` 把 `tool_use.input` 逐叶子拆块，
  每块只携带 `Node.decoded`（值文本）。键在 `Member.key` 里存在，但**没有传给任何下游**。
- `crates/detector-rules/src/lib.rs` 的 `detect()` 只接受一段文本，靠 `scan_keyed` 在文本内找
  「标签 → 值」跨度。值文本里没有键，所以对象成员形态无从命中。
- `json_span` 解析时对**转义键名直接报错**（`reason: "escaped object keys unsupported"`），
  因此 `Member.key` 恒为字面量 UTF-8，无需再解码——这是本次能安全使用原始键的前提。
- `content_identity` 的哈希输入是 `domain || kind || role || raw`。同一 `tool_use.input` 内两个值相同的
  成员（`{"password":"x","note":"x"}`）在 `kind`、`role` 上都相同，身份**必然碰撞**。

## Goals / Non-Goals

**Goals**
- 让「键 + 值」作为一组上下文抵达检测逻辑，且不破坏既有的字节级补丁机制。
- 复用身份能区分同对象内的不同成员键。
- 版本升级按既有安全升级判据处理。

**Non-Goals**（设计层面额外边界，不含 proposal 已列的非目标）
- 不为键名规则引入第二条独立扫描器：结构化成员与文本形态必须共用同一清单与同一归一化。
- 不改 `NormalizedView`：成员值仍走既有的「归一化视图 → map_back → raw 补丁」链路。
- 不把键写进检测文本：键是元数据，进入文本会污染偏移并可能触发误命中。

## Decisions

### D1：块携带成员键，而不是把键拼进检测文本

`WireBlock` 增加 `member_key: Option<&'a str>`；`collect_input_leaves` 在遍历对象成员时把 `m.key` 填进去。

- **为什么不拼文本**：拼成 `"password":"hunter2"` 需要重新构造文本，检测出的跨度是合成坐标，
  必须再映射回合成的 raw，而补丁最终要落到**原始 buffer**。凭空多一层坐标换算，且键序/空白一旦不同就错位。
- **为什么不复用 `scan_keyed`**：成员边界已知（`Member.value.span`），再扫一遍是重复劳动，
  且 `scan_keyed` 的值字符集约束是为「边界未知」设计的，对已知边界反而会误拒合法值（如含空格的密码）。
- **备选（否决）**：在 `role` 里编码键（`role = Some(key)`）。`role` 参与身份哈希且语义是 user/assistant，
  混用会让审计与角色相关逻辑读出错值。

### D2：检测器新增成员入口，内部复用既有三类助手

```
detect_member(view, key: Option<&str>, opts) -> Vec<Entity>
  key 为 None        → 委托 detect(view, opts)          // 其余块形态逐字节不变
  view 含合法占位符   → 返回空                          // 幂等：成员值是占位符时不重遮
  归一化(key) 命中清单 → 单个实体，跨度 = 整个值          // 容器优先
      类型经 classify_keyed_value 让渡（与文本形态一致）
      值经 normalize_entity_value 归一化（SECRET 只 trim）
  未命中             → 委托 detect(view, opts)          // 退回值形态规则
```

三类既有助手直接复用：`keyed_kind`/`normalize_key_label`（清单与归一化）、`classify_keyed_value`（凭据让渡）、
`normalize_entity_value`（类型归一化）。**不新增清单、不新增归一化实现**——规格里「键名清单与文本形态同源」
这条要求的实现方式就是物理上只有一份。

占位符短路是硬要求：`[[MASK:SECRET:xxxxxxxx]]` 的值若被判成「键命中」，第二次进入时会被再遮一层，
破坏幂等（对应 masking-core「已脱敏文本再次进入」）。

### D3：复用身份纳入成员键

`content_identity(keys, visibility, kind, role, member_key, raw)`，键以一个显式分隔符并入哈希输入。
`check` 与 `record` 同步加参，pipeline 两处调用点透传 `block.member_key`。

- **不这么做的后果**（可复现）：`{"password":"x","note":"x"}` 中 `note` 成员先登记，
  `password` 成员随后命中复用 → 直接拿到**未脱敏**的 `x`，等于规则被复用机制绕过。这是安全缺陷，不只是正确性问题。
- **备选（否决）**：把键拼进 `raw` 再算身份。可算，但 `raw` 的语义是「块的真实内容」，
  混入元数据后 `record` 落盘的 `masked_raw_bytes` 与身份输入不再是同一对象，日后极易读错。

### D4：版本 2 → 3，且 3 计入 `SECURITY_FIX_RELEASES`

v2 记录对对象成员形态完全无感知，其 `masked_raw_bytes` 里仍是明文。判据与 v1→v2 同源：
**漏检版本的结果不得复用**。`crosses_security_fix` 已能处理任意区间的跨越，无需改逻辑。

连带：`rules_checksum()` 加入成员形态描述；`policy_namespace` 随 `DETECTOR_VERSION` 重算，全部 token 变化。

### D5：`tool_result.content` 的对象形态按防御性覆盖处理

Anthropic 文档里 `tool_result.content` 是 `string | Array<TextBlock|ImageBlock>`，对象**不是合法形态**。
但当前实现对非 Str/Array 的 `content` 走 `_ => {}` 静默丢弃——一个不合规的客户端形状会变成**完整漏检通道**。
设计上按「未知形状失败关闭」处理：`content` 是对象时，用同一套成员提取处理其成员。

这是防御性覆盖，不是规格强制的协议形态；对应测试标注为「不合规形状也不得成为漏检通道」。

## 与规格的对应（验证缝隙）

| 规格 | 验证缝隙 |
| --- | --- |
| protocol-codec「对象成员的键名上下文参与判定」 | itest anthropic 新测：`mask_request` 后上游 body 零明文、键与其余字节不变 |
| protocol-codec「对象成员键未命名单」 | 同上，断言 `note` 成员逐字节不变 |
| protocol-codec「对象成员块的边界与键不作为数据」 | 键是手机号形态的成员不被改写；审计事件不含键 |
| masking-core「结构化成员的键名识别」 | detector 单测：`detect_member` 命中/未命中/回落三条 |
| masking-core「键名清单与文本形态同源」 | 既有 K3 覆盖归一化；新增测试对同一标签比对两入口结果一致 |
| masking-core「对象成员的数值密码」 | detector 单测断言 `from_number_literal`，e2e 断言 wire 仍是合法 JSON |
| cache-reuse「相同值位于不同成员键」 | reuse 单测：两成员身份不同；负对照证明不复用未脱敏字节 |

## Risks / Trade-offs

- **token 全量重算导致大面积测试期望更新** → 既有做法（改期望值、不降断言强度）沿用；
  用 `git diff` 逐条核对，禁止整文件重写。
- **复用身份加参影响 4 个函数签名与全部调用点** → 编译期穷尽驱动，无 `_ =>` 兜底；
  单测覆盖「键不同则身份不同」。
- **成员值含空格等文本形态不允许的字符** → 已知边界路径不受 `scan_text_value` 的字符集约束影响，
  这是 D1 的收益；测试显式覆盖含空格密码。
- **嵌套对象的成员键只看直接键**（`payload.password` 的键是 `password`，路径另存） → 与文本形态语义一致，
  路径不参与匹配；若日后要按路径匹配，属新需求。
- **SSE 流式路径不覆盖** → 参数是增量字符串，键上下文在拼接完成前不可判定；proposal 已列为非目标。

## Migration Plan

1. 版本号升到 3 后，`SECURITY_FIX_RELEASES` 含 3，旧记录在**任何** `UpgradeMode` 下都 Blocked，无需人工介入。
2. 部署顺序无要求：单进程内版本常量与代码同时生效。
3. **回滚**：revert 后版本号回到 2，此时库中存在的 v3 记录比当前版本「更新」，
   `SecurityFix` 分支判定为不跨越（`from < r && r <= to` 不成立）→ 复用旧记录。
   因此回滚**必须**同时 `admin_rescan` 清域，否则会复用到含成员键判定的结果。此约束写进 tasks 的回滚项。

## Open Questions

（无。影响规格或任务拆解的未知项已在本文件内决定。）
