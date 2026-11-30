# 设计：add-keyed-context-rules

## 1. 为什么是「键名容器」而不是更多正则

值形态规则的前提是「敏感值自身可识别」。密码、口令、令牌、院内编号恰恰不满足：
形态任意，越随机越不可识别。唯一稳定信号是**上下文标签**。

因此本设计把规则分两类，且顺序固定：

1. **容器规则（本 change）**：先按标签找到「标签→值」的完整跨度，整值遮蔽。
2. **形态规则（既有）**：在容器之外按值形态检测。

容器优先不是风格选择，是安全判据：`病历号13800900000` 若先跑手机号规则，产出的是
错误的类型与错误的恢复语义（Pii 手机号 vs 病历号），并且遮蔽跨度只有值的一部分。
先定容器，形态规则在容器内不再介入。

## 2. 算法

### 2.1 扫描顺序

```
detect(view, opts):
  1. protected = 合法占位符跨度            // 既有，不动
  2. keyed     = scan_keyed(text)          // 新增：容器跨度（互不重叠，左到右最长匹配）
  3. cursor 循环：
       if cursor 落在 protected: 跳到区尾
       if cursor 落在 keyed:     产出容器实体，跳到容器尾
       else:                     match_at(形态规则)；命中则产出并前进
```

容器跨度与保护区都按「区间集合」处理，两者可以共存：占位符内部不产出容器，容器内部不产出占位符。

### 2.2 标签归一化

比较前对标签做归一化，**只用于比较，输出不改写标签原文**：

- 去掉 `` ` `` `_` `-` `.` 空格（含全角空格，归一化视图已折叠）；
- 转小写；
- 剩余字符原样比较。

于是 `api_key` / `apiKey` / `API-KEY` / `api key` 均归一为 `apikey`。
中文标签不做大小写与分隔符处理（`密码` 与 `密 码` 视为不同，避免跨词误命中）。

### 2.3 标签清单（v2 固定）

**Secret（`EntityClass::TransportSecret`）**

中文：`密码` `口令` `密钥` `秘钥` `私钥` `令牌`
英文键名：`password` `passwd` `pwd` `passphrase` `secret` `clientsecret` `apikey`
`accesskey` `secretkey` `privatekey` `token` `accesstoken` `refreshtoken` `authtoken`
`bearer` `authorization` `credential` `credentials`

**Mrn（`EntityClass::Pii`）**

中文：`病历号` `病案号` `门诊号` `住院号`
英文键名：`mrn` `medicalrecordnumber` `patientid`

**VisitNo（`EntityClass::Pii`）**

中文：`就诊号` `就诊编号` `挂号号`
英文键名：`visitno` `visitid` `visitnumber` `encounterid`

清单是 `const` 表，随 `DETECTOR_VERSION` 变化；不做运行时可配置。

### 2.4 两种形态的匹配规则

**结构化形态**（在 JSON 文本里出现，即 `function.arguments`、`tool_use.input` 序列化文本、
tool 结果 JSON、用户手写 JSON）：

```
"key" <ws> : <ws> "value"      -> 字符串值，遮蔽 value 内部（不含引号）
"key" <ws> : <ws> <number>     -> 数字值，遮蔽整个字面量，from_number_literal = true
```

- `key` 必须被双引号包裹（JSON 键），按 2.2 归一化后比较；
- `value` 允许空串 → **跳过**（无信息，不遮蔽）；
- `value` 含 `\` 转义时，只遮蔽到转义符之前，剩余部分按文本形态再判一次（避免产出半个转义）；
- `true` / `false` / `null` / 对象 / 数组 → 跳过（无秘密信息，或由内部标签递归命中）。

**文本形态**（普通消息、中文自然语言）：

```
<label> <ws> [:=] <ws> <value>
<中文标签> <value>                // 无分隔符黏连，医疗写法常见
```

- `label` 前必须是边界：行首、空白、或非标识符字符（避免 `mypassword=` 命中）；
- `value` 字符集 `[A-Za-z0-9_-]`，长度 **≥ 4**；遇到其他字符即结束；
- 分隔符可选，但**若存在分隔符，允许值含 `.` 与 `@`**（邮箱/域名型口令），仍以空白与中文为界；
- 无分隔符形态只对**中文标签**启用（`口令syn-pw-001`），英文标签必须带分隔符
  （否则 `password is hunter2` 会把 `is` 当值，或 `token expired` 误命中）。

### 2.5 值归一化与 token

- `Secret`：值去首尾空白后作为归一化输入；
- `Mrn` / `VisitNo`：去首尾空白 + 转大写（`syn-mrn-100001` 与 `SYN-MRN-100001` 同 token）；
- 依赖既有 `TokenDeriver`，同值同类型同 scope 得到同一 token。

### 2.6 数字值

结构化形态的裸数字（`"password": 123456`）沿用既有 `from_number_literal` 通道：
`mask()` 输出带引号的字符串占位符，补丁覆盖完整字面量 span，恢复时按原类型回转。
`Mrn` 的 `病历号13800900000` 是**文本数字**而非 JSON 数字，按普通文本跨度处理，不置该标记。

### 2.7 类型标签的命名约束

`EntityType::tag()` 同时是占位符标签和**评测器的预测类型名**，两条链路对它有硬约束：

1. `placeholder::parse` 只接受 `VALID_TYPE_TAGS` 白名单内的标签，新增变体必须同步该常量；
2. `PLACEHOLDER_MAX_LEN` 隐含 **标签最长 8 字符**，`VISIT_NO` 正好 8，不可再加长；
3. 评测器用 `tag()` 与金标类型名逐字比对，因此标签必须等于数据集里的类型名。

由此确定：`SECRET` / `MRN` / `VISIT_NO`。数据集原 `PASSWORD` 需改名为 `SECRET`（见 proposal）。
不做「检测器标签迁就旧金标名」的选择，否则一个被遮蔽的 API Key 会显示成 `PASSWORD`，
运维与审计都会误读。

## 3. `Secret` 的 vault 登记：sealed

### 3.1 问题

既有 `mask()` 对非凭据类型统一走 `entry_from_entity()`，把 `raw` 原值写入 `VaultEntry`。
对密码而言，这等于把明文密码留在代理进程内存里，且能被 `deny_secrets = false` 的路径解析出来。

「不恢复」不能只靠调用方记得传 `deny_secrets`。要在数据结构上做不到。

### 3.2 方案

`VaultEntry` 增加 `sealed: bool`：

- `Secret` 实体登记时 `sealed = true`、`raw = Zeroizing::new(Vec::new())`、
  `normalized = HMAC(keys, "sealed-entry" || type || value)`；
- 非 `Secret` 实体 `sealed = false`，行为不变。

唯一性检查仍有效：`bind` 比较 `normalized`，摘要相同即同值，摘要不同即碰撞 —— 语义不变，
但不持有原值。

所有恢复入口（`TextRestore`、`ClientArgsRestorer`、`RehydrateResolver`、快照导出）遇
`sealed = true` 返回 `MaskError::CredentialPolicyDenied { reason: "keyed-secret-sealed" }`，
**不返回空串**：空串会让下游把秘密字段静默清空，掩盖配置错误。

### 3.3 为什么不用「不登记」

不登记则占位符不合法，下一次幂等脱敏会把它当普通文本重扫，也无法在审计里区分
「这是我自己产出的 sealed 占位符」与「模型编造的假占位符」。

## 4. 版本升级

`DETECTOR_VERSION: 1 -> 2`，`rules_checksum()` 同步更新。

连带影响，实施时必须逐项处理：

1. `TokenScope.policy_namespace = l0-d2-n1-p1`，**所有占位符 token 重算**；
   源码与 fixtures 里断言精确占位符的测试需要更新期望值。
2. `SECURITY_FIX_RELEASES` 已含 `2`：从 v1 记录升级时 `UpgradeMode::Routine` 也强制重扫。
   现有「安全修复升级」测试用 `bump_detector_revision(2)` 模拟更高版本，需改为 `3`。
3. `DetectorVersions.detector` 出现在审计事件与评测报告，相关快照断言同步更新。
4. 评测数据集 `created_with.detector_revision` 更新为 2。

不复用 v1 结果是刻意设计：v1 对密码完全无感知，其脱敏输出里仍含原文，
任何复用都是把漏检结果继续发给上游。

## 5. 与工具调用语义的交互

| 场景 | 行为 |
| --- | --- |
| 模型在工具参数回传 `[[MASK:SECRET:...]]` | 客户端与代理两条路径均拒绝整次调用；理由 `keyed-secret-sealed` |
| 模型在工具参数回传 `[[MASK:MRN:...]]`，字段策略为 `pii` | 恢复原值后执行 |
| 同上但字段未声明 | 拒绝整次调用（既有失败关闭语义，非本 change 新增） |
| 模型在普通回复里输出 `[[MASK:SECRET:...]]` | 文本回填拒绝，不得把密码写进面向用户的回答 |
| 工具定义含 `password=...` 或 `"password": "..."` 明文 | `ConfigSafetyError`，请求不转发 |

第一版 `Secret` 没有「显式允许恢复」的开关。业务上需要把密码交给下游时，
正确做法是注册凭据并用 `cred/<tenant>/<name>` 引用，不是让模型搬运明文。

## 6. 误报与代价（明确接受）

| 输入 | 行为 | 代价 |
| --- | --- | --- |
| `"token": "expired"` | 遮蔽 | 模型看不到状态字面量；审计可按标签定位 |
| `"authorization": "Bearer xxx"` | 遮蔽整值 | 需要 header 透传的工具须改用凭据引用 |
| `"patient_id": "P0001"` | 遮蔽 | 工具须声明 `pii` 字段策略才能执行 |
| `口令错误` | 不命中（中文不进值字符集） | 无 |
| `mypassword=hunter2` | 不命中（前边界不是标识符边界） | 漏检；接受，避免误伤变量名 |

不引入「常见状态词黑名单」：黑名单可被绕过（把密码设成 `expired` 即漏检），
且让规则从「按上下文」退化为「按猜测」。

## 7. 风险与缓解

| 风险 | 缓解 |
| --- | --- |
| 容器规则吞掉过宽跨度 | 值字符集限制 + 长度下限 + 边界要求；变异负对照要求「去掉优先级必红」 |
| 中文标签误伤正常语句 | 值必须落在 `[A-Za-z0-9_-]{4,}`，中文语境（`口令重置`）天然不命中 |
| 版本升级导致大量测试红 | 先升版本、再统一跑全量，把「精确占位符断言」逐项改为形状断言或新期望值 |
| sealed 破坏既有 vault 唯一性语义 | 摘要比较与值比较等价（同值同摘要），碰撞检测保留 |
| 评测集重生成把复核状态打回 pending | 重跑 `gen_smoke.py` 后立即重新复核并更新 `review.json` |

## 8. 备选方案与否决理由

- **在协议层按 JSON 键名处理（Node 层）**：`function.arguments` 是字符串节点，内部结构未解析；
  若二次解析，补丁坐标需重新映射回原字节，且跨协议要写两套。文本层正则对
  `arguments` / `tool_use.input` / 工具结果 / 用户手写 JSON 一视同仁，否决 Node 层方案。
- **把密码归 `Pii` 以便恢复**：等于把密码交给模型上下文，与本项目目标相反，否决。
- **把 `Mrn` 也归 `TransportSecret`**：病历号是业务必需标识，模型需要它做推理；
  不可恢复会让大量医疗工具不可用，否决。
- **用 `POLICY_VERSION` 承载本变更**：策略版本表示回填权限/阻断规则，规则集变更属检测器版本，否决。
