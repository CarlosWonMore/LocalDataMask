# LocalDataMask

面向 AI Agent 的本地可逆数据脱敏内核。它坐在 Agent 与模型之间，把敏感信息换成可还原的占位符，
并在模型答复回到客户端之前原样还原——全程不上传原文，且不破坏上游的前缀缓存。

## Language

**前缀区（Prefix Zone）**：
一次请求中已发出过、后续轮次逐字节复用的部分，包含 tools、system 与历史消息。
_Avoid_: 缓存区、稳定区

**增量区（Delta Zone）**：
本次请求新增、尚未发送过的部分，包含本轮新消息与最新的工具结果。
_Avoid_: 可变区、新内容

**脱敏（Mask）**：
把敏感片段替换为类型化占位符的纯函数操作。同一输入在同一作用域内永远得到同一输出。
_Avoid_: 打码、遮蔽、redact

**回填（Rehydrate）**：
把模型输出中的占位符换回原始值的操作，必须跨流式分块正确工作。
_Avoid_: 还原、解密、de-anonymize

**占位符（Token）**：
脱敏产生的形如 `<PERSON_a3f2b1c4>` 的标记。由实体类型与值派生后缀构成，不含原始值。
_Avoid_: 标记、掩码、placeholder

**保险库（Vault）**：
保存 占位符 → 原始值 映射的组件。它等价于明文，按最高敏感级对待。
_Avoid_: 映射表、字典、cache

**缓存护栏（CacheGuard）**：
判定本次请求应走 追加 / 抢救 / 重建 哪条路径，并记录缓存失效事件的组件。
_Avoid_: 缓存管理、cache manager

**抢救（Salvage）**：
客户端改写历史后，通过重跑脱敏并与上次结果求最长公共前缀，尽量保住已缓存部分。
_Avoid_: 恢复、recover、fallback

**防腐层（Anti-Corruption Layer）**：
把厂商传输格式与内核自有模型隔离开的编解码层，保证内核不认识任何厂商的 JSON 结构。
_Avoid_: 适配层、网关层、middleware

**档位（Tier）**：
按机器能力与检测需求预置的四组检测器组合：`rules` / `ner-lite` / `ner-full` / `max`。
_Avoid_: 模式、profile、level

**拒绝放行（Fail-closed）**：
检测或脱敏链路异常时拒绝发送请求，而不是把原文转发出去。
_Avoid_: 失败降级、fail-open
