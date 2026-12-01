# Spec Delta

## MODIFIED Requirements

### Requirement: Content block 内容身份
系统 SHALL 以文本块、工具调用块、工具结果块和多模态块为独立复用单元，并将隔离命名空间、块类型、角色及原始精确内容纳入内容身份。当块属于结构化对象的成员时，内容身份 SHALL 额外纳入其成员键，使键不同的两个成员不构成同一复用单元。哈希 SHALL 采用抗碰撞且按隔离域区分的计算方式。

#### Scenario: 相同文本位于不同角色
- **WHEN** user 与 assistant 块包含相同原始文本
- **THEN** 系统不得仅凭文本哈希把二者视为同一复用单元

#### Scenario: 相同内容位于不同隔离域
- **WHEN** 两个不同 vault 可见范围包含相同原始块
- **THEN** 系统不得跨范围读取对方的 `masked_bytes` 或映射

#### Scenario: 相同值位于不同成员键
- **WHEN** 同一对象内 `{"password":"x"}` 与 `{"note":"x"}` 的值字节完全相同
- **THEN** 系统不得把两个成员视为同一复用单元，键名命中结果不得被另一成员的记录复用
