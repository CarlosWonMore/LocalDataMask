# Spec Delta

## Purpose

把「工具定义里出现明文秘密即配置错误」从只认高熵凭据，扩展到按键名判定。
工具定义是长期随每次请求发送的配置，不是业务数据；在此处出现密码或令牌，
既不能靠可逆占位符掩盖，也不能靠缓存前缀继续外发。

## ADDED Requirements

### Requirement: 工具定义中的键名秘密属于配置错误

系统 SHALL 在转发前扫描工具定义中的字符串内容；检出键名规则命中的明文秘密时，
MUST 拒绝该请求并给出不含原值的错误，MUST NOT 用可逆占位符替换后继续发送。

#### Scenario: 工具默认值含明文密码

- **WHEN** 工具定义的某字段默认值或示例中出现 `"password": "hunter2"` 或 `password=hunter2`
- **THEN** 系统拒绝该配置，审计记录阻断事件，错误信息不含 `hunter2`

#### Scenario: 工具 Schema 只声明字段名

- **WHEN** 工具定义仅包含 `properties.password.type = "string"` 这类结构声明，不含具体值
- **THEN** 系统逐字节保留工具定义并正常转发

#### Scenario: 工具定义含高置信度凭据

- **WHEN** 工具描述中出现 `sk-`、`ghp_`、`AKIA` 等已支持的高置信度凭据形态
- **THEN** 系统仍按既有规则拒绝该配置，行为较本变更前不变
