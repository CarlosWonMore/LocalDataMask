//! 作用域模型（design.md §2）：三类作用域相互独立。

/// Token 派生命名空间：决定同值是否生成同 token。
/// 在固定租户 + 客户端 + 策略命名空间下跨请求稳定（不随会话变化）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TokenScope {
    pub tenant: String,
    pub client: String,
    pub policy_namespace: String,
}

impl TokenScope {
    pub fn new(
        tenant: impl Into<String>,
        client: impl Into<String>,
        ns: impl Into<String>,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            client: client.into(),
            policy_namespace: ns.into(),
        }
    }
    /// 带域分隔的规范编码，作为密钥派生输入。
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = b"token-scope:v1".to_vec();
        for part in [&self.tenant, &self.client, &self.policy_namespace] {
            out.push(0x1f);
            out.extend_from_slice(part.as_bytes());
        }
        out
    }
}

/// 稳定会话身份：只有显式可信的标头才能构成。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustedSession {
    pub tenant: String,
    pub client: String,
    /// 标头类型（归一化小写名）
    pub header_type: String,
    /// 标头值；当标头承载 API Key 时，此处存放的是带域分隔的 HMAC 指纹，
    /// 绝不保存原始 Key（session-isolation 规格 + 4.1 测试验证）。
    pub value_key: String,
}

impl TrustedSession {
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = b"trusted-session:v1".to_vec();
        for part in [
            &self.tenant,
            &self.client,
            &self.header_type,
            &self.value_key,
        ] {
            out.push(0x1f);
            out.extend_from_slice(part.as_bytes());
        }
        out
    }
}

/// StateScope：能否读取跨请求前缀/分段记录。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StateScope {
    Trusted(TrustedSession),
    Request(String),
}

impl StateScope {
    pub fn is_trusted(&self) -> bool {
        matches!(self, StateScope::Trusted(_))
    }
}

/// VaultVisibility：token 可解析到哪个原值集合。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VaultVisibility {
    Trusted(TrustedSession),
    Request(String),
}

/// 请求级作用域（每个请求的三件套）。
#[derive(Debug, Clone)]
pub struct RequestScope {
    pub token: TokenScope,
    pub state: StateScope,
    pub vault: VaultVisibility,
}

/// 回填恢复目标：权限按目标区分（masking-core §普通回填 / credential-execution §禁止普通展开）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RestoreTarget {
    /// 回给本地客户端的下行文本
    ClientText,
    /// 工具执行的指定字段（携带工具名与字段路径）
    ToolField { tool: String, field_path: String },
    /// 审计/内部处理，永不展开秘密
    Internal,
}
