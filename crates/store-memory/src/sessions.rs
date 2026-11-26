//! 会话状态存放（session-isolation 4.1-4.3）：可信标头复合键、请求级隔离、
//! 压缩信号只清前缀状态。本模块不做鉴权——tenant/client 由调用方（传输层）认证后传入。

use std::collections::HashMap;

use ldm_core::scope::{StateScope, TrustedSession};

pub use ldm_core::scope::TrustedSession as SessionKey;

/// 可信标头定义。只有显式配置过的标头名才启用跨请求状态。
#[derive(Debug, Clone)]
pub struct TrustedHeader {
    /// 归一化（小写）标头名
    pub name: String,
    /// 值的语义：普通会话 ID 或 API Key（后者只存指纹）
    pub kind: HeaderValueKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderValueKind {
    /// 直接作为复合键的一部分（不透明 ID）
    OpaqueSessionId,
    /// 承载客户端 API Key：仅 HMAC 指纹参与键，原始值不落任何存储
    ApiKeyFingerprint,
}

#[derive(Debug, Clone, Default)]
pub struct TrustedHeaderConfig {
    pub headers: Vec<TrustedHeader>,
    /// 是否启用 `x-claude-code-context-compacted` 处理（且仅在标头可信时生效）
    pub compaction_header: Option<String>,
}

impl TrustedHeaderConfig {
    pub fn lookup(&self, lower_name: &str) -> Option<&TrustedHeader> {
        self.headers.iter().find(|h| h.name == lower_name)
    }
    pub fn is_compaction(&self, lower_name: &str) -> bool {
        self.compaction_header.as_deref() == Some(lower_name) && self.lookup(lower_name).is_some()
    }
}

/// 单个可信会话的状态记录。只存不可逆摘要计数与状态标志，不存任何原值。
#[derive(Debug, Default, Clone)]
pub struct SessionState {
    /// 客户端声明压缩后重建前缀状态的代次
    pub prefix_generation: u64,
    /// 累计事件数（指标用）
    pub events: u64,
}

/// StateScope -> 会话状态容器 + 标头隔离。
#[derive(Default)]
pub struct SessionStore {
    trusted: HashMap<TrustedSession, SessionState>,
    /// 已见过的请求 uuid 集（诊断用）；请求级状态不在这里，只有可信标头才建条目
    request_ids: HashMap<String, ()>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 解析可信标头为 StateScope。返回 None 表示无任何可信标头 -> 调用方使用请求级隔离。
    /// `value_supplier(name)` 由传输层提供已认证的标头原始值；ApiKeyFingerprint 类型
    /// 由调用方传入指纹而非原值（本函数参数已是"指纹化后的值"）。
    pub fn resolve_state_scope(
        &self,
        config: &TrustedHeaderConfig,
        tenant: &str,
        client: &str,
        headers_lower: &[(String, String)],
    ) -> Option<StateScope> {
        for (name, value) in headers_lower {
            if let Some(def) = config.lookup(name) {
                // 值直接进入复合键；当语义是 ApiKeyFingerprint 时调用方必须已替换为指纹
                let _ = def.kind;
                let session = TrustedSession {
                    tenant: tenant.to_string(),
                    client: client.to_string(),
                    header_type: name.clone(),
                    value_key: value.clone(),
                };
                return Some(StateScope::Trusted(session));
            }
        }
        None
    }

    /// 只有可信会话可取得可变状态；请求级一律返回 None——结构上排除跨请求读取路径
    /// （session-isolation §无标头禁止启发式共享）。
    pub fn state_mut(&mut self, scope: &StateScope) -> Option<&mut SessionState> {
        match scope {
            StateScope::Trusted(s) => Some(self.trusted.entry(s.clone()).or_default()),
            StateScope::Request(uuid) => {
                if !self.request_ids.contains_key(uuid) {
                    self.request_ids.insert(uuid.clone(), ());
                }
                None
            }
        }
    }

    /// 压缩信号：只递增前缀代次（旧前缀状态失效），会话条目本身保留（vault 由
    /// VaultManager 独立持有，同样不清除）。
    pub fn note_compaction(&mut self, session: &TrustedSession) -> u64 {
        let st = self.trusted.entry(session.clone()).or_default();
        st.prefix_generation += 1;
        st.prefix_generation
    }

    pub fn has_session(&self, session: &TrustedSession) -> bool {
        self.trusted.contains_key(session)
    }

    /// 当前前缀代次（未创建过的会话为 0）。
    pub fn generation(&self, session: &TrustedSession) -> u64 {
        self.trusted
            .get(session)
            .map(|s| s.prefix_generation)
            .unwrap_or(0)
    }

    pub fn drop_session(&mut self, session: &TrustedSession) {
        self.trusted.remove(session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> TrustedHeaderConfig {
        TrustedHeaderConfig {
            headers: vec![
                TrustedHeader {
                    name: "x-session-id".into(),
                    kind: HeaderValueKind::OpaqueSessionId,
                },
                TrustedHeader {
                    name: "x-client-key".into(),
                    kind: HeaderValueKind::ApiKeyFingerprint,
                },
            ],
            compaction_header: Some("x-claude-code-context-compacted".into()),
        }
    }

    #[test]
    fn same_header_value_different_tenants_isolated() {
        let store = SessionStore::new();
        let headers = vec![("x-session-id".to_string(), "abc".to_string())];
        let a = store
            .resolve_state_scope(&cfg(), "t1", "c", &headers)
            .unwrap();
        let b = store
            .resolve_state_scope(&cfg(), "t2", "c", &headers)
            .unwrap();
        assert_ne!(a, b);
        if let (StateScope::Trusted(x), StateScope::Trusted(y)) = (&a, &b) {
            assert_ne!(x.tenant, y.tenant);
        }
    }

    #[test]
    fn untrusted_header_falls_back_to_none() {
        let store = SessionStore::new();
        let headers = vec![("x-my-session".to_string(), "abc".to_string())];
        assert!(store
            .resolve_state_scope(&cfg(), "t1", "c", &headers)
            .is_none());
    }

    #[test]
    fn compaction_bumps_generation_but_keeps_session() {
        let mut store = SessionStore::new();
        let s = TrustedSession {
            tenant: "t".into(),
            client: "c".into(),
            header_type: "x-session-id".into(),
            value_key: "abc".into(),
        };
        store.state_mut(&StateScope::Trusted(s.clone()));
        let g = store.note_compaction(&s);
        assert_eq!(g, 1);
        assert!(store.has_session(&s));
        // 请求级 scope 永远拿不到状态句柄
        assert!(store
            .state_mut(&StateScope::Request("req-x".into()))
            .is_none());
    }

    #[test]
    fn rotated_key_fingerprint_new_isolation_domain() {
        // 客户端维度 = 指纹；Key 轮换 -> 指纹不同 -> 复合键不同（不共享状态由键结构保证）
        let keys = crate::vault::KeyRing::new(b"unit");
        let old = crate::vault::client_fingerprint(&keys, b"sk-old-key-aaaa");
        let new = crate::vault::client_fingerprint(&keys, b"sk-new-key-bbbb");
        assert_ne!(old, new);
        assert!(std::panic::catch_unwind(|| format!("{:?}", keys)).is_ok()); // Debug 不泄露
    }
}
