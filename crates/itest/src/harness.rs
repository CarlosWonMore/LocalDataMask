//! Harness：组装一个可断言的完整 LocalDataMask 运行实例。

use std::cell::RefCell;
use std::rc::Rc;

use ldm_core::audit::{AuditEvent, VecAuditSink};
use ldm_proxy::credentials::CredentialRegistry;
use ldm_proxy::pipeline::{Engine, PipelineConfig};
use ldm_proxy::tools::ToolPolicy;
use ldm_proxy::RequestCtx;
use ldm_store::sessions::{TrustedHeader, TrustedHeaderConfig};
use ldm_store::vault::KeyRing;
use mock_llm::{MockLlm, Script};

use crate::glue::{FixedAuth, LlmBridge, RuntimeBridge};

pub const MASTER: &[u8] = b"itest-master-key-not-a-real-secret-syn-0001";

pub const PHONE_A: &str = "13800138000";
pub const IDCARD_A: &str = "990101190101100109";
pub const CARD_A: &str = "9999000000000004";
pub const EMAIL_A: &str = "zhang.san@example.com";
pub const CRED_UNREG: &str = "sk-syn-abcdefghij1234567890";
/// 受控注册凭据（合成值）：模型永不可见真值，只能经 credential_ref 使用。
pub const CRED_REG: &str = "sk-syn-real-key-9f8e7d6c";
pub const CRED_REG_LABEL: &str = "cred/t1/crm-push";

pub struct Harness {
    pub engine: RefCell<Engine>,
    pub llm: Rc<MockLlm>,
    pub runtime: RefCell<RuntimeBridge>,
    pub registry: CredentialRegistry,
    pub policies: std::collections::HashMap<String, ToolPolicy>,
    pub audit: Rc<VecAuditSink>,
    pub auth: FixedAuth,
}

/// 带三个标准合成工具的默认 runtime（各测试可用 with_runtime 覆盖）。
pub fn default_tools() -> mock_tools::MockToolRuntime {
    mock_tools::MockToolRuntime::new()
        .with_tool(
            "crm.lookup",
            mock_tools::ToolBehavior::Static(format!(
                r#"{{"tier":"gold","phone":"{PHONE_A}","manager_email":"{EMAIL_A}"}}"#
            )),
        )
        .with_tool(
            "crm.push",
            mock_tools::ToolBehavior::Static(r#"{"ok":true,"txn":"TX-SYN-01"}"#.into()),
        )
        .with_tool(
            "crm.stats",
            mock_tools::ToolBehavior::Static(r#"{"count":3}"#.into()),
        )
}

impl Harness {
    pub fn new() -> Self {
        Self::build(PipelineConfig::routine("t1"))
    }

    pub fn with_config(adjust: impl FnOnce(&mut PipelineConfig)) -> Self {
        let mut cfg = PipelineConfig::routine("t1");
        adjust(&mut cfg);
        Self::build(cfg)
    }

    /// 代理受控执行器模式（tasks 8.1/8.2 唯一执行者）。
    ///
    /// 默认是客户端执行：代理只恢复参数并下发，绝不本地执行。需要代理执行的测试
    /// 必须显式选择本模式，**并且**请求里声明该工具的 Schema（8.5 失败关闭）。
    pub fn with_proxy_execution() -> Self {
        Self::with_config(|cfg| cfg.executor = ldm_proxy::pipeline::ToolExecutor::Proxy)
    }

    /// 可信标头 + 代理执行器。
    pub fn with_trusted_session_header_and_proxy() -> Self {
        let h = Self::with_trusted_session_header();
        h.engine.borrow_mut().cfg.executor = ldm_proxy::pipeline::ToolExecutor::Proxy;
        h
    }

    /// 带可信 x-session-id 标头的常规配置。
    pub fn with_trusted_session_header() -> Self {
        Self::with_config(|cfg| {
            cfg.trusted_headers = TrustedHeaderConfig {
                headers: vec![TrustedHeader {
                    name: "x-session-id".into(),
                    kind: ldm_store::sessions::HeaderValueKind::OpaqueSessionId,
                }],
                compaction_header: Some("x-claude-code-context-compacted".into()),
            };
        })
    }

    pub fn with_trusted_apikey_header() -> Self {
        Self::with_config(|cfg| {
            cfg.trusted_headers = TrustedHeaderConfig {
                headers: vec![TrustedHeader {
                    name: "x-client-key".into(),
                    kind: ldm_store::sessions::HeaderValueKind::ApiKeyFingerprint,
                }],
                compaction_header: None,
            };
        })
    }

    fn build(cfg: PipelineConfig) -> Self {
        let engine = Engine::new(cfg, KeyRing::new(MASTER));
        let registry = Self::seed_registry();
        let policies = Self::seed_policies();
        Self {
            engine: RefCell::new(engine),
            llm: Rc::new(MockLlm::new(Vec::new())),
            runtime: RefCell::new(RuntimeBridge::tools(default_tools())),
            registry,
            policies,
            audit: Rc::new(VecAuditSink::new()),
            auth: FixedAuth(vec![("authorization".into(), format!("Bearer {CRED_REG}"))]),
        }
    }

    fn seed_registry() -> CredentialRegistry {
        let mut r = CredentialRegistry::new();
        r.register(
            CRED_REG_LABEL,
            "t1",
            "crm",
            CRED_REG,
            vec!["crm.push".into()],
            vec!["headers.authorization".into()],
            "crm",
        );
        r
    }

    fn seed_policies() -> std::collections::HashMap<String, ToolPolicy> {
        let mut m = std::collections::HashMap::new();
        let mut push = ToolPolicy::default();
        push.fields
            .insert("receiver_phone".into(), ldm_proxy::FieldPolicy::RestorePii);
        push.fields
            .insert("phone".into(), ldm_proxy::FieldPolicy::RestorePii);
        push.fields.insert(
            "headers.authorization".into(),
            ldm_proxy::FieldPolicy::AuthSlot,
        );
        push.fields
            .insert("note".into(), ldm_proxy::FieldPolicy::Forbidden);
        push.target_service = Some("crm".into());
        m.insert("crm.push".into(), push);

        let mut lookup = ToolPolicy::default();
        lookup
            .fields
            .insert("customer_id".into(), ldm_proxy::FieldPolicy::RestorePii);
        lookup
            .fields
            .insert("phone".into(), ldm_proxy::FieldPolicy::RestorePii);
        m.insert("crm.lookup".into(), lookup);

        // crm.stats：空策略 = 全部字段默认禁止（含占位符即拒绝）
        m.insert("crm.stats".into(), ToolPolicy::default());
        m
    }

    pub fn use_mcp(&mut self, mcp: mock_mcp::MockMcp) {
        self.runtime = RefCell::new(RuntimeBridge::mcp(mcp));
    }

    pub fn with_runtime(mut self, rt: mock_tools::MockToolRuntime) -> Self {
        self.runtime = RefCell::new(RuntimeBridge::tools(rt));
        self
    }

    /// 给请求体补上标准合成工具的 Schema（代理执行的前提，见 tasks 8.5）。
    /// 只追加 tools 字段，不改动既有 messages 字节。
    pub fn with_declared_tools(body: &[u8]) -> Vec<u8> {
        let mut v: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return body.to_vec(),
        };
        let phone = serde_json::json!({"type": ["integer", "string"]});
        let tools = serde_json::json!([
            {"type": "function", "function": {"name": "crm.push", "parameters": {
                "type": "object",
                "properties": {
                    "receiver_phone": phone,
                    "amount": {"type": "number"},
                    "headers": {"type": "object"},
                    "note": {"type": "string"}
                }
            }}},
            {"type": "function", "function": {"name": "crm.lookup", "parameters": {
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string"},
                    "phone": {"type": "string"}
                }
            }}},
            {"type": "function", "function": {"name": "crm.stats", "parameters": {
                "type": "object"
            }}}
        ]);
        v["tools"] = tools;
        serde_json::to_vec(&v).unwrap_or_else(|_| body.to_vec())
    }

    pub fn push_script(&self, s: Script) {
        self.llm.push_script(s);
    }
    pub fn push_scripts(&self, list: Vec<Script>) {
        for s in list {
            self.llm.push_script(s);
        }
    }

    pub fn open_ctx(
        &self,
        client: &str,
        headers: &[(String, String)],
        uuid: impl Into<String>,
    ) -> RequestCtx {
        self.engine.borrow_mut().open_request(client, headers, uuid)
    }

    /// 跑一次 chat（stream 与否），返回上游实际收到的第一轮 masked body 供断言。
    pub fn chat(
        &self,
        ctx: &RequestCtx,
        body: &[u8],
        stream: bool,
    ) -> Result<Vec<u8>, ldm_core::error::MaskError> {
        let creds = ldm_proxy::RegistryHook(&self.registry);
        let mut engine = self.engine.borrow_mut();
        let bridge = LlmBridge(self.llm.clone());
        let mut runtime = self.runtime.borrow_mut();
        let outcome = engine.chat(
            ctx,
            &creds,
            &self.registry,
            &self.policies,
            body,
            stream,
            &mut ldm_proxy::tools::ChatIo {
                upstream: &bridge,
                runtime: &mut *runtime,
                auth: &self.auth,
            },
            &*self.audit,
        )?;
        Ok(outcome.client_bytes)
    }

    pub fn audit_events(&self) -> Vec<AuditEvent> {
        self.audit.snapshot()
    }

    pub fn upstream_requests(&self) -> Vec<mock_llm::RecordedUpstreamRequest> {
        self.llm.requests()
    }

    pub fn tool_executions(&self) -> Vec<mock_tools::ExecutionRecord> {
        match &*self.runtime.borrow().0.borrow() {
            crate::glue::RuntimeCell::Tools(t) => t.executions().to_vec(),
            crate::glue::RuntimeCell::Mcp(_) => Vec::new(),
        }
    }

    pub fn mcp_calls(&self) -> Vec<mock_mcp::ControlRecord> {
        let rb = self.runtime.borrow();
        if let Some(m) = rb.mcp_shared() {
            m.borrow().calls().to_vec()
        } else {
            Vec::new()
        }
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}
