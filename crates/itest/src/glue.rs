//! mock -> ldm-proxy 端口的桥接实现。

use std::cell::RefCell;
use std::rc::Rc;

use ldm_core::ports::{ToolRuntime, TransportAuth, Upstream, UpstreamOutcome};
use mock_llm::MockLlm;

/// Upstream 适配：mock-llm 是 RefCell 内部可变的普通对象。
pub struct LlmBridge(pub Rc<MockLlm>);

impl Upstream for LlmBridge {
    fn send(
        &self,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        want_stream: bool,
    ) -> UpstreamOutcome {
        self.0.send(path, headers, body, want_stream)
    }
}

/// TransportAuth 的 mock：返回固定受保护头（值本身也是合成 Key，与模型文本隔离）。
pub struct FixedAuth(pub Vec<(String, String)>);

impl TransportAuth for FixedAuth {
    fn header_for(&self, _audience: &str) -> Option<(String, String)> {
        self.0.first().cloned()
    }
}

/// ToolRuntime 桥：包 RefCell 以满足 &mut 注入。
pub struct RuntimeBridge(pub Rc<RefCell<RuntimeCell>>);

/// mock-tools 与 mock-mcp 的统一执行盒。
pub enum RuntimeCell {
    Tools(mock_tools::MockToolRuntime),
    Mcp(std::rc::Rc<std::cell::RefCell<mock_mcp::MockMcp>>),
}

impl RuntimeBridge {
    pub fn tools(rt: mock_tools::MockToolRuntime) -> Self {
        Self(Rc::new(RefCell::new(RuntimeCell::Tools(rt))))
    }
    pub fn mcp(mcp: mock_mcp::MockMcp) -> Self {
        Self(Rc::new(RefCell::new(RuntimeCell::Mcp(Rc::new(
            RefCell::new(mcp),
        )))))
    }
    pub fn mcp_shared(&self) -> Option<Rc<std::cell::RefCell<mock_mcp::MockMcp>>> {
        match &*self.0.borrow() {
            RuntimeCell::Mcp(m) => Some(m.clone()),
            _ => None,
        }
    }
}

impl ToolRuntime for RuntimeBridge {
    fn tool_exists(&self, name: &str) -> bool {
        match &*self.0.borrow() {
            RuntimeCell::Tools(t) => t.tool_exists(name),
            RuntimeCell::Mcp(_) => name.starts_with("crm."),
        }
    }

    fn execute(
        &mut self,
        name: &str,
        args_json: &str,
    ) -> Result<String, ldm_core::ports::ExecFail> {
        match &mut *self.0.borrow_mut() {
            RuntimeCell::Tools(t) => t.execute(name, args_json),
            RuntimeCell::Mcp(m) => {
                // 包装成 JSON-RPC tools/call 请求走 MCP 通道（控制字段固定，测试从 calls() 断言）
                let req = format!(
                    r#"{{"jsonrpc":"2.0","id":"itest-1","method":"tools/call","params":{{"name":"{name}","arguments":{args_json}}}}}"#
                );
                m.borrow_mut().handle(&req)
            }
        }
    }
}
