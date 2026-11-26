//! mock-tools — 本地受控执行器与工具库（只依赖 ldm-core）。
//!
//! - 记录每次执行的 **实际 args_json 原文**（断言"工具收到真实值"）。
//! - 行为可脚本化：静态结果 / 回声 / 鉴权失败 / 服务器错误。
//! - 不解析 JSON 结构（保持依赖图纯净）；测试侧用 serde_json 解析记录断言。

use ldm_core::ports::{ExecFail, ToolRuntime};

#[derive(Debug, Clone)]
pub enum ToolBehavior {
    /// 返回固定 JSON 文本（可含 `{{ARGS}}` 占位以回声入参）
    Static(String),
    /// 模拟 401：消息安全、不含凭据
    Unauthorized,
    /// 模拟服务器错误
    ServerError,
    /// 记录但报错：用于"恢复后 Schema 仍不合法"之类场景
    RejectWith(String),
}

#[derive(Debug, Clone)]
pub struct ExecutionRecord {
    pub tool: String,
    pub args_json: String,
}

pub struct MockToolRuntime {
    tools: std::collections::HashMap<String, ToolBehavior>,
    log: Vec<ExecutionRecord>,
}

impl MockToolRuntime {
    pub fn new() -> Self {
        Self {
            tools: Default::default(),
            log: Vec::new(),
        }
    }

    pub fn with_tool(mut self, name: impl Into<String>, behavior: ToolBehavior) -> Self {
        self.tools.insert(name.into(), behavior);
        self
    }

    pub fn executions(&self) -> &[ExecutionRecord] {
        &self.log
    }

    pub fn clear(&mut self) {
        self.log.clear();
    }
}

impl Default for MockToolRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolRuntime for MockToolRuntime {
    fn tool_exists(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    fn execute(&mut self, name: &str, args_json: &str) -> Result<String, ExecFail> {
        self.log.push(ExecutionRecord {
            tool: name.to_string(),
            args_json: args_json.to_string(),
        });
        let Some(behavior) = self.tools.get(name) else {
            return Err(ExecFail {
                code: "tool-not-found".into(),
                safe_message: "tool is not registered".into(),
            });
        };
        match behavior {
            ToolBehavior::Static(tpl) => Ok(tpl.replace("{{ARGS}}", args_json)),
            ToolBehavior::Unauthorized => Err(ExecFail {
                code: "unauthorized".into(),
                safe_message: "downstream rejected credential (401)".into(),
            }),
            ToolBehavior::ServerError => Err(ExecFail {
                code: "server_error".into(),
                safe_message: "downstream unavailable".into(),
            }),
            ToolBehavior::RejectWith(code) => Err(ExecFail {
                code: code.clone(),
                safe_message: "rejected by policy".into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_templates() {
        let rt = MockToolRuntime::new().with_tool(
            "lookup",
            ToolBehavior::Static(r#"{"phone":"+8613800000001"}"#.into()),
        );
        let mut rt = rt;
        assert!(!rt.tool_exists("ghost"));
        let out = rt.execute("lookup", r#"{"id":"42"}"#).unwrap();
        assert!(out.contains("13800000001"));
        assert_eq!(rt.executions().len(), 1);
    }

    #[test]
    fn unauthorized_failure_safe() {
        let mut rt = MockToolRuntime::new().with_tool("pay", ToolBehavior::Unauthorized);
        let e = rt.execute("pay", "{}").unwrap_err();
        assert_eq!(e.code, "unauthorized");
        assert!(!e.safe_message.contains("sk-"));
    }
}
