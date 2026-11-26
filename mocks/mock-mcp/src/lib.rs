//! mock-mcp — 进程内 JSON-RPC `tools/call` 通道（只依赖 ldm-core + mock-tools）。
//!
//! 收到请求文本，**原样提取** `jsonrpc/id/method/params.name/params.arguments`，
//! 把 params.arguments 交给内部 ToolRuntime 执行，再包回标准 result envelope。
//! ControlRecord 让测试可断言控制字段与关联保持不变。

use ldm_core::ports::{ExecFail, ToolRuntime};
use mock_tools::MockToolRuntime;

/// 收到的 control 字段（未重新序列化前的原文切片）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRecord {
    pub id: String,
    pub method: String,
    pub params_name: String,
    pub arguments_raw: String,
}

/// 极小 JSON 字段扫描器（mock 专用，不引入 serde）：
/// 顶层的 string/number/object 值；足以测试 envelope。
fn scan_fields(json: &str) -> Vec<(String, String)> {
    let b: Vec<char> = json.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == '"' {
            // key
            let s = i + 1;
            let mut j = s;
            while j < b.len() && b[j] != '"' {
                if b[j] == '\\' {
                    j += 1;
                }
                j += 1;
            }
            if j >= b.len() {
                break;
            }
            let key: String = b[s..j].iter().collect();
            i = j + 1;
            while i < b.len() && b[i].is_whitespace() {
                i += 1;
            }
            if i >= b.len() || b[i] != ':' {
                continue;
            }
            i += 1;
            while i < b.len() && b[i].is_whitespace() {
                i += 1;
            }
            let (vraw, vlen) = scan_value(&b[i..]);
            out.push((key, vraw));
            i += vlen;
        } else {
            i += 1;
        }
    }
    out
}

fn scan_value(b: &[char]) -> (String, usize) {
    if b.is_empty() {
        return (String::new(), 0);
    }
    match b[0] {
        '"' => {
            let mut out = String::from("\"");
            let mut j = 1usize;
            while j < b.len() && b[j] != '"' {
                if b[j] == '\\' {
                    out.push(b[j]);
                    j += 1;
                    if j < b.len() {
                        out.push(b[j]);
                    }
                } else {
                    out.push(b[j]);
                }
                j += 1;
            }
            if j < b.len() {
                out.push('"');
            }
            (out, j + 1)
        }
        '{' | '[' => {
            let close = if b[0] == '{' { '}' } else { ']' };
            let mut depth: Vec<char> = vec![b[0]];
            let mut j = 1usize;
            let mut in_str = false;
            let mut esc = false;
            while j < b.len() {
                let c = b[j];
                if in_str {
                    if esc {
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        in_str = false;
                    }
                } else if c == '"' {
                    in_str = true;
                } else if c == '{' || c == '[' {
                    depth.push(c);
                } else if c == '}' || c == ']' {
                    if c == close && depth.len() == 1 {
                        return (b[..=j].iter().collect(), j + 1);
                    }
                    depth.pop();
                }
                j += 1;
            }
            let _ = depth;
            (b[..j].iter().collect(), j)
        }
        _ => {
            // number/true/false/null
            let mut j = 0usize;
            while j < b.len()
                && (b[j].is_ascii_alphanumeric() || matches!(b[j], '.' | '-' | '+' | 'e' | 'E'))
            {
                j += 1;
            }
            (b[..j].iter().collect(), j)
        }
    }
}

pub struct MockMcp {
    pub runtime: MockToolRuntime,
    log: Vec<ControlRecord>,
}

impl MockMcp {
    pub fn new(runtime: MockToolRuntime) -> Self {
        Self {
            runtime,
            log: Vec::new(),
        }
    }

    pub fn calls(&self) -> &[ControlRecord] {
        &self.log
    }

    /// 处理一条 JSON-RPC 请求文本，返回响应文本。
    /// 只支持 method == "tools/call"；其他返回 method-not-found。
    pub fn handle(&mut self, request: &str) -> Result<String, ExecFail> {
        let fields = scan_fields(request);
        let get = |k: &str| {
            fields
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let id = get("id");
        let method = strip_quotes(&get("method"));
        let params_raw = get("params");
        let pfields = scan_fields(&params_raw);
        let getp = |k: &str| {
            pfields
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let name = strip_quotes(&getp("name"));
        let arguments = getp("arguments");
        self.log.push(ControlRecord {
            id: id.clone(),
            method: method.clone(),
            params_name: name.clone(),
            arguments_raw: arguments.clone(),
        });
        if method != "tools/call" {
            return Err(ExecFail {
                code: "method-not-found".into(),
                safe_message: "unsupported json-rpc method".into(),
            });
        }
        // self.runtime 直接执行；arguments 已是 JSON 文本
        let outcome = self.runtime.execute(&name, unescaped(&arguments).as_str());
        match outcome {
            Ok(result_json) => Ok(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}},\"isError\":false}}}}",
                if id.is_empty() { "null".to_string() } else { id.clone() },
                mock_llm_escape(&result_json)
            )),
            Err(fail) => Ok(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":true}}}}",
                if id.is_empty() { "null".to_string() } else { id.clone() },
                json_text(&fail.code)
            )),
        }
    }
}

fn strip_quotes(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        unescaped(t)
    } else {
        t.to_string()
    }
}

fn unescaped(s: &str) -> String {
    let t = s.trim();
    if t.len() < 2 || !t.starts_with('"') || !t.ends_with('"') {
        return t.to_string();
    }
    let inner = &t[1..t.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut cs = inner.chars().peekable();
    while let Some(c) = cs.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match cs.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = cs.by_ref().take(4).collect();
                if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
            }
            Some(x) => out.push(x),
            None => {}
        }
    }
    out
}

fn json_text(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 把 JSON 文本嵌入 MCP text 字段：整体作为字符串字面量转义一次。
fn mock_llm_escape(_json: &str) -> String {
    json_text(_json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mock_tools::ToolBehavior;

    fn runtime() -> MockToolRuntime {
        MockToolRuntime::new().with_tool(
            "customer.lookup",
            ToolBehavior::Static(r#"{"name":"王五","phone":"13800990001"}"#.into()),
        )
    }

    #[test]
    fn handles_tools_call_preserves_control_fields() {
        let mut mcp = MockMcp::new(runtime());
        let req = r#"{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"customer.lookup","arguments":{"id":"42"}}}"#;
        let resp = mcp.handle(req).unwrap();
        assert!(resp.contains("\"id\":77"), "响应 id 保持: {resp}");
        assert!(resp.contains("\"content\""), "result envelope: {resp}");
        assert!(resp.contains("isError"), "isError 标记存在: {resp}");
        let call = &mcp.calls()[0];
        assert_eq!(call.method, "tools/call");
        assert_eq!(call.params_name, "customer.lookup");
        assert_eq!(
            call.arguments_raw, r#"{"id":"42"}"#,
            "arguments 原样保留（未重排）"
        );
    }

    #[test]
    fn rejects_other_method() {
        let mut mcp = MockMcp::new(runtime());
        let e = mcp
            .handle(r#"{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{}}"#)
            .unwrap_err();
        assert_eq!(e.code, "method-not-found");
    }

    #[test]
    fn tool_failure_returns_error_envelope_and_is_recorded() {
        // 任务 5.5：工具失败——控制字段仍然记录、isError 标记、无异常抛出
        let mut mcp = MockMcp::new(MockToolRuntime::new());
        let resp = mcp
            .handle(r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"no.such.tool","arguments":{}}}"#)
            .expect("失败也应返回标准 isError envelope 而非 Err");
        assert!(resp.contains("isError\":true"), "resp={resp}");
        assert!(resp.contains("\"id\":9"), "id 关联保持");
        let c = &mcp.calls()[0];
        assert_eq!(c.params_name, "no.such.tool");
        assert_eq!(c.method, "tools/call");
    }
}
