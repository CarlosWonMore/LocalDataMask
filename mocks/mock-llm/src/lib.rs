//! mock-llm — 可编程上游 LLM（纯字节/字符串，只依赖 ldm-core）。
//!
//! - 完整记录每次上游实际收到的 body 与 headers（断言“上游仅见占位符”“鉴权头存在”）。
//! - 脚本化响应；流式响应按显式字节边界表切片，可任意切断 JSON/转义/token。
//! - 故障注入：非 200 状态、无脚本时的净化 500。

use std::cell::RefCell;
use std::collections::VecDeque;

use ldm_core::ports::{Upstream, UpstreamOutcome};

/// 一次上游收到的实际请求。
#[derive(Debug, Clone)]
pub struct RecordedUpstreamRequest {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub want_stream: bool,
}

/// SSE 网络切片模式。
#[derive(Debug, Clone)]
pub enum SplitPattern {
    /// 整段一次发出
    Whole,
    /// 每 n 字节一切（可切断任意 token/转义/JSON）
    Every(usize),
    /// 指定绝对偏移列表处切断
    At(Vec<usize>),
}

/// 一条脚本响应。
#[derive(Debug, Clone)]
pub enum Script {
    /// 非流式 JSON body
    Json(String),
    /// 事件 payload 列表（每个自动包成 `data: <payload>\n\n`，最后追加 [DONE]）
    Stream {
        events: Vec<String>,
        split: SplitPattern,
    },
    /// 非 2xx
    Status { code: u16, body: String },
}

/// 可编程 mock LLM（内部可变，便于 Arc 共享给 Upstream&断言）。
#[derive(Default)]
pub struct MockLlm {
    scripts: RefCell<VecDeque<Script>>,
    log: RefCell<Vec<RecordedUpstreamRequest>>,
}

impl MockLlm {
    pub fn new(scripts: Vec<Script>) -> Self {
        Self {
            scripts: RefCell::new(scripts.into()),
            log: RefCell::new(Vec::new()),
        }
    }

    pub fn push_script(&self, script: Script) {
        self.scripts.borrow_mut().push_back(script);
    }

    pub fn requests(&self) -> Vec<RecordedUpstreamRequest> {
        self.log.borrow().clone()
    }

    pub fn last_request(&self) -> RecordedUpstreamRequest {
        self.log
            .borrow()
            .last()
            .cloned()
            .expect("mock-llm received no request")
    }

    pub fn reset(&self) {
        self.log.borrow_mut().clear();
    }

    // ---------------- OpenAI 协议便捷构造（纯字符串拼接） ----------------

    /// 文本非流式响应
    pub fn text_response(model: &str, content: &str) -> String {
        let mut s = String::with_capacity(256);
        s.push_str(r#"{"id":"resp-1","object":"chat.completion","model":"#);
        s.push_str(&json_str(model));
        s.push_str(r#","choices":[{"index":0,"message":{"role":"assistant","content":"#);
        s.push_str(&json_str(content));
        s.push_str(r#"},"finish_reason":"stop"}]}"#);
        s
    }

    /// tool_calls 非流式响应。calls: (id, name, arguments)
    pub fn tool_response(model: &str, calls: &[(String, String, String)]) -> String {
        let mut s = String::with_capacity(512);
        s.push_str(r#"{"id":"resp-t","object":"chat.completion","model":"#);
        s.push_str(&json_str(model));
        s.push_str(
            r#","choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":["#,
        );
        for (i, (id, name, args)) in calls.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(r#"{"id":"#);
            s.push_str(&json_str(id));
            s.push_str(r#","type":"function","function":{"name":"#);
            s.push_str(&json_str(name));
            s.push_str(r#","arguments":"#);
            s.push_str(&json_str(args));
            s.push_str("}}");
        }
        s.push_str(r#"]},"finish_reason":"tool_calls"}]}"#);
        s
    }

    /// 流式文本事件序列（含 role delta、内容 deltas、stop finish）
    pub fn stream_text_events(chunks_text: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        out.push(String::from(
            r#"{"id":"c-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}"#,
        ));
        for c in chunks_text {
            let mut s = String::from(
                r#"{"id":"c-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"#,
            );
            s.push_str(&json_str(c));
            s.push_str(r#"},"finish_reason":null}]}"#);
            out.push(s);
        }
        out.push(String::from(
            r#"{"id":"c-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
        ));
        out
    }

    /// 流式 tool call 事件序列。每项 (index, id, name, arguments_fragment)
    pub fn stream_tool_events(fragments: &[(u32, String, String, String)]) -> Vec<String> {
        const TPL_HEAD: &str = r#"{"id":"c-2","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":"#;
        let mut out = Vec::new();
        for (idx, id, name, frag) in fragments {
            let mut s = String::from(TPL_HEAD);
            s.push_str(&idx.to_string());
            s.push_str(r#","id":"#);
            s.push_str(&json_str(id));
            s.push_str(r#","function":{"name":"#);
            s.push_str(&json_str(name));
            s.push_str(r#","arguments":"#);
            s.push_str(&json_str(frag));
            s.push_str(r#"}}]},"finish_reason":null}]}"#);
            out.push(s);
        }
        out.push(String::from(
            r#"{"id":"c-2","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
        ));
        out
    }

    /// 按模式切片。
    pub fn split_bytes(stream_bytes: &[u8], pattern: &SplitPattern) -> Vec<Vec<u8>> {
        match pattern {
            SplitPattern::Whole => vec![stream_bytes.to_vec()],
            SplitPattern::Every(n) => stream_bytes.chunks(*n).map(|c| c.to_vec()).collect(),
            SplitPattern::At(boundaries) => {
                let mut out = Vec::new();
                let mut prev = 0usize;
                for &b in boundaries {
                    if b > prev && b < stream_bytes.len() {
                        out.push(stream_bytes[prev..b].to_vec());
                        prev = b;
                    }
                }
                if prev < stream_bytes.len() {
                    out.push(stream_bytes[prev..].to_vec());
                }
                out
            }
        }
    }

    fn wrap_sse(events: &[String]) -> Vec<u8> {
        let mut wire = Vec::new();
        for ev in events {
            wire.extend_from_slice(b"data: ");
            wire.extend_from_slice(ev.as_bytes());
            wire.extend_from_slice(b"\n\n");
        }
        wire.extend_from_slice(b"data: [DONE]\n\n");
        wire
    }
}

impl Upstream for MockLlm {
    fn send(
        &self,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        want_stream: bool,
    ) -> UpstreamOutcome {
        self.log.borrow_mut().push(RecordedUpstreamRequest {
            path: path.to_string(),
            headers: headers.to_vec(),
            body: body.to_vec(),
            want_stream,
        });
        let script = self.scripts.borrow_mut().pop_front();
        match script {
            None => UpstreamOutcome::Status {
                code: 500,
                body: Sanitized::NO_SCRIPT.to_vec(),
            },
            Some(Script::Json(s)) => UpstreamOutcome::Json(s.into_bytes()),
            Some(Script::Status { code, body }) => UpstreamOutcome::Status {
                code,
                body: body.into_bytes(),
            },
            Some(Script::Stream { events, split }) => {
                let wire = Self::wrap_sse(&events);
                UpstreamOutcome::Chunks(Self::split_bytes(&wire, &split))
            }
        }
    }
}

struct Sanitized;
impl Sanitized {
    const NO_SCRIPT: &'static [u8] = b"{\"error\":{\"code\":\"no_script_configured\"}}";
}

/// 文本 -> 合法 JSON 字符串字面量（含引号）。
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str(&format!("{}{}{}", '\\', '"', "")),
            '\\' => out.push_str(&format!("{}{}", '\\', '\\')),
            '\n' => out.push_str(&format!("{}{}", '\\', 'n')),
            '\r' => out.push_str(&format!("{}{}", '\\', 'r')),
            '\t' => out.push_str(&format!("{}{}", '\\', 't')),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_requests_and_replays_scripts() {
        let m = MockLlm::new(vec![Script::Json("{\"ok\":1}".into())]);
        let out = m.send(
            "/v1/chat/completions",
            &[("authorization".into(), "Bearer x".into())],
            br#"{"messages":[]}"#,
            false,
        );
        assert!(matches!(out, UpstreamOutcome::Json(_)));
        let reqs = m.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].body, br#"{"messages":[]}"#);
        assert!(reqs[0].headers.iter().any(|(k, _)| k == "authorization"));
    }

    #[test]
    fn text_response_is_valid_json_shape() {
        let j = MockLlm::text_response("gpt-mini", "你好 13800138000");
        assert!(j.starts_with("{\"id\":\"resp-1\""));
        assert!(j.contains("13800138000"));
        // 手工核对尾部平衡
        assert!(j.ends_with("\"finish_reason\":\"stop\"}]}"));
    }

    #[test]
    fn tool_response_contains_all_calls() {
        let j = MockLlm::tool_response(
            "gpt-mini",
            &[
                ("call_a".into(), "crm.lookup".into(), r#"{"id":"7"}"#.into()),
                ("call_b".into(), "crm.stats".into(), "{}".into()),
            ],
        );
        assert!(j.contains("\"id\":\"call_a") && j.contains("\"id\":\"call_b"));
        assert!(j.contains("tool_calls"));
    }

    #[test]
    fn every_split_shatters_sse_and_reassembles() {
        let events = MockLlm::stream_text_events(&["你好[[MASK:PHONE:ABCDEFGH]]世界", "完成"]);
        let m = MockLlm::new(vec![Script::Stream {
            events,
            split: SplitPattern::Every(5),
        }]);
        let out = m.send("/p", &[], b"{}", true);
        let UpstreamOutcome::Chunks(chunks) = out else {
            panic!("expect chunks")
        };
        assert!(chunks.len() > 20, "5 字节切片应产生大量碎片");
        let joined = String::from_utf8_lossy(&chunks.concat()).into_owned();
        assert!(joined.contains("[[MASK:PHONE:ABCDEFGH]]"), "重组完整事件流");
        assert!(joined.ends_with("data: [DONE]\n\n"));
    }

    #[test]
    fn at_boundaries_can_cut_inside_token() {
        let wire = b"data: {\"x\":1}\n\ndata: {\"y\":2}\n\n";
        let chunks = MockLlm::split_bytes(wire, &SplitPattern::At(vec![10]));
        assert_eq!(chunks[0].len(), 10, "边界 10 处切断第一个事件内部");
        assert_eq!(chunks.concat(), wire.to_vec());
    }

    #[test]
    fn no_script_yields_sanitized_500() {
        let m = MockLlm::new(vec![]);
        let out = m.send("/p", &[], b"{}", false);
        match out {
            UpstreamOutcome::Status { code, body } => {
                assert_eq!(code, 500);
                assert_eq!(body, b"{\"error\":{\"code\":\"no_script_configured\"}}");
            }
            _ => panic!(),
        }
    }

    #[test]
    fn json_str_escapes_quotes_and_control() {
        assert_eq!(json_str("a\"b\\c\nd"), r#""a\"b\\c\nd""#);
    }

    #[test]
    fn stream_tool_events_carry_fragments() {
        let evs = MockLlm::stream_tool_events(&[
            (0, "call_1".into(), "crm.lookup".into(), "{\"ph".into()),
            (0, String::new(), String::new(), "one\":1}".into()),
        ]);
        assert_eq!(evs.len(), 3); // 2 fragment + finish
        assert!(evs[0].contains(r#""arguments":"{\"ph"#));
        assert!(evs[2].contains("tool_calls"));
    }
}
