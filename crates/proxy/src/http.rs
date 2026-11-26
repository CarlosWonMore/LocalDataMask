//! 最小 HTTP/1.1 层（std，无第三方）：本地代理入口 + 上游转发。
//!
//! 已知边界（与 design Non-Goal 对齐，docs/usage 说明）：
//! - 只支持 Content-Length 请求体；对客户端用 chunked 编码流式回写；
//! - 不做 TLS（127.0.0.1 回环用法）；每请求一线程；
//! - HttpUpstream 对 SSE 采用"读满整条流、按事件分块"的收集式转发
//!   （本地验收形态；生产异步直通网关属后续 change）。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ldm_core::ports::{Upstream, UpstreamOutcome};

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>, // 名称已小写
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

pub fn read_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut parts = line.trim_end().splitn(3, ' ');
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).ok()?;
        if n == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.trim_end().split_once(':') {
            headers.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    let len = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 && reader.read_exact(&mut body).is_err() {
        return None;
    }
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

pub fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    stream.write_all(&out)?;
    stream.flush()
}

/// 以 chunked 编码把事件序列流式写出（SSE 转发）。
pub fn write_sse_chunks(stream: &mut TcpStream, chunks: &[Vec<u8>]) -> std::io::Result<()> {
    stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n")?;
    for c in chunks {
        stream.write_all(format!("{:X}\r\n", c.len()).as_bytes())?;
        stream.write_all(c)?;
        stream.write_all(b"\r\n")?;
        stream.flush()?;
    }
    stream.write_all(b"0\r\n\r\n")?;
    stream.flush()
}

/// 真实上游 HTTP 转发（阻塞收集式，见模块头边界说明）。
pub struct HttpUpstream {
    /// host:port（如 127.0.0.1:4430）
    pub base: String,
    pub fallback_headers: Vec<(String, String)>,
}

impl Upstream for HttpUpstream {
    fn send(
        &self,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        want_stream: bool,
    ) -> UpstreamOutcome {
        let mut stream = match TcpStream::connect(&self.base) {
            Ok(s) => s,
            Err(_) => {
                return UpstreamOutcome::Status {
                    code: 0,
                    body: b"{\"error\":{\"code\":\"connect_failed\"}}".to_vec(),
                }
            }
        };
        let mut req = format!("POST {path} HTTP/1.1\r\nhost: {}\r\n", self.base);
        for (k, v) in headers.iter().chain(self.fallback_headers.iter()) {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&format!(
            "content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        ));
        if stream.write_all(req.as_bytes()).is_err() || stream.write_all(body).is_err() {
            return UpstreamOutcome::Status {
                code: 0,
                body: b"{\"error\":{\"code\":\"send_failed\"}}".to_vec(),
            };
        }
        let mut raw = Vec::new();
        if stream.read_to_end(&mut raw).is_err() {
            return UpstreamOutcome::Status {
                code: 0,
                body: b"{\"error\":{\"code\":\"read_failed\"}}".to_vec(),
            };
        }
        let split = match find_headers_end(&raw) {
            Some(p) => p,
            None => {
                return UpstreamOutcome::Status {
                    code: 0,
                    body: b"{\"error\":{\"code\":\"bad_upstream_response\"}}".to_vec(),
                }
            }
        };
        let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
        let status = String::from_utf8_lossy(&raw[..split])
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body_bytes = if head.contains("transfer-encoding: chunked") {
            decode_chunked(&raw[split..])
        } else {
            raw[split..].to_vec()
        };
        let is_event_stream = head.contains("text/event-stream");
        if status != 200 && status != 0 {
            // 上游错误 body 净化：不把上游原文直转（可能回显我们发出内容）
            return UpstreamOutcome::Status {
                code: status,
                body: b"{\"error\":{\"code\":\"upstream_status_error\"}}".to_vec(),
            };
        }
        if want_stream && is_event_stream {
            UpstreamOutcome::Chunks(split_sse_events(&body_bytes))
        } else {
            UpstreamOutcome::Json(body_bytes)
        }
    }
}

fn find_headers_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

pub fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(p) = data[i..].windows(2).position(|w| w == b"\r\n") {
        let pos = i + p;
        let size_line = std::str::from_utf8(&data[i..pos]).unwrap_or("");
        let size = match usize::from_str_radix(size_line.trim(), 16) {
            Ok(s) => s,
            Err(_) => break,
        };
        if size == 0 {
            break;
        }
        let start = pos + 2;
        let end = start + size;
        if end > data.len() {
            break;
        }
        out.extend_from_slice(&data[start..end]);
        i = end + 2; // 跳过尾部 \r\n
        if i >= data.len() {
            break;
        }
    }
    out
}

/// 把 SSE 字节流按事件（空行分隔）切成块。
pub fn split_sse_events(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lf = data[i] == b'\n' && data[i + 1] == b'\n';
        let crlf = i + 3 < data.len() && &data[i..i + 4] == b"\r\n\r\n";
        if lf || crlf {
            let end = if lf { i + 2 } else { i + 4 };
            out.push(data[start..end].to_vec());
            start = end;
            i = end;
        } else {
            i += 1;
        }
    }
    if start < data.len() {
        out.push(data[start..].to_vec());
    }
    out
}

/// 单线程请求循环（本机验收形态：逐连接处理，生产并发属后续 change）。
pub fn serve(
    listener: TcpListener,
    running: Arc<AtomicBool>,
    mut handler: impl FnMut(HttpRequest, &mut TcpStream) + Send + 'static,
) {
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            if !running.load(Ordering::Relaxed) {
                break;
            }
            let Ok(mut stream) = conn else { continue };
            if let Some(req) = read_request(&mut stream) {
                if req.path == "/healthz" {
                    let _ = write_response(&mut stream, 200, "OK", b"{\"status\":\"ok\"}");
                    continue;
                }
                handler(req, &mut stream);
            }
        }
    });
}

pub fn bind(addr: &str) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_event_splitter_splits_on_blank_line() {
        let wire = b"data: a\n\ndata: b\n\ndata: [DONE]\n\n";
        let ev = split_sse_events(wire);
        assert_eq!(ev.len(), 3);
        assert_eq!(ev.concat(), wire.to_vec());
    }

    #[test]
    fn chunked_decode_roundtrip() {
        let data = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(data), b"hello world");
    }

    #[test]
    fn serve_roundtrip_healthz() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let r2 = running.clone();
        serve(listener, r2, |_req, _stream| {});
        let mut cli = TcpStream::connect(addr).unwrap();
        cli.write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        BufReader::new(&mut cli).read_line(&mut resp).unwrap();
        assert!(resp.contains("200"), "resp={resp}");
        running.store(false, Ordering::Relaxed);
    }
}
