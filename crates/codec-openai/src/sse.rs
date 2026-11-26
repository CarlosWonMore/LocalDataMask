//! SSE 帧装配：任意网络切分下的事件边界与 payload raw span 定位。
//!
//! 事件以空行结束；`data:` 行的载荷记录其在完整事件字节中的跨度，
//! 下游补丁只替换该跨度内的局部字节，其余（event:/id:/注释/空白）原样保留。

use ldm_core::error::MaskError;

/// 一条完整 SSE 事件。
#[derive(Debug, Clone)]
pub struct SseEvent {
    /// 完整事件原始字节（含结尾空行）
    pub raw: Vec<u8>,
    /// data 载荷在 raw 中的跨度；多行 data 拼接记录于 payload_joined
    pub payload_span: Option<(usize, usize)>,
    /// 拼装后的 data 文本（多行以 \n 连接；单行时与 raw 切片相同）
    pub payload: String,
    /// 是否 `data: [DONE]`
    pub done: bool,
}

/// 增量装配器：不断喂入网络碎片，取回完整事件。
#[derive(Default)]
pub struct SseAssembler {
    pending: Vec<u8>,
}

impl SseAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.pending.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(end) = find_boundary(&self.pending) {
            let raw = self.pending.drain(..end).collect::<Vec<u8>>();
            events.push(parse_event(&raw));
        }
        events
    }

    /// 流结束时残余（无终止空行）：作为最后一个事件交付（上游可能最后不发 \n\n）。
    pub fn finish(&mut self) -> Option<SseEvent> {
        if self.pending.is_empty() {
            return None;
        }
        let raw = std::mem::take(&mut self.pending);
        Some(parse_event_owned(raw))
    }
}

/// 查找 "\n\n"（兼容 \r\n\r\n）边界：返回事件结束位置（含终止空行）。
fn find_boundary(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 2);
        }
        if buf[i] == b'\r'
            && buf.get(i + 1) == Some(&b'\n')
            && buf.get(i + 2) == Some(&b'\r')
            && buf.get(i + 3) == Some(&b'\n')
        {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

fn parse_event(raw: &[u8]) -> SseEvent {
    parse_event_owned(raw.to_vec())
}

fn parse_event_owned(raw: Vec<u8>) -> SseEvent {
    let text = String::from_utf8_lossy(&raw).into_owned();
    let mut payload_parts: Vec<String> = Vec::new();
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if let Some(rest) = trimmed.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            payload_parts.push(payload.to_string());
        }
    }
    let joined = payload_parts.join("\n");
    // 单行 data 才可跨度补丁；多行 data 保持 payload_span=None（透传）
    let payload_span = if payload_parts.len() == 1 && joined != "[DONE]" && !joined.is_empty() {
        single_data_span(&raw)
    } else {
        None
    };
    let done = joined == "[DONE]";
    SseEvent {
        raw,
        payload_span,
        payload: joined,
        done,
    }
}

/// 单行 data: 载荷在 raw 中的跨度。
fn single_data_span(raw: &[u8]) -> Option<(usize, usize)> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut off = 0usize;
    let mut found: Option<(usize, usize)> = None;
    for line in text.split_inclusive('\n') {
        let t = line.trim_end_matches(['\n', '\r']);
        if let Some(rest) = t.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            let col = t.len() - payload.len();
            let start = off + col;
            let end = start + payload.len();
            if found.is_some() {
                return None; // 多行 data：不补丁
            }
            found = Some((start, end));
        }
        off += line.len();
    }
    found
}

/// 把补丁后的 payload 写回事件 raw。
pub fn rewrite_payload(event: &SseEvent, new_payload: &[u8]) -> Result<Vec<u8>, MaskError> {
    let (s, e) = event.payload_span.ok_or(MaskError::MalformedRequest {
        reason: "event lacks patchable data span",
    })?;
    let mut out = Vec::with_capacity(event.raw.len() + new_payload.len());
    out.extend_from_slice(&event.raw[..s]);
    out.extend_from_slice(new_payload);
    out.extend_from_slice(&event.raw[e..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_across_any_boundary() {
        let full = b"data: {\"id\":\"1\"}\r\n\r\ndata: {\"id\":\"2\"}\n\n";
        let mut asm = SseAssembler::new();
        let mut got = Vec::new();
        for piece in full.chunks(3) {
            got.extend(asm.push(piece));
        }
        if let Some(last) = asm.finish() {
            got.push(last);
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].payload, "{\"id\":\"1\"}");
        assert_eq!(got[1].payload, "{\"id\":\"2\"}");
        assert!(!got[0].done);
    }

    #[test]
    fn done_sentinel_recognized() {
        let mut asm = SseAssembler::new();
        let evs = asm.push(b"data: [DONE]\n\n");
        assert_eq!(evs.len(), 1);
        assert!(evs[0].done);
    }

    #[test]
    fn rewrite_only_payload() {
        let raw = b"data: {\"a\":\"13800138000\"}\n\n";
        let ev = parse_event(raw);
        let (s, e) = ev.payload_span.unwrap();
        assert_eq!(&raw[s..e], b"{\"a\":\"13800138000\"}");
        let out = rewrite_payload(&ev, b"{\"a\":\"tok\"}").unwrap();
        assert_eq!(out, b"data: {\"a\":\"tok\"}\n\n");
    }
}
