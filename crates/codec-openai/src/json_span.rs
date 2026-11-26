//! 带原始字节跨度的 JSON 解析与补丁应用（3.1 的根基）。
//!
//! - 解析保留每个 token 的 raw span；未修改 buffer 应用空补丁 => 逐字节相等；
//! - 字符串解码记录「解码坐标 -> 原始坐标」映射，转义（引号/反斜杠/换行/\uXXXX，
//!   含 UTF-16 代理对）之后的跨度可精确映射回线上字节；
//! - 补丁只允许作用于 raw span；JSON 字符串内替换由本模块负责转义。

use ldm_core::error::MaskError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Object,
    Array,
    Str,
    Number,
    Bool,
    Null,
}

#[derive(Debug, Clone)]
pub struct Node<'a> {
    pub kind: NodeKind,
    /// 值在 buffer 中的完整 raw span（字符串含引号）
    pub span: (usize, usize),
    pub members: Vec<Member<'a>>,
    pub items: Vec<Node<'a>>,
    /// 仅 Str：不含引号的内部字节跨度
    pub inner: (usize, usize),
    /// 仅 Str：转义解码后的文本
    pub decoded: String,
    /// 仅 Str：每个解码字符 -> 原文 [start,end)
    pub decoded_to_raw: Vec<(usize, usize, usize)>,
}

#[derive(Debug, Clone)]
pub struct Member<'a> {
    pub key: &'a str,
    pub key_span: (usize, usize),
    pub value: Node<'a>,
}

impl<'a> Node<'a> {
    pub fn get(&self, key: &str) -> Option<&Node<'a>> {
        self.members.iter().find(|m| m.key == key).map(|m| &m.value)
    }
    pub fn member(&self, key: &str) -> Option<&Member<'a>> {
        self.members.iter().find(|m| m.key == key)
    }
    pub fn at(&self, idx: usize) -> Option<&Node<'a>> {
        self.items.get(idx)
    }
    /// 解码坐标 [a,b) -> raw 坐标 [ra, rb)，要求落在 char 边界。
    pub fn decoded_to_raw_span(&self, a: usize, b: usize) -> Option<(usize, usize)> {
        let ra = self
            .decoded_to_raw
            .iter()
            .find(|(d, _, _)| *d >= a)
            .map(|(_, r, _)| *r)?;
        // 找最后一个解码起点 < b 的条目，取其终点
        let rb = self
            .decoded_to_raw
            .iter()
            .rev()
            .find(|(d, _, _)| *d < b)
            .map(|(_, _, rend)| *rend)?;
        // 空解码段（a==b）允许
        if rb >= ra {
            Some((ra, rb))
        } else {
            None
        }
    }
    /// buffer 尾部（若 decoded 为空则取引号间）位置。
    pub fn decoded_end_raw(&self) -> usize {
        self.decoded_to_raw
            .last()
            .map(|(_, _, e)| *e)
            .unwrap_or(self.inner.0)
    }
}

/// 解析 JSON buffer；拒绝非对象/非数组根之外的错误尾部。
pub fn parse(raw: &[u8]) -> Result<Node<'_>, MaskError> {
    let mut p = Parser { b: raw, i: 0 };
    p.ws();
    let node = p.value()?;
    p.ws();
    if p.i != raw.len() {
        return Err(MaskError::MalformedRequest {
            reason: "trailing bytes after JSON",
        });
    }
    Ok(node)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn value(&mut self) -> Result<Node<'a>, MaskError> {
        self.ws();
        match self
            .peek()
            .ok_or(MaskError::MalformedRequest { reason: "eof" })?
        {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string(),
            b't' | b'f' => self.boolean(),
            b'n' => self.null(),
            c if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err(MaskError::MalformedRequest {
                reason: "unexpected token",
            }),
        }
    }
    fn object(&mut self) -> Result<Node<'a>, MaskError> {
        let start = self.i;
        self.i += 1; // {
        let mut members = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(self.empty_node(NodeKind::Object, start, self.i));
        }
        loop {
            self.ws();
            let key_node = self.string()?;
            let key: &'a str = std::str::from_utf8(&self.b[key_node.inner.0..key_node.inner.1])
                .map_err(|_| MaskError::MalformedRequest {
                    reason: "non-utf8 key",
                })?;
            if key.contains('\\') {
                return Err(MaskError::MalformedRequest {
                    reason: "escaped object keys unsupported",
                });
            }
            self.ws();
            if self.peek() != Some(b':') {
                return Err(MaskError::MalformedRequest {
                    reason: "expected : in object",
                });
            }
            self.i += 1;
            let value = self.value()?;
            members.push(Member {
                key,
                key_span: key_node.span,
                value,
            });
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => {
                    return Err(MaskError::MalformedRequest {
                        reason: "expected , or } in object",
                    })
                }
            }
        }
        Ok(Node {
            kind: NodeKind::Object,
            span: (start, self.i),
            members,
            items: Vec::new(),
            inner: (0, 0),
            decoded: String::new(),
            decoded_to_raw: Vec::new(),
        })
    }
    fn array(&mut self) -> Result<Node<'a>, MaskError> {
        let start = self.i;
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(self.empty_node(NodeKind::Array, start, self.i));
        }
        loop {
            let v = self.value()?;
            items.push(v);
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                _ => {
                    return Err(MaskError::MalformedRequest {
                        reason: "expected , or ] in array",
                    })
                }
            }
        }
        Ok(Node {
            kind: NodeKind::Array,
            span: (start, self.i),
            members: Vec::new(),
            items,
            inner: (0, 0),
            decoded: String::new(),
            decoded_to_raw: Vec::new(),
        })
    }
    fn empty_node(&self, kind: NodeKind, start: usize, end: usize) -> Node<'a> {
        Node {
            kind,
            span: (start, end),
            members: Vec::new(),
            items: Vec::new(),
            inner: (0, 0),
            decoded: String::new(),
            decoded_to_raw: Vec::new(),
        }
    }
    fn string(&mut self) -> Result<Node<'a>, MaskError> {
        let start = self.i;
        if self.peek() != Some(b'"') {
            return Err(MaskError::MalformedRequest {
                reason: "expected string",
            });
        }
        self.i += 1;
        let inner_start = self.i;
        let mut decoded = String::new();
        let mut map: Vec<(usize, usize, usize)> = Vec::new(); // (dec_start, raw_start, raw_end)
        loop {
            let c = *self.b.get(self.i).ok_or(MaskError::MalformedRequest {
                reason: "unterminated string",
            })?;
            if c == b'"' {
                let inner_end = self.i;
                self.i += 1;
                return Ok(Node {
                    kind: NodeKind::Str,
                    span: (start, self.i),
                    members: Vec::new(),
                    items: Vec::new(),
                    inner: (inner_start, inner_end),
                    decoded,
                    decoded_to_raw: map,
                });
            }
            if c == b'\\' {
                let raw_start = self.i;
                let dec_start = decoded.len();
                self.i += 1;
                let e = *self.b.get(self.i).ok_or(MaskError::MalformedRequest {
                    reason: "bad escape",
                })?;
                match e {
                    b'"' => decoded.push('"'),
                    b'\\' => decoded.push('\\'),
                    b'/' => decoded.push('/'),
                    b'b' => decoded.push('\u{8}'),
                    b'f' => decoded.push('\u{c}'),
                    b'n' => decoded.push('\n'),
                    b'r' => decoded.push('\r'),
                    b't' => decoded.push('\t'),
                    b'u' => {
                        self.i += 1; // 跳过 'u'
                        let cp1 = self.hex4()?;
                        let cp = if (0xD800..0xDC00).contains(&cp1) {
                            // 代理对
                            if self.peek() != Some(b'\\') || self.b.get(self.i + 1) != Some(&b'u') {
                                return Err(MaskError::MalformedRequest {
                                    reason: "lone surrogate",
                                });
                            }
                            self.i += 2;
                            let cp2 = self.hex4()?;
                            if !(0xDC00..0xE000).contains(&cp2) {
                                return Err(MaskError::MalformedRequest {
                                    reason: "bad surrogate pair",
                                });
                            }
                            0x10000 + ((cp1 - 0xD800) << 10) + (cp2 - 0xDC00)
                        } else {
                            cp1
                        };
                        let ch = char::from_u32(cp).ok_or(MaskError::MalformedRequest {
                            reason: "invalid codepoint",
                        })?;
                        decoded.push(ch);
                        let raw_end = self.i;
                        map.push((dec_start, raw_start, raw_end));
                        continue;
                    }
                    _ => {
                        return Err(MaskError::MalformedRequest {
                            reason: "unknown escape",
                        })
                    }
                }
                self.i += 1;
                let raw_end = self.i;
                map.push((dec_start, raw_start, raw_end));
                continue;
            }
            // 普通 UTF-8 序列
            let dec_start = decoded.len();
            let raw_start = self.i;
            let len = utf8_len(c);
            let seq = self
                .b
                .get(self.i..self.i + len)
                .ok_or(MaskError::MalformedRequest {
                    reason: "truncated utf8",
                })?;
            let s = std::str::from_utf8(seq).map_err(|_| MaskError::MalformedRequest {
                reason: "invalid utf8",
            })?;
            decoded.push_str(s);
            self.i += len;
            map.push((dec_start, raw_start, self.i));
        }
    }
    fn hex4(&mut self) -> Result<u32, MaskError> {
        if self.i + 4 > self.b.len() {
            return Err(MaskError::MalformedRequest { reason: "bad \\u" });
        }
        let v = u32::from_str_radix(
            std::str::from_utf8(&self.b[self.i..self.i + 4])
                .map_err(|_| MaskError::MalformedRequest { reason: "bad \\u" })?,
            16,
        )
        .map_err(|_| MaskError::MalformedRequest { reason: "bad \\u" })?;
        self.i += 4;
        Ok(v)
    }
    fn number(&mut self) -> Result<Node<'a>, MaskError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        let text = String::from_utf8_lossy(&self.b[start..self.i]).into_owned();
        Ok(Node {
            kind: NodeKind::Number,
            span: (start, self.i),
            members: Vec::new(),
            items: Vec::new(),
            inner: (0, 0),
            decoded: text,
            decoded_to_raw: Vec::new(),
        })
    }
    fn keyword(&mut self, kw: &[u8], kind: NodeKind) -> Result<Node<'a>, MaskError> {
        if self.b.len() - self.i < kw.len() || &self.b[self.i..self.i + kw.len()] != kw {
            return Err(MaskError::MalformedRequest {
                reason: "bad literal",
            });
        }
        let start = self.i;
        self.i += kw.len();
        Ok(Node {
            kind,
            span: (start, self.i),
            members: Vec::new(),
            items: Vec::new(),
            inner: (0, 0),
            decoded: String::from_utf8_lossy(&self.b[start..self.i]).into_owned(),
            decoded_to_raw: Vec::new(),
        })
    }
    fn boolean(&mut self) -> Result<Node<'a>, MaskError> {
        match self.peek() {
            Some(b't') => self.keyword(b"true", NodeKind::Bool),
            Some(b'f') => self.keyword(b"false", NodeKind::Bool),
            _ => Err(MaskError::MalformedRequest {
                reason: "bad boolean",
            }),
        }
    }
    fn null(&mut self) -> Result<Node<'a>, MaskError> {
        self.keyword(b"null", NodeKind::Null)
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}

/// 一个 raw-span 替换补丁。replacement 若插入 JSON 字符串内部，需先经 escape_json 转义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPatch {
    pub start: usize,
    pub end: usize,
    pub replacement: Vec<u8>,
}

/// 按升序不重叠补丁生成新 buffer；空补丁 = 原 buffer 克隆。
pub fn apply_patches(raw: &[u8], mut patches: Vec<RawPatch>) -> Result<Vec<u8>, MaskError> {
    patches.sort_by_key(|p| p.start);
    let mut out = Vec::with_capacity(raw.len());
    let mut cursor = 0usize;
    for p in patches {
        if p.start < cursor {
            return Err(MaskError::MalformedRequest {
                reason: "overlapping patches",
            });
        }
        if p.start > raw.len() || p.end > raw.len() || p.end < p.start {
            return Err(MaskError::MalformedRequest {
                reason: "patch span out of bounds",
            });
        }
        out.extend_from_slice(&raw[cursor..p.start]);
        out.extend_from_slice(&p.replacement);
        cursor = p.end;
    }
    out.extend_from_slice(&raw[cursor..]);
    Ok(out)
}

/// 把任意字节转义为 JSON 字符串内部形式（与常用 serde_json 行为一致：最小 ASCII 转义）。
pub fn escape_json(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &c in bytes {
        match c {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x00..=0x1f => out.extend_from_slice(format!("\\u{c:04x}", c = c).as_bytes()),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_patch_preserves_buffer_exactly() {
        // "你" 用 \u4f60 转义、"好" 用原生 UTF-8，混合校验映射
        let json = "{\"model\":\"gpt-x\", \"messages\":[{\"role\":\"user\",\"content\":\"hello \\u4f60\u{597d}\"}],\"n\":1}";
        let raw = json.as_bytes();
        let root = parse(raw).unwrap();
        let out = apply_patches(raw, vec![]).unwrap();
        assert_eq!(out, raw.to_vec());
        assert_eq!(root.get("model").unwrap().decoded, "gpt-x");
        let content = root
            .get("messages")
            .unwrap()
            .at(0)
            .unwrap()
            .get("content")
            .unwrap();
        assert_eq!(content.decoded, "hello 你好");
        // 转义 "你"（解码 6..9）应映射回线上 6 字节的 \u4f60
        let (sa, ea) = content.decoded_to_raw_span(6, 9).unwrap();
        assert_eq!(&raw[sa..ea], b"\\u4f60");
        // 原生 "好"（解码 9..12）映射回自身 3 字节
        let (sb, eb) = content.decoded_to_raw_span(9, 12).unwrap();
        assert_eq!(std::str::from_utf8(&raw[sb..eb]).unwrap(), "好");
    }

    #[test]
    fn escape_roundtrip_quotes_backslash() {
        let raw = br#"{"a":"line1\nline2 \"q\" \\z"}"#;
        let root = parse(raw).unwrap();
        let s = root.get("a").unwrap();
        assert_eq!(s.decoded, "line1\nline2 \"q\" \\z");
        // 把整个 decoded 换成含裸引号/换行的新值，正确转义后 JSON 仍合法
        let patch = RawPatch {
            start: s.inner.0,
            end: s.inner.1,
            replacement: escape_json(b"he said \"hi\"\nbye\\end"),
        };
        let out = apply_patches(raw, vec![patch]).unwrap();
        let reparsed = parse(&out).unwrap();
        assert_eq!(
            reparsed.get("a").unwrap().decoded,
            "he said \"hi\"\nbye\\end"
        );
    }

    #[test]
    fn surrogate_pair_decode_and_map() {
        let json = "{\"e\":\"\\ud83d\\ude00x\"}";
        let raw = json.as_bytes();
        let root = parse(raw).unwrap();
        let s = root.get("e").unwrap();
        assert_eq!(s.decoded, "😀x");
        // '😀' 4 字节解码，raw 是 12 字节代理对
        let (a, b) = s.decoded_to_raw_span(0, 4).unwrap();
        assert_eq!(&raw[a..b], b"\\ud83d\\ude00");
    }

    #[test]
    fn key_order_and_whitespace_preserved_with_late_patch() {
        let raw = "{\n  \"z\": 1,\n  \"a\": \"keep\",  \"m\":[2]\n}";
        let root = parse(raw.as_bytes()).unwrap();
        let z = root.get("z").unwrap();
        let patch = RawPatch {
            start: z.span.0,
            end: z.span.1,
            replacement: b"42".to_vec(),
        };
        let out = String::from_utf8(apply_patches(raw.as_bytes(), vec![patch]).unwrap()).unwrap();
        assert_eq!(out, "{\n  \"z\": 42,\n  \"a\": \"keep\",  \"m\":[2]\n}");
    }

    #[test]
    fn malformed_inputs_rejected() {
        assert!(parse(b"{\"a\": ").is_err());
        assert!(parse(b"{}garbage").is_err());
        assert!(parse(b"[]x").is_err());
        assert!(parse(b"\"\\x\"").is_err());
    }
}
