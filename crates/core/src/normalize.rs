//! 输入归一化视图（NORMALIZATION_VERSION 固定，masking-core §确定性依赖它）。
//!
//! 无损映射视图：全角 ASCII 折叠为半角、零宽/软连字剥离、连接符类统一为
//! ASCII '-'、全角空格折叠。检测在归一化文本上进行，替换仍作用于原字节——
//! 归一化只决定"检测到哪里"，不改写输出文本。

/// 固定归一化版本，进入内容身份与复用资格判定。
pub const NORMALIZATION_VERSION: u32 = 1;

pub struct NormalizedView {
    text: String,
    /// 每个归一化字符：(归一化字节起点, 归一化长度, 原文字节起点, 原文字节终点)
    map: Vec<NormMapEntry>,
}

#[derive(Debug, Clone, Copy)]
struct NormMapEntry {
    norm_start: usize,
    #[allow(dead_code)]
    norm_len: usize,
    src_start: usize,
    src_end: usize,
}

enum NormResult {
    Keep(char),
    Drop,
}

fn normalize_char(ch: char) -> NormResult {
    if matches!(
        ch,
        '\u{200b}'..='\u{200f}' | '\u{2060}' | '\u{feff}' | '\u{ad}'
    ) {
        return NormResult::Drop;
    }
    match ch {
        '\u{3000}' => return NormResult::Keep(' '),
        '\u{ff0b}' => return NormResult::Keep('+'),
        '\u{ff0d}' => return NormResult::Keep('-'),
        '\u{ff20}' => return NormResult::Keep('@'),
        '\u{2010}'..='\u{2015}' | '\u{2212}' => return NormResult::Keep('-'),
        _ => {}
    }
    let cp = ch as u32;
    if (0xff01..=0xff5e).contains(&cp) {
        return NormResult::Keep(char::from_u32(cp - 0xfee0).unwrap_or(ch));
    }
    NormResult::Keep(ch)
}

impl NormalizedView {
    pub fn build(src: &str) -> Self {
        let mut text = String::with_capacity(src.len());
        let mut map = Vec::with_capacity(src.chars().count());
        for (byte_idx, ch) in src.char_indices() {
            let chlen = ch.len_utf8();
            match normalize_char(ch) {
                NormResult::Keep(c) => {
                    let nstart = text.len();
                    text.push(c);
                    map.push(NormMapEntry {
                        norm_start: nstart,
                        norm_len: c.len_utf8(),
                        src_start: byte_idx,
                        src_end: byte_idx + chlen,
                    });
                }
                NormResult::Drop => {}
            }
        }
        Self { text, map }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// 归一化文本跨度 [nb, ne) -> 原文字节跨度（覆盖字符的并集区间）。
    /// 被删除的零宽字符位于并集内部时一并被替换（合理：它们本就不该外发）。
    pub fn map_back(&self, nb: usize, ne: usize) -> Option<(usize, usize)> {
        let start = self
            .map
            .iter()
            .find(|e| e.norm_start >= nb)
            .map(|e| e.src_start)?;
        let end = self
            .map
            .iter()
            .rev()
            .find(|e| e.norm_start < ne)
            .map(|e| e.src_end)?;
        if end >= start {
            Some((start, end))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fullwidth_digits_fold() {
        let v = NormalizedView::build("１３８");
        assert_eq!(v.as_str(), "138");
        assert_eq!(v.map_back(0, 3), Some((0, 9)));
    }

    #[test]
    fn zero_width_removed_without_offset_drift() {
        let src = "a\u{200b}b"; // 'a'=1B, ZWSP=3B, 'b'=1B
        let v = NormalizedView::build(src);
        assert_eq!(v.as_str(), "ab");
        assert_eq!(v.map_back(1, 2), Some((4, 5)));
        assert_eq!(v.map_back(0, 1), Some((0, 1)));
    }

    #[test]
    fn dash_variants() {
        // U+2010 连字符折叠为 ASCII '-'
        let v = NormalizedView::build("138‐0013");
        assert_eq!(v.as_str(), "138-0013");
    }

    #[test]
    fn plain_ascii_identity() {
        let v = NormalizedView::build("abc");
        assert_eq!(v.as_str(), "abc");
        assert_eq!(v.map_back(0, 3), Some((0, 3)));
    }
}
