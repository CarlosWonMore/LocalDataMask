//! 核心数据模型：内容块、实体、补丁与跨度。
//!
//! 所有内容块以原始字节（wire bytes）为一等公民：`ContentBlock::raw` 是在
//! JSON 语境中原样出现的字节（字符串值含转义）。回填/复用产生的补丁一律
//! 作用在原始字节上，保证未触碰字节逐字不变（masking-core / cache-reuse 规格）。

/// 闭区间起点 + 开区间终点的字节跨度（[start, end)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
    pub fn len(&self) -> usize {
        self.end - self.start
    }
    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// 内容块类型（cache-reuse：四类独立复用单元）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockKind {
    /// 普通文本消息内容（messages[].content 字符串或多模态 part 的 text）
    Text,
    /// 助手工具调用参数（arguments JSON 字符串的解码文本）
    ToolCallArgs,
    /// tool 角色消息结果（工具执行输出）
    ToolResult,
    /// 多模态块（图片等；首发不做内容检测，仅登记身份以便审计）
    Multimodal,
}

/// 实体大类。普通 PII 可往返回填；传输秘密永远不可回填；凭据引用是配置标签。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntityClass {
    Pii,
    /// 高置信度 API Key / 私钥 / 令牌：检测即保护，任何目标禁止展开
    TransportSecret,
    /// 受控凭据引用（cred ref 标签本身不是秘密）
    CredentialRef,
}

/// 实体类型（L0 首发集合 + 引用类型）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntityType {
    Phone,
    IdCard,
    BankCard,
    Email,
    Name,
    /// 任意文本（历史遗留位，不使用）
    Generic,
    /// 未注册/已注册的高置信度执行凭据文本
    Credential,
    /// 已注册凭据的引用标签（cred/<tenant>/<name>）
    CredentialRefTag,
    /// 非敏感但被模型结构化为字符串的数值（tool 参数数值恢复用）
    NumberCoerce,
    /// 键名规则命中的秘密值（密码/令牌/密钥）：永不恢复，vault 只存摘要
    Secret,
    /// 病历号类院内标识
    Mrn,
    /// 就诊号类
    VisitNo,
}

impl EntityType {
    /// 占位符模板中的类型标记。
    pub fn tag(&self) -> &'static str {
        use EntityType::*;
        match self {
            Phone => "PHONE",
            IdCard => "IDCARD",
            BankCard => "BANKCARD",
            Email => "EMAIL",
            Name => "NAME",
            Generic => "GENERIC",
            Credential => "CRED",
            CredentialRefTag => "REF",
            NumberCoerce => "NUM",
            Secret => "SECRET",
            Mrn => "MRN",
            VisitNo => "VISIT_NO",
        }
    }

    pub fn class(&self) -> EntityClass {
        use EntityType::*;
        match self {
            Phone | IdCard | BankCard | Email | Name | Generic | NumberCoerce | Mrn | VisitNo => {
                EntityClass::Pii
            }
            Credential | Secret => EntityClass::TransportSecret,
            CredentialRefTag => EntityClass::CredentialRef,
        }
    }
}

/// 检测器命中的实体。`decoded_start`/`decoded_end` 相对所属内容块解码文本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entity {
    pub kind: EntityType,
    /// 解码文本中的跨度
    pub decoded_start: usize,
    pub decoded_end: usize,
    /// 检出原文（仅存活于单请求内存；禁止进入审计/日志/错误）
    pub raw: Vec<u8>,
    /// 归一化值（token 派生输入）
    pub normalized: Vec<u8>,
    /// 该实体所在行/段是否来自数字字面量（数值恢复标记）
    pub from_number_literal: bool,
    /// 检测器修订号
    pub detector_revision: u32,
}

impl Entity {
    pub fn decoded_span(&self) -> Span {
        Span::new(self.decoded_start, self.decoded_end)
    }
    pub fn class(&self) -> EntityClass {
        self.kind.class()
    }
}

/// 对原始字节的替换补丁。codec 负责保证 `replacement` 在目标 JSON 语境下合法。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patch {
    pub span: Span,
    pub replacement: Vec<u8>,
}

/// 一个可独立检测/脱敏/复用的内容块。
///
/// 注意：这里保存的是 **wire 原始字节** 与其解码文本，二者跨度不同；
/// 检测发生在解码文本上，回填与复用作用在原始字节上（design.md §3）。
#[derive(Debug, Clone)]
pub struct ContentBlock {
    pub kind: BlockKind,
    /// 消息角色（system/user/assistant/tool 等，厂商无关字符串）
    pub role: Option<String>,
    /// 块定位别名（如 "messages[2].content"），仅用于审计，禁止含内容
    pub location: String,
    /// 原始 wire 字节（字符串值含外层引号内的转义形式，不含引号本身）
    pub raw: Vec<u8>,
    /// 解码后的文本（检测对象）
    pub decoded: Vec<u8>,
    /// raw 在完整请求 buffer 中的跨度，供 codec 做字节级替换
    pub raw_span: Span,
}
