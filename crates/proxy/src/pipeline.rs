//! 会话解析与上行请求脱敏（组 3.1/3.2 请求侧 + 组 4 全部）。
//!
//! 流程：认证主体 -> 可信标头复合键 -> 三作用域；块解码保留 raw span；
//! 复用仅精确内容身份命中（无标头请求级隔离时结构上查不到跨请求记录）；
//! 补丁只作用于允许内容：messages 文本 / 历史 tool calls / tool 结果；
//! 工具定义与一切控制字段、鉴权头、缓存元数据不动（定义含秘密则配置拒绝）。

use ldm_codec::json_span::{apply_patches, escape_json, parse, RawPatch};
use ldm_codec::protocol::{self, Protocol};
use ldm_core::audit::{AuditAction, AuditEvent};
use ldm_core::error::{DetectorVersions, MaskError};
use ldm_core::model::BlockKind;
use ldm_core::model::EntityType;
use ldm_core::normalize::NormalizedView;
use ldm_core::scope::{StateScope, TokenScope, VaultVisibility};
use ldm_store::engine::{mask, CredentialHook, MaskItemWire};
use ldm_store::reuse::{ReuseDecision, ReuseStore, UpgradeMode};
use ldm_store::sessions::{SessionStore, TrustedHeaderConfig};
use ldm_store::vault::{correlation_id, KeyRing, VaultManager};

pub const CURRENT_VERSIONS: DetectorVersions = DetectorVersions {
    normalization: NORMALIZATION_VERSION,
    detector: DETECTOR_VERSION,
    policy: POLICY_VERSION,
};

use ldm_core::normalize::NORMALIZATION_VERSION;
use ldm_detector::{DETECTOR_VERSION, POLICY_VERSION};

/// 请求级作用域三件套 + 审计关联。
#[derive(Debug, Clone)]
pub struct RequestCtx {
    pub token: TokenScope,
    pub state: StateScope,
    pub vault: VaultVisibility,
    pub correlation: String,
    pub session_alias: String,
    pub client_fpr: Option<String>,
    /// 本请求的线上协议；阶段 1 恒为 `OpenAi`，serve 在阶段 2 按路径改写。
    pub protocol: Protocol,
}

/// 工具调用的唯一执行者（tasks 8.1/8.2 语义闸门）。
///
/// 一个 tool_call 只允许交给一方执行：要么代理受控执行器，要么客户端。
/// 禁止把同一调用既下发给客户端又在本地执行（双重执行会重复业务副作用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolExecutor {
    /// 客户端执行：代理不执行任何工具，把已恢复为客户端可执行形态的参数下发。
    Client,
    /// 代理受控执行器执行：必须有可校验的工具 Schema，且不再把该调用下发给客户端。
    Proxy,
}

/// 管线配置（不含任何秘密；秘密在 KeyRing / CredentialRegistry）。
pub struct PipelineConfig {
    pub tenant: String,
    pub token_namespace: String,
    pub trusted_headers: TrustedHeaderConfig,
    /// 升级模式：常规 / 安全修复 / 强制重扫
    pub upgrade: UpgradeMode,
    /// 工具调用唯一执行者。默认客户端执行：代理不越权执行未声明 Schema 的调用。
    pub executor: ToolExecutor,
}

impl PipelineConfig {
    pub fn routine(tenant: impl Into<String>) -> Self {
        Self {
            tenant: tenant.into(),
            token_namespace: format!(
                "l0-d{DETECTOR_VERSION}-n{NORMALIZATION_VERSION}-p{POLICY_VERSION}"
            ),
            trusted_headers: TrustedHeaderConfig::default(),
            upgrade: UpgradeMode::Routine,
            executor: ToolExecutor::Client,
        }
    }

    /// 切换为代理受控执行器模式（要求请求声明工具 Schema）。
    pub fn with_proxy_executor(mut self) -> Self {
        self.executor = ToolExecutor::Proxy;
        self
    }
}

/// 会话级组合存储。
pub struct Engine {
    pub cfg: PipelineConfig,
    pub keys: KeyRing,
    pub sessions: SessionStore,
    pub vaults: VaultManager,
    pub reuse: ReuseStore,
    /// 当前生效版本；安全修复升级测试会 bump 它。
    pub version: DetectorVersions,
}

impl Engine {
    pub fn new(cfg: PipelineConfig, keys: KeyRing) -> Self {
        Self {
            cfg,
            keys,
            sessions: SessionStore::new(),
            vaults: VaultManager::new(),
            reuse: ReuseStore::new(),
            version: CURRENT_VERSIONS,
        }
    }

    /// 提升检测器版本（模拟安全修复升级）。
    pub fn bump_detector_revision(&mut self, rev: u32) {
        self.version.detector = rev;
    }

    /// 为一次入站请求建立作用域。
    /// `client_id` 是已认证的客户端标识（可由 API Key 指纹充当，调用方决定）；
    /// 可信标头按配置启用；无标头使用随机 request uuid 仅隔离。
    pub fn open_request(
        &mut self,
        client_id: &str,
        headers_lower: &[(String, String)],
        request_uuid: impl Into<String>,
    ) -> RequestCtx {
        let uuid = request_uuid.into();
        let state = self.sessions.resolve_state_scope(
            &self.cfg.trusted_headers,
            &self.cfg.tenant,
            client_id,
            headers_lower,
        );
        let (state, visibility, alias) = match &state {
            Some(StateScope::Trusted(session)) => {
                let alias = short_alias(&self.keys, &session.canonical());
                (
                    StateScope::Trusted(session.clone()),
                    VaultVisibility::Trusted(session.clone()),
                    alias,
                )
            }
            _ => {
                let alias = short_alias(&self.keys, uuid.as_bytes());
                (
                    StateScope::Request(uuid.clone()),
                    VaultVisibility::Request(uuid.clone()),
                    alias,
                )
            }
        };
        let token = TokenScope::new(
            self.cfg.tenant.clone(),
            client_id.to_string(),
            self.cfg.token_namespace.clone(),
        );
        let correlation = correlation_id(&self.keys, format!("req\x1f{uuid}").as_bytes());
        RequestCtx {
            token,
            state,
            vault: visibility,
            correlation,
            session_alias: alias,
            client_fpr: None,
            protocol: Protocol::OpenAi,
        }
    }

    /// 可信压缩标头处理（4.3 / 8.4）：推进前缀代次，并**实际**失效旧复用记录；
    /// vault 与 token 映射保留（压缩后受控回填必须仍然可用）。
    pub fn note_compaction(
        &mut self,
        ctx: &mut RequestCtx,
        audit: &dyn ldm_core::audit::AuditSink,
    ) {
        if let StateScope::Trusted(session) = ctx.state.clone() {
            let g = self.sessions.note_compaction(&session);
            // 代次推进必须落到复用记录上，不能只递增计数：
            // 旧代次记录在此整体移除，后续请求对这些块只能整块重检。
            let invalidated = self.reuse.invalidate_stale_generations(&ctx.vault, g);
            audit.record(
                AuditEvent::new(
                    AuditAction::ClientCompaction,
                    ctx.correlation.clone(),
                    CURRENT_VERSIONS,
                )
                .with_session(ctx.session_alias.clone())
                .with_count(invalidated),
            );
        }
    }

    /// 上行请求体脱敏。无命中时原 buffer 逐字节返回；失败关闭。
    /// 字段解构：vaults 可变的、reuse/keys 分开借用，避免整 Engine 冲突。
    pub fn mask_request(
        &mut self,
        body: &[u8],
        ctx: &RequestCtx,
        creds: &dyn CredentialHook,
        audit: &dyn ldm_core::audit::AuditSink,
    ) -> Result<Vec<u8>, MaskError> {
        let root = parse(body)?;
        protocol::ensure_request_shape(ctx.protocol, &root)?;

        // 1) 工具定义凭据闸门（tool-calling §工具定义默认不进入普通脱敏）：
        // 高置信度凭据与键名命中的明文秘密（password=... / "password": "..."）都是配置错误；
        // 工具定义随每次请求长期发送，不得用可逆占位符掩盖后继续外发。
        for s in protocol::tool_definition_strings(ctx.protocol, &root) {
            let view = NormalizedView::build(s);
            let hits = ldm_detector::detect(&view, &ldm_detector::DetectOptions::default());
            if hits
                .iter()
                .any(|e| matches!(e.kind, EntityType::Credential | EntityType::Secret))
            {
                audit.record(AuditEvent::new(
                    AuditAction::UpstreamBlocked,
                    ctx.correlation.clone(),
                    CURRENT_VERSIONS,
                ));
                return Err(MaskError::ConfigSafetyError {
                    reason: "tool definition contains high-confidence credential or keyed secret",
                });
            }
        }

        let blocks = protocol::request_blocks(ctx.protocol, &root);
        let trusted = ctx.state.is_trusted();
        let mut patches: Vec<RawPatch> = Vec::new();
        let mut masked_total = 0usize;
        // 本请求是否脱敏过键名秘密（Masked 事件带 entity_type = "SECRET"，审计不含原值）
        let mut masked_secret = false;
        // 压缩代次：可信会话才有非零代次；请求级可见域恒为 0（不跨请求复用）。
        // 必须在解构 self 之前读取（sessions 与 reuse 同属 self）。
        let prefix_generation = match &ctx.state {
            StateScope::Trusted(s) => self.sessions.generation(s),
            StateScope::Request(_) => 0,
        };

        let Engine {
            cfg,
            keys,
            vaults,
            reuse,
            version,
            ..
        } = self;
        let cur = *version;
        let visibility = ctx.vault.clone();
        let vault = vaults.vault_for(&visibility);

        for block in &blocks {
            if matches!(block.kind, BlockKind::Multimodal) {
                continue;
            }
            let node = block.node;
            // 数值叶子（Anthropic tool_use.input 的裸数字）：原值在 node.span，
            // 脱敏结果是带引号的字符串占位，补丁必须覆盖含引号区的完整 span。
            // 数值节点没有字符串内部区（inner=(0,0)），复用记录也不适用。
            let number_block = block.number_literal;
            let (content_span, raw_content) = if number_block {
                (node.span, &body[node.span.0..node.span.1])
            } else {
                (node.inner, &body[node.inner.0..node.inner.1])
            };
            let kind_str = kind_str(block.kind);

            // 复用查询（仅可信标头模式；数值叶子不复用，语义是裸字面量而非字符串块）
            if trusted && !number_block {
                let decision = reuse.check(
                    keys,
                    &ctx.vault,
                    block.kind,
                    block.role,
                    block.member_key,
                    raw_content,
                    &cur,
                    cfg.upgrade,
                    prefix_generation,
                );
                match decision {
                    ReuseDecision::Hit {
                        masked_raw_bytes,
                        recorded_versions: _,
                    } => {
                        if masked_raw_bytes.as_slice() != raw_content {
                            patches.push(RawPatch {
                                start: content_span.0,
                                end: content_span.1,
                                replacement: masked_raw_bytes,
                            });
                        }
                        audit.record(
                            AuditEvent::new(
                                AuditAction::CacheHit,
                                ctx.correlation.clone(),
                                CURRENT_VERSIONS,
                            )
                            .with_block(kind_str, block.location.clone())
                            .with_session(ctx.session_alias.clone()),
                        );
                        continue;
                    }
                    ReuseDecision::Blocked { .. } => {
                        // 安全升级阻断旧结果：重检后必须更新记录并审计
                        audit.record(
                            AuditEvent::new(
                                AuditAction::CacheRebuild,
                                ctx.correlation.clone(),
                                CURRENT_VERSIONS,
                            )
                            .with_block(kind_str, block.location.clone())
                            .with_session(ctx.session_alias.clone()),
                        );
                    }
                    ReuseDecision::Recheck { .. } => {
                        audit.record(
                            AuditEvent::new(
                                AuditAction::CacheMiss,
                                ctx.correlation.clone(),
                                CURRENT_VERSIONS,
                            )
                            .with_block(kind_str, block.location.clone())
                            .with_session(ctx.session_alias.clone()),
                        );
                    }
                }
            }

            if block.decoded.is_empty() {
                continue;
            }

            let view = NormalizedView::build(block.decoded);
            let det_opts = ldm_detector::DetectOptions {
                number_literal_context: matches!(block.kind, BlockKind::ToolCallArgs),
            };
            // 成员键（对象成员块才有）作为上下文参与键名判定：键不进检测文本、不进跨度。
            let entities = ldm_detector::detect_member(&view, block.member_key, &det_opts);

            let mut items = Vec::new();
            let mut cur_end = 0usize;
            for mut e in entities {
                if number_block {
                    // 整个叶子就是 JSON 数字字面量：恢复时必须回到数值类型
                    e.from_number_literal = true;
                }
                let Some((ds, de)) = view.map_back(e.decoded_start, e.decoded_end) else {
                    continue;
                };
                if ds < cur_end {
                    continue;
                }
                cur_end = de;
                items.push(MaskItemWire {
                    entity: e,
                    src_start: ds,
                    src_end: de,
                });
            }
            masked_total += items.len();
            if items.iter().any(|i| i.entity.kind == EntityType::Secret) {
                masked_secret = true;
            }

            let mask_res = mask(block.decoded, items, keys, &ctx.token, vault, creds);
            if let Err(e) = &mask_res {
                if matches!(e, MaskError::UnregisteredCredential { .. }) {
                    // 阻断事件审计：可分类、可关联、不含原值
                    audit.record(
                        AuditEvent::new(
                            AuditAction::UpstreamBlocked,
                            ctx.correlation.clone(),
                            CURRENT_VERSIONS,
                        )
                        .with_block(kind_str, block.location.clone()),
                    );
                }
            }
            let (_masked_text, mp) = mask_res?;

            for p in &mp {
                if number_block {
                    // mask() 已按 from_number_literal 把占位符包成 JSON 字符串，
                    // 这里直接替换数值字面量的完整 span，不再额外转义。
                    patches.push(RawPatch {
                        start: content_span.0,
                        end: content_span.1,
                        replacement: p.replacement.as_bytes().to_vec(),
                    });
                    continue;
                }
                let (ra, rb) = node.decoded_to_raw_span(p.start, p.end).ok_or(
                    MaskError::MalformedRequest {
                        reason: "entity span not string-aligned",
                    },
                )?;
                let repl = escape_json(p.replacement.as_bytes());
                patches.push(RawPatch {
                    start: ra,
                    end: rb,
                    replacement: repl,
                });
            }

            if trusted && !number_block {
                reuse.record_masked_span(
                    keys,
                    &ctx.vault,
                    block.kind,
                    block.role,
                    block.member_key,
                    body,
                    node,
                    &mp,
                    cur,
                    prefix_generation,
                );
            }
        }

        if patches.is_empty() {
            audit.record(
                AuditEvent::new(
                    AuditAction::Masked,
                    ctx.correlation.clone(),
                    CURRENT_VERSIONS,
                )
                .with_count(0),
            );
            return Ok(body.to_vec());
        }
        out_patch_log(audit, ctx, masked_total, masked_secret);
        apply_patches(body, patches)
    }

    /// 销毁请求级映射（请求结束后禁止再解析其 token）。
    pub fn close_request(&mut self, ctx: &RequestCtx) {
        if let VaultVisibility::Request(uuid) = &ctx.vault {
            self.vaults.discard_request(uuid);
        }
    }

    /// 管理员显式重扫：使指定可见域的复用记录全部失效并审计影响块数（cache-reuse §管理员显式重扫）。
    pub fn admin_rescan(
        &mut self,
        visibility: &VaultVisibility,
        correlation: &str,
        alias: &str,
        audit: &dyn ldm_core::audit::AuditSink,
    ) -> usize {
        let removed = self.reuse.invalidate(visibility);
        audit.record(
            AuditEvent::new(AuditAction::Rescan, correlation.to_string(), self.version)
                .with_session(alias.to_string())
                .with_count(removed),
        );
        removed
    }
}

fn out_patch_log(
    audit: &dyn ldm_core::audit::AuditSink,
    ctx: &RequestCtx,
    n: usize,
    has_secret: bool,
) {
    let mut ev = AuditEvent::new(
        AuditAction::Masked,
        ctx.correlation.clone(),
        CURRENT_VERSIONS,
    )
    .with_count(n);
    // 键名本身不是秘密，可记录类型用于定位误报；原值不出现在任何审计字段
    if has_secret {
        ev = ev.with_entity("SECRET");
    }
    audit.record(ev);
}

fn kind_str(k: BlockKind) -> &'static str {
    match k {
        BlockKind::Text => "text",
        BlockKind::ToolCallArgs => "tool_args",
        BlockKind::ToolResult => "tool_result",
        BlockKind::Multimodal => "multimodal",
    }
}

fn short_alias(keys: &KeyRing, input: &[u8]) -> String {
    let d = keys.mac(ldm_store::vault::INFO_CORRELATION, input);
    d[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// ReuseStore 扩展：便捷登记「原始节点 -> 已脱敏线上字节」。
trait ReuseRecordExt {
    #[allow(clippy::too_many_arguments)]
    fn record_masked_span(
        &mut self,
        keys: &KeyRing,
        visibility: &VaultVisibility,
        kind: BlockKind,
        role: Option<&str>,
        member_key: Option<&str>,
        body: &[u8],
        node: &ldm_codec::json_span::Node<'_>,
        decoded_patches: &[ldm_store::engine::MaskPatch],
        versions: DetectorVersions,
        prefix_generation: u64,
    );
}

impl ReuseRecordExt for ReuseStore {
    #[allow(clippy::too_many_arguments)]
    fn record_masked_span(
        &mut self,
        keys: &KeyRing,
        visibility: &VaultVisibility,
        kind: BlockKind,
        role: Option<&str>,
        member_key: Option<&str>,
        body: &[u8],
        node: &ldm_codec::json_span::Node<'_>,
        decoded_patches: &[ldm_store::engine::MaskPatch],
        versions: DetectorVersions,
        prefix_generation: u64,
    ) {
        let raw_inner = &body[node.inner.0..node.inner.1];
        // decoded 补丁坐标经转义映射得到该块独立的 raw 补丁序列（相对 raw_inner）
        let mut rp: Vec<RawPatch> = Vec::with_capacity(decoded_patches.len());
        for p in decoded_patches {
            if let Some((a, b)) = node.decoded_to_raw_span(p.start, p.end) {
                let ra = a - node.inner.0;
                let rb = b - node.inner.0;
                rp.push(RawPatch {
                    start: ra,
                    end: rb,
                    replacement: escape_json(p.replacement.as_bytes()),
                });
            }
        }
        if let Ok(masked) = apply_patches(raw_inner, rp) {
            self.record(
                keys,
                visibility,
                kind,
                role,
                member_key,
                raw_inner,
                masked,
                versions,
                prefix_generation,
            );
        }
    }
}

// 请求级 vault 的可见性说明：同一次入站请求的多轮（tool 循环）共用同一
// Request uuid，因此本轮写入、下一轮可解析；不同 uuid 天然隔离。
