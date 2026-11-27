//! 进程内凭据注册表与执行目标权限（credential-execution 全规格 / tasks 5.1-5.3）。
//!
//! - `CredentialRegistry`：预先由受保护配置写入 `credential_ref → secret + tenant + audience
//!   + allowed_tools + allowed_fields + target_service`；真实秘密只在单次执行局部出现。
//! - `ExecutionAdapter` trait：代理在工具执行前调用，按工具/字段/目标/受众解析；
//!   未授权一律 `credential_policy_denied`，绝不回退默认高权限凭据。
//! - 普通文本恢复与凭据解析权限分离（普通 PII 可回填进文本；凭据引用仅执行器可见）。

use std::collections::HashMap;

use ldm_core::error::MaskError;
use ldm_core::model::EntityClass;
use zeroize::Zeroizing;

/// 一条受控执行凭据。ref_label 是给模型的引用标识（非秘密）。
#[derive(Debug, Clone)]
pub struct Credential {
    pub ref_label: String,
    pub tenant: String,
    pub audience: String,
    /// 秘密材料；服务形态的仅标签装载为 `None`（代理不持有秘密）
    secret: Option<Zeroizing<Vec<u8>>>,
    /// 允许调用该凭据的工具集合
    pub allowed_tools: Vec<String>,
    /// 允许注入的字段路径（如 "headers.authorization"）
    pub allowed_fields: Vec<String>,
    /// 目标服务标识（禁止跨目标透传）
    pub target_service: String,
    /// 轮换代数：轮换后旧秘密立即失效，引用标签保持稳定（task 5.1/5.2）
    pub generation: u64,
}

/// 受控密钥槽：模型可引用的公开句柄（无鉴权能力）。
#[derive(Debug, Clone)]
pub struct CredentialRef {
    pub label: String,
    pub tenant: String,
    pub audience: String,
}

/// by_label：引用标签 → 凭据（引擎 REF 占位符解析出 label 后按此取用）。
#[derive(Default)]
pub struct CredentialRegistry {
    by_label: HashMap<String, Credential>,
}

impl CredentialRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 受保护配置注册（返回供模型使用的引用句柄）。
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        ref_label: impl Into<String>,
        tenant: impl Into<String>,
        audience: impl Into<String>,
        secret: impl AsRef<[u8]>,
        allowed_tools: Vec<String>,
        allowed_fields: Vec<String>,
        target_service: impl Into<String>,
    ) -> CredentialRef {
        let ref_label = ref_label.into();
        let tenant = tenant.into();
        let audience = audience.into();
        let cr = Credential {
            ref_label: ref_label.clone(),
            tenant: tenant.clone(),
            audience: audience.clone(),
            secret: Some(Zeroizing::new(secret.as_ref().to_vec())),
            allowed_tools,
            allowed_fields,
            target_service: target_service.into(),
            generation: 0,
        };
        let out = CredentialRef {
            label: ref_label.clone(),
            tenant,
            audience,
        };
        self.by_label.insert(ref_label, cr);
        out
    }

    /// 仅标签注册：只装元数据（租户/受众/目标服务/允许工具与字段），不含秘密材料。
    ///
    /// 服务形态（serve）用它在客户端执行模式下完成鉴权槽校验；执行器侧的
    /// `resolve_secret` 对这类凭据失败关闭（`no-secret-material`）。
    pub fn register_label_only(
        &mut self,
        ref_label: impl Into<String>,
        tenant: impl Into<String>,
        audience: impl Into<String>,
        allowed_tools: Vec<String>,
        allowed_fields: Vec<String>,
        target_service: impl Into<String>,
    ) -> CredentialRef {
        let ref_label = ref_label.into();
        let tenant = tenant.into();
        let audience = audience.into();
        let cr = Credential {
            ref_label: ref_label.clone(),
            tenant: tenant.clone(),
            audience: audience.clone(),
            secret: None,
            allowed_tools,
            allowed_fields,
            target_service: target_service.into(),
            generation: 0,
        };
        let out = CredentialRef {
            label: ref_label.clone(),
            tenant,
            audience,
        };
        self.by_label.insert(ref_label, cr);
        out
    }

    pub fn get(&self, ref_label: &str) -> Option<&Credential> {
        self.by_label.get(ref_label)
    }

    /// 按秘密原文反查引用标签（脱敏分流用：已注册 -> REF）。
    /// 仅标签凭据没有秘密材料，必须跳过，否则会被误判为已注册。
    pub fn find_label_for_secret(&self, secret: &[u8]) -> Option<String> {
        self.by_label
            .iter()
            .find(|(_, c)| c.secret.as_ref().is_some_and(|s| s.as_slice() == secret))
            .map(|(k, _)| k.clone())
    }

    /// 轮换：保持 ref_label 不变，替换秘密并递增 generation（旧值清零）。
    pub fn rotate(
        &mut self,
        ref_label: &str,
        new_secret: impl AsRef<[u8]>,
    ) -> Result<u64, MaskError> {
        let c = self
            .by_label
            .get_mut(ref_label)
            .ok_or(MaskError::CredentialPolicyDenied {
                reason: "rotate-unknown-ref",
            })?;
        c.secret = Some(Zeroizing::new(new_secret.as_ref().to_vec()));
        c.generation += 1;
        Ok(c.generation)
    }

    /// 该秘密文本是否已注册（脱敏分流：已注册 → REF 占位符，未注册 → 阻断）。
    pub fn is_registered_secret(&self, raw_secret: &[u8]) -> bool {
        self.by_label.values().any(|c| {
            c.secret
                .as_ref()
                .is_some_and(|s| s.as_slice() == raw_secret)
        })
    }
}

impl Credential {
    /// 受控取用：仅执行路径调用；返回的秘密只在该次执行局部存活。
    /// 仅标签凭据没有秘密材料，返回 `None`（调用方必须失败关闭）。
    pub fn secret_view(&self) -> Option<Vec<u8>> {
        self.secret.as_ref().map(|s| s.as_slice().to_vec())
    }
}

/// 鉴权槽的统一判定：客户端恢复路径与执行器路径必须共用。
/// 目标服务缺失视为无法证明受众，直接拒绝，不得回退到凭据自身的 target_service。
pub fn authorize_auth_slot(
    cred: &Credential,
    tenant: &str,
    tool: &str,
    field_path: &str,
    target_service: Option<&str>,
) -> Result<(), MaskError> {
    if cred.tenant != tenant {
        return Err(MaskError::CredentialPolicyDenied {
            reason: "cross-tenant",
        });
    }
    if !cred.allowed_tools.iter().any(|t| t == tool) {
        return Err(MaskError::CredentialPolicyDenied {
            reason: "tool-not-allowed",
        });
    }
    if !cred.allowed_fields.iter().any(|f| f == field_path) {
        return Err(MaskError::CredentialPolicyDenied {
            reason: "field-not-allowed",
        });
    }
    let Some(target) = target_service else {
        return Err(MaskError::CredentialPolicyDenied {
            reason: "unknown-target",
        });
    };
    // 目标一致（禁止跨服务透传令牌）
    if target != cred.target_service {
        return Err(MaskError::CredentialPolicyDenied {
            reason: "audience-mismatch",
        });
    }
    // 受众一致：凭据签发受众必须覆盖本次调用目标，受众与目标分离时同样不得放行。
    if target != cred.audience {
        return Err(MaskError::CredentialPolicyDenied {
            reason: "audience-mismatch",
        });
    }
    Ok(())
}

/// 执行目标上下文：由可信执行器在解析引用时校验。
pub struct ExecContext<'a> {
    pub tool: &'a str,
    pub field_path: &'a str,
    pub tenant: &'a str,
    /// 目标服务（若已知）
    pub target_service: Option<&'a str>,
    /// 是否为鉴权字段（凭据仅允许注入鉴权字段，普通文本字段一律拒绝）
    pub is_auth_field: bool,
}

/// 执行端口：代理把工具调用参数交给已注册执行适配器，由其解析凭据。
/// 返回的注入值仅在实现方栈内的局部存活。
pub trait ExecutionAdapter {
    /// 凭据注册表访问（用于把 ref_label 解析为秘密）。
    fn registry(&self) -> &CredentialRegistry;

    /// 校验并取用凭据。任何维度不符都返回 Err，绝不回退默认凭据。
    fn resolve_secret(&self, ref_label: &str, ctx: &ExecContext<'_>) -> Result<Vec<u8>, MaskError> {
        let c = self
            .registry()
            .get(ref_label)
            .ok_or(MaskError::CredentialPolicyDenied {
                reason: "unknown-ref",
            })?;
        // 字段白名单 + 仅鉴权字段（凭据只允许注入鉴权槽）
        if !ctx.is_auth_field {
            return Err(MaskError::CredentialPolicyDenied {
                reason: "field-not-auth-slot",
            });
        }
        // 租户 / 工具 / 字段 / 目标必填 / 目标一致 / 受众一致：与客户端恢复路径共用同一判定。
        authorize_auth_slot(c, ctx.tenant, ctx.tool, ctx.field_path, ctx.target_service)?;
        c.secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
            .ok_or(MaskError::CredentialPolicyDenied {
                reason: "no-secret-material",
            })
    }
}

/// 判断一个已解析文本是否属于某 EntityClass（供普通/凭据恢复分离）。
pub fn class_allows_text_restore(class: EntityClass) -> bool {
    matches!(class, EntityClass::Pii | EntityClass::CredentialRef)
}

/// 把 CredentialRegistry 适配为 store 层的 CredentialHook。
pub struct RegistryHook<'a>(pub &'a CredentialRegistry);

impl ldm_store::engine::CredentialHook for RegistryHook<'_> {
    fn lookup_registered(&self, raw_secret: &[u8]) -> Option<String> {
        self.0.find_label_for_secret(raw_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Adapter(CredentialRegistry);
    impl ExecutionAdapter for Adapter {
        fn registry(&self) -> &CredentialRegistry {
            &self.0
        }
    }

    fn reg() -> CredentialRegistry {
        let mut r = CredentialRegistry::new();
        r.register(
            "cred/stripe-main",
            "t1",
            "stripe",
            b"sk-live-secret-9999",
            vec!["charge.create".into()],
            vec!["headers.authorization".into()],
            "stripe",
        );
        r
    }

    #[test]
    fn allowed_path_succeeds_and_otherwise_denied() {
        let a = Adapter(reg());
        let ok = a.resolve_secret(
            "cred/stripe-main",
            &ExecContext {
                tool: "charge.create",
                field_path: "headers.authorization",
                tenant: "t1",
                target_service: Some("stripe"),
                is_auth_field: true,
            },
        );
        assert_eq!(ok.unwrap(), b"sk-live-secret-9999");

        // 工具不在白名单
        let e1 = a.resolve_secret(
            "cred/stripe-main",
            &ExecContext {
                tool: "other.tool",
                field_path: "headers.authorization",
                tenant: "t1",
                target_service: Some("stripe"),
                is_auth_field: true,
            },
        );
        assert!(matches!(e1, Err(MaskError::CredentialPolicyDenied { .. })));

        // 字段是普通文本（非鉴权）
        let e2 = a.resolve_secret(
            "cred/stripe-main",
            &ExecContext {
                tool: "charge.create",
                field_path: "body.note",
                tenant: "t1",
                target_service: Some("stripe"),
                is_auth_field: false,
            },
        );
        assert!(matches!(e2, Err(MaskError::CredentialPolicyDenied { .. })));

        // 跨租户
        let e3 = a.resolve_secret(
            "cred/stripe-main",
            &ExecContext {
                tool: "charge.create",
                field_path: "headers.authorization",
                tenant: "tX",
                target_service: Some("stripe"),
                is_auth_field: true,
            },
        );
        assert!(matches!(
            e3,
            Err(MaskError::CredentialPolicyDenied {
                reason: "cross-tenant"
            })
        ));
    }

    #[test]
    fn audience_mismatch_denies_transitive_forward() {
        let a = Adapter(reg());
        let e = a.resolve_secret(
            "cred/stripe-main",
            &ExecContext {
                tool: "charge.create",
                field_path: "headers.authorization",
                tenant: "t1",
                target_service: Some("paypal"),
                is_auth_field: true,
            },
        );
        assert!(matches!(
            e,
            Err(MaskError::CredentialPolicyDenied {
                reason: "audience-mismatch"
            })
        ));
    }

    #[test]
    fn unknown_exec_target_is_denied() {
        // 8.3：执行目标未知（None）不得绕过目标与 audience 校验。
        let a = Adapter(reg());
        let e = a.resolve_secret(
            "cred/stripe-main",
            &ExecContext {
                tool: "charge.create",
                field_path: "headers.authorization",
                tenant: "t1",
                target_service: None,
                is_auth_field: true,
            },
        );
        assert!(
            matches!(
                e,
                Err(MaskError::CredentialPolicyDenied {
                    reason: "unknown-target"
                })
            ),
            "未声明目标服务必须拒绝: {e:?}"
        );
    }

    #[test]
    fn audience_field_participates_in_decision() {
        // 8.3：Credential.audience 必须参与判定。目标服务匹配但 audience 不同 -> 拒绝。
        let mut r = CredentialRegistry::new();
        r.register(
            "cred/aud-limited",
            "t1",
            "crm-v2",
            b"sk-live-secret-9999",
            vec!["charge.create".into()],
            vec!["headers.authorization".into()],
            "stripe",
        );
        let a = Adapter(r);
        let e = a.resolve_secret(
            "cred/aud-limited",
            &ExecContext {
                tool: "charge.create",
                field_path: "headers.authorization",
                tenant: "t1",
                target_service: Some("stripe"),
                is_auth_field: true,
            },
        );
        assert!(
            matches!(
                e,
                Err(MaskError::CredentialPolicyDenied {
                    reason: "audience-mismatch"
                })
            ),
            "audience 不匹配必须拒绝: {e:?}"
        );
    }

    #[test]
    fn rotation_keeps_ref_but_changes_secret() {
        let mut r = reg();
        let old = r.get("cred/stripe-main").unwrap().generation;
        let gen = r.rotate("cred/stripe-main", b"sk-rotated-0000000").unwrap();
        assert_eq!(gen, old + 1);
        assert!(r.is_registered_secret(b"sk-rotated-0000000"));
        assert!(!r.is_registered_secret(b"sk-live-secret-9999"));
        // 模型侧标签保持：ref 仍可查询
        assert!(r.get("cred/stripe-main").is_some());
    }

    #[test]
    fn label_only_cannot_yield_secret() {
        // S3：仅标签凭据没有秘密材料，执行器侧解析必须失败关闭。
        let mut r = CredentialRegistry::new();
        r.register_label_only(
            "cred/label-only",
            "t1",
            "stripe",
            vec!["charge.create".into()],
            vec!["headers.authorization".into()],
            "stripe",
        );
        let a = Adapter(r);
        let e = a.resolve_secret(
            "cred/label-only",
            &ExecContext {
                tool: "charge.create",
                field_path: "headers.authorization",
                tenant: "t1",
                target_service: Some("stripe"),
                is_auth_field: true,
            },
        );
        assert!(
            matches!(
                e,
                Err(MaskError::CredentialPolicyDenied {
                    reason: "no-secret-material"
                })
            ),
            "仅标签凭据不得返回空值或占位符: {e:?}"
        );
    }

    #[test]
    fn unknown_ref_denied() {
        let a = Adapter(reg());
        let e = a.resolve_secret(
            "cred/fake",
            &ExecContext {
                tool: "charge.create",
                field_path: "headers.authorization",
                tenant: "t1",
                target_service: Some("stripe"),
                is_auth_field: true,
            },
        );
        assert!(matches!(
            e,
            Err(MaskError::CredentialPolicyDenied {
                reason: "unknown-ref"
            })
        ));
    }
}
