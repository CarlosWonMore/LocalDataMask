//! fxgen — fixtures 校验器（幂等，无网络）。
//! 用法: fxgen [--check]

fn main() {
    let issues = ldm_fixtures::audit();
    if issues.is_empty() {
        println!(
            "fixtures manifest v{} 审查通过：所有敏感值已登记并命中合成约定，负例零检出",
            ldm_fixtures::load_manifest().version
        );
        return;
    }
    eprintln!("fixtures 审查失败:");
    for i in &issues {
        eprintln!(" - {i}");
    }
    std::process::exit(1);
}
