//! `ldm-eval` 命令行入口。

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = ldm_eval::run_cli(&args, &mut out, &mut err);
    let _ = out.flush();
    std::process::exit(code);
}
