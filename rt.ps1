# LocalDataMask Rust 工具链环境引导
# 工具链与数据全部位于 D:\DevelopEnvironment\Rust，不落系统盘。
# 用法:  . .\rt.ps1   或   powershell -Command ". .\rt.ps1; cargo test --workspace"
$env:RUSTUP_HOME = 'D:\DevelopEnvironment\Rust\.rustup'
$env:CARGO_HOME  = 'D:\DevelopEnvironment\Rust\.cargo'
$env:RUSTUP_DIST_SERVER = 'https://rsproxy.cn'
$env:RUSTUP_UPDATE_ROOT = 'https://rsproxy.cn/rustup'
if ($env:PATH -notlike '*DevelopEnvironment\Rust\.cargo\bin*') {
    $env:PATH = "D:\DevelopEnvironment\Rust\.cargo\bin;$env:PATH"
}
