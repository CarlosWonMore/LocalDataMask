#!/usr/bin/env python3
"""工具闭环测试：真实 CodeBuddy 执行一个带 PII 的工具调用，验证参数被恢复成可执行值。

链路：
    codebuddy --model custom-local:interop-echo
      -> serve 8788（脱敏 + 按 --tool-policy 恢复工具参数）
      -> recorder 8443（脚本化：返回一次 Write 调用，content 是占位符）
      -> codebuddy 执行 Write，把 content 写进文件

判据：
    正向：文件里是 13800138000（参数已恢复）
    负对照：去掉 --tool-policy，文件里是 [[MASK:...]]（参数没恢复）

后者是这次测试的关键——它能证明「文件里的真值」确实是代理恢复出来的，
而不是客户端本来就有真值。

用法：
    cargo build -p ldm-proxy --bin localdatamask-proxy
    python tools/agent-interop/tool_loop_test.py
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "target", "debug", "localdatamask-proxy.exe")
REC = os.path.join(ROOT, "tools", "agent-interop", "recorder.py")
POLICY = os.path.join(ROOT, "tools", "agent-interop", "policy.tool.json")
# 启动器路径因机器而异：用环境变量覆盖，默认取技能安装位（本机路径不写死进源码）。
LAUNCHER = os.environ.get(
    "CODEBUDDY_LAUNCHER",
    os.path.join(os.path.expanduser("~"), ".workbuddy", "skills",
                 "codebuddy-cli-delegation__skillhub", "scripts", "codebuddy-cli.js"),
)
OUT = os.path.join(ROOT, "out", "interop.txt")
PHONE = "13800138000"
MODEL = "custom-local:interop-echo"


def free_port(start: int) -> int:
    for p in range(start, start + 60):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    raise RuntimeError("no free port")


def wait_port(port: int, timeout: float = 20.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def seen(port: int) -> list:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/__seen", timeout=15) as r:
        return json.loads(r.read().decode())


def run_case(with_policy: bool) -> dict:
    # models.json 里 interop-echo 固定指向 8788，所以这里不能用随机端口
    up, px = 8443, 8788
    for p in (up, px):  # 上一轮 terminate 后等端口真正释放
        for _ in range(60):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", p)) != 0:
                    break
            time.sleep(0.1)
    if os.path.exists(OUT):
        os.remove(OUT)

    env = dict(os.environ)
    env["LDM_MASTER"] = "interop-tool-master"
    env["LDM_UPSTREAM_KEY"] = "sk-interop-upstream-dummy"
    env.pop("LDM_TOOL_POLICY", None)
    env.pop("LDM_CREDENTIALS", None)

    rec = subprocess.Popen(
        [sys.executable, REC, "--listen", f"127.0.0.1:{up}", "--target", "scripted",
         "--watch", PHONE, "--scripted-write", OUT.replace("\\", "/"),
         "--tool-trigger", "You are CodeBuddy Code"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    srv_args = [BIN, "serve", "--listen", f"127.0.0.1:{px}", "--upstream", f"127.0.0.1:{up}"]
    if with_policy:
        srv_args += ["--tool-policy", POLICY]
    srv = subprocess.Popen(srv_args, cwd=ROOT, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    result = {"policy": with_policy, "file": None, "masks": [], "plain": [], "error": None}
    try:
        if not (wait_port(up) and wait_port(px)):
            result["error"] = "服务未起来"
            return result
        # 用端口占位替换 models.json 里的条目？不行——models.json 写死了 8788。
        # 所以这里必须用 8788：先确认它空闲。
        r = subprocess.run(["node", LAUNCHER, "-p", f"记录手机号 {PHONE}",
                            "--model", MODEL, "--output-format", "json",
                            "--permission-mode", "bypassPermissions"],
                           cwd=ROOT, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=300)
        result["exit"] = r.returncode
        recs = seen(up)
        result["masks"] = [m for e in recs for m in e["masks"]]
        result["plain"] = [p for e in recs for p in e["plain"]]
        result["records"] = len(recs)
        if os.path.exists(OUT):
            with open(OUT, encoding="utf-8", errors="replace") as f:
                result["file"] = f.read()
        else:
            result["error"] = "工具没有写文件"
    except subprocess.TimeoutExpired:
        result["error"] = "codebuddy 超时"
    finally:
        for p in (srv, rec):
            p.terminate()
        for p in (srv, rec):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    return result


def main() -> int:
    # 必须先构建：cargo test 只编测试目标，proxy 二进制可能还是旧的，
    # 拿旧二进制跑端到端会得到「修复没生效」的假结论。
    print("构建 proxy ...")
    build = subprocess.run(["cargo", "build", "-p", "ldm-proxy",
                            "--bin", "localdatamask-proxy", "-q"],
                           cwd=ROOT, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    if build.returncode != 0:
        print("构建失败：")
        print((build.stderr or "")[-1500:])
        return 1
    if not os.path.exists(BIN):
        print("缺少二进制，先 cargo build -p ldm-proxy --bin localdatamask-proxy")
        return 1
    if not os.path.exists(LAUNCHER):
        print(f"缺少启动器 {LAUNCHER}")
        return 1
    # models.json 里 interop-echo 指向 8788，本测试必须占用这个端口
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", 8788)) == 0:
            print("8788 已被占用，先停掉旧的 serve（models.json 里 interop-echo 固定指向 8788）")
            return 1

    print("=" * 60)
    print("正向：配 --tool-policy Write.content=pii")
    pos = run_case(True)
    print(f"  exit={pos.get('exit')} records={pos.get('records')} "
          f"masks={len(pos['masks'])} plain={pos['plain']}")
    print(f"  文件内容: {pos['file']!r}")
    if pos.get("error"):
        print(f"  错误: {pos['error']}")

    print("\n" + "=" * 60)
    print("负对照：不配 --tool-policy")
    neg = run_case(False)
    print(f"  exit={neg.get('exit')} records={neg.get('records')} "
          f"masks={len(neg['masks'])} plain={neg['plain']}")
    print(f"  文件内容: {neg['file']!r}")
    if neg.get("error"):
        print(f"  错误: {neg['error']}")

    print("\n" + "=" * 60)
    ok = True

    def chk(name, cond, extra=""):
        nonlocal ok
        ok = ok and cond
        print(f"{'PASS' if cond else 'FAIL'}  {name}  {extra}")

    chk("正向：上游只见占位符", bool(pos["masks"]) and not pos["plain"],
        f"masks={len(pos['masks'])} plain={pos['plain']}")
    chk("正向：客户端拿到可执行参数", bool(pos["file"]) and PHONE in (pos["file"] or ""),
        repr((pos["file"] or "")[:60]))
    chk("正向：文件里没有占位符", "[[MASK:" not in (pos["file"] or ""))
    # 负对照有两种合法表现：客户端拒绝执行（没写文件），或写了但内容是占位符。
    # 两者都证明「参数没恢复 → 客户端拿不到可执行值」。
    neg_executed = neg["file"] is not None
    chk("负对照：参数未恢复，客户端无法执行",
        (not neg_executed) or ("[[MASK:" in (neg["file"] or "")),
        "未写文件" if not neg_executed else repr((neg["file"] or "")[:60]))
    chk("负对照：没有泄露真值到上游", not neg["plain"], str(neg["plain"]))

    print(f"\n{'工具闭环成立：参数恢复是代理做的' if ok else '有断言失败'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
