#!/usr/bin/env python3
"""联调前的代理侧自检：确认「脱敏 + 回填」在四条路径上都对。

它不模拟任何具体 Agent，只回答一个问题：接入前 LocalDataMask 这一侧是不是好的。
如果这里就红，接 Agent 没有意义。

用法：
    cargo build -p ldm-proxy --bin localdatamask-proxy
    python tools/agent-interop/selftest.py

退出码：全部通过 0，有失败 1。
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "target", "debug", "localdatamask-proxy.exe")
PHONE = "13800138000"
IDCARD = "110101199003071233"  # 校验位须合法，否则 L0 会（正确地）拒绝识别
MAIL = "zhang.wei@example.com"
UPSTREAM_KEY = "sk-interop-upstream-dummy"
RESULTS: list[tuple[str, bool, str]] = []


def free_port(start: int) -> int:
    for p in range(start, start + 60):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    raise RuntimeError("找不到空闲端口")


def wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def post(port: int, path: str, payload: dict, headers: dict | None = None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={"content-type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def seen(port: int) -> list[dict]:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/__seen", timeout=10) as r:
        return json.loads(r.read().decode())


def reset(port: int) -> None:
    urllib.request.urlopen(f"http://127.0.0.1:{port}/__reset", timeout=10).read()


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  {detail}" if detail else ""))


def main() -> int:
    if not os.path.exists(BIN):
        print(f"缺少二进制 {BIN}，先跑 cargo build -p ldm-proxy --bin localdatamask-proxy")
        return 1

    up_port, proxy_port = free_port(18443), free_port(18788)
    env = dict(os.environ)
    env["LDM_MASTER"] = "interop-selftest-master"
    env["LDM_UPSTREAM_KEY"] = UPSTREAM_KEY
    env.pop("LDM_TOOL_POLICY", None)
    env.pop("LDM_CREDENTIALS", None)

    recorder = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tools", "agent-interop", "recorder.py"),
         "--listen", f"127.0.0.1:{up_port}", "--target", "scripted",
         "--watch", PHONE, "--watch", IDCARD, "--watch", MAIL],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, text=True)
    serve = subprocess.Popen(
        [BIN, "serve", "--listen", f"127.0.0.1:{proxy_port}",
         "--upstream", f"127.0.0.1:{up_port}"],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, text=True)

    try:
        if not (wait_port(up_port) and wait_port(proxy_port)):
            print("服务未起来")
            return 1

        print("\nOpenAI 非流式 /v1/chat/completions")
        reset(up_port)
        status, body = post(proxy_port, "/v1/chat/completions", {
            "model": "x", "messages": [{"role": "user",
                                        "content": f"记录 {PHONE} 身份证 {IDCARD} 邮箱 {MAIL}"}],
        })
        upstream = seen(up_port)
        text = json.dumps(upstream, ensure_ascii=False)
        check("HTTP 200", status == 200, f"status={status}")
        check("上游收到占位符", bool(upstream and upstream[0]["masks"]),
              f"masks={upstream[0]['masks'] if upstream else []}")
        check("上游零明文", bool(upstream) and not upstream[0]["plain"],
              f"plain={upstream[0]['plain'] if upstream else 'n/a'}")
        check("客户端拿到真值", PHONE in body, body[:90])
        check("客户端无占位符", "[[MASK:" not in body, body[:90])

        print("\nOpenAI 流式 /v1/chat/completions (stream:true)")
        reset(up_port)
        status, body = post(proxy_port, "/v1/chat/completions", {
            "model": "x", "stream": True,
            "messages": [{"role": "user", "content": f"记录 {PHONE}"}],
        })
        upstream = seen(up_port)
        check("HTTP 200", status == 200, f"status={status}")
        check("上游零明文", bool(upstream) and not upstream[0]["plain"])
        check("流内出现真值", PHONE in body, body[:90].replace("\n", " "))
        check("流内无占位符", "[[MASK:" not in body)

        print("\nAnthropic 非流式 /v1/messages")
        reset(up_port)
        status, body = post(proxy_port, "/v1/messages", {
            "model": "x", "max_tokens": 64,
            "system": f"用户手机号 {PHONE}",
            "messages": [{"role": "user", "content": f"邮箱 {MAIL}"}],
        }, {"x-api-key": "sk-interop-dummy", "anthropic-version": "2023-06-01"})
        upstream = seen(up_port)
        check("HTTP 200", status == 200, f"status={status}")
        check("上游零明文", bool(upstream) and not upstream[0]["plain"])
        check("上游转发 x-api-key", bool(upstream) and
              upstream[0]["headers"].get("x-api-key", "").startswith("<len:"),
              str(upstream[0]["headers"].get("x-api-key") if upstream else None))
        check("客户端拿到真值", PHONE in body, body[:90])
        check("客户端无占位符", "[[MASK:" not in body)

        print("\nAnthropic 流式 /v1/messages (stream:true)")
        reset(up_port)
        status, body = post(proxy_port, "/v1/messages", {
            "model": "x", "max_tokens": 64, "stream": True,
            "messages": [{"role": "user", "content": f"记录 {PHONE}"}],
        }, {"x-api-key": "sk-interop-dummy", "anthropic-version": "2023-06-01"})
        upstream = seen(up_port)
        check("HTTP 200", status == 200, f"status={status}")
        check("上游零明文", bool(upstream) and not upstream[0]["plain"])
        check("事件序列完整", all(e in body for e in
                                  ("message_start", "content_block_delta", "message_stop")))
        check("流内出现真值", PHONE in body)

        print("\n边界")
        status, _ = post(proxy_port, "/v1/unknown", {"a": 1})
        check("未知路径 404", status == 404, f"status={status}")
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{proxy_port}/v1/models")
            with urllib.request.urlopen(req, timeout=10) as r:
                status = r.status
        except urllib.error.HTTPError as e:
            status = e.code
        check("GET /v1/models 返回 404（Agent 探测会撞这里）", status == 404,
              f"status={status}")
    finally:
        for p in (serve, recorder):
            p.terminate()
        for p in (serve, recorder):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"\n{passed}/{total} 通过")
    if passed != total:
        print("失败项：")
        for name, ok, detail in RESULTS:
            if not ok:
                print(f"  - {name}  {detail}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
