#!/usr/bin/env python3
"""LocalDataMask 真实 Agent 联调的录制转发器。

为什么要这一层：
    serve 的上游是裸 TCP 明文（crates/proxy/src/http.rs，`TcpStream::connect`），
    而真实 LLM API 是 HTTPS，serve 连不上。所以链路是

        Agent -> serve(HTTP 127.0.0.1) -> recorder(HTTP) -> 真上游(HTTPS)

    recorder 顺手把每个转发出去的请求体记下来，作为「上游零明文」的证据。

两种模式：
    --target https://api.deepseek.com   真实转发。需要目标平台的 key，通过
                                        serve 的 --upstream-key 或环境变量注入。
    --target scripted                   不连外网。把请求里出现的第一个占位符原样
                                        回显，零成本验证「脱敏 + 回填」两段正确性。

记录端点（只在 recorder 上，不到上游）：
    GET /__seen    已记录的请求摘要
    GET /__reset   清空记录

用法：
    python tools/agent-interop/recorder.py --listen 127.0.0.1:8443 --target scripted
    python tools/agent-interop/recorder.py --listen 127.0.0.1:8443 \
        --target https://api.deepseek.com --watch 13800138000

退出码：监听失败 = 1；参数错误 = 2。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import time
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MASK_RE = re.compile(r"\[\[MASK:[A-Z0-9_]+:[A-Z2-7]{8}\]\]")
# 跳级/逐跳头：不往上游转发，也不回写
HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}
SEEN: list[dict] = []
LOCK = threading.Lock()
OPTS: argparse.Namespace


def mask_headers(headers) -> dict:
    """保留结构，把鉴权值打码，避免记录层自己变成泄密点。"""
    out = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in ("authorization", "x-api-key") and v:
            out[lk] = f"<len:{len(v)}>"
        elif lk in HOP_HEADERS:
            continue
        else:
            out[lk] = v
    return out


def record(path: str, headers, body: str) -> dict:
    masks = MASK_RE.findall(body)
    plain = []
    for secret in OPTS.watch:
        if secret and secret in body:
            plain.append(secret)
    entry = {
        "t": time.strftime("%H:%M:%S"),
        "bytes": len(body.encode("utf-8")),
        "path": path,
        "headers": mask_headers(headers),
        "masks": masks,
        "plain": plain,
        "body": body,
    }
    with LOCK:
        SEEN.append(entry)
    status = "LEAK" if plain else ("masked" if masks else "no-mask")
    print(f"[upstream #{len(SEEN)}] {status} path={path} masks={len(masks)} "
          f"plain={len(plain)} bytes={entry['bytes']}", flush=True)
    return entry


def sse(event: str, obj: dict) -> bytes:
    return f"event: {event}\ndata: {json.dumps(obj, ensure_ascii=False)}\n\n".encode()


def has_tool_result(body: str) -> bool:
    """判断这是不是工具执行后的回传轮次（避免脚本化工具调用无限循环）。"""
    return '"tool_call_id"' in body or '"role":"tool"' in body or '"role": "tool"' in body


def tool_call_response(tool: str, path: str, token: str, stream: bool) -> tuple[str, bytes]:
    """让客户端去写一个文件，内容就是占位符。代理若把参数恢复对了，落盘就是真值。"""
    args = json.dumps({"file_path": path, "content": token}, ensure_ascii=False)
    call = {"id": "call_scripted", "type": "function",
            "function": {"name": tool, "arguments": args}}

    if not stream:
        payload = {
            "id": "chatcmpl-scripted", "object": "chat.completion", "model": "scripted-mini",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": None,
                                                 "tool_calls": [call]},
                         "finish_reason": "tool_calls"}],
        }
        return "application/json", json.dumps(payload, ensure_ascii=False).encode()

    def chunk(delta: dict, finish) -> bytes:
        return b"data: " + json.dumps({
            "id": "chatcmpl-scripted", "object": "chat.completion.chunk", "model": "scripted-mini",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        }, ensure_ascii=False).encode() + b"\n\n"

    frames = [
        chunk({"role": "assistant", "tool_calls": [
            {"index": 0, "id": "call_scripted", "type": "function",
             "function": {"name": tool, "arguments": ""}}]}, None),
        chunk({"tool_calls": [{"index": 0, "function": {"arguments": args}}]}, None),
        chunk({}, "tool_calls"),
        b"data: [DONE]\n\n",
    ]
    return "text/event-stream", b"".join(frames)


def text_response(text: str, stream: bool) -> tuple[str, bytes]:
    if not stream:
        payload = {
            "id": "chatcmpl-scripted", "object": "chat.completion", "model": "scripted-mini",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                         "finish_reason": "stop"}],
        }
        return "application/json", json.dumps(payload, ensure_ascii=False).encode()

    def chunk(delta: dict, finish) -> bytes:
        return b"data: " + json.dumps({
            "id": "chatcmpl-scripted", "object": "chat.completion.chunk", "model": "scripted-mini",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        }, ensure_ascii=False).encode() + b"\n\n"

    head = len(text) // 2 or 1
    return "text/event-stream", b"".join([
        chunk({"role": "assistant", "content": text[:head]}, None),
        chunk({"content": text[head:]}, None),
        chunk({}, "stop"),
        b"data: [DONE]\n\n",
    ])


def scripted_response(body: str, is_anthropic: bool, stream: bool) -> tuple[str, bytes]:
    """回显第一个占位符：脱敏对了上游才有占位符可回显，回填对了客户端才看到真值。"""
    masks = MASK_RE.findall(body)
    echo = f"echo {masks[0]}" if masks else "echo (no mask in request)"

    if OPTS.scripted_write:
        if is_anthropic:
            return text_response("scripted_write 暂只支持 OpenAI 路径", False)
        trigger = OPTS.tool_trigger
        if trigger and trigger not in body:
            # 不是目标请求（例如客户端的后台建议/摘要调用），照常回文本，别塞工具调用
            return text_response(echo, stream)
        if has_tool_result(body):
            # 工具已执行完，给一句终止文本收尾
            return text_response(f"已写入 {OPTS.scripted_write}", stream)
        token = masks[0] if masks else "[[MASK:PHONE:AAAAAAAA]]"
        return tool_call_response(OPTS.scripted_tool, OPTS.scripted_write, token, stream)

    model = "scripted-mini"
    try:
        model = json.loads(body).get("model", model)
    except Exception:
        pass

    if is_anthropic:
        if not stream:
            payload = {
                "id": "msg_scripted", "type": "message", "role": "assistant", "model": model,
                "content": [{"type": "text", "text": echo}],
                "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1},
            }
            return "application/json", json.dumps(payload, ensure_ascii=False).encode()
        head = len(echo) // 2 or 1
        frames = [
            sse("message_start", {"type": "message_start", "message": {
                "id": "msg_scripted", "type": "message", "role": "assistant", "model": model,
                "content": [], "stop_reason": None,
                "usage": {"input_tokens": 1, "output_tokens": 0}}}),
            sse("content_block_start", {"type": "content_block_start", "index": 0,
                                        "content_block": {"type": "text", "text": ""}}),
            # 故意切成两片：占位符跨帧时回填逻辑最容易出错
            sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                        "delta": {"type": "text_delta", "text": echo[:head]}}),
            sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                        "delta": {"type": "text_delta", "text": echo[head:]}}),
            sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
            sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                  "usage": {"output_tokens": 2}}),
            sse("message_stop", {"type": "message_stop"}),
        ]
        return "text/event-stream", b"".join(frames)

    if not stream:
        payload = {
            "id": "chatcmpl-scripted", "object": "chat.completion", "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": echo},
                         "finish_reason": "stop"}],
        }
        return "application/json", json.dumps(payload, ensure_ascii=False).encode()
    head = len(echo) // 2 or 1

    def chunk(delta: dict, finish):
        return b"data: " + json.dumps({
            "id": "chatcmpl-scripted", "object": "chat.completion.chunk", "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        }, ensure_ascii=False).encode() + b"\n\n"

    frames = [
        chunk({"role": "assistant", "content": echo[:head]}, None),
        chunk({"content": echo[head:]}, None),
        chunk({}, "stop"),
        b"data: [DONE]\n\n",
    ]
    return "text/event-stream", b"".join(frames)


def forward(method: str, path: str, headers, body: bytes) -> tuple[str, bytes]:
    u = urlparse(OPTS.target)
    base_path = u.path.rstrip("/")
    conn_cls = HTTPSConnection if u.scheme == "https" else HTTPConnection
    conn = conn_cls(u.hostname, u.port, timeout=OPTS.timeout)
    fwd = {k: v for k, v in headers.items() if k.lower() not in HOP_HEADERS}
    fwd["host"] = u.netloc
    fwd["accept-encoding"] = "identity"  # serve 不认 gzip 压缩体
    try:
        conn.request(method, base_path + path, body=body, headers=fwd)
        resp = conn.getresponse()
        data = resp.read()
        ctype = resp.getheader("content-type", "application/json")
        return ctype, data if resp.status == 200 else b'{"error":{"code":"upstream_status_error"}}'
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, ctype: str, data: bytes) -> None:
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/__seen":
            with LOCK:
                data = json.dumps(SEEN, ensure_ascii=False).encode()
            self._send(200, "application/json", data)
            return
        if self.path == "/__reset":
            with LOCK:
                SEEN.clear()
            self._send(200, "application/json", b'{"reset":true}')
            return
        self._send(404, "application/json", b'{"error":{"code":"recorder_only_post"}}')

    def do_POST(self) -> None:
        n = int(self.headers.get("content-length", 0) or 0)
        raw = self.rfile.read(n).decode("utf-8", errors="replace")
        record(self.path, self.headers, raw)
        stream = '"stream": true' in raw or '"stream":true' in raw
        is_anthropic = self.path.startswith("/v1/messages")

        if OPTS.target == "scripted":
            ctype, data = scripted_response(raw, is_anthropic, stream)
            self._send(200, ctype, data)
            return
        try:
            ctype, data = forward("POST", self.path, self.headers, raw.encode())
        except Exception as exc:  # 网络/证书/超时：如实报，不吞
            msg = json.dumps({"error": {"code": "recorder_forward_failed", "detail": str(exc)}},
                             ensure_ascii=False).encode()
            self._send(502, "application/json", msg)
            return
        self._send(200, ctype, data)

    def log_message(self, *args) -> None:
        pass


def main() -> int:
    global OPTS
    ap = argparse.ArgumentParser(description="LocalDataMask 联调录制转发器")
    ap.add_argument("--listen", default="127.0.0.1:8443")
    ap.add_argument("--target", default="scripted",
                    help="scripted 或 https://host（不带 /v1）")
    ap.add_argument("--watch", action="append", default=[],
                    help="要在上游请求体里搜的测试明文，可重复")
    ap.add_argument("--scripted-write", default="",
                    help="脚本化工具调用模式：第一轮返回一次 Write 调用（内容为占位符），"
                         "收到工具结果后回终止文本。值为要写入的文件路径")
    ap.add_argument("--scripted-tool", default="Write",
                    help="配合 --scripted-write 的工具名（默认 Write）")
    ap.add_argument("--tool-trigger", default="",
                    help="只有请求体含这个子串时才返回工具调用，用于避开后台建议/摘要调用；"
                         "留空表示对所有权请求生效")
    ap.add_argument("--timeout", type=int, default=120)
    OPTS = ap.parse_args()
    if not OPTS.watch:
        OPTS.watch = ["13800138000", "110101199003071234", "zhang.wei@example.com"]
    if OPTS.target != "scripted" and "://" not in OPTS.target:
        print("错误: --target 需要带 scheme，例如 https://api.deepseek.com", file=sys.stderr)
        return 2
    addr, _, port = OPTS.listen.rpartition(":")
    srv = ThreadingHTTPServer((addr or "127.0.0.1", int(port)), Handler)
    print(f"recorder on http://{OPTS.listen} -> {OPTS.target}", flush=True)
    print(f"watch values: {OPTS.watch}", flush=True)
    if OPTS.scripted_write:
        print(f"tool mode: 第一轮返回 {OPTS.scripted_tool}(content=占位符) -> "
              f"{OPTS.scripted_write}，收到工具结果后回终止文本", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
