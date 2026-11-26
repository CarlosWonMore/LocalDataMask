# 一次性验收脚本：mini 上游（回显示占位符）供 localdatamask-proxy serve 联调
import json, re, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

SEEN = []

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('content-length', 0))
        body = self.rfile.read(n).decode('utf-8')
        toks = re.findall(r'\[\[MASK:[A-Z]+:[A-Z2-7]{8}\]\]', body)
        SEEN.append({'body': body, 'toks': toks})
        phone = next((t for t in toks if 'PHONE' in t), 'NONE')
        resp = {
            "id": "cmpl-1", "object": "chat.completion", "model": "syn-mini",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": f"已登记号码 {phone}"}, "finish_reason": "stop"}],
        }
        data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
        self.send_response(200)
        self.send_header('content-type', 'application/json')
        self.send_header('content-length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        # /seen 调试端点
        data = json.dumps(SEEN, ensure_ascii=False).encode('utf-8')
        self.send_response(200)
        self.send_header('content-type', 'application/json')
        self.send_header('content-length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass

if __name__ == '__main__':
    HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
