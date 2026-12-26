"""The parts of Resend, Amazon SES and Amazon SNS that the gateway calls. A word in the subject says what
goes wrong."""

import json, ssl, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

seen = set()


def first(subject):
    is_first = subject not in seen
    seen.add(subject)
    return is_first


class Cloud(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, status, body, kind="application/json"):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.endswith(".pem"):
            self.answer(200, open("/cloud/sns.pem", "rb").read(), "application/x-pem-file")
        elif self.path == "/v2/email/account":
            quota = {"Max24HourSend": 1000, "MaxSendRate": 10, "SentLast24Hours": 0}
            self.answer(200, {"SendingEnabled": True, "ProductionAccessEnabled": True, "SendQuota": quota})
        else:
            self.answer(200, {"data": []})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers["Host"].startswith("email."):
            return self.answer(200, {"MessageId": str(uuid.uuid4())})
        subject = body["subject"]
        if "throttled" in subject and ("always" in subject or first(subject)):
            self.answer(429, {"name": "rate_limit_exceeded", "message": "Too many requests"})
        elif "rejected" in subject and first(subject):
            self.answer(422, {"name": "validation_error", "message": "No"})
        else:
            self.answer(200, {"id": str(uuid.uuid4())})

    def log_message(self, *_):
        pass


server = ThreadingHTTPServer(("0.0.0.0", 443), Cloud)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/cloud/server.pem", "/cloud/server.key")
server.socket = tls.wrap_socket(server.socket, server_side=True)
print("ready", flush=True)
server.serve_forever()
