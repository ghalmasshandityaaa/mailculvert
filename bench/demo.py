#!/usr/bin/env python3
"""A demo installation where every page of the dashboard has something to show, with nine weeks of history.
Needs Docker and Python 3.12, the image mailculvert:local, and the ports 8180, 2625, 4750 and 8126.

  bench/demo.py           deletes the demo with its data, and fills a new one; takes seven to fifteen minutes
  bench/demo.py --down    deletes the demo with its data

It only ever touches the compose project "mailculvert-demo". No mail leaves the machine: the names of the
providers lead to a container of the demo that stands in for them, and to Mailpit.

The history is real. The gateway runs with a clock that is behind and is moved on between bursts of mail, so
messages, quotas, the audit trail and the metrics are what the gateway itself has written.
"""
import argparse, base64, hashlib, hmac, json, math, os, pathlib, queue, random, re, smtplib, sqlite3, ssl, struct
import subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request, uuid, zlib
from datetime import datetime, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROJECT = "mailculvert-demo"
# Not "localhost": cookies ignore ports, so signing in here would sign the user out of the real gateway there.
URL = "http://127.0.0.1:8180"
PORTS = {"MAILCULVERT_HTTP_PORT": "8180", "MAILCULVERT_SMTP_PORT": "2625", "MAILCULVERT_SMTPS_PORT": "4750", "MAILPIT_UI_PORT": "8126"}
EMAIL, PASSWORD = "demo@example.com", "demo-mailculvert-2027"
DAYS = 63
HOUR, DAY = 3600, 86400

RESEND, POSTMARK, BREVO = "api.resend.com", "api.postmarkapp.com", "api.brevo.com"
APPLICATION, SLACK = "hooks.shop.example", "hooks.slack.com"
HOSTS = [RESEND, POSTMARK, BREVO, APPLICATION, SLACK]
SHARED = pathlib.Path("/vendors")
OUTBOX = "/data/sources/orders.db"
# Loaded into the gateway while it makes the history. The file /vendors/clock holds how many seconds it is behind.
CLOCK = """
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
static const volatile long *shift;
__attribute__((constructor)) static void start(void) {
  shift = mmap(0, sizeof *shift, PROT_READ, MAP_SHARED, open("/vendors/clock", O_RDONLY), 0);
}
int clock_gettime(clockid_t id, struct timespec *now) {
  int failed = syscall(SYS_clock_gettime, id, now);
  if (!failed && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE)) now->tv_sec += *shift;
  return failed;
}
int gettimeofday(struct timeval *now, void *zone) {
  struct timespec exact;
  clock_gettime(CLOCK_REALTIME, &exact);
  now->tv_sec = exact.tv_sec, now->tv_usec = exact.tv_nsec / 1000;
  return 0;
}
time_t time(time_t *now) {
  struct timespec exact;
  clock_gettime(CLOCK_REALTIME, &exact);
  if (now) *now = exact.tv_sec;
  return exact.tv_sec;
}
"""


# The stand-in for the providers, in a container of its own --------------------------------------------------

def state():
    return json.loads((SHARED / "state.json").read_text())


def change_state(**change):
    # Many threads read it at any moment, so none may see half a file.
    (SHARED / "state.new").write_text(json.dumps(change))
    (SHARED / "state.new").replace(SHARED / "state.json")
    with open(SHARED / "clock", "r+b") as clock:
        clock.write(struct.pack("l", change["shift"]))


class Vendor(BaseHTTPRequestHandler):
    """The few calls of Resend, Postmark and Brevo that the gateway makes. The address of the recipient decides
    what goes wrong, so that it is the same each time."""
    protocol_version = "HTTP/1.1"
    tried, reports = set(), queue.Queue()

    def answer(self, status, body):
        body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def key(self):
        value = self.headers.get("Authorization") or self.headers.get("X-Postmark-Server-Token") or self.headers.get("api-key") or ""
        return value.removeprefix("Bearer ")

    def is_down(self, host):
        down = state().get("down", {}).get(self.key())
        if down == "refused":
            self.answer(401, {"name": "restricted_api_key", "ErrorCode": 10, "code": "unauthorized", "message": "Key not found", "Message": "Bad token"})
        elif down:
            self.answer(503, {"name": "service_unavailable", "message": "Temporarily unavailable"})
        return bool(down)

    def do_GET(self):
        if not self.is_down(self.headers["Host"]):
            credits = [{"type": "subscription", "creditsType": "sendLimit", "credits": 20000}]
            self.answer(200, {"data": [], "SmtpApiActivated": True, "DeliveryType": "Live", "plan": credits})

    def do_POST(self):
        body, host = self.rfile.read(int(self.headers["Content-Length"])), self.headers["Host"]
        if host in (APPLICATION, SLACK):
            return self.answer(200, {"ok": True})
        time.sleep(min(random.lognormvariate({RESEND: -2.8, POSTMARK: -2.3}.get(host, -1.8), 0.5), 2))
        if self.is_down(host):
            return
        body = json.loads(body)
        to = re.findall(r"[\w.+-]+@[\w.-]+", json.dumps(body.get("to") or body.get("To")))
        luck = zlib.crc32(to[0].encode()) % 1000
        attempt = (to[0], body.get("subject") or body.get("Subject"))
        is_first, _ = attempt not in self.tried, self.tried.add(attempt)
        if luck < 8:
            if host == POSTMARK:
                return self.answer(422, {"ErrorCode": 406, "Message": "You tried to send to a recipient that has been marked as inactive."})
            return self.answer(422 if host == RESEND else 400, {"name": "validation_error", "code": "invalid_parameter", "message": "The recipient address is not valid."})
        if luck < 40 and is_first:
            return self.answer(429, {"name": "rate_limit_exceeded", "code": "too_many_requests", "message": "Too many requests", "Message": "Too many requests"})
        if luck < 45 and is_first:
            # The gateway cannot know whether the message was taken.
            self.close_connection = True
            return self.connection.close()
        number = str(uuid.uuid4())
        self.answer(201 if host == BREVO else 200, {"id": number, "MessageID": number, "messageId": f"<{number}>", "ErrorCode": 0, "Message": "OK"})
        if hook := state().get("hooks", {}).get(self.key()):
            self.reports.put((host, hook, number, to, time.time() + state()["shift"]))

    def log_message(self, *_):
        pass

    @classmethod
    def report(cls):
        while True:
            host, hook, number, to, sent = cls.reports.get()
            is_past = state()["shift"] < 0
            took = min(random.lognormvariate(1.3, 0.9), 90)
            time.sleep(0.1 if is_past else took)
            for address in to:
                luck = zlib.crc32(address.encode()) % 1000
                if address.startswith("old-") and luck % 10 < 6 or 45 <= luck < 62:
                    kinds = ["hard"]
                elif 62 <= luck < 70:
                    kinds = ["soft"]
                else:
                    kinds = ["delivered", "complaint"] if 70 <= luck < 73 else ["delivered"]
                for kind in kinds:
                    try:
                        cls.call(host, hook, number, address, kind, sent + took * (60 if kind == "complaint" else 1))
                    except OSError as error:
                        print("report not taken:", error, flush=True)

    @staticmethod
    def call(host, hook, number, address, kind, at):
        at, headers = stamp(at), {"Content-Type": "application/json"}
        if host == POSTMARK:
            record = {"delivered": "Delivery", "complaint": "SpamComplaint"}.get(kind, "Bounce")
            body = json.dumps({"RecordType": record, "Type": {"hard": "HardBounce", "soft": "SoftBounce"}.get(kind), "MessageID": number,
                               "Recipient": address, "Email": address, "DeliveredAt": at, "BouncedAt": at}).encode()
            headers["Authorization"] = "Bearer " + hook["secret"]
        else:
            name = {"delivered": "email.delivered", "complaint": "email.complained"}.get(kind, "email.bounced")
            body = json.dumps({"type": name, "created_at": at, "data": {"email_id": number, "to": [address],
                               "bounce": {"type": "Permanent" if kind == "hard" else "Transient"}}}).encode()
            headers |= signed("svix", hook["secret"], time.time() + state()["shift"], body)
        urllib.request.urlopen(urllib.request.Request("http://mailculvert:8080" + hook["path"], body, headers), timeout=20).close()


def serve_vendors():
    import shutil
    if not (SHARED / "state.json").exists():
        (SHARED / "clock").touch()
        change_state(shift=int(os.environ["DEMO_SHIFT"]))
        shutil.copy("/clock.so", SHARED)
        names = ",".join("DNS:" + host for host in HOSTS)
        openssl = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-not_before", "20250101000000Z", "-not_after", "20450101000000Z"]
        subprocess.run([*openssl, "-subj", "/CN=Mailculvert demo", "-keyout", "/vendors/ca.key", "-out", "/vendors/ca.pem"], check=True)
        subprocess.run([*openssl, "-subj", "/CN=vendors", "-addext", "subjectAltName=" + names, "-addext", "basicConstraints=critical,CA:FALSE",
                        "-CA", "/vendors/ca.pem", "-CAkey", "/vendors/ca.key", "-keyout", "/vendors/server.key", "-out", "/vendors/server.pem"], check=True)
        # The gateway runs as this user, and may find the volume before it has put anything there.
        os.chown("/data", 65532, 65532)
        os.chmod("/data", 0o750)
    for _ in range(8):
        threading.Thread(target=Vendor.report, daemon=True).start()
    ThreadingHTTPServer.request_queue_size = 128
    server = ThreadingHTTPServer(("0.0.0.0", 443), Vendor)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/vendors/server.pem", "/vendors/server.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    (SHARED / "ready").touch()
    server.serve_forever()


def control_vendors():
    """Takes orders from the script outside, one JSON object a line."""
    for line in sys.stdin:
        order = json.loads(line)
        if rows := order.pop("outbox", None):
            schema = order.pop("schema", None)
            os.makedirs(os.path.dirname(OUTBOX), exist_ok=True)
            with sqlite3.connect(OUTBOX, timeout=30) as db:
                if schema:
                    db.executescript(schema)
                    os.chown(OUTBOX, 65532, 65532)
                    os.chown(os.path.dirname(OUTBOX), 65532, 65532)
                db.executemany("INSERT INTO mail_outbox (payload) VALUES (?)", [(row,) for row in rows])
            # The gateway looks once a second. What it takes must be over before the clock moves on.
            ends = time.monotonic() + 5
            while not schema and time.monotonic() < ends and db.execute("SELECT 1 FROM mail_outbox WHERE available_at IS NOT NULL").fetchone():
                time.sleep(0.05)
            db.close()
        if order:
            change_state(**state() | order)
        print("done", flush=True)


# Shared by both sides ----------------------------------------------------------------------------------------

def stamp(at):
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def signed(prefix, secret, at, body):
    """The headers of Standard Webhooks, which Svix sends under its own name."""
    number, at = "evt_" + uuid.uuid4().hex, str(int(at))
    tag = hmac.new(base64.b64decode(secret.removeprefix("whsec_")), f"{number}.{at}.".encode() + body, hashlib.sha256).digest()
    return {f"{prefix}-id": number, f"{prefix}-timestamp": at, f"{prefix}-signature": "v1," + base64.b64encode(tag).decode()}


if sys.argv[1:] == ["vendors"]:
    sys.exit(serve_vendors())
if sys.argv[1:] == ["control"]:
    sys.exit(control_vendors())


# Compose -----------------------------------------------------------------------------------------------------

def override(is_past):
    """What the demo adds to compose.yaml. The address of the stand-in is public in the eyes of the gateway, which
    refuses to send to a provider in the internal network. The gateway trusts no certificate but those of the
    demo, so it could not talk to a real provider either."""
    past = {"LD_PRELOAD": "/vendors/clock.so"} if is_past else {}
    image = f"""FROM python:3.14-slim AS clock
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
COPY <<"END" /clock.c
{CLOCK}
END
RUN gcc -O2 -Wall -Werror -shared -fPIC -o /clock.so /clock.c
FROM python:3.14-slim
COPY --from=clock /clock.so /
"""
    return {
        "services": {
            "mailculvert": {
                "environment": {"MAILCULVERT_PUBLIC_URL": URL, "SSL_CERT_FILE": "/vendors/ca.pem"} | past,
                "volumes": ["vendors:/vendors:ro"],
                "networks": ["default", "vendors"],
                "extra_hosts": [f"{host}:11.77.253.10" for host in HOSTS],
                "depends_on": {"vendors": {"condition": "service_healthy"}},
            },
            # An alert may not depend on a server that also sends the mail, so this one gets a second name.
            "mailpit": {"networks": {"default": {"aliases": ["pager"]}}},
            "vendors": {
                "image": "mailculvert-demo-vendors",
                "build": {"dockerfile_inline": image},
                "command": ["python", "/demo.py", "vendors"],
                "init": True,
                "restart": "unless-stopped",
                "environment": {"DEMO_SHIFT": str(-DAYS * DAY)},
                "healthcheck": {"test": ["CMD", "test", "-e", "/vendors/ready"], "interval": "1s", "retries": 60},
                "volumes": ["vendors:/vendors", "data:/data", f"{pathlib.Path(__file__).resolve()}:/demo.py:ro"],
                "networks": {"default": {}, "vendors": {"ipv4_address": "11.77.253.10"}},
            },
        },
        "networks": {"vendors": {"ipam": {"config": [{"subnet": "11.77.253.0/28"}]}}},
        "volumes": {"vendors": {}},
    }


COMPOSE = ["docker", "compose", "-p", PROJECT, "--profile", "sandbox", "-f", str(ROOT / "compose.yaml")]
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "MAILCULVERT_"))} | PORTS


def compose(*words, is_past=True):
    done = subprocess.run([*COMPOSE, "-f", "-", *words], input=json.dumps(override(is_past)), env=ENV, text=True, capture_output=True)
    if done.returncode:
        sys.exit(f"docker compose {' '.join(words)}: {done.stderr}")
    return done.stdout.strip()


def delete_demo():
    """A project of this name that another directory made is not ours to delete."""
    label = "com.docker.compose.project"
    found = subprocess.run(["docker", "ps", "-a", "--filter", f"label={label}={PROJECT}", "--format", f'{{{{.Label "{label}.working_dir"}}}}'],
                           text=True, capture_output=True, check=True)
    if others := set(found.stdout.split("\n")) - {"", str(ROOT)}:
        sys.exit(f"the compose project {PROJECT} belongs to {', '.join(others)}, so it is left alone")
    compose("down", "--volumes", "--remove-orphans", "--timeout", "45")


# The API -----------------------------------------------------------------------------------------------------

class Clock:
    """The time in the gateway. It only ever moves forward."""

    def __init__(self):
        self.shift = -DAYS * DAY
        self.start = time.time()
        self.process = subprocess.Popen(["docker", "exec", "-i", compose("ps", "-q", "vendors"), "python", "/demo.py", "control"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def tell(self, **order):
        """See control_vendors."""
        self.process.stdin.write(json.dumps(order) + "\n")
        self.process.stdin.flush()
        if self.process.stdout.readline() != "done\n":
            sys.exit("the stand-in for the providers does not answer")

    def now(self):
        return time.time() + self.shift

    def to(self, moment):
        self.shift = min(0, max(self.shift, round(moment - time.time())))
        self.tell(shift=self.shift)


class Api:
    def __init__(self, token=None):
        self.headers = {"content-type": "application/json", "user-agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/146.0"}
        self.headers |= {"authorization": "Bearer " + token} if token else {"origin": URL}

    def __call__(self, method, path, body=None, may_fail=False, version=None, **headers):
        data = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        path = path if path.startswith("/v1") else "/api/v1" + path
        names = headers if version is None else headers | {"if-match": f'"{version}"'}
        for left in reversed(range(4)):
            try:
                with urllib.request.urlopen(urllib.request.Request(URL + path, data, self.headers | names, method=method), timeout=60) as answer:
                    if cookie := answer.headers.get("set-cookie"):
                        self.headers["cookie"] = cookie.split(";")[0]
                    return json.loads(answer.read() or b"null")
            except urllib.error.HTTPError as error:
                text = error.read().decode()
                if error.code == 429 and left:
                    time.sleep(float(error.headers.get("retry-after") or 1))
                elif may_fail:
                    return None
                else:
                    sys.exit(f"{method} {path}: {error.code} {text}\n{json.dumps(body, default=str)[:2000]}")

    def items(self, path, **query):
        query = {name: value for name, value in query.items() if value is not None}
        return self("GET", path + ("?" + urllib.parse.urlencode(query) if query else ""))["items"]

    def sign_in(self, email=EMAIL, password=PASSWORD):
        self.headers.pop("cookie", None)
        self("POST", "/session", {"email": email, "password": password})
        self.headers["x-csrf-token"] = self("GET", "/session")["csrf_token"]
        return self


def new_id(prefix):
    return f"{prefix}_0" + "".join(random.choices("0123456789abcdefghjkmnpqrstvwxyz", k=25))


# The mail ----------------------------------------------------------------------------------------------------

FIRST = "ayu budi citra dewi eko fajar gita hadi indah joko kartika lestari made nadia oka putri rizky sari tono wulan yudi zahra anna ben clara david".split()
LAST = "santoso wijaya hartono lestari pratama nugroho saputra halim kusuma siregar tan lim smith garcia meyer rossi".split()
PLACES = ["example.net"] * 5 + ["example.org"] * 3 + ["mail.example"] * 2 + ["kantor.example"]
REGULARS = [f"{a}.{b}@{PLACES[(len(a) + len(b)) % len(PLACES)]}" for a in FIRST[:18] for b in LAST[:12]]
TEXTS = {
    "otp": [("Your sign-in code is {n}", "Enter {n} to sign in. The code works for ten minutes. We never ask for it on the phone.")],
    "authentication": [("New sign-in to your account", "Somebody signed in to your account from a new device. If it was you, there is nothing to do.")],
    "reset": [("Reset your password", "Open this link within an hour to choose a new password: https://shop.example.com/reset/{n}")],
    "transactional": [("Order #{n} confirmed", "Thank you for your order #{n}. We tell you as soon as it is on its way."), ("Your order #{n} has shipped", "Your parcel left our warehouse. It arrives within three days."),
                      ("Receipt for order #{n}", "Total: Rp {n}.000. Thank you for shopping with us."), ("Your refund for order #{n}", "We have refunded order #{n}. The money arrives within five working days.")],
    "notification": [("Your weekly summary", "You had {n} visits this week."), ("Something on your wish list is cheaper now", "An item that you saved is on sale until Sunday.")],
    "marketing": [("New arrivals this week", "Fresh designs from local makers, picked for you."), ("Free delivery this weekend", "On every order until Sunday evening.")],
}
MIX = ["transactional"] * 8 + ["otp"] * 5 + ["authentication"] * 2 + ["reset"] + ["notification"] * 4


def somebody():
    if random.random() < 0.3:
        return random.choice(REGULARS)
    return f"{random.choice(FIRST)}.{random.choice(LAST)}{random.randint(1, 9999)}@{random.choice(PLACES)}"


def message(sender, name, kind, to=None):
    n = random.randint(100000, 999999)
    subject, text = (part.format(n=n) for part in random.choice(TEXTS[kind]))
    to = to or [somebody() for _ in range(random.choice([1] * 14 + [2, 3]) if kind in ("transactional", "notification") else 1)]
    mail = {"from": {"address": sender, "name": name}, "to": [{"address": address} for address in to], "class": kind, "subject": subject,
            "text": text, "html": f"<h1>{subject}</h1><p>{text}</p>"}
    if subject.startswith("Receipt"):
        mail["attachments"] = [{"name": f"receipt-{n}.txt", "content_type": "text/plain", "content": base64.b64encode(text.encode()).decode()}]
    return mail


def document(sender, name, kind, to=None):
    """The same for a source, by docs/connector-message.schema.json."""
    mail = message(sender, name, kind, to)
    content = {part: mail[part] for part in ("from", "to", "subject", "text", "html")}
    return json.dumps({"version": "v1", "sender": sender, "recipients": [to["address"] for to in mail["to"]], "class": kind, "content": content})


class Demo:
    def __init__(self):
        self.clock, self.admin, self.monitor = Clock(), Api(), None
        self.refused = {}

    # What the applications do

    def send(self, key, mails):
        for start in range(0, len(mails), 100):
            for item in Api(key)("POST", "/v1/messages/batch", {"messages": mails[start:start + 100]})["items"]:
                if item["error"]:
                    self.refused[item["error"]["code"]] = self.refused.get(item["error"]["code"], 0) + 1

    def send_smtp(self, login, count):
        trust = ssl._create_unverified_context()  # the certificate that the gateway made for itself
        with smtplib.SMTP("127.0.0.1", int(PORTS["MAILCULVERT_SMTP_PORT"]), timeout=60) as session:
            session.starttls(context=trust)
            session.login(*login)
            for _ in range(count):
                mail, n = EmailMessage(), random.randint(10000, 99999)
                mail["From"], mail["To"], mail["Subject"] = "Billing <invoices@billing.example.com>", somebody(), f"Invoice INV-{n}"
                mail["Message-ID"], mail["X-Mailculvert-Class"] = f"<{n}.{uuid.uuid4().hex}@billing.example.com>", "transactional"
                mail.set_content(f"Your invoice INV-{n} is ready. It is due in 14 days.")
                try:
                    session.send_message(mail)
                except smtplib.SMTPResponseException as error:
                    self.refused[error.smtp_code] = self.refused.get(error.smtp_code, 0) + 1
                except smtplib.SMTPRecipientsRefused:
                    self.refused["recipient"] = self.refused.get("recipient", 0) + 1

    def warehouse(self, count, **more):
        """Writes into the table that the gateway reads."""
        self.clock.tell(outbox=[document("orders@shop.example.com", "Warehouse", "transactional") for _ in range(count)], **more)

    def settle(self):
        """Until the gateway has tried everything that is due, and heard from the providers."""
        for _ in range(3):
            ends = time.monotonic() + 20
            while time.monotonic() < ends:
                depths = [d for d in self.monitor.items("/queue") if not d["paused"]]
                if not any(d["state"] in ("queued", "leased") for d in depths):
                    break
                time.sleep(0.05)
            if not any(d["state"] == "deferred" and d["class"] != "notification" for d in depths):
                break
            # A retry belongs to the minutes after the failure, not to the next burst.
            self.clock.to(self.clock.now() + 60)
            time.sleep(1.1)
        time.sleep(0.25)

    def burst(self, size):
        """What happens around one moment. `size` is 1 at a usual hour."""
        some = lambda usual: max(0, round(usual * size * random.uniform(0.75, 1.25)))
        now = self.clock.now()
        self.send(self.keys["shop"], [message("orders@shop.example.com", "Example Shop", random.choice(MIX)) for _ in range(some(17))]
                  + [message("orders@shop.example.com", "Example Shop", "notification", [f"stock{random.randint(1, 40)}@partner.example"]) for _ in range(some(1.6))])
        self.send(self.keys["app"], [message("hello@kopi.example", "Kopi Senja", random.choice(MIX)) for _ in range(some(6))])
        if random.random() < size:
            self.send(self.keys["staging"], [message("orders@shop.example.com", "Example Shop (staging)", "transactional", ["tester@example.org"])])
            self.send(self.keys["app-dev"], [message("hello@kopi.example", "Kopi Senja (development)", "otp", ["tester@example.org"])])
            # Now and then with a sender that the source may not use, which goes to the quarantine.
            sender = "orders@shop.example.com" if random.random() < 0.95 else "ceo@example.com"
            body = document(sender, "Example Shop", "transactional").encode()
            Api()("POST", f"/v1/sources/{self.sources['Partner webhook']}/messages", body, may_fail=True, **signed("webhook", self.webhook_secret, self.clock.now(), body))
        if random.random() < 0.3 * size:
            self.warehouse(5)
        self.send_smtp(self.billing, some(5))
        self.settle()
        return now

    # What people do

    def set_up(self):
        """The first hour of the installation."""
        code = compose("exec", "-T", "mailculvert", "mailculvert", "setup-code")
        admin, clock = self.admin, self.clock
        admin("POST", "/setup/admin", {"code": code, "email": EMAIL, "display_name": "Dewi Demo", "password": PASSWORD})
        admin.headers["x-csrf-token"] = admin("GET", "/session")["csrf_token"]
        admin("PATCH", "/settings", {"changes": {"dashboard": {"time_zone": "Asia/Jakarta"}, "retention": {"body_days": 45, "history_days": 180}}, "reason": "Our time zone, and the times from the privacy policy"}, version=0)

        workspace = admin.items("/workspaces")[0]
        self.shop_ws = admin("PUT", f"/workspaces/{workspace['id']}", {"name": "Example Shop"}, version=workspace["version"])["id"]
        default = admin.items("/projects")[0]
        self.shop = admin("PUT", f"/projects/{default['id']}", {"name": "Storefront", "environments": ["staging", "production"]}, version=default["version"])["id"]
        project = lambda ws, name, environments: admin("POST", "/projects", {"workspace_id": ws, "name": name, "environments": environments})["id"]

        def account(provider, name, settings, secrets=None, price=None, is_internal=False, workspace=None, enable=True, senders=("@shop.example.com", "@billing.example.com", "@kopi.example")):
            made = admin("POST", "/accounts", {"provider": provider, "name": name, "workspace_id": workspace, "settings": settings, "secrets": secrets or {},
                                               "senders": list(senders), "max_concurrency": 16, "allow_internal_destination": is_internal})
            if price:
                made = admin("PUT", f"/accounts/{made['id']}/cost", {"cost": {"micros": price, "currency": "USD"}}, version=made["version"])
            if enable:
                if not (report := admin("POST", f"/accounts/{made['id']}/test"))["ok"]:
                    sys.exit(f"{name} does not work: {report}")
                admin("POST", f"/accounts/{made['id']}/state", {"state": "enabled", "acknowledge_last_account": False})
            return made["id"]

        secret = "whsec_" + base64.b64encode(random.randbytes(24)).decode()
        self.resend = account("resend", "Resend transactional", {"transport": "http"}, {"api_key": "re_demo_transactional", "webhook_secret": secret}, 400)
        self.campaigns = account("resend", "Resend campaigns", {"transport": "http"}, {"api_key": "re_demo_campaigns", "webhook_secret": secret}, 250)
        self.postmark = account("postmark", "Postmark", {"transport": "http"}, {"server_token": "demo-postmark-token", "webhook_secret": "demo-postmark-hook"}, 1500)
        self.brevo = account("brevo", "Brevo partners", {"transport": "http"}, {"api_key": "xkeysib-demo"}, 650)
        mailpit = {"host": "mailpit", "port": 1025}
        self.relay = account("smtp", "Office relay (Mailpit)", mailpit | {"tls": "none"}, price=50, is_internal=True)
        self.sandbox = account("mailpit", "Mailpit sandbox", mailpit, is_internal=True)
        ses = {"transport": "http", "region": "ap-southeast-3", "access_key_id": "AKIADEMODEMODEMO"}
        account("ses", "Amazon SES Jakarta (not set up yet)", ses, {"secret_access_key": "demo"}, enable=False)
        path = lambda id: urllib.parse.urlsplit(admin("GET", f"/accounts/{id}/events")["address"]).path
        clock.tell(hooks={"re_demo_transactional": {"path": path(self.resend), "secret": secret}, "re_demo_campaigns": {"path": path(self.campaigns), "secret": secret},
                          "demo-postmark-token": {"path": path(self.postmark), "secret": "demo-postmark-hook"}})
        admin("POST", "/quota-groups", {"provider": "resend", "name": "Our Resend team", "account_ids": [self.resend, self.campaigns]})

        self.billing_project = project(self.shop_ws, "Billing", ["production"])
        self.old_project = project(self.shop_ws, "Old shop", ["production"])
        self.kopi_ws = admin("POST", "/workspaces", {"name": "Kopi Senja"})["id"]
        self.app = project(self.kopi_ws, "Mobile app", ["development", "production"])
        for id in (self.resend, self.campaigns, self.postmark, self.brevo, self.relay, self.sandbox):
            version = admin("GET", f"/accounts/{id}/access")["version"]
            ours, theirs = ({"pattern": pattern, "workspace_ids": [ws]} for pattern, ws in (("@shop.example.com", self.shop_ws), ("@kopi.example", self.kopi_ws)))
            senders = [ours, ours | {"pattern": "@billing.example.com"}, theirs]
            admin("PUT", f"/accounts/{id}/access", {"everybody": True, "workspace_ids": [], "senders": senders, "acknowledge_last_account": True}, version=version)
        self.kopi_relay = account("smtp", "Kopi Senja relay", mailpit | {"tls": "none"}, price=40, is_internal=True, workspace=self.kopi_ws, senders=["@kopi.example"])

        failures = ["pre_submission_failure", "transient_rejection", "throttled", "quota_exhausted", "auth_failure"]
        urgent, daily, bulk, partners, last = (new_id("pol") for _ in range(5))
        member = lambda id, **more: {"target": id, **more}
        self.policy = {
            "rules": [
                {"name": "Partner systems", "when": {"recipient_domain": "partner.example"}, "action": {"use_pool": partners}},
                {"name": "Codes and sign-in", "when": {"any": [{"class": "otp"}, {"class": "authentication"}, {"class": "reset"}]}, "action": {"use_pool": urgent}},
                {"name": "Campaigns", "when": {"class": "marketing"}, "action": {"use_pool": bulk}},
                {"name": "Nobody writes to the press by machine", "when": {"recipient_domain": "press.example"}, "action": "deny"},
            ],
            "default": {"use_pool": daily},
            "pools": [
                {"id": urgent, "name": "Urgent", "strategy": "priority", "members": [member(self.resend, priority=0), member(self.postmark, priority=1)], "fallback": [{"pool": last, "on": failures}]},
                {"id": daily, "name": "Everyday mail", "strategy": "weighted_round_robin", "members": [member(self.resend, weight=5), member(self.postmark, weight=4), member(self.relay, weight=1)], "fallback": [{"pool": last, "on": failures}]},
                {"id": bulk, "name": "Campaigns", "strategy": "priority", "members": [member(self.campaigns, priority=0)], "fallback": []},
                {"id": partners, "name": "Partners", "strategy": "priority", "members": [member(self.brevo, priority=0)], "fallback": []},
                {"id": last, "name": "Last resort", "strategy": "priority", "members": [member(self.relay, priority=0)], "fallback": []},
            ],
            "limits": {"max_attempts": 8, "max_elapsed_seconds": 6 * HOUR, "cooldown_seconds": 60},
        }

        def policy(ws, name, rules, places):
            made = admin("POST", "/policies", {"workspace_id": ws, "name": name, "document": rules})["id"]
            for place, environment in places:
                admin("POST", f"/policies/{made}/bind", {"project_id": place, "environment": environment})
            return made

        def single(*ids):
            pool = new_id("pol")
            return {"rules": [], "default": {"use_pool": pool}, "limits": self.policy["limits"],
                    "pools": [{"id": pool, "name": "All mail", "strategy": "round_robin" if len(ids) > 1 else "priority", "members": [member(id) for id in ids], "fallback": []}]}

        self.production = policy(self.shop_ws, "Production mail", self.policy, [(self.shop, "production"), (self.billing_project, "production"), (self.old_project, "production")])
        policy(self.shop_ws, "Nothing leaves staging", single(self.sandbox), [(self.shop, "staging")])
        policy(self.kopi_ws, "App mail", single(self.resend, self.kopi_relay), [(self.app, "production")])
        policy(self.kopi_ws, "App sandbox", single(self.sandbox), [(self.app, "development")])

        def credential(place, environment, name, kind="api", senders=("@shop.example.com",), ends=None):
            return admin("POST", "/credentials", {"project_id": place, "environment": environment, "kind": kind, "name": name, "allowed_senders": list(senders),
                         "allowed_classes": ["otp", "authentication", "reset", "transactional", "notification", "marketing"], "allowed_networks": [], "delivery_mode": "durable",
                         "expires_at": ends and stamp(ends)})

        self.keys = {"shop": credential(self.shop, "production", "Shop backend")["secret"], "staging": credential(self.shop, "staging", "Shop backend (staging)")["secret"], "app-dev": credential(self.app, "development", "Laptops", senders=["@kopi.example"])["secret"],
                     "app": credential(self.app, "production", "App server", senders=["@kopi.example"])["secret"], "old": credential(self.old_project, "production", "Old shop")["secret"]}
        made = credential(self.billing_project, "production", "Invoice printer", "smtp", ["@billing.example.com"])
        self.billing = (made["username"], made["secret"])
        self.legacy = credential(self.shop, "production", "Legacy shop", "smtp")["credential"]["id"]
        credential(self.shop, "production", "Christmas campaign tool", ends=time.time() + 9 * DAY)
        self.rotated = credential(self.shop, "production", "Support desk")["credential"]["id"]

        day = {"kind": "day", "zone": "Asia/Jakarta", "at": "00:00:00"}
        month = {"kind": "month", "zone": "Asia/Jakarta", "day": 1, "at": "00:00:00"}
        limit = lambda kind, id, unit, cap, period, purpose="cap": admin("POST", "/limits", {"owner": {"kind": kind, "id": id}, "purpose": purpose, "unit": unit, "cap": cap, "period": period})["id"]
        limit("account", self.resend, "recipients", 2000, day)
        limit("account", self.brevo, "messages", 300, day)
        self.monthly = limit("account", self.postmark, "messages", 10000, month)
        limit("account", self.postmark, "messages", 100, month, "free_allowance")
        limit("project", self.shop, "recipients", 5000, {"kind": "rolling_24_hours"})
        limit("project", self.shop, "messages", 600, {"kind": "minute"})
        limit("workspace", self.kopi_ws, "messages", 20000, month)
        limit("quota_group", admin.items("/quota-groups")[0]["id"], "recipients", 50000, month)
        budget = lambda kind, id, micros, stops=(): admin("POST", "/budgets", {"owner": {"kind": kind, "id": id}, "amount": {"micros": micros, "currency": "USD"}, "zone": "Asia/Jakarta", "stops": list(stops)})
        budget("workspace", self.shop_ws, 9_000_000, ["marketing"])
        budget("account", self.postmark, 5_000_000)
        budget("project", self.app, 1_000_000, ["marketing", "notification"])

        self.webhook_secret = "whsec_" + base64.b64encode(random.randbytes(24)).decode()
        classes = ["transactional", "notification"]
        source = lambda kind, name, settings, secrets=None, **more: {"action": "create", "project_id": self.shop, "environment": "production", "enabled": True, "source": {
            "kind": kind, "name": name, "settings": settings, "secrets": secrets or {}, "senders": ["@shop.example.com"], "classes": classes, "max_size": 1 << 20,
            "max_recipients": 50, "concurrency": 4, "prefetch": 20, **more}}
        self.warehouse(1, schema=(ROOT / "docs/outbox/sqlite.sql").read_text())
        inputs = admin("PATCH", "/inputs", {"changes": [
            source("webhook", "Partner webhook", {}, {"secret": self.webhook_secret}),
            source("sqlite_outbox", "Order database", {"file": "orders.db", "table": "mail_outbox"}, allow_internal_destination=True),
        ]}, version=admin("GET", "/inputs")["version"])
        self.sources = {source["name"]: source["id"] for source in inputs["sources"]}
        self.source = source

        # The metrics and the backups follow the real time, so in a fast one they always seem to be late.
        for condition in ("metrics_gap", "backup_trouble"):
            self.rule(condition, enabled=False)
        monitor = admin("POST", "/service-accounts", {"workspace_id": None, "name": "Monitoring"})["id"]
        admin("POST", "/grants", {"principal_id": monitor, "role": "operator"})
        self.monitor = Api(admin("POST", f"/service-accounts/{monitor}/tokens", {"name": "Uptime check", "allowed_networks": [], "expires_at": stamp(clock.now() + 300 * DAY)})["secret"])
        admin("POST", "/messages/test", {"project_id": self.shop, "environment": "production", "account_id": self.resend, "from": "orders@shop.example.com", "to": "dewi@example.net"})
        self.warehouse(1)
        self.settle()

    def rule(self, condition, **change):
        """Changes the first alert rule with this condition."""
        alerting = self.admin("GET", "/alerts")
        rule = next(rule for rule in alerting["rules"] if rule["condition"]["kind"] == condition)
        self.alerts([{"action": "put_rule", **{k: v for k, v in rule.items() if k != "scope"}, **rule["scope"], **change}])

    def alerts(self, changes):
        return self.admin("PATCH", "/alerts", {"changes": changes}, version=self.admin("GET", "/alerts")["version"])

    def watch(self, condition):
        """Until there is an incident. The gateway looks every five seconds, and once a minute at the failure rates."""
        ends = time.monotonic() + 80
        while not any(incident["condition"] == condition for incident in self.admin.items("/incidents", state="open")):
            if time.monotonic() > ends:
                sys.exit(f"no incident was opened for {condition}")
            time.sleep(1)

    def campaign(self, count, to=None):
        self.send(self.keys["shop"], [message("news@shop.example.com", "Example Shop", "marketing", to and [to(n)]) for n in range(count)])

    def members(self):
        admin = self.admin
        self.support = admin("POST", "/roles", {"workspace_id": self.shop_ws, "name": "Support", "permissions": ["message.read", "message.replay", "metrics.read", "provider.read"]})["id"]
        shop, kopi = {"workspace_id": self.shop_ws}, {"workspace_id": self.kopi_ws}
        people = [("Budi Santoso", "admin", shop), ("Citra Halim", "operator", shop), ("Eko Pratama", "developer", shop | {"project_id": self.shop}),
                  ("Nadia Lim", self.support, shop), ("Made Wijaya", "admin", kopi), ("Tono Nugroho", "viewer", kopi)]
        for name, role, scope in people:
            email = name.split()[0].lower() + "@example.com"
            link = admin("POST", "/invitations", {"email": email, "role": role, **scope})["link"]
            Api()("POST", "/invitations/accept", {"token": link.split("#")[1], "display_name": name, "password": PASSWORD})
        ids = {member["email"]: member["id"] for member in admin.items("/members")}
        admin("POST", "/grants", {"principal_id": ids["citra@example.com"], "role": "viewer", **kopi, "expires_at": stamp(time.time() + 30 * DAY)})
        admin("POST", f"/members/{ids['tono@example.com']}/state", {"disabled": True})
        deployment = admin("POST", "/service-accounts", {**shop, "name": "Deployment"})["id"]
        admin("POST", "/grants", {"principal_id": deployment, "role": "developer", **shop})
        for name, days in (("GitHub Actions", 5), ("Laptop of Eko", 200)):
            admin("POST", f"/service-accounts/{deployment}/tokens", {"name": name, "allowed_networks": ["10.0.0.0/8"], "expires_at": stamp(time.time() + days * DAY)})

    def alerting(self):
        room, pager, hook = (new_id("alc") for _ in range(3))
        self.alerts([
            {"action": "put_channel", "id": room, "kind": "slack", "name": "Operations room", "settings": {}, "secrets": {"webhook_url": f"https://{SLACK}/services/T000/B000/demo"}, "allow_internal_destination": False},
            {"action": "put_channel", "id": pager, "kind": "smtp", "name": "Pager mail (Mailpit)", "settings": {"host": "pager", "port": 1025, "tls": "none", "from": "alerts@example.com"}, "secrets": {}, "allow_internal_destination": True},
            {"action": "put_channel", "id": hook, "kind": "webhook", "name": "Status page", "settings": {"url": f"https://{APPLICATION}/alerts"}, "secrets": {"signing_secret": "demo-signing-secret-of-the-status-page"}, "allow_internal_destination": False},
            {"action": "put_window", "id": new_id("mnt"), "name": "Database update", "zone": "Asia/Jakarta", "schedule": {"repeats": "once", "from": datetime.fromtimestamp(time.time() + 3 * DAY).strftime("%Y-%m-%dT22:00:00"), "to": datetime.fromtimestamp(time.time() + 4 * DAY).strftime("%Y-%m-%dT02:00:00")}},
            {"action": "put_window", "id": new_id("mnt"), "name": "Nightly import", "zone": "Asia/Jakarta", "workspace_id": self.shop_ws, "schedule": {"repeats": "weekly", "days": ["monday", "thursday"], "from": "23:00:00", "to": "01:00:00"}},
        ])
        here, page = {"kind": "in_app"}, {"kind": "contact", "channel": pager, "address": "oncall@example.com"}
        self.rule("account_unhealthy", notify=[here, {"kind": "channel", "channel": room}], escalate_after_seconds=1800, escalate_to=[page])
        self.rule("failure_rate", notify=[here, {"kind": "channel", "channel": room}, {"kind": "channel", "channel": hook}])
        self.rule("dead_letters_growing", notify=[here, page])

    def look_after_incidents(self, close=False):
        for incident in self.admin.items("/incidents", state="open"):
            self.admin("POST", f"/incidents/{incident['id']}/acknowledge", {"reason": "Looking into it"}, may_fail=True)
            if close:
                self.admin("POST", f"/incidents/{incident['id']}/close", {"reason": "The provider has fixed it"}, may_fail=True)

    def decide(self):
        """About the messages of which nobody knows whether the provider has them."""
        found = [unknown for unknown in self.admin.items("/unknown-outcomes", limit=200) if not unknown["repeats_at"]]
        for n, unknown in enumerate(found):
            can_go = unknown["expires_at"] > stamp(self.clock.now())
            choice = {"resolution": "resend", "acknowledge_duplicate_risk": True} if can_go and n % 3 == 0 else {"resolution": "accepted"}
            self.admin("POST", f"/messages/{unknown['message_id']}/resolve", {**choice, "reason": "Checked in the dashboard of the provider"}, may_fail=True)

    def replay(self):
        found = self.admin.items("/dead-letters", project_id=self.shop, environment="production", limit=6)
        self.admin("POST", "/replays", {"message_ids": [dead["message_id"] for dead in found], "reason": "The partner is back"}, may_fail=True)

    def suppress(self):
        self.admin("POST", "/suppressions", {"workspace_id": self.shop_ws, "address": "complaints@example.org", "reason": "Asked on the phone to get no more mail"})
        self.admin("POST", "/suppressions/import", {"workspace_id": self.shop_ws, "project_id": self.shop, "addresses": random.sample(REGULARS, 12), "reason": "Unsubscribed in the old system"})

    def history(self):
        """What the operators do, by how many days ago."""
        admin, clock = self.admin, self.clock

        def outage_begins():
            clock.tell(down={"re_demo_transactional": "outage"})

        def outage_ends():
            self.watch("account_unhealthy")
            self.look_after_incidents()
            clock.tell(down={})

        def heavier_postmark():
            self.policy["pools"][1]["members"][1]["weight"] = 6
            version = admin("GET", f"/policies/{self.production}")["version"]
            admin("PUT", f"/policies/{self.production}", {"name": "Production mail", "document": self.policy}, version=version)

        def old_list():
            self.campaign(260, lambda n: f"old-{random.choice(FIRST)}{n}@example.net")
            self.settle()
            self.watch("failure_rate")

        def archive():
            admin("POST", f"/projects/{self.old_project}/archive", {"waiting_mail": "cancel", "acknowledge_last_project": False})
            admin("DELETE", f"/credentials/{self.legacy}")

        def broker():
            settings = {"host": "broker.invalid", "tls": "verify", "username": "mailculvert", "queue": "mail"}
            more = [self.source("rabbitmq", "Loyalty events", settings, {"password": "demo"}), self.source("webhook", "Returns desk", {}, {"secret": self.webhook_secret}) | {"enabled": False}]
            inputs = admin("PATCH", "/inputs", {"changes": more}, version=admin("GET", "/inputs")["version"])
            self.sources = {source["name"]: source["id"] for source in inputs["sources"]}

        def identity():
            made = {"name": "Company sign-in", "issuer": "https://sso.shop.example/realms/main", "client_id": "mailculvert", "client_secret": "demo", "groups_claim": "groups", "domains": [],
                    "rules": [], "satisfies_second_factor": False, "allow_internal_destination": False, "enabled": False}
            admin("POST", "/identity-providers", made)

        def targets():
            target = lambda **destination: admin("POST", "/outcome-targets", {"project_id": self.shop, "environment": "production", "destination": destination, "enabled": True, "shows_addresses": False,
                                                 "events": ["failed", "bounced", "complained"]})
            target(kind="webhook", url=f"https://{APPLICATION}/mail-events")
            target(kind="mail", **{"from": "orders@shop.example.com", "to": "postmaster@example.com"})

        def erase():
            person = {"workspace_id": self.shop_ws, "address": REGULARS[3]}
            admin("POST", "/personal-data/export", person)
            admin("POST", "/personal-data/erase", person | {"cancel_waiting": True, "do_not_mail": True, "reason": "Request 2026-118"})

        def adjust():
            admin("POST", f"/limits/{self.monthly}/adjustments", {"delta": 400, "reason": "Sent by hand from the website of the provider"})

        def old_shop():
            self.send(self.keys["old"], [message("orders@shop.example.com", "Old shop", "transactional") for _ in range(25)])

        return {61: [self.members], 60: [old_shop], 58: [self.suppress, targets], 55: [self.alerting], 52: [old_shop], 47: [heavier_postmark], 41: [self.decide], 37: [identity],
                33: [outage_begins], 32: [outage_ends], 30: [lambda: self.look_after_incidents(close=True), self.decide, archive], 26: [adjust],
                23: [old_list], 22: [lambda: self.look_after_incidents(close=True)], 17: [erase], 12: [self.replay, self.decide], 9: [broker],
                8: [lambda: admin("POST", f"/credentials/{self.rotated}/rotate", {"overlap_seconds": 14 * DAY})], 5: [adjust], 3: [self.decide, self.look_after_incidents]}

    def live(self):
        """Nine weeks: some bursts on each day, every hour of the last two days, and the last hour in small steps."""
        start, history = self.clock.start, self.history()
        midnight = start - start % DAY
        for ago in range(DAYS - 1, 1, -1):
            weekday = datetime.fromtimestamp(midnight - ago * DAY, timezone.utc).weekday()
            # More on working days, and more each week.
            size = [1, 1.1, 1.15, 1.05, 1.2, 0.6, 0.45][weekday] * (0.65 + 0.6 * (DAYS - ago) / DAYS)
            for n, (hour, share) in enumerate([(1, 0.7), (4, 1.2), (7, 1), (10, 1.15), (14, 0.7)]):
                if midnight - ago * DAY + hour * HOUR >= start - 2 * DAY:
                    break
                self.clock.to(midnight - ago * DAY + hour * HOUR + random.randint(0, 2400))
                if n == 1 and ago in history:
                    self.admin.sign_in()
                    for act in history[ago]:
                        act()
                if n == 2 and weekday == 1:
                    self.campaign(random.randint(35, 60))
                self.burst(size * share)
            print(f"\r{ago - 1} days to go ", end="", flush=True)
        self.clock.to(start - 2 * DAY)
        for ago in range(47, 0, -1):
            self.clock.to(start - ago * HOUR)
            if ago == 20:
                self.clock.tell(down={"xkeysib-demo": "refused"})
            local = (start / HOUR - ago + 7) % 24
            self.burst(0.3 + 0.25 * math.sin((local - 8) / 24 * 2 * math.pi))
        while self.clock.now() < time.time() - 300:
            self.clock.to(self.clock.now() + 300)
            self.burst(0.12)
        self.clock.to(time.time())
        print("\rthe history is there")

    def today(self):
        """What is going on now, with the usual clock."""
        admin = self.admin.sign_in()
        for _ in range(2):
            Api()("POST", "/session", {"email": EMAIL, "password": "not my password"}, may_fail=True)
        for email in ("budi@example.com", "nadia@example.com"):
            Api().sign_in(email)
        admin("POST", "/queue/pause", {"project_id": self.shop, "environment": "production", "class": "marketing", "reason": "The new footer has to be approved first"})
        self.campaign(18)
        # To the stand-in, this is somebody after whose message the connection is lost.
        lost = next(f"ayu{n}@example.net" for n in range(9999) if 40 <= zlib.crc32(f"ayu{n}@example.net".encode()) % 1000 < 45)
        later = [message("news@shop.example.com", "Example Shop", "notification") | {"send_at": stamp(time.time() + hours * HOUR)} for hours in (3, 20, 26, 44)]
        self.send(self.keys["shop"], later)
        self.send(self.keys["shop"], [message("orders@shop.example.com", "Example Shop", "notification", [f"stock{n}@partner.example"]) for n in range(7)]
                  + [message("orders@shop.example.com", "Example Shop", "notification", ["editor@press.example"])]
                  + [message("orders@shop.example.com", "Example Shop", "transactional", [lost]) for _ in range(2)])
        waiting = admin.items("/queue/jobs", project_id=self.shop, environment="production", state="scheduled")
        admin("POST", f"/messages/{waiting[0]['message_id']}/cancel")
        admin("POST", f"/messages/{waiting[1]['message_id']}/pause")
        used = next(limit for limit in admin.items("/limits", limit=200) if limit["id"] == self.monthly)
        admin("POST", f"/limits/{self.monthly}/readings", {"used": max(9100, used["consumed"] or 0), "read_at": stamp(time.time() - 60), "reason": "From the usage page of Postmark"})
        # A budget that is nearly spent, on whatever day of the month this runs.
        budget = {"owner": {"kind": "account", "id": self.resend}, "amount": {"micros": 2_000_000, "currency": "USD"}, "zone": "Asia/Jakarta", "stops": [], "spent_before_micros": 1_640_000}
        admin("POST", "/budgets", budget)
        for name, role in (("putri", "developer"), ("rizky", "viewer")):
            admin("POST", "/invitations", {"email": f"{name}@example.com", "role": role, "workspace_id": self.shop_ws, "project_id": self.shop})
        broken = admin("POST", "/accounts", {"provider": "smtp", "name": "Old datacentre", "workspace_id": None, "settings": {"host": "relay.invalid", "port": 587, "tls": "starttls"}, "secrets": {},
                                             "senders": ["@shop.example.com"], "max_concurrency": 4, "allow_internal_destination": False})
        admin("POST", f"/accounts/{broken['id']}/test")
        for domain in admin.items("/domains"):
            admin("POST", "/domains/diagnose", {"workspace_id": domain["workspace_id"], "domain": domain["domain"], "selectors": ["mail"]}, may_fail=True)
        for name, search in (("Bounced", {"state": "bounced"}), ("Codes to example.net", {"class": "otp", "domain": "example.net"})):
            admin("POST", "/session/filters", {"name": name, "filter": search})
        admin("POST", "/backups", may_fail=True)
        self.warehouse(4)
        self.burst(1)
        admin("POST", "/audit/chain")
        self.watch("quota_low")
        # Last: only by now has the gateway noticed the backup from above.
        for condition in ("metrics_gap", "backup_trouble"):
            self.rule(condition, enabled=True)

    def check(self):
        """Everything that a page lists has to be there, and the charts need their days."""
        admin, place = self.admin, {"project_id": self.shop, "environment": "production"}
        lists = {"/messages": place, "/queue": place, "/queue/jobs": place, "/queue/pauses": place, "/unknown-outcomes": place, "/dead-letters": place, "/accounts": {}, "/policies": place,
                 "/limits": place, "/quota-groups": {}, "/budgets": {}, "/domains": {}, "/suppressions": {"workspace_id": self.shop_ws, "project_id": self.shop}, "/incidents": {}, "/notices": {}, "/audit": {},
                 "/logs": {}, "/members": {}, "/roles": {"workspace_id": self.shop_ws}, "/invitations": {}, "/service-accounts": {"workspace_id": self.shop_ws}, "/workspaces": {}, "/projects": {},
                 "/quarantine": place, "/credentials": place, "/credentials/expiring": {}, "/outcome-targets": place, "/session/filters": {}, "/session/history": {}, "/sessions": {}, "/settings/versions": {},
                 "/identity-providers": {}}
        empty = [path for path, query in lists.items() if not admin.items(path, **query)]
        empty += [name for name in ("rules", "channels", "windows") if not admin("GET", "/alerts")[name]]
        for measure in ("accepted_messages", "attempts", "delivered", "bounce_rate", "attempt_latency_p95"):
            answer = admin("GET", "/metrics?" + urllib.parse.urlencode(place | {"measure": measure, "step": "day", "from": stamp(time.time() - 30 * DAY)}))
            days = sum(1 for point in answer["series"][0]["points"] if point["value"] is not None) if answer["series"] else 0
            print(f"{measure}: {days} days with a value in the last 30, in total {answer['total']['value']}")
            if days < 28 or answer["gaps"]:
                empty.append(measure)
        if not admin("GET", "/audit/chain")["intact"]:
            empty.append("an intact audit trail")
        counts = admin("GET", "/overview?" + urllib.parse.urlencode(place | {"from": stamp(time.time() - 30 * DAY)}))["messages"]
        print(f"messages in 30 days by state: {counts['states']}")
        if self.refused:
            print(f"refused when they were sent, as intended: {self.refused}")
        if empty:
            sys.exit(f"MISSING: {', '.join(empty)}")


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--down", action="store_true", help="only delete the demo")
    args = args.parse_args()
    delete_demo()
    if args.down:
        # Not `down --rmi`: that would also remove the image the real gateway runs on.
        subprocess.run(["docker", "image", "rm", "mailculvert-demo-vendors"], capture_output=True)
        return
    random.seed(2027)
    began = time.monotonic()
    compose("build", "--quiet", "vendors")
    compose("up", "-d", "--wait", "--quiet-pull", "--no-build")
    demo = Demo()
    demo.set_up()
    demo.live()
    compose("up", "-d", "--wait", "--no-build", is_past=False)
    demo.today()
    demo.check()
    print(f"\nfilled in {(time.monotonic() - began) / 60:.0f} minutes\nDashboard  {URL}  {EMAIL}  {PASSWORD}\nMailpit    http://localhost:{PORTS['MAILPIT_UI_PORT']}\nDelete it  bench/demo.py --down")


main()
