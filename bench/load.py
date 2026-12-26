#!/usr/bin/env python3
"""Load test of a release image. Needs Docker, k6 and Python 3.12, and nothing on ports 18080, 12525 and 18026.

  bench/load.py mailculvert:local                         every shape, 30 seconds each
  bench/load.py mailculvert:local --soak 30m              one long run with the small shape
  bench/load.py mailculvert:local --check                 fails when a budget is exceeded

Every message goes to a Mailpit container. At the end, what was accepted is compared with what arrived.
"""
import argparse, json, os, pathlib, signal, smtplib, ssl, subprocess, sys, tempfile, threading, time, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
URL, PIT, SMTP = "http://127.0.0.1:18080", "http://127.0.0.1:18026", 12525
PROJECT = "mailculvert-load"
# Generous on purpose: they catch a change of kind, not the noise of a shared runner.
BUDGETS = {"p95_ms": 500, "peak_mib": 512, "idle_growth_mib": 64}

signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
args = argparse.ArgumentParser()
args.add_argument("image")
args.add_argument("--duration", default="30s")
args.add_argument("--soak")
args.add_argument("--only", action="append", help="a word of the loads to run, such as attachment; can be repeated")
args.add_argument("--check", action="store_true")
args.add_argument("--cpus", default="")
args = args.parse_args()

work = pathlib.Path(tempfile.mkdtemp(prefix="mailculvert-load-", dir=os.environ.get("WORK_DIR", pathlib.Path.home())))
env = os.environ | {
    "COMPOSE_PROJECT_NAME": PROJECT, "MAILCULVERT_IMAGE": args.image, "MAILCULVERT_HTTP_PORT": "18080",
    "MAILCULVERT_SMTP_PORT": str(SMTP), "MAILCULVERT_SMTPS_PORT": "14650",
}
(work / "load.yaml").write_text(f"""services:
  mailculvert:
    {f'cpus: {args.cpus}' if args.cpus else 'init: false'}
  mailpit:
    image: axllent/mailpit:v1.35.1
    environment: {{ MP_MAX_MESSAGES: 0, MP_SMTP_MAX_RECIPIENTS: 1000 }}
    ports: ["127.0.0.1:18026:8025"]
""")


def compose(*words, capture=True):
    files = ["-f", str(ROOT / "deploy/compose.image.yaml"), "-f", str(work / "load.yaml")]
    done = subprocess.run(["docker", "compose", *files, *words], env=env, text=True, capture_output=capture)
    if done.returncode:
        sys.exit(f"docker compose {' '.join(words)}: {done.stderr}")
    return done.stdout.strip()


class Api:
    headers = {"content-type": "application/json", "origin": URL}

    def __call__(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(URL + "/api/v1" + path, data, self.headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                if cookie := answer.headers.get("set-cookie"):
                    self.headers = self.headers | {"cookie": cookie.split(";")[0]}
                return json.loads(answer.read() or b"null")
        except urllib.error.HTTPError as error:
            sys.exit(f"{method} {path}: {error.code} {error.read().decode()}")


def captured():
    with urllib.request.urlopen(PIT + "/api/v1/messages?limit=1", timeout=60) as answer:
        return json.loads(answer.read())["total"]


def memory():
    """Resident memory in MiB, without the page cache that the kernel gives back."""
    status = pathlib.Path(f"/proc/{pid}/status").read_text()
    return int(next(line for line in status.splitlines() if line.startswith("VmRSS")).split()[1]) / 1024


def settled(expected):
    """Seconds until everything accepted has arrived."""
    began = time.monotonic()
    while (now := captured()) < expected:
        if time.monotonic() - began > 180:
            sys.exit(f"LOST: {expected} accepted, {now} arrived")
        time.sleep(0.5)
    time.sleep(3)
    if (now := captured()) != expected:
        sys.exit(f"DUPLICATES: {expected} accepted, {now} arrived")
    return time.monotonic() - began - 3


def sampled(work_of):
    """Runs the load; gives its result and the highest memory meanwhile."""
    peak, stop = [memory()], threading.Event()

    def sample():
        while not stop.wait(0.2):
            peak[0] = max(peak[0], memory())

    sampler = threading.Thread(target=sample)
    sampler.start()
    try:
        return work_of(), peak[0]
    finally:
        stop.set()
        sampler.join()


def rest(shape, duration, vus):
    summary = work / "summary.json"
    done = subprocess.run(
        ["k6", "run", "--quiet", "--no-usage-report", "--summary-export", str(summary), "-e", f"URL={URL}", "-e", f"KEY={key}",
         "-e", f"SHAPE={shape}", "-e", f"DURATION={duration}", "-e", f"VUS={vus}", str(ROOT / "bench/rest.js")],
        text=True, capture_output=True)
    metrics = json.loads(summary.read_text())["metrics"]
    if done.returncode or metrics["checks"].get("fails"):
        sys.exit(f"k6 {shape}: {done.stdout[-2000:]}{done.stderr[-2000:]}")
    times = metrics["http_req_duration"]
    accepted = metrics["accepted_messages"]
    return {"count": int(accepted["count"]), "rate": accepted["rate"], "med": times["med"], "p95": times["p(95)"], "p99": times["p(99)"], "max": times["max"]}


def smtp(seconds, clients):
    trust = ssl._create_unverified_context()  # the certificate that the gateway made for itself
    times, lock = [], threading.Lock()

    def client(number):
        session = smtplib.SMTP("127.0.0.1", SMTP, timeout=60)
        session.starttls(context=trust)
        session.login(*login)
        mine, n, ends = [], 0, time.monotonic() + seconds
        while time.monotonic() < ends:
            n += 1
            text = f"From: load@example.com\r\nTo: s@example.net\r\nMessage-ID: <{number}.{n}.{ends}@example.com>\r\nSubject: Load\r\n\r\nHello\r\n"
            began = time.monotonic()
            session.sendmail("load@example.com", ["s@example.net"], text)
            mine.append((time.monotonic() - began) * 1000)
        session.quit()
        with lock:
            times.extend(mine)

    threads = [threading.Thread(target=client, args=(n,)) for n in range(clients)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    times.sort()
    at = lambda share: times[min(len(times) - 1, int(len(times) * share))]
    return {"count": len(times), "rate": len(times) / seconds, "med": at(0.5), "p95": at(0.95), "p99": at(0.99), "max": times[-1]}


try:
    began = time.monotonic()
    compose("up", "-d", "--wait", "--quiet-pull")
    print(f"ready after {time.monotonic() - began:.1f} s, with the containers", flush=True)
    pid = subprocess.check_output(["docker", "inspect", "--format", "{{.State.Pid}}", compose("ps", "-q", "mailculvert")], text=True).strip()
    api = Api()
    code = compose("exec", "-T", "mailculvert", "mailculvert", "setup-code")
    api("POST", "/setup/admin", {"code": code, "email": "load@example.com", "display_name": "Load", "password": "correct horse battery"})
    api.headers = api.headers | {"x-csrf-token": api("GET", "/session")["csrf_token"]}
    account = api("POST", "/accounts", {
        "provider": "mailpit", "name": "Mailpit", "workspace_id": None, "secrets": {}, "settings": {"host": "mailpit", "port": 1025},
        "senders": ["@example.com"], "max_concurrency": 32, "allow_internal_destination": True})["id"]
    if not (report := api("POST", f"/accounts/{account}/test"))["ok"]:
        sys.exit(f"the account does not work: {report}")
    api("POST", f"/accounts/{account}/state", {"state": "enabled", "acknowledge_last_account": False})
    project = api("GET", "/projects")["items"][0]["id"]
    def credential(kind):
        return api("POST", "/credentials", {
            "project_id": project, "environment": "development", "kind": kind, "name": kind, "allowed_senders": ["@example.com"],
            "allowed_classes": ["otp", "transactional"], "allowed_networks": [], "delivery_mode": "durable", "expires_at": None})
    key = credential("api")["secret"]
    login = (lambda made: (made["username"], made["secret"]))(credential("smtp"))
    time.sleep(5)
    idle, total, problems = memory(), 0, []
    print(f"idle memory {idle:.0f} MiB\n", flush=True)

    seconds = int(args.duration.rstrip("s"))
    runs = [("soak, 4 clients", 1, lambda: rest("small", args.soak, 4))] if args.soak else [
        ("REST, small", 1, lambda: rest("small", args.duration, 16)),
        ("SMTP, small", 1, lambda: smtp(seconds, 16)),
        ("REST, 50 recipients", 1, lambda: rest("many", args.duration, 8)),
        ("REST, 5 MiB attachment", 1, lambda: rest("large", args.duration, 4)),
    ]
    if args.only:
        runs = [run for word in args.only for run in runs if word in run[0]]
    print("| Load | Accepted | Per second | Median ms | p95 ms | p99 ms | Longest ms | Peak MiB | All arrived after s |")
    print("|---|---|---|---|---|---|---|---|---|", flush=True)
    for name, copies, run in runs:
        found, peak = sampled(run)
        total += found["count"] * copies
        rest_of, drained = sampled(lambda: settled(total))[::-1]
        peak = max(peak, rest_of)
        print(f"| {name} | {found['count']} | {found['rate']:.0f} | {found['med']:.1f} | {found['p95']:.1f} | {found['p99']:.1f} | {found['max']:.0f} | {peak:.0f} | {drained:.1f} |", flush=True)
        if found["p95"] > BUDGETS["p95_ms"] and "small" in name:
            problems.append(f"{name}: p95 {found['p95']:.0f} ms")
        if peak > BUDGETS["peak_mib"]:
            problems.append(f"{name}: peak {peak:.0f} MiB")
    time.sleep(30)
    after = memory()
    print(f"\nmemory 30 s after the last load {after:.0f} MiB; {total} accepted, {captured()} arrived")
    if after - idle > BUDGETS["idle_growth_mib"]:
        problems.append(f"memory grew by {after - idle:.0f} MiB")
    if problems:
        print("over budget: " + "; ".join(problems))
        sys.exit(1 if args.check else 0)
finally:
    compose("down", "--volumes", "--timeout", "45")
    for file in work.iterdir():
        file.unlink()
    work.rmdir()
