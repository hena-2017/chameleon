"""Chameleon: checks your code for known weaknesses, then serves over HTTPS.

Run:   python chameleon.py app.py         (check app.py, start if clean)
Fix:   python chameleon.py app.py --fix   (also write app.py.fixed)
Test:  python chameleon.py test
Score: python chameleon.py score          (practice attack samples)
Leaks: python chameleon.py leaks FOLDER [--fix]   (code and account exports)
It does not run or proxy app.py: the pages served are the ones in ROUTES.
A clean check does not prove the code is safe. Needs openssl. Not production ready.
"""
import ast, email, hashlib, hmac, json, mailbox, os, re, secrets, ssl, subprocess, sys, tempfile
import threading, time, zipfile
import urllib.error, urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = os.environ.get("SHIELD_KEY") or secrets.token_urlsafe(24)
ROTATE_EVERY = 60     # seconds between routine mutations
MIN_GAP = 5           # attackers cannot force mutation faster than this
GRACE = 10            # old addresses stay valid this long for key holders
BLOCK_SCORE = 3       # suspicious requests before a client only sees decoys

# The real pages you are protecting.
ROUTES = {"accounts": {"balance": 1200}, "profile": {"name": "demo user"}}
BAIT = ("/admin", "/.env", "/wp-login.php", "/.git", "/phpmyadmin")
DISGUISES = ("nginx", "Apache", "Microsoft-IIS/10.0", "cloudflare")


def check(source):
    """Return (findings, edits). An edit is (node, replacement text)."""
    findings, edits = [], []

    def report(node, message, new=None):
        findings.append((node.lineno, message, new is not None))
        if new is not None:
            edits.append((node, new))

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Return) and isinstance(
                node.value, (ast.JoinedStr, ast.BinOp)):
            text = ast.unparse(node.value)
            if "<" in text and "request." in text and "escape(" not in text:
                report(node, "user input put into HTML: escape it")
        if isinstance(node, ast.Assign):
            target = " ".join(ast.unparse(t) for t in node.targets).lower()
            value = ast.unparse(node.value)
            if "csrf_enabled" in target and value == "False":
                report(node, "CSRF protection is off")
            if ("token" in target or "session" in target) and "random." in value:
                report(node, "guessable token: use the secrets module")
        if isinstance(node, ast.FunctionDef):
            decs = " ".join(ast.unparse(d) for d in node.decorator_list).lower()
            if ".route(" in decs:
                if "/login" in decs and "limit" not in decs:
                    report(node, "login with no visible rate limit")
                if "<" in decs and not any(w in decs for w in ("login_required", "auth")):
                    report(node, "record chosen by address: check who owns it")
            decorators = [ast.unparse(d) for d in node.decorator_list]
            routes = " ".join(d for d in decorators if ".route(" in d).lower()
            if any(w in routes for w in ("/users", "/admin")) and not any(
                    "login" in d or "auth" in d for d in decorators):
                report(node, "sensitive page with no visible login check")
        if isinstance(node, ast.Call):
            called = ast.unparse(node.func)
            first = ast.unparse(node.args[0]) if node.args else ""
            args = " ".join(ast.unparse(a) for a in node.args).lower()
            tainted = "request." in first
            if called in ("pickle.loads", "pickle.load"):
                report(node, "unsafe deserialization with pickle")
            if called.endswith("render_template_string") and tainted:
                report(node, "user input used as a template")
            if called in ("requests.get", "requests.post", "urlopen") and tainted:
                report(node, "server fetches a user-chosen address")
            if called == "redirect" and tainted:
                report(node, "redirect to a user-chosen address")
            if called.endswith(".save") and first.endswith(".filename"):
                report(node, "upload saved under the sender's file name")
            if called in ("hashlib.md5", "hashlib.sha1") and "password" in args:
                report(node, "weak password hashing")
            if any(k.arg == "resolve_entities" and getattr(k.value, "value", None)
                   is True for k in node.keywords):
                report(node, "XML external entities enabled")
            if ast.unparse(node.func) == "open" and node.args and \
                    "request." in ast.unparse(node.args[0]):
                report(node, "file path from user input: path traversal")
            name = ast.unparse(node.func)
            if name in ("eval", "exec"):
                report(node, f"{name}() can run attacker code")
            if name == "os.system":
                report(node, "os.system() allows command injection")
            if name == "yaml.load" and len(node.args) == 1 and not node.keywords:
                report(node.func, "unsafe yaml.load()", "yaml.safe_load")
            if name.endswith(".execute") and node.args and isinstance(
                    node.args[0], (ast.JoinedStr, ast.BinOp)):
                report(node, "SQL built from strings: use query parameters")
            for kw in node.keywords:
                value = getattr(kw.value, "value", None)
                if kw.arg == "verify" and value is False:
                    report(kw.value, "certificate checking is off", "True")
                if kw.arg == "debug" and value is True:
                    report(kw.value, "debug mode is on", "False")
                if kw.arg == "shell" and value is True:
                    report(node, "shell=True allows command injection")
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            names = " ".join(ast.unparse(t) for t in node.targets).lower()
            if isinstance(node.value.value, str) and node.value.value and any(
                    w in names for w in ("password", "secret", "token", "apikey", "api_key",
                                         "aws_key", "access_key", "private_key")):
                report(node, "secret written in the code: move it out and change it")
    return sorted(findings), edits


def fix(source, edits):
    data = source.encode()
    starts = [0]
    for line in data.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    spans = [(starts[n.lineno - 1] + n.col_offset,
              starts[n.end_lineno - 1] + n.end_col_offset, new) for n, new in edits]
    for begin, end, new in sorted(spans, reverse=True):
        data = data[:begin] + new.encode() + data[end:]
    result = data.decode()
    ast.parse(result)  # never save code that no longer parses
    return result


def bandit_findings(path):
    """Ask Bandit too, if it is installed. None means it did not run."""
    try:
        run = subprocess.run([sys.executable, "-m", "bandit", "-q", "-f", "json",
                              str(path)], capture_output=True, text=True, timeout=120)
        report = json.loads(run.stdout)
        if report["errors"]:
            return None
        return [(r["line_number"], r["issue_text"]) for r in report["results"]
                if r["issue_severity"] != "LOW"]
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return None


def gate(path, apply_fix=False):
    """Return True only when the file has no known weaknesses."""
    path = Path(path)
    try:
        source = path.read_bytes().decode("utf-8")
        findings, edits = check(source)
    except (OSError, SyntaxError, ValueError) as error:
        print("Cannot check", path, "-", error)
        return False
    for line, message, fixable in findings:
        print(f"line {line}: {message} [{'auto-fix' if fixable else 'fix by hand'}]")
    print(f"{len(findings)} finding(s) in {path.name}")
    extra = bandit_findings(path)
    if extra is None:
        print("Bandit did not run (install: pip install bandit)")
    else:
        for line, message in extra:
            print(f"line {line}: Bandit: {message}")
    if apply_fix and edits:
        out = path.with_name(path.name + ".fixed")
        out.write_bytes(fix(source, edits).encode())
        print("Wrote", out, "- review it, then replace the original yourself")
    return not findings and not extra


class Shield:
    def __init__(self):
        self.lock = threading.Lock()
        self.scores = {}
        self.generation = 0
        self.secret, self.old_secret = secrets.token_bytes(32), None
        self.changed = time.monotonic()

    def mutate(self, force=False):
        """HIV idea: change the addresses, routinely or when attacked."""
        with self.lock:
            age = time.monotonic() - self.changed
            if age >= ROTATE_EVERY or (force and age >= MIN_GAP):
                self.old_secret, self.secret = self.secret, secrets.token_bytes(32)
                self.generation += 1
                self.changed = time.monotonic()

    def address(self, name, secret=None):
        digest = hmac.new(secret or self.secret, name.encode(), hashlib.sha256)
        return "/r/" + digest.hexdigest()[:24]

    def resolve(self, path):
        in_grace = self.old_secret and time.monotonic() - self.changed < GRACE
        for name in ROUTES:
            if hmac.compare_digest(path, self.address(name)):
                return name
            if in_grace and hmac.compare_digest(path, self.address(name, self.old_secret)):
                return name
        return None

    def handle(self, client, path, key):
        """Return (status, body)."""
        self.mutate()
        trusted = hmac.compare_digest(key.encode(), API_KEY.encode())
        if trusted:
            if path == "/handshake":
                return 200, {"generation": self.generation,
                             "routes": {n: self.address(n) for n in ROUTES}}
            name = self.resolve(path)
            if name:
                return 200, ROUTES[name]
            return 404, {"error": "stale address, handshake again"}

        # No valid key: score the client and answer with camouflage.
        hit = 3 if path.startswith(BAIT) else 1
        self.scores[client] = self.scores.get(client, 0) + hit
        if self.scores[client] >= BLOCK_SCORE:
            self.mutate(force=True)
        # Chameleon idea: a believable but worthless answer.
        return 200, {"status": "ok", "session": secrets.token_hex(8), "data": []}


shield = Shield()


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return secrets.choice(DISGUISES)

    def do_GET(self):
        ip = self.client_address[0]
        status, body = shield.handle(ip, self.path, self.headers.get("X-Key", ""))
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def make_certificate():
    """Self-signed certificate for local testing only."""
    folder = tempfile.mkdtemp()
    cert, key = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "30", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    return cert, key


class TLSServer(ThreadingHTTPServer):
    def __init__(self, address, context):
        super().__init__(address, Handler)
        self.context = context

    def finish_request(self, request, client_address):
        # Handshake runs in the request thread, so a slow client blocks no one.
        request.settimeout(10)
        try:
            with self.context.wrap_socket(request, server_side=True) as tls:
                super().finish_request(tls, client_address)
        except (ssl.SSLError, OSError):
            pass


def serve(port):
    cert, key = os.environ.get("SHIELD_CERT"), os.environ.get("SHIELD_KEYFILE")
    if not (cert and key):
        cert, key = make_certificate()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    server = TLSServer(("127.0.0.1", port), context)
    server.cert = cert
    return server


HEAD = "from flask import Flask, request\nimport os, requests, yaml\napp = Flask(__name__)\n"

# site -> list of (code, description of the planted leak)
SITES = {
    "shop": [
        ('password = "fake-pass-123"', "password in code"),
        ('@app.route("/item")\ndef item():\n    db.execute(f"SELECT * FROM items WHERE id={request.args[\'id\']}")', "SQL injection"),
        ('app.run(debug=True)', "debug mode on"),
    ],
    "bank": [
        ('api_key = "FAKE-KEY-000"', "API key in code"),
        ('requests.get("https://pay.invalid", verify=False)', "certificate check off"),
        ('@app.route("/calc")\ndef calc():\n    return str(eval(request.args["q"]))', "eval of user input"),
    ],
    "blog": [
        ('settings = yaml.load(open("s.yml"))', "unsafe yaml.load"),
        ('@app.route("/ping")\ndef ping():\n    os.system("ping " + request.args["host"])', "command injection"),
        ('@app.route("/hello")\ndef hello():\n    return "<h1>" + request.args["name"] + "</h1>"', "cross-site scripting"),
    ],
    "files": [
        ('aws_key = "FAKE-AWS-KEY-000"', "cloud key in code"),
        ('@app.route("/read")\ndef read():\n    return open("data/" + request.args["f"]).read()', "path traversal"),
        ('@app.route("/users")\ndef users():\n    return {"emails": ["a@example.com"]}', "user list with no login"),
    ],
}

CASES = {
    "SQL injection": 'db.execute("SELECT * FROM u WHERE id=" + uid)',
    "Command injection": 'os.system("ping " + host)',
    "Code injection": 'eval(request.args["q"])',
    "Cross-site scripting": 'def f():\n    return "<p>" + request.args["n"]',
    "Path traversal": 'open(request.args["f"])',
    "Unsafe deserialization": 'pickle.loads(request.data)',
    "Unsafe YAML": 'yaml.load(data)',
    "Server-side template injection": 'render_template_string(request.args["t"])',
    "Server-side request forgery": 'requests.get(request.args["url"])',
    "Open redirect": 'redirect(request.args["next"])',
    "XML external entity": 'etree.XMLParser(resolve_entities=True)',
    "Cross-site request forgery": 'app.config["WTF_CSRF_ENABLED"] = False',
    "Broken access control": '@app.route("/admin")\ndef f():\n    return data',
    "Insecure direct object reference": '@app.route("/order/<i>")\ndef f(i):\n    return orders[i]',
    "Unsafe file upload": 'file.save(file.filename)',
    "Weak password hashing": 'hashlib.md5(password.encode())',
    "Predictable tokens": 'token = str(random.random())',
    "Password guessing (no rate limit)": '@app.route("/login")\ndef f():\n    return sign_in()',
    "Hard-coded secret": 'password = "fake-123"',
    "Certificate check off": 'requests.get(u, verify=False)',
    "Debug mode on": 'app.run(debug=True)',
}
def score():
    """Run the checker on the built-in practice samples (nothing is executed)."""
    caught = total = 0
    for site, leaks in SITES.items():
        source, ranges = HEAD, []
        for snippet, label in leaks:
            first = source.count("\n") + 1
            source += snippet + "\n"
            ranges.append((first, source.count("\n")))
        lines = [line for line, _, _ in check(source)[0]]
        caught += sum(any(x <= n <= y for n in lines) for x, y in ranges)
        total += len(ranges)
    print(f"Fake websites: caught {caught} of {total} planted leaks")
    missed = [name for name, snippet in CASES.items() if not check(snippet)[0]]
    print(f"Attack families: caught {len(CASES) - len(missed)} of {len(CASES)}")
    for name in missed:
        print("  MISSED", name)


LEAKS = {
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?",
    "AWS access key": r"\bAKIA[0-9A-Z]{16}\b",
    "GitHub token": r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}",
    "Telegram bot token": r"\b\d{8,10}:[A-Za-z0-9_-]{35}",
    "password": r"(?i)\b(?:password|passwd|pwd)\b[\"']?\s*(?:is\s+|[:=]\s*)[\"']?([^\s\"',;]{4,})",
    "card number": r"\b(?:\d[ -]?){12,18}\d\b",
}
TEXT_TYPES = {".txt", ".json", ".csv", ".html", ".eml", ".mbox", ".py", ".js",
              ".env", ".yml", ".yaml", ".ini", ".md", ".log"}


def luhn(value):
    digits = [int(c) for c in value if c.isdigit()][::-1]
    return sum(d if i % 2 == 0 else sum(divmod(d * 2, 10))
               for i, d in enumerate(digits)) % 10 == 0


def find_leaks(text):
    """Return (start, end, kind) for each likely leak."""
    for kind, pattern in LEAKS.items():
        for m in re.finditer(pattern, text):
            group = 1 if m.groups() else 0
            if kind != "card number" or luhn(m.group()):
                yield m.start(group), m.end(group), kind


def decode_mail(data):
    message = email.message_from_bytes(data)
    parts = [str(message.get("Subject", ""))]
    for part in message.walk():
        if part.get_content_maintype() == "text":
            parts.append((part.get_payload(decode=True) or b"").decode("utf-8", "replace"))
    return "\n".join(parts)


def documents(target):
    """Yield (name, text, path that can be redacted or None). Nothing is unpacked to disk."""
    target = Path(target)
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    for path in files:
        kind = path.suffix.lower() or path.name.lower()
        if ".redacted" in path.name:
            continue
        if kind == ".zip":
            with zipfile.ZipFile(path) as archive:
                for item in archive.infolist():
                    inner = Path(item.filename)
                    if (inner.suffix.lower() in TEXT_TYPES and item.file_size < 20_000_000
                            and not item.flag_bits & 1):
                        data = archive.read(item)
                        text = (decode_mail(data) if inner.suffix.lower() == ".eml"
                                else data.decode("utf-8", "replace"))
                        yield f"{path}:{item.filename}", text, None
        elif kind == ".mbox":
            box = mailbox.mbox(path, create=False)
            for number, message in enumerate(box, 1):
                yield f"{path} message {number}", decode_mail(message.as_bytes()), None
            box.close()
        elif kind == ".eml":
            yield str(path), decode_mail(path.read_bytes()), None
        elif kind in TEXT_TYPES and path.stat().st_size < 20_000_000:
            try:
                yield str(path), path.read_bytes().decode("utf-8"), path
            except UnicodeDecodeError:
                print("Skipped (not UTF-8 text):", path)


def clean_text(text):
    """Replace every leak, joining matches that overlap."""
    spans = []
    for start, end, _ in sorted(find_leaks(text)):
        if spans and start <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
    for start, end in reversed(spans):
        text = text[:start] + "[REMOVED]" + text[end:]
    return text


def scan_leaks(target, redact=False):
    """Report leaks without printing the secret values."""
    if not Path(target).exists():
        print("No such file or folder:", target)
        return None
    total = 0
    zips, mail, leaky = {}, {}, set()  # cleaned copies waiting to be written
    for name, text, path in documents(target):
        found = sorted(find_leaks(text))
        for start, _, kind in found:
            print(f"{name}, line {text.count(chr(10), 0, start) + 1}: {kind}")
        total += len(found)
        if not redact:
            continue
        if ".zip:" in name:
            source, member = name.split(".zip:", 1)
            zips.setdefault(Path(source + ".zip"), {})[member] = clean_text(text)
            if found:
                leaky.add(Path(source + ".zip"))
        elif path is None:
            source = Path(re.sub(r" message \d+$", "", name))
            mail.setdefault(source, []).append(clean_text(text))
            if found:
                leaky.add(source)
        elif found:
            out = path.with_name(path.stem + ".redacted" + path.suffix)
            out.write_bytes(clean_text(text).encode())
            print("  wrote", out)
    for source, members in zips.items():
        if source in leaky:
            out = source.with_name(source.stem + ".redacted.zip")
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
                for member, text in members.items():
                    archive.writestr(member, text)
            print("  wrote", out, "(text files only)")
    for source, messages in mail.items():
        if source in leaky:
            out = source.with_name(source.stem + ".redacted.txt")
            out.write_bytes("\n\n---\n\n".join(messages).encode())
            print("  wrote", out, "(subjects and message text only)")
    print(f"{total} possible leak(s)")
    if total:
        print("Change any exposed password or key, and turn on two-step login.")
        print("A redacted copy does not remove anything from the original or online.")
    return total


BANNER = r"""
      __
     (o )====-._          CHAMELEON
      \_        `-.___    changes shape, hides, finds leaks
        //  \\      __ )
  ~~~~~^^~~~^^~~~~(__/~~~~
"""


def test():
    server = serve(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"https://127.0.0.1:{server.server_port}"

    trust = ssl.create_default_context(cafile=server.cert)

    def get(path, key=""):
        req = urllib.request.Request(base + path, headers={"X-Key": key})
        try:
            with urllib.request.urlopen(req, context=trust) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    old = get("/handshake", API_KEY)[1]["routes"]["accounts"]
    assert get(old, API_KEY)[1] == ROUTES["accounts"]
    assert "balance" not in get(old)[1]          # address alone is not enough
    shield.changed -= MIN_GAP
    get("/.env")                                 # attack triggers mutation
    new = get("/handshake", API_KEY)[1]["routes"]["accounts"]
    assert new != old
    assert get(old, API_KEY)[0] == 200           # grace period
    shield.changed -= GRACE
    assert get(old, API_KEY)[0] == 404           # old address is dead
    assert get(new, API_KEY)[0] == 200
    server.shutdown()
    with tempfile.TemporaryDirectory() as folder:
        sample = Path(folder, "sample.py")
        sample.write_text("app.run(debug=True)\n")
        assert not gate(sample, apply_fix=True)  # weak code is blocked
        assert gate(str(sample) + ".fixed")      # repaired copy passes
    print("All checks passed")


if __name__ == "__main__":
    print(BANNER)
    args = [a for a in sys.argv[1:] if a != "--fix"]
    if len(args) == 2 and args[0] == "leaks":
        scan_leaks(args[1], "--fix" in sys.argv)
    elif args == ["test"]:
        test()
    elif args == ["score"]:
        score()
    elif len(args) != 1:
        sys.exit("Usage: python chameleon.py app.py [--fix] | test | score | leaks FOLDER")
    elif not gate(args[0], "--fix" in sys.argv):
        sys.exit("Not starting: deal with the findings first.")
    else:
        server = serve(8080)
        print("API key:", API_KEY)
        print("Certificate:", server.cert)
        print("Serving on https://127.0.0.1:8080")
        server.serve_forever()
