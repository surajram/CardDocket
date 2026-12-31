#!/usr/bin/env python3
"""CardDocket: your card bills from your own Gmail, paid by you in your own UPI app.

  ./start                 run it, on this computer only
  ./start demo            made-up cards, nothing connected
  ./start --tailscale     also reachable from your own devices on Tailscale
"""
import datetime as dt, json, os, re, socket, subprocess, sys, tempfile, threading, time, urllib.parse, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import demo, mail, qr, settings, sync
from store import Store

STATIC = {"/geist-latin.woff2": "font/woff2", "/geist-latin-ext.woff2": "font/woff2", "/logo.svg": "image/svg+xml"}
HERE = os.path.dirname(os.path.abspath(__file__))
EVERY = 15 * 60


def tailnet():
    """This computer's own Tailscale address, read from its network interfaces."""
    for cmd in (["/sbin/ifconfig"], ["ip", "-4", "addr"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=8).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for a in re.findall(r"inet (100\.\d+\.\d+\.\d+)\b", out):
            if 64 <= int(a.split(".")[1]) < 128:
                return a
    return None


class App:
    def __init__(self, data=None, port=4840):
        """data: a folder of made-up cards. Without it, the real ones."""
        self.demo, self.port, self.lock = bool(data), port, threading.Lock()
        self.db = os.path.join(data, "demo.db") if data else settings.path("carddocket.db")
        self.store = Store(self.db)
        self.hosts, self.name = {"127.0.0.1", "localhost", *os.environ.get("CARDDOCKET_HOSTS", "").lower().split()}, None   # name: this computer's short name, once it is served on the tailnet
        self.busy, self.problem, self.guess, self.signin, self.wake = None, None, None, None, threading.Event()
        self.syncing = threading.Lock()
        if data:
            demo.fill(self.store)

    def knows(self, host):
        """Only our own addresses, so a web page elsewhere cannot point its name at this app (DNS rebinding)."""
        return host in self.hosts or bool(self.name) and (host == self.name or host.startswith(self.name + ".") and host.endswith(".ts.net"))

    # ---- reading mail ----
    def say(self, text):
        self.busy = text

    def sync(self):
        if not self.syncing.acquire(blocking=False):
            raise ValueError("Already reading your mail")
        try:
            self.say("Reading your mail")
            n = sync.run(self.db, self.say, self.guess)
            self.problem = None
            return dict(added=n["bills"], alerts=n["alerts"])
        except mail.MailError as e:
            self.problem = str(e)
            raise
        except Exception as e:   # its text could hold details of a mail, so only its type
            self.problem = f"Something went wrong while reading mail ({type(e).__name__}). CardDocket will try again."
            raise mail.MailError(self.problem)
        finally:
            self.busy = None
            self.syncing.release()

    def keep_syncing(self):
        while True:
            if settings.read().get("mail"):
                try:
                    self.sync()
                except (ValueError, mail.MailError):
                    pass
            self.wake.wait(EVERY)
            self.wake.clear()

    def status(self):
        s, last = settings.read(), settings.load("sync.json")
        return dict(connected=(s.get("mail") or {}).get("kind"), name=s.get("name", ""), busy=self.busy, problem=self.problem, checked=last.get("ok"),
                    locked=last.get("locked", 0), unread=last.get("unread", 0) + last.get("off", 0))

    # ---- setup ----
    def setup(self, what, b):
        text = lambda k: str(b.get(k) or "").strip()
        if what == "gmail":
            user, password = text("user"), re.sub(r"\s", "", text("password"))
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", user):
                raise ValueError("Enter your full Gmail address")
            if not re.fullmatch(r"[a-z]{16}", password):
                raise ValueError("An app password is 16 letters. It is not your normal Google password.")
            m = dict(kind="imap", user=user, password=password)
            mail.connect(m).close()   # nothing is saved until Gmail says yes
            settings.change(mail=m)
        elif what == "google":
            self.signin = mail.SignIn(str(b.get("client") or ""), self.port)
            return dict(url=self.signin.url)
        elif what == "pdf":
            words = settings.read().get("pdf_passwords", [])
            if text("password"):
                settings.change(pdf_passwords=list(dict.fromkeys(words + [text("password")])))
            else:
                try:
                    born = dt.date.fromisoformat(text("born"))
                except ValueError:
                    raise ValueError("Enter your birth date")
                if len(re.sub(r"[^A-Za-z]", "", text("name"))) < 2:
                    raise ValueError("Enter your name as printed on the card")
                self.guess = (text("name"), born)   # in memory only; what gets saved is the passwords that worked
                first = re.sub(r"(?i)^(mr|mrs|ms|dr)\.?\s+", "", text("name")).split()[0]
                settings.change(name=first.title()[:20])
        elif what == "forget":
            settings.change(mail=None)
            self.problem = None
            return dict(ok=True)
        else:
            return None
        self.problem = None
        self.wake.set()
        return dict(ok=True)

    def came_back(self, query):
        """Google sent the browser back to /oauth."""
        if not self.signin:
            raise mail.MailError("Start the sign in again from CardDocket")
        settings.change(mail=self.signin.finish(dict(urllib.parse.parse_qsl(query))))
        self.signin = self.problem = None
        self.wake.set()

    # ---- requests ----
    def get(self, path):
        with self.lock:
            if path == "/api/state":
                return dict(self.store.state(), demo=self.demo, status=dict(name="", demo=True) if self.demo else self.status())
            if path == "/api/activity":
                return dict(rows=self.store.activity())
            m = re.fullmatch(r"/api/bill/([0-9]{1,9})", path)
            return self.store.bill(int(m[1])) if m else None

    def link(self, r):
        return dict(r, link=None, qr=None) if self.demo else dict(r, qr=qr.rows(r["link"]))

    def post(self, path, b):
        s = self.store
        if path == "/api/sync":
            return dict(added=0, alerts=0) if self.demo else self.sync()
        m = re.fullmatch(r"/api/setup/([a-z]+)", path)
        if m:
            if self.demo:
                raise ValueError("This is the demo. Run ./start to connect your own mail.")
            return self.setup(m[1], b)
        with self.lock:
            if path == "/api/cards":
                return dict(id=s.add_card(*(str(b.get(k, "")).strip() for k in ("issuer", "label", "last4", "mobile", "number", "vpa"))))
            if path == "/api/group":
                s.set_group(b.get("name", ""), b.get("group"))
                return dict(ok=True)
            m = re.fullmatch(r"/api/(cards|payments)/([0-9]{1,9})/(vpa|statement|pay|again|finish|elsewhere|rename|remove)", path)
            if not m:
                return None
            what, i = (m[1], m[3]), int(m[2])
            if what == ("cards", "vpa"):
                s.set_vpa(i, *(str(b.get(k, "")).strip() for k in ("vpa", "mobile", "number")), others=b.get("others") is True)
            elif what == ("cards", "statement"):
                due = b.get("due") or None
                if type(b.get("total")) is not int or (due and not re.fullmatch(r"\d{4}-\d\d-\d\d", str(due))):
                    raise ValueError("Enter an amount and a date")
                s.set_statement(i, b["total"], due)
            elif what == ("cards", "pay"):
                return self.link(s.start(i, b.get("amount")))
            elif what == ("payments", "again"):
                return self.link(s.again(i))
            elif what == ("cards", "elsewhere"):
                s.paid_elsewhere(i, b.get("amount"))
            elif what == ("cards", "rename"):
                s.rename(i, str(b.get("label") or ""))
            elif what == ("cards", "remove"):
                s.remove(i)
            elif what == ("payments", "finish"):
                s.finish(i, b.get("status"))
                s.confirm()
            else:
                return None
            return dict(ok=True)


def handler(app):
    class H(BaseHTTPRequestHandler):
        timeout = 60

        def send(self, code, body, kind="application/json", **more):
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            for k, v in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                         "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                         "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; font-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'", **more}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def allowed(self):
            if app.knows((self.headers.get("Host") or "").rsplit(":", 1)[0].lower()):
                return True
            self.send(421, {"error": "wrong host"})

        def file(self, name, kind):
            with open(os.path.join(HERE, name), "rb") as f:
                self.send(200, f.read(), kind)

        def do_GET(self):
            if not self.allowed():
                return
            path, _, query = self.path.partition("?")
            if path == "/":
                return self.file("index.html", "text/html; charset=utf-8")
            if path in STATIC:
                return self.file(os.path.join("static", path[1:]), STATIC[path])
            if path == "/oauth" and not app.demo:
                try:
                    app.came_back(query)
                except mail.MailError as e:
                    app.problem = str(e)
                return self.send(303, b"", Location="/")
            try:
                r = app.get(path)
            except ValueError as e:
                return self.send(404, {"error": str(e)})
            self.send(200 if r is not None else 404, r if r is not None else {"error": "not found"})

        def do_POST(self):
            if not self.allowed():
                return
            if self.headers.get("X-CardDocket") != "1":   # other sites cannot send this header
                return self.send(403, {"error": "forbidden"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if not 0 <= n <= 10000:
                    return self.send(413, {"error": "too large"})
                b = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(b, dict):
                    raise ValueError("Bad request")
                r = app.post(self.path, b)
                self.send(200 if r is not None else 404, r if r is not None else {"error": "not found"})
            except (ValueError, mail.MailError) as e:
                self.send(400, {"error": str(e)})

        def log_message(self, *a):
            pass   # never log requests: they carry card details
    return H


def on_tailnet(app):
    """Tailscale can come up after this app does, or change address, so keep looking."""
    while True:
        ip = tailnet()
        if ip:
            try:
                srv = ThreadingHTTPServer((ip, app.port), handler(app))
            except OSError:
                srv = None
            if srv:
                app.name = socket.gethostname().split(".")[0].lower()
                app.hosts.add(ip)
                print(f"On your phone, with Tailscale on:  http://{app.name}:{app.port}  or  http://{ip}:{app.port}", flush=True)
                if sys.platform == "darwin":
                    print(f"If your phone cannot open it, allow this app in System Settings > Network > Firewall > Options:\n  {os.path.realpath(sys.executable)}", flush=True)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                while tailnet() == ip:
                    time.sleep(30)
                srv.shutdown()
                srv.server_close()
        time.sleep(5)


def main(args):
    show = "demo" in args
    os.umask(0o077)
    port = int(os.environ.get("CARDDOCKET_PORT") or (4842 if show else 4840))
    folder = tempfile.TemporaryDirectory(prefix="carddocket-demo-") if show else None
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", port), handler(None))
    except OSError:
        sys.exit(f"Something is already running on port {port}. If it is CardDocket, open http://localhost:{port}\nTo use another port: CARDDOCKET_PORT=4850 ./start")
    app = App(folder.name if show else None, port)
    srv.RequestHandlerClass = handler(app)
    print(f"CardDocket is running:  http://localhost:{port}\nPress Ctrl+C to stop.", flush=True)
    if not show:
        threading.Thread(target=app.keep_syncing, daemon=True).start()
    if "--tailscale" in args:
        threading.Thread(target=on_tailnet, args=(app,), daemon=True).start()
    if "--no-browser" not in args:
        threading.Timer(0.5, webbrowser.open, (f"http://localhost:{port}",)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main(sys.argv[1:])
