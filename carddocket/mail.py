"""Gmail, read-only, in two ways: an app password over IMAP, or Google sign in with the gmail.readonly permission.

Both give the same three things: ids(query), get(id) -> Mail, close(). Nothing here can send, change or delete mail.
"""
import base64, collections, email, email.policy, hashlib, html, imaplib, json, os, re, secrets, socket, ssl, time
import urllib.error, urllib.parse, urllib.request
import settings
from issuers import ISSUERS

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
API = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
Mail = collections.namedtuple("Mail", "id ts headers subject text pdfs")   # ts: seconds; pdfs: a function -> [bytes]


class MailError(Exception):
    """Its text is shown to the user."""


class RateLimit(MailError):
    pass


class SignedOut(MailError):
    pass


def flat(rich, plain):
    h = re.sub(r"(?is)<(style|script)\b.*?</\1>", " ", " ".join(rich))
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", h)) + " " + " ".join(plain)).strip()


def sender(headers):
    """The bank whose domain signed this mail, or "cred", by Gmail's own DKIM result. Forged senders return None."""
    auth = next((v for k, v in headers if k.lower() == "authentication-results"), "")   # Gmail puts its own on top
    if not re.match(r"mx\.google\.com(?:\s|;|$)", auth.strip(), re.I):
        return None
    for d in re.findall(r"dkim=pass[^;]*?header\.[id]=@?([\w.-]+)", auth):
        for key, domains in [(k, i["domains"]) for k, i in ISSUERS.items()] + [("cred", ["cred.club"])]:
            if any(d.lower() == x or d.lower().endswith("." + x) for x in domains):
                return key
    return None


# ---- an app password, over IMAP ----
def server():
    return imaplib.IMAP4_SSL("imap.gmail.com", ssl_context=ssl.create_default_context(), timeout=30)


class Imap:
    def __init__(self, user, password):
        try:
            self.c = server()
        except (OSError, imaplib.IMAP4.error):
            raise MailError("Could not reach Gmail. Check your internet connection.")
        try:
            self.c.login(user, password)
        except imaplib.IMAP4.error as e:
            if "application-specific" in str(e).lower():
                raise SignedOut("That is your normal Google password. Gmail needs an app password here.")
            raise SignedOut("Gmail did not accept that address and app password. Make a new app password and try again.")
        # All Mail has another name in every language, but always the same flag. Without it, read the inbox.
        box = next((m[1] for m in (re.search(r'\\All\b.*?\) "[^"]*" (.+)$', x.decode()) for x in self.c.list()[1] or [] if isinstance(x, bytes)) if m), "INBOX")
        if self.c.select(box, readonly=True)[0] != "OK":
            raise MailError("Gmail did not open your mail")
        self.uid = {}

    def ask(self, *a):
        try:
            ok, data = self.c.uid(*a)
        except (OSError, imaplib.IMAP4.error):
            raise MailError("The connection to Gmail dropped. CardDocket will try again.")
        if ok != "OK":
            raise MailError("Gmail did not answer a search")
        return data

    def ids(self, query):
        """Newest first. The ids are Gmail's own, so they are the same with either way of signing in."""
        self.c.literal = query.encode()
        uids = (self.ask("SEARCH", "CHARSET", "UTF-8", "X-GM-RAW")[0] or b"").split()
        out = []
        for n in range(0, len(uids), 200):
            for x in self.ask("FETCH", b",".join(uids[n:n + 200]).decode(), "(X-GM-MSGID)"):
                m = re.search(rb"X-GM-MSGID (\d+)", x) if isinstance(x, bytes) else None
                u = re.search(rb"UID (\d+)", x) if m else None
                if u:
                    self.uid[format(int(m[1]), "x")] = u[1].decode()
                    out.append((int(m[1]), format(int(m[1]), "x")))
        return [i for _, i in sorted(out, reverse=True)]

    def get(self, mid):
        got = next((x for x in self.ask("FETCH", self.uid[mid], "(INTERNALDATE BODY.PEEK[])") if isinstance(x, tuple)), None)
        if not got:
            raise MailError("Gmail did not return a mail it listed")
        m = email.message_from_bytes(got[1], policy=email.policy.default)
        rich, plain, pdfs = [], [], []
        for p in m.walk():
            if (p.get_filename() or "").lower().endswith(".pdf"):
                pdfs.append(p.get_payload(decode=True) or b"")
            elif p.get_content_type() in ("text/plain", "text/html") and not p.is_attachment():
                s = (p.get_payload(decode=True) or b"").decode("utf-8", "replace")
                (plain if p.get_content_type() == "text/plain" else rich).append(s)
        when = imaplib.Internaldate2tuple(got[0])
        return Mail(mid, int(time.mktime(when)) if when else 0, [(k, str(v)) for k, v in m.items()], str(m["subject"] or ""), flat(rich, plain), lambda: pdfs)

    def close(self):
        try:
            self.c.logout()
        except (OSError, imaplib.IMAP4.error):
            pass


# ---- Google sign in ----
def http(url, data=None, bearer=None):
    req = urllib.request.Request(url, urllib.parse.urlencode(data).encode() if data else None)
    if bearer:
        req.add_header("Authorization", "Bearer " + bearer)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        if e.code == 429 or "rateLimitExceeded" in body:
            raise RateLimit("Google asked us to slow down. Try again in a minute.")
        if e.code == 401 or "invalid_grant" in body:
            raise SignedOut("Google signed CardDocket out. Connect Gmail again.")
        raise MailError(f"Google answered {e.code}. If this repeats, connect Gmail again.")
    except (socket.timeout, urllib.error.URLError, OSError):
        raise MailError("Could not reach Google. Check your internet connection.")


class Google:
    def __init__(self, client, refresh):
        self.next = 0.0
        self.token = http("https://oauth2.googleapis.com/token", dict(client_id=client["client_id"], client_secret=client.get("client_secret", ""),
                          refresh_token=refresh, grant_type="refresh_token"))["access_token"]

    def ask(self, url):
        """About 4 requests a second: a new Google project gets a small allowance per minute."""
        for _ in range(8):
            time.sleep(max(0, self.next - time.time()))
            self.next = time.time() + 0.25
            try:
                return http(url, bearer=self.token)
            except RateLimit:
                self.next = time.time() + 12
        raise RateLimit("Google kept asking us to slow down. CardDocket will try again.")

    def ids(self, query):
        out, page = [], None
        while True:
            r = self.ask(API + "?" + urllib.parse.urlencode(dict(q=query, maxResults=500, **({"pageToken": page} if page else {}))))
            out += [m["id"] for m in r.get("messages", [])]
            page = r.get("nextPageToken")
            if not page:
                return out

    def get(self, mid):
        m = self.ask(f"{API}/{mid}?format=full")
        rich, plain, files = [], [], []
        raw = lambda d: base64.urlsafe_b64decode(d + "=" * (-len(d) % 4))

        def walk(p):
            b = p.get("body", {})
            if (p.get("filename") or "").lower().endswith(".pdf"):
                files.append(b)
            elif b.get("data") and p.get("mimeType") in ("text/plain", "text/html"):
                (plain if p["mimeType"] == "text/plain" else rich).append(raw(b["data"]).decode("utf-8", "replace"))
            for q in p.get("parts", []):
                walk(q)
        walk(m["payload"])
        headers = [(h["name"], h["value"]) for h in m["payload"].get("headers", [])]
        pdfs = lambda: [raw(b.get("data") or self.ask(f"{API}/{mid}/attachments/{b['attachmentId']}")["data"]) for b in files]
        return Mail(mid, int(m["internalDate"]) // 1000, headers, next((v for k, v in headers if k.lower() == "subject"), ""), flat(rich, plain), pdfs)

    def close(self):
        pass


class SignIn:
    """One trip to Google's sign in page and back to /oauth on this computer."""
    def __init__(self, text, port):
        try:
            j = json.loads(text)
            self.client = {k: str((j.get("installed") or j["web"])[k]) for k in ("client_id", "client_secret")}
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ValueError("That is not the file Google gives you. It starts with {\"installed\":")
        self.back, self.state, self.verifier = f"http://127.0.0.1:{port}/oauth", secrets.token_urlsafe(24), secrets.token_urlsafe(64)
        proof = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        self.url = "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(dict(client_id=self.client["client_id"], redirect_uri=self.back, response_type="code",
                   scope=SCOPE, state=self.state, access_type="offline", prompt="consent", code_challenge=proof, code_challenge_method="S256"))

    def finish(self, q):
        if not secrets.compare_digest(q.get("state", "").encode(), self.state.encode()) or "code" not in q:
            raise MailError("Google sign in did not finish. Try again.")
        t = http("https://oauth2.googleapis.com/token", dict(self.client, code=q["code"], code_verifier=self.verifier, redirect_uri=self.back, grant_type="authorization_code"))
        if "refresh_token" not in t:
            raise MailError("Google sent no lasting permission. Try again.")
        return dict(kind="google", client=self.client, refresh=t["refresh_token"])


def connect(m=None):
    m = m or settings.read().get("mail")
    if not m:
        raise SignedOut("Gmail is not connected yet")
    kind = m["kind"]
    if kind == "imap":
        return Imap(m["user"], m["password"])
    if kind == "google":
        return Google(m["client"], m["refresh"])
    if kind == "icloud_relay":
        import icloud_relay
        return icloud_relay.from_settings(m)
    raise MailError(f"Unknown mail connection: {kind}")
