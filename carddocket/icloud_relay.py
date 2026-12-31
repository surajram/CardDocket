"""iCloud Mail via an MCP relay, read-only.

Installed icloud_mcp tool contract:
  - email_search(sender, since, folder, limit, include_body=False) -> list of summaries with message_id
  - email_get_message(message_id, folder, include_body=True, full_html=False) -> dict
  - email_get_attachment(message_id, attachment, folder, save_dir=None) -> [summary, File(...)]

Security: Authentication-Results from this relay are not trusted. Unverified From-based
ingestion is available only with an explicit opt-in; spoofed bank mail remains a risk.
"""
import base64, collections, datetime as dt, email.header, email.utils, hashlib, ipaddress, json, os, re, socket, time
import urllib.error, urllib.parse, urllib.request
import mail

MAX_LIMIT = 500
DEFAULT_FOLDERS = ("INBOX",)
AUTH_HEADERS = frozenset(("authentication-results", "arc-authentication-results", "dkim-signature"))

SearchRule = collections.namedtuple("SearchRule", "senders subjects has_attachment filename")
QueryPlan = collections.namedtuple("QueryPlan", "since rules")


def _extract_quoted_or_terms(text):
    """Pull quoted phrases and unquoted non-OR tokens from a Gmail subject:(...) value."""
    terms = []
    for m in re.finditer(r'"([^"]+)"|([^\s()]+)', text):
        t = (m.group(1) if m.group(1) is not None else m.group(2)).strip()
        if t and t.upper() != "OR":
            terms.append(t)
    return tuple(terms)


def _strip_clause_modifiers(text):
    """Extract has:attachment, filename:..., newer_than:Nd, after:YYYY-MM-DD and return remaining text."""
    has_attachment = False
    filename = None
    sinces = []

    def take_newer(m):
        sinces.append(("days", int(m.group(1))))
        return " "

    def take_after(m):
        raw = m.group(1).replace("/", "-")
        try:
            sinces.append(("date", dt.date.fromisoformat(raw)))
        except ValueError:
            pass
        return " "

    def take_filename(m):
        nonlocal filename
        raw = (m.group(1) or m.group(2) or "").strip().lstrip("*.")
        if raw:
            filename = raw.lower()
        return " "

    text = re.sub(r"\bnewer_than:(\d+)d\b", take_newer, text, flags=re.I)
    text = re.sub(r"\bafter:(\d{4}[/-]\d{2}[/-]\d{2})\b", take_after, text, flags=re.I)
    if re.search(r"\bhas:attachment\b", text, flags=re.I):
        has_attachment = True
        text = re.sub(r"\bhas:attachment\b", " ", text, flags=re.I)
    text = re.sub(r'\bfilename:(?:"([^"]+)"|([^\s()]+))', take_filename, text, flags=re.I)
    return text, sinces, has_attachment, filename


def _parse_rule(text, default_has_attachment=False, default_filename=None):
    """Parse one AND-group of Gmail search terms into a SearchRule."""
    text, _, has_att, fname = _strip_clause_modifiers(text)
    senders = []
    subjects = []

    for m in re.finditer(r"\bfrom:\{([^}]+)\}", text, flags=re.I):
        senders.extend(s.strip() for s in m.group(1).split() if s.strip())
    text = re.sub(r"\bfrom:\{[^}]+\}", " ", text, flags=re.I)

    for m in re.finditer(r'\bfrom:(?:"([^"]+)"|([^\s()]+))', text, flags=re.I):
        val = (m.group(1) if m.group(1) is not None else m.group(2)).strip()
        if val:
            senders.append(val)
    text = re.sub(r'\bfrom:(?:"[^"]+"|[^\s()]+)', " ", text, flags=re.I)

    for m in re.finditer(r"\bsubject:\(([^)]*)\)", text, flags=re.I):
        subjects.extend(_extract_quoted_or_terms(m.group(1)))
    text = re.sub(r"\bsubject:\([^)]*\)", " ", text, flags=re.I)

    for m in re.finditer(r'\bsubject:(?:"([^"]+)"|([^\s()]+))', text, flags=re.I):
        val = (m.group(1) if m.group(1) is not None else m.group(2)).strip()
        if val:
            subjects.append(val)

    return SearchRule(
        senders=tuple(dict.fromkeys(senders)),
        subjects=tuple(dict.fromkeys(subjects)),
        has_attachment=has_att or default_has_attachment,
        filename=fname or default_filename,
    )


def _split_top_level_groups(text):
    """Split '(a ...) (b ...)' inside a Gmail '{ ... }' OR-brace expression."""
    groups, depth, start = [], 0, None
    in_quote = False
    for idx, ch in enumerate(text):
        if ch == '"':
            in_quote = not in_quote
        elif not in_quote:
            if ch == "(":
                if depth == 0:
                    start = idx + 1
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
                if depth == 0 and start is not None:
                    groups.append(text[start:idx])
                    start = None
    return groups


def parse_gmail_query(query, today=None):
    """Adapt Gmail search syntax (alerts.SEARCH, sync.STATEMENTS) into a QueryPlan for email_search."""
    if not isinstance(query, str) or not query.strip():
        raise mail.MailError("iCloud relay search query is empty")
    today = today or dt.date.today()

    # Pull out global modifiers that sit outside { ... } brace expressions.
    outer = re.sub(r"\{[^{}]*\}", " ", query, flags=re.S)
    _, sinces, global_has_att, global_filename = _strip_clause_modifiers(outer)

    # Also catch any newer_than:/after: placed anywhere in the query.
    _, all_sinces, _, _ = _strip_clause_modifiers(query)
    if not sinces:
        sinces = all_sinces
    since_dates = []
    for kind, val in sinces:
        since_dates.append(today - dt.timedelta(days=val) if kind == "days" else val)
    since = max(since_dates).isoformat() if since_dates else None

    m = re.search(r"\{(.*)\}", query, flags=re.S)
    if m and m.group(1).strip().startswith("("):
        groups = _split_top_level_groups(m.group(1))
        rules = [_parse_rule(g, global_has_att, global_filename) for g in groups if g.strip()]
    else:
        rules = [_parse_rule(query, global_has_att, global_filename)]

    rules = [r for r in rules if r.senders]
    if not rules:
        raise mail.MailError("iCloud relay search requires at least one sender filter")
    return QueryPlan(since=since, rules=rules)


def _decode_subject(text):
    if "=?" not in text:
        return text
    try:
        return str(email.header.make_header(email.header.decode_header(text)))
    except (ValueError, LookupError, TypeError):
        return text


def _is_truncated_subject(text):
    stripped = text.strip()
    return stripped.endswith("...") or stripped.endswith("\u2026")


def matches_rule(rule, subject=None, attachments=None, has_attachment=None, from_summary=False):
    """Client-side filter for Gmail clauses that email_search cannot execute.
    Missing, empty, or truncated summary fields return True so filtering is deferred
    to email_get_message. Summary attachment fields are never trusted to skip mail.
    """
    if rule.subjects and subject is not None:
        if not isinstance(subject, str):
            return True
        if from_summary and (not subject.strip() or _is_truncated_subject(subject)):
            pass
        else:
            low = _decode_subject(subject).lower()
            if not any(term.lower() in low for term in rule.subjects):
                return False
    if from_summary:
        return True
    if rule.has_attachment:
        if attachments is not None:
            if not attachments:
                return False
        elif has_attachment is not None and not has_attachment:
            return False
    if rule.filename and attachments is not None:
        want = rule.filename.lower()
        if not any(_attachment_is_match(a, want) for a in attachments):
            return False
    return True


def _attachment_name(att):
    if isinstance(att, str):
        return att
    if isinstance(att, dict):
        return str(att.get("filename") or att.get("name") or "")
    return ""


def _attachment_is_pdf(att):
    name = _attachment_name(att).lower()
    if name.endswith(".pdf"):
        return True
    if isinstance(att, dict):
        mime = str(att.get("mime_type") or att.get("content_type") or att.get("mimeType") or "").lower()
        if mime.split(";", 1)[0].strip() == "application/pdf":
            return True
    return False


def _attachment_is_match(att, want):
    name = _attachment_name(att).lower()
    if want == "pdf":
        return _attachment_is_pdf(att)
    return want in name


def make_id(folder, message_id):
    """Deterministic, filesystem-safe ID that cannot collide with Gmail hex IDs or across folders."""
    id_str = str(message_id).strip()
    if not id_str:
        raise mail.MailError("iCloud relay returned a message without an id")
    tag = hashlib.sha256(str(folder).encode("utf-8")).hexdigest()[:8]
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "_", id_str)
    if safe_id != id_str or len(safe_id) > 64:
        digest = hashlib.sha256(id_str.encode("utf-8")).hexdigest()[:8]
        safe_id = f"{safe_id[:48]}-{digest}"
    return f"icloud-{tag}-{safe_id}"


def parse_ts(value):
    """Convert epoch seconds/ms, ISO-8601, or RFC 2822 date strings to Unix seconds."""
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)):
        v = int(value)
        return v // 1000 if v > 10**12 else v
    s = str(value).strip()
    if re.fullmatch(r"\d+", s):
        v = int(s)
        return v // 1000 if v > 10**12 else v
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return int(d.timestamp())
    except ValueError:
        pass
    try:
        d = email.utils.parsedate_to_datetime(s)
        return int(d.timestamp()) if d else 0
    except (TypeError, ValueError, IndexError):
        return 0


def _decode_base64(text):
    cleaned = re.sub(r"\s+", "", text)
    if cleaned.startswith("data:") and "," in cleaned:
        _, cleaned = cleaned.split(",", 1)
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except (ValueError, base64.binascii.Error):
        raise mail.MailError("iCloud relay returned an invalid base64 inline attachment")


def _decode_text_block(text):
    """Parse a JSON MCP text block when possible, otherwise keep the plain text string."""
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return ""
    try:
        return json.loads(stripped)
    except ValueError:
        return text


def _is_file_like_dict(item):
    if not isinstance(item, dict):
        return False
    if item.get("type") in ("resource", "file", "blob"):
        return True
    return any(item.get(k) is not None for k in ("file", "resource", "blob", "data", "bytes"))


def _decode_inline_from_list(items):
    for item in items:
        if isinstance(item, (bytes, bytearray)):
            return bytes(item)
        if _is_file_like_dict(item):
            return decode_inline_file(item)
    raise mail.MailError("iCloud relay did not return inline attachment data")


def decode_inline_file(payload):
    """Decode an inline File (or [summary, File(...)]) returned by email_get_attachment."""
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str):
        return _decode_base64(payload)
    if isinstance(payload, list):
        return _decode_inline_from_list(payload)
    if isinstance(payload, dict):
        if "file" in payload and payload["file"] is not None:
            return decode_inline_file(payload["file"])
        if "resource" in payload and isinstance(payload["resource"], dict):
            return decode_inline_file(payload["resource"])
        if "content" in payload and isinstance(payload["content"], list):
            return _decode_inline_from_list(payload["content"])
        encoding = str(payload.get("encoding") or "").lower()
        for key in ("blob", "data", "bytes", "content"):
            val = payload.get(key)
            if val is None:
                continue
            if isinstance(val, (bytes, bytearray)):
                return bytes(val)
            if isinstance(val, str):
                if encoding in ("latin-1", "latin1"):
                    return val.encode("latin-1")
                if encoding in ("utf-8", "utf8"):
                    return val.encode("utf-8")
                return _decode_base64(val)
    raise mail.MailError("iCloud relay did not return inline attachment data")


def _extract_search_rows(res):
    """Normalize email_search tool return value to (rows, truncated)."""
    if isinstance(res, str):
        parsed = _decode_text_block(res)
        if isinstance(parsed, str):
            raise mail.MailError("iCloud relay returned an unexpected search response")
        res = parsed
    if isinstance(res, list):
        rows = []
        for item in res:
            if isinstance(item, str):
                parsed = _decode_text_block(item)
                if not isinstance(parsed, dict):
                    raise mail.MailError("iCloud relay returned an unexpected search response")
                rows.append(parsed)
            else:
                rows.append(item)
        return rows, False
    if isinstance(res, dict):
        truncated = bool(res.get("truncated") or res.get("has_more") or res.get("next_cursor") or res.get("nextCursor"))
        for key in ("messages", "results", "result", "emails", "items"):
            if isinstance(res.get(key), list):
                return res[key], truncated
    raise mail.MailError("iCloud relay returned an unexpected search response")


def _str_field(msg, *keys):
    for key in keys:
        val = msg.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


def _attachment_selector(att, idx, name_counts):
    """Choose the email_get_attachment `attachment` argument (index string or filename)."""
    if isinstance(att, dict):
        if att.get("index") is not None and str(att["index"]).strip() != "":
            return str(att["index"]).strip()
        name = _attachment_name(att).strip()
        if name and name_counts.get(name.lower(), 0) == 1:
            return name
        return str(idx)
    if isinstance(att, str) and att.strip():
        return att.strip()
    return str(idx)


def _extract_non_auth_headers(msg):
    """Keep only non-authentication display headers.
    Authentication-Results / ARC-Authentication-Results / DKIM-Signature from the relay
    are intentionally dropped so the adapter fails closed when DKIM cannot be proved.
    """
    out = []
    raw = msg.get("headers")
    items = []
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, list):
        for h in raw:
            if isinstance(h, dict) and "name" in h and "value" in h:
                items.append((h["name"], h["value"]))
            elif isinstance(h, (list, tuple)) and len(h) == 2:
                items.append((h[0], h[1]))
    for k, v in items:
        key = str(k)
        if key.lower() in AUTH_HEADERS:
            continue
        out.append((key, str(v)))
    present = {k.lower() for k, _ in out}
    for field, header_name in (("from", "From"), ("sender", "From"), ("subject", "Subject"), ("date", "Date")):
        if header_name.lower() not in present and msg.get(field):
            out.append((header_name, str(msg[field])))
            present.add(header_name.lower())
    return out


class McpHttpClient:
    """Minimal stdlib JSON-RPC 2.0 HTTP client for MCP tools/call.
    Never called unless explicitly constructed with a relay URL.
    """
    def __init__(self, url, timeout=20, token=None, allow_private_http=False):
        parsed = urllib.parse.urlparse(str(url or ""))
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise mail.MailError("iCloud relay URL must be an http:// or https:// address")
        local = parsed.hostname in ("127.0.0.1", "localhost", "::1")
        if allow_private_http is True and not local:
            try:   # a container bridge on this same computer; names are refused
                local = ipaddress.ip_address(parsed.hostname).is_private
            except ValueError:
                pass
        if parsed.scheme == "http" and not local:
            raise mail.MailError("Use HTTPS for a relay outside this computer")
        self.url = url
        self.timeout = timeout
        self.token = token
        self._next_id = 0

    def __call__(self, tool, arguments):
        self._next_id += 1
        body = json.dumps({
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json, text/event-stream")
        if self.token:
            req.add_header("Authorization", "Bearer " + str(self.token))
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                content_type = getattr(r, "headers", {}).get("Content-Type", "")
                if "text/event-stream" in content_type:
                    events = r.read().decode("utf-8").splitlines()
                    payloads = [line[5:].strip() for line in events if line.startswith("data:")]
                    envelope = next((item for item in (json.loads(p) for p in payloads)
                                     if isinstance(item, dict) and item.get("id") == self._next_id), None)
                    if envelope is None:
                        raise ValueError("MCP response did not match request")
                else:
                    envelope = json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise mail.RateLimit("iCloud relay asked us to slow down. Try again in a minute.")
            if e.code in (401, 403):
                raise mail.SignedOut("iCloud relay rejected authorization.")
            raise mail.MailError(f"iCloud relay answered {e.code}.")
        except (socket.timeout, urllib.error.URLError, OSError, ValueError):
            raise mail.MailError("Could not reach the iCloud relay.")
        if not isinstance(envelope, dict):
            raise mail.MailError("iCloud relay returned an invalid response")
        if envelope.get("error"):
            raise mail.MailError("iCloud relay reported a tool error")
        result = envelope.get("result")
        if not isinstance(result, dict):
            return result
        if result.get("isError"):
            raise mail.MailError("iCloud relay tool failed")
        if "structuredContent" in result and result["structuredContent"] is not None:
            return result["structuredContent"]
        content = result.get("content")
        if isinstance(content, list):
            if not content:
                return []
            if len(content) == 1 and isinstance(content[0], dict):
                block = content[0]
                if block.get("type") == "text" and isinstance(block.get("text"), str):
                    return _decode_text_block(block["text"])
                return block
            return [
                _decode_text_block(b["text"])
                if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
                else b
                for b in content
            ]
        return result


RETRY_WAITS = (2, 8, 30)


def _retrying(call):
    """Every tool used here only reads, so a dropped Apple connection is safe to ask again."""
    def run(name, args):
        for wait in RETRY_WAITS:
            try:
                return call(name, args)
            except (mail.SignedOut, mail.RateLimit):
                raise
            except mail.MailError:
                time.sleep(wait)
        return call(name, args)
    return run


class IcloudRelay:
    """Read-only CardDocket mailbox adapter backed by the iCloud MCP relay tools."""
    dkim_capable = False

    def __init__(self, call, folders=DEFAULT_FOLDERS, limit=MAX_LIMIT, today=None, allow_unverified=False):
        call = _retrying(call)
        if not callable(call):
            raise mail.MailError("iCloud relay client is not configured")
        if isinstance(folders, str):
            folders = (folders,)
        self.folders = tuple(str(f).strip() for f in folders if str(f).strip()) or DEFAULT_FOLDERS
        self.limit = max(1, min(int(limit), MAX_LIMIT))
        self.call = call
        self.today = today
        self.allow_unverified = allow_unverified is True
        self.truncated = False
        self._refs = {}

    def _search_args(self, sender, since, folder):
        args = {"sender": sender, "folder": folder, "limit": self.limit, "include_body": False}
        if since:
            args["since"] = since
        return args

    def ids(self, query):
        """Adapt a Gmail search query into email_search calls. Returns IDs newest first."""
        plan = parse_gmail_query(query, today=self.today)
        # Group rules by (folder, sender) so each sender is queried at most once per folder.
        by_sender = collections.OrderedDict()
        for folder in self.folders:
            for rule in plan.rules:
                for sender in rule.senders:
                    by_sender.setdefault((folder, sender), []).append(rule)

        found = {}
        self.truncated = False
        for (folder, sender), rules in by_sender.items():
            res = self.call("email_search", self._search_args(sender, plan.since, folder))
            rows, truncated = _extract_search_rows(res)
            if truncated or len(rows) >= self.limit:
                self.truncated = True
                raise mail.MailError(
                    f"iCloud relay hit the {self.limit}-message search limit. Narrow the date range so no bank mail is skipped."
                )
            for row in rows:
                if not isinstance(row, dict):
                    raise mail.MailError("iCloud relay returned an unexpected search summary")
                raw_id = row.get("id")
                if raw_id is None or str(raw_id).strip() == "":
                    raise mail.MailError("iCloud relay returned a search summary without id")
                msg_id = str(raw_id).strip()
                row_folder = str(row.get("folder") or folder)
                subj = row.get("subject")
                if not any(matches_rule(r, subject=subj, from_summary=True) for r in rules):
                    continue
                mid = make_id(row_folder, msg_id)
                self._refs[mid] = (row_folder, msg_id)
                ts = parse_ts(row.get("date") or row.get("timestamp") or row.get("internal_date") or row.get("ts"))
                id_num = int(msg_id) if msg_id.isdigit() else -1
                if mid not in found or (ts, id_num) > found[mid]:
                    found[mid] = (ts, id_num)

        return [mid for mid, _ in sorted(found.items(), key=lambda kv: (kv[1][0], kv[1][1], kv[0]), reverse=True)]

    def _fetch_pdf(self, message_id, folder, selector, att):
        if isinstance(att, dict):
            for key in ("data", "blob", "bytes", "file", "resource"):
                if att.get(key) is not None:
                    return decode_inline_file(att[key])
        args = {
            "message_id": message_id,
            "attachment": selector,
            "folder": folder,
            "save_dir": None,
        }
        return decode_inline_file(self.call("email_get_attachment", args))

    def get(self, mid):
        """Fetch one message via email_get_message. Fails closed: emits no trusted Authentication-Results."""
        if mid not in self._refs:
            raise mail.MailError("iCloud relay was asked for an unknown message ID")
        folder, message_id = self._refs[mid]
        msg = self.call("email_get_message", {
            "message_id": message_id,
            "folder": folder,
            "include_body": True,
            "full_html": False,
        })
        if not isinstance(msg, dict):
            raise mail.MailError("iCloud relay did not return a message object")
        msg_folder = str(msg.get("folder") or folder)
        raw_id = msg.get("id")
        msg_id = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else message_id
        body_text = _str_field(msg, "body_text", "text")
        body_html = _str_field(msg, "body_html", "html")
        if not body_text and not body_html:
            body = _str_field(msg, "body")
            if re.search(r"(?i)<(?:html|body|div|p|table)\b", body):
                body_html = body
            else:
                body_text = body
        text = mail.flat([body_html], [body_text]) if body_html else mail.flat([], [body_text])
        headers = _extract_non_auth_headers(msg)
        subject = str(msg.get("subject") or next((v for k, v in headers if k.lower() == "subject"), ""))
        ts = parse_ts(msg.get("date") or msg.get("timestamp") or msg.get("internal_date") or msg.get("ts"))
        atts = msg.get("attachments") if isinstance(msg.get("attachments"), list) else []
        name_counts = collections.Counter(_attachment_name(a).strip().lower() for a in atts if _attachment_name(a).strip())
        pdf_items = [(idx, a, _attachment_selector(a, idx, name_counts)) for idx, a in enumerate(atts) if _attachment_is_pdf(a)]
        pdfs = lambda: [self._fetch_pdf(msg_id, msg_folder, sel, a) for _, a, sel in pdf_items]
        return mail.Mail(mid, ts, headers, subject, text, pdfs)

    def close(self):
        pass

    def sender(self, headers):
        """Unverified From-based attribution, available only by explicit opt-in."""
        if not self.allow_unverified:
            return None
        values = [str(v) for k, v in headers if k.lower() == "from"]
        if len(values) != 1 or "," in values[0] or "\n" in values[0]:
            return None
        address = email.utils.parseaddr(values[0])[1].lower()
        if address.count("@") != 1:
            return None
        domain = address.rsplit("@", 1)[1]
        from issuers import ISSUERS
        for name, info in ISSUERS.items():
            if any(domain == d for d in info["domains"]):
                return name
        return "cred" if domain == "cred.club" else None


def from_settings(cfg):
    """Construct an IcloudRelay from a settings.json 'mail' entry."""
    url = cfg.get("url")
    if not url:
        raise mail.MailError("iCloud relay URL is not configured")
    # A bearer token must never be copied into CardDocket's settings file.
    client = McpHttpClient(url, timeout=cfg.get("timeout", 20), token=os.environ.get("CARDDOCKET_RELAY_TOKEN"),
                           allow_private_http=cfg.get("allow_private_http", False))
    return IcloudRelay(client, folders=cfg.get("folders", DEFAULT_FOLDERS), limit=cfg.get("limit", MAX_LIMIT),
                       allow_unverified=cfg.get("allow_unverified", False))
