"""Mocked tests for the iCloud MCP relay adapter (no network, no real mail)."""
import base64, datetime as dt, io, json, os, sys, tempfile, unittest, urllib.error
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "carddocket"))
import alerts, icloud_relay, mail, settings, sync
from store import Store

TODAY = dt.date(2026, 12, 31)
PDF_BYTES = b"%PDF-1.4 fake statement bytes"
PDF_B64 = base64.b64encode(PDF_BYTES).decode()


class FakeRelay:
    def __init__(self, search_map=None, messages=None, attachments=None, default_search=None):
        self.search_map = search_map or {}
        self.messages = messages or {}
        self.attachments = attachments or {}
        self.default_search = default_search if default_search is not None else []
        self.calls = []

    def __call__(self, tool, args):
        self.calls.append((tool, dict(args)))
        if tool == "email_search":
            key = (args["folder"], args["sender"])
            return self.search_map.get(key, self.default_search)
        if tool == "email_get_message":
            return self.messages[(args["folder"], args["message_id"])]
        if tool == "email_get_attachment":
            key = (args["folder"], args["message_id"], args["attachment"])
            return self.attachments[key]
        raise AssertionError(f"Unexpected tool call: {tool}")


class QueryAdaptation(unittest.TestCase):
    def test_adapts_alerts_search(self):
        plan = icloud_relay.parse_gmail_query(f"{alerts.SEARCH} newer_than:60d", today=TODAY)
        self.assertEqual(plan.since, (TODAY - dt.timedelta(days=60)).isoformat())
        self.assertEqual(len(plan.rules), 5)
        by_sender = {r.senders[0]: r.subjects for r in plan.rules}
        self.assertEqual(by_sender["cred.club"], ("bill payment was successful",))
        self.assertEqual(by_sender["alerts@hdfcbank.bank.in"], ("payment was made using your credit card", "UPI txn"))
        self.assertEqual(by_sender["credit_cards@icici.bank.in"], ("transaction alert", "payment"))
        self.assertEqual(by_sender["noreply@idfcfirstbank.com"], ("debit alert",))
        self.assertEqual(by_sender["idfcfirstbank.com"], ("payment received",))
        self.assertTrue(all(not r.has_attachment and r.filename is None for r in plan.rules))

    def test_adapts_statements_search(self):
        plan = icloud_relay.parse_gmail_query(f"{sync.STATEMENTS} newer_than:400d", today=TODAY)
        self.assertEqual(plan.since, (TODAY - dt.timedelta(days=400)).isoformat())
        self.assertEqual(len(plan.rules), 1)
        rule = plan.rules[0]
        for old, new in (
            ("cc.statements@axisbank.com", "cc.statements@axis.bank.in"),
            ("credit_cards@icicibank.com", "credit_cards@icici.bank.in"),
            ("emailstatements.cards@hdfcbank.net", "emailstatements.cards@hdfcbank.bank.in"),
            ("statement@idfcfirstbank.com", "statement@idfcfirst.bank.in"),
        ):
            self.assertIn(old, rule.senders)
            self.assertIn(new, rule.senders)
        self.assertTrue(rule.has_attachment)
        self.assertEqual(rule.filename, "pdf")

    def test_after_date_parens_and_invalid_queries(self):
        plan = icloud_relay.parse_gmail_query("from:cred.club after:2026/12/01 newer_than:60d", today=TODAY)
        self.assertEqual(plan.since, "2026-12-01")
        plan2 = icloud_relay.parse_gmail_query("{(from:a.example has:attachment filename:pdf) (from:b.example subject:alert)} newer_than:10d", today=TODAY)
        self.assertEqual(plan2.rules[0].filename, "pdf")
        self.assertEqual(plan2.rules[1].subjects, ("alert",))
        for bad in ("", "   ", "subject:payment newer_than:10d"):
            with self.assertRaises(mail.MailError):
                icloud_relay.parse_gmail_query(bad, today=TODAY)

    def test_limit_clamped_search_contract_and_deduped_across_folders(self):
        relay = FakeRelay(
            search_map={
                ("INBOX", "cred.club"): [
                    {"id": "10", "date": "2026-12-20T10:00:00Z", "subject": "Bill payment was successful"},
                    {"id": "11", "date": "2026-12-21T10:00:00Z", "subject": "Newsletter"},
                ],
                ("Archive/2026", "cred.club"): [
                    {"id": "10", "date": "2026-12-22T10:00:00Z", "subject": "Bill payment was successful"},
                ],
            }
        )
        box = icloud_relay.IcloudRelay(relay, folders=("INBOX", "Archive/2026"), limit=999, today=TODAY)
        self.assertEqual(box.limit, 500)
        ids = box.ids(f"{alerts.SEARCH} newer_than:30d")
        self.assertEqual(len(ids), 2)
        self.assertNotEqual(ids[0], ids[1])
        self.assertTrue(all("/" not in i and ":" not in i for i in ids))
        self.assertEqual(ids[0], icloud_relay.make_id("Archive/2026", "10"))
        self.assertEqual(ids[1], icloud_relay.make_id("INBOX", "10"))
        search_calls = [args for tool, args in relay.calls if tool == "email_search"]
        self.assertTrue(all(args["limit"] <= 500 for args in search_calls))
        self.assertTrue(all(args["since"] == "2026-12-01" for args in search_calls))
        self.assertTrue(all(args["include_body"] is False for args in search_calls))

    def test_make_id_avoids_sanitization_collisions(self):
        id1 = icloud_relay.make_id("INBOX", "a.b@example")
        id2 = icloud_relay.make_id("INBOX", "a/b@example")
        self.assertNotEqual(id1, id2)
        long_id = icloud_relay.make_id("INBOX", "m" * 120)
        self.assertLess(len(long_id), 80)

    def test_summary_fields_do_not_unsafely_skip(self):
        relay = FakeRelay(
            search_map={
                ("INBOX", "cred.club"): [
                    {"id": "42", "folder": "INBOX"},
                    {"id": "43", "folder": "INBOX", "subject": ""},
                    {"id": "44", "folder": "INBOX", "subject": "Bill pay..."},
                    {"id": "45", "folder": "INBOX", "subject": "=?UTF-8?Q?Bill_payment_was_successful?="},
                    {"id": "46", "folder": "INBOX", "subject": "Completely unrelated"},
                ],
                ("INBOX", "emailstatements.cards@hdfcbank.bank.in"): [
                    {"id": "50", "folder": "INBOX", "has_attachments": False, "attachments": []},
                    {"id": "51", "folder": "INBOX", "attachments": [{"filename": "banner.png", "mime_type": "image/png"}]},
                ],
            }
        )
        box = icloud_relay.IcloudRelay(relay, today=TODAY)
        got = box.ids('from:cred.club subject:"bill payment" newer_than:10d')
        self.assertEqual(
            set(got),
            {icloud_relay.make_id("INBOX", x) for x in ("42", "43", "44", "45")},
        )
        stmt_ids = box.ids("from:emailstatements.cards@hdfcbank.bank.in has:attachment filename:pdf newer_than:30d")
        self.assertEqual(set(stmt_ids), {icloud_relay.make_id("INBOX", "50"), icloud_relay.make_id("INBOX", "51")})

    def test_full_message_rule_matching_still_filters(self):
        rule = icloud_relay.parse_gmail_query("from:cred.club has:attachment filename:pdf", today=TODAY).rules[0]
        self.assertFalse(icloud_relay.matches_rule(rule, attachments=[], has_attachment=False, from_summary=False))
        self.assertFalse(icloud_relay.matches_rule(rule, attachments=[{"filename": "logo.png"}], from_summary=False))
        self.assertTrue(icloud_relay.matches_rule(rule, attachments=[{"filename": "stmt.pdf"}], from_summary=False))
        self.assertTrue(icloud_relay.matches_rule(rule, attachments=[], has_attachment=False, from_summary=True))

    def test_missing_message_id_and_legacy_uid_fail_closed(self):
        for bad_row in ({"uid": "42", "folder": "INBOX"}, {"folder": "INBOX"}, "not-a-dict"):
            box = icloud_relay.IcloudRelay(FakeRelay(default_search=[bad_row]), today=TODAY)
            with self.assertRaises(mail.MailError):
                box.ids("from:cred.club newer_than:10d")

    def test_truncation_fails_closed(self):
        rows = [{"id": str(n), "folder": "INBOX"} for n in range(500)]
        box = icloud_relay.IcloudRelay(FakeRelay(default_search=rows), limit=500, today=TODAY)
        with self.assertRaisesRegex(mail.MailError, "500-message search limit"):
            box.ids("from:cred.club newer_than:10d")
        self.assertTrue(box.truncated)

        box2 = icloud_relay.IcloudRelay(FakeRelay(default_search={"messages": [{"id": "1"}], "truncated": True}), today=TODAY)
        with self.assertRaises(mail.MailError):
            box2.ids("from:cred.club newer_than:10d")
        self.assertTrue(box2.truncated)


class Attachments(unittest.TestCase):
    def test_decode_inline_file_variants(self):
        cases = [
            PDF_BYTES,
            PDF_B64,
            f"data:application/pdf;base64,{PDF_B64}",
            {"file": {"data": PDF_B64, "encoding": "base64"}},
            {"resource": {"blob": PDF_B64}},
            {"content": [{"type": "resource", "resource": {"blob": PDF_B64}}]},
            ["Attachment Stmt.pdf (application/pdf)", {"type": "resource", "resource": {"mimeType": "application/pdf", "blob": PDF_B64}}],
            [{"type": "text", "text": "Attachment Stmt.pdf"}, {"type": "resource", "resource": {"mimeType": "application/pdf", "blob": PDF_B64}}],
            {"bytes": PDF_BYTES},
        ]
        for payload in cases:
            self.assertEqual(icloud_relay.decode_inline_file(payload), PDF_BYTES)
        for bad in (
            None,
            {},
            [],
            {"data": "!!!not-base64!!!"},
            {"content": [{"type": "text", "text": "hi"}]},
            ["summary only", {"type": "resource", "resource": {"text": "not binary pdf"}}],
            {"path": "/etc/passwd"},
        ):
            with self.assertRaises(mail.MailError):
                icloud_relay.decode_inline_file(bad)

    def test_get_message_and_attachment_contract(self):
        relay = FakeRelay(
            search_map={("INBOX", "emailstatements.cards@hdfcbank.bank.in"): [{"id": "7", "folder": "INBOX"}]},
            messages={
                ("INBOX", "7"): {
                    "id": "7",
                    "folder": "INBOX",
                    "subject": "Your HDFC Bank Credit Card Statement",
                    "date": "2026-12-26T08:00:00Z",
                    "body_text": "Statement attached.",
                    "attachments": [
                        {"filename": "logo.png", "mime_type": "image/png"},
                        {"filename": "Stmt1.pdf", "mime_type": "application/pdf", "index": 1},
                        {"filename": "Stmt2.pdf", "mime_type": "application/pdf"},
                        {"filename": "dup.pdf", "mime_type": "application/pdf"},
                        {"filename": "dup.pdf", "mime_type": "application/pdf"},
                        {"filename": "Inline.pdf", "mime_type": "application/pdf", "data": PDF_B64},
                    ],
                }
            },
            attachments={
                ("INBOX", "7", "1"): ["Stmt1.pdf summary", {"type": "resource", "resource": {"mimeType": "application/pdf", "blob": PDF_B64}}],
                ("INBOX", "7", "Stmt2.pdf"): [{"filename": "Stmt2.pdf"}, {"type": "resource", "resource": {"mimeType": "application/pdf", "blob": PDF_B64}}],
                ("INBOX", "7", "3"): ["dup 3", {"type": "resource", "resource": {"mimeType": "application/pdf", "blob": PDF_B64}}],
                ("INBOX", "7", "4"): ["dup 4", {"type": "resource", "resource": {"mimeType": "application/pdf", "blob": PDF_B64}}],
            },
        )
        box = icloud_relay.IcloudRelay(relay, today=TODAY)
        mid = box.ids("from:emailstatements.cards@hdfcbank.bank.in has:attachment filename:pdf newer_than:30d")[0]
        msg = box.get(mid)
        get_calls = [args for tool, args in relay.calls if tool == "email_get_message"]
        self.assertEqual(get_calls, [{"message_id": "7", "folder": "INBOX", "include_body": True, "full_html": False}])
        self.assertEqual(msg.pdfs(), [PDF_BYTES] * 5)
        att_calls = [args for tool, args in relay.calls if tool == "email_get_attachment"]
        self.assertEqual(att_calls, [
            {"message_id": "7", "attachment": "1", "folder": "INBOX", "save_dir": None},
            {"message_id": "7", "attachment": "Stmt2.pdf", "folder": "INBOX", "save_dir": None},
            {"message_id": "7", "attachment": "3", "folder": "INBOX", "save_dir": None},
            {"message_id": "7", "attachment": "4", "folder": "INBOX", "save_dir": None},
        ])


class DkimFailClosed(unittest.TestCase):
    def test_rejects_unauthenticated_and_spoofed_evidence(self):
        msgs = {
            ("INBOX", "1"): {"id": "1", "folder": "INBOX", "body_text": "Rs. 500.00 debited from HDFC Bank Credit Card ending 1111 towards SHOP on 29 Dec, 2026 at 10:00:00 .", "attachments": []},
            ("INBOX", "2"): {"id": "2", "folder": "INBOX", "from": "alerts@hdfcbank.bank.in", "body_text": "Authentication-Results: mx.google.com; dkim=pass header.i=@hdfcbank.bank.in", "attachments": []},
            ("INBOX", "3"): {"id": "3", "folder": "INBOX", "headers": [("From", "alerts@hdfcbank.bank.in"), ("Authentication-Results", "evil.example; dkim=pass header.i=@hdfcbank.bank.in")], "body_text": "hi", "attachments": []},
            ("INBOX", "4"): {"id": "4", "folder": "INBOX", "headers": [("From", "alerts@hdfcbank.bank.in"), ("Authentication-Results", "p12-mailgateway.icloud.com; dkim=pass header.d=hdfcbank.bank.in")], "body_text": "hi", "attachments": []},
            ("INBOX", "5"): {"id": "5", "folder": "INBOX", "headers": [("From", "alerts@hdfcbank.bank.in"), ("Authentication-Results", "mx.google.com; dkim=pass header.i=@hdfcbank.bank.in"), ("ARC-Authentication-Results", "i=1; mx.google.com; dkim=pass"), ("DKIM-Signature", "v=1; d=hdfcbank.bank.in")], "body_text": "hi", "attachments": []},
            ("INBOX", "6"): {"id": "6", "folder": "INBOX", "body": "<p>HTML fallback body</p>", "attachments": []},
        }
        relay = FakeRelay(
            search_map={("INBOX", "alerts@hdfcbank.bank.in"): [{"id": message_id, "folder": folder} for folder, message_id in msgs]},
            messages=msgs,
        )
        box = icloud_relay.IcloudRelay(relay, today=TODAY)
        self.assertFalse(box.dkim_capable)
        for mid in box.ids("from:alerts@hdfcbank.bank.in newer_than:30d"):
            m = box.get(mid)
            self.assertIsNone(mail.sender(m.headers), mid)
            header_names = {k.lower() for k, _ in m.headers}
            self.assertFalse(header_names & icloud_relay.AUTH_HEADERS)
            if mid.endswith("-6"):
                self.assertEqual(m.text, "HTML fallback body")

    def test_gmail_sender_tight_authserv_boundary(self):
        self.assertEqual(mail.sender([("Authentication-Results", "mx.google.com; dkim=pass header.i=@icici.bank.in")]), "icici")
        self.assertIsNone(mail.sender([("Authentication-Results", "mx.google.com.evil.com; dkim=pass header.i=@icici.bank.in")]))

    def test_sync_raises_and_persists_nothing_for_icloud_relay(self):
        relay = FakeRelay(
            search_map={
                ("INBOX", "alerts@hdfcbank.bank.in"): [{"id": "1", "folder": "INBOX"}],
                ("INBOX", "emailstatements.cards@hdfcbank.bank.in"): [{"id": "2", "folder": "INBOX"}],
            },
            messages={
                ("INBOX", "1"): {
                    "id": "1",
                    "folder": "INBOX",
                    "from": "alerts@hdfcbank.bank.in",
                    "subject": "A payment was made using your Credit Card",
                    "body_text": "Rs. 999.00 has been debited from your HDFC Bank Credit Card ending 1111 towards SECRET SHOP on 29 Dec, 2026 at 10:11:12 .",
                    "attachments": [],
                },
                ("INBOX", "2"): {
                    "id": "2",
                    "folder": "INBOX",
                    "from": "emailstatements.cards@hdfcbank.bank.in",
                    "subject": "Your HDFC Bank - Millennia HDFC Bank Credit Card Statement - December-2026",
                    "body_text": "Statement attached",
                    "attachments": [{"filename": "Statement.pdf", "mime_type": "application/pdf"}],
                },
            },
        )
        with tempfile.TemporaryDirectory() as d, mock.patch("settings.DATA", d):
            settings.change(mail=dict(kind="icloud_relay", url="http://127.0.0.1:9999/mcp"))
            db = os.path.join(d, "carddocket.db")
            said = []
            box = icloud_relay.IcloudRelay(relay, today=TODAY)
            with mock.patch.object(box, "close") as close_mock, mock.patch("mail.connect", return_value=box):
                with self.assertRaisesRegex(mail.MailError, "DKIM"):
                    sync.run(db, say=said.append)
                close_mock.assert_called_once()
            self.assertEqual(said[0], "Connecting to iCloud relay")
            st = Store(db)
            try:
                self.assertEqual(st.all("select * from transactions"), [])
                self.assertEqual(st.all("select * from statements"), [])
                self.assertEqual(st.all("select * from cards"), [])
                self.assertEqual(st.all("select * from mails"), [])
                with self.assertRaisesRegex(mail.MailError, "DKIM"):
                    sync.fetch(box, st, 30, lambda t: None)
                self.assertEqual(st.all("select * from mails"), [])
            finally:
                st.db.close()
            self.assertEqual(settings.load("statements.json"), {})
            self.assertEqual(settings.load("sync.json"), {})
            self.assertEqual(relay.calls, [])
            saved_bytes = b"".join(open(os.path.join(p, f), "rb").read() for p, _, fs in os.walk(d) for f in fs)
            self.assertNotIn(b"SECRET SHOP", saved_bytes)
            self.assertFalse(any(f.endswith(".pdf") for _, _, fs in os.walk(d) for f in fs))


class OptInUnverified(unittest.TestCase):
    def relay(self):
        msg = lambda i, sender: {"id": i, "folder": "INBOX", "from": sender, "subject": "A payment was made using your Credit Card",
                                 "date": "Tue, 29 Dec 2026 10:11:12 +0530", "attachments": [],
                                 "body_text": "Rs. 999.00 has been debited from your HDFC Bank Credit Card ending 1111 towards MADE UP SHOP on 29 Dec, 2026 at 10:11:12 ."}
        return FakeRelay(search_map={("INBOX", "alerts@hdfcbank.bank.in"): [{"id": "1"}, {"id": "2"}]},
                         messages={("INBOX", "1"): msg("1", "HDFC Bank <alerts@hdfcbank.bank.in>"),
                                   ("INBOX", "2"): msg("2", "alerts@hdfcbank.bank.in.evil.example")})

    def test_sync_reads_exact_bank_domains_only(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("settings.DATA", d):
            st = Store(os.path.join(d, "carddocket.db"))
            try:
                box = icloud_relay.IcloudRelay(self.relay(), today=TODAY, allow_unverified=True)
                self.assertEqual(sync.fetch(box, st, 30, lambda t: None)["alerts"], 1)
                self.assertEqual(len(st.all("select * from transactions")), 1)
            finally:
                st.db.close()

    def test_private_http_needs_opt_in(self):
        url = "http://10.0.0.5:8766/mcp"
        with self.assertRaises(mail.MailError):
            icloud_relay.McpHttpClient(url)
        icloud_relay.McpHttpClient(url, allow_private_http=True)
        for bad in ("http://relay.example/mcp", "http://8.8.8.8/mcp"):
            with self.assertRaises(mail.MailError):
                icloud_relay.McpHttpClient(bad, allow_private_http=True)

    def test_reads_event_stream_reply(self):
        class Reply(io.BytesIO):
            headers = {"Content-Type": "text/event-stream"}
        body = b'event: message\r\ndata: {"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"result":[]}}}\r\n\r\n'
        with mock.patch("urllib.request.urlopen", return_value=Reply(body)):
            self.assertEqual(icloud_relay.McpHttpClient("http://127.0.0.1:1/mcp")("email_search", {}), {"result": []})


class Retry(unittest.TestCase):
    def test_dropped_connection_is_asked_again_then_given_up(self):
        calls = []
        def flaky(name, args):
            calls.append(name)
            if len(calls) < 3:
                raise mail.MailError("iCloud relay tool failed")
            return "ok"
        with mock.patch("time.sleep"):
            self.assertEqual(icloud_relay.IcloudRelay(flaky).call("email_search", {}), "ok")
            def dead(name, args):
                calls.append(name)
                raise mail.MailError("iCloud relay tool failed")
            calls.clear()
            with self.assertRaises(mail.MailError):
                icloud_relay.IcloudRelay(dead).call("email_search", {})
        self.assertEqual(len(calls), 4)


class ProxyHost(unittest.TestCase):
    def test_only_named_hosts_are_accepted(self):
        import server
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"CARDDOCKET_HOSTS": "cards.example"}):
            app = server.App(d, 4840)
            self.assertTrue(app.knows("cards.example"))
            self.assertFalse(app.knows("evil.example"))


class TransportAndDispatch(unittest.TestCase):
    def test_mail_connect_dispatch(self):
        with mock.patch("icloud_relay.from_settings", return_value="relay-box") as m:
            self.assertEqual(mail.connect({"kind": "icloud_relay", "url": "http://127.0.0.1:1/mcp"}), "relay-box")
            m.assert_called_once()
        with mock.patch("mail.Imap", return_value="imap-box"):
            self.assertEqual(mail.connect({"kind": "imap", "user": "a@gmail.com", "password": "x"}), "imap-box")
        with mock.patch("mail.Google", return_value="google-box"):
            self.assertEqual(mail.connect({"kind": "google", "client": {}, "refresh": "r"}), "google-box")
        with self.assertRaises(mail.MailError):
            mail.connect({"kind": "unknown"})

    def test_http_client_response_variants_and_validation(self):
        with self.assertRaises(mail.MailError):
            icloud_relay.from_settings({"kind": "icloud_relay"})
        with self.assertRaises(mail.MailError):
            icloud_relay.McpHttpClient("file:///etc/passwd")
        with self.assertRaises(mail.MailError):
            icloud_relay.McpHttpClient("http://relay.example/mcp")

        class FakeResp:
            def __init__(self, body):
                self._b = json.dumps(body).encode()
            def read(self):
                return self._b
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        seen = []
        def fake_open(req, timeout=20):
            seen.append((req.full_url, req.get_header("Authorization"), json.loads(req.data.decode())))
            return FakeResp({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"result": [{"id": "1"}]}}})

        client = icloud_relay.McpHttpClient("https://relay.example/mcp", token="tok")
        with mock.patch("urllib.request.urlopen", side_effect=fake_open):
            out = client("email_search", {"sender": "cred.club", "folder": "INBOX", "limit": 10, "include_body": False})
        self.assertEqual(out, {"result": [{"id": "1"}]})
        self.assertEqual(icloud_relay._extract_search_rows(out), ([{"id": "1"}], False))
        self.assertEqual(seen[0][1], "Bearer tok")
        self.assertEqual(seen[0][2]["method"], "tools/call")
        self.assertEqual(seen[0][2]["params"]["name"], "email_search")

        with mock.patch("urllib.request.urlopen", return_value=FakeResp({"jsonrpc": "2.0", "id": 2, "result": {"content": []}})):
            self.assertEqual(client("email_search", {"sender": "cred.club", "folder": "INBOX", "limit": 10, "include_body": False}), [])

        with mock.patch("urllib.request.urlopen", return_value=FakeResp({"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "\ufeff" + json.dumps({"ok": True})}]}})):
            self.assertEqual(client("email_get_message", {"message_id": "1", "folder": "INBOX", "include_body": True, "full_html": False}), {"ok": True})

        multi_text = {"jsonrpc": "2.0", "id": 4, "result": {"content": [
            {"type": "text", "text": '{"id": "1"}'},
            {"type": "text", "text": '{"id": "2"}'},
        ]}}
        with mock.patch("urllib.request.urlopen", return_value=FakeResp(multi_text)):
            rows = client("email_search", {"sender": "cred.club", "folder": "INBOX", "limit": 10, "include_body": False})
            self.assertEqual(icloud_relay._extract_search_rows(rows), ([{"id": "1"}, {"id": "2"}], False))

        embedded = {"jsonrpc": "2.0", "id": 5, "result": {"content": [
            {"type": "text", "text": "Attachment: Stmt.pdf"},
            {"type": "resource", "resource": {"uri": "attachment://Stmt.pdf", "mimeType": "application/pdf", "blob": PDF_B64}},
        ]}}
        with mock.patch("urllib.request.urlopen", return_value=FakeResp(embedded)):
            att_res = client("email_get_attachment", {"message_id": "1", "attachment": "Stmt.pdf", "folder": "INBOX", "save_dir": None})
            self.assertEqual(icloud_relay.decode_inline_file(att_res), PDF_BYTES)

        plain_text = {"jsonrpc": "2.0", "id": 6, "result": {"content": [{"type": "text", "text": "No messages found"}]}}
        with mock.patch("urllib.request.urlopen", return_value=FakeResp(plain_text)):
            box = icloud_relay.IcloudRelay(client, today=TODAY)
            with self.assertRaises(mail.MailError):
                box.ids("from:cred.club newer_than:10d")

        with mock.patch("urllib.request.urlopen", return_value=FakeResp({"jsonrpc": "2.0", "id": 7, "result": {"isError": True, "content": [{"type": "text", "text": "boom"}]}})):
            with self.assertRaises(mail.MailError):
                client("email_search", {"sender": "x", "folder": "INBOX", "limit": 1, "include_body": False})

        for code, exc in ((429, mail.RateLimit), (401, mail.SignedOut), (500, mail.MailError)):
            err = urllib.error.HTTPError("https://relay.example/mcp", code, "err", {}, io.BytesIO(b"secret"))
            with mock.patch("urllib.request.urlopen", side_effect=err), self.assertRaises(exc):
                client("email_search", {"sender": "x", "folder": "INBOX", "limit": 1, "include_body": False})


if __name__ == "__main__":
    unittest.main()
