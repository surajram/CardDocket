# iCloud MCP relay adapter

`carddocket/icloud_relay.py` adds a read-only mailbox adapter backed by an iCloud MCP relay while keeping both existing Gmail options (`imap` app password and `google` read-only OAuth) unchanged.

> [!IMPORTANT]
> **Fail-closed DKIM status:** Because the existing relay tools do not expose raw RFC 5322 headers or verifiable DKIM evidence, this adapter currently **fails closed**. Every message read through the relay produces no trusted `Authentication-Results` header (`mail.sender()` returns `None`), and `sync.fetch()` / `sync.run()` raises `mail.MailError` without saving `sync.json`'s `ok` timestamp or persisting unverified messages as processed in `mails` or `statements.json`.

## Installed `icloud_mcp` tool contract

| Tool | Arguments used | Expected result |
|---|---|---|
| `email_search` | `sender`, `since` (`YYYY-MM-DD`, omitted if unset), `folder`, `limit` (clamped to `1..500`), `include_body=False` | List of summaries with `message_id` (not `uid`); also accepts `structuredContent` dict wrappers (`result`/`messages`/`results`/`emails`/`items`), empty `content: []`, and multiple JSON text blocks |
| `email_get_message` | `message_id`, `folder`, `include_body=True`, `full_html=False` | Message dict with `body_text`, `attachments`, and optional `body_html`/`text`/`html`/`body`, `subject`, `date`, `from`/`sender`, `headers` |
| `email_get_attachment` | `message_id`, `attachment` (index string or unique filename), `folder`, `save_dir=None` | `[summary, File(...)]` as an MCP embedded resource (also accepts inline `bytes`, base64 string / data URI, or dict containing `file`/`resource`/`blob`/`data`/`bytes`/`content`) |

The adapter is dispatched from `mail.connect()` when `settings.json` has:

```json
{
  "mail": {
    "kind": "icloud_relay",
    "url": "http://127.0.0.1:8766/mcp",
    "folders": ["INBOX"],
    "limit": 500
  }
}
```

Optional key: `timeout` (seconds, default `20`). A bearer token, if needed, comes from the process environment variable `CARDDOCKET_RELAY_TOKEN`, never `settings.json`. A non-local relay URL requires HTTPS. The existing relay is not exposed on this computer by default: this example requires a separately arranged, authorised local tunnel. No relay URL is configured or called by default.

## Gmail query adaptation

`sync.py` passes Gmail search syntax to `box.ids(query)`. `icloud_relay.parse_gmail_query()` converts it into `email_search` calls:

- `newer_than:Nd` becomes `since` as an ISO date (`today - N days`). `after:YYYY/MM/DD` and `after:YYYY-MM-DD` are also supported; when multiple lower bounds exist, the newest (most restrictive) date is used.
- `from:{a b}` and `from:a` expand to individual `email_search(sender=..., since=..., folder=..., limit<=500, include_body=False)` calls, deduplicated per `(folder, sender)`.
- Top-level `{ (group1) (group2) }` OR-groups (such as `alerts.SEARCH`) split into separate `SearchRule` entries so each sender keeps its own subject filter.
- `subject:(...)`, `has:attachment`, and `filename:pdf` cannot be sent to `email_search`. During `ids()`, summary filtering only checks a complete, non-empty, non-truncated `subject` (after RFC 2047 decoding); missing, blank, or truncated subjects defer filtering. Because summaries are fetched with `include_body=False`, `has:attachment` and `filename:pdf` are never used to skip messages from summaries.
- Missing `message_id` in a search summary fails closed with `MailError` instead of silently skipping rows.
- Returned message IDs are deterministic and filesystem-safe (`icloud-<folder-sha8>-<message_id>`, with truncation and a hash suffix when sanitized or long), so they cannot collide across folders or with Gmail hex IDs and are safe to use in `settings.save(f"{id}-{k}.pdf", data)`.

## DKIM and fail-closed security

CardDocket only ingests bank mail signed by the bank's domain:

1. `From` and `sender` metadata are never trusted as proof of origin.
2. Text inside `body_text` or `body_html` (such as a forged `Authentication-Results: mx.google.com; dkim=pass ...`) is never parsed as headers.
3. `Authentication-Results`, `ARC-Authentication-Results`, and `DKIM-Signature` headers supplied by the relay are stripped in `_extract_non_auth_headers()` before returning `mail.Mail`. Even a spoofed `mx.google.com` header from an iCloud relay cannot satisfy `mail.sender()`.
4. `mail.sender()` also enforces an exact host boundary (`mx.google.com` followed by whitespace, `;`, or end of line) so `mx.google.com.evil.com` is rejected for Gmail as well.
5. `IcloudRelay.dkim_capable` is `False`. `sync.fetch()` checks `dkim_capable` and raises `mail.MailError` immediately, so `sync.run()` never silently reports success, never advances `sync.json`'s `ok` timestamp, never downloads attachments, and never records unverified iCloud messages as `"unsigned"` in `mails` or `statements.json`.

### What is needed to trust iCloud mail safely later

Before changing this adapter to ingest live iCloud bank mail, the relay and CardDocket would need:

- Raw RFC 5322 message headers/bytes (or an authenticated, tamper-evident boundary providing the receiving server's top-most `Authentication-Results` header).
- Verified knowledge of Apple iCloud Mail's production `authserv-id` format and header ordering, tested against real redacted headers — or full cryptographic DKIM verification over the raw signed bytes and DNS TXT records.
- Explicit clearing or re-syncing of IDs previously recorded as `"unsigned"` in `mails` and `statements.json`.

## Known limitations

- **Fail-closed (sync disabled today):** Without verified DKIM evidence from the relay, `sync.fetch()` / `sync.run()` raises `mail.MailError` instead of reporting success or ingesting unverified mail.
- **500-message search cap without pagination:** `email_search` only accepts `limit<=500` with no offset/cursor. If a search returns `limit` rows (or signals `truncated`/`has_more`/`next_cursor`), `ids()` raises `MailError` instead of silently skipping older mail.
- **No server-side subject/attachment search:** Only complete, non-empty, non-truncated summary subjects are filtered in `ids()`; `has:attachment` and `filename:pdf` are never skipped using `include_body=False` summaries.
- **Folder discovery not wired up yet:** The installed `icloud_mcp` server provides `email_list_folders`, but this adapter currently defaults to `("INBOX",)` and does not call `email_list_folders` automatically; additional folders (such as Archive) must be listed explicitly in `settings.json` `folders`.
- **No setup UI:** CardDocket's web setup page still configures Gmail (app password or Google OAuth) only.
- **Mock-tested only:** All tests use mocked tool responses and made-up messages without connecting to a real mailbox.
- **No unsigned cache for unverified adapters:** Because `sync.fetch()` raises `MailError` when `dkim_capable` is `False`, unsigned/unverified iCloud messages are not persisted to `mails` or `statements.json`, so a future DKIM verifier can process them cleanly. (Gmail still caches `"unsigned"` for mail that Gmail itself checked and found unsigned.)

## Running without DKIM verification (opt-in)

DKIM verification is deferred. Setting `"allow_unverified": true` in the `mail` entry of `settings.json` lets sync read the
relay's mail, naming the bank by the exact domain of `From` only. **This is not authentication: a forged mail can add a false
charge or statement, or mark a bill as paid.** Check the amount with your bank before paying. Without the flag, sync stops.
This section replaces the statements above that iCloud sync always fails closed.

`"allow_private_http": true` permits plain HTTP to a private IP address, for a relay on a container bridge of the same
computer. `deploy/carddocket.service` is the unit used for that.

```json
{"mail": {"kind": "icloud_relay", "url": "http://<relay-private-ip>:8766/mcp", "allow_private_http": true, "allow_unverified": true, "timeout": 60}}
```

## Behind a sign-in proxy

On the server, `deploy/carddocket.service` listens on `127.0.0.1:4840` only and keeps its data in
`/srv/data/dagobah-apps/carddocket`. `CARDDOCKET_HOSTS` names the address the proxy serves it at.
CardDocket has no sign-in of its own: never expose it without a proxy that requires one.
