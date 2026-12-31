# How it works

One Python program serves one page on `localhost`, and reads mail every 15 minutes.

```
bank mail ── signed by the bank? ──┬─ alert: one spend or payment ──┐
 (Gmail, read-only)                └─ statement: locked PDF ────────┤
                                       unlock, read, add up         ├─ SQLite ── page ── UPI link or QR
CRED receipt ── a bill paid there ──────────────────────────────────┘
```

| File | Job |
|---|---|
| `start` | sets up `.venv` once, then runs everything |
| `carddocket/server.py` | the page, its API, setup and the 15 minute cycle |
| `carddocket/mail.py` | the two ways into Gmail, and who really signed a mail |
| `carddocket/icloud_relay.py` | optional iCloud MCP relay adapter (fail-closed without DKIM; see [icloud-relay.md](icloud-relay.md)) |
| `carddocket/sync.py` | new mail in, each mail once |
| `carddocket/alerts.py` | an alert mail becomes a spend or a payment |
| `carddocket/pdfs.py` | which card a statement belongs to, and its password |
| `carddocket/statements.py` | a statement PDF becomes a bill with all its lines |
| `carddocket/issuers.py` | per bank: UPI ID format and mail domains |
| `carddocket/groups.py`, `names.py` | tidy shop names, and spending groups |
| `carddocket/store.py` | the database and the payment rules |
| `carddocket/index.html` | the whole page |

## Rules the code keeps

- **Never guess an amount.** A mail that does not fit a known layout is left out. A bill whose lines do not add up is marked.
- **Mail can never set a UPI ID.** It comes only from what you type.
- **Bank and last 4 digits decide the card,** so two cards from one bank do not mix.
- **Counting a payment twice would hide part of a bill.** Banks and CRED can both mail about one payment, so when in doubt it counts once.
- **Only this computer can ask.** The server checks the address used to reach it and a header that other websites cannot send.

## Private files

All in `~/.carddocket` (or `CARDDOCKET_DATA`): `carddocket.db`, `settings.json` (your Gmail key and the statement passwords), `sync.json`, `statements.json`, `log.txt` and the statement PDFs, still locked.
