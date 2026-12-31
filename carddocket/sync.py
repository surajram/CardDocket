"""The cycle: new bank mail -> spends, payments and statement PDFs. Safe to run any time; every mail is handled once."""
import collections, datetime as dt, os
import alerts, mail, pdfs, settings, statements
from store import Store

VERSION = 1   # raise this when the statement reader learns something new, and unread statements are tried again
# The banks moved their mail to .bank.in addresses between December 2025 and April 2026. Both are needed for a year of bills.
STATEMENTS = ('from:{cc.statements@axis.bank.in cc.statements@axisbank.com credit_cards@icici.bank.in credit_cards@icicibank.com '
              'emailstatements.cards@hdfcbank.bank.in emailstatements.cards@hdfcbank.net statement@idfcfirst.bank.in statement@idfcfirstbank.com} '
              'has:attachment filename:pdf')
FIRST = dict(alerts=60, statements=400)   # days to look back the first time


def fetch(box, store, days, say):
    if not getattr(box, "dkim_capable", True) and not getattr(box, "allow_unverified", False):
        raise mail.MailError(
            "Cannot verify bank DKIM signatures for this mailbox yet; "
            "sync stopped without saving or marking any messages as processed."
        )
    seen, count = {r["gmail_id"] for r in store.all("select gmail_id from mails where result<>'unread'")}, collections.Counter()
    todo = [i for i in reversed(box.ids(f"{alerts.SEARCH} newer_than:{days or FIRST['alerts']}d")) if i not in seen]
    meta = settings.load("statements.json")
    bills = [i for i in box.ids(f"{STATEMENTS} newer_than:{max(days, 35) if days else FIRST['statements']}d") if i not in meta]
    total = len(todo) + len(bills)
    for n, i in enumerate(bills):
        say(f"Reading bank mail, {n + 1} of {total}")
        m = box.get(i)
        issuer, files = (box.sender(m.headers) if hasattr(box, "sender") else mail.sender(m.headers)), []
        if pdfs.is_statement(issuer, m.subject):
            for k, data in enumerate(m.pdfs()):
                files.append(f"{i}-{k}.pdf")
                settings.save(files[-1], data)   # still locked, just as the bank sent it
            count["bills"] += 1
        meta[i] = dict(issuer=issuer, product=pdfs.product(issuer, m.subject), ts=m.ts, files=files)
        settings.save("statements.json", meta)
    for n, i in enumerate(todo):
        say(f"Reading bank mail, {len(bills) + n + 1} of {total}")
        m = box.get(i)
        issuer = box.sender(m.headers) if hasattr(box, "sender") else mail.sender(m.headers)
        a = alerts.read(issuer, m.text) if issuer else "unsigned"
        store.add_alert(i, issuer, a)
        count["alerts"] += isinstance(a, dict)
    return count


def unlock(store, guess, say):
    """Read every statement that is not in the database yet. guess: (name, birth date) or None. Only passwords that worked are kept."""
    meta, words = settings.load("statements.json"), settings.read().get("pdf_passwords", [])
    saved = {r["gmail_id"] for r in store.all("select gmail_id from statements where proved=1")}
    todo = [(i, x) for i, x in sorted(meta.items(), key=lambda kv: -kv[1]["ts"]) if x["files"] and i not in saved]
    for n, (i, x) in enumerate(todo):
        stamp = f"{VERSION}:{len(words)}"
        if x.get("tried") == stamp and not (guess and x["result"] == "locked"):
            continue
        say(f"Opening statements, {n + 1} of {len(todo)}")
        path, more = settings.path(x["files"][0]), []
        if guess:
            more = pdfs.candidates(*guess, [r["last4"] for r in store.all("select last4 from cards")])
        try:
            k = pdfs.opens(path, words + more)
            if k is None:
                x["result"] = "locked"
            else:
                if k and k not in words:
                    words.append(k)
                    settings.change(pdf_passwords=words)
                s = statements.read(x["issuer"], path, k)
                store.add_parsed(i, x["product"], s)
                x["result"] = "ok" if s["ok"] else "off"
        except Exception:   # one odd PDF must not stop the rest
            x["result"] = "unread"
        x["tried"] = f"{VERSION}:{len(words)}"
    settings.save("statements.json", meta)
    return collections.Counter(x["result"] for x in meta.values() if x.get("result"))


def run(db, say=lambda t: None, guess=None):
    store, started, was = Store(db), dt.datetime.now(), settings.load("sync.json")
    try:
        label = "iCloud relay" if (settings.read().get("mail") or {}).get("kind") == "icloud_relay" else "Gmail"
        say(f"Connecting to {label}")
        box = mail.connect()
        try:
            count = fetch(box, store, (started - dt.datetime.fromisoformat(was["ok"])).days + 3 if was.get("ok") else 0, say)
        finally:
            box.close()
        read = unlock(store, guess, say)
        store.confirm()
        settings.save("sync.json", dict(ok=started.isoformat(timespec="seconds"), locked=read["locked"], unread=read["unread"], off=read["off"]))
        return count
    finally:
        store.db.close()
