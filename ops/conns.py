#!/usr/bin/python3 -I
"""Reports RustDesk remote sessions and file transfers to Telegram.

Clients configured with api-server report each connection to rustdesk-api,
which stores them in audit_conns / audit_files. This loop reads new rows
(read-only) and reports each session once.

How the target client reports a session (observed with client 1.5.x and
rustdesk-api 2.7): it inserts a row when the session opens, without the
caller, and adds a few more caller-less rows for the same conn_id while it
runs. rustdesk-api later fills in the FIRST row's from_peer / from_name
(sometimes while the session runs, sometimes only at close) and close_time
at close. So:

  * on open, a message is sent at once (IP, target, and a "probably" hint
    when the same IP reached the same target as a known caller recently);
  * when the caller appears, that message is edited to show it;
  * on close, it is edited again with the caller, and a short reply is
    sent so the close is notified too (a warning instead when the session
    closed without naming a caller).

close_time is NOT a usable end time: it arrives about a minute after the
session ends and keeps being moved forward (usually to start + ~2 min), so
no duration is shown.

Open sessions are kept in the state file so a restart does not lose them.
"""
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime

sys.path.insert(0, "/opt/rustdesk-portal")
import tg  # noqa: E402

DB = "file:" + os.environ.get("RUSTDESK_API_DB", "/var/lib/rustdesk-api/data/rustdeskapi.db") + "?mode=ro"
STATE = os.path.join(os.environ.get("STATE_DIRECTORY", "/var/lib/rustdesk-conn-notify"), "state.json")
INTERVAL = 10
# Extra rows of an already reported session are ignored for this long.
SEEN_TTL = 24 * 3600
# Give up waiting for the close of a session after this long.
OPEN_TTL = 24 * 3600
# Window for "same IP, same target" caller hints.
HINT_WINDOW = 15 * 60

CONN_TYPES = {0: "Uzak masaüstü", 1: "Dosya aktarımı", 2: "Port yönlendirme", 3: "Kamera", 4: "Terminal"}


def load_state():
    try:
        with open(STATE) as f:
            state = json.load(f)
    except (OSError, ValueError):
        return None
    state.setdefault("open", {})
    state.setdefault("seen", {})
    return state


def save_state(state):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


def connect():
    c = sqlite3.connect(DB, uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def epoch(created_at):
    # "2026-11-12 11:41:27.664228989+03:00" -> seconds since epoch
    s = re.sub(r"(\.\d{6})\d+", r"\1", str(created_at))
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def device_name(c, peer_id):
    row = c.execute(
        "SELECT p.alias, p.hostname, p.username, u.username AS account "
        "FROM peers p LEFT JOIN users u ON u.id = p.user_id AND p.user_id != 0 "
        "WHERE p.id = ? LIMIT 1",
        (peer_id,),
    ).fetchone()
    if not row:
        return peer_id
    name = row["alias"] or row["hostname"]
    if row["username"]:
        name = f"{name} / {row['username']}" if name else row["username"]
    if row["account"]:
        name = f"{name}, hesap: {row['account']}" if name else f"hesap: {row['account']}"
    return f"{peer_id} ({name})" if name else peer_id


def caller_text(c, from_peer, from_name):
    text = device_name(c, from_peer)
    if from_name and from_name not in text:
        text += f" – {from_name}"
    return text


def caller_hint(c, row):
    """A known caller that reached the same target from the same IP nearby in time."""
    if not row["ip"]:
        return None
    t = epoch(row["created_at"])
    best = None
    for r in c.execute(
        "SELECT from_peer, from_name, created_at FROM audit_conns "
        "WHERE peer_id = ? AND ip = ? AND from_peer != '' AND id != ? ORDER BY id DESC LIMIT 50",
        (row["peer_id"], row["ip"], row["id"]),
    ):
        rt = epoch(r["created_at"])
        if t is None or rt is None or abs(rt - t) > HINT_WINDOW:
            continue
        if best is None or abs(rt - t) < best[0]:
            best = (abs(rt - t), r["from_peer"], r["from_name"])
    return best and caller_text(c, best[1], best[2])


def session_message(c, row):
    """Text for a session, from its first audit row (re-read for the current state)."""
    kind = CONN_TYPES.get(row["type"], f"tür {row['type']}")
    closed = bool(row["close_time"])
    lines = [f"🖥️ RustDesk bağlantısı: {kind} " + ("✅ bitti" if closed else "⏳ devam ediyor")]
    lines.append(f"Hedef: {device_name(c, row['peer_id'])}")
    if row["from_peer"]:
        lines.append(f"Bağlanan: {caller_text(c, row['from_peer'], row['from_name'])}")
    else:
        if closed:
            lines.append("Bağlanan: ⚠️ cihaz bilgisi gönderilmedi (oturum doğrulanmadan kapanmış olabilir)")
        else:
            lines.append("Bağlanan: oturum kapanınca eklenecek")
        hint = caller_hint(c, row)
        if hint:
            lines.append(f"Muhtemelen: {hint} (aynı IP, aynı hedef)")
    lines.append(f"IP: {row['ip'] or '-'}")
    lines.append(f"Başlangıç: {str(row['created_at'])[:19]}")
    return "\n".join(lines)


def file_message(c, row):
    who = row["from_name"] or (device_name(c, row["from_peer"]) if row["from_peer"] else "bilinmiyor")
    return (
        f"📁 Dosya aktarımı\n"
        f"Cihaz: {device_name(c, row['peer_id'])}\n"
        f"Bağlanan: {who}\n"
        f"Yol: {row['path'] or '-'} ({row['num']} öğe)\n"
        f"IP: {row['ip'] or '-'}\n"
        f"Zaman: {str(row['created_at'])[:19]}"
    )


def session_key(row):
    return f"{row['peer_id']}|{row['uuid']}|{row['conn_id']}"


def message_id(resp):
    try:
        return resp["result"]["message_id"] if resp and resp.get("ok") else None
    except (KeyError, TypeError):
        return None


def tg_edit(msg_id, text):
    return tg.call("editMessageText", {
        "chat_id": tg.admin_chat(), "message_id": msg_id,
        "text": text, "disable_web_page_preview": True,
    })


def close_reply(c, row):
    if row["from_peer"]:
        return f"✅ Bağlantı bitti · {caller_text(c, row['from_peer'], row['from_name'])}"
    return f"⚠️ Bağlantı bitti, bağlanan cihaz bildirilmedi · IP: {row['ip'] or '-'}"


def alert_no_caller(send, msg_id):
    # A separate message notifies; an edit alone would be silent.
    extra = {"reply_to_message_id": msg_id} if msg_id else {}
    send("⚠️ Bu oturum bağlanan cihaz bildirilmeden kapandı.", **extra)


def tick(state, send=tg.send, edit=tg_edit):
    now = time.time()
    seen, open_ = state["seen"], state["open"]
    for k in [k for k, t in seen.items() if now - t > SEEN_TTL]:
        del seen[k]
    for k in [k for k, o in open_.items() if now - o["t"] > OPEN_TTL]:
        del open_[k]
    with connect() as c:
        # 1. New sessions: report once, at once.
        for row in c.execute(
            "SELECT * FROM audit_conns WHERE id > ? ORDER BY id", (state["conn"],)
        ).fetchall():
            key = session_key(row)
            if key not in seen:
                seen[key] = now
                resp = send(session_message(c, row))
                if not row["close_time"]:
                    open_[key] = {"row": row["id"], "msg": message_id(resp), "t": now}
                elif not row["from_peer"]:
                    alert_no_caller(send, message_id(resp))
            state["conn"] = row["id"]

        # 2. Open sessions: show the caller when it appears; on close, edit and reply.
        for key, o in list(open_.items()):
            row = c.execute("SELECT * FROM audit_conns WHERE id = ?", (o["row"],)).fetchone()
            if row is None:
                del open_[key]
                continue
            if not row["close_time"]:
                # The caller may be filled in while the session is still open.
                if row["from_peer"] and not o.get("caller") and o.get("msg"):
                    edit(o["msg"], session_message(c, row))
                    o["caller"] = True
                continue
            text = session_message(c, row)
            msg = o.get("msg")
            if msg and edit(msg, text):
                # The edit is silent; a short reply makes the close audible.
                send(close_reply(c, row), reply_to_message_id=msg)
            else:
                send(text)
                if not row["from_peer"]:
                    alert_no_caller(send, None)
            del open_[key]

        for row in c.execute(
            "SELECT * FROM audit_files WHERE id > ? ORDER BY id", (state["file"],)
        ).fetchall():
            send(file_message(c, row))
            state["file"] = row["id"]


def main():
    state = load_state()
    if state is None:
        # First start: report only what happens from now on.
        with connect() as c:
            state = {
                "conn": c.execute("SELECT COALESCE(MAX(id), 0) FROM audit_conns").fetchone()[0],
                "file": c.execute("SELECT COALESCE(MAX(id), 0) FROM audit_files").fetchone()[0],
                "open": {},
                "seen": {},
            }
        save_state(state)
    while True:
        # Without a token tg.send() is a no-op, so sessions are skipped rather
        # than queued; configuring Telegram later sends no backlog.
        before = json.dumps(state, sort_keys=True)
        try:
            tick(state)
        except sqlite3.Error as e:
            print(f"database: {e}", file=sys.stderr)
        if json.dumps(state, sort_keys=True) != before:
            save_state(state)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
