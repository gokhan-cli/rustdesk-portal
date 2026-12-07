"""Minimal Telegram Bot API client (stdlib only).

Configuration comes from the environment, which systemd fills from
/etc/rustdesk-telegram/telegram.env:
  TELEGRAM_BOT_TOKEN  token from @BotFather
  TELEGRAM_CHAT_ID    chat that receives admin notifications
Without a token every call is a no-op, so the services run unchanged.
"""
import json
import os
import sys
import urllib.error
import urllib.request

API = os.environ.get("TELEGRAM_API_URL", "https://api.telegram.org") + "/bot{token}/{method}"
MAX_TEXT = 3500


def token():
    return os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()


def admin_chat():
    return os.environ.get("TELEGRAM_CHAT_ID", "").strip()


def configured():
    return bool(token() and admin_chat())


def call(method, payload, timeout=15):
    if not token():
        return None
    req = urllib.request.Request(
        API.format(token=token(), method=method),
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        # The URL holds the token, so log only the method and Telegram's reason.
        try:
            reason = json.load(e).get("description", "")
        except ValueError:
            reason = ""
        print(f"telegram {method}: HTTP {e.code} {reason}", file=sys.stderr)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"telegram {method}: {type(e).__name__}", file=sys.stderr)
    return None


def send(text, chat_id=None, **extra):
    chat_id = chat_id or admin_chat()
    if not chat_id or not token():
        return None
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + "\n…"
    payload = {"chat_id": chat_id, "text": text, "disable_web_page_preview": True}
    payload.update(extra)
    return call("sendMessage", payload)


if __name__ == "__main__":
    message = " ".join(sys.argv[1:]) or sys.stdin.read()
    if not configured():
        print("telegram not configured", file=sys.stderr)
        sys.exit(0)
    sys.exit(0 if send(message.strip()) else 1)
