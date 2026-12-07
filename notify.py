"""Security notifications from the portal to Telegram.

audit() calls security_event() for every audit entry; only the events below
produce a message. Messages go through a background thread so a slow or
unreachable Telegram never delays a login.
"""
import queue
import threading
import time

import tg

NEW_IP_WINDOW = 90 * 86400
THROTTLE = 15 * 60

EVENTS = {
    "login_rate_limited": "⛔ Giriş denemeleri engellendi (çok fazla hatalı deneme)",
    "recovery_code_used": "🆘 Kurtarma kodu ile giriş yapıldı",
    "password_changed": "🔑 Şifre değiştirildi",
    "totp_enabled": "📱 OTP etkinleştirildi",
    "totp_disabled": "📱 OTP kapatıldı",
    "recovery_codes_regenerated": "🆘 Kurtarma kodları yenilendi",
    "passkey_added": "🔑 Passkey eklendi",
    "passkey_deleted": "🔑 Passkey silindi",
    "user_created": "👤 Yeni kullanıcı oluşturuldu",
    "user_deleted": "👤 Kullanıcı silindi",
    "user_disabled": "👤 Kullanıcı devre dışı bırakıldı",
    "user_enabled": "👤 Kullanıcı etkinleştirildi",
    "user_promoted": "👑 Kullanıcıya yönetici yetkisi verildi",
    "user_demoted": "👑 Kullanıcının yönetici yetkisi alındı",
    "password_reset": "🔑 Yönetici şifre sıfırladı",
    "totp_reset": "📱 Yönetici OTP sıfırladı",
    "passkeys_reset": "🔑 Yönetici passkey'leri sildi",
    "sessions_revoked": "🚪 Yönetici oturumları kapattı",
    "telegram_linked": "✈️ Telegram hesabı bağlandı",
    "telegram_unlinked": "✈️ Telegram bağlantısı kaldırıldı",
    "telegram_login_denied": "⛔ Telegram giriş onayı reddedildi",
    "telegram_reset": "✈️ Yönetici Telegram bağlantısını kaldırdı",
}

# Events that repeat while an attack continues are reported once per window.
THROTTLED = {"login_rate_limited", "telegram_login_denied"}

_queue = queue.Queue(maxsize=200)
_last_sent = {}
_lock = threading.Lock()
_worker = None


def _run():
    while True:
        text = _queue.get()
        tg.send(text)


def _enqueue(text):
    global _worker
    if not tg.configured():
        return
    with _lock:
        if _worker is None:
            _worker = threading.Thread(target=_run, name="telegram", daemon=True)
            _worker.start()
    try:
        _queue.put_nowait(text)
    except queue.Full:
        pass


def _throttled(key, now):
    with _lock:
        for k, at in list(_last_sent.items()):
            if now - at > THROTTLE:
                del _last_sent[k]
        if key in _last_sent:
            return True
        _last_sent[key] = now
        return False


def _format(title, username, ip, detail):
    lines = [title]
    if username:
        lines.append(f"Kullanıcı: {username}")
    if ip:
        lines.append(f"IP: {ip}")
    if detail:
        lines.append(f"Ayrıntı: {detail}")
    lines.append(time.strftime("Zaman: %d.%m.%Y %H:%M:%S"))
    return "\n".join(lines)


def security_event(c, event, username, ip, detail):
    """Called before the audit row is written, so the new-IP lookup sees only
    earlier logins."""
    if not tg.configured():
        return
    now = int(time.time())
    if event == "login_ok":
        seen = c.execute(
            """SELECT 1 FROM audit_log WHERE event = 'login_ok' AND username = ?
               AND ip = ? AND at > ? LIMIT 1""",
            (username, ip, now - NEW_IP_WINDOW),
        ).fetchone()
        if not seen:
            _enqueue(_format("🌐 Yeni IP adresinden giriş", username, ip, detail))
        return
    title = EVENTS.get(event)
    if not title:
        return
    if event in THROTTLED and _throttled((event, username, ip), now):
        return
    _enqueue(_format(title, username, ip, detail))
