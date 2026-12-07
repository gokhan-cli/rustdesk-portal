#!/usr/bin/python3 -I
"""Periodic health check (rustdesk-health.timer).

Reports state changes only: a service going down or coming back, restarts,
a stale backup, a filling disk. State lives in $STATE_DIRECTORY so each
problem is reported once, plus a reminder while it lasts.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, "/opt/rustdesk-portal")
import tg  # noqa: E402

SERVICES = {
    "rustdesk-hbbs": "RustDesk ID sunucusu (hbbs)",
    "rustdesk-hbbr": "RustDesk relay sunucusu (hbbr)",
    "rustdesk-api": "RustDesk API",
    "rustdesk-portal": "Portal giriş servisi",
    "nginx": "nginx",
    "cloudflared": "Cloudflare tüneli",
}
BACKUP_GLOB = "/var/backups/rustdesk/rustdesk-*.tar.age"
BACKUP_MAX_AGE = 26 * 3600
DISK_WARN = 85
DISK_CLEAR = 80
REMIND_EVERY = 6 * 3600

STATE = os.path.join(os.environ.get("STATE_DIRECTORY", "/var/lib/rustdesk-health"), "state.json")


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(state):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


def unit_info(unit):
    out = subprocess.run(
        ["systemctl", "show", unit, "-p", "ActiveState,NRestarts,SubState"],
        capture_output=True, text=True,
    ).stdout
    info = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return info.get("ActiveState", "unknown"), int(info.get("NRestarts") or 0)


def journal_tail(unit, lines=8):
    out = subprocess.run(
        ["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "cat"],
        capture_output=True, text=True,
    ).stdout.strip()
    return out[-1200:]


def problem(state, key, active, now, down_text, up_text):
    """Tracks one condition; sends on change and reminds while it persists."""
    entry = state.get(key, {"down": False, "since": 0, "notified": 0})
    if active and not entry["down"]:
        entry["since"] = 0
    elif active:
        tg.send(up_text)
        entry = {"down": False, "since": 0, "notified": 0}
    else:
        if not entry["down"]:
            entry = {"down": True, "since": now, "notified": now}
            tg.send(down_text)
        elif now - entry["notified"] > REMIND_EVERY:
            entry["notified"] = now
            hours = (now - entry["since"]) // 3600
            tg.send(f"⏳ Sorun sürüyor ({hours} saattir):\n{down_text}")
    state[key] = entry


def main():
    if not tg.configured():
        return
    host = os.uname().nodename
    now = int(time.time())
    state = load_state()

    for unit, name in SERVICES.items():
        active_state, restarts = unit_info(unit)
        key = f"svc:{unit}"
        # A unit seen in a transient state is checked again next run before
        # it counts as down, so a quick restart does not raise an alarm.
        pending = state.get(key + ":pending", False)
        ok = active_state == "active"
        transient = active_state in ("activating", "reloading", "deactivating")
        already_down = state.get(key, {}).get("down", False)
        if transient and not pending and not already_down:
            state[key + ":pending"] = True
            ok = True
        else:
            state[key + ":pending"] = False
        problem(
            state, key, ok, now,
            f"🔴 {name} çalışmıyor ({active_state}) – {host}\n\n{journal_tail(unit)}",
            f"🟢 {name} yeniden çalışıyor – {host}",
        )
        previous = state.get(f"restarts:{unit}")
        if previous is not None and restarts > previous:
            tg.send(
                f"🔁 {name} kendiliğinden yeniden başladı ({restarts - previous} kez) – {host}\n\n"
                f"{journal_tail(unit)}"
            )
        state[f"restarts:{unit}"] = restarts

    backups = sorted(glob.glob(BACKUP_GLOB), key=os.path.getmtime)
    age = now - int(os.path.getmtime(backups[-1])) if backups else None
    problem(
        state, "backup", age is not None and age < BACKUP_MAX_AGE, now,
        "🗄️ Son 26 saatte yedek alınmadı" + (f" (son yedek {age // 3600} saat önce)" if age else " (hiç yedek yok)"),
        "🗄️ Yedekleme yeniden çalışıyor",
    )

    usage = shutil.disk_usage("/")
    percent = usage.used * 100 // usage.total
    was_full = state.get("disk", {}).get("down", False)
    problem(
        state, "disk", percent < (DISK_CLEAR if was_full else DISK_WARN), now,
        f"💾 Disk doluluğu %{percent} – boş alan {usage.free // 2**20} MB ({host})",
        f"💾 Disk doluluğu normale döndü (%{percent})",
    )

    save_state(state)


if __name__ == "__main__":
    main()
