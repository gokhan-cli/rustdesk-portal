#!/usr/bin/env python3
"""Portal user administration and account recovery.

Run as the service user so the database keeps the right owner:
  runuser -u rustdesk-portal -- /opt/rustdesk-portal/venv/bin/python \
      /opt/rustdesk-portal/manage.py list
"""
import argparse
import getpass
import sys
import time

from app import audit, clear_totp, db, hasher, init_db


def read_password():
    if sys.stdin.isatty():
        first = getpass.getpass("Yeni sifre: ")
        if first != getpass.getpass("Tekrar: "):
            sys.exit("Sifreler eslesmiyor.")
        return first
    return sys.stdin.readline().rstrip("\n")


def upsert(args):
    username = args.username.strip().lower()
    password = read_password()
    if len(password) < 12:
        sys.exit("Sifre en az 12 karakter olmali.")
    now = int(time.time())
    digest = hasher.hash(password)
    with db() as c:
        row = c.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row:
            c.execute(
                """UPDATE users SET password_hash = ?, active = 1, updated_at = ?,
                   is_admin = CASE WHEN ? THEN 1 ELSE is_admin END WHERE id = ?""",
                (digest, now, args.admin, row["id"]),
            )
            c.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
        else:
            c.execute(
                """INSERT INTO users
                   (username, password_hash, is_admin, created_at, updated_at)
                   VALUES (?,?,?,?,?)""",
                (username, digest, int(args.admin), now, now),
            )
        audit(c, "cli_upsert", username, "cli")
    print(f"{username}: kaydedildi")


def set_active(args, active):
    username = args.username.strip().lower()
    with db() as c:
        cur = c.execute(
            "UPDATE users SET active = ?, updated_at = ? WHERE username = ?",
            (active, int(time.time()), username),
        )
        if cur.rowcount == 0:
            sys.exit(f"{username}: bulunamadi")
        c.execute(
            "DELETE FROM sessions WHERE user_id ="
            " (SELECT id FROM users WHERE username = ?)",
            (username,),
        )
        audit(c, "cli_enable" if active else "cli_disable", username, "cli")
    print(f"{username}: {'etkin' if active else 'devre disi'}")


def reset_totp(args):
    """Account recovery for an admin who lost both the app and recovery codes."""
    username = args.username.strip().lower()
    with db() as c:
        row = c.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            sys.exit(f"{username}: bulunamadi")
        clear_totp(c, row["id"])
        c.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
        c.execute("DELETE FROM pending_logins WHERE user_id = ?", (row["id"],))
        audit(c, "cli_totp_reset", username, "cli")
    print(f"{username}: OTP sifirlandi")


def reset_passkeys(args):
    username = args.username.strip().lower()
    with db() as c:
        row = c.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            sys.exit(f"{username}: bulunamadi")
        c.execute("DELETE FROM passkeys WHERE user_id = ?", (row["id"],))
        c.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
        audit(c, "cli_passkeys_reset", username, "cli")
    print(f"{username}: passkey kayitlari silindi")


def list_users(_args):
    with db() as c:
        for r in c.execute(
            """SELECT u.username, u.is_admin, u.active, u.totp_confirmed_at,
                 (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkeys
               FROM users u ORDER BY u.username"""
        ):
            print(
                f"{r['username']}\t{'admin' if r['is_admin'] else 'user'}\t"
                f"{'etkin' if r['active'] else 'devre disi'}\t"
                f"otp={'var' if r['totp_confirmed_at'] else 'yok'}\t"
                f"passkey={r['passkeys']}"
            )


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("upsert", help="kullanici ekle veya sifresini degistir")
    p.add_argument("username")
    p.add_argument("--admin", action="store_true")
    p.set_defaults(func=upsert)
    p = sub.add_parser("disable")
    p.add_argument("username")
    p.set_defaults(func=lambda a: set_active(a, 0))
    p = sub.add_parser("enable")
    p.add_argument("username")
    p.set_defaults(func=lambda a: set_active(a, 1))
    p = sub.add_parser("reset-totp", help="OTP ve kurtarma kodlarini sifirla")
    p.add_argument("username")
    p.set_defaults(func=reset_totp)
    p = sub.add_parser("reset-passkeys", help="tum passkey kayitlarini sil")
    p.add_argument("username")
    p.set_defaults(func=reset_passkeys)
    sub.add_parser("list").set_defaults(func=list_users)
    args = parser.parse_args()
    init_db()
    args.func(args)


if __name__ == "__main__":
    main()
