**English** | [Türkçe](README.tr.md)

# rustdesk-portal

Login portal, monitoring and hardening for a self-hosted
[RustDesk](https://rustdesk.com) server (hbbs/hbbr + rustdesk-api) on Debian.

It is the setup of one production server, published as a reference. Paths,
service names and notification texts (Turkish) are as they run there; read and
adapt before you deploy.

## What's in it

**Portal login service** (`app.py`, FastAPI on `127.0.0.1:8088`)
- nginx asks `/auth/verify` (`auth_request`) before serving any protected file,
  so the portal's downloads never leave the server without a valid session.
- Passwords hashed with Argon2, TOTP with recovery codes, passkeys (WebAuthn).
- Optional login approval and account linking through a Telegram bot.
- Per-user/IP rate limiting, `__Host-` cookies, origin check, audit log.
- `manage.py`: add users, reset passwords, TOTP or passkeys, enable/disable.

**Telegram notifications** (`tg.py`, `notify.py`, `ops/`)
- `ops/conns.py`: each RustDesk remote session and file transfer, from
  rustdesk-api's audit tables.
- `ops/health.py` (every 2 min): a service going down or coming back,
  restarts, a stale backup, a filling disk. Each problem is reported once.
- `ops/updates.py` (daily): new hbbs/hbbr, rustdesk-api and client releases.
- `ops/alert.sh`: `OnFailure=` handler for any unit.

**Backup** (`backup.sh`): daily `age`-encrypted archive of the portal, API and
server data. The server only holds the public recipient key.

**Hardening** (`ops/`)
- nginx site: portal behind `auth_request`, `/api/` proxy to rustdesk-api with
  a login rate limit, admin API restricted to the LAN.
- systemd sandbox drop-ins for rustdesk-api and the portal.
- Network sysctls for a host that is not a router.

The portal's static front end (login and account pages) is not part of this
repository.

## Layout

| Path | Installed as |
|---|---|
| `app.py`, `manage.py`, `notify.py`, `tg.py`, `backup.sh` | `/opt/rustdesk-portal/` (venv in `venv/`) |
| `rustdesk-portal.service`, `ops/*.service`, `ops/*.timer` | `/etc/systemd/system/` |
| `ops/dropins/<unit>-NN-name.conf` | `/etc/systemd/system/<unit>.service.d/NN-name.conf` |
| `ops/nginx/default` | `/etc/nginx/sites-available/default` |
| `ops/nginx/rustdesk-api-proxy.conf`, `*.example` | `/etc/nginx/snippets/` |
| `ops/nginx/rustdesk-api-ratelimit.conf` | `/etc/nginx/conf.d/` |
| `ops/sysctl/90-hardening.conf` | `/etc/sysctl.d/` |

## Configuration

Site-specific values live outside the repository:

| What | Where | Example |
|---|---|---|
| Portal origin (required) | `/etc/systemd/system/rustdesk-portal.service.d/10-site.conf` | `ops/dropins/rustdesk-portal-10-site.conf.example` |
| Networks allowed to the admin API | `/etc/nginx/snippets/rustdesk-admin-allow.conf` | `ops/nginx/rustdesk-admin-allow.conf.example` |
| Telegram bot | `/etc/rustdesk-telegram/telegram.env` | `TELEGRAM_BOT_TOKEN=…`, `TELEGRAM_CHAT_ID=…` |
| Backup recipient | `/etc/rustdesk-backup/recipient` | an `age1…` public key |

Without a Telegram token every notification is a no-op.

## Install (outline)

```sh
python3 -m venv /opt/rustdesk-portal/venv
/opt/rustdesk-portal/venv/bin/pip install -r requirements.txt
useradd --system --no-create-home rustdesk-portal
# copy units, drop-ins, nginx and sysctl files as in the table above
systemctl daemon-reload
systemctl enable --now rustdesk-portal rustdesk-health.timer rustdesk-updates.timer \
  rustdesk-backup.timer rustdesk-conn-notify
runuser -u rustdesk-portal -- /opt/rustdesk-portal/venv/bin/python \
  /opt/rustdesk-portal/manage.py upsert --admin <username>
```

Tested on Debian 13 with Python 3.13, rustdesk-server 1.1.16 and
rustdesk-api 2.7. CrowdSec with the nginx and firewall bouncers runs alongside;
use Debian's nginx package, which the CrowdSec nginx bouncer depends on.

## License

[MIT](LICENSE)
