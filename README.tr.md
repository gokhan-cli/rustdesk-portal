[English](README.md) | **Türkçe**

# rustdesk-portal

Debian üzerinde kendi sunucunuzda çalışan bir [RustDesk](https://rustdesk.com)
sunucusu (hbbs/hbbr + rustdesk-api) için giriş portalı, izleme ve sıkılaştırma.

Bu depo, canlıda çalışan tek bir sunucunun kurulumudur ve örnek olarak
paylaşılmıştır. Dosya yolları, servis adları ve bildirim metinleri (Türkçe) o
sunucuda çalıştığı haliyledir; kurmadan önce okuyun ve kendinize uyarlayın.

## İçindekiler

**Portal giriş servisi** (`app.py`, `127.0.0.1:8088` üzerinde FastAPI)
- nginx, korumalı herhangi bir dosyayı sunmadan önce `/auth/verify` adresine
  sorar (`auth_request`). Böylece portaldaki indirmeler geçerli bir oturum
  olmadan sunucudan çıkmaz.
- Argon2 ile saklanan parolalar, kurtarma kodlu TOTP, passkey (WebAuthn).
- İsteğe bağlı: Telegram botu üzerinden giriş onayı ve hesap bağlama.
- Kullanıcı/IP başına deneme sınırı, `__Host-` çerezleri, origin kontrolü,
  denetim kaydı.
- `manage.py`: kullanıcı ekleme, parola, TOTP ya da passkey sıfırlama,
  hesabı açma/kapatma.

**Telegram bildirimleri** (`tg.py`, `notify.py`, `ops/`)
- `ops/conns.py`: rustdesk-api'nin denetim tablolarından her RustDesk uzak
  oturumu ve dosya aktarımı.
- `ops/health.py` (2 dakikada bir): bir servisin durması ya da yeniden
  çalışması, yeniden başlamalar, eskimiş yedek, dolmakta olan disk. Her sorun
  bir kez bildirilir.
- `ops/updates.py` (günlük): yeni hbbs/hbbr, rustdesk-api ve istemci sürümleri.
- `ops/alert.sh`: herhangi bir servis için `OnFailure=` işleyicisi.

**Yedekleme** (`backup.sh`): portal, API ve sunucu verilerinin her gün `age`
ile şifrelenmiş arşivi. Sunucuda yalnızca alıcının açık anahtarı bulunur.

**Sıkılaştırma** (`ops/`)
- nginx sitesi: `auth_request` arkasında portal, giriş deneme sınırıyla
  rustdesk-api'ye `/api/` yönlendirmesi, yalnızca yerel ağa açık yönetici API'si.
- rustdesk-api ve portal için systemd korumalı alan (sandbox) eklentileri.
- Yönlendirici (router) olmayan bir sunucu için ağ çekirdek ayarları (sysctl).

Portalın web arayüzü (giriş ve hesap sayfaları) bu depoda yer almıyor.

## Dosya düzeni

| Depoda | Kurulduğu yer |
|---|---|
| `app.py`, `manage.py`, `notify.py`, `tg.py`, `backup.sh` | `/opt/rustdesk-portal/` (sanal ortam `venv/` içinde) |
| `rustdesk-portal.service`, `ops/*.service`, `ops/*.timer` | `/etc/systemd/system/` |
| `ops/dropins/<servis>-NN-ad.conf` | `/etc/systemd/system/<servis>.service.d/NN-ad.conf` |
| `ops/nginx/default` | `/etc/nginx/sites-available/default` |
| `ops/nginx/rustdesk-api-proxy.conf`, `*.example` | `/etc/nginx/snippets/` |
| `ops/nginx/rustdesk-api-ratelimit.conf` | `/etc/nginx/conf.d/` |
| `ops/sysctl/90-hardening.conf` | `/etc/sysctl.d/` |

## Yapılandırma

Sunucuya özel değerler deponun dışında tutulur:

| Ne | Nerede | Örnek |
|---|---|---|
| Portal adresi (zorunlu) | `/etc/systemd/system/rustdesk-portal.service.d/10-site.conf` | `ops/dropins/rustdesk-portal-10-site.conf.example` |
| Yönetici API'sine erişebilecek ağlar | `/etc/nginx/snippets/rustdesk-admin-allow.conf` | `ops/nginx/rustdesk-admin-allow.conf.example` |
| Telegram botu | `/etc/rustdesk-telegram/telegram.env` | `TELEGRAM_BOT_TOKEN=…`, `TELEGRAM_CHAT_ID=…` |
| Yedek alıcısı | `/etc/rustdesk-backup/recipient` | bir `age1…` açık anahtarı |

Telegram token'ı yoksa hiçbir bildirim gönderilmez, servisler normal çalışır.

## Kurulum (ana hatlarıyla)

```sh
python3 -m venv /opt/rustdesk-portal/venv
/opt/rustdesk-portal/venv/bin/pip install -r requirements.txt
useradd --system --no-create-home rustdesk-portal
# servis, eklenti, nginx ve sysctl dosyalarını yukarıdaki tablodaki yerlere kopyalayın
systemctl daemon-reload
systemctl enable --now rustdesk-portal rustdesk-health.timer rustdesk-updates.timer \
  rustdesk-backup.timer rustdesk-conn-notify
runuser -u rustdesk-portal -- /opt/rustdesk-portal/venv/bin/python \
  /opt/rustdesk-portal/manage.py upsert --admin <kullanıcı-adı>
```

Debian 13, Python 3.13, rustdesk-server 1.1.16 ve rustdesk-api 2.7 ile
denendi. Yanında nginx ve güvenlik duvarı bouncer'larıyla CrowdSec çalışıyor.
nginx için Debian paketini kullanın: CrowdSec nginx bouncer'ı ona bağımlıdır.

## Lisans

[MIT](LICENSE)
