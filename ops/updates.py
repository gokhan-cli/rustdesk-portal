#!/usr/bin/python3 -I
"""Daily check for new RustDesk releases, reported to Telegram.

  * hbbs/hbbr (rustdesk-server) and rustdesk-api: the installed Debian
    package version is compared with the latest GitHub release;
  * the RustDesk client: there is nothing installed here, so a new release
    is reported once (the Windows deploy script installs the latest one).

Each new version is reported once; the state file remembers what was sent.
Network or GitHub errors only log, and the next run tries again.
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

sys.path.insert(0, "/opt/rustdesk-portal")
import tg  # noqa: E402

STATE = os.path.join(os.environ.get("STATE_DIRECTORY", "/var/lib/rustdesk-updates"), "state.json")

# (key, name, GitHub repo, installed Debian package or None)
COMPONENTS = [
    ("server", "RustDesk sunucusu (hbbs/hbbr)", "rustdesk/rustdesk-server", "rustdesk-server-hbbs"),
    ("api", "rustdesk-api", "lejianwen/rustdesk-api", "rustdesk-api-server"),
    ("client", "RustDesk istemcisi", "rustdesk/rustdesk", None),
]


def latest_release(repo):
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "rustdesk-update-check"},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        d = json.load(r)
    return d["tag_name"].strip().lstrip("vV"), d.get("html_url", "")


def installed_version(package):
    r = subprocess.run(["dpkg-query", "-W", "-f=${Version}", package],
                       capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def newer(a, b):
    """True if version a is newer than b (Debian ordering)."""
    return subprocess.run(["dpkg", "--compare-versions", a, "gt", b]).returncode == 0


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


def main():
    state = load_state()
    first_run = not state
    failed = False
    for key, name, repo, package in COMPONENTS:
        try:
            latest, url = latest_release(repo)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            print(f"{repo}: {type(e).__name__}: {e}", file=sys.stderr)
            failed = True
            continue
        if state.get(key) == latest:
            continue
        if package:
            current = installed_version(package)
            if current is None:
                print(f"{package}: not installed", file=sys.stderr)
                continue
            if not newer(latest, current):
                # Up to date: remember it, so later releases are compared to it.
                state[key] = latest
                continue
            text = (f"⬆️ {name} için yeni sürüm var: {latest}\n"
                    f"Kurulu: {current}\n{url}")
        else:
            if first_run:
                # Start from the current release; report only later ones.
                state[key] = latest
                continue
            text = (f"⬆️ {name} için yeni sürüm yayımlandı: {latest}\n"
                    f"Windows'ta deploy-rustdesk.ps1 bu sürümü kurar.\n{url}")
        if tg.send(text):
            state[key] = latest
        else:
            failed = True
    save_state(state)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
