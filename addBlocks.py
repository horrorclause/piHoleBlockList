#!/usr/bin/env python3
"""
addBlocks.py - add malicious domains to the Pi-hole blocklist (tytBlocks.txt).

Usage:
  python addBlocks.py evil.com bad[.]site hxxps://phish.example.net/login
  python addBlocks.py -f new_iocs.txt          # one indicator per line
  clip | python addBlocks.py                   # read from stdin (Windows)
  python addBlocks.py evil.com --dry-run       # show what would happen
  python addBlocks.py evil.com --push          # git add/commit/push afterwards

Input is cleaned automatically: defanged (hxxp, [.]), schemes, ports, paths,
case and trailing dots are normalised down to a bare hostname. Duplicates
(against the list and within the input) and invalid entries are skipped.
Pi-hole blocks whole domains only, so shared hosts that need a URL path to be
malicious (dropbox, docsend, t.co, sharepoint, glitch.me ...) are NOT added
by default; they are listed for review. Pass --allow-shared to add the host anyway.
"""
import argparse, ipaddress, re, subprocess, sys
from pathlib import Path

DEFAULT_LIST = Path(__file__).resolve().parent / "tytBlocks.txt"

HOST_RX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$"
)

# Legit multi-tenant hosts: blocking the hostname breaks everyone, so warn.
SHARED_HOSTS = {
    "dropbox.com", "docsend.com", "t.co", "lnkd.in", "sharepoint.com",
    "glitch.me", "mediafire.com", "backblazeb2.com", "tresorit.com",
    "forms.yandex.ru", "padlet.com", "getbeamer.com", "clickfunnels.com",
    "blogspot.com", "google.com", "docs.google.com", "drive.google.com",
    "github.com", "githubusercontent.com", "onedrive.live.com", "1drv.ms",
    "bit.ly", "tinyurl.com", "amazonaws.com", "windows.net", "web.app",
    "firebaseapp.com", "pages.dev", "workers.dev", "weebly.com", "wixsite.com",
    "notion.site", "canva.com", "discord.com", "cdn.discordapp.com",
    "telegram.org", "t.me", "wetransfer.com", "we.tl", "mega.nz",
}


def refang(s):
    s = s.strip().strip("'\"<>,;")
    s = re.sub(r"(?i)^h[xt]{2}p(s?)(\[?:\]?)//", r"http\1://", s)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[dot]", ".")
    s = s.replace("[://]", "://").replace("[:]", ":")
    return s


def parse(raw):
    """Return (host, had_path) or (None, reason)."""
    s = refang(raw)
    if not s or s.startswith("#"):
        return None, "blank/comment"
    s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)
    s = s.split("@")[-1] if "@" in s.split("/")[0] else s
    first, _, rest = s.partition("/")
    rest = rest.strip()
    has_path = bool(rest.strip("/")) or "?" in first or "#" in first
    host = re.split(r"[?#]", first)[0]
    host = re.sub(r":\d+$", "", host).strip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None, "IP address (Pi-hole domain lists don't take IPs)"
    except ValueError:
        pass
    if not HOST_RX.match(host):
        return None, "not a valid domain"
    return (host, has_path), None


def is_shared(host):
    return any(host == h or host.endswith("." + h) for h in SHARED_HOSTS)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("indicators", nargs="*", help="domains / URLs to add")
    ap.add_argument("-f", "--infile", help="file with one indicator per line")
    ap.add_argument("-l", "--list", default=str(DEFAULT_LIST), help="blocklist path")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--allow-shared", action="store_true",
                    help="add hosts that had a URL path or are known shared services")
    ap.add_argument("--push", action="store_true", help="git add/commit/push the list")
    a = ap.parse_args()

    items = list(a.indicators)
    if a.infile:
        items += Path(a.infile).read_text(encoding="utf-8-sig").splitlines()
    if not items and not sys.stdin.isatty():
        items += sys.stdin.read().splitlines()
    if not items:
        ap.error("no indicators given")

    path = Path(a.list)
    raw = path.read_bytes().decode("utf-8-sig") if path.exists() else ""
    nl = "\r\n" if "\r\n" in raw else "\n"
    existing = {l.strip().lower() for l in raw.splitlines() if l.strip()}

    added, dup, bad, review = [], [], [], []
    seen = set()
    for it in items:
        res, err = parse(it)
        if res is None:
            if err != "blank/comment":
                bad.append((it.strip(), err))
            continue
        host, has_path = res
        if host in existing or host in seen:
            dup.append(host)
            continue
        if (has_path or is_shared(host)) and not a.allow_shared:
            review.append((it.strip(), host, "URL path" if has_path else "shared service"))
            continue
        seen.add(host)
        added.append(host)

    if added and not a.dry_run:
        body = raw
        if body and not body.endswith("\n"):
            body += nl
        body += nl.join(added) + nl
        path.write_bytes(body.encode("utf-8"))

    tag = "[dry-run] " if a.dry_run else ""
    print(f"{tag}Added {len(added)}  |  duplicates {len(dup)}  |  invalid {len(bad)}  |  needs review {len(review)}")
    for h in added: print(f"  + {h}")
    for h in dup: print(f"  = {h} (already listed)")
    for i, e in bad: print(f"  ! {i}  -> {e}")
    for i, h, why in review:
        print(f"  ? {i}  -> {h} skipped ({why}); use --allow-shared to add the host")

    if added and a.push and not a.dry_run:
        d = str(path.parent)
        msg = f"Add {len(added)} malicious domain(s)"
        for cmd in (["git", "add", path.name], ["git", "commit", "-m", msg], ["git", "push"]):
            r = subprocess.run(cmd, cwd=d)
            if r.returncode:
                sys.exit(f"git step failed: {' '.join(cmd)}")
        print("Pushed.")


if __name__ == "__main__":
    main()
