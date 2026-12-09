"""Mail apps on your network (docs/mail-apps.md): what the portal shows and asks.

The portal never touches Docker. It asks the host through its drop box
(secret_drop, request mail_apps on|off); root's scripts/mail-apps.sh starts
or stops the TLS-only relay within 5 minutes and reports in the host status
folder: mail-apps.env (state, address, ports, certificate fingerprint, the
last result) and, while on, mail-apps-cert.pem (the relay's certificate,
public, for phones that want it installed).
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path

from . import hoststatus

FP = re.compile(r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
MAX_CERT = 8192


def _port(v: str) -> int | None:
    try:
        n = int(v)
    except ValueError:
        return None
    return n if 0 < n < 65536 else None


def _address(v: str) -> str:
    try:
        return str(ipaddress.IPv4Address(v))
    except ValueError:
        return ""


def state(status_dir: str, pending: bool) -> dict:
    """What the host last reported. Every field is checked: the file is
    written by root, but the portal shows nothing it can't vouch for."""
    env = hoststatus.read_env(Path(status_dir) / "mail-apps.env") or {}
    names = [n for n in (x.strip().lower() for x in env.get("names", "").split(","))
             if n and (NAME.fullmatch(n) or _address(n))][:6]
    address = _address(env.get("address", ""))
    # What to type as the server: a .local name works on most phones and
    # survives a new DHCP address; the address always works.
    servers = [n for n in names if n.endswith(".local")] + ([address] if address else [])
    fp = env.get("fingerprint", "")
    on = env.get("state") == "on"
    # The host's home-network addresses it would publish on (private only).
    addresses = []
    for a in env.get("addresses", "").split(","):
        a = _address(a.strip())
        if a and ipaddress.IPv4Address(a).is_private and a not in addresses:
            addresses.append(a)
    health = env.get("health", "")
    return {
        "known": bool(env),
        "on": on,
        "running": on and env.get("running") == "yes",
        "health": health if on and health in ("healthy", "starting", "unhealthy", "restarting", "exited", "absent") else "",
        "addresses": addresses[:8],
        "pending": pending,
        "address": address,
        "servers": servers,
        "imap_port": _port(env.get("imap_port", "")),
        "smtp_port": _port(env.get("smtp_port", "")),
        "fingerprint": fp if FP.fullmatch(fp) else "",
        "since": hoststatus._int(env, "since") if on else None,
        "when": hoststatus._int(env, "ts"),
        "result": "".join(ch for ch in env.get("result", "") if ch.isprintable())[:200],
        "cert": on and cert(status_dir) is not None,
    }


def cert(status_dir: str) -> bytes | None:
    """The relay's certificate (PEM), only if it is one: regular file, no
    link, small, one CERTIFICATE block."""
    path = os.path.join(status_dir, "mail-apps-cert.pem")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not (st.st_mode & 0o170000 == 0o100000) or st.st_size > MAX_CERT:
            return None
        data = os.read(fd, MAX_CERT + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    text = data.decode("ascii", errors="replace").strip()
    if (len(data) > MAX_CERT or not text.startswith("-----BEGIN CERTIFICATE-----")
            or not text.endswith("-----END CERTIFICATE-----") or text.count("-----BEGIN") != 1
            or not re.fullmatch(r"[A-Za-z0-9+/=\s-]+", text.replace("BEGIN CERTIFICATE", "").replace("END CERTIFICATE", ""))):
        return None
    return (text + "\n").encode("ascii")
