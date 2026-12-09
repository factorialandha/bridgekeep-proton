"""The numbers for the daily Discord digest (docs/alerts.md).

Root's scripts/digest.sh runs `python -m portal digest` in this container at
the time chosen on the Settings page and turns the output into one Discord
message. Output is key=value lines of numbers and the portal's own address:
never a sender, a subject or anything else from a message.
"""

from __future__ import annotations

from . import sources
from .analyzer_db import AnalyzerDB, Unavailable
from .analyzer_pages import REVIEW_DAYS
from .app import cli_urls
from .db import DB
from .settings import Settings




def summary(s: Settings, db: DB, hours: int = 24, now: float | None = None) -> dict:
    account = sources.get(s)
    out: dict = {"analyzer": "ok", "checked": 0, "spam": 0, "review": 0, "protected": 0, "errors": 0, "waiting": 0}
    adb = AnalyzerDB(account.analyzer_dir)
    try:
        out.update(adb.digest_counts(hours, now))
        keys = {r["message_key"] for r in adb.review_queue(REVIEW_DAYS, now)}
    except Unavailable as e:
        out["analyzer"] = "not_set_up" if str(e) == "not_set_up" else "unavailable"
        keys = set()
    answered = {r["message_key"] for r in db.all("SELECT message_key FROM feedback WHERE account = ?", (account.id,))}
    out["waiting"] = len(keys - answered)
    urls = cli_urls(s)
    out["url"] = urls[0] if urls else ""
    return out


def lines(d: dict) -> str:
    return "".join(f"{k}={d[k]}\n" for k in ("analyzer", "checked", "spam", "review", "protected", "errors",
                                             "waiting", "url"))
