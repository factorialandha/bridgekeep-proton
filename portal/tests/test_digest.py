"""Daily Discord digest: the settings the portal writes for the host, and the
numbers `python -m portal digest` prints (never mail content)."""
import os
import time

import pytest
from test_analyzer_pages import log, store_mod  # noqa: F401  (fixtures)
from test_api import get, post

from portal import digest, hoststatus
from portal.portal_config import ConfigError, PortalConfig, valid_time


def test_valid_time():
    assert valid_time("08:00") and valid_time("23:59") and valid_time("00:00")
    for bad in ("8:00", "24:00", "12:60", "12-00", "1200", " 08:00", "08:00\n", "０８:００"):
        assert not valid_time(bad), bad


def test_digest_file_round_trip(tmp_path):
    cfg = PortalConfig(str(tmp_path))
    assert cfg.digest() == {"enabled": False, "time": "08:00", "send_now": 0}
    cfg.set_digest(True, "07:30")
    raw = (tmp_path / "digest.env").read_text()
    assert "enabled=yes\ntime=07:30\nsend_now=0\n" in raw
    assert oct((tmp_path / "digest.env").stat().st_mode & 0o777) == "0o640"
    with pytest.raises(ConfigError):
        cfg.set_digest(True, "7:30\nenabled=yes")
    cfg.request_digest_now(now=1_000_000)
    assert cfg.digest()["send_now"] == 1_000_000
    with pytest.raises(ConfigError):
        cfg.request_digest_now(now=1_000_100)           # one per 5 minutes
    cfg.request_digest_now(now=1_000_400)
    cfg.set_digest(False, "09:00")
    assert cfg.digest() == {"enabled": False, "time": "09:00", "send_now": 1_000_400}


def test_digest_file_is_read_as_data(tmp_path):
    cfg = PortalConfig(str(tmp_path))
    (tmp_path / "digest.env").write_text("enabled=yes\ntime=99:99\nsend_now=-5\n")
    assert cfg.digest() == {"enabled": True, "time": "08:00", "send_now": 0}
    (tmp_path / "digest.env").unlink()
    os.symlink(tmp_path / "other", tmp_path / "digest.env")
    (tmp_path / "other").write_text("enabled=yes\n")
    assert cfg.digest()["enabled"] is False


def test_host_clock_and_last_digest(tmp_path):
    (tmp_path / "host.env").write_text("utc_offset=+0130\ntz_name=X\ndigest_last_ts=1000\ndigest_last_result=sent\n")
    st = hoststatus.digest_status(str(tmp_path), now=0)
    assert st == {"clock": "01:30", "tz": "X", "last_ts": 1000, "last_result": "sent"}
    (tmp_path / "host.env").write_text("utc_offset=+9999\ndigest_last_result=<b>\n")
    assert hoststatus.digest_status(str(tmp_path), now=0) == {"clock": "", "tz": "", "last_ts": 0, "last_result": ""}


def test_summary_counts_only(log):  # noqa: F811
    portal, c, ids = log
    d = digest.summary(portal.settings, portal.db)
    assert d == {"analyzer": "ok", "checked": 3, "spam": 1, "review": 1, "protected": 1, "errors": 0,
                 "waiting": 1, "url": f"http://localhost:{portal.port}"}
    text = digest.lines(d)
    for leak in ("spam.example", "shop.example", "WIN NOW", "statement", "script"):
        assert leak not in text
    # Answered in Review: no longer waiting.
    assert post(portal, c, "/api/review/verdict", {"id": ids["review"], "verdict": "keep"}).status == 200
    assert digest.summary(portal.settings, portal.db)["waiting"] == 0
    # Outside the 24 hours: not counted.
    assert digest.summary(portal.settings, portal.db, now=time.time() + 2 * 86400)["checked"] == 0


def test_summary_without_analyzer(portal):
    d = digest.summary(portal.settings, portal.db)
    assert d["analyzer"] == "not_set_up" and d["checked"] == 0 and d["waiting"] == 0


def test_api_digest_settings(portal, claimed):
    _, c = claimed
    s = get(portal, c, "/api/settings").data["digest"]
    assert s["enabled"] is False and s["time"] == "08:00" and s["sending"] is False
    r = post(portal, c, "/api/digest", {"enabled": True, "time": "18:45"})
    assert r.status == 200 and r.data["digest"]["enabled"] is True and r.data["digest"]["time"] == "18:45"
    assert "enabled=yes\ntime=18:45\n" in (portal.tmp / "pc" / "digest.env").read_text()
    for bad in ({"enabled": "yes", "time": "18:45"}, {"enabled": True, "time": "6pm"}, {"enabled": True}):
        assert post(portal, c, "/api/digest", bad).status == 400, bad
    r = post(portal, c, "/api/digest/send", {})
    assert r.status == 200 and r.data["digest"]["sending"] is True
    assert post(portal, c, "/api/digest/send", {}).status == 409
    audit = [r["action"] for r in portal.db.all("SELECT action FROM audit")]
    assert "daily digest on at 18:45" in audit and "daily digest send-now requested" in audit
    from conftest import Client
    stranger = Client(portal.port)
    assert post(portal, stranger, "/api/digest", {"enabled": False, "time": "08:00"}).status in (401, 403)
