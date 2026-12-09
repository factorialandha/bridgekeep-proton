"""Mail apps on the network: the switch (through the host drop box), what
the page shows from the host's status file, the certificate download, and
the password, which comes from the broker after a fresh password check."""
import os
import time

from test_api import expire_step_up, get, post
from test_proton import audit, fake  # noqa: F401  (the stand-in broker fixture)

FP = ":".join(["AB"] * 32)
PEM = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIQ\n-----END CERTIFICATE-----\n"


def status(portal, **kv):
    d = portal.tmp / "status"
    d.mkdir(exist_ok=True)
    (d / "mail-apps.env").write_text("".join(f"{k}={v}\n" for k, v in kv.items()))


def turned_on(portal):
    status(portal, state="on", address="192.168.1.20", imap_port=993, smtp_port=465,
           names="mailbox.local,mailbox,192.168.1.20", fingerprint=FP, running="yes", since=1700000000,
           result="ok", ts=int(time.time()))
    (portal.tmp / "status" / "mail-apps-cert.pem").write_text(PEM)


def requests(portal):
    return sorted(os.listdir(portal.tmp / "req"))


def test_off_until_the_host_says_otherwise(portal, claimed, fake):
    _, c = claimed
    d = get(portal, c, "/api/mail-apps").data
    assert d["on"] is False and d["known"] is False and d["pending"] is False and d["writable"] is True
    assert d["servers"] == [] and d["cert"] is False


def test_turning_on_needs_confirm_and_step_up_then_goes_to_the_drop_box(portal, claimed, fake):
    _, c = claimed
    assert post(portal, c, "/api/mail-apps", {"on": "yes"}).status == 400
    assert post(portal, c, "/api/mail-apps", {"on": True}).status == 400            # no confirm
    expire_step_up(portal)
    assert post(portal, c, "/api/mail-apps", {"on": True, "confirm": True}).data["step_up"] is True
    assert requests(portal) == []
    # Off is the safe direction: no step-up.
    r = post(portal, c, "/api/mail-apps", {"on": False})
    assert r.status == 200 and r.data["pending"] is True
    [name] = requests(portal)
    body = (portal.tmp / "req" / name).read_text()
    assert name.startswith("mail_apps.") and "secret=mail_apps\naction=off\n" in body and "value=" not in body
    # One request at a time.
    assert post(portal, c, "/api/mail-apps", {"on": False}).status == 400
    assert ("mail apps on the network: off requested", "", "ok") in audit(portal)


def test_turning_on(portal, claimed, fake):
    _, c = claimed
    r = post(portal, c, "/api/mail-apps", {"on": True, "confirm": True})
    assert r.status == 200 and r.data["pending"] is True
    body = (portal.tmp / "req" / requests(portal)[0]).read_text()
    assert "action=on\n" in body and "address=" not in body


def test_turning_on_with_a_chosen_address(portal, claimed, fake):
    _, c = claimed
    status(portal, state="off", addresses="192.168.1.20,10.0.0.5,8.8.8.8,junk")
    assert get(portal, c, "/api/mail-apps").data["addresses"] == ["192.168.1.20", "10.0.0.5"]
    for bad in ("8.8.8.8", "192.168.1.99", "0.0.0.0", 5, "192.168.1.20\nsecret=x"):
        assert post(portal, c, "/api/mail-apps", {"on": True, "confirm": True, "address": bad}).status == 400, bad
    assert requests(portal) == []
    assert post(portal, c, "/api/mail-apps", {"on": True, "confirm": True, "address": "10.0.0.5"}).status == 200
    assert "address=10.0.0.5\n" in (portal.tmp / "req" / requests(portal)[0]).read_text()
    assert ("mail apps on the network: on requested", "10.0.0.5", "ok") in audit(portal)


def test_shows_only_what_it_can_vouch_for(portal, claimed, fake):
    _, c = claimed
    turned_on(portal)
    fake.state.update(state="signed_in", account="me@proton.example")
    d = get(portal, c, "/api/mail-apps").data
    assert d["on"] is True and d["running"] is True and d["imap_port"] == 993 and d["smtp_port"] == 465
    assert d["servers"] == ["mailbox.local", "192.168.1.20"] and d["fingerprint"] == FP and d["cert"] is True
    assert d["account"] == "me@proton.example" and d["since_text"]
    status(portal, state="on", address="999.1.1.1", imap_port="99999", names="<b>,ok.local", fingerprint="x")
    d = get(portal, c, "/api/mail-apps").data
    assert d["address"] == "" and d["imap_port"] is None and d["servers"] == ["ok.local"] and d["fingerprint"] == ""
    assert d["running"] is False


def test_certificate_download(portal, claimed, fake):
    _, c = claimed
    assert get(portal, c, "/api/mail-apps/cert").status == 404
    turned_on(portal)
    r = c.get("/api/mail-apps/cert")
    assert r.status == 200 and r.getheader("Content-Type") == "application/x-x509-ca-cert"
    assert "bridgekeep-mail.crt" in r.getheader("Content-Disposition") and r.body == PEM
    # Anything else in that file is not served; nor is a link.
    (portal.tmp / "status" / "mail-apps-cert.pem").write_text(PEM + "-----BEGIN PRIVATE KEY-----\nx\n")
    assert get(portal, c, "/api/mail-apps/cert").status == 404
    os.unlink(portal.tmp / "status" / "mail-apps-cert.pem")
    (portal.tmp / "elsewhere.pem").write_text(PEM)
    os.symlink(portal.tmp / "elsewhere.pem", portal.tmp / "status" / "mail-apps-cert.pem")
    assert get(portal, c, "/api/mail-apps/cert").status == 404


def test_password_needs_a_fresh_check_and_is_audited(portal, claimed, fake):
    _, c = claimed
    assert post(portal, c, "/api/mail-apps/password", {}).status == 409            # off
    turned_on(portal)
    portal.db.execute("UPDATE sessions SET reauth_at = ?", (time.time() - 200,))   # inside 5 min, not 2
    assert post(portal, c, "/api/mail-apps/password", {}).data["step_up"] is True
    portal.db.execute("UPDATE sessions SET reauth_at = ?", (time.time(),))
    fake.reply = (200, {"username": "me@proton.example", "password": "GEN-pw_123"})
    r = post(portal, c, "/api/mail-apps/password", {})
    assert r.status == 200 and r.data == {"username": "me@proton.example", "password": "GEN-pw_123"}
    assert r.getheader("Cache-Control") == "no-store"
    assert fake.seen[-1][0] == "/app-password"
    assert ("mail apps: password shown", "me@proton.example", "ok") in audit(portal)
    shown = [n for n in requests(portal) if n.startswith("mail_apps_shown.")]
    assert len(shown) == 1 and "secret=mail_apps_shown\naction=shown\n" in (portal.tmp / "req" / shown[0]).read_text()
    assert all("GEN-pw_123" not in str(row) for row in portal.db.all("SELECT * FROM audit"))


def test_password_refusals_in_plain_words(portal, claimed, fake):
    _, c = claimed
    turned_on(portal)
    for code, words in ((404, "no saved password"), (409, "Try again in a minute"), (429, "too many times")):
        fake.reply = (code, {"error": "x"})
        r = post(portal, c, "/api/mail-apps/password", {})
        assert r.status == code and words in r.data["error"], r.data
    fake.reply = (200, {"username": "me@proton.example", "password": "bad\x07"})
    assert post(portal, c, "/api/mail-apps/password", {}).status == 503
    assert ("mail apps: password shown", "", "refused") in audit(portal)
