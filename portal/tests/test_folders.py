"""Folders page API (docs/folder-rules.md): folder-rules.yaml written for the
analyzer, step-up where mail can move, Log badges, Move back, bulk move-back."""
import json

import yaml

from portal._analyzer import folders as F
from test_analyzer_pages import store_mod  # noqa: F401 - fixture
from test_api import expire_step_up, get, post


def rules_file(portal):
    return yaml.safe_load((portal.tmp / "pc" / F.FILE_NAME).read_text())["rules"]


def test_add_edit_switch_on_and_delete(portal, claimed):
    _, c = claimed
    d = get(portal, c, "/api/folders").data
    assert d["rules"] == [] and d["limits"] == {"per_day": 300, "per_folder_hour": 30} and d["max_rules"] == 20
    r = post(portal, c, "/api/folders/add", {"folder": "Receipts", "describe": "Receipts from shops."})
    assert r.status == 200
    rid = r.data["id"]
    (rule,) = rules_file(portal)
    assert rule["state"] == "log" and rule["folder"] == "Receipts" and rule["id"] == rid
    got = F.load(str(portal.tmp / "pc"), ("AI-Review", "AI-Quarantine"))      # the analyzer's own loader
    assert not got.problems and got.rules[0].state == "log"

    for bad, why in ((("Trash", "x x x"), "system folder"), (("receipts", "Again"), "already a rule"),
                     (("A/B/C", "x x x"), "levels"), (("Shop", "ab"), "3 to 300")):
        r = post(portal, c, "/api/folders/add", {"folder": bad[0], "describe": bad[1]})
        assert r.status == 400 and why in r.data["error"], (bad, r.data)

    r = post(portal, c, "/api/folders/update", {"id": rid, "describe": "Receipts and orders.", "min_confidence": 90,
                                               "only_senders": ["gmail.com"], "always_senders": []})
    assert r.status == 400 and "free-mail" in r.data["error"]
    r = post(portal, c, "/api/folders/update", {"id": rid, "describe": "Receipts and orders.", "min_confidence": 90,
                                               "only_senders": ["*.Shop.example"], "always_senders": ["a@gmail.com"]})
    assert r.status == 200 and set(r.data["changed"]) == {"describe", "min_confidence", "only_senders", "always_senders"}
    (rule,) = rules_file(portal)
    assert rule["only_senders"] == ["*.shop.example"] and rule["min_confidence"] == 0.9

    # On: step-up and an explicit confirm.
    assert post(portal, c, "/api/folders/state", {"id": rid, "state": "on"}).status == 400
    assert post(portal, c, "/api/folders/state", {"id": rid, "state": "on", "confirm": True}).status == 200
    assert rules_file(portal)[0]["state"] == "on"
    expire_step_up(portal)
    assert post(portal, c, "/api/folders/state", {"id": rid, "state": "log"}).status == 200   # safe direction
    assert post(portal, c, "/api/folders/state", {"id": rid, "state": "on", "confirm": True}).data["step_up"] is True
    r = post(portal, c, "/api/folders/update", {"id": rid, "describe": "x x x", "min_confidence": 80,
                                               "only_senders": [], "always_senders": []})
    assert r.status == 200                                    # not On: no step-up
    assert post(portal, c, "/api/folders/delete", {"id": rid, "confirm": True}).data["step_up"] is True
    actions = [a[0] for a in portal.db.all("SELECT action FROM audit")]
    assert "folder rules: added (log only)" in actions and "folder rules: on" in actions


def test_editing_an_on_rule_needs_step_up_and_restarts_since(portal, claimed):
    _, c = claimed
    rid = post(portal, c, "/api/folders/add", {"folder": "News", "describe": "Newsletters"}).data["id"]
    post(portal, c, "/api/folders/state", {"id": rid, "state": "on", "confirm": True})
    since = rules_file(portal)[0]["since"]
    with open(portal.tmp / "pc" / F.FILE_NAME) as f:
        raw = yaml.safe_load(f)
    raw["rules"][0]["since"] = since - 100
    (portal.tmp / "pc" / F.FILE_NAME).write_text(yaml.safe_dump(raw))
    body = {"id": rid, "describe": "Newsletters I signed up for", "min_confidence": 80,
            "only_senders": [], "always_senders": []}
    assert post(portal, c, "/api/folders/update", body).status == 200
    assert rules_file(portal)[0]["since"] >= since
    expire_step_up(portal)
    assert post(portal, c, "/api/folders/update", body).data["step_up"] is True


def test_limits(portal, claimed):
    _, c = claimed
    assert post(portal, c, "/api/folders/limits", {"per_day": 100, "per_folder_hour": 10}).status == 200
    saved = yaml.safe_load((portal.tmp / "pc" / "settings.yaml").read_text())["limits"]
    assert saved["max_sorts_per_day"] == 100 and saved["max_sorts_per_folder_hour"] == 10
    assert post(portal, c, "/api/folders/limits", {"per_day": 100, "per_folder_hour": 0}).status == 400
    expire_step_up(portal)
    assert post(portal, c, "/api/folders/limits", {"per_day": 1, "per_folder_hour": 1}).data["step_up"] is True


def test_twenty_rules_at_most(portal, claimed):
    _, c = claimed
    for i in range(20):
        assert post(portal, c, "/api/folders/add", {"folder": f"F{i}", "describe": "Some mail"}).status == 200
    r = post(portal, c, "/api/folders/add", {"folder": "F20", "describe": "Some mail"})
    assert r.status == 400 and "up to 20" in r.data["error"]


def test_log_shows_sorts_and_moves_back(claimed, store_mod):  # noqa: F811
    portal, c = claimed
    rid = post(portal, c, "/api/folders/add", {"folder": "Receipts", "describe": "Receipts"}).data["id"]
    st = store_mod.Store(str(portal.tmp / "analyzer" / "analyzer.db"))
    R = store_mod.Record
    sorted_id = st.add(R("INBOX:1:5", "live", "keep", "model_keep", "x", "orders@shop.example", "shop.example",
                         "Your order", "legitimate", 0.9, sort_rule=rid, sort_folder="Receipts", sort_state="on",
                         sort_explain="The AI matched this folder's description (92%)."))
    st.add_move(sorted_id, "sort", "INBOX", "Folders/Receipts", 9, 3, True)
    held_id = st.add(R("INBOX:1:6", "live", "keep", "model_keep", "x", "x@y.example", "y.example", "Hi",
                       "legitimate", 0.9, sort_rule=rid, sort_folder="Receipts", sort_state="held",
                       sort_explain="Stayed in Inbox: sender not verified."))
    rows = {r["id"]: r for r in get(portal, c, "/api/log").data["rows"]}
    assert rows[sorted_id]["sort"]["state"] == "sorted" and rows[sorted_id]["sort"]["can_move_back"] is True
    assert rows[held_id]["sort"] == {"folder": "Receipts", "state": "held", "moved_back": False,
                                     "can_move_back": False, "explain": "Stayed in Inbox: sender not verified."}
    d = get(portal, c, "/api/log?folder=Receipts").data
    assert d["folders"] == ["Receipts"] and len(d["rows"]) == 2
    assert get(portal, c, "/api/log?folder=Other").data["rows"] == []

    assert post(portal, c, "/api/log/move-back", {"id": held_id}).status == 409
    expire_step_up(portal)                                    # the safe direction: no step-up
    assert post(portal, c, "/api/log/move-back", {"id": sorted_id}).status == 200
    lines = [json.loads(x) for x in (portal.tmp / "pc" / "feedback.jsonl").read_text().splitlines()]
    assert lines[-1]["label"] == "inbox" and lines[-1]["message_key"] == "INBOX:1:5"

    # Bulk move-back: a count first, then step-up; the rule goes off before the request.
    r = post(portal, c, "/api/folders/unsort-count", {"id": rid, "days": 7})
    assert r.data == {"count": 1, "folder": "Receipts"}
    assert post(portal, c, "/api/folders/unsort", {"id": rid, "days": 7, "confirm": True}).data["step_up"] is True
    portal.db.execute("UPDATE sessions SET reauth_at = strftime('%s','now')")
    assert post(portal, c, "/api/folders/unsort", {"id": rid, "days": 5, "confirm": True}).status == 400
    assert post(portal, c, "/api/folders/unsort", {"id": rid, "days": 7, "confirm": True}).status == 200
    assert rules_file(portal)[0]["state"] == "off"
    req = F.load_undo(str(portal.tmp / "pc"))
    assert (req.rule_id, req.folder, req.days) == (rid, "Receipts", 7)
