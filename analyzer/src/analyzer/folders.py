"""Folder rules: your own folders, filled from plain-English rules (docs/folder-rules.md).

The portal writes ``<portal_dir>/folder-rules.yaml``; the analyzer and the IMAP
proxy each read and validate it for themselves, every time they use it:

    version: 1
    rules:
      - id: f_3k9x2m
        folder: Receipts
        describe: Receipts, order confirmations and shipping updates from shops.
        state: log            # off | log | on
        since: 1765300000     # when it was last switched to log or on, or edited
        min_confidence: 0.8
        only_senders: []      # a@b.com, example.com (that domain only) or *.example.com
        always_senders: []

Every failure means "off": a file that can't be read safely turns every rule
off, and a rule with any invalid field is off. The IMAP name of a rule's
folder is only ever ``Folders/<name>``. Names are one or two levels, each
checked against the same pattern as the analyzer's own folders, and never a
system folder or one of the analyzer's own (compared case-insensitively).
Free-mail and shared sending domains can only be entered as exact addresses.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field

import yaml

from .lists import shared_domain

# Also used for the analyzer's own folders (config.py). This file imports only
# lists.py, so the portal can vendor it and validate exactly the same way.
FOLDER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,59}")
RESERVED_FOLDERS = {"inbox", "trash", "spam", "junk", "sent", "drafts", "all mail", "archive", "starred",
                    "folders", "labels"}

FILE_NAME = "folder-rules.yaml"
UNDO_FILE = "sort-undo.json"
MAX_BYTES = 64 * 1024
MAX_RULES = 20
MAX_DESCRIBE = 300
MAX_SENDERS = 50
STATES = ("off", "log", "on")
DEFAULT_MIN_CONFIDENCE = 0.8
ANALYZER_FOLDERS = frozenset({"ai-review", "ai-quarantine", "ai-digest"})
UNDO_DAYS = (1, 7, 30)
UNDO_MAX = 500

_ID_RE = re.compile(r"f_[a-z0-9]{6,16}")
_ADDRESS_RE = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+)")
_DOMAIN_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+")
# The model must never see text that looks like the untrusted-email markers.
_MARKER_RE = re.compile(r"<<<|>>>|UNTRUSTED_EMAIL", re.IGNORECASE)


class RuleError(ValueError):
    """Why a rule (or one of its fields) can't be used. Plain words, for the portal."""


@dataclass(frozen=True)
class Sender:
    kind: str     # address | domain | subdomains
    value: str

    def matches(self, addr: str, domain: str) -> bool:
        if self.kind == "address":
            return bool(addr) and addr == self.value
        if self.kind == "domain":
            return bool(domain) and domain == self.value
        return bool(domain) and (domain == self.value or domain.endswith("." + self.value))

    def __str__(self) -> str:
        return f"*.{self.value}" if self.kind == "subdomains" else self.value


@dataclass(frozen=True)
class Rule:
    id: str
    folder: str
    describe: str
    state: str
    since: int
    min_confidence: float = DEFAULT_MIN_CONFIDENCE
    only_senders: tuple[Sender, ...] = ()
    always_senders: tuple[Sender, ...] = ()

    @property
    def mailbox(self) -> str:
        return mailbox(self.folder)

    def allows_sender(self, addr: str, domain: str) -> bool:
        return not self.only_senders or any(s.matches(addr, domain) for s in self.only_senders)

    def always(self, addr: str, domain: str) -> bool:
        return any(s.matches(addr, domain) for s in self.always_senders)


@dataclass
class Rules:
    rules: tuple[Rule, ...] = ()
    problems: list[str] = field(default_factory=list)

    @property
    def active(self) -> tuple[Rule, ...]:
        """Rules the model is asked about: Log only and On."""
        return tuple(r for r in self.rules if r.state in ("log", "on"))

    def by_id(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)

    def on_mailboxes(self) -> frozenset[str]:
        return frozenset(r.mailbox for r in self.rules if r.state == "on")

    def mailboxes(self) -> frozenset[str]:
        return frozenset(r.mailbox for r in self.rules)


def mailbox(folder: str) -> str:
    return f"Folders/{folder}"


def check_folder(name: object, extra_reserved: tuple[str, ...] = ()) -> str:
    """The folder name, or RuleError. One or two levels, nothing reserved."""
    if not isinstance(name, str):
        raise RuleError("the folder name is missing")
    name = name.strip()
    if name.startswith("Folders/"):
        name = name[len("Folders/"):]
    parts = name.split("/")
    if not 1 <= len(parts) <= 2 or any(not FOLDER_NAME.fullmatch(p) or p != p.strip() for p in parts):
        raise RuleError("use letters, digits, spaces, - _ or ., one or two levels such as Shopping/Receipts")
    reserved = RESERVED_FOLDERS | ANALYZER_FOLDERS | {r.lower() for r in extra_reserved}
    if any(p.lower() in reserved for p in parts) or name.lower() in reserved:
        raise RuleError("that is a system folder or one of the analyzer's own")
    return name


def check_mailbox(name: str, extra_reserved: tuple[str, ...] = ()) -> bool:
    """True for an IMAP name the proxy may treat as a sort folder: Folders/<valid name>."""
    if not name.startswith("Folders/"):
        return False
    try:
        return mailbox(check_folder(name[len("Folders/"):], extra_reserved)) == name
    except RuleError:
        return False


def check_describe(text: object) -> str:
    if not isinstance(text, str):
        raise RuleError("the description is missing")
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(_MARKER_RE.sub(" ", text).split())
    if not 3 <= len(text) <= MAX_DESCRIBE:
        raise RuleError(f"describe the mail for this folder in 3 to {MAX_DESCRIBE} characters")
    return text


def parse_sender(raw: object) -> Sender:
    if not isinstance(raw, str):
        raise RuleError("a sender must be text")
    v = raw.strip().lower().rstrip(".")
    if "@" in v:
        if not _ADDRESS_RE.fullmatch(v):
            raise RuleError(f"{v[:80]} is not an email address")
        return Sender("address", v)
    kind = "domain"
    if v.startswith("*."):
        kind, v = "subdomains", v[2:]
    if not _DOMAIN_RE.fullmatch(v) or len(v) > 253:
        raise RuleError(f"{v[:80]} is not a domain or address")
    if shared_domain(v):
        raise RuleError(f"{v} is a free-mail or shared sending domain that anyone can send from; "
                        "add exact addresses instead")
    return Sender(kind, v)


def _senders(raw: object, what: str) -> tuple[Sender, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > MAX_SENDERS:
        raise RuleError(f"{what}: a list of at most {MAX_SENDERS} senders")
    out: list[Sender] = []
    for item in raw:
        s = parse_sender(item)
        if s not in out:
            out.append(s)
    return tuple(out)


def parse_rule(raw: object, extra_reserved: tuple[str, ...] = ()) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError("not a rule")
    rid = raw.get("id")
    if not isinstance(rid, str) or not _ID_RE.fullmatch(rid):
        raise RuleError("the rule has no valid id")
    state = raw.get("state", "off")
    if state not in STATES:
        raise RuleError("state must be off, log or on")
    since = raw.get("since", 0)
    if isinstance(since, bool) or not isinstance(since, int) or since < 0:
        raise RuleError("since must be a time")
    if state != "off" and since <= 0:
        raise RuleError("a rule that is on or log only needs the time it was switched on")
    conf = raw.get("min_confidence", DEFAULT_MIN_CONFIDENCE)
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not 0.5 <= float(conf) <= 1.0:
        raise RuleError("min_confidence must be between 0.5 and 1")
    return Rule(rid, check_folder(raw.get("folder"), extra_reserved), check_describe(raw.get("describe")),
                state, since, float(conf), _senders(raw.get("only_senders"), "only_senders"),
                _senders(raw.get("always_senders"), "always_senders"))


def read_small(path: str, max_bytes: int) -> bytes | None:
    """A small regular file opened without following links; None when missing; OSError when unsafe."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise OSError("not a small regular file")
        data = os.read(fd, max_bytes + 1)
        if len(data) > max_bytes:
            raise OSError("too large")
        return data
    finally:
        os.close(fd)


def load(portal_dir: str, extra_reserved: tuple[str, ...] = ()) -> Rules:
    """The rules, validated. Never raises: anything wrong turns rules off."""
    if not portal_dir:
        return Rules()
    try:
        data = read_small(os.path.join(portal_dir, FILE_NAME), MAX_BYTES)
    except OSError:
        return Rules((), [f"{FILE_NAME} can't be read safely, so every folder rule is off"])
    if data is None:
        return Rules()
    try:
        obj = yaml.safe_load(data.decode("utf-8")) or {}
    except (UnicodeDecodeError, yaml.YAMLError):
        return Rules((), [f"{FILE_NAME} is not valid, so every folder rule is off"])
    if not isinstance(obj, dict) or obj.get("version", 1) != 1 or not isinstance(obj.get("rules", []), list):
        return Rules((), [f"{FILE_NAME} is not a version 1 rules file, so every folder rule is off"])
    rules: list[Rule] = []
    problems: list[str] = []
    seen_ids: set[str] = set()
    seen_folders: set[str] = set()
    for i, raw in enumerate(obj.get("rules") or []):
        if len(rules) >= MAX_RULES:
            problems.append(f"more than {MAX_RULES} folder rules; the rest are off")
            break
        try:
            r = parse_rule(raw, extra_reserved)
        except RuleError as e:
            problems.append(f"folder rule {i + 1}: {e}; it is off")
            continue
        if r.id in seen_ids or r.folder.lower() in seen_folders:
            problems.append(f"folder rule {i + 1}: the same id or folder as another rule; it is off")
            continue
        seen_ids.add(r.id)
        seen_folders.add(r.folder.lower())
        rules.append(r)
    return Rules(tuple(rules), problems)


@dataclass(frozen=True)
class UndoRequest:
    rule_id: str
    folder: str
    days: int
    ts: int


def load_undo(portal_dir: str, extra_reserved: tuple[str, ...] = ()) -> UndoRequest | None:
    """The portal's "move back everything this rule sorted" request, or None."""
    if not portal_dir:
        return None
    try:
        data = read_small(os.path.join(portal_dir, UNDO_FILE), 4096)
        if data is None:
            return None
        obj = json.loads(data.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    rid, days, ts = obj.get("rule_id"), obj.get("days"), obj.get("ts")
    if not isinstance(rid, str) or not _ID_RE.fullmatch(rid) or days not in UNDO_DAYS:
        return None
    if isinstance(ts, bool) or not isinstance(ts, int) or ts <= 0:
        return None
    try:
        folder = check_folder(obj.get("folder"), extra_reserved)
    except RuleError:
        return None
    return UndoRequest(rid, folder, days, ts)
