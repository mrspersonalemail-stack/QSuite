"""Independent security observation, durable state and load-aware scanning."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import ipaddress
from itertools import chain, islice
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import threading
import time
import uuid

from .config import Settings, load
from .db import redact
from .protocols import PROTOCOLS, classify_login, correlate, notification

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
 id TEXT PRIMARY KEY,ts INTEGER NOT NULL,protocol TEXT NOT NULL,level INTEGER NOT NULL,
 source TEXT,username TEXT,session TEXT,fingerprint TEXT,attributed INTEGER NOT NULL DEFAULT 0,
 confirmed_hostile INTEGER NOT NULL DEFAULT 0,summary TEXT NOT NULL,evidence TEXT NOT NULL,incident TEXT);
CREATE INDEX IF NOT EXISTS event_time ON events(ts);
CREATE INDEX IF NOT EXISTS event_session ON events(session,ts);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,ts INTEGER NOT NULL,level INTEGER NOT NULL,
 protocol TEXT NOT NULL,summary TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open');
CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,ts INTEGER NOT NULL,kind TEXT NOT NULL,
 status TEXT NOT NULL,detections INTEGER NOT NULL DEFAULT 0,summary TEXT);
CREATE TABLE IF NOT EXISTS baseline(path TEXT PRIMARY KEY,sha256 TEXT NOT NULL,mode INTEGER NOT NULL,uid INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,level INTEGER NOT NULL,payload TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0,next_attempt INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS risk(session TEXT PRIMARY KEY,updated INTEGER NOT NULL,score INTEGER NOT NULL,
 level INTEGER NOT NULL,containment_eligible INTEGER NOT NULL,source TEXT);
"""


class SecurityStore:
    def __init__(self, settings: Settings):
        self.settings, self.path = settings, settings.security_database

    @contextlib.contextmanager
    def connect(self, read_only=False, *, connection=None):
        if connection is not None:
            yield connection
            return
        c = sqlite3.connect(f"file:{self.path}?mode=ro" if read_only else self.path, uri=read_only, timeout=5)
        c.row_factory = sqlite3.Row
        if not read_only:
            c.execute("PRAGMA synchronous=FULL")
        try:
            yield c
            if not read_only:
                c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise ValueError("security database cannot be a symlink")
        with self.connect() as c:
            if c.execute("PRAGMA user_version").fetchone()[0] > 1:
                raise ValueError("unsupported security schema")
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
            c.execute("PRAGMA user_version=1")
        os.chmod(self.path, 0o600)

    def get(self, key, default=None, *, connection=None):
        with self.connect(connection=connection) as c:
            row = c.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key, value, *, connection=None):
        with self.connect(connection=connection) as c:
            c.execute(
                "INSERT INTO state VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value)),
            )

    def record(
        self,
        protocol: str,
        summary: str,
        *,
        source=None,
        username=None,
        session=None,
        fingerprint=None,
        attributed=False,
        confirmed_hostile=False,
        evidence=None,
        level=None,
        timestamp=None,
        connection=None,
    ):
        if protocol not in PROTOCOLS:
            raise ValueError("unknown protocol")
        if source:
            source = str(ipaddress.ip_address(source))
        queued_at, identifier = int(time.time()), uuid.uuid4().hex
        now = queued_at if timestamp is None else timestamp
        level = PROTOCOLS[protocol].level if level is None else level
        if not 0 <= level <= 5:
            raise ValueError("invalid severity")
        clean_summary = redact(summary, 1000)
        # Structured evidence uses a small explicit vocabulary. Never attach journal bodies or arbitrary fields.
        allowed = {
            "country",
            "continent",
            "lookup",
            "path",
            "sha256",
            "scanner",
            "detection",
            "pid",
            "source_port",
            "failures",
            "condition",
        }
        safe_evidence = {k: redact(str(v), 256) for k, v in (evidence or {}).items() if k in allowed}
        incident = uuid.uuid4().hex if level >= 2 else None
        with self.connect(connection=connection) as c:
            c.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    identifier,
                    now,
                    protocol,
                    level,
                    source,
                    username,
                    session,
                    fingerprint,
                    int(attributed),
                    int(confirmed_hostile),
                    clean_summary,
                    json.dumps(safe_evidence),
                    incident,
                ),
            )
            if incident:
                c.execute(
                    "INSERT INTO incidents(id,ts,level,protocol,summary) VALUES(?,?,?,?,?)",
                    (incident, now, level, protocol, clean_summary),
                )
            if session:
                related = [
                    dict(row)
                    for row in c.execute(
                        "SELECT protocol,source,session,attributed,confirmed_hostile FROM events WHERE session=? AND ts>=?",
                        (session, now - 900),
                    )
                ]
                risk = correlate(related, self.settings.security.risk_weights)
                c.execute(
                    "INSERT INTO risk VALUES(?,?,?,?,?,?) ON CONFLICT(session) DO UPDATE SET updated=excluded.updated,score=excluded.score,level=excluded.level,containment_eligible=excluded.containment_eligible,source=excluded.source",
                    (
                        session,
                        now,
                        risk["score"],
                        risk["level"],
                        int(risk["containment_eligible"]),
                        risk["source"],
                    ),
                )
            policy = notification(level, self.settings.security.owner_mention)
            if policy.pop("send"):
                payload = {
                    **policy,
                    "embeds": [
                        {
                            "title": f"QSecurity · {protocol} · L{level}",
                            "description": clean_summary,
                            "color": [0x45BA87, 0x6EB7FF, 0xF4BF55, 0xF17A47, 0xEC4B65, 0xBD68F5][level],
                            "timestamp": dt.datetime.fromtimestamp(now, dt.timezone.utc).isoformat(),
                            "footer": {
                                "text": f"Incident {incident or 'none'} · Evidence, not geography, determines response"
                            },
                        }
                    ],
                }
                c.execute(
                    "INSERT INTO outbox(id,level,payload,next_attempt) VALUES(?,?,?,?)",
                    (identifier, level, json.dumps(payload), queued_at),
                )
        return {"id": identifier, "incident": incident, "level": level}

    def events(self, read_only=False):
        if not self.path.exists():
            return {"events": [], "state": "not installed"}
        with self.connect(read_only) as c:
            rows = c.execute(
                "SELECT id,ts,protocol,level,source,username,session,fingerprint,attributed,summary,evidence,incident FROM events ORDER BY ts DESC,rowid DESC LIMIT 100"
            ).fetchall()
        return {"events": [dict(row) for row in rows]}

    def incidents(self, read_only=False):
        if not self.path.exists():
            return {"incidents": [], "state": "not installed"}
        with self.connect(read_only) as c:
            rows = c.execute("SELECT * FROM incidents ORDER BY ts DESC LIMIT 100").fetchall()
        return {"incidents": [dict(row) for row in rows]}

    def summary(self, read_only=False):
        if not self.path.exists():
            return {
                "state": "not installed",
                "level": None,
                "webhook_configured": False,
                "scanner": "unknown",
            }
        with self.connect(read_only) as c:
            level = (
                c.execute(
                    "SELECT max(level) FROM incidents WHERE status IN ('open','investigating')"
                ).fetchone()[0]
                or 0
            )
            scans = c.execute(
                "SELECT id,ts,kind,status,detections,summary FROM scans ORDER BY ts DESC LIMIT 10"
            ).fetchall()
            count = c.execute("SELECT count(*) FROM baseline").fetchone()[0]
            links = c.execute("SELECT value FROM state WHERE key='baseline_links'").fetchone()
            if links:
                count += len(json.loads(links[0]))
            risk = [dict(row) for row in c.execute("SELECT * FROM risk ORDER BY updated DESC LIMIT 50")]
        return {
            "state": "observing",
            "level": level,
            "enforcement": "disabled",
            "webhook_configured": self.webhook_path().is_file(),
            "scanner": "installed"
            if shutil.which("clamdscan") or shutil.which("clamscan")
            else "unavailable",
            "scans": [dict(r) for r in scans],
            "baseline_files": count,
            "geography": "UNKNOWN: no lookup dataset configured",
            "automatic_bans": False,
            "lockdown_available": False,
            "risk": risk,
        }

    def webhook_path(self):
        return Path(self.settings.secret_dir) / "security-webhook"

    def deliver(self):
        path = self.webhook_path()
        if not path.is_file():
            # Do not accumulate hundreds of unsendable notifications in unconfigured installations.
            with self.connect() as c:
                c.execute("DELETE FROM outbox WHERE next_attempt<?", (int(time.time()) - 86400,))
            return
        metadata = path.stat()
        if path.is_symlink() or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise ValueError("security webhook must be root-owned 0600")
        url = path.read_text().strip()
        if not re.fullmatch(r"https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+", url):
            raise ValueError("invalid webhook provider URL")
        import httpx

        with self.connect() as c:
            rows = c.execute(
                "SELECT id,payload,attempts FROM outbox WHERE next_attempt<=? ORDER BY next_attempt LIMIT 5",
                (int(time.time()),),
            ).fetchall()
        for row in rows:
            try:
                with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
                    with client.stream("POST", url, json=json.loads(row["payload"])) as response:
                        delivered = response.status_code in {200, 204}
            except httpx.HTTPError:
                delivered = False
            with self.connect() as c:
                if delivered:
                    c.execute("DELETE FROM outbox WHERE id=?", (row["id"],))
                elif row["attempts"] >= 7:
                    c.execute("DELETE FROM outbox WHERE id=?", (row["id"],))
                else:
                    c.execute(
                        "UPDATE outbox SET attempts=attempts+1,next_attempt=? WHERE id=?",
                        (int(time.time()) + min(3600, 30 * 2 ** row["attempts"]), row["id"]),
                    )

    def prune(self):
        now = int(time.time())
        with self.connect() as c:
            c.execute("DELETE FROM events WHERE ts<?", (now - 90 * 86400,))
            c.execute(
                "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY ts DESC LIMIT 20000)"
            )
            c.execute("DELETE FROM scans WHERE ts<?", (now - 90 * 86400,))
            c.execute(
                "DELETE FROM incidents WHERE ts<? AND status IN ('resolved','false_positive')",
                (now - 180 * 86400,),
            )
            c.execute("DELETE FROM outbox WHERE next_attempt<?", (now - 86400,))
            c.execute("DELETE FROM risk WHERE updated<?", (now - 86400,))
            c.execute(
                "DELETE FROM outbox WHERE id NOT IN (SELECT id FROM outbox ORDER BY next_attempt DESC LIMIT 500)"
            )


def baseline(settings: Settings, update=False):
    store, files, links = SecurityStore(settings), {}, {}
    link_values = {}
    for value in settings.security.protected_roots:
        root = Path(value)
        candidates = chain([root], root.rglob("*"))
        for path in candidates:
            name = str(path)
            try:
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    links[name] = (os.readlink(path), stat.S_IMODE(info.st_mode), info.st_uid)
                    link_values[name] = [*links[name], info.st_dev, info.st_ino, info.st_ctime_ns]
                    if path == root:
                        info = root.stat()
                if stat.S_ISREG(info.st_mode) and info.st_size <= 8 * 1024 * 1024:
                    files[name] = (hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(info.st_mode), info.st_uid)
            except (FileNotFoundError, NotADirectoryError):
                pass
            if len(files) + len(links) > 5000:
                raise ValueError("protected baseline exceeds file limit")
    if update:
        count = len(files) + len(links)
        with store.connect() as c:
            c.execute("DELETE FROM baseline")
            c.executemany("INSERT INTO baseline VALUES(?,?,?,?)", [(p, *v) for p, v in files.items()])
            c.execute(
                "INSERT INTO state VALUES('baseline_links',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(links),),
            )
            c.execute("DELETE FROM state WHERE key='baseline_pending_links'")
        store.record(
            "ALLCLEAR", "Operator approved integrity baseline", evidence={"condition": f"{count} files"}
        )
        store.set("integrity_changes", {})
        return {"approved_files": count}
    with store.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        previous = {
            row["path"]: (row["sha256"], row["mode"], row["uid"])
            for row in c.execute("SELECT * FROM baseline")
        }
        approved_links = c.execute("SELECT value FROM state WHERE key='baseline_links'").fetchone()
        if not previous and approved_links is None:
            return {"state": "baseline approval required", "changes": []}
        pending = set()
        pending_links = {}
        previous_links = {}
        if approved_links is None:
            pending_links = store.get("baseline_pending_links", connection=c)
            if pending_links is None:
                pending_links = link_values
                pending_paths = sorted(pending_links)
                if pending_paths:
                    sample = ", ".join(json.dumps(path)[:140] for path in pending_paths[:5])
                    store.record(
                        "RAVEN",
                        f"{len(pending_paths)} existing symbolic links need baseline approval. Paths include {sample}",
                        connection=c,
                    )
                store.set("baseline_pending_links", pending_links, connection=c)
            elif isinstance(pending_links, list):
                # The old list proves the notice ran, but has no values to compare.
                pending_links = dict.fromkeys(pending_links)
            pending = {p for p in pending_links.keys() & link_values.keys() if pending_links[p] == link_values[p]}
        else:
            previous_links = {p: tuple(v) for p, v in json.loads(approved_links[0]).items()}
    changes = {p for p in previous.keys() | files.keys() if previous.get(p) != files.get(p)}
    changes.update(p for p in (previous_links.keys() | links.keys()) - pending if previous_links.get(p) != links.get(p))
    changes.update(pending_links.keys() - pending)
    already = store.get("integrity_changes", {})
    current = {}
    for p in changes:
        file_value = files.get(p)
        link_value = (None, *links[p]) if p in links and p not in pending else None
        if link_value and p in pending_links:
            link_value = (None, *link_values[p])
        signature = str((file_value, link_value) if file_value and link_value else file_value or link_value or "missing")
        current[p] = signature
        if already.get(p) != signature:
            name = "ANCHOR" if "/ssh/" in p or "sudoers" in p else "RAVEN" if "/systemd/" in p else "FORGE"
            evidence = {"path": p}
            digest = file_value[0] if file_value else None if link_value else "missing"
            if digest is not None:
                evidence["sha256"] = digest
            store.record(
                name,
                "Protected configuration differs from approved baseline; legitimacy unconfirmed",
                evidence=evidence,
            )
    store.set("integrity_changes", current)
    changes = sorted(pending.union(changes))
    return {"state": "changed" if changes else "matches", "changes": changes[:100]}


SSH_SENDERS = ("sshd", "sshd-session", "sshd-auth")
SSH_METHOD = r"(?:password|publickey|keyboard-interactive(?:/pam)?|hostbased|gssapi-with-mic|none)"
SSH_PEER = r" from ([0-9a-fA-F:.]+) port ([0-9]+) ssh2"
SSH_FINGERPRINT = r"(?:SHA256:[A-Za-z0-9+/]+|MD5:(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2})"
SSH_KEY = rf"(?:: [A-Za-z0-9-]+ ({SSH_FINGERPRINT})(?: ID .* \(serial [0-9]+\) CA [A-Za-z0-9-]+ {SSH_FINGERPRINT})?)?"
SUCCESS = re.compile(rf"Accepted {SSH_METHOD} for (.*?){SSH_PEER}{SSH_KEY}")
SUCCESS_LAST = re.compile(rf"Accepted {SSH_METHOD} for (.*){SSH_PEER}{SSH_KEY}")
FAILED = re.compile(rf"Failed {SSH_METHOD} for (?:invalid user )?(.*){SSH_PEER}{SSH_KEY}(?: \[preauth\])?")
REPEATED = re.compile(r"message repeated ([1-9][0-9]{0,8}) times: \[ ?(.*)\]")


def ingest_ssh(store: SecurityStore, entry: dict, *, connection=None):
    message = entry.get("MESSAGE", "")
    # Avoid accepting unrelated application's messages as SSH evidence.
    # SYSLOG_IDENTIFIER alone is forgeable with logger -t. Journald's trusted UID/comm are required.
    if str(entry.get("_UID")) != "0" or entry.get("_COMM") not in SSH_SENDERS:
        return
    if not isinstance(message, str):
        return
    repeated = REPEATED.fullmatch(message)
    count = 1
    if repeated:
        count, message = int(repeated[1]), repeated[2]
    match = SUCCESS.fullmatch(message)
    accepted = match is not None
    if not accepted:
        match = FAILED.fullmatch(message)
    if match is None:
        return
    username, source, port, fingerprint = match.groups()
    try:
        source = str(ipaddress.ip_address(source))
    except ValueError:
        return
    if accepted:
        username = "".join(c if c.isprintable() else "\ufffd" for c in redact(username, 256))
        protocol = classify_login(source, None, None, store.settings.security)
        if protocol.name == "HOMEGUARD" and SUCCESS_LAST.fullmatch(message).start(2) != match.start(2):
            # A username can also contain a peer and the start of a certificate trailer.
            source, username, port, fingerprint = None, None, None, None
            protocol = classify_login(None, None, None, store.settings.security)
        session = f"ssh:{entry.get('_BOOT_ID', 'unknown')}:{entry.get('_PID', 'unknown')}:{entry.get('__REALTIME_TIMESTAMP', 'unknown')}"
        store.record(
            protocol.name,
            protocol.description,
            source=source,
            username=username,
            fingerprint=fingerprint,
            session=session,
            attributed=source is not None,
            evidence={"lookup": "UNKNOWN", "source_port": port or "UNKNOWN", "pid": entry.get("_PID", "UNKNOWN")},
            connection=connection,
        )
        return
    timestamp = entry.get("__REALTIME_TIMESTAMP")
    if not isinstance(timestamp, str) or not re.fullmatch(r"[0-9]{1,18}", timestamp):
        return
    now = int(timestamp) // 1_000_000
    if now <= 0:
        return
    clock = int(time.time())
    if now > clock + 300:
        now = clock
    with store.connect(connection=connection) as c:
        if connection is None:
            c.execute("BEGIN IMMEDIATE")
        state = store.get("failures", {}, connection=c)
        state = {key: item for key, item in state.items() if item["start"] > now - 300}
        value = state.setdefault(source, {"start": now, "count": 0})
        value["start"] = min(value["start"], now)
        previous_count = value["count"]
        value["count"] += count
        if previous_count < 10 <= value["count"]:
            store.record(
                "SIEGE",
                "Ten authentication failures from one source in five minutes; Fail2ban owns network enforcement",
                source=source,
                evidence={"failures": value["count"]},
                timestamp=now,
                connection=c,
            )
        store.set("failures", dict(list(state.items())[-1000:]), connection=c)


def collect_ssh_journal(store: SecurityStore, cursor):
    argv = [
        "/usr/bin/journalctl",
        *(f"--identifier={name}" for name in SSH_SENDERS),
        "-o",
        "json",
        "--no-pager",
        "--output-fields=MESSAGE,_UID,_COMM,_BOOT_ID,_PID",
    ]
    argv += ["-n", "1000", "--after-cursor", cursor] if cursor else ["--since", "5 minutes ago"]
    try:
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as journal:  # noqa: S603
            timed_out = threading.Event()
            progressed = False

            def kill_on_timeout():
                if journal.poll() is None:
                    timed_out.set()
                    journal.kill()

            timeout = threading.Timer(10, kill_on_timeout)
            timeout.start()
            try:
                while page := list(islice(journal.stdout, 1000)):
                    for line in page:
                        try:
                            entry = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(entry, dict):
                            continue
                        next_cursor = entry.get("__CURSOR")
                        if not isinstance(next_cursor, str) or not next_cursor or next_cursor == cursor:
                            continue
                        with store.connect() as c:
                            c.execute("BEGIN IMMEDIATE")
                            if store.get("journal_cursor", connection=c) != cursor:
                                # Another observer already advanced this journal stream.
                                return True
                            c.execute("SAVEPOINT journal_entry")
                            try:
                                ingest_ssh(store, entry, connection=c)
                            except (ValueError, TypeError):
                                c.execute("ROLLBACK TO journal_entry")
                            c.execute("RELEASE journal_entry")
                            store.set("journal_cursor", next_cursor, connection=c)
                        cursor = next_cursor
                        progressed = True
                return journal.wait() == 0 or (timed_out.is_set() and progressed)
            finally:
                timeout.cancel()
                if journal.poll() is None:
                    journal.kill()
    except OSError:
        return False


def observe_once(settings: Settings):
    store = SecurityStore(settings)
    if not collect_ssh_journal(store, store.get("journal_cursor")):
        if not store.get("journal_degraded", False):
            store.record("BLINDSPOT", "SSH journal collection unavailable")
        store.set("journal_degraded", True)
    else:
        store.set("journal_degraded", False)
    baseline(settings)
    store.set("heartbeat", int(time.time()))
    # A separate atomic file lets the read-only watchdog avoid SQLite WAL side effects.
    heartbeat = Path(settings.security_dir) / "heartbeat.json"
    temporary = heartbeat.with_suffix(".new")
    with temporary.open("w") as handle:
        json.dump({"timestamp": int(time.time())}, handle)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.chmod(0o600)
    temporary.replace(heartbeat)
    store.deliver()
    store.prune()


def scan(settings: Settings, kind: str):
    if kind not in {"quick", "full"}:
        raise ValueError("invalid scan kind")
    store = SecurityStore(settings)
    scanner = shutil.which("clamdscan") or shutil.which("clamscan")
    if not scanner:
        store.record("BLINDSPOT", "ClamAV unavailable; malware coverage degraded")
        return {"status": "unavailable", "detections": None}
    roots = settings.security.scan_roots
    if not roots:
        return {"status": "not configured", "detections": None}
    if os.getloadavg()[0] > (os.cpu_count() or 1) * 0.75:
        return {"status": "postponed", "reason": "host load above scan budget"}
    lock = Path(settings.security_dir) / "scan.lock"
    with lock.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "already running"}
        identifier, now = uuid.uuid4().hex, int(time.time())
        with store.connect() as c:
            c.execute("INSERT INTO scans(id,ts,kind,status) VALUES(?,?,?,'running')", (identifier, now, kind))
        from .helper import OperationError, run

        argv = [
            "/usr/bin/nice",
            "-n",
            "19",
            "/usr/bin/ionice",
            "-c",
            "3",
            scanner,
            "--infected",
            "--no-summary",
        ]
        if Path(scanner).name == "clamscan":
            argv += ["--recursive", "--max-filesize=100M", "--max-scansize=400M", "--max-recursion=32"]
        argv += roots

        pending, detections, signature = b"", 0, None

        def collect(chunk):
            nonlocal pending, detections, signature
            lines = (pending + chunk).split(b"\n")
            pending = lines.pop()[-256:]
            for line in lines:
                line = line.removesuffix(b"\r")
                if line.endswith(b" FOUND"):
                    detections += 1
                    if signature is None:
                        match = re.search(rb": ([A-Za-z0-9._-]{1,128}) FOUND$", line)
                        if match:
                            signature = match[1].decode("ascii")

        try:
            result = run(argv, 1800 if kind == "quick" else 7200, on_output=collect)
            if pending:
                collect(b"\n")
            exit_code = result["exit_code"]
            if exit_code not in {0, 1}:
                status = "failed"
            elif detections:
                status = "detections"
            else:
                status = "failed" if exit_code == 1 else "clean"
            summary = "Detection requires quarantine review" if detections else status
            if exit_code == 1 and not detections:
                summary = "Scanner reported detections without a complete result"
        except (OSError, OperationError, subprocess.SubprocessError):
            status, summary = "failed", "Scan interrupted or unavailable"
        # Detection output is not sufficient to safely move a racing live file. Preserve file and record evidence.
        # Quarantine requires a separately implemented, tested openat/O_NOFOLLOW workflow.
        if detections:
            evidence = {"scanner": Path(scanner).name, "detection": str(detections)}
            if signature:
                evidence["condition"] = f"Signature: {signature}"
            store.record(
                "PLAGUE",
                "ClamAV detected malware; source preserved pending protected quarantine review",
                evidence=evidence,
            )
        if status == "failed":
            store.record("BLINDSPOT", "Malware scan failed; coverage incomplete")
        with store.connect() as c:
            c.execute(
                "UPDATE scans SET status=?,detections=?,summary=? WHERE id=?",
                (status, detections, summary, identifier),
            )
        return {"id": identifier, "status": status, "detections": detections, "summary": summary}


def main():
    parser = argparse.ArgumentParser(description="QSecurity observation and explicit integrity approval")
    parser.add_argument("--config")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "protocols", "events", "incidents", "observe", "daemon"):
        sub.add_parser(name)
    p = sub.add_parser("baseline")
    p.add_argument("action", choices=["status", "update"])
    p = sub.add_parser("scan")
    p.add_argument("kind", choices=["quick", "full"])
    args = parser.parse_args()
    settings = load(args.config, privileged=os.geteuid() == 0)
    store = SecurityStore(settings)
    if args.command == "protocols":
        from dataclasses import asdict

        result = [asdict(p) for p in PROTOCOLS.values()]
    elif args.command in {"status", "events", "incidents"}:
        result = getattr(store, "summary" if args.command == "status" else args.command)(read_only=True)
    else:
        if os.geteuid() != 0:
            raise SystemExit("observer, scans and baseline approval require root")
        store.initialize()
        if args.command == "baseline":
            result = baseline(settings, args.action == "update")
        elif args.command == "scan":
            result = scan(settings, args.kind)
        elif args.command == "observe":
            observe_once(settings)
            result = {"observed": True}
        else:
            while True:
                try:
                    settings = load(args.config, privileged=True)
                    observe_once(settings)
                except Exception as exc:
                    print(
                        json.dumps(
                            {"component": "qsecurity", "event": "degraded", "error_type": type(exc).__name__}
                        ),
                        flush=True,
                    )
                time.sleep(60)
    print(json.dumps(result, indent=2))
