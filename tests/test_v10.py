"""Контракт v1.0, включая настоящую SQLite, AES-GCM и обе точки входа."""
from contextlib import closing, nullcontext
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
from unittest.mock import patch
from uuid import uuid4

import pytest

from app import cli, authorization
from app.application import open_application
from app.audit_log import AuditLog, AuditUnavailable, EVENTS, safe_id
from app.authorization import AccessDenied
from app.crypto_fields import ProtectedFieldError
from app.safe_read import run_read
from experiment_pr10 import integrity, read_events


@pytest.fixture
def journal(tmp_path):
    path = tmp_path / "events.jsonl"
    with AuditLog(path) as log:
        yield log, path


def test_catalogue_and_record_types(journal):
    log, path = journal
    assert EVENTS == {
        "AUTH_OK": (20, "success"), "AUTH_REJECT": (30, "denied"),
        "READ_OK": (20, "success"), "ACCESS_REJECT": (30, "denied"),
        "DATA_INTEGRITY_ERROR": (40, "failure"), "INTERNAL_ERROR": (40, "failure")}
    assert not log.logger.propagate and log.logger.level == logging.INFO
    start = datetime.now(timezone.utc)
    for code in EVENTS:
        log.emit(code, uuid4().hex)
    rows = read_events(path)
    assert [r["event_code"] for r in rows] == list(EVENTS)
    assert all(r["actor_id"] is r["resource_id"] is None and r["details"] == {} for r in rows)
    assert all(start <= datetime.fromisoformat(r["timestamp"]) <= datetime.now(timezone.utc)
               for r in rows)
    for key in ("request_id", "event_id"):
        assert len({r[key] for r in rows}) == 6


@pytest.mark.parametrize("bad", [None, 42, "a"*31, "f"*33, "Z"*32, "0"*32+"\n"])
def test_bad_request_id(journal, bad):
    log, path = journal
    with pytest.raises(ValueError):
        log.emit("READ_OK", bad)
    assert not path.read_bytes()


def test_input_limits_and_line_breaks(journal):
    log, path = journal
    assert safe_id("a-.:_0" + "9"*58) == "a-.:_0" + "9"*58
    assert all(safe_id(x) == "[invalid]" for x in ("", "b"*65, {}, 1, " /"))
    log.emit("AUTH_REJECT", uuid4().hex, actor_id="guest\r\nAUTH_OK", resource_id="\0")
    row, = read_events(path)
    assert row["actor_id"] == row["resource_id"] == "[invalid]"
    assert row["event_code"] == "AUTH_REJECT"


@pytest.mark.parametrize("reason,expected", [("POLICY_DENIED", "POLICY_DENIED"),
                                             ("SECRET", "UNSPECIFIED"), (["SECRET"], "UNSPECIFIED")])
def test_allowlist(journal, reason, expected):
    log, path = journal
    log.emit("ACCESS_REJECT", uuid4().hex, details={
        "email": "student@example.test", "password": "SECRET", "token": "SECRET",
        "nested": {"email": "SECRET"}, "unknown": "SECRET", "reason_code": reason})
    assert read_events(path)[0]["details"] == dict(email="[masked]", reason_code=expected)
    assert b"SECRET" not in path.read_bytes() and b"example.test" not in path.read_bytes()


def test_warning(tmp_path):
    path = tmp_path / "audit"
    with AuditLog(path, logging.WARNING) as log:
        for code in EVENTS:
            log.emit(code, uuid4().hex)
    assert [r["event_code"] for r in read_events(path)] == [
        "AUTH_REJECT", "ACCESS_REJECT", "DATA_INTEGRITY_ERROR", "INTERNAL_ERROR"]


@pytest.mark.parametrize("error,status,code", [
    (AccessDenied, 403, "ACCESS_REJECT"), (ProtectedFieldError, 500, "DATA_INTEGRITY_ERROR"),
    (RuntimeError, 500, "INTERNAL_ERROR")])
def test_errors(journal, error, status, code):
    log, path = journal

    def operation(_):
        raise error("SECRET /private/config.ini")

    got, body = run_read(log, operation, actor_id=None, resource_id="pass:1")
    event, = read_events(path)
    assert (got, event["event_code"], event["request_id"]) == (status, code, body["request_id"])
    assert body["code"] == ("ACCESS_DENIED" if status == 403 else "REQUEST_FAILED")
    assert set(body) == {"code", "message", "request_id"}
    assert "SECRET" not in str(body) + str(event)


def test_open_and_closed(journal):
    log, path = journal
    with pytest.raises(AuditUnavailable, match="AUDIT_OPEN_FAILED"):
        AuditLog(path / "bad")
    log.close()
    assert log.handler.stream is None and not log.logger.handlers
    with pytest.raises(AuditUnavailable, match="AUDIT_WRITE_FAILED"):
        log.emit("READ_OK", uuid4().hex)


def test_rollover_and_hmac(journal):
    log, path = journal
    assert (log.handler.maxBytes, log.handler.backupCount) == (65536, 3)
    log.handler.maxBytes = 700
    for _ in range(14):
        log.emit("READ_OK", uuid4().hex)
    log.close()
    archived = [path.with_name(path.name + "." + str(i)) for i in range(1, 4)]
    assert all(read_events(f) for f in archived)
    assert not Path(str(path)+".4").exists()
    data = b"".join(f.read_bytes() for f in reversed(archived))
    assert [case["match"] for case in integrity(data).values()] == [True, False, False, False, False]


@pytest.mark.parametrize("fault", ["write", "rollover", "closed"])
def test_fail_closed(journal, fault, capsys):
    log, path = journal
    if fault == "closed":
        log.handler.close()
    failing_write = (patch.object(log.handler.stream, "write", side_effect=OSError("SECRET"))
                     if fault == "write" else nullcontext())
    with patch.object(log.handler, "shouldRollover", return_value=fault == "rollover"), \
            patch.object(log.handler, "doRollover", side_effect=OSError("SECRET")), failing_write:
        status, body = run_read(log, lambda _: "SECRET", actor_id="3", resource_id="9")
    assert (status, body["code"]) == (503, "SERVICE_UNAVAILABLE")
    assert "data" not in body and "SECRET" not in str(body)
    assert capsys.readouterr().err == f"AUDIT_WRITE_FAILED request_id={body['request_id']}\n"
    if fault != "closed":
        assert run_read(log, lambda _: 1, actor_id="3", resource_id="9")[0] == 200
        assert read_events(path)[0]["event_code"] == "READ_OK"


@pytest.fixture
def services(journal, tmp_path):
    log, path = journal
    auth, access = open_application(tmp_path, audit=log)
    password = secrets.token_urlsafe(27)
    uid, _ = auth.register("owner", password)
    yield auth, access, password, uid, log, path


def test_login_rollback(services):
    auth, access, password, uid, log, path = services
    with patch.object(log.handler.stream, "write", side_effect=OSError()):
        status, body = auth.login_response("owner", password)
    assert status == 503 and "token" not in body
    with closing(sqlite3.connect(access.database)) as db:
        assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert auth.login("owner", password+"!") is None
    token = auth.login("owner", password)
    assert auth.resolve(token) == uid
    bad, ok = read_events(path)
    assert bad["actor_id"] is None and ok["actor_id"] == str(uid)
    assert token not in str(ok) and password not in str(ok)


def test_real_read_and_cli(services, tmp_path, capsys):
    auth, access, password, uid, log, path = services
    token = auth.login("owner", password)
    raw = json.dumps(dict(title="Пропуск в корпус", description="Синтетическая заявка на вход.",
                          category="access", priority=2)).encode()
    obj = access.create_request(token, raw, private_note="SECRET")
    with patch.object(cli.getpass, "getpass", return_value=token):
        assert cli.run(["read", str(obj)], root=tmp_path, audit=log) == 0
        body = json.loads(capsys.readouterr().out)
        assert body["result"]["private_note"] == "SECRET"
        assert body["request_id"] == read_events(path)[-1]["request_id"]
    with patch.object(authorization, "decrypt_field", wraps=authorization.decrypt_field) as decrypt:
        assert access.read_response("invalid", obj)[0] == 403
        decrypt.assert_not_called()
        assert read_events(path)[-1]["actor_id"] is None
    with closing(sqlite3.connect(access.database)) as db, db:
        db.execute("UPDATE requests SET private_note=? WHERE id=?", ("broken", obj))
    assert access.read_response(token, obj)[0] == 500
    assert read_events(path)[-1]["event_code"] == "DATA_INTEGRITY_ERROR"
    assert "SECRET" not in path.read_text() and token not in path.read_text()


@pytest.mark.parametrize("entry", [["main.py"], ["-m", "app.main"]])
def test_entry_points(tmp_path, entry):
    blocked = tmp_path / "file"
    blocked.touch()
    env = dict(os.environ, PR10_AUDIT_DIR=str(blocked))
    proc = subprocess.run([sys.executable, *entry, "read", "1"], env=env, input="",
                          capture_output=True, text=True)
    assert proc.returncode == 2 and proc.stderr.strip() == "AUDIT_OPEN_FAILED"
    assert not proc.stdout
