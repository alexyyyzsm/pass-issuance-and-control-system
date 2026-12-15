"""Интеграция с реальными службами на одноразовой БД. Секреты не выводятся."""
import base64
import io
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing, redirect_stderr
from unittest.mock import patch

from app import authorization
from app.application import open_application
from app.audit_log import AuditLog, EVENTS
from app.crypto_fields import KEY_VAR
from experiment_pr10 import dump, read_events


def demonstrate(folder):
    folder.mkdir(parents=True, exist_ok=False)
    results = []
    journal = folder / "integration.jsonl"

    def record(label, response, expected, *, actor=None, resource=None):
        status, body = response
        rid = body["request_id"]
        hits = [e for e in read_events(journal) if e["request_id"] == rid]
        actual = hits[0]["event_code"] if hits else None
        assert (status, actual) == expected and len(hits) == int(status != 503)
        if hits:
            assert hits[0]["actor_id"] == (str(actor) if actor is not None else None)
            assert hits[0]["resource_id"] == (str(resource) if resource is not None else None)
        if status != 200:
            assert set(body) == {"code", "message", "request_id"}
        if status == 200 and resource:
            assert body["data"]["private_note"] == note
        result = dict(case=label, status=status, request_id=rid, event_code=actual,
                      data_returned="data" in body, token_returned="token" in body,
                      message=body.get("message"))
        results.append(result)
        print(label, status, actual, rid)
        return body

    with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {KEY_VAR: secrets.token_hex(32)}):
        root = Path(temp)
        note = secrets.token_hex(19)
        password = secrets.token_urlsafe(27)
        tokens, ids = {}, {}
        with AuditLog(journal) as log:
            auth, service = open_application(root, audit=log)
            assert auth.audit is service.audit is log
            for name in ("owner", "other", "operator", "admin", "specialist"):
                ids[name], _ = auth.register(name, password)
                body = record("login_" + name, auth.login_response(name, password),
                              (200, "AUTH_OK"), actor=ids[name])
                tokens[name] = body["token"]
            record("bad_login", auth.login_response("owner", password + "!"), (403, "AUTH_REJECT"))
            with closing(sqlite3.connect(service.database)) as db:
                with db:
                    for role in ("operator", "admin", "specialist"):
                        db.execute("UPDATE users SET role=? WHERE id=?", (role, ids[role]))
                raw = json.dumps(dict(title="Пропуск в корпус", description="Синтетическая заявка на вход.",
                                      category="access", priority=2)).encode()
                resource = service.create_request(tokens["owner"], raw, private_note=note)

                def read(name, expected, label=None):
                    response = service.read_response(tokens[name], resource)
                    return record(label or name, response, expected, actor=ids[name], resource=resource)

                ok = (200, "READ_OK")
                for name in ("owner", "operator"):
                    read(name, ok)
                with patch.object(authorization, "decrypt_field", wraps=authorization.decrypt_field) as decrypt:
                    for name in ("other", "admin", "specialist"):
                        read(name, (403, "ACCESS_REJECT"))
                    decrypt.assert_not_called()
                    print("denied_decrypt_calls", decrypt.call_count)

                stored = db.execute("SELECT private_note FROM requests WHERE id=?", (resource,)).fetchone()[0]
                header, payload = stored.rsplit(".", 1)
                assert note not in stored and header == "v1.lab-k1"
                data = bytearray(base64.b64decode(payload))
                data[-1] ^= 1
                damaged = header + "." + base64.b64encode(data).decode()
                with db:
                    db.execute("UPDATE requests SET private_note=? WHERE id=?", (damaged, resource))
                read("owner", (500, "DATA_INTEGRITY_ERROR"), "tampered_tag")
                with db:
                    db.execute("UPDATE requests SET private_note=? WHERE id=?", (stored, resource))
                    db.execute("ALTER TABLE request_comments RENAME TO unavailable_comments")
                read("owner", (500, "INTERNAL_ERROR"), "missing_table")
                with db:
                    db.execute("ALTER TABLE unavailable_comments RENAME TO request_comments")
                count = "SELECT COUNT(*) FROM sessions"
                before = db.execute(count).fetchone()[0]
                with patch.object(log.handler.stream, "write", side_effect=OSError()), \
                        redirect_stderr(io.StringIO()) as errors:
                    failed = read("owner", (503, None), "write_fault")
                    rejected = record("login_fault", auth.login_response("owner", password), (503, None))
                after = db.execute(count).fetchone()[0]
                assert before == after
                assert errors.getvalue().splitlines() == [
                    "AUDIT_WRITE_FAILED request_id=" + r["request_id"] for r in (failed, rejected)]
                print(errors.getvalue(), end="")
                print("sessions_before_after", before, after)
                read("owner", ok, "recovered")
        assert log.handler.stream is None and not log.logger.handlers
        print("handler_closed", log.handler.stream is None)
        for cmd in (["main.py"], ["-m", "app.main"]):
            env = dict(os.environ, PR10_AUDIT_DIR=str(journal.resolve()))
            process = subprocess.run([sys.executable, *cmd], input="", text=True,
                                     capture_output=True, env=env, cwd=Path(__file__).parent)
            assert process.returncode == 2 and process.stderr.strip() == "AUDIT_OPEN_FAILED"
            print(*cmd, process.returncode, process.stderr.strip())
        events = read_events(journal)
        assert len({r["request_id"] for r in results}) == len(results)
        assert {e["event_code"] for e in events} == set(EVENTS)
        assert not any(s in str(events) + str(results) for s in
                       [*tokens.values(), note, password, os.environ[KEY_VAR], stored, "unavailable_comments"])
        dump(folder / "demo.json", dict(operations=results, denied_decrypt_calls=decrypt.call_count,
             sessions_before_after=[before, after], handler_closed=log.handler.stream is None,
             stderr=errors.getvalue(), event_count=len(events)))
        pairs = []
        for r in results:
            if r["case"] in {"owner", "other", "tampered_tag", "missing_table", "recovered"}:
                event, = [e for e in events if e["request_id"] == r["request_id"]]
                pairs.append(dict(response=r, event={k: event[k] for k in (
                    "request_id", "event_id", "event_code", "level", "outcome", "actor_id", "resource_id")}))
        dump(folder / "lookup.json", pairs)
    return results


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    demonstrate(Path(sys.argv[1]))
