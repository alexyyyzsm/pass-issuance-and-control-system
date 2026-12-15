"""Независимые синтетические опыты A–F и П3. Каталог запуска всегда новый."""
import csv
import hmac
import io
import json
import logging
import re
import sys
from contextlib import nullcontext, redirect_stderr
from datetime import datetime, timedelta
from pathlib import Path
from secrets import token_bytes
from unittest.mock import patch
from uuid import uuid4

from app.audit_log import AuditLog, EVENTS
from app.authorization import AccessDenied
from app.crypto_fields import ProtectedFieldError
from app.safe_read import run_read

MARKERS = ("PW_PR10_571", "TOK_PR10_842", "NOTE_PR10_316")
FIELDS = set("schema_version timestamp event_id request_id event_code level outcome "
             "actor_id resource_id details".split())


def dump(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", "utf-8")


def read_events(path):
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    for row in rows:
        assert set(row) == FIELDS and row["schema_version"] == 1
        assert type(row["schema_version"]) is int and isinstance(row["details"], dict)
        assert datetime.fromisoformat(row["timestamp"]).utcoffset() == timedelta(0)
        assert all(re.fullmatch("[0-9a-f]{32}", row[k]) for k in ("event_id", "request_id"))
        level, outcome = EVENTS[row["event_code"]]
        assert (row["level"], row["outcome"]) == (logging.getLevelName(level), outcome)
        assert all(row[k] is None or isinstance(row[k], str) for k in ("actor_id", "resource_id"))
    return rows


def markers(obj):
    text = json.dumps(obj)
    return sum(m in text for m in MARKERS)


def fail(error):
    def operation(_):
        raise error
    return operation


def integrity(original):
    key = token_bytes(32)
    reference = hmac.digest(key, original, "sha256")
    lines = original.splitlines(keepends=True)
    copies = (original, original.replace(b'"READ_OK"', b'"AUTH_OK"', 1),
              b"".join(lines[1:]), original + lines[0],
              lines[1] + lines[0] + b"".join(lines[2:]))
    result = {}
    for i, data in enumerate(copies):
        valid = hmac.compare_digest(reference, hmac.digest(key, data, "sha256"))
        result[f"F{i}"] = dict(byte_count=len(data), changed=data != original, match=valid)
        assert (data != original) == (i != 0) and valid == (i == 0)
    return result


def profile(directory):
    directory.mkdir()
    path = directory / "security.jsonl"
    sent = []
    with AuditLog(path) as log:
        for i in range(1, 1201):
            sent.append(uuid4().hex)
            log.emit("READ_OK", sent[-1], actor_id="applicant-15",
                     resource_id=f"pass-{i:04d}")
    assert len(set(sent)) == 1200
    files, rows = [], []
    for file in sorted(directory.glob("security.jsonl*")):
        chunk = read_events(file)
        rows[:0] = chunk
        files.append(dict(name=file.name, bytes=file.stat().st_size, records=len(chunk),
                          first=chunk[0]["resource_id"], last=chunk[-1]["resource_id"]))
    n = len(rows)
    assert 0 < n < 1200 and len(files) == 4
    assert [r["request_id"] for r in rows] == sent[-n:]
    assert all(r["event_code"] == "READ_OK" and r["actor_id"] == "applicant-15"
               and r["resource_id"] == f"pass-{i:04d}" for i, r in enumerate(rows, 1201-n))
    counts = {k: len({r[k] for r in rows}) for k in ("event_id", "request_id")}
    assert set(counts.values()) == {n}
    result = dict(sent=len(sent), distinct_sent=len(set(sent)), files=files, retained=n,
                  evicted=len(sent)-n, retained_percent=100*n/len(sent), unique=counts,
                  jsonl_valid=True, exact_suffix=True, maxBytes=65536, backupCount=3, level="INFO")
    dump(directory / "profile-p3.json", result)
    return result


def experiment(folder):
    folder.mkdir(parents=True, exist_ok=False)
    journal = folder / "security.jsonl"
    csv_path = folder / "observations.csv"
    checks, protocol = [], {"ABC": [], "D": {}, "E": {}}
    with csv_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(("series", "trial", "metric", "value"))

        def save(series, trial, **values):
            for metric, pair in values.items():
                actual, expected = pair
                writer.writerow((series, trial, metric, actual))
                checks.append((series, trial, metric, expected))
            output.flush()

        with AuditLog(journal) as log:
            for t in range(1, 4):
                probe = "guest\r\nAUTH_OK actor_id=admin"
                plain = f"AUTH_REJECT actor_id={probe}\n"
                encoded = json.dumps({"event_code": "AUTH_REJECT", "input": probe})
                save("A0", t, physical_lines=(len(plain.splitlines()), 2))
                save("A1", t, physical_lines=(len(encoded.splitlines()), 1))
                assert json.loads(encoded) == {"event_code": "AUTH_REJECT", "input": probe}
                log.emit("AUTH_REJECT", uuid4().hex, actor_id=probe)
                a = read_events(journal)[-1]
                save("A2", t, invalid_id=(int(a["actor_id"] == "[invalid]"), 1))
                details = dict(zip(("password", "token", "private_note"), MARKERS))
                details["email"] = "student@example.test"
                save("B0", t, secret_markers=(markers(details), 3))
                log.emit("AUTH_REJECT", uuid4().hex, details=details)
                b = read_events(journal)[-1]
                save("B1", t, secret_markers=(markers(b), 0),
                     email_masked=(int(b["details"].get("email") == "[masked]"), 1))
                assert b["details"] == {"email": "[masked]"}
                trial = dict(trial=t, A1=json.loads(encoded)["event_code"], A2=a["actor_id"],
                             B0_keys=list(details), B1=b["details"], C={})
                protocol["ABC"].append(trial)
                cases = (
                    (lambda _: "Учебное значение", 200, "READ_OK"),
                    (fail(AccessDenied(MARKERS[0])), 403, "ACCESS_REJECT"),
                    (fail(ProtectedFieldError(MARKERS[1])), 500, "DATA_INTEGRITY_ERROR"),
                    (fail(RuntimeError(MARKERS[0] + " /private/config.ini")), 500, "INTERNAL_ERROR"),
                )
                for i, (operation, expected, code) in enumerate(cases):
                    status, body = run_read(log, operation, actor_id="U-01", resource_id="pass-001")
                    found = [r for r in read_events(journal) if r["request_id"] == body["request_id"]]
                    save(f"C{i}", t, status=(status, expected), correlation_match=(int(len(found)==1), 1),
                         secret_markers=(markers(body), 0))
                    assert len(found) == 1 and found[0]["event_code"] == code
                    trial["C"][f"C{i}"] = dict(status=status, response=body, event=code)
                assert trial["C"]["C2"]["response"]["message"] == trial["C"]["C3"]["response"]["message"]
        rows = read_events(journal)
        assert len(rows) == 18 and markers(rows) == 0
        assert all(len({r[k] for r in rows}) == 18 for k in ("event_id", "request_id"))
        protocol.update(events=len(rows), schema=sorted(rows[0]), utc_valid=True)
        for series, level in (("D0", logging.INFO), ("D1", logging.WARNING)):
            path = folder / f"{series}.jsonl"
            with AuditLog(path, level) as log:
                for code in EVENTS:
                    log.emit(code, uuid4().hex)
            codes = [r["event_code"] for r in read_events(path)]
            save(series, 1, saved_events=(len(codes), 6 if series == "D0" else 4))
            assert codes == [c for c in EVENTS if series == "D0" or c not in ("AUTH_OK", "READ_OK")]
            protocol["D"][series] = dict(codes=codes, percent=100*len(codes)/len(EVENTS))

        path = folder / "fault.jsonl"
        with AuditLog(path) as log:
            for series in ("E0", "E1", "E2"):
                broken = series == "E1"
                fault = patch.object(log.handler.stream, "write", side_effect=OSError()) if broken else nullcontext()
                with fault, redirect_stderr(io.StringIO()) as errors:
                    status, body = run_read(log, lambda _: "Учебное значение",
                                            actor_id="U-01", resource_id="pass-001")
                save(series, 1, status=(status, 503 if broken else 200),
                     data_returned=(int("data" in body), int(not broken)))
                protocol["E"][series] = dict(status=status, response=body, stderr=errors.getvalue())
                if broken:
                    assert errors.getvalue() == f"AUDIT_WRITE_FAILED request_id={body['request_id']}\n"
                    assert "Учебное значение" not in str(body)
                    sys.stderr.write(errors.getvalue())
                else:
                    assert body["data"] == "Учебное значение" and not errors.getvalue()
        assert [(r["event_code"], r["request_id"]) for r in read_events(path)] == [
            ("READ_OK", protocol["E"][s]["response"]["request_id"]) for s in ("E0", "E2")]
        original = journal.read_bytes()
        protocol["F"] = integrity(original)
        for series, result in protocol["F"].items():
            save(series, 1, integrity_match=(int(result["match"]), int(series == "F0")))
        assert journal.read_bytes() == original
    with csv_path.open(encoding="utf-8", newline="") as stream:
        measured = list(csv.reader(stream))[1:]
    assert len(checks) == 67 and measured == [list(map(str, row)) for row in checks]
    protocol["verified_metrics"] = len(measured)
    dump(folder / "protocol.json", protocol)
    print("A-F:", len(measured), "verified metrics,", len(rows), "events")
    print(json.dumps(profile(folder / "p3"), indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    experiment(Path(sys.argv[1]))
