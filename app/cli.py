"""Внешние операции v1.0. Токен вводится скрыто, не через аргументы процесса."""
import argparse
import getpass
import json
from pathlib import Path
import sys
from uuid import uuid4

from app.audit_log import AuditLog, AuditUnavailable
from app.safe_read import failure

from app.application import open_application
from app.authorization import AccessDenied
from app.validation import MAX_REQUEST_BYTES


def startup(callback):
    try:
        with AuditLog.configured() as audit:
            return callback(audit)
    except AuditUnavailable as error:
        print(str(error), file=sys.stderr)
        return 2


def respond(status, body):
    if status == 200 and "data" in body:
        body["result"] = body.pop("data")
    print(json.dumps({"status": "ok" if status == 200 else "rejected",
                      "status_code": status, **body}, ensure_ascii=False))
    return 0 if status == 200 else 2


def run(argv=None, *, root=None, audit=None) -> int:
    if audit is None:
        return startup(lambda log: run(argv, root=root, audit=log))
    parser = argparse.ArgumentParser(description="Заявки: защищённые операции v1.0")
    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("login")
    p = subs.add_parser("create")
    p.add_argument("json_file", type=Path)
    p.add_argument("--attachment", type=Path)
    p.add_argument("--private-note-file", type=Path)
    for command in ("read", "close", "comment", "attachment"):
        p = subs.add_parser(command)
        p.add_argument("request_id", type=int)
        if command == "comment":
            p.add_argument("text")
        if command == "attachment":
            p.add_argument("output", type=Path)
    p = subs.add_parser("assign-role")
    p.add_argument("user_id", type=int)
    p.add_argument("role", choices=("user", "operator", "specialist"))
    args = parser.parse_args(argv)
    try:
        auth, access = open_application(root or Path(__file__).resolve().parents[1], audit=audit)
        if args.command == "login":
            return respond(*auth.login_response(input("Логин: "), getpass.getpass("Пароль: ")))
        token = getpass.getpass("Сеансовый токен (скрытый ввод): ")
        result = None
        if args.command == "create":
            with args.json_file.open("rb") as stream:
                raw = stream.read(MAX_REQUEST_BYTES + 1)
            content = None
            if args.attachment:
                from app.storage.files import MAX_BYTES
                with args.attachment.open("rb") as stream:
                    content = stream.read(MAX_BYTES + 1)
            note = None
            if args.private_note_file:
                with args.private_note_file.open("rb") as stream:
                    note = stream.read(8001).decode("utf-8")
            result = {"id": access.create_request(token, raw, content, private_note=note)}
        elif args.command == "read":
            return respond(*access.read_response(token, args.request_id, audit=audit))
        elif args.command == "close":
            access.close_request(token, args.request_id)
        elif args.command == "comment":
            result = {"comment_id": access.add_comment(token, args.request_id, args.text)}
        elif args.command == "assign-role":
            access.assign_role(token, args.user_id, args.role)
        else:
            data = access.read_attachment(token, args.request_id)
            with args.output.open("xb") as stream:
                stream.write(data)
        print(json.dumps({"status": "ok", "result": result}, ensure_ascii=False))
        return 0
    except (ValueError, LookupError, EOFError):
        print(json.dumps({"status": "rejected", "message": "Операция недоступна или входные данные недопустимы"}, ensure_ascii=False))
        return 2
    except Exception as exc:
        rid = uuid4().hex
        denied = isinstance(exc, AccessDenied)
        resource = getattr(args, "request_id", None)
        try:
            audit.emit("ACCESS_REJECT" if denied else "INTERNAL_ERROR", rid,
                       resource_id=str(resource) if resource is not None else None)
        except AuditUnavailable:
            return respond(*failure(503, rid))
        return respond(*failure(403 if denied else 500, rid))
