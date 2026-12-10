"""Внешние операции v0.8. Токен вводится скрыто, не через аргументы процесса."""
import argparse
import getpass
import json
from pathlib import Path
import sqlite3

from app.application import open_application
from app.authorization import AccessDenied
from app.validation import MAX_REQUEST_BYTES


def run(argv=None, *, root=None) -> int:
    parser = argparse.ArgumentParser(description="Заявки: защищённые операции v0.8")
    subs = parser.add_subparsers(dest="command", required=True)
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
        _, access = open_application(root or Path(__file__).resolve().parents[1])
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
            result = access.read_request(token, args.request_id)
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
    except (AccessDenied, ValueError, LookupError, OSError, sqlite3.Error):
        print(json.dumps({"status": "rejected", "message": "Операция недоступна или входные данные недопустимы"}, ensure_ascii=False))
        return 2
