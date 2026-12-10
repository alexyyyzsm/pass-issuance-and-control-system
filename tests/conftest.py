"""Изолированная конфигурация для прежних тестов запуска; секрет не сохраняется."""
import os,secrets
os.environ.setdefault("PR9_DATA_KEY_HEX",secrets.token_hex(32))
