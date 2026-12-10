"""AES-256-GCM для конфиденциального поля; ключ отдельно от хранилища."""
import os, re, json, secrets, base64, unicodedata
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.validation import _text
KEY_VAR = "PR9_DATA_KEY_HEX"
HEADER = "v1.lab-k1"
FIELD_SCOPE = "requests.private_note"
NONCE_SIZE, TAG_SIZE = 12, 16
class ProtectedFieldError(ValueError):
    pass
def load_data_key():
    value = os.environ.get(KEY_VAR, "")
    if re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise ProtectedFieldError("Некорректная конфигурация ключа данных")
    return bytes.fromhex(value)
def associated_data(record_id):
    if type(record_id) is not str or not record_id or len(record_id)>128:
        raise ProtectedFieldError("Некорректный контекст поля")
    return json.dumps([HEADER, FIELD_SCOPE, record_id],separators=(",", ":")).encode("ascii")
def validate_note(value):
    if value is None: return None
    if type(value) is not str: raise ValueError("Некорректная заметка")
    if any(unicodedata.category(ch) in ("Cc","Cf","Cs") and ch not in "\r\n" for ch in value): raise ValueError("Некорректная заметка")
    value = _text(value,"private_note",1,2000,multiline=True)
    if len(value.encode("utf-8"))>2000: raise ValueError("Заметка превышает 2000 байт")
    return value
def stored_length(size):
    if type(size) is not int or size<0: raise ValueError("Некорректная длина")
    return len(HEADER)+1+4*((size+28+2)//3)
def encrypt_field(text, record_id, key):
    try:
        if type(text) is not str or type(key) is not bytes or len(key)!=32: raise ValueError
        nonce=secrets.token_bytes(NONCE_SIZE)
        sealed=AESGCM(key).encrypt(nonce,text.encode("utf-8"),associated_data(record_id))
        return HEADER+"."+base64.b64encode(nonce+sealed).decode("ascii")
    except (ValueError,TypeError):
        raise ProtectedFieldError("Не удалось защитить поле") from None
def decrypt_field(stored, record_id, key):
    try:
        if type(stored) is not str or type(key) is not bytes or len(key)!=32: raise ValueError
        header,_,payload=stored.rpartition(".")
        if header!=HEADER: raise ValueError
        data=base64.b64decode(payload,validate=True)
        if len(data)<28 or base64.b64encode(data).decode("ascii")!=payload: raise ValueError
        return AESGCM(key).decrypt(data[:12],data[12:],associated_data(record_id)).decode("utf-8")
    except (InvalidTag,ValueError,TypeError):
        raise ProtectedFieldError("Не удалось прочитать защищённое поле") from None
