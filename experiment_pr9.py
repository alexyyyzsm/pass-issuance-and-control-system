"""Фактические наблюдения A/B. stdout содержит только разрешённые данные CSV."""
import csv,sys,hmac,secrets,base64
from hashlib import sha256
from app.crypto_fields import *
def change(value, offset):
    raw=bytearray(base64.b64decode(value.rsplit(".",1)[1]));raw[offset]^=1
    return HEADER+"."+base64.b64encode(raw).decode("ascii")
def main():
    key=load_data_key(); mac_key=secrets.token_bytes(32)
    while mac_key==key: mac_key=secrets.token_bytes(32)
    w=csv.writer(sys.stdout,lineterminator="\n");w.writerow(['series','trial','outcome','detail','plain_bytes','stored_chars'])
    for trial,source in enumerate((b'quota=10',b'quota=20',b'quota=30'),1):
        changed=source[:-1]+b'1'; original=sha256(source).digest(); new=sha256(changed).digest()
        for code,a,b in [('A0',original,original),('A1',new,original),('A2',new,sha256(changed).digest())]:
            w.writerow([code,trial,'equal' if hmac.compare_digest(a,b) else 'different',a.hex(),'',''])
        reference=hmac.digest(mac_key,source,'sha256')
        for code,value in [('A3',source),('A4',changed)]:
            w.writerow([code,trial,'accepted' if hmac.compare_digest(hmac.digest(mac_key,value,'sha256'),reference) else 'rejected','','',''])
    sample='Учебная заметка № 1'
    for trial in range(1,6):
        value=encrypt_field(sample,'R-001',key)
        for code,v,r,k in [('B0',value,'R-001',key),('B1',change(value,12),'R-001',key),('B2',value,'R-002',key),('B3',value,'R-001',bytes([key[0]^1])+key[1:]),('B4',change(value,0),'R-001',key),('B5',change(value,-1),'R-001',key)]:
            try: outcome='restored' if decrypt_field(v,r,k)==sample else 'wrong_value'
            except ProtectedFieldError: outcome='rejected'
            extra=[base64.b64decode(value.rsplit('.',1)[1])[:12].hex(),len(sample.encode()),len(value)] if code=='B0' else ['','','']
            w.writerow([code,trial,outcome,*extra])
if __name__=='__main__': main()
