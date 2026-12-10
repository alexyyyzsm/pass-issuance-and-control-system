"""Синтетический стенд; повторное чтение в отдельном процессе без пересоздания БД."""
import os,sys,json,tempfile,sqlite3,secrets,subprocess
from pathlib import Path
from contextlib import closing
from app.application import open_application
from app.authorization import AccessDenied
from app.crypto_fields import ProtectedFieldError
from app.auth import AuthService
def main():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);auth,access=open_application(root)
        auth=AuthService(access.database,rounds=1000);access.resolve_session=auth.resolve
        tokens={};ids={}
        for name in ('alice','bravo','operator','admin','specialist'):
            password=secrets.token_urlsafe(24);ids[name],_=auth.register(name,password);tokens[name]=auth.login(name,password)
        with closing(sqlite3.connect(access.database)) as db, db:
            for name in ('operator','admin','specialist'):db.execute('UPDATE users SET role=? WHERE id=?',(name,ids[name]))
        raw=json.dumps(dict(title='Учебный пропуск',description='Синтетическая заявка для проверки.',category='access',priority=2)).encode()
        rid=access.create_request(tokens['alice'],raw,private_note='Учебная заметка № 1')
        with closing(sqlite3.connect(access.database)) as db, db:stored=db.execute('SELECT private_note FROM requests WHERE id=?',(rid,)).fetchone()[0]
        assert stored.startswith('v1.lab-k1.') and 'Учебная' not in stored;print('PASS: protected SQLite storage')
        for name in ('alice','operator'):
            assert access.read_request(tokens[name],rid)['private_note']=='Учебная заметка № 1';print('PASS: authorized '+name)
        for name in ('bravo','admin','specialist'):
            try:access.read_request(tokens[name],rid)
            except AccessDenied:print('PASS: denied '+name)
            else:raise AssertionError(name)
        child="import sys,json; from pathlib import Path; from app.application import open_application; d=json.load(sys.stdin); a,s=open_application(Path(d['root'])); assert s.read_request(d['token'],d['id'])['private_note']=='Учебная заметка № 1'; print('restored')"
        payload=json.dumps(dict(root=str(root),token=tokens['alice'],id=rid))
        def read():
            p=subprocess.run([sys.executable,'-c',child],input=payload,text=True,capture_output=True);assert p.returncode==0 and p.stdout.strip()=='restored'
        read();print('PASS: restarted process same database and key')
        for entry in (['main.py'],['-m','app.main']):
            for bad in (None,'abc'):
                env=os.environ.copy()
                if bad is None:env.pop('PR9_DATA_KEY_HEX',None)
                else:env['PR9_DATA_KEY_HEX']=bad
                p=subprocess.run([sys.executable,*entry],input='',text=True,capture_output=True,env=env)
                assert p.returncode==2 and 'конфигурация' in p.stdout;print('PASS: invalid startup '+str(entry)+' '+str(bad))
        read();print('PASS: original key restored')
        with closing(sqlite3.connect(access.database)) as db, db:db.execute('UPDATE requests SET private_note=? WHERE id=?',('broken',rid))
        try:access.read_request(tokens['alice'],rid)
        except ProtectedFieldError:print('PASS: damaged field rejected')
        else:raise AssertionError('tamper')
    print('TOTAL: 13 checks passed')
if __name__=='__main__':main()
