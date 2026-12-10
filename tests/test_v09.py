import os,secrets,sqlite3,unittest
from unittest.mock import patch
from app import crypto_fields as c
from experiment_pr9 import change
from tests import test_authorization as fixture_module
payload=fixture_module.payload

class CryptoTests(unittest.TestCase):
    def setUp(self): self.key=secrets.token_bytes(32)
    def test_configuration(self):
        for v in ('','abc','z'*64,'00'*31,'00'*33):
            with self.subTest(value_length=len(v)),patch.dict(os.environ,{c.KEY_VAR:v}):
                with self.assertRaises(c.ProtectedFieldError):c.load_data_key()
        with patch.dict(os.environ,{c.KEY_VAR:self.key.hex()}):self.assertEqual(c.load_data_key(),self.key)
    def test_roundtrip_nonce_size(self):
        for text in ('','A','Я','…','Учебная заметка № 1','Я'*1000):
            a=c.encrypt_field(text,'R-001',self.key);b=c.encrypt_field(text,'R-001',self.key)
            self.assertEqual(c.decrypt_field(a,'R-001',self.key),text);self.assertNotEqual(a,b)
            self.assertEqual(len(a),c.stored_length(len(text.encode())))
        self.assertEqual(c.stored_length(2000),2714)
    def test_tampering(self):
        a=c.encrypt_field('text','R-001',self.key)
        for v,r,k in [(change(a,12),'R-001',self.key),(change(a,0),'R-001',self.key),(change(a,-1),'R-001',self.key),(a,'R-002',self.key),(a,'R-001',secrets.token_bytes(32)),('v2.'+a,'R-001',self.key),('v1.lab-k1.!','R-001',self.key),(None,'R-001',self.key),(a,'R-001',b'1')]:
            with self.subTest(),self.assertRaises(c.ProtectedFieldError): c.decrypt_field(v,r,k)
        with patch.object(c,'FIELD_SCOPE','other'),self.assertRaises(c.ProtectedFieldError): c.decrypt_field(a,'R-001',self.key)
    def test_validation(self):
        self.assertEqual(c.validate_note(' е\u0308 '),'ё')
        for value in ('',' ',1,True,'a\x00','a\t','Я'*1001,'a'*2001):
            with self.subTest(),self.assertRaises(ValueError): c.validate_note(value)

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture_module.AuthorizationTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.f=self.fixture;self.f.service._data_key=secrets.token_bytes(32)
    def test_protected_storage_rbac(self):
        f=self.f;rid=f.service.create_request(f.tokens['alice'],payload(),private_note='Секретная учебная заметка')
        value=f.sql('SELECT private_note FROM requests WHERE id=?',(rid,))[0][0]
        self.assertTrue(value.startswith(c.HEADER+'.'));self.assertNotIn('учебная',value)
        for role in ('alice','operator'):self.assertEqual(f.service.read_request(f.tokens[role],rid)['private_note'],'Секретная учебная заметка')
        for role in ('bravo','admin','specialist'):
            with patch('app.authorization.decrypt_field') as decrypt:
                f.denied(lambda:f.service.read_request(f.tokens[role],rid));decrypt.assert_not_called()
    def test_encrypt_failure_rollback(self):
        f=self.f
        with patch('app.authorization.encrypt_field',side_effect=c.ProtectedFieldError('safe')):
            f.denied(lambda:f.service.create_request(f.tokens['alice'],payload(),private_note='note'),c.ProtectedFieldError)
    def test_migration_preserves(self):
        from app.migrations import initialize_authorization
        before=self.f.snapshot();initialize_authorization(self.f.database);initialize_authorization(self.f.database);self.assertEqual(before,self.f.snapshot())

    def test_restart_and_startup_processes(self):
        import subprocess,sys
        result=subprocess.run([sys.executable,'demo_v09.py'],capture_output=True,text=True,encoding='utf-8',env={**os.environ,'PYTHONIOENCODING':'utf-8'})
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('TOTAL: 13 checks passed',result.stdout)
    def test_encrypt_failure_cleans_attachment(self):
        f=self.f
        with patch('app.authorization.encrypt_field',side_effect=c.ProtectedFieldError('safe')):
            f.denied(lambda:f.service.create_request(f.tokens['alice'],payload(attachment_key='log'),b'log',private_note='note'),c.ProtectedFieldError)
