"""Настоящий OpenSSL 3, один сертификат на C0-C3; секретные файлы вне Git."""
import argparse,subprocess,json,time
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument('--directory',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--openssl',default=r'C:\Program Files\Git\usr\bin\openssl.exe');a=p.parse_args()
    if a.output.exists():raise FileExistsError(a.output)
    cert=a.directory/'lab-cert.pem';key=a.directory/'lab-tls-key.pem';results=[]
    def run(args):
        p=subprocess.run([a.openssl,*map(str,args)],capture_output=True,text=True);return dict(command=[a.openssl,*map(str,args)],code=p.returncode,diagnostic=p.stdout+p.stderr)
    if cert.exists() or key.exists():raise FileExistsError('Используйте новый защищённый каталог для повторного выпуска')
    gen=run(['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-sha256','-days','2','-noenc','-subj','/CN=PR9 local certificate','-addext','subjectAltName=DNS:app.lab.test','-addext','basicConstraints=critical,CA:FALSE','-addext','keyUsage=critical,digitalSignature','-addext','extendedKeyUsage=serverAuth','-keyout',key,'-out',cert]);assert gen['code']==0,gen
    meta=run(['x509','-in',cert,'-noout','-subject','-issuer','-dates','-sha256','-fingerprint','-ext','subjectAltName']);assert meta['code']==0
    for code,host,trust,extra in [('C0','app.lab.test',True,[]),('C1','other.lab.test',True,[]),('C2','app.lab.test',False,[]),('C3','app.lab.test',True,['-attime',str(int(time.time())+3*86400)])]:
        args=['verify','-no-CApath','-no-CAstore']+(['-CAfile',str(cert)] if trust else ['-no-CAfile'])+['-purpose','sslserver','-verify_hostname',host]+extra+[str(cert)]
        result=run(args);result['series']=code;results.append(result)
    a.output.write_text(json.dumps(dict(metadata=meta,results=results),ensure_ascii=False,indent=2),encoding='utf-8')
    assert results[0]['code']==0 and all(x['code']!=0 for x in results[1:])
    for x in results: print(x['series'],x['code'],x['diagnostic'].strip())
if __name__=='__main__':main()
