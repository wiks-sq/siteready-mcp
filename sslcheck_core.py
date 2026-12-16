#!/usr/bin/env python3
"""SSL/TLS certificate checker. Port 443 only, public IPs only (SSRF guard), rate-limited, no target logging."""
import re,ssl,socket,subprocess,time,html,urllib.parse,collections,threading,ipaddress,datetime
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
PORT=8096;RATE=8;WINDOW=600;GLOBAL=250
hits=collections.defaultdict(list);ghits=[];lock=threading.Lock();count=[0]
def limited(ip):
    n=time.time()
    with lock:
        hits[ip]=[t for t in hits[ip] if n-t<WINDOW];ghits[:]=[t for t in ghits if n-t<WINDOW]
        if len(hits[ip])>=RATE or len(ghits)>=GLOBAL:return True
        hits[ip].append(n);ghits.append(n);return False
class Bad(Exception):pass
LBL=re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
def clean(q):
    q=q.strip().lower();q=re.sub(r'^[a-z]+://','',q);q=re.sub(r'^.*@','',q);q=re.split(r'[/?#:]',q)[0].strip('.')
    try:q=q.encode('idna').decode()
    except Exception:raise Bad("That does not look like a valid domain name.")
    if len(q)>253 or '.' not in q or not all(LBL.match(l) for l in q.split('.')) or re.fullmatch(r'[\d.]+',q):raise Bad("Enter a domain name such as example.com (no IP addresses).")
    return q
def resolve(d):
    try:infos=socket.getaddrinfo(d,443,type=socket.SOCK_STREAM)
    except Exception:raise Bad("The domain does not resolve in DNS.")
    for i in infos:
        ip=ipaddress.ip_address(i[4][0])
        if not ip.is_global:raise Bad("That domain resolves to a non-public address, so it cannot be checked.")
    return infos[0][4][0],infos[0][0]
def tlsver(d,ip,fam,v):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);c.check_hostname=False;c.verify_mode=ssl.CERT_NONE
    try:
        c.set_ciphers('ALL:@SECLEVEL=0')
        c.minimum_version=v;c.maximum_version=v
        s=socket.socket(fam,socket.SOCK_STREAM);s.settimeout(5);s.connect((ip,443))
        w=c.wrap_socket(s,server_hostname=d);w.close();return True
    except Exception:return False
def verify(d,ip,fam):
    err=None
    for mx in (None,ssl.TLSVersion.TLSv1_2):
        c=ssl.create_default_context()
        if mx:c.maximum_version=mx
        try:
            s=socket.socket(fam,socket.SOCK_STREAM);s.settimeout(6);s.connect((ip,443))
            w=c.wrap_socket(s,server_hostname=d);w.close();return None
        except ssl.SSLCertVerificationError as e:return e.verify_message
        except Exception as e:err='connect:'+type(e).__name__
    return err
def chain(d,ip):
    for extra in ([],['-tls1_2'],['-tls1_2','-cipher','ALL:@SECLEVEL=0']):
        try:r=subprocess.run(['openssl','s_client','-connect',f'[{ip}]:443','-servername',d,'-showcerts']+extra,input='',capture_output=True,text=True,timeout=12)
        except Exception:continue
        c=re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',r.stdout,re.S)
        if c:return c
    return []
def info(pem):
    r=subprocess.run(['openssl','x509','-noout','-subject','-issuer','-dates','-ext','subjectAltName','-fingerprint','-sha256','-text'],input=pem,capture_output=True,text=True,timeout=8)
    o=r.stdout
    def g(p):
        m=re.search(p,o);return m.group(1).strip() if m else ''
    sans=re.findall(r'DNS:([^\s,]+)',g(r'X509v3 Subject Alternative Name:[^\n]*\n\s*(.*)'))
    return dict(subject=g(r'subject=\s*(.*)'),issuer=g(r'issuer=\s*(.*)'),nb=g(r'notBefore=(.*)'),na=g(r'notAfter=(.*)'),sans=sans,sig=g(r'Signature Algorithm:\s*(\S+)'),key=g(r'Public Key Algorithm:\s*(\S+)'),bits=g(r'Public-Key:\s*\((\d+) bit'))
def cn(s):
    m=re.search(r'CN\s*=\s*([^,]+)',s);return m.group(1).strip() if m else s
def pdate(s):return datetime.datetime.strptime(s,'%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc)
def match(d,sans):
    for s in sans:
        s=s.lower()
        if s==d or (s.startswith('*.') and d.split('.',1)[1:]==[s[2:]]):return True
    return False
def check(d):
    ip,fam=resolve(d)
    try:socket.create_connection((ip,443),timeout=6).close()
    except Exception:raise Bad("Could not connect to port 443. HTTPS may not be enabled on this domain.")
    pems=chain(d,ip)
    if not pems:raise Bad("The server did not present a certificate.")
    cs=[info(p) for p in pems];leaf=cs[0];res=[]
    now=datetime.datetime.now(datetime.timezone.utc)
    ver=verify(d,ip,fam)
    try:left=(pdate(leaf['na'])-now).days
    except Exception:left=None
    if left is None:res.append(('Expiry','warn','Could not read the expiry date.',''))
    elif left<0:res.append(('Expiry','fail',f'Expired {-left} days ago.',leaf['na']))
    elif left<=14:res.append(('Expiry','fail',f'Expires in {left} days. Renew now.',leaf['na']))
    elif left<=30:res.append(('Expiry','warn',f'Expires in {left} days. Check that auto-renewal works.',leaf['na']))
    else:res.append(('Expiry','pass',f'Valid for {left} more days.',leaf['na']))
    ok=match(d,leaf['sans']) or (not leaf['sans'] and cn(leaf['subject']).lower()==d)
    res.append(('Hostname','pass' if ok else 'fail',('The certificate covers '+d+'.') if ok else f'The certificate does not list {d}. Browsers show a name mismatch warning.','Covers: '+', '.join(leaf['sans'][:8])+(' …' if len(leaf['sans'])>8 else '')))
    if ver is None:res.append(('Trust & chain','pass',f'Browsers will trust this certificate. {len(cs)} certificate(s) sent.',' → '.join(cn(c['subject']) for c in cs)))
    else:
        msg=ver
        if ver.startswith('connect:'):msg='A verified handshake could not be completed (the server reset or timed out for a standards-compliant client, or the certificate is untrusted).'
        if 'unable to get local issuer' in ver or 'unable to verify the first' in ver:msg='The chain is incomplete: the server does not send the intermediate certificate. Configure the full chain (fullchain.pem), not just the leaf.'
        elif 'self-signed' in ver or 'self signed' in ver:msg='The certificate is self-signed and not trusted by browsers.'
        elif 'expired' in ver:msg='The certificate has expired.'
        elif 'Hostname mismatch' in ver or 'hostname' in ver.lower():msg='The certificate name does not match the domain.'
        res.append(('Trust & chain','fail',msg+('' if ver.startswith('connect:') else ' ('+ver+')'),' → '.join(cn(c['subject']) for c in cs)))
    res.append(('Issuer','pass',f"Issued by {cn(leaf['issuer'])}.",''))
    bits=int(leaf['bits'] or 0);alg=leaf['key']
    kw='fail' if (alg.startswith('rsa') and bits<2048) else 'pass'
    sg=leaf['sig'].lower();sw='fail' if ('sha1' in sg or 'md5' in sg) else 'pass'
    res.append(('Key & signature',('fail' if 'fail' in (kw,sw) else 'pass'),f"{alg} {bits}-bit key, signature {leaf['sig']}."+(' Weak: use at least RSA 2048 or ECDSA P-256.' if kw=='fail' else '')+(' SHA-1/MD5 signatures are rejected by browsers.' if sw=='fail' else ''),''))
    vs=[('TLS 1.3',ssl.TLSVersion.TLSv1_3),('TLS 1.2',ssl.TLSVersion.TLSv1_2),('TLS 1.1',ssl.TLSVersion.TLSv1_1),('TLS 1.0',ssl.TLSVersion.TLSv1)]
    sup={n:tlsver(d,ip,fam,v) for n,v in vs}
    old=[n for n in('TLS 1.0','TLS 1.1') if sup[n]]
    st='fail' if old else ('pass' if sup['TLS 1.3'] and sup['TLS 1.2'] else 'warn')
    if old:m='Legacy protocol(s) enabled: '+', '.join(old)+'. Disable them; browsers and PCI DSS no longer accept them.'
    elif not sup['TLS 1.3'] and not sup['TLS 1.2']:m='Could not negotiate TLS 1.2 or 1.3.'
    elif not sup['TLS 1.3']:m='TLS 1.2 works, TLS 1.3 is not offered. Enable TLS 1.3 for speed and security.'
    else:m='Modern protocols only: TLS 1.3 and 1.2.'
    res.append(('TLS versions',st,m,'  '.join(f"{n}: {'yes' if v else 'no'}" for n,v in sup.items())))
    return res,leaf,left,cs
