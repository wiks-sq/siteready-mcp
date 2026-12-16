#!/usr/bin/env python3
"""Passive security-header checker. One GET of the homepage, SSRF-protected, rate-limited."""
import socket,ssl,ipaddress,time,html,urllib.parse,collections,threading,http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
PORT=8098;RATE=10;WINDOW=600;GLOBAL=300
hits=collections.defaultdict(list);ghits=[];lock=threading.Lock()
def limited(ip):
    n=time.time()
    with lock:
        hits[ip]=[t for t in hits[ip] if n-t<WINDOW];ghits[:]=[t for t in ghits if n-t<WINDOW]
        if len(hits[ip])>=RATE or len(ghits)>=GLOBAL:return True
        hits[ip].append(n);ghits.append(n);return False
class Bad(Exception):pass
def resolve(host,port):
    try:ips=[a[4][0] for a in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)]
    except Exception:raise Bad("Could not resolve that hostname.")
    if not ips:raise Bad("Could not resolve that hostname.")
    for i in ips:
        a=ipaddress.ip_address(i.split('%')[0])
        if getattr(a,'ipv4_mapped',None):a=a.ipv4_mapped
        if not a.is_global:raise Bad("That address is private or reserved. Only public websites can be checked.")
    return ips[0]
def parse(u):
    u=u.strip()
    if '://' not in u:u='https://'+u
    p=urllib.parse.urlsplit(u)
    if p.scheme not in('http','https') or not p.hostname:raise Bad("Enter a valid http(s) URL.")
    if p.username or p.password:raise Bad("Credentials in URLs are not allowed.")
    port=p.port or(443 if p.scheme=='https' else 80)
    if port not in(80,443):raise Bad("Only ports 80 and 443 are allowed.")
    h=p.hostname.encode('idna').decode()
    try:
        ipaddress.ip_address(h)
    except ValueError:
        if '.' not in h:raise Bad("Enter a public domain name.")
    return p.scheme,h,port,(p.path or '/')+('?'+p.query if p.query else '')
def fetch(url):
    redirs=[]
    for _ in range(4):
        sch,host,port,path=parse(url);ip=resolve(host,port)
        s=socket.create_connection((ip,port),timeout=8)
        if sch=='https':
            c=ssl.create_default_context()
            try:s=c.wrap_socket(s,server_hostname=host)
            except ssl.SSLError as e:raise Bad("TLS problem: "+str(e.reason or e)[:80])
        s.settimeout(8)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: gigs-header-check/1.0 (+https://gigs.marginnotes.me/tools/security-headers/)\r\nAccept: text/html\r\nConnection: close\r\n\r\n".encode())
        buf=b''
        while b'\r\n\r\n' not in buf and len(buf)<65536:
            d=s.recv(4096)
            if not d:break
            buf+=d
        s.close()
        head=buf.split(b'\r\n\r\n')[0].decode('latin1').split('\r\n')
        try:status=int(head[0].split()[1])
        except Exception:raise Bad("The server returned an invalid response.")
        hd=collections.defaultdict(list)
        for l in head[1:]:
            if ':' in l:k,v=l.split(':',1);hd[k.strip().lower()].append(v.strip())
        if status in(301,302,303,307,308) and hd.get('location'):
            redirs.append(url);url=urllib.parse.urljoin(f"{sch}://{host}{path}",hd['location'][0]);continue
        return sch,host,status,hd,redirs
    raise Bad("Too many redirects.")
def grade(sch,hd,redirs):
    R=[]  # (name,points,max,status,detail)
    g=lambda k:hd.get(k,[''])[0]
    v=g('strict-transport-security')
    if sch!='https':R.append(('Strict-Transport-Security',0,20,'fail','Final page was served over plain HTTP, so HSTS cannot apply. Serve the site over HTTPS.'))
    elif not v:R.append(('Strict-Transport-Security',0,20,'fail','Missing. Add: Strict-Transport-Security: max-age=31536000; includeSubDomains'))
    else:
        import re;m=re.search(r'max-age=(\d+)',v,re.I);age=int(m.group(1)) if m else 0
        if age>=15552000:R.append(('Strict-Transport-Security',20,20,'pass',v))
        else:R.append(('Strict-Transport-Security',10,20,'warn',f'max-age is short ({age}s). Use at least 15552000, ideally 31536000. Value: {v}'))
    v=g('content-security-policy')
    if not v:R.append(('Content-Security-Policy',0,25,'fail',"Missing. CSP is the strongest defence against XSS. Start with: Content-Security-Policy: default-src 'self'"))
    elif "'unsafe-eval'" in v or any("'unsafe-inline'" in d and d.strip().startswith(('script-src','default-src')) for d in v.split(';')):R.append(('Content-Security-Policy',15,25,'warn','Present but allows unsafe-inline/unsafe-eval scripts, which weakens it. Value: '+v[:200]))
    else:R.append(('Content-Security-Policy',25,25,'pass',v[:200]))
    v=g('x-frame-options');csp=g('content-security-policy')
    if v.upper() in('DENY','SAMEORIGIN'):R.append(('X-Frame-Options',15,15,'pass',v))
    elif 'frame-ancestors' in csp:R.append(('X-Frame-Options',15,15,'pass','Not set, but CSP frame-ancestors covers clickjacking.'))
    else:R.append(('X-Frame-Options',0,15,'fail','Missing. Add: X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors).'))
    v=g('x-content-type-options')
    R.append(('X-Content-Type-Options',10,10,'pass',v) if v.lower()=='nosniff' else ('X-Content-Type-Options',0,10,'fail','Missing. Add: X-Content-Type-Options: nosniff'))
    v=g('referrer-policy')
    if v:R.append(('Referrer-Policy',10,10,'pass',v) if 'unsafe-url' not in v and v!='no-referrer-when-downgrade' else ('Referrer-Policy',5,10,'warn','Weak value: '+v))
    else:R.append(('Referrer-Policy',0,10,'fail','Missing. Add: Referrer-Policy: strict-origin-when-cross-origin'))
    v=g('permissions-policy') or g('feature-policy')
    R.append(('Permissions-Policy',10,10,'pass',v[:200]) if v else ('Permissions-Policy',0,10,'fail','Missing. Add e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()'))
    ck=hd.get('set-cookie',[])
    if not ck:R.append(('Cookies',10,10,'pass','No cookies set on the homepage response.'))
    else:
        bad=[]
        for c in ck:
            n=c.split('=')[0];l=c.lower()
            miss=[x for x,ok in(('Secure','secure' in l),('HttpOnly','httponly' in l),('SameSite','samesite' in l)) if not ok]
            if miss:bad.append(f"{n}: missing {', '.join(miss)}")
        R.append(('Cookies',10,10,'pass',f'{len(ck)} cookie(s), all with Secure, HttpOnly and SameSite.') if not bad else ('Cookies',max(0,10-3*len(bad)) if len(bad)<4 else 0,10,'warn' if len(bad)<len(ck) else 'fail','; '.join(bad)[:300]))
    t=sum(r[1] for r in R);m=sum(r[2] for r in R);pct=100*t/m
    L='A+' if pct>=95 else 'A' if pct>=85 else 'B' if pct>=70 else 'C' if pct>=55 else 'D' if pct>=40 else 'E' if pct>=20 else 'F'
    return L,round(pct),R
