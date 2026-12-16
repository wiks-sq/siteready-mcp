#!/usr/bin/env python3
"""HTTP redirect + canonical checker. Public IPs only (SSRF guard, re-validated on every hop), GET only, max 8 hops, rate-limited, no target logging."""
import re,ssl,socket,time,html,urllib.parse,collections,threading,ipaddress,http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
PORT=8095;RATE=8;WINDOW=600;GLOBAL=250;MAXHOPS=8
hits=collections.defaultdict(list);ghits=[];lock=threading.Lock()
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
def resolve(h,port):
    try:infos=socket.getaddrinfo(h,port,type=socket.SOCK_STREAM)
    except Exception:raise Bad("DNS lookup failed for "+h+".")
    for i in infos:
        if not ipaddress.ip_address(i[4][0]).is_global:raise Bad(h+" resolves to a non-public address.")
    return infos[0][4][0],infos[0][0]
def fetch(url):
    """One GET without following redirects. Returns (status,headers,body-prefix)."""
    u=urllib.parse.urlsplit(url);host=u.hostname;https=u.scheme=='https';port=u.port or (443 if https else 80)
    if u.scheme not in('http','https') or port not in(80,443,8080,8443):raise Bad("Redirect target uses an unsupported scheme or port.")
    host=host.encode('idna').decode()
    ip,fam=resolve(host,port)
    s=socket.socket(fam,socket.SOCK_STREAM);s.settimeout(7);s.connect((ip,port))
    if https:
        c=ssl.create_default_context();c.check_hostname=False;c.verify_mode=ssl.CERT_NONE
        s=c.wrap_socket(s,server_hostname=host)
    path=(u.path or '/')+('?'+u.query if u.query else '')
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: {u.netloc.split('@')[-1]}\r\nUser-Agent: MarginNotes-RedirectChecker/1.0 (+https://gigs.marginnotes.me/tools/redirect-checker/)\r\nAccept: text/html\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode())
    buf=b''
    while len(buf)<40000:
        try:d=s.recv(8192)
        except Exception:break
        if not d:break
        buf+=d
    s.close()
    head,_,body=buf.partition(b'\r\n\r\n');lines=head.decode('latin1').split('\r\n')
    m=re.match(r'HTTP/\S+ (\d{3})',lines[0])
    if not m:raise Bad("The server at "+host+" did not return a valid HTTP response.")
    hd={}
    for l in lines[1:]:
        if ':' in l:k,v=l.split(':',1);hd.setdefault(k.strip().lower(),v.strip())
    return int(m.group(1)),hd,body.decode('utf-8','replace')
def trace(url):
    hops=[];seen=set();cur=url;err=None
    for _ in range(MAXHOPS+1):
        if cur in seen:err='loop';break
        seen.add(cur)
        try:st,hd,body=fetch(cur)
        except Bad as e:err=str(e);break
        except Exception:err='Could not connect to '+(urllib.parse.urlsplit(cur).netloc[:100])+'.';break
        hops.append((cur,st,hd.get('location',''),body,hd))
        if st in(301,302,303,307,308) and hd.get('location'):
            cur=urllib.parse.urljoin(cur,hd['location'])
            if len(hops)>MAXHOPS:err='toomany';break
        else:break
    else:err='toomany'
    return hops,err
def short(u):return u if len(u)<=90 else u[:87]+'…'
def chainstr(hops):return ' → '.join(f"{short(u)} [{st}]" for u,st,_,_,_ in hops)
def check(d):
    res=[]
    alt=d[4:] if d.startswith('www.') else 'www.'+d
    h1,e1=trace('http://'+d+'/')
    if not h1:raise Bad(e1 or "Could not reach the site over HTTP.")
    h2,e2=trace('https://'+d+'/')
    ha,ea=trace('https://'+alt+'/')
    # 1 HTTP -> HTTPS
    perm=(301,308)
    fin1=urllib.parse.urlsplit(h1[-1][0])
    if fin1.scheme=='https' and len(h1)>1:
        first=h1[0][1]
        if first in perm:res.append(('HTTP → HTTPS','pass','http:// redirects to https:// with a permanent '+str(first)+'.',chainstr(h1)))
        else:res.append(('HTTP → HTTPS','warn',f'http:// redirects to https:// with a temporary {first}. Use 301 (or 308) so search engines transfer signals.',chainstr(h1)))
    elif fin1.scheme=='https':res.append(('HTTP → HTTPS','pass','Served over HTTPS.',chainstr(h1)))
    else:res.append(('HTTP → HTTPS','fail','http:// does not redirect to https://. Visitors and search engines can reach an insecure copy of every page.',chainstr(h1)))
    # 2 chain length / loops
    def hopcount(h,e):return len(h)-1
    worst=max(hopcount(h1,e1),hopcount(h2,e2),hopcount(ha,ea))
    loops=[e for e in(e1,e2,ea) if e=='loop'];many=[e for e in(e1,e2,ea) if e=='toomany']
    if loops:res.append(('Redirect loop','fail','A redirect loop was detected. Browsers show "too many redirects" (ERR_TOO_MANY_REDIRECTS).',chainstr(max((h1,h2,ha),key=len))))
    elif many:res.append(('Redirect chain','fail',f'More than {MAXHOPS} redirects in a row. Browsers and crawlers give up after about 5 to 10.',''))
    elif worst>=3:res.append(('Redirect chain','warn',f'The longest chain has {worst} redirects. Point each variant straight at the final URL: every extra hop adds latency and loses crawl budget.',chainstr(max((h1,h2,ha),key=len))))
    else:res.append(('Redirect chain','pass',f'At most {worst} redirect(s) from any variant to the final page.',''))
    # 3 final status
    ends=[(n,h) for n,h,e in(('http://'+d,h1,e1),('https://'+d,h2,e2),('https://'+alt,ha,ea)) if h and not e]
    if ends:
        bad=[(n,h[-1][1]) for n,h in ends if h[-1][1]>=400]
        if bad:res.append(('Final status','fail','; '.join(f'{n} ends with HTTP {s}' for n,s in bad)+'.',''))
        else:res.append(('Final status','pass','Every variant ends on a page returning HTTP 200 (or similar success).',', '.join(f'{n} → {h[-1][1]}' for n,h in ends)))
    # 4 canonical host
    finals={}
    for n,h,e in(('http://'+d,h1,e1),('https://'+d,h2,e2),('https://'+alt,ha,ea)):
        if h and not e and h[-1][1]<400:finals[n]=h[-1][0]
    keys={(urllib.parse.urlsplit(u).scheme,urllib.parse.urlsplit(u).netloc.lower(),urllib.parse.urlsplit(u).path or '/') for u in finals.values()}
    if len(finals)<3 and ea and ha and ha[-1][1]>=400 or (not ha and ea):
        res.append(('www / non-www','warn',f'https://{alt} could not be reached. If visitors type it, they get an error: add a redirect (and DNS record) for it.',(ea or '')))
    elif len(keys)==1:res.append(('www / non-www','pass','All four variants (http/https, www and non-www) end on the same URL: '+short(list(finals.values())[0]),''))
    elif keys:res.append(('www / non-www','fail','The variants end on different URLs, so search engines may index duplicates: '+'; '.join(sorted(short(u) for u in set(finals.values())))+'. Redirect every variant to one canonical URL.',''))
    # 5 downgrade / cross-host
    down=[u for h in(h1,h2,ha) for i,(u,st,loc,_,_) in enumerate(h) if i>0 and u.startswith('http://') and h[i-1][0].startswith('https://')]
    if down:res.append(('HTTPS downgrade','fail','A redirect sends visitors from https:// back to http://: '+short(down[0]),''))
    else:res.append(('HTTPS downgrade','pass','No redirect drops from HTTPS to HTTP.',''))
    # 6 temporary vs permanent for host canonicalisation
    temp=[(u,st) for h in(h1,h2,ha) for (u,st,loc,_,_) in h[:-1] if st in(302,303,307)]
    if temp:res.append(('Permanent redirects','warn',f'{len(temp)} redirect(s) use a temporary status ({temp[0][1]}). For www/https canonicalisation use 301 or 308, otherwise search engines may keep the old URL.',short(temp[0][0])))
    elif any(len(h)>1 for h in(h1,h2,ha)):res.append(('Permanent redirects','pass','Redirects use permanent statuses (301/308).',''))
    # 7 canonical tag on final page
    fh=h2 if h2 and not e2 else None
    if fh and fh[-1][1]<400:
        body=fh[-1][3];m=re.search(r'<link\b[^>]*rel=["\']?canonical["\']?[^>]*>',body,re.I)
        if m:
            hm=re.search(r'href=["\']?([^"\'\s>]+)',m.group(0),re.I)
            if hm:
                tgt=urllib.parse.urljoin(fh[-1][0],html.unescape(hm.group(1)))
                same=urllib.parse.urlsplit(tgt).netloc.lower()==urllib.parse.urlsplit(fh[-1][0]).netloc.lower() and tgt.startswith('https://')
                res.append(('Canonical tag','pass' if same else 'warn',('The page declares its own canonical URL: ' if same else 'The canonical tag points to a different host or to http://: ')+short(tgt)+('' if same else '. Make sure that is intentional.'),''))
            else:res.append(('Canonical tag','warn','A canonical link tag exists but has no href.',''))
        else:res.append(('Canonical tag','warn','The homepage has no <link rel="canonical"> tag. Add one so search engines know the preferred URL.',''))
    return res
