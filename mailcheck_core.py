#!/usr/bin/env python3
"""Email-auth (SPF/DKIM/DMARC) checker. DNS TXT lookups via dig, strict domain validation, rate-limited."""
import re,subprocess,time,html,urllib.parse,collections,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
PORT=8097;RATE=10;WINDOW=600;GLOBAL=300
SEL=['google','default','selector1','selector2','k1','k2','s1','s2','mail','dkim','smtp','mandrill','zoho','mxvault','everlytickey1','cm','protonmail','fm1','pic','scph0']
hits=collections.defaultdict(list);ghits=[];lock=threading.Lock()
def limited(ip):
    n=time.time()
    with lock:
        hits[ip]=[t for t in hits[ip] if n-t<WINDOW];ghits[:]=[t for t in ghits if n-t<WINDOW]
        if len(hits[ip])>=RATE or len(ghits)>=GLOBAL:return True
        hits[ip].append(n);ghits.append(n);return False
class Bad(Exception):pass
LBL=re.compile(r'^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$')
def clean(q):
    q=q.strip().lower()
    q=re.sub(r'^[a-z]+://','',q);q=re.sub(r'^.*@','',q);q=re.split(r'[/?#:]',q)[0].strip('.')
    if q.startswith('www.'):q=q[4:]
    try:q=q.encode('idna').decode()
    except Exception:raise Bad("That does not look like a valid domain name.")
    if len(q)>253 or '.' not in q or not all(LBL.match(l) for l in q.split('.')) or re.fullmatch(r'[\d.]+',q):raise Bad("Enter a domain name such as example.com (no IP addresses).")
    return q
def txt(name):
    try:r=subprocess.run(['dig','+short','+time=3','+tries=2','TXT',name],capture_output=True,text=True,timeout=10,stdin=subprocess.DEVNULL)
    except Exception:return None
    if r.returncode!=0:return None
    out=[]
    for l in r.stdout.splitlines():
        l=l.strip()
        if l.startswith('"'):out.append(''.join(re.findall(r'"([^"]*)"',l)))
    return out
def mx(d):
    try:r=subprocess.run(['dig','+short','+time=3','+tries=2','MX',d],capture_output=True,text=True,timeout=10,stdin=subprocess.DEVNULL)
    except Exception:return []
    return [l.split()[-1].rstrip('.') for l in r.stdout.splitlines() if l.strip()]
def spf(d):
    t=txt(d)
    if t is None:return ('fail','DNS lookup failed.','')
    r=[x for x in t if x.lower().startswith('v=spf1')]
    if not r:return ('fail','No SPF record found. Receivers cannot verify which servers may send for this domain.','v=spf1 include:_spf.your-provider.com ~all')
    if len(r)>1:return ('fail','Multiple SPF records. This is a permanent error (RFC 7208): merge them into one.',r[0])
    v=r[0];low=v.lower()
    n=len(re.findall(r'(?:^|\s)[+?~-]?(include:|a\b|mx\b|ptr\b|exists:|redirect=)',low))
    if re.search(r'(?:^|\s)\+?all\b',low):return ('fail','Ends in +all, which lets anyone send as you. Use ~all or -all.',v)
    if re.search(r'(?:^|\s)\?all\b',low):return ('warn','Ends in ?all (neutral): provides no protection. Use ~all or -all.',v)
    if 'ptr' in low.split():return ('warn','Uses the deprecated ptr mechanism.',v)
    if n>10:return ('fail',f'About {n} DNS-lookup mechanisms; the limit is 10 and above it SPF returns permerror.',v)
    if re.search(r'(?:^|\s)-all\b',low):return ('pass',f'Valid, strict policy (-all), about {n} of 10 lookups.',v)
    if re.search(r'(?:^|\s)~all\b',low):return ('pass',f'Valid, softfail policy (~all), about {n} of 10 lookups. Fine while DMARC enforces; -all is stricter.',v)
    if 'redirect=' in low:return ('pass','Valid; delegates via redirect=.',v)
    return ('warn','No "all" mechanism at the end. Add ~all or -all.',v)
def dmarc(d):
    t=txt('_dmarc.'+d);h=d
    if t is not None and not [x for x in t if x.lower().startswith('v=dmarc1')]:
        parts=d.split('.')
        if len(parts)>2:
            o='.'.join(parts[-2:]);t2=txt('_dmarc.'+o)
            if t2 and [x for x in t2 if x.lower().startswith('v=dmarc1')]:t=t2;h=o
    if t is None:return ('fail','DNS lookup failed.','')
    r=[x for x in t if x.lower().startswith('v=dmarc1')]
    if not r:return ('fail','No DMARC record found. Spoofed mail is not rejected and you get no reports.','v=DMARC1; p=none; rua=mailto:dmarc@'+d)
    if len(r)>1:return ('fail','Multiple DMARC records; receivers ignore all of them. Keep one.',r[0])
    v=r[0];tags=dict((a.strip().lower(),b.strip()) for a,_,b in (x.partition('=') for x in v.split(';')) if a.strip())
    p=tags.get('p','').lower();pct=tags.get('pct','100');note=f' (inherited from {h})' if h!=d else ''
    if p not in('none','quarantine','reject'):return ('fail','Invalid or missing p= tag.',v)
    if p=='none':return ('warn','Monitoring only (p=none): spoofed mail is still delivered. Read the reports, then move to quarantine and reject.'+note,v)
    if pct!='100':return ('warn',f'Policy p={p} applies to only {pct}% of mail. Raise pct to 100.'+note,v)
    return ('pass',f'Enforcing policy p={p}.'+note+('' if 'rua' in tags else ' Add rua=mailto:... to receive reports.'),v)
def dkim(d):
    f=[]
    for s in SEL:
        t=txt(f'{s}._domainkey.{d}')
        if t and any('p=' in x.lower() or 'v=dkim1' in x.lower() for x in t):f.append(s)
    if f:return ('pass','Found DKIM key for selector(s): '+', '.join(f)+'.',', '.join(f))
    return ('warn',"No DKIM key found at "+str(len(SEL))+" common selectors. This does not prove DKIM is missing: your provider may use a custom selector. Check a real message's DKIM-Signature header (s=...).",'selector._domainkey.'+d+'  TXT  "v=DKIM1; k=rsa; p=..."')
