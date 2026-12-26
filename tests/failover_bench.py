#!/usr/bin/env python3
"""Failover/failback ölçümü: 150 ms'de bir benzersiz sorgu; hangi sunucunun yanıtladığı mock günlüğünden okunur."""
import socket,struct,threading,time,random,sys,os,subprocess,re
CTL='/tmp/ctl'; ADDR=('127.0.0.1',int(sys.argv[2]) if len(sys.argv)>2 else 5354)
def setm(n,m): open(f'{CTL}/{n}','w').write(m)
def q(name,t=1,to=6):
    i=random.randrange(65536); p=struct.pack('>HHHHHH',i,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\0'+struct.pack('>HH',t,1)
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(to); a=time.time()
    try: s.sendto(p,ADDR); r=s.recv(4096); return time.time()-a, r[3]&15
    except Exception: return None,None
    finally: s.close()
res=[]
def one(k,t0):
    st=time.time()-t0; d,rc=q(f'q{k}.example.com'); res.append((k,st,d,rc))
def run(sec,t0,k0):
    k=k0; end=time.time()+sec; th=[]
    while time.time()<end:
        t=threading.Thread(target=one,args=(k,t0)); t.start(); th.append(t); k+=1; time.sleep(.15)
    return k,th
def log(): 
    m={}
    for l in open('/tmp/mock.log'):
        x=re.match(r'\S+ Q (\S+) q(\d+)\.example',l)
        if x: m[int(x[2])]=x[1]
    return m
def phase(title,ks):
    m=log(); r=[x for x in res if x[0] in ks]; ok=[x for x in r if x[2] is not None]
    c={}
    for x in ok: c[m.get(x[0],'?')]=c.get(m.get(x[0],'?'),0)+1
    l=sorted(x[2]*1000 for x in ok)
    print(f'{title}: {len(r)} sorgu, yanıtsız {len(r)-len(ok)}, en yavaş {l[-1] if l else 0:.0f} ms, medyan {l[len(l)//2] if l else 0:.0f} ms, dağılım {c}',flush=True)
fail=sys.argv[1]; up=int(sys.argv[3]) if len(sys.argv)>3 else 60
for n in 'cloudflare quad9 adguard'.split(): setm(n,'ok')
T=[];t0=time.time()
k,t=run(5,t0,0); T+=t; a=k; time.sleep(.5); phase('1) normal',range(0,a))
setm('cloudflare',fail); tf=time.time()-t0
k,t=run(15,t0,k); T+=t; [x.join() for x in T]; phase(f'2) en hızlı sunucu "{fail}"',range(a,k)); b=k
setm('cloudflare','ok'); tu=time.time()-t0
k,t=run(up,t0,k); T+=t; [x.join() for x in T]; phase('3) sunucu geri geldi',range(b,k)); m=log()
back=[x for x in sorted(res) if x[0]>=b and m.get(x[0])=='cloudflare']
sus=None
s=sorted(x for x in res if x[0]>=b)
for i,x in enumerate(s):
    if all(m.get(y[0])=='cloudflare' for y in s[i:i+10]) and len(s[i:i+10])==10: sus=x[1]-tu; break
print('   en hızlıya kalıcı dönüş:', f'{sus:.1f} sn' if sus is not None else f'{up} sn içinde dönmedi')
