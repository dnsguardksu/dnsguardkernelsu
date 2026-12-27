#!/usr/bin/env python3
"""Bekletmeden yanıt (serve_expired), yedeğe de sorma (hedge) ve REFUSED davranışı. Kullanım: features_bench.py PORT"""
import socket,struct,random,time,sys,re,collections,threading
ADDR=('127.0.0.1',int(sys.argv[1])); fails=0
def setm(n,m): open(f'/tmp/ctl/{n}','w').write(m)
def q(name,t=1,to=6):
    i=random.randrange(65536); p=struct.pack('>HHHHHH',i,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\0'+struct.pack('>HH',t,1)
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(to); a=time.time()
    try: s.sendto(p,ADDR); r=s.recv(4096)
    except Exception: return None,None,None,None
    finally: s.close()
    assert struct.unpack('>H',r[:2])[0]==i
    n=struct.unpack('>H',r[6:8])[0]; ip=ttl=None
    if n and t==1: ip='.'.join(map(str,r[len(p)+12:len(p)+16])); ttl=struct.unpack('>I',r[len(p)+6:len(p)+10])[0]
    return (time.time()-a)*1000,r[3]&15,ip,ttl
def ok(c,t):
    global fails; fails+=not c; print(('GEÇTİ ' if c else 'KALDI ')+t,flush=True)
def used(pat):
    return collections.Counter(m[1] for l in open('/tmp/mock.log') if (m:=re.match(r'\S+ Q (\S+) '+pat,l)))
S='cloudflare quad9 adguard'.split()
for n in S: setm(n,'ok')
time.sleep(1)
# süresi dolan yanıt
a=q('shortlived.example.net'); time.sleep(2.2); setm('cloudflare','slow:200')
n0=sum(used('shortlived').values())
rs=[None]*20
def f(i): rs[i]=q('shortlived.example.net')
T=[threading.Thread(target=f,args=(i,)) for i in range(20)]; [t.start() for t in T]; [t.join() for t in T]
ok(max(r[0] for r in rs)<60 and all(r[2]==a[2] and r[3]<=30 for r in rs),f'süresi dolan yanıt hemen verildi (en yavaş {max(r[0] for r in rs):.0f} ms, TTL {rs[0][3]})')
time.sleep(.8); n1=sum(used('shortlived').values()); ok(n1-n0==1,f'20 eş zamanlı soru için sunucuya {n1-n0} yenileme gitti')
b=q('shortlived.example.net'); ok(b[2]!=a[2],f'yenilenen yanıt önbelleğe girdi ({a[2]} -> {b[2]})')
# yavaş sunucu: yedeğe de sor
setm('cloudflare','slow:3000'); L=[q(f'h{i}.example.org') for i in range(12)]
ok(all(r[1]==0 for r in L) and max(r[0] for r in L)<750,f'yanıt 3 sn gecikince yedek yanıtladı (en yavaş {max(r[0] for r in L):.0f} ms) {dict(used("h[0-9]+.example.org"))}')
setm('cloudflare','ok'); time.sleep(8) # adları 3 sn'de yanıtlayan sunucu 5 sn dinlendirilir, sonra ona dönülür
L=[q(f'n{i}.example.org') for i in range(40)]; u=used('n[0-9]+.example.org')
ok(u['cloudflare']>=36 and sum(u.values())<=42,f'normalde yedeğe sorulmuyor {dict(u)}')
# REFUSED
setm('cloudflare','refused'); L=[q(f'r{i}.example.org') for i in range(20)]; u=used('r[0-9]+.example.org')
ok(all(r[1]==0 for r in L) and u['cloudflare']==3,f'REFUSED istemciye yansımadı, sunucu dinlendirildi {dict(u)}')
for n in S: setm(n,'refused')
r=q('hepsi.example.org'); ok(r[1]==5,f'hepsi geri çevirince REFUSED ({r[1]}) {r[0]:.0f} ms')
for n in S: setm(n,'ok')
time.sleep(16); L=[q(f's{i}.example.org') for i in range(10)]; u=used('s[0-9]+.example.org'); ok(u['cloudflare']==10,f'dinlenme bitince en hızlıya dönüldü {dict(u)}')
# engel yanıtı
a=q('adblocked.example.net'); b=q('adblocked.example.net'); ok(a[1]==0 and a[2] is None and b[0]<5,f'0.0.0.0 yerine boş yanıt, önbellekte ({a[0]:.0f} -> {b[0]:.1f} ms)')
print('SONUÇ:',('hata yok' if not fails else f'{fails} hata')); sys.exit(fails>0)
