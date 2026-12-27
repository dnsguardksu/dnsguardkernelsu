package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEvents(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "log"), 0o700)
	d := &Daemon{p: Paths{data: dir, mod: dir}, cfg: defaultConfig()}
	d.applyKeepEvents()
	d.event("bad", "ev_off")
	for i := range 300 {
		d.event("info", "ev_switch", fmt.Sprint(i), "b")
	}
	if len(d.events) != maxEvents+1 || d.events[0].level != "bad" {
		t.Fatalf("uyarı düştü: %d %v", len(d.events), d.events[0])
	}
	os.WriteFile(filepath.Join(dir, "log", "rebinding.log"), []byte("x"), 0o600)
	d.cfg.KeepEvents = false
	d.applyKeepEvents()
	d.event("bad", "ev_off")
	left, _ := filepath.Glob(filepath.Join(dir, "log", "*"))
	if len(d.events) != 0 || len(left) != 0 {
		t.Fatalf("kayıt kaldı: %d olay, %v", len(d.events), left)
	}
	conf, err := writeProxyConfig(d.p, d.cfg)
	b, _ := os.ReadFile(conf)
	if err != nil || strings.Contains(string(b), "log_file") {
		t.Fatal("proxy günlük tutuyor", err)
	}
}

func TestLocalNames(t *testing.T) {
	for s, want := range map[string]string{
		"1.1.1.1 via 192.168.1.1 dev wlan0 table 1021 src 192.168.1.50 uid 0": "192.168.1.1",
		"1.1.1.1 via 10.20.0.1 dev rmnet0 table 1022 src 10.20.0.7 uid 0":     "",
		"1.1.1.1 dev ccmni1 table 1022 src 10.20.0.7 uid 0":                   "",
		"1.1.1.1 via 100.64.0.1 dev wlan0 src 100.64.0.9":                     "",
		"1.1.1.1 via 8.8.8.8 dev wlan0 src 8.8.8.9":                           "",
		"": "",
	} {
		if got := parseRoute(s); got != want {
			t.Errorf("%q: %q", s, got)
		}
	}
	d := &Daemon{cfg: defaultConfig(), mode: ModeOpen, router: "127.0.0.1"}
	for name, rcode := range map[string]byte{"nas.lan": 3, "example.com": 5, "evil.lan.example.com": 5, "xlan": 5, "a.home.arpa": 3, "home.arpa": 3} {
		q, _ := buildQuery(name, 1)
		if r := d.answerLocal(q); r == nil || r[3]&15 != rcode || r[0] != q[0] || r[1] != q[1] {
			t.Errorf("%s: %x", name, r)
		}
	}
	for _, bad := range [][]byte{nil, make([]byte, 12), make([]byte, 40), {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63, 'a', 0, 0, 1}} {
		if d.answerLocal(bad) != nil {
			t.Errorf("bozuk pakete yanıt: %x", bad)
		}
	}
}

func TestRules(t *testing.T) {
	c := defaultConfig()
	has := func(r map[string][]string, s string) bool {
		return slices.ContainsFunc(append(slices.Clone(r["nat"]), r["filter"]...), func(l string) bool { return strings.Contains(l, s) })
	}
	if has(rules(c, ModeOpen, false, false), "--mark 0x10000000") {
		t.Error("kapalıyken modem istisnası var")
	}
	c.Router = "192.168.1.1"
	r := rules(c, ModeOpen, false, false)
	if !strings.Contains(r["nat"][0], "192.168.1.1") || !strings.Contains(r["nat"][0], "--uid-owner 0") {
		t.Error(r["nat"])
	}
	if has(rules(c, ModeOpen, true, true), "192.168.1.1") {
		t.Error("IPv6 kurallarında IPv4 adresi")
	}
	if !has(r, "dg_own -d 86.54.11.13 ") || has(rules(c, ModeLocked, false, false), "dg_own -d 86.54.11.13 ") {
		t.Error("hız testi istisnası yalnızca koruma açıkken olmalı")
	}
}

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range catalog {
		if k := e.Host + e.Path; seen[k] || seen[e.Name] {
			t.Errorf("yinelenen: %s", e.Name)
		} else {
			seen[k], seen[e.Name] = true, true
		}
		if !slices.Contains([]string{"plain", "malware", "ads", "family"}, e.Group) {
			t.Errorf("%s: grup %q", e.Name, e.Group)
		}
		if !slices.ContainsFunc(dohNames, func(n string) bool { return e.Host == n || strings.HasSuffix(e.Host, "."+n) }) {
			t.Errorf("%s ad engelinde yok", e.Host)
		}
	}
}

// Ağ adresi sürekli değişse bile, hiçbir sunucuya ulaşılamıyorsa kill-switch devreye girmeli.
func TestGrace(t *testing.T) {
	now := time.Now()
	run := func(d *Daemon, sec int, each func(i int)) (locked int) {
		for i := range sec {
			now = now.Add(time.Second)
			if each != nil {
				each(i)
			}
			if d.mode = d.desired(now); d.mode == ModeLocked {
				return i + 1
			}
		}
		return 0
	}
	start := func() *Daemon {
		return &Daemon{cfg: defaultConfig(), mode: ModeOpen, pid: 1, net: "10.0.0.2", state: ProxyState{Usable: true}}
	}
	d := start()
	d.desired(now)
	d.state.Usable = false
	if n := run(d, 60, nil); n < 14 || n > 18 {
		t.Errorf("%d sn sonra kilitlendi", n)
	}
	d = start()
	d.desired(now)
	d.state.Usable = false
	if n := run(d, 200, func(i int) { d.net = fmt.Sprintf("10.0.0.%d", i/3) }); n < 14 || n > 18 {
		t.Errorf("adres sürekli değişirken: %d", n)
	}
	d = start() // kısa kesintiler birikmemeli
	if n := run(d, 300, func(i int) { d.state.Usable = i%12 == 0 }); n != 0 {
		t.Errorf("kısa kesintide %d. saniyede kilitlendi", n)
	}
	d = start() // ağ yokken kilitlenmez, gelince süre baştan başlar
	d.net, d.state.Usable = "", false
	if n := run(d, 3600, nil); n != 0 {
		t.Errorf("ağ yokken kilitlendi: %d", n)
	}
	d.net = "10.0.0.9"
	if n := run(d, 60, nil); n < 14 || n > 18 {
		t.Errorf("ağ gelince %d", n)
	}
	d = start()
	d.pid, d.state = 0, ProxyState{}
	if d.desired(now) != ModeLocked {
		t.Error("proxy ölünce hemen kilitlenmeli")
	}
}

// fakeIptables, kuralları dosyada tutan sahte iptables araçları kurar. "busy" dosyası varken kural yüklenemez.
func fakeIptables(t *testing.T) (busy func(bool), rules func() string) {
	dir := t.TempDir()
	tool := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nD="+dir+"\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"iptables", "ip6tables"} {
		tool(v+"-save", "cat $D/"+v+".rules 2>/dev/null; exit 0")
		tool(v+"-restore", `[ -f $D/busy ] && { echo "Another app is currently holding the xtables lock" >&2; exit 4; }
awk '/^[*:]/{print} /^-I /{sub(/^-I /,"-A "); sub(/ 1 -j/," -j"); print} /^-A /{print}' > $D/`+v+`.rules`)
	}
	tool("ip", "exit 0")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	flag := filepath.Join(dir, "busy")
	return func(on bool) {
			if on {
				os.WriteFile(flag, nil, 0o644)
			} else {
				os.Remove(flag)
			}
		}, func() string {
			b, _ := os.ReadFile(filepath.Join(dir, "iptables.rules"))
			return string(b)
		}
}

// Kurallar bir kez yüklenemezse yeniden denenmeli; yoksa duraklatma bitse de şifresiz DNS çıkmaya devam ederdi.
func TestFirewallRetry(t *testing.T) {
	busy, rules := fakeIptables(t)
	d := &Daemon{p: Paths{data: t.TempDir(), mod: t.TempDir()}, cfg: defaultConfig(), fw: newFirewall(), pid: 1, net: "192.168.1.5",
		state: ProxyState{Usable: true, Healthy: true, Ready: true, Active: "quad9"}, downAt: map[string]time.Time{}, downSaid: map[string]bool{}}
	codes := func() (out []string) {
		for _, e := range d.events {
			out = append(out, e.m.Code)
		}
		return
	}
	d.pause(5)
	if d.mode != ModePaused || !d.fwOK {
		t.Fatal(d.mode, d.fwErr)
	}
	busy(true)
	d.resume()
	if d.fwOK || strings.Contains(rules(), "--dport 53") {
		t.Fatal("deneme başarısız olmalıydı")
	}
	if slices.Contains(codes(), "ev_open") {
		t.Error("kurallar yokken 'koruma açık' olayı yazıldı")
	}
	for range 3 { // hâlâ meşgul: olay listesini doldurmasın
		d.fwRetry = time.Time{}
		d.reconcile(false)
		d.tick(1)
	}
	if n := strings.Count(strings.Join(codes(), " "), "ev_fw_error"); n != 1 {
		t.Errorf("%d hata olayı", n)
	}
	if wait := time.Until(d.fwRetry); wait < 10*time.Second || wait > time.Minute {
		t.Errorf("denemeler seyrelmedi: %v", wait)
	}
	busy(false)
	d.tick(1)
	if d.fwOK {
		t.Error("beklemeden denendi")
	}
	d.fwRetry = time.Now()
	d.tick(1)
	if !d.fwOK || !strings.Contains(rules(), "--dport 53 -j REDIRECT") {
		t.Error("kurallar yerine gelmedi:", d.fwErr)
	}
	if c := codes(); !slices.Equal(c[len(c)-2:], []string{"ev_fw_back", "ev_open"}) {
		t.Error(c)
	}
	busy(true) // kapatma da yeniden denenmeli
	d.setOff(true)
	busy(false)
	d.fwRetry = time.Now()
	d.tick(1)
	if !d.fwOK || d.mode != ModeOff || strings.Contains(rules(), "-j dg_out") {
		t.Error("kapatma tamamlanmadı", d.mode, d.fwErr)
	}
}

// Go'nun saati telefon uyurken durur; duraklatma yine de zamanında bitmeli.
func TestPauseClock(t *testing.T) {
	real := uptime
	defer func() { uptime = real }()
	slept := time.Duration(0)
	uptime = func() time.Duration { return real() + slept }
	fakeIptables(t)
	d := &Daemon{p: Paths{data: t.TempDir(), mod: t.TempDir()}, cfg: defaultConfig(), fw: newFirewall(), pid: 1, net: "x", state: ProxyState{Usable: true}}
	if err := d.pause(5); err != nil || d.mode != ModePaused {
		t.Fatal(err, d.mode)
	}
	if s := d.status(); s.PauseLeft < 295 || s.PauseLeft > 301 {
		t.Error(s.PauseLeft)
	}
	slept = 4 * time.Minute
	if d.reconcile(false); d.mode != ModePaused {
		t.Error("erken bitti")
	}
	slept = 301 * time.Second
	if d.reconcile(false); d.mode != ModeOpen || d.status().PauseLeft != 0 {
		t.Error("uykuda geçen süre sayılmadı", d.mode)
	}
}

// Çalışan süreç yokken değişen ayar, sonraki sürecin denetimini kapatmamalı.
func TestRestartFlag(t *testing.T) {
	d := &Daemon{cfg: defaultConfig(), off: true}
	d.restartProxy()
	if d.expected {
		t.Error("beklenen bir kapanış yok")
	}
}
