package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var shell = "/system/bin/sh"

func script(n string) {
	c := exec.Command(shell, MOD+"/"+n)
	c.Env = append(os.Environ(), "KSU=true", "ARCH=arm64", "ASH_STANDALONE=1")
	if o, err := c.CombinedOutput(); err != nil || len(o) > 0 {
		fmt.Printf("   %s: %v %s\n", n, err, o)
	}
}
func servers() string {
	var o []string
	for _, x := range status().Servers {
		o = append(o, fmt.Sprintf("%s up=%v %.0fms %s", x.Name, x.Up, x.RTT, x.Reason))
	}
	return strings.Join(o, " | ")
}

func scenarios() {
	if b, err := os.ReadFile("/proc/cmdline"); err == nil && strings.Contains(string(b), "shell=ash") {
		shell = "/busybox-sh"
		os.WriteFile(shell, []byte("#!/busybox ash\nexec /busybox ash \"$@\"\n"), 0o755)
	}
	before4, before6 := sh("iptables-save | grep -v '^[#:]'"), sh("ip6tables-save | grep -v '^[#:]'; ip -6 rule")

	fmt.Println("\n== 0. Kontrol: koruma yokken dinleyici sızıntıyı görüyor mu?")
	t0 := time.Now()
	_, ips, _, err := dig("control.example.com", 1)
	time.Sleep(200 * time.Millisecond)
	check(len(ips) == 1 && ips[0] == "6.6.6.6" && len(leaks(packets(t0, time.Now()))) > 0, "Korumasız DNS dışarı çıkıyor ve yakalanıyor", ips, err)
	if err != nil {
		fmt.Println(sh("cat /tmp/initleakserver.log; ip netns exec inet ip route; ip netns exec inet toybox netstat -lnu"))
	}

	// Telefonda 1.0.0 kuruluydu: eski biçimdeki ayar dosyasıyla başla
	os.MkdirAll("/data/adb/dnsguard", 0o700)
	os.WriteFile("/data/adb/dnsguard/config.json", []byte(`{"kill_switch":"internet","block_app_doh":true,"notify":true,"portal_minutes":5,"servers":[
	{"name":"cloudflare","host":"cloudflare-dns.com","path":"/dns-query","addresses":["1.1.1.1","1.0.0.1","2606:4700:4700::1111"]},
	{"name":"quad9","host":"dns.quad9.net","path":"/dns-query","addresses":["9.9.9.9","149.112.112.112","2620:fe::fe"]},
	{"name":"adguard","host":"dns.adguard-dns.com","path":"/dns-query","addresses":["94.140.14.14","94.140.15.15","2a10:50c0::ad1:ff"]}]}`), 0o600)

	fmt.Println("\n== 1. Açılış kilidi (post-fs-data)")
	guard := time.Now()
	script("post-fs-data.sh")
	check(!web(10123), "Uygulama internete çıkamıyor")
	dig("early.example.com", 1)
	app(10123, "dns", "udp6", "[2001:4860:4860::8888]:53")
	app(10123, "dns", "tcp4", "8.8.8.8:53")
	time.Sleep(200 * time.Millisecond)
	check(len(leaks(packets(guard, time.Now()))) == 0, "Açılışta sızıntı yok")
	// netd açılışta bu zincirleri boşaltır
	sh("iptables -F FORWARD; iptables -t nat -F PREROUTING; iptables -N fw_OUTPUT; iptables -A OUTPUT -j fw_OUTPUT; iptables -N bw_OUTPUT; iptables -A OUTPUT -j bw_OUTPUT; ip6tables -F FORWARD")

	fmt.Println("\n== 2. Servis")
	script("service.sh")
	fmt.Println("   service.sh döndü")
	d := wait("open", 25*time.Second, isMode("open"))
	s := status()
	check(d >= 0, "Koruma etkinleşti", ms(d), servers())
	if d < 0 {
		fmt.Println(sh("cat /data/adb/dnsguard/log/*; cat /tmp/mockdoh*"))
		return
	}
	check(s.FW && s.IPv6, "IPv4 kuralları ve IPv6 TPROXY kuruldu")
	cfg, _ := os.ReadFile("/data/adb/dnsguard/config.json")
	check(strings.Contains(string(cfg), `"active"`) && !strings.Contains(string(cfg), `"servers"`) && len(s.Servers) == 3, "1.0.0 ayarları yeni biçime taşındı")
	check(len(s.Choices) == 15 && s.Config.Keep, "Seçilebilir sunucu sayısı", len(s.Choices))
	sh(BIN + " set language tr")
	time.Sleep(time.Second)
	check(status().Active == "cloudflare", "En hızlı sunucu seçildi:", status().Active)
	check(web(10123), "Uygulama web'e çıkabiliyor")

	fmt.Println("\n== 3. DNS yakalama")
	for _, x := range [][2]string{{"udp4", "8.8.8.8:53"}, {"tcp4", "8.8.8.8:53"}, {"udp6", "[2001:4860:4860::8888]:53"}, {"tcp6", "[2001:4860:4860::8888]:53"}, {"udp4", "192.168.1.1:53"}, {"udp6", "[2001:db8:1::1]:53"}} {
		for _, uid := range []int{10123, 0, 1000, 1051} {
			o := app(uid, "dns", x[0], x[1])
			check(o == "INTERCEPTED", fmt.Sprintf("%s %s uid=%d", x[0], x[1], uid), o)
		}
	}
	_, ips, _, err = dig("www.example.com", 1)
	check(err == nil && len(ips) == 1 && ips[0] == WEB, "Gerçek çözümleme", ips, err)
	_, ips, _, err = dig("www.example.com", 28)
	check(err == nil && len(ips) == 1, "AAAA çözümleme", ips, err)
	o := sh("dnsguard_x=1; ip -6 addr add fe80::99/64 dev wlan0 nodad; true")
	_ = o
	o = app(10123, "dns", "udp6", "[fe80::1%wlan0]:53")
	check(strings.HasPrefix(o, "ERR") || o == "INTERCEPTED", "Link-local IPv6 DNS dışarı çıkmıyor:", o)

	fmt.Println("\n== 4. Uygulamaların kendi şifreli DNS'i")
	for _, x := range [][2]string{{"tcp4", "8.8.8.8:853"}, {"tcp4", "9.9.9.9:853"}, {"udp4", "94.140.14.14:853"}, {"tcp4", "8.8.8.8:443"}, {"udp4", "1.1.1.1:443"}, {"tcp4", "1.1.1.1:443"}, {"tcp6", "[2001:4860:4860::8888]:443"}, {"tcp6", "[2001:4860:4860::8888]:853"}} {
		o := app(10123, "connect", x[0], x[1])
		check(strings.HasPrefix(o, "BLOCKED"), x[0]+" "+x[1], o)
	}
	rc, ips, _, _ := dig("dns.google", 1)
	check(len(ips) == 0, "dns.google adı çözülmüyor", rc, ips)
	check(app(10123, "connect", "tcp6", "["+WEB6+"]:443") == "CONNECTED", "Normal IPv6 web açık")

	fmt.Println("\n== 5. DNS rebinding")
	for _, n := range strings.Fields("rebind10 rebind192 rebind127 rebind0 rebind169 rebind100 rebind172 rebindmix") {
		rc, ips, _, err := dig(n+".attacker.com", 1)
		check(err == nil && len(ips) == 0, n, rc, ips, err)
	}
	for _, n := range strings.Fields("rebind6lo rebind6ula rebind6ll rebind6map rebind6nat64 rebind6un rebind6to4") {
		rc, ips, _, err := dig(n+".attacker.com", 28)
		check(err == nil && len(ips) == 0, n, rc, ips, err)
	}
	rcAd, ipsAd, _, errAd := dig("adblocked.example.net", 1)
	dig("adblocked.example.net", 28)
	d = wait("sayaç", 35*time.Second, func() bool { return status().Rebind > 0 }) // proxy sayaçları 30 sn'de bir bildirir
	reb, _ := os.ReadFile("/data/adb/dnsguard/log/rebinding.log")
	n0r := status().Rebind
	check(errAd == nil && rcAd == 0 && len(ipsAd) == 0 && n0r == 13 && strings.Count(string(reb), "\n") == 13 && !strings.Contains(string(reb), "adblocked"), "Sunucunun engellediği reklam (0.0.0.0) rebinding sayılmıyor", rcAd, n0r, strings.Count(string(reb), "\n"))
	_, _, raw, err := dig("rebindsvcb.attacker.com", 65)
	check(err == nil && !strings.Contains(string(raw), "\xc0\xa8\x01\x01"), "HTTPS kaydındaki ipv4hint üzerinden rebinding")
	_, _, raw, err = dig("goodsvcb.attacker.com", 65)
	check(err == nil && strings.Contains(string(raw), "\x5d\xb8\xd8\x22"), "Meşru HTTPS kaydı geçiyor")
	_, ips, _, _ = dig("router.allowed.attacker.com", 1)
	check(len(ips) == 0, "İstisna eklenmeden önce router adı engelli")
	f, _ := os.OpenFile("/data/adb/dnsguard/allowed-names.txt", os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("router.allowed.attacker.com\n")
	f.Close()
	d = wait("istisna", 8*time.Second, func() bool { _, ips, _, _ := dig("router.allowed.attacker.com", 1); return len(ips) == 1 })
	check(d >= 0, "İstisna yeniden başlatmadan devreye girdi", ms(d))
	for _, n := range []string{"localpc", "printer.lan", "nas.local"} {
		rc, ips, _, err := dig(n, 1)
		check(err == nil && len(ips) == 0, "Yerel ad dışarı sorulmuyor: "+n, rc, err)
	}
	mock, _ := os.ReadFile("/tmp/mockdoh-ca.log")
	check(!strings.Contains(string(mock), "printer.lan") && !strings.Contains(string(mock), "localpc") && !strings.Contains(string(mock), "nas.local"), "Yerel adlar DoH sunucusuna ulaşmadı")

	fmt.Println("\n== 6. DNSSEC")
	rc, ips, _, err = dig("dnssec-failed.org", 1)
	check(rc == 2 && len(ips) == 0, "Bozuk imza SERVFAIL", rc, ips, err)
	set("cloudflare", "noad")
	syscall.Kill(status().PID, syscall.SIGUSR1)
	d = wait("dnssec", 8*time.Second, func() bool { return status().Active == "quad9" })
	check(d >= 0, "DNSSEC doğrulamayı bırakan sunucu devre dışı", ms(d), servers())
	set("cloudflare", "ok")
	d = wait("dnssec dönüş", 40*time.Second, func() bool { return status().Active == "cloudflare" })
	check(d >= 0, "Düzelince en hızlıya dönüldü", ms(d))

	fmt.Println("\n== 7. Failover / en hızlıya dönüş (yük altında)")
	for _, m := range []string{"reset", "drop"} {
		var mu sync.Mutex
		var wg sync.WaitGroup
		lost, n, worst := 0, 0, time.Duration(0)
		stop := make(chan struct{})
		go func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				case <-time.After(100 * time.Millisecond):
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					t := time.Now()
					_, ips, _, err := dig(fmt.Sprintf("load-%s-%d.example.com", m, i), 1)
					mu.Lock()
					n++
					if err != nil || len(ips) == 0 {
						lost++
					}
					worst = max(worst, time.Since(t))
					mu.Unlock()
				}()
			}
		}()
		time.Sleep(time.Second)
		set("cloudflare", m)
		d1 := wait("failover", 8*time.Second, func() bool { return status().Active == "quad9" })
		set("quad9", m)
		d2 := wait("failover2", 8*time.Second, func() bool { return status().Active == "adguard" })
		time.Sleep(time.Second)
		set("cloudflare", "ok")
		set("quad9", "ok")
		d3 := wait("failback", 45*time.Second, func() bool { return status().Active == "cloudflare" })
		time.Sleep(500 * time.Millisecond)
		close(stop)
		wg.Wait()
		check(d1 >= 0 && d2 >= 0, "Cloudflare → Quad9 → AdGuard ("+m+")", ms(d1), ms(d2))
		check(d3 >= 0, "En hızlıya dönüş ("+m+")", ms(d3))
		check(lost == 0, fmt.Sprintf("Kayıp sorgu %d/%d, en yavaş %s (%s)", lost, n, ms(worst), m))
		check(status().Mode == "open", "Bu sırada kill-switch gereksiz yere devreye girmedi")
	}

	fmt.Println("\n== 8. Kill-switch: üç sunucu da erişilemez")
	stream := exec.Command("/init", "stream")
	stream.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 10123, Gid: 10123}}
	var so strings.Builder
	stream.Stdout = &so
	stream.Start()
	time.Sleep(300 * time.Millisecond)
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "reset")
	}
	go dig("trigger.example.com", 1)
	d = wait("locked", 25*time.Second, isMode("locked"))
	check(d >= 0 && d > 5*time.Second, "Kısa bir beklemeden sonra kilitlendi", ms(d))
	tl := time.Now()
	stream.Wait()
	check(strings.HasPrefix(so.String(), "KESİLDİ"), "Açık bağlantı da kesildi", ms(time.Since(tl)))
	check(!web(10123), "Uygulama çıkamıyor (IPv4)")
	check(app(10123, "connect", "tcp6", "["+WEB6+"]:443") != "CONNECTED", "Uygulama çıkamıyor (IPv6)")
	check(!web(0), "root süreçler de çıkamıyor")
	check(!web(1000), "system süreçleri çıkamıyor")
	check(web(1001), "Telefon/VoLTE (radio) açık: aramalar ve 112 çalışır")
	o = app(10123, "dns", "udp4", "8.8.8.8:53")
	check(o == "INTERCEPTED", "DNS kilitliyken bile dışarı çıkmıyor", o)
	time.Sleep(3 * time.Second)
	var bad []pkt
	for _, p := range packets(tl.Add(300*time.Millisecond), time.Now()) {
		if p.dst == WEB || p.dst == WEB6 {
			bad = append(bad, p)
		}
	}
	check(len(bad) <= 40 && allFrom1001(bad), "Kilitliyken web'e giden paketler yalnızca radio sınamasından", len(bad))
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "ok")
	}
	d = wait("open", 30*time.Second, isMode("open"))
	check(d >= 0 && web(10123), "Sunucular dönünce internet kendiliğinden açıldı", ms(d))

	fmt.Println("\n== 9. Süreçler öldürülürse")
	pid := status().PID
	t := time.Now()
	syscall.Kill(pid, syscall.SIGKILL)
	d = wait("kilit", 5*time.Second, func() bool { return !strings.HasPrefix(app(10123, "connect", "tcp4", WEB+":443"), "CONNECTED") })
	check(d >= 0, "dnscrypt-proxy öldürüldü → internet kesildi", ms(time.Since(t)))
	d = wait("open", 15*time.Second, isMode("open"))
	check(d >= 0 && status().PID != pid, "Kendiliğinden toparlandı", ms(d))
	g, _ := strconv.Atoi(strings.Fields(sh("toybox pgrep -f 'dnsguard run'") + " 0")[0])
	pid = status().PID
	t = time.Now()
	syscall.Kill(g, syscall.SIGKILL)
	d = wait("kilit", 5*time.Second, func() bool { return !strings.HasPrefix(app(10123, "connect", "tcp4", WEB+":443"), "CONNECTED") })
	check(g > 0 && d >= 0, "Denetleyici öldürüldü → internet kesildi", ms(time.Since(t)))
	ps := sh(fmt.Sprintf("grep State /proc/%d/status", pid))
	check(ps == "" || strings.Contains(ps, "Z") || strings.Contains(ps, "No such"), "Sahipsiz proxy kalmadı", ps)
	d = wait("open", 20*time.Second, isMode("open"))
	check(d >= 0, "Denetleyici kendiliğinden toparlandı", ms(d))
	var why string
	for _, e := range status().Events {
		if e.Level == "bad" && strings.Contains(e.Text, "137") {
			why = e.Text
		}
	}
	check(why != "", "Beklenmedik kapanma olaylara yazıldı", why)

	fmt.Println("\n== 10. Kurallar dışarıdan silinirse")
	sh("iptables -t nat -F OUTPUT; iptables -F OUTPUT; ip6tables -F OUTPUT; ip6tables -t mangle -F; ip -6 rule del pref 5000")
	d = wait("onarım", 10*time.Second, func() bool {
		return status().Repairs > 0 && app(10123, "dns", "udp6", "[2001:4860:4860::8888]:53") == "INTERCEPTED"
	})
	check(d >= 0 && app(10123, "dns", "udp4", "8.8.8.8:53") == "INTERCEPTED", "Onarıldı", ms(d))
	repaired := time.Now()
	_, stale1, _, _ := dig("shortlived.example.net", 1)
	staleAt := time.Now()

	fmt.Println("\n== 11. Wi-Fi → mobil veri")
	pre := time.Now()
	sh("ip link set wlan0 down")
	defaultNet("1022")
	d = wait("mobil", 20*time.Second, func() bool {
		_, ips, _, _ := digAt("udp4", "8.8.8.8:53", fmt.Sprint("sw", time.Now().UnixNano(), ".example.com"), 1, time.Second)
		return len(ips) == 1
	})
	check(d >= 0, "Mobil veride DNS çalışıyor", ms(d))
	d = wait("mobil web", 12*time.Second, func() bool { return web(10123) && status().Mode == "open" })
	check(d >= 0, "Mobil veride internet açık", ms(d))
	sh("ip link set wlan0 up; sleep 0.2; ip route add 192.168.1.0/24 dev wlan0 table 1021; ip route add default via 192.168.1.1 dev wlan0 table 1021; ip -6 addr add 2001:db8:1::50/64 dev wlan0 nodad; ip -6 route add 2001:db8:1::/64 dev wlan0 table 1021; ip -6 route add default via 2001:db8:1::1 dev wlan0 table 1021")
	defaultNet("1021")
	d = wait("wifi", 20*time.Second, func() bool {
		_, ips, _, _ := digAt("udp4", "8.8.8.8:53", fmt.Sprint("sb", time.Now().UnixNano(), ".example.com"), 1, time.Second)
		return len(ips) == 1
	})
	check(d >= 0, "Wi-Fi'a geri dönüş", ms(d))
	sh("ip link set wlan0 down; ip link set rmnet0 down")
	defaultNet("")
	time.Sleep(1500 * time.Millisecond)
	_, ips, _, _ = digAt("udp4", "8.8.8.8:53", "airplane.example.com", 1, time.Second)
	check(status().Network == "" && len(ips) == 0, "Uçak kipi: ağ yok, DNS yanıtı yok")
	sh("ip link set wlan0 up; sleep 0.2; ip route add 192.168.1.0/24 dev wlan0 table 1021; ip route add default via 192.168.1.1 dev wlan0 table 1021; ip -6 addr add 2001:db8:1::50/64 dev wlan0 nodad; ip -6 route add 2001:db8:1::/64 dev wlan0 table 1021; ip -6 route add default via 2001:db8:1::1 dev wlan0 table 1021")
	defaultNet("1021")
	d = wait("open", 20*time.Second, isMode("open"))
	check(d >= 0, "Uçak kipinden dönüş", ms(d))
	check(len(leaks(packets(pre, time.Now()))) == 0, "Ağ geçişlerinde sızıntı yok")

	fmt.Println("\n== 12. Hotspot")
	dm := exec.Command("/system/bin/dnsmasq", "--keep-in-foreground", "--no-resolv", "--no-poll", "--no-hosts", "--pid-file=", "--user=", "--server=8.8.8.8")
	var derr strings.Builder
	dm.Stderr, dm.Stdout = &derr, &derr
	if err := dm.Start(); err != nil {
		fmt.Println("   dnsmasq", err)
	}
	time.Sleep(700 * time.Millisecond)
	cl := func(a ...string) string {
		o, _ := exec.Command("/system/bin/ip", append([]string{"netns", "exec", "client", "/init", "dig"}, a...)...).CombinedOutput()
		return strings.TrimSpace(string(o))
	}
	t12 := time.Now()
	r := cl("udp4", "192.168.43.1:53", "hot1.example.com", "1")
	if !strings.Contains(r, WEB) {
		fmt.Println("   dnsmasq çıktısı:", derr.String())
	}
	check(strings.Contains(r, WEB), "İstemci → telefon DNS'i", r)
	r = cl("udp4", "8.8.8.8:53", "hot2.example.com", "1")
	check(strings.Contains(r, WEB), "Elle 8.8.8.8 yazmış istemci de DoH'tan geçiyor", r)
	r = cl("udp6", "[2001:4860:4860::8888]:53", "hot3.example.com", "1")
	check(!strings.Contains(r, "6.6.6.6"), "İstemcinin IPv6 DNS'i sızmıyor", r)
	cx := func(n, a string) string {
		o, _ := exec.Command("/system/bin/ip", "netns", "exec", "client", BIN, "probe-as", "0", "connect", n, a).CombinedOutput()
		return strings.TrimSpace(string(o))
	}
	check(strings.HasPrefix(cx("tcp4", "8.8.8.8:853"), "BLOCKED"), "İstemci DoT engelli")
	check(strings.HasPrefix(cx("tcp4", "8.8.8.8:443"), "BLOCKED"), "İstemci DoH engelli")
	check(cx("tcp4", WEB+":443") == "CONNECTED", "İstemci web'e çıkabiliyor")
	time.Sleep(200 * time.Millisecond)
	check(len(leaks(packets(t12, time.Now()))) == 0, "Hotspot'tan sızıntı yok")

	fmt.Println("\n== 13. Otel/kafe giriş modu")
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "drop")
	}
	syscall.Kill(status().PID, syscall.SIGUSR1)
	wait("locked", 45*time.Second, isMode("locked"))
	check(cx("tcp4", WEB+":443") != "CONNECTED", "Kilitliyken hotspot istemcisi de çıkamıyor")
	script("action.sh")
	pstart := time.Now()
	check(isMode("paused")(), "Eylem düğmesi giriş modunu açtı")
	_, ips, _, _ = dig("portal.hotel.example", 1)
	check(len(ips) == 1 && ips[0] == "6.6.6.6" && web(10123), "Giriş sayfası için ağın kendi DNS'i kullanılabiliyor", ips)
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "ok")
	}
	d = wait("erken dönüş", 40*time.Second, isMode("open"))
	pend := time.Now()
	check(d >= 0 && app(10123, "dns", "udp4", "8.8.8.8:53") == "INTERCEPTED", "Giriş bitince koruma kendiliğinden döndü", ms(d))

	fmt.Println("\n== 13b. Hız seçenekleri")
	time.Sleep(max(0, time.Until(staleAt.Add(62*time.Second))))
	set("cloudflare", "slow:600")
	t13 := time.Now()
	_, stale2, _, _ := dig("shortlived.example.net", 1)
	took := time.Since(t13)
	time.Sleep(1500 * time.Millisecond)
	_, stale3, _, _ := dig("shortlived.example.net", 1)
	check(len(stale1) == 1 && len(stale2) == 1 && len(stale3) == 1 && stale1[0] == stale2[0] && stale3[0] != stale2[0] && took < 200*time.Millisecond, "Süresi dolan yanıt bekletilmeden verildi, arkada yenilendi", ms(took), stale1, stale2, stale3)
	set("cloudflare", "slow:3000")
	worst := time.Duration(0)
	for i := range 6 {
		t := time.Now()
		_, ips, _, _ := dig(fmt.Sprintf("hedge%d.example.org", i), 1)
		if len(ips) != 1 {
			worst = time.Hour
		}
		worst = max(worst, time.Since(t))
	}
	check(worst < 1200*time.Millisecond, "Sunucu 3 sn gecikince yedek yanıtladı, en yavaş", ms(worst))
	set("cloudflare", "ok")
	d = wait("dönüş", 40*time.Second, func() bool {
		dig(fmt.Sprint("back", time.Now().UnixNano(), ".example.org"), 1)
		return status().Active == "cloudflare"
	})
	check(d >= 0, "Yavaşlığı geçince en hızlı sunucuya dönüldü", ms(d))

	o = sh("/init burst")
	check(o == "0", "Aynı anda gelen 60 sorgunun hepsi yanıtlandı (6 tur), kaybolan:", o)

	fmt.Println("\n== 14. Kendi kendini sınama komutu")
	st := sh(BIN + " test")
	fmt.Println(st)
	check(strings.Count(st, "TAMAM") == 14 && !strings.Contains(st, "SORUN"), "Kendi testi 14/14")

	fmt.Println("\n== 14b. Kapat/aç, ayarlar, kurulum betiği")
	sh(BIN + " off")
	// 8.8.8.8 değil: oraya az önce yüzlerce sorgu gitti; kaynak portu denk gelirse çekirdek yenisini de proxy'ye yollar
	_, ips, _, err = digAt("udp4", "192.168.1.1:53", "off.example.com", 1, 6*time.Second)
	check(status().Mode == "off" && status().FW && len(ips) == 1 && ips[0] == "6.6.6.6", "Kullanıcı kapatınca ağ normal", ips, err, status().Mode, status().FW)
	poff := time.Now()
	sh(BIN + " on")
	d = wait("on", 20*time.Second, isMode("open"))
	check(d >= 0 && app(10123, "dns", "udp4", "8.8.8.8:53") == "INTERCEPTED", "Yeniden açılınca koruma döndü", ms(d))
	sh(BIN + " pause 5")
	tools := func(broken bool) { // başka bir süreç iptables kilidini bırakmıyormuş gibi
		for _, v := range []string{"/system/bin/iptables-restore", "/system/bin/ip6tables-restore"} {
			if broken {
				os.Rename(v, v+".real")
				os.WriteFile(v, []byte("#!/system/bin/sh\necho xtables lock >&2\nexit 4\n"), 0o755)
			} else {
				os.Rename(v+".real", v)
			}
		}
	}
	tools(true)
	sh(BIN + " resume")
	check(!status().FW, "Kurallar yüklenemeyince panel bunu gösteriyor")
	tools(false)
	d = wait("yeniden deneme", 15*time.Second, func() bool { return status().FW })
	check(d >= 0 && app(10123, "dns", "udp4", "8.8.8.8:53") == "INTERCEPTED" && app(10123, "dns", "udp6", "[2001:4860:4860::8888]:53") == "INTERCEPTED", "Kendiliğinden yeniden denendi, koruma yerine geldi", ms(d))
	pend = time.Now()
	_ = poff
	check(strings.Contains(sh(BIN+" set kill_switch hepsi --json"), "error"), "Geçersiz ayar reddediliyor")
	check(strings.Contains(sh(BIN+" allow-set "+"Kg== --json"), "error"), "'*' istisnası reddediliyor")
	sh(BIN + " set block_app_doh false")
	d = wait("doh izin", 8*time.Second, func() bool { _, ips, _, _ := dig("dns.google", 1); return len(ips) == 1 })
	check(d >= 0 && app(10123, "connect", "tcp4", "8.8.8.8:443") == "CONNECTED", "DoH engeli kapatılabiliyor", ms(d))
	sh(BIN + " set block_app_doh true")
	d = wait("doh engel", 8*time.Second, func() bool { _, ips, _, _ := dig("dns.google", 1); return len(ips) == 0 })
	check(d >= 0 && app(10123, "connect", "tcp4", "8.8.8.8:443") != "CONNECTED", "DoH engeli geri açılabiliyor", ms(d))
	set("ip", "")
	sh("ip netns exec inet ip addr del 1.1.1.1/32 dev lo; ip netns exec inet ip route add blackhole 1.1.1.1/32")
	syscall.Kill(status().PID, syscall.SIGUSR1)
	time.Sleep(4 * time.Second)
	check(status().Active == "cloudflare", "1.1.1.1 engellense de Cloudflare 1.0.0.1 üzerinden sürüyor", servers())
	inst := `ui_print(){ echo "$1"; }; abort(){ echo "ABORT $1"; exit 1; }; set_perm(){ :; }; set_perm_recursive(){ :; }; ARCH=arm64; KSU=true; MODPATH=` + MOD + `; . $MODPATH/customize.sh`
	c := exec.Command(shell, "-c", inst)
	c.Env = append(os.Environ(), "ASH_STANDALONE=1")
	io, _ := c.CombinedOutput()
	check(strings.Contains(string(io), "Kurulum tamam") && !strings.Contains(string(io), "ABORT"), "Kurulum betiği çalışıyor", strings.ReplaceAll(string(io), "\n", " / "))

	fmt.Println("\n== 14c. Dil")
	prop := func() string { b, _ := os.ReadFile(MOD + "/module.prop"); return string(b) }
	sh(BIN + " set language en")
	s = status()
	all0 := fmt.Sprint(s.Events)
	check(s.Lang == "en" && strings.Contains(all0, "Protection is on") && !strings.ContainsAny(all0, "çğışöüİ"), "Geçmiş olaylar da İngilizceye döndü")
	check(strings.Contains(prop(), "Encrypts every DNS query") && strings.Contains(prop(), "id=dnsguard\n"), "Modül açıklaması İngilizce")
	en := sh(BIN + " status; " + BIN + " test; " + BIN + " servers; " + BIN + " log; " + BIN)
	check(!strings.ContainsAny(en, "çğışöüİ") && strings.Contains(en, "protection is on"), "Terminal çıktısında Türkçe kalmadı")
	c = exec.Command(shell, "-c", inst)
	c.Env = append(os.Environ(), "ASH_STANDALONE=1")
	io, _ = c.CombinedOutput()
	check(strings.Contains(string(io), "All set.") && !strings.Contains(string(io), "Kurulum"), "Kurulum betiği İngilizce")
	check(strings.Contains(sh(BIN+" set language de --json"), "must be"), "Desteklenmeyen dil reddediliyor")
	sh(BIN + " set language tr")
	check(status().Lang == "tr" && strings.Contains(prop(), "Telefondaki bütün DNS"), "Türkçeye geri dönüş")

	fmt.Println("\n== 14d. Sunucu seçimi")
	n0 := len(status().Events)
	t14 := time.Now()
	o = sh(BIN + " set servers controld,dns4eu")
	d = wait("yeni sunucular", 20*time.Second, func() bool { s := status(); return s.Mode == "open" && s.Active == "controld" })
	check(d >= 0 && len(status().Servers) == 2, "Yeni seçim uygulandı", ms(d), servers())
	_, ips, _, _ = dig("choice.example.com", 1)
	mock, _ = os.ReadFile("/tmp/mockdoh-ca.log")
	check(len(ips) == 1 && strings.Contains(string(mock), "Q controld choice.example.com"), "Sorgu yeni sunucuya gitti")
	check(strings.HasPrefix(app(10123, "connect", "tcp4", "76.76.2.11:443"), "BLOCKED") && strings.HasPrefix(app(10123, "connect", "tcp4", "9.9.9.9:443"), "BLOCKED"), "Uygulamalar yeni ve eski sunuculara doğrudan bağlanamıyor")
	alarm := false
	for _, e := range status().Events[min(n0, len(status().Events)):] {
		alarm = alarm || strings.Contains(e.Text, "ulaşılamadı")
	}
	check(!alarm, "Seçim değişirken gereksiz uyarı yazılmadı")
	set("controld", "reset")
	go dig("t2.example.com", 1)
	d = wait("yedek", 10*time.Second, func() bool { return status().Active == "dns4eu" })
	check(d >= 0, "Yeni sunucular arasında da otomatik geçiş", ms(d))
	set("controld", "ok")
	for _, x := range []string{"yokboyle", "''", "cloudflare,quad9,adguard,google,controld,dns4eu,opendns"} {
		check(strings.Contains(sh(BIN+" set servers "+x+" --json"), "error"), "Geçersiz seçim reddediliyor: "+x)
	}
	sh(BIN + " set servers cloudflare,quad9,adguard")
	d = wait("geri", 20*time.Second, func() bool { s := status(); return s.Mode == "open" && s.Active == "cloudflare" })
	check(d >= 0 && len(leaks(packets(t14, time.Now()))) == 0, "Eski seçime dönüş, bu sırada sızıntı yok", ms(d))

	fmt.Println("\n== 14e. Hız testi")
	set("agfam", "noad")
	t = time.Now()
	var speed []struct {
		Name, Label, Status string
		RTT                 float64 `json:"rtt_ms"`
	}
	json.Unmarshal([]byte(sh(BIN+" speedtest --json")), &speed)
	sm := map[string]float64{}
	bad14 := ""
	for _, x := range speed {
		sm[x.Name] = x.RTT
		if x.Name == "adguard-family" {
			bad14 = x.Status
		}
	}
	check(len(speed) == 15 && sm["cloudflare"] >= 15 && sm["cloudflare-family"] >= 25 && sm["quad9"] >= 40 && sm["controld-ads"] >= 55 && sm["cloudflare"] < sm["quad9"], "Seçili olmayanlar dahil ölçüldü", ms(time.Since(t)), sm)
	check(sm["adguard-family"] == 0 && strings.Contains(bad14, "DNSSEC") && sm["google"] == 0, "DNSSEC doğrulamayan ve ulaşılamayan sunucu işaretlendi:", bad14)
	check(strings.HasPrefix(app(10123, "connect", "tcp4", "1.1.1.3:443"), "BLOCKED") && strings.HasPrefix(app(10123, "connect", "tcp4", "1.1.1.2:443"), "BLOCKED"), "Uygulamalar ölçülen sunuculara yine bağlanamıyor")
	check(status().Mode == "open" && status().Active == "cloudflare", "Koruma bu sırada sürdü")

	fmt.Println("\n== 14f. Olay kaydını kapatma")
	stream = exec.Command("/init", "stream")
	stream.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 10123, Gid: 10123}}
	so.Reset()
	stream.Stdout = &so
	stream.Start()
	time.Sleep(300 * time.Millisecond)
	t14f := time.Now()
	pid = status().PID
	sh(BIN + " set keep_events false")
	d = wait("yeniden başlama", 15*time.Second, func() bool { s := status(); return s.PID != 0 && s.PID != pid && s.Mode == "open" && s.Active != "" })
	time.Sleep(500 * time.Millisecond)
	check(d >= 0 && so.String() == "", "Ayar değişirken açık bağlantı kopmadı", ms(d), so.String())
	stream.Process.Kill()
	set("cloudflare", "reset")
	dig("noevent.example.com", 1)
	dig("rebind10.attacker.com", 1)
	time.Sleep(time.Second)
	files := sh("ls /data/adb/dnsguard/log")
	check(len(status().Events) == 0 && files == "service.err" && status().Active == "quad9", "Olay yok, günlük dosyası yok, koruma çalışıyor", files)
	set("cloudflare", "ok")
	sh(BIN + " set keep_events true")
	d = wait("kayıt açık", 20*time.Second, func() bool { s := status(); return len(s.Events) > 0 && s.Active == "cloudflare" })
	check(d >= 0 && strings.Contains(sh("ls /data/adb/dnsguard/log"), "dnsguard.log"), "Kayıt yeniden açıldı", ms(d))
	check(len(leaks(packets(t14f, time.Now()))) == 0, "Yeniden başlatmalarda sızıntı yok")

	fmt.Println("\n== 14g. Ev cihazlarının adları (.lan)")
	names := func(from time.Time) (out []string) {
		time.Sleep(300 * time.Millisecond)
		for _, p := range leaks(packets(from, time.Now())) {
			out = append(out, p.dst+"/"+p.name)
		}
		return
	}
	t14g := time.Now()
	pid = status().PID
	sh(BIN + " set local_names true")
	wait("yeniden başlama", 15*time.Second, func() bool { s := status(); return s.PID != 0 && s.PID != pid && s.Active != "" })
	rc, ips, _, err = dig("nas.lan", 1)
	seen := names(t14g)
	check(len(ips) == 1 && ips[0] == "6.6.6.6" && len(seen) == 1 && seen[0] == "192.168.1.1/nas.lan.", "nas.lan modeme soruldu, başka hiçbir şey sorulmadı", rc, ips, err, seen)
	t = time.Now()
	for _, uid := range []int{0, 1051, 10123} {
		o := app(uid, "dns", "udp4", "192.168.1.1:53")
		check(o == "INTERCEPTED", fmt.Sprintf("Modeme doğrudan DNS yine yakalanıyor, uid=%d", uid), o)
	}
	app(0, "dns", "tcp4", "192.168.1.1:53")
	rc, _, _, err = digAt("udp4", "127.0.0.1:5358", "example.com", 1, 2*time.Second)
	check(err == nil && rc == 5, "Bu kapıdan .lan dışında ad sorulamıyor", rc, err)
	dig("www.example.org", 1)
	dig("evil.lan.example.com", 1)
	seen = names(t)
	check(len(seen) == 0, "Bu sırada şifresiz paket yok", seen)
	sh("ip link set rmnet0 up; sleep 0.2; ip route add 10.20.0.0/24 dev rmnet0 table 1022; ip route add default via 10.20.0.1 dev rmnet0 table 1022; ip link set wlan0 down")
	defaultNet("1022")
	wait("mobil", 20*time.Second, func() bool {
		_, ips, _, _ := dig(fmt.Sprint("m", time.Now().UnixNano(), ".example.com"), 1)
		return len(ips) == 1 && status().Mode == "open"
	})
	time.Sleep(time.Second)
	t = time.Now()
	rc, ips, _, err = dig("nas.lan", 1)
	seen = names(t)
	check(rc == 3 && len(ips) == 0 && len(seen) == 0, "Mobil veride .lan hiç sorulmuyor", rc, ips, err, seen)
	sh("ip link set wlan0 up; sleep 0.2; ip route add 192.168.1.0/24 dev wlan0 table 1021; ip route add default via 192.168.1.1 dev wlan0 table 1021; ip -6 addr add 2001:db8:1::50/64 dev wlan0 nodad; ip -6 route add 2001:db8:1::/64 dev wlan0 table 1021; ip -6 route add default via 2001:db8:1::1 dev wlan0 table 1021")
	defaultNet("1021")
	d = wait("wifi", 20*time.Second, func() bool { _, ips, _, _ := dig("nas.lan", 1); return len(ips) == 1 })
	check(d >= 0, "Wi-Fi'a dönünce .lan yeniden çalışıyor", ms(d))
	pid = status().PID
	sh(BIN + " set local_names false")
	wait("yeniden başlama", 15*time.Second, func() bool { s := status(); return s.PID != 0 && s.PID != pid && s.Active != "" })
	t = time.Now()
	_, ips, _, _ = dig("nas.lan", 1)
	seen = names(t)
	check(len(ips) == 0 && len(seen) == 0, "Kapatınca .lan dışarı sorulmuyor", ips, seen)

	fmt.Println("\n== 14h. Boştayken pil")
	dig("idle.example.com", 1)
	time.Sleep(4 * time.Second)
	t = time.Now()
	time.Sleep(40 * time.Second)
	idle := 0
	for _, p := range packets(t, time.Now()) {
		if p.proto == 6 || p.proto == 17 {
			idle++
		}
	}
	check(idle <= 4, "Boşta 40 saniyede gönderilen paket:", idle)

	fmt.Println("\n== 15. Yalnızca DNS kipi")
	sh(BIN + " set kill_switch dns")
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "reset")
	}
	syscall.Kill(status().PID, syscall.SIGUSR1)
	wait("locked", 45*time.Second, isMode("locked"))
	check(web(10123) && app(10123, "connect", "tcp4", "8.8.8.8:853") != "CONNECTED", "İnternet açık, düz DNS yine kapalı")
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "ok")
	}
	sh(BIN + " set kill_switch internet")
	wait("open", 30*time.Second, isMode("open"))

	fmt.Println("\n== 16. Tüm testin paket dökümü")
	all := append(leaks(packets(guard, pstart.Add(-400*time.Millisecond))), leaks(packets(pend, time.Now()))...)
	var real []pkt
	for _, p := range all {
		if p.t > repaired.Add(-11*time.Second).UnixMilli() && p.t < repaired.UnixMilli() {
			continue // 10. adımda kuralları bilerek sildik
		}
		if p.dst == "192.168.1.1" && p.name == "nas.lan." && p.t > t14g.UnixMilli() {
			continue // 14g: kullanıcının açtığı .lan istisnası
		}
		real = append(real, p)
	}
	check(len(real) == 0, fmt.Sprintf("Koruma açıkken dışarı çıkan düz DNS/DoT paketi: %d (toplam %d paket incelendi)", len(real), len(packets(guard, time.Now()))), real[:min(5, len(real))])

	if fails > 0 {
		logs()
	}
	fmt.Println("\n== 17. Kaldırma")
	dm.Process.Kill()
	sh("iptables -F fw_OUTPUT; iptables -D OUTPUT -j fw_OUTPUT; iptables -X fw_OUTPUT; iptables -D OUTPUT -j bw_OUTPUT; iptables -X bw_OUTPUT")
	os.WriteFile(MOD+"/remove", nil, 0o644)
	script("uninstall.sh")
	time.Sleep(3 * time.Second)
	a4, a6 := sh("iptables-save | grep -v '^[#:]'"), sh("ip6tables-save | grep -v '^[#:]'; ip -6 rule")
	check(!strings.Contains(a4+a6, "dg_") && !strings.Contains(a6, "53053"), "Hiçbir kural kalmadı")
	_, _ = before4, before6
	_, ips, _, _ = dig("after.example.com", 1)
	check(len(ips) == 1 && ips[0] == "6.6.6.6", "Ağ normal haline döndü", ips)
}

func allFrom1001(ps []pkt) bool { // radio sınaması tek bağlantıdır
	syn := 0
	for _, p := range ps {
		if p.flags&2 != 0 && p.flags&16 == 0 {
			syn++
		}
	}
	return syn <= 1
}
