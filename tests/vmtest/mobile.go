package main

// Mobil şebeke koşulları: şebeke türü (5G/4G/3G/2G) değişirken yaşanan kısa kesinti, yavaşlama, IP değişimi
// ve uzun süre kapalı kalan veri. Gecikme/kayıp/hız, çekirdeğin netem kuyruğuyla verilir.

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func netemSet(ifname string, delay time.Duration, lossPct int, kbit int) error {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return err
	}
	ne := binary.NativeEndian
	attr := func(t uint16, v []byte) []byte {
		b := ne.AppendUint16(ne.AppendUint16(nil, uint16(4+len(v))), t)
		b = append(b, v...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	var q []byte
	loss := uint32(float64(lossPct) / 100 * float64(^uint32(0)))
	for _, x := range []uint32{0, 1000, loss, 0, 0, 0} { // latency, limit, loss, gap, duplicate, jitter
		q = ne.AppendUint32(q, x)
	}
	q = append(q, attr(10, ne.AppendUint64(nil, uint64(delay)))...)
	var r []byte
	for _, x := range []uint32{uint32(kbit * 125), 0, 0, 0} { // 0: sınırsız. Verilmezse eski hız sınırı kalır
		r = ne.AppendUint32(r, x)
	}
	q = append(q, attr(6, r)...)
	m := []byte{0, 0, 0, 0}
	for _, x := range []uint32{uint32(ifi.Index), 0x10000, 0xffffffff, 0} {
		m = ne.AppendUint32(m, x)
	}
	m = append(m, attr(1, []byte("netem\x00"))...)
	m = append(m, attr(2, q)...)
	h := ne.AppendUint32(nil, uint32(16+len(m)))
	h = ne.AppendUint16(h, unix.RTM_NEWQDISC)
	h = ne.AppendUint16(h, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE)
	h = append(h, 1, 0, 0, 0, 0, 0, 0, 0)
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Sendto(fd, append(h, m...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	b := make([]byte, 4096)
	if _, _, err := unix.Recvfrom(fd, b, 0); err != nil {
		return err
	}
	if e := int32(ne.Uint32(b[16:])); e != 0 {
		return syscall.Errno(-e)
	}
	return nil
}

// link, mobil bağlantının niteliğini iki yönde de ayarlar (rtt gidiş dönüş toplamı).
func link(rtt time.Duration, loss, kbit int) {
	if err := netemSet("rmnet0", rtt/2, loss, kbit); err != nil {
		fmt.Println("   netem", err)
	}
	o, _ := exec.Command("/system/bin/ip", "netns", "exec", "inet", "/init", "netem", "up1", strconv.Itoa(int(rtt.Milliseconds()/2)), strconv.Itoa(loss), strconv.Itoa(kbit)).CombinedOutput()
	if len(o) > 0 {
		fmt.Println("   netem", string(o))
	}
}

func longStream() (*exec.Cmd, *strings.Builder) {
	c, o := exec.Command("/init", "longstream"), &strings.Builder{}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 10123, Gid: 10123}}
	c.Stdout = o
	c.Start()
	time.Sleep(1500 * time.Millisecond)
	return c, o
}

type sample struct {
	at, took time.Duration
	ok       bool
}

// load, saniyede n benzersiz ad sorar (netd gibi 5 sn bekler).
func load(n int) func() []sample {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []sample
	stop, t0 := make(chan struct{}), time.Now()
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(time.Second / time.Duration(n)):
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				t := time.Now()
				_, ips, _, err := digAt("udp4", "8.8.8.8:53", fmt.Sprintf("m%d-%d.example.com", t0.UnixNano(), i), 1, 5*time.Second)
				mu.Lock()
				out = append(out, sample{t.Sub(t0), time.Since(t), err == nil && len(ips) == 1})
				mu.Unlock()
			}()
		}
	}()
	return func() []sample { close(stop); wg.Wait(); return out }
}

func summary(s []sample) string {
	ok, worst := 0, time.Duration(0)
	for _, x := range s {
		if x.ok {
			ok++
			worst = max(worst, x.took)
		}
	}
	return fmt.Sprintf("%d/%d yanıt, en yavaş %s", ok, len(s), ms(worst))
}

// watchMode, süre boyunca kilitli kalınan toplam zamanı ölçer.
func watchMode() func() time.Duration {
	stop, res := make(chan struct{}), make(chan time.Duration)
	go func() {
		var locked time.Duration
		last := time.Now()
		for {
			select {
			case <-stop:
				res <- locked
				return
			case <-time.After(200 * time.Millisecond):
			}
			m := status().Mode
			if m == "locked" {
				locked += time.Since(last)
			}
			last = time.Now()
		}
	}()
	return func() time.Duration { close(stop); return <-res }
}

// usable: yeni bir ad çözülüyor ve uygulama web'e bağlanabiliyor
func usable(max time.Duration) time.Duration {
	return wait("internet", max, func() bool {
		_, ips, _, _ := digAt("udp4", "8.8.8.8:53", fmt.Sprint("u", time.Now().UnixNano(), ".example.com"), 1, 1500*time.Millisecond)
		if len(ips) == 1 && webFast(10123, 1500*time.Millisecond) {
			return true
		}
		time.Sleep(150 * time.Millisecond)
		return false
	})
}

func mobileIP(n int) { // operatör yeni IP verdi
	sh("ip addr flush dev rmnet0")
	sh(fmt.Sprintf("ip addr add 10.20.0.%d/24 dev rmnet0; ip route replace 10.20.0.0/24 dev rmnet0 table 1022; ip route replace default via 10.20.0.1 dev rmnet0 table 1022", n))
	sh(fmt.Sprintf("ip -6 addr add 2001:db8:2::%d/64 dev rmnet0 nodad; ip -6 route replace 2001:db8:2::/64 dev rmnet0 table 1022; ip -6 route replace default via 2001:db8:2::1 dev rmnet0 table 1022", n))
}

func mobile() {
	const lte = 50 * time.Millisecond
	fmt.Println("\n== M0. Mobil veriye geçiş")
	start := time.Now()
	link(lte, 0, 0)
	sh("ip link set rmnet0 up")
	mobileIP(7)
	defaultNet("1022")
	sh("ip link set wlan0 down")
	d := usable(20 * time.Second)
	check(d >= 0, "Mobil veride internet var", ms(d), servers())

	for _, sec := range []int{4, 10} {
		fmt.Printf("\n== M1. Şebeke türü değişirken %d sn veri kesintisi (IP aynı)\n", sec)
		c, o := longStream()
		stop, lk := load(2), watchMode()
		time.Sleep(2 * time.Second)
		link(lte, 100, 0)
		time.Sleep(time.Duration(sec) * time.Second)
		link(lte, 0, 0)
		d = usable(40 * time.Second)
		time.Sleep(2 * time.Second)
		locked := lk()
		s := stop()
		check(d >= 0 && d < 3500*time.Millisecond, "Şebeke dönünce internet kullanılabilir oldu", ms(d), summary(s))
		check(locked == 0, "Kill-switch gereksiz yere devreye girmedi, kilitli kalınan süre", ms(locked))
		check(o.String() == "", "Uygulamanın açık bağlantısı kopmadı", o.String())
		c.Process.Kill()
		usable(40 * time.Second)
		time.Sleep(3 * time.Second)
	}

	fmt.Println("\n== M2. 2G'ye düşüş: 800 ms gecikme, 40 kbit/sn (IP aynı)")
	link(800*time.Millisecond, 0, 40)
	stop, lk := load(1), watchMode()
	time.Sleep(45 * time.Second)
	locked, s := lk(), stop()
	late := 0
	good := 0
	for _, x := range s {
		if x.at > 15*time.Second {
			late++
			if x.ok {
				good++
			}
		}
	}
	check(locked == 0, "2G'de kilitlenmedi, kilitli kalınan süre", ms(locked), servers())
	check(late > 0 && good*100 >= late*90, "2G'de adlar çözülüyor", good, "/", late, summary(s))
	fmt.Println("   80 sn boşta bekleme")
	time.Sleep(80 * time.Second)
	t := time.Now()
	var ips []string
	for range 2 { // Android'in çözücüsü 5 sn sonra yeniden sorar
		if _, ips, _, _ = digAt("udp4", "8.8.8.8:53", "cold2g.example.com", 1, 5*time.Second); len(ips) == 1 {
			break
		}
	}
	check(len(ips) == 1 && time.Since(t) < 7*time.Second && status().Mode == "open", "Boşta kaldıktan sonra ilk sorgu", ms(time.Since(t)))

	fmt.Println("\n== M3. 4G'ye dönüş")
	link(lte, 0, 0)
	d = usable(20 * time.Second)
	check(d >= 0 && d < 3500*time.Millisecond, "4G'ye dönünce", ms(d))
	time.Sleep(8 * time.Second)

	fmt.Println("\n== M4. IP değişimi, arada 1,5 sn ağ yok")
	for i := range 3 {
		lk := watchMode()
		defaultNet("")
		sh("ip addr flush dev rmnet0")
		time.Sleep(1500 * time.Millisecond)
		mobileIP(20 + i)
		defaultNet("1022")
		d = usable(30 * time.Second)
		locked := lk()
		check(d >= 0 && d < 3*time.Second && locked == 0, "Yeni IP ile internet", ms(d), "kilitli", ms(locked))
		time.Sleep(4 * time.Second)
	}

	fmt.Println("\n== M5. Yeni IP geldi ama veri 5 sn sonra akmaya başladı")
	lk = watchMode()
	defaultNet("")
	sh("ip addr flush dev rmnet0")
	time.Sleep(time.Second)
	link(lte, 100, 0)
	mobileIP(30)
	defaultNet("1022")
	time.Sleep(5 * time.Second)
	link(lte, 0, 0)
	d = usable(40 * time.Second)
	locked = lk()
	check(d >= 0 && d < 3500*time.Millisecond && locked == 0, "Veri akınca internet", ms(d), "kilitli", ms(locked))
	time.Sleep(4 * time.Second)

	fmt.Println("\n== M6. Veri uzun süre kapalı")
	defaultNet("")
	sh("ip addr flush dev rmnet0; ip link set rmnet0 down")
	time.Sleep(100 * time.Second)
	sh("ip link set rmnet0 up")
	lk = watchMode()
	mobileIP(40)
	defaultNet("1022")
	d = usable(40 * time.Second)
	time.Sleep(time.Second)
	locked = lk()
	check(d >= 0 && d < 3*time.Second && locked < 300*time.Millisecond, "Veri açılınca internet", ms(d), "kilitli", ms(locked))

	fmt.Println("\n== M7. Uzun kapsama kaybı (IP aynı, 100 sn)")
	stop = load(1)
	link(lte, 100, 0)
	t = time.Now()
	d = wait("kilit", 60*time.Second, isMode("locked"))
	check(d >= 0 && d < 35*time.Second, "Kesinti sürünce kill-switch devreye girdi", ms(d))
	time.Sleep(time.Until(t.Add(100 * time.Second)))
	link(lte, 0, 0)
	d = usable(60 * time.Second)
	stop()
	check(d >= 0 && d < 7*time.Second, "Kapsama dönünce internet", ms(d))
	time.Sleep(6 * time.Second)

	fmt.Println("\n== M8. Sunucular erişilemezken IP sürekli değişiyor")
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "drop")
	}
	t, d = time.Now(), -1
	for i := 0; i < 9 && d < 0; i++ {
		mobileIP(50 + i)
		if w := wait("", 7*time.Second, isMode("locked")); w >= 0 {
			d = time.Since(t)
		}
	}
	check(d >= 0, "Kill-switch yine de devreye girdi", ms(d))
	for _, n := range []string{"cloudflare", "quad9", "adguard"} {
		set(n, "ok")
	}
	d = usable(40 * time.Second)
	check(d >= 0, "Sunucular dönünce internet açıldı", ms(d))
	check(len(leaks(packets(start, time.Now()))) == 0, "Bütün bu geçişlerde sızıntı yok")
	b, _ := os.ReadFile("/tmp/cmd.log")
	check(strings.Contains(string(b), "connectivity reevaluate"), "Android'den ağı yeniden denetlemesi istendi", strings.Count(string(b), "reevaluate"))
	link(0, 0, 0)
}

func cold() { // yalnızca ayrıntılı inceleme için
	link(50*time.Millisecond, 0, 0)
	sh("ip link set rmnet0 up")
	mobileIP(7)
	defaultNet("1022")
	sh("ip link set wlan0 down")
	usable(20 * time.Second)
	link(800*time.Millisecond, 0, 40)
	stop := load(1)
	time.Sleep(25 * time.Second)
	fmt.Println(summary(stop()), servers())
	for range 2 {
		time.Sleep(80 * time.Second)
		t := time.Now()
		_, ips, _, err := digAt("udp4", "8.8.8.8:53", fmt.Sprintf("c%d.example.com", t.UnixNano()), 1, 12*time.Second)
		fmt.Println("soğuk sorgu", ms(time.Since(t)), ips, err)
		time.Sleep(time.Second)
		for _, p := range packets(t, time.Now()) {
			fmt.Printf("  %5d %s:%d proto=%d flags=%02x\n", p.t-t.UnixMilli(), p.dst, p.port, p.proto, p.flags)
		}
	}
}
