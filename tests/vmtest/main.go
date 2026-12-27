// vmtest: DNSGuard modülünü kullanıcının gerçek çekirdeğinde uçtan uca sınar.
// "init" olarak telefon rolünü oynar; ayrı ağ ad alanlarında sahte internet ve hotspot istemcisi kurar.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	MOD  = "/data/adb/modules/dnsguard"
	BIN  = MOD + "/bin/dnsguard"
	WEB  = "93.184.216.34"
	WEB6 = "2606:2800:220:1::1"
)

var fails, passes int

func sh(c string) string {
	o, _ := exec.Command("/system/bin/sh", "-c", c).CombinedOutput()
	return strings.TrimSpace(string(o))
}
func must(c string) {
	if o, err := exec.Command("/system/bin/sh", "-c", c).CombinedOutput(); err != nil {
		fmt.Println("KURULUM HATASI:", c, err, string(o))
	}
}
func check(ok bool, name string, detail ...any) {
	m := "GEÇTİ"
	if ok {
		passes++
	} else {
		m = "KALDI"
		fails++
	}
	fmt.Printf("[%s] %s %s\n", m, name, strings.TrimSuffix(fmt.Sprintln(detail...), "\n"))
}

// app, verilen uid ile ayrıcalıksız deneme yapar
func app(uid int, args ...string) string {
	c := exec.Command(BIN, append([]string{"probe-as", strconv.Itoa(uid)}, args...)...)
	o, _ := c.CombinedOutput()
	return strings.TrimSpace(string(o))
}
func web(uid int) bool { return app(uid, "connect", "tcp4", WEB+":443") == "CONNECTED" }
func set(n, m string) {
	os.WriteFile("/tmp/ctl/"+n, []byte(m), 0o644)
}

type st struct {
	Mode    string `json:"mode"`
	Repairs int    `json:"repairs"`
	IPv6    bool   `json:"ipv6_redirect"`
	FW      bool   `json:"firewall_ok"`
	PID     int    `json:"proxy_pid"`
	Lang    string `json:"lang"`
	Healthy bool   `json:"-"`
	Active  string `json:"active"`
	Network string `json:"network"`
	Rebind  int    `json:"rebind_blocked"`
	Config  struct {
		Keep bool `json:"keep_events"`
	} `json:"config"`
	Servers []struct {
		Name   string  `json:"name"`
		Up     bool    `json:"up"`
		RTT    float64 `json:"rtt_ms"`
		Reason string  `json:"reason"`
		Status string  `json:"status"`
	} `json:"servers"`
	Choices []struct {
		Name   string `json:"name"`
		Active bool   `json:"active"`
	} `json:"choices"`
	Events []struct{ Time, Level, Text string } `json:"events"`
}

func status() (s st) { // denetim soketinden: sık sorulduğu için süreç başlatmadan
	c, err := net.DialTimeout("unix", "/data/adb/dnsguard/run/ctl.sock", 2*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte(`{"cmd":"status"}` + "\n"))
	var r struct{ Data st }
	json.NewDecoder(c).Decode(&r)
	return r.Data
}

// webFast, web()'in süreç başlatmayan hali: yalnızca bu iş parçacığının uid'i değişir.
func webFast(uid int, to time.Duration) bool {
	res := make(chan bool)
	go func() {
		runtime.LockOSThread() // bırakılmaz: iş parçacığı goroutine ile birlikte biter
		syscall.RawSyscall(unix.SYS_SETRESUID, uintptr(uid), uintptr(uid), uintptr(uid))
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			res <- false
			return
		}
		defer unix.Close(fd)
		unix.Connect(fd, &unix.SockaddrInet4{Port: 443, Addr: netip.MustParseAddr(WEB).As4()})
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, _ := unix.Poll(p, int(to.Milliseconds()))
		e, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		res <- n == 1 && err == nil && e == 0
	}()
	return <-res
}
func wait(what string, max time.Duration, f func() bool) time.Duration {
	t := time.Now()
	for time.Since(t) < max {
		if f() {
			return time.Since(t)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if what != "" {
		fmt.Println("   zaman aşımı:", what)
	}
	return -1
}
func ms(d time.Duration) string { return fmt.Sprintf("%d ms", d.Milliseconds()) }

// dig: A/AAAA/HTTPS yanıtını kaba biçimde döndürür
func dig(name string, t uint16) (rcode int, ips []string, raw []byte, err error) {
	return digAt("udp4", "8.8.8.8:53", name, t, 6*time.Second)
}
func digAt(network, addr, name string, t uint16, to time.Duration) (rcode int, ips []string, raw []byte, err error) {
	b := []byte{0x12, 0x34, 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(strings.Trim(name, "."), ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	b = append(b, 0, byte(t>>8), byte(t), 0, 1)
	c, err := net.DialTimeout(network, addr, to)
	if err != nil {
		return 0, nil, nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
	c.Write(b)
	r := make([]byte, 4096)
	n, err := c.Read(r)
	if err != nil {
		return 0, nil, nil, err
	}
	r = r[:n]
	p := len(b)
	for i := 0; i < int(binary.BigEndian.Uint16(r[6:])) && p < n; i++ {
		for p < n && r[p] != 0 && r[p] < 0xc0 {
			p += int(r[p]) + 1
		}
		if r[p] >= 0xc0 {
			p++
		}
		p++
		ty, l := binary.BigEndian.Uint16(r[p:]), int(binary.BigEndian.Uint16(r[p+8:]))
		p += 10
		if ty == 1 || ty == 28 {
			a, _ := netip.AddrFromSlice(r[p : p+l])
			ips = append(ips, a.String())
		}
		p += l
	}
	return int(r[3] & 15), ips, r, nil
}

func logs() {
	fmt.Println("---- günlükler\n" + sh("cat /data/adb/dnsguard/log/dnsguard.log; cat /data/adb/dnsguard/log/dnscrypt-proxy.log | grep -v -i 'loading\\|watching'; cat /data/adb/dnsguard/log/service.err; cat /data/adb/dnsguard/log/rebinding.log"))
}

// ---- karşı taraf ----

func sniff(ifname string) { // telefondan çıkan her paketi yaz
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		panic(err)
	}
	be := func(x uint16) uint16 { return x<<8 | x>>8 }
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(be(unix.ETH_P_ALL)))
	if err != nil {
		panic(err)
	}
	unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: be(unix.ETH_P_ALL), Ifindex: ifi.Index})
	f, _ := os.OpenFile("/tmp/sniff.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	buf := make([]byte, 65536)
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		b := buf[:n]
		var dst netip.Addr
		var proto byte
		var l4 []byte
		if n > 20 && b[0]>>4 == 4 {
			dst, _ = netip.AddrFromSlice(b[16:20])
			proto, l4 = b[9], b[int(b[0]&15)*4:]
		} else if n > 40 && b[0]>>4 == 6 {
			dst, _ = netip.AddrFromSlice(b[24:40])
			proto, l4 = b[6], b[40:]
		} else {
			continue
		}
		port, flags := 0, byte(0)
		if (proto == 6 || proto == 17) && len(l4) > 4 {
			port = int(binary.BigEndian.Uint16(l4[2:]))
			if proto == 6 && len(l4) > 13 {
				flags = l4[13]
			}
		}
		name := "-"
		if proto == 17 && port == 53 && len(l4) > 21 { // sorulan ad
			var ls []string
			for p := 20; p < len(l4) && l4[p] != 0 && p+1+int(l4[p]) < len(l4); p += int(l4[p]) + 1 {
				ls = append(ls, string(l4[p+1:p+1+int(l4[p])]))
			}
			name = strings.Join(ls, ".") + "."
		}
		fmt.Fprintf(f, "%d %d %s %d %d %s\n", time.Now().UnixMilli(), proto, dst, port, flags, name)
	}
}

type pkt struct {
	t           int64
	proto, port int
	dst         string
	flags       int
	name        string // düz DNS sorgusundaki ad
}

func packets(from, to time.Time) (out []pkt) {
	f, err := os.Open("/tmp/sniff.log")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var p pkt
		fmt.Sscan(sc.Text(), &p.t, &p.proto, &p.dst, &p.port, &p.flags, &p.name)
		if p.t >= from.UnixMilli() && p.t <= to.UnixMilli() {
			out = append(out, p)
		}
	}
	return
}
func leaks(ps []pkt) (out []pkt) {
	for _, p := range ps {
		if p.port == 53 || p.port == 853 || p.port == 784 || p.port == 8853 {
			out = append(out, p)
		}
	}
	return
}

func leakServer() { // internetteki düz DNS/DoT/web sunucuları. DNS'e 6.6.6.6 yanıtı verir.
	for _, p := range []string{":853", "8.8.8.8:443", WEB + ":443", WEB + ":80", "[" + WEB6 + "]:443", "[2001:4860:4860::8888]:443", ":53"} {
		l, err := net.Listen("tcp", p)
		if err != nil {
			panic(p + err.Error())
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					continue
				}
				go func() {
					defer c.Close()
					b := make([]byte, 512)
					for {
						n, err := c.Read(b)
						if err != nil {
							return
						}
						c.Write(b[:n])
					}
				}()
			}
		}()
	}
	for _, a := range []string{"8.8.8.8", "192.168.1.1", "10.20.0.1", "2001:4860:4860::8888", "2001:db8:1::1"} {
		pc, err := net.ListenPacket("udp", net.JoinHostPort(a, "53"))
		if err != nil {
			panic(err)
		}
		go lying(pc)
	}
	select {}
}

func lying(pc net.PacketConn) {
	b := make([]byte, 2048)
	for {
		n, a, err := pc.ReadFrom(b)
		if err != nil || n < 12 {
			continue
		}
		r := append([]byte{}, b[:n]...)
		r[2] |= 0x80
		r[6], r[7], r[10], r[11] = 0, 1, 0, 0
		e := 12
		for r[e] != 0 {
			e += int(r[e]) + 1
		}
		r = append(r[:e+5], 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 6, 6, 6, 6)
		pc.WriteTo(r, a)
	}
}

func bg(ns, name string, args ...string) *exec.Cmd {
	c := exec.Command("/system/bin/ip", append([]string{"netns", "exec", ns, name}, args...)...)
	f, _ := os.Create("/tmp/" + strings.ReplaceAll(name[strings.LastIndex(name, "/")+1:]+strings.Join(args[:min(1, len(args))], ""), "/", "_") + ".log")
	c.Stdout, c.Stderr = f, f
	if err := c.Start(); err != nil {
		fmt.Println("başlatılamadı", name, err)
	}
	return c
}

func setup() {
	os.Setenv("PATH", "/system/bin")
	for _, d := range []string{"/proc", "/sys", "/dev", "/tmp/ctl", "/mnt/run/netns", "/run/netns", "/var/run/netns", "/linkerconfig", "/data/adb/ksu/bin", "/system/etc/security/cacerts"} {
		os.MkdirAll(d, 0o755)
	}
	os.Chmod("/tmp", 0o777)
	os.Chmod("/data/adb", 0o700) // gerçek cihazdaki gibi yalnızca root
	os.WriteFile("/linkerconfig/ld.config.txt", []byte("dir.system = /system/bin/\n[system]\nnamespace.default.search.paths = /system/${LIB}:/apex/com.android.runtime/${LIB}/bionic\nnamespace.default.permitted.paths = /system:/apex:/data\n"), 0o644)
	syscall.Mount("proc", "/proc", "proc", 0, "")
	syscall.Mount("sys", "/sys", "sysfs", 0, "")
	for _, t := range strings.Fields("timeout mkdir ln sleep cat rm grep getprop sed ls pgrep uname setsid ps touch chmod head basename") { // Android'de toybox bağlantıları
		os.Symlink("toybox", "/system/bin/"+t)
	}
	os.WriteFile("/system/bin/cmd", []byte("#!/system/bin/sh\necho \"$@\" >> /tmp/cmd.log\n"), 0o755)
	os.WriteFile("/tmp/cmd.log", nil, 0o666)
	os.Chmod("/tmp/cmd.log", 0o666)
	b, _ := os.ReadFile("/proc/cmdline")
	for _, f := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(f, "epoch="); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			syscall.Settimeofday(&syscall.Timeval{Sec: n})
		}
	}
	must("ip link set lo up; ip netns add inet; ip netns add client")
	must("ip link add wlan0 type veth peer name up0 netns inet; ip link add rmnet0 type veth peer name up1 netns inet; ip link add ap0 type veth peer name c0 netns client")
	// Android gibi: varsayılan yol ana tabloda değil, ağ başına tabloda; kurallar fwmark'lı
	must("ip addr add 192.168.1.50/24 dev wlan0; ip -6 addr add 2001:db8:1::50/64 dev wlan0 nodad; ip link set wlan0 up")
	must("ip addr add 10.20.0.7/24 dev rmnet0; ip -6 addr add 2001:db8:2::7/64 dev rmnet0 nodad; ip link set rmnet0 up")
	must("ip addr add 192.168.43.1/24 dev ap0; ip -6 addr add fd43::1/64 dev ap0 nodad; ip link set ap0 up")
	for _, v := range []string{"-4", "-6"} {
		must("ip " + v + " rule del pref 32766; ip " + v + " rule add pref 16000 fwmark 0x10064/0x1ffff iif lo lookup 1021")
		must("ip " + v + " rule add pref 21000 iif ap0 lookup 1021; ip " + v + " rule add pref 20000 to 192.168.43.0/24 lookup 97 2>/dev/null; ip " + v + " rule add pref 32000 unreachable")
	}
	must("ip route add 192.168.43.0/24 dev ap0 table 97")
	must("ip -6 rule add pref 20000 to fd43::/64 lookup 97; ip -6 route add fd43::/64 dev ap0 table 97")
	must("ip route add 192.168.1.0/24 dev wlan0 table 1021; ip route add default via 192.168.1.1 dev wlan0 table 1021; ip route add 10.20.0.0/24 dev rmnet0 table 1022; ip route add default via 10.20.0.1 dev rmnet0 table 1022")
	must("ip -6 route add 2001:db8:1::/64 dev wlan0 table 1021; ip -6 route add default via 2001:db8:1::1 dev wlan0 table 1021; ip -6 route add 2001:db8:2::/64 dev rmnet0 table 1022; ip -6 route add default via 2001:db8:2::1 dev rmnet0 table 1022")
	defaultNet("1021")
	I := "ip netns exec inet "
	must(I + "ip link set lo up; " + I + "ip addr add 192.168.1.1/24 dev up0; " + I + "ip -6 addr add 2001:db8:1::1/64 dev up0 nodad; " + I + "ip link set up0 up")
	must(I + "ip addr add 10.20.0.1/24 dev up1; " + I + "ip -6 addr add 2001:db8:2::1/64 dev up1 nodad; " + I + "ip link set up1 up")
	for _, a := range strings.Fields("1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 94.140.14.15 76.76.2.11 86.54.11.1 86.54.11.201 1.1.1.1 1.0.0.1 9.9.9.9 149.112.112.112 94.140.14.14 94.140.15.15 8.8.8.8 " + WEB) {
		must(I + "ip addr add " + a + "/32 dev lo")
	}
	for _, a := range strings.Fields("2606:4700:4700::1112 2606:1a40::11 2a13:1001::86:54:11:1 2606:4700:4700::1111 2620:fe::fe 2a10:50c0::ad1:ff 2001:4860:4860::8888 " + WEB6) {
		must(I + "ip -6 addr add " + a + "/128 dev lo nodad")
	}
	C := "ip netns exec client "
	must(C + "ip link set lo up; " + C + "ip addr add 192.168.43.20/24 dev c0; " + C + "ip -6 addr add fd43::20/64 dev c0 nodad; " + C + "ip link set c0 up; " + C + "ip route add default via 192.168.43.1; " + C + "ip -6 route add default via fd43::1")
	must(I + "ip -6 route add fd43::/64 via 2001:db8:1::50")
	must("echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
	must("iptables -t nat -A POSTROUTING -o wlan0 -j MASQUERADE")
	time.Sleep(300 * time.Millisecond)
	bg("inet", "/init", "sniff", "up0")
	bg("inet", "/init", "sniff", "up1")
	bg("inet", "/init", "leakserver")
	bg("inet", "/mockdoh", "-ca", "/system/etc/security/cacerts/test.0", "cloudflare,cloudflare-dns.com,15,1.1.1.1,1.0.0.1,2606:4700:4700::1111", "quad9,dns.quad9.net,40,9.9.9.9,149.112.112.112,2620:fe::fe", "adguard,dns.adguard-dns.com,70,94.140.14.14,94.140.15.15,2a10:50c0::ad1:ff",
		"controld,freedns.controld.com,55,76.76.2.11,2606:1a40::11", "dns4eu,protective.joindns4.eu,110,86.54.11.1,86.54.11.201,2a13:1001::86:54:11:1",
		"cfsec,security.cloudflare-dns.com,20,1.1.1.2,1.0.0.2", "cffam,family.cloudflare-dns.com,25,1.1.1.3,1.0.0.3", "agfam,family.adguard-dns.com,60,94.140.14.15")
	time.Sleep(1500 * time.Millisecond)
}

func defaultNet(table string) {
	for _, v := range []string{"-4", "-6"} {
		sh("ip " + v + " rule del pref 31000")
		if table != "" {
			must("ip " + v + " rule add pref 31000 fwmark 0x0/0xffff iif lo lookup " + table)
		}
	}
}

// burstApp, sayfa açan bir tarayıcı gibi davranır: onlarca adı aynı anda, her birini ayrı soketten sorar.
// Yanıtsız kalanların sayısını yazar.
func burstApp() {
	syscall.Setgid(10123)
	syscall.Setuid(10123)
	const n, rounds = 60, 6
	lost := 0
	for r := range rounds {
		cs := make([]net.Conn, n)
		for i := range cs {
			cs[i], _ = net.Dial("udp", "8.8.8.8:53")
		}
		time.Sleep(200 * time.Millisecond) // proxy uyusun
		end := time.Now().Add(5 * time.Second)
		for i, c := range cs {
			q := binary.BigEndian.AppendUint16(nil, uint16(r*n+i))
			q = append(q, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
			for _, l := range []string{fmt.Sprint("burst", i), "example", "com"} {
				q = append(append(q, byte(len(l))), l...)
			}
			c.Write(append(q, 0, 0, 1, 0, 1))
		}
		for _, c := range cs {
			c.SetReadDeadline(end)
			if _, err := c.Read(make([]byte, 2048)); err != nil {
				lost++
			}
			c.Close()
		}
	}
	fmt.Print(lost)
}

func isMode(m string) func() bool { return func() bool { return status().Mode == m } }

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "burst":
			burstApp()
		case "sniff":
			sniff(os.Args[2])
		case "leakserver":
			leakServer()
		case "dig":
			t, _ := strconv.Atoi(os.Args[5])
			rc, ips, _, err := digAt(os.Args[2], os.Args[3], os.Args[4], uint16(t), 5*time.Second)
			fmt.Println(rc, ips, err)
		case "netem":
			ms, _ := strconv.Atoi(os.Args[3])
			loss, _ := strconv.Atoi(os.Args[4])
			kbit, _ := strconv.Atoi(os.Args[5])
			if err := netemSet(os.Args[2], time.Duration(ms)*time.Millisecond, loss, kbit); err != nil {
				fmt.Println(err)
			}
		case "longstream": // sohbet uygulaması gibi: saniyede bir küçük paket, uzun sabır
			c, err := net.Dial("tcp4", WEB+":443")
			if err != nil {
				fmt.Println("ERR", err)
				return
			}
			b := make([]byte, 8)
			for {
				c.SetDeadline(time.Now().Add(60 * time.Second))
				if _, err = c.Write([]byte("ping")); err == nil {
					_, err = c.Read(b)
				}
				if err != nil {
					fmt.Println("KESİLDİ", err)
					return
				}
				time.Sleep(time.Second)
			}
		case "stream": // açık TCP bağlantısı: kesilince biter
			c, err := net.Dial("tcp4", WEB+":443")
			if err != nil {
				fmt.Println("ERR", err)
				return
			}
			b := make([]byte, 8)
			for {
				c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := c.Write([]byte("ping")); err != nil {
					fmt.Println("KESİLDİ", err)
					return
				}
				if _, err := c.Read(b); err != nil {
					fmt.Println("KESİLDİ", err)
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
		return
	}
	setup()
	defer func() {
		if e := recover(); e != nil {
			fmt.Println("PANIC", e)
		}
		syscall.Sync()
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	fmt.Println("\n######## DNSGuard VM testi:", sh("toybox uname -r"), "|", sh("iptables -V"))
	if strings.Contains(sh("cat /proc/cmdline"), "only=mobile") {
		script("post-fs-data.sh")
		script("service.sh")
		check(wait("open", 25*time.Second, isMode("open")) >= 0, "Koruma etkinleşti", servers())
		sh(BIN + " set language tr")
		if strings.Contains(sh("cat /proc/cmdline"), "only=mobile-cold") {
			cold()
		} else {
			mobile()
		}
		logs()
	} else {
		scenarios()
	}
	fmt.Printf("\n######## SONUÇ: %d geçti, %d kaldı\n", passes, fails)
}

var _ = sync.Mutex{}
