package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type Mode string

const (
	ModeOpen   Mode = "open"   // DoH çalışıyor, trafik serbest, DNS yönlendirmeli
	ModeLocked Mode = "locked" // kill-switch devrede
	ModePaused Mode = "paused" // otel/kafe girişi: koruma geçici olarak kapalı
	ModeOff    Mode = "off"    // kullanıcı kapattı
)

type hook struct{ table, chain, target string }

var hooks4 = []hook{{"nat", "OUTPUT", "dg_nat_out"}, {"nat", "PREROUTING", "dg_nat_pre"}, {"filter", "OUTPUT", "dg_out"}, {"filter", "FORWARD", "dg_fwd"}}
var hooks6 = []hook{{"mangle", "OUTPUT", "dg_tp_out"}, {"mangle", "PREROUTING", "dg_tp_pre"}, {"mangle", "POSTROUTING", "dg_tp_post"}, {"filter", "OUTPUT", "dg_out"}, {"filter", "FORWARD", "dg_fwd"}}

var tableChains = map[string][]string{"nat": {"dg_nat_out", "dg_nat_pre"}, "mangle": {"dg_tp_out", "dg_tp_pre", "dg_tp_post"}, "filter": {"dg_out", "dg_fwd", "dg_own", "dg_doh", "dg_kill", "dg_rej"}}

// rules, verilen kip için her tablonun zincir içeriğini üretir. Saf fonksiyon; testlerden de çağrılır.
// tproxy: IPv6 yakalayıcı dinliyor mu? Dinlemiyorsa IPv6 DNS yönlendirilmez, doğrudan reddedilir.
func rules(c Config, mode Mode, v6, tproxy bool) map[string][]string {
	r := map[string][]string{"filter": nil}
	other := "mangle"
	if !v6 {
		other = "nat"
	}
	r[other] = nil
	if mode == ModePaused || mode == ModeOff {
		return r
	}
	f := func(t, format string, a ...any) { r[t] = append(r[t], fmt.Sprintf(format, a...)) }
	unreach := "icmp-port-unreachable"
	if v6 {
		unreach = "icmp6-port-unreachable"
	}
	if !v6 && c.Router != "" { // tek istisna: local.go'nun modeme sorduğu .lan adları
		only := fmt.Sprintf("-d %s -p udp --dport 53 -m owner --uid-owner 0 -m mark --mark 0x%x/0x%x -j RETURN", c.Router, localMark, localMark)
		f("nat", "-A dg_nat_out %s", only)
		f("filter", "-A dg_out %s", only)
	}
	// 1) Tüm 53 trafiği yerel proxy'ye. Hiçbir süreç muaf değil; proxy'nin kendisi bile düz DNS gönderemez.
	if v6 && tproxy { // çekirdekte ip6 NAT yok: işaretle, lo'ya yönlendir, TPROXY ile yakala
		// Link-local sunucular arayüze bağlıdır, yönlendirilemez; aşağıda hızlıca reddedilir ve Android IPv4'e geçer.
		f("mangle", "-A dg_tp_out -d fe80::/10 -j RETURN")
	}
	for _, p := range []string{"udp", "tcp"} {
		if v6 && tproxy {
			f("mangle", "-A dg_tp_out ! -o lo -p %s --dport 53 -j MARK --set-xmark %s", p, tproxyMark)
			f("mangle", "-A dg_tp_pre -i lo -p %s --dport 53 -m mark --mark %s -j TPROXY --on-ip ::1 --on-port %d --tproxy-mark %s", p, tproxyMark, tproxyPort, tproxyMark)
			// Filtre zinciri yeniden yönlendirmeden önceki arayüzü gördüğü için son emniyet POSTROUTING'de.
			f("mangle", "-A dg_tp_post ! -o lo -p %s --dport 53 -j DROP", p)
			f("filter", "-A dg_out -p %s --dport 53 -m mark --mark %s -j RETURN", p, tproxyMark)
		} else if !v6 {
			f("nat", "-A dg_nat_out -p %s --dport 53 -j REDIRECT --to-ports %d", p, proxyPort)
			// Hotspot istemcisi elle 8.8.8.8 yazsa bile telefondaki dnsmasq'a, oradan da DoH'a gider.
			f("nat", "-A dg_nat_pre -p %s --dport 53 -j REDIRECT --to-ports 53", p)
		}
	}
	// 2) Yönlendirmeden kaçan her şey reddedilir (sızıntı emniyeti).
	f("filter", "-A dg_out -o lo -j RETURN")
	if !v6 { // REDIRECT sonrası hedef 127.0.0.1'dir ama kanca hâlâ eski arayüzü (wlan0) görür
		f("filter", "-A dg_out -d 127.0.0.0/8 -j RETURN")
	}
	for _, ch := range []string{"dg_out", "dg_fwd"} {
		f("filter", "-A %s -p tcp -m multiport --dports 53,853 -j REJECT --reject-with tcp-reset", ch)
		f("filter", "-A %s -p udp -m multiport --dports 53,784,853,8853 -j REJECT --reject-with %s", ch, unreach)
	}
	f("filter", "-A dg_rej -p tcp -j REJECT --reject-with tcp-reset")
	f("filter", "-A dg_rej -j REJECT --reject-with %s", unreach)
	// Kendi sunucularımıza yalnızca root (proxy) ulaşır. "-g" ile girildiği için RETURN, dg_out'tan da çıkar.
	ownChain := func(list []Server, rest string) {
		f("filter", "-A dg_out -p tcp -m tcp --dport 443 -m owner --uid-owner 0 -g dg_own")
		for _, a := range addresses(list, !v6) {
			f("filter", "-A dg_own -d %s -j RETURN", a)
		}
		f("filter", "-A dg_own -j %s", rest)
	}
	if mode == ModeLocked && c.KillSwitch == "internet" {
		// 3a) Kill-switch: yalnızca proxy'nin (root) DoH sunucularına bağlantısı ve ağ altyapısı açık.
		ownChain(c.Servers, "dg_kill")
		f("filter", "-A dg_kill -m owner --uid-owner %d -j RETURN", uidRadio)
		f("filter", "-A dg_kill -m owner --uid-owner %d -j RETURN", uidGPS)
		if v6 {
			for _, t := range []int{133, 134, 135, 136, 143} { // komşu/yönlendirici keşfi olmadan IPv6 kopar
				f("filter", "-A dg_kill -p ipv6-icmp -m icmp6 --icmpv6-type %d -j RETURN", t)
			}
			f("filter", "-A dg_kill -p udp --sport 546 --dport 547 -j RETURN")
		} else {
			f("filter", "-A dg_kill -p udp --sport 68 --dport 67 -j RETURN")
		}
		f("filter", "-A dg_kill -j dg_rej")
		f("filter", "-A dg_out -j dg_kill")
		f("filter", "-A dg_fwd -j REJECT --reject-with %s", unreach) // hotspot istemcileri (owner eşleşmesi FORWARD'da geçersiz)
		return r
	}
	if c.BlockAppDoH {
		// 3b) Uygulamaların kendi DoH/DoQ'su: bilinen çözümleyici IP'lerine yalnızca proxy ulaşır.
		reach := c.Servers
		if mode == ModeOpen {
			reach = c.all() // hız testi seçili olmayan sunucuları da ölçer
		}
		ownChain(reach, "dg_doh")
		list := dohV4
		if v6 {
			list = dohV6
		}
		for _, a := range compact(append(slices.Clone(list), addresses(c.Servers, !v6)...)) {
			f("filter", "-A dg_doh -d %s -j dg_rej", a)
		}
		for _, ch := range []string{"dg_out", "dg_fwd"} {
			f("filter", "-A %s -p tcp -j dg_doh", ch)
			f("filter", "-A %s -p udp -j dg_doh", ch)
		}
	}
	return r
}

// compact, başka bir aralığın zaten kapsadığı adresleri atar.
func compact(list []string) (out []string) {
	var ps []netip.Prefix
	for _, a := range list {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			ip := netip.MustParseAddr(a)
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		ps = append(ps, p.Masked())
	}
	for i, p := range ps {
		covered := false
		for j, q := range ps {
			if i != j && q.Contains(p.Addr()) && (q.Bits() < p.Bits() || (q.Bits() == p.Bits() && j < i)) {
				covered = true
			}
		}
		if !covered {
			out = append(out, p.String())
		}
	}
	return
}

func run(stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil {
		err = fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), err
}

type family struct {
	v6    bool
	cmd   string
	hooks []hook
	want  string // son uygulamadan sonra çekirdekteki biçim
}

type Firewall struct {
	mu   sync.Mutex
	fams []*family
	info string
	// IPv6 yakalayıcı hazır olduğunda true
	tproxy bool
}

// tableInfo, çekirdekten tabloların kural sayısı ve boyutunu tek sistem çağrısıyla okur (iptables çalıştırmadan).
func tableInfo() string {
	var sb strings.Builder
	for _, x := range []struct {
		domain, level int
		tables        []string
	}{{unix.AF_INET, unix.SOL_IP, []string{"nat", "filter"}}, {unix.AF_INET6, unix.SOL_IPV6, []string{"mangle", "filter"}}} {
		fd, err := unix.Socket(x.domain, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
		if err != nil {
			return ""
		}
		for _, t := range x.tables {
			var buf [84]byte // struct ipt_getinfo
			copy(buf[:32], t)
			n := uint32(len(buf))
			_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), uintptr(x.level), 64, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)), 0)
			fmt.Fprintf(&sb, "%s:%d:%x ", t, e, buf[32:])
		}
		unix.Close(fd)
	}
	return sb.String()
}

// Suspicious, tablolar son denetimden beri değiştiyse true döner. Her 2 saniyede bir çağrılacak kadar ucuzdur.
func (fw *Firewall) Suspicious() bool {
	now := tableInfo()
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return now == "" || now != fw.info
}

func newFirewall() *Firewall {
	return &Firewall{fams: []*family{{false, "iptables", hooks4, ""}, {true, "ip6tables", hooks6, ""}}}
}

// save, tablo başına "-A" satırlarını döndürür.
func (fam *family) save() (map[string][]string, error) {
	out, err := run("", fam.cmd+"-save")
	if err != nil {
		return nil, err
	}
	t, m := "", map[string][]string{}
	for l := range strings.Lines(out) {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "*") {
			t = l[1:]
		} else if strings.HasPrefix(l, "-A ") {
			m[t] = append(m[t], l)
		} else if strings.HasPrefix(l, ":dg_") {
			m[t] = append(m[t], strings.Fields(l)[0])
		}
	}
	return m, nil
}

// view, bizi ilgilendiren kısmı tek metne indirger: kendi zincirlerimiz + her kancanın ilk sırada oluşu.
func (fam *family) view(m map[string][]string) string {
	var sb strings.Builder
	for _, h := range fam.hooks {
		first := ""
		for _, l := range m[h.table] {
			if strings.HasPrefix(l, "-A "+h.chain+" ") {
				first = l
				break
			}
		}
		fmt.Fprintf(&sb, "%s/%s: %v\n", h.table, h.chain, first == "-A "+h.chain+" -j "+h.target)
	}
	for _, t := range []string{"nat", "mangle", "filter"} {
		for _, l := range m[t] {
			if strings.HasPrefix(l, "-A dg_") {
				sb.WriteString(t + " " + l + "\n")
			}
		}
	}
	return sb.String()
}

func (fam *family) apply(c Config, mode Mode, tproxy bool) error {
	cur, err := fam.save()
	if err != nil {
		return err
	}
	content := rules(c, mode, fam.v6, tproxy)
	var sb strings.Builder
	for _, t := range []string{"nat", "mangle", "filter"} {
		lines, ok := content[t]
		if !ok {
			continue
		}
		sb.WriteString("*" + t + "\n")
		for _, ch := range tableChains[t] { // var olan zinciri boşaltır, yoksa oluşturur
			sb.WriteString(":" + ch + " - [0:0]\n")
		}
		for _, h := range fam.hooks {
			if h.table != t {
				continue
			}
			for _, l := range cur[t] {
				if l == "-A "+h.chain+" -j "+h.target {
					fmt.Fprintf(&sb, "-D %s -j %s\n", h.chain, h.target)
				}
			}
			if mode != ModeOff {
				fmt.Fprintf(&sb, "-I %s 1 -j %s\n", h.chain, h.target)
			}
		}
		for _, l := range lines {
			sb.WriteString(l + "\n")
		}
		if mode == ModeOff {
			for _, ch := range tableChains[t] {
				sb.WriteString("-X " + ch + "\n")
			}
		}
		sb.WriteString("COMMIT\n")
	}
	// Her tablo tek seferde (atomik) değişir; arada kuralsız bir an oluşmaz.
	if _, err := run(sb.String(), fam.cmd+"-restore", "-w", "5", "--noflush"); err != nil {
		return err
	}
	m, err := fam.save()
	if err != nil {
		return err
	}
	fam.want = fam.view(m)
	if mode != ModeOff && strings.Contains(fam.want, ": false") {
		return errors.New(fam.cmd + ": jump rule is not first")
	}
	return nil
}

func tproxyRoute(on bool) error {
	out, _ := run("", "ip", "-6", "rule", "show")
	have := strings.Contains(out, "lookup "+tproxyTable)
	if !on {
		if have {
			run("", "ip", "-6", "rule", "del", "fwmark", tproxyMark, "lookup", tproxyTable, "pref", tproxyPref)
		}
		run("", "ip", "-6", "route", "flush", "table", tproxyTable)
		return nil
	}
	if !have {
		if _, err := run("", "ip", "-6", "rule", "add", "fwmark", tproxyMark, "lookup", tproxyTable, "pref", tproxyPref); err != nil {
			return err
		}
	}
	_, err := run("", "ip", "-6", "route", "replace", "local", "::/0", "dev", "lo", "table", tproxyTable)
	return err
}

// Apply her iki aileye de uygular. IPv6 hata verse bile IPv4 uygulanır.
func (fw *Firewall) Apply(c Config, mode Mode) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	errs := make([]error, len(fw.fams))
	var wg sync.WaitGroup
	for i, fam := range fw.fams { // IPv4 ve IPv6 aynı anda: kilit gecikmesi yarıya iner
		wg.Go(func() {
			for try := range 3 {
				if errs[i] = fam.apply(c, mode, fw.tproxy); errs[i] == nil {
					return
				}
				time.Sleep(time.Duration(try+1) * 300 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	if err := tproxyRoute(fw.tproxy && (mode == ModeOpen || mode == ModeLocked)); err != nil {
		errs = append(errs, err)
	}
	fw.info = tableInfo()
	return errors.Join(errs...)
}

// Intact, kuralların başka bir süreç (netd, başka modül) tarafından bozulup bozulmadığını söyler.
func (fw *Firewall) Intact(mode Mode) bool {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.info = tableInfo()
	for _, fam := range fw.fams {
		m, err := fam.save()
		if err != nil || fam.view(m) != fam.want {
			return false
		}
	}
	if fw.tproxy && (mode == ModeOpen || mode == ModeLocked) {
		out, err := run("", "ip", "-6", "rule", "show")
		return err != nil || strings.Contains(out, "lookup "+tproxyTable)
	}
	return true
}
