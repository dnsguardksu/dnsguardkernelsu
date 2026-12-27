package guard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type answer struct {
	rcode int
	ad    bool
	a     []netip.Addr
}

func (r answer) hasA(ip string) bool {
	for _, x := range r.a {
		if x.String() == ip {
			return true
		}
	}
	return false
}

func buildQuery(name string, qtype uint16) ([]byte, uint16) {
	id := uint16(rand.Intn(65536))
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1) // RD, AD, 1 soru, 1 ek (EDNS)
	for l := range strings.SplitSeq(strings.Trim(name, "."), ".") {
		if l != "" {
			b = append(append(b, byte(len(l))), l...)
		}
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = append(b, 0, 1, 0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0) // EDNS0, DO
	return b, id
}

func parseAnswer(b []byte, id uint16) (answer, error) {
	var r answer
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0 {
		return r, errors.New("malformed reply")
	}
	r.rcode, r.ad = int(b[3]&15), b[3]&0x20 != 0
	qd, an := int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:]))
	p := 12
	skip := func() {
		for p < len(b) {
			n := int(b[p])
			if n == 0 {
				p++
				return
			}
			if n >= 0xc0 {
				p += 2
				return
			}
			p += n + 1
		}
	}
	for range qd {
		skip()
		p += 4
	}
	for range an {
		skip()
		if p+10 > len(b) {
			break
		}
		t, l := binary.BigEndian.Uint16(b[p:]), int(binary.BigEndian.Uint16(b[p+8:]))
		p += 10
		if p+l > len(b) {
			break
		}
		if t == 1 && l == 4 || t == 28 && l == 16 {
			ip, _ := netip.AddrFromSlice(b[p : p+l])
			r.a = append(r.a, ip)
		}
		p += l
	}
	return r, nil
}

func query(network, addr, name string, qtype uint16, timeout time.Duration) (answer, error) {
	q, id := buildQuery(name, qtype)
	c, err := net.DialTimeout(network, addr, timeout)
	if err != nil {
		return answer{}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65535)
	if strings.HasPrefix(network, "tcp") {
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			return answer{}, err
		}
		n := int(binary.BigEndian.Uint16(buf))
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return answer{}, err
		}
		return parseAnswer(buf[:n], id)
	}
	if _, err := c.Write(q); err != nil {
		return answer{}, err
	}
	n, err := c.Read(buf)
	if err != nil {
		return answer{}, err
	}
	return parseAnswer(buf[:n], id)
}

type TestResult struct {
	Name   string `json:"name"`
	Result string `json:"result"` // ok | fail | skip
	Detail string `json:"detail"`
}

// probeAs: "UID dns ağ adres" ya da "UID connect ağ adres". Kimliği kendisi düşürür, çünkü
// /data/adb yalnızca root'a açıktır ve ayrıcalıksız bir kimlik bu dosyayı çalıştıramaz.
func probeAs(a []string) {
	if len(a) < 4 {
		os.Exit(1)
	}
	uid, err := strconv.Atoi(a[0])
	if err != nil {
		os.Exit(1)
	}
	if uid != 0 {
		for _, e := range []error{syscall.Setgroups([]int{3003}), syscall.Setgid(uid), syscall.Setuid(uid)} { // 3003: inet
			if e != nil {
				fmt.Println("ERR kimlik", e)
				return
			}
		}
	}
	a = a[1:]
	if a[0] == "dns" {
		r, err := query(a[1], a[2], checkName, 1, 4*time.Second)
		if err != nil {
			fmt.Println("ERR", err)
		} else if r.hasA(checkAddress) {
			fmt.Println("INTERCEPTED")
		} else {
			fmt.Println("LEAK", r.rcode, r.a)
		}
		return
	}
	c, err := net.DialTimeout(a[1], a[2], 4*time.Second)
	if err != nil {
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			fmt.Println("NONET")
			return
		}
		if t, ok := err.(net.Error); ok && t.Timeout() { // bizim kurallarımız hemen reddeder, bekletmez
			fmt.Println("NOREPLY")
			return
		}
		fmt.Println("BLOCKED", err)
		return
	}
	defer c.Close()
	if strings.HasPrefix(a[1], "udp") { // UDP'de red ancak ilk paketten sonra görülür
		c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		c.Write([]byte("dnsguard-test"))
		if _, err := c.Read(make([]byte, 16)); err != nil && errors.Is(err, syscall.ECONNREFUSED) {
			fmt.Println("BLOCKED", err)
			return
		}
	}
	fmt.Println("CONNECTED")
}

func asApp(args ...string) string {
	exe, _ := os.Executable()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// uid 2000 (shell): sıradan bir uygulama gibi root olmayan bir kimlik
	cmd := exec.CommandContext(ctx, exe, append([]string{"probe-as", "2000"}, args...)...)
	out, err := cmd.Output()
	if s := strings.TrimSpace(string(out)); s != "" {
		return s
	}
	return fmt.Sprint("ERR ", err)
}

func (d *Daemon) selfTest() []TestResult {
	var rs []TestResult
	add := func(name M, result string, detail M) {
		rs = append(rs, TestResult{name.String(), result, detail.String()})
	}
	d.mu.Lock()
	mode, cfg, st, v6, fwOK := d.mode, d.cfg, d.state, d.v6, d.fwOK
	d.mu.Unlock()
	if mode == ModePaused || mode == ModeOff {
		add(msg("t_off"), "fail", msg("t_off_d"))
		return rs
	}
	if fwOK && d.fw.Intact(mode) {
		add(msg("t_fw"), "ok", msg("t_fw_ok"))
	} else {
		add(msg("t_fw"), "fail", msg("t_fw_bad"))
		d.reconcile(true)
	}
	// Sorulan ad yalnızca bizim proxy'mizde vardır: yanıt geliyorsa sorgu telefondan çıkmamıştır.
	for _, t := range []struct{ kind, net, addr string }{
		{"IPv4, UDP", "udp4", "8.8.8.8:53"}, {"IPv4, TCP", "tcp4", "8.8.8.8:53"},
		{"IPv6, UDP", "udp6", "[2001:4860:4860::8888]:53"}, {"IPv6, TCP", "tcp6", "[2001:4860:4860::8888]:53"},
	} {
		name, out := msg("t_dns", t.kind), asApp("dns", t.net, t.addr)
		six := strings.HasSuffix(t.net, "6")
		switch {
		case out == "INTERCEPTED":
			add(name, "ok", msg("t_dns_ok"))
		case six && (strings.Contains(out, "unreachable") || strings.Contains(out, "cannot assign")):
			add(name, "skip", msg("t_no6"))
		case six && !v6 && strings.HasPrefix(out, "ERR"):
			add(name, "ok", msg("t_blocked"))
		case strings.HasPrefix(out, "LEAK"):
			add(name, "fail", msg("t_dns_leak"))
		default:
			add(name, "fail", msg("t_unexpected", out))
		}
	}
	block := func(name M, network, addr string) {
		switch out := asApp("connect", network, addr); {
		case strings.HasPrefix(out, "BLOCKED"):
			add(name, "ok", msg("t_blocked"))
		case out == "NONET":
			add(name, "skip", msg("t_nonet"))
		case out == "NOREPLY":
			add(name, "skip", msg("t_noreply"))
		case out == "CONNECTED":
			add(name, "fail", msg("t_open"))
		default:
			add(name, "fail", msg("t_unexpected", out))
		}
	}
	block(msg("t_app", "DoT"), "tcp4", "1.1.1.1:853")
	block(msg("t_app", "DoQ"), "udp4", "94.140.14.14:853")
	if cfg.BlockAppDoH {
		block(msg("t_app", "DoH"), "tcp4", "8.8.8.8:443")
		block(msg("t_app", "DoH3"), "udp4", "1.1.1.1:443")
	} else {
		add(msg("t_app_any"), "skip", msg("t_app_off"))
	}
	if mode == ModeLocked {
		if cfg.KillSwitch == "internet" {
			block(msg("t_kill"), "tcp4", "93.184.216.34:443")
		}
		add(msg("t_rest"), "skip", msg("t_rest_d"))
		return rs
	}
	up := 0
	for _, s := range st.Servers {
		if s.Up {
			up++
		}
	}
	res := "ok"
	if up < len(st.Servers) {
		res = "fail"
	}
	add(msg("t_servers"), res, msg("t_servers_d", len(st.Servers), up, label(st.Active)))
	if r, err := query("udp4", proxyListen, "dnssec-failed.org", 1, 8*time.Second); err != nil {
		add(msg("t_bogus"), "fail", msg("t_noanswer", err))
	} else if r.rcode == 2 {
		add(msg("t_bogus"), "ok", msg("t_bogus_ok"))
	} else {
		add(msg("t_bogus"), "fail", msg("t_bogus_bad", r.rcode))
	}
	if r, err := query("udp4", proxyListen, "internetsociety.org", 1, 8*time.Second); err != nil {
		add(msg("t_valid"), "fail", msg("t_noanswer", err))
	} else if r.ad && len(r.a) > 0 {
		add(msg("t_valid"), "ok", msg("t_valid_ok"))
	} else {
		add(msg("t_valid"), "fail", msg("t_valid_bad"))
	}
	for _, ip := range []string{"192.168.1.1", "127.0.0.1"} {
		r, err := query("udp4", proxyListen, ip+".nip.io", 1, 8*time.Second)
		switch {
		case err != nil:
			add(msg("t_rebind", ip), "fail", msg("t_noanswer", err))
		case len(r.a) == 0:
			add(msg("t_rebind", ip), "ok", msg("t_blocked"))
		default:
			add(msg("t_rebind", ip), "fail", msg("t_rebind_bad"))
		}
	}
	return rs
}
