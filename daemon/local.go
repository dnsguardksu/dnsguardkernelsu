package guard

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Ev cihazlarının adları (isteğe bağlı, varsayılan kapalı). İnternette karşılığı olmayan .lan ve .home.arpa
// adları, bağlı olunan Wi-Fi'nin modemine sorulur. Soruyu yalnızca bu dosya gönderebilir: güvenlik duvarındaki
// istisna root + özel işaret + modemin adresi üçlüsüne tanınır, başka hiçbir ad bu yoldan geçmez.

const localForwards = "lan " + localListen + "\nhome.arpa " + localListen + "\n"

func isLocalName(name string) bool {
	name = "." + strings.ToLower(name)
	return strings.HasSuffix(name, ".lan") || strings.HasSuffix(name, ".home.arpa")
}

// homeRouter, internete Wi-Fi ya da kablo üzerinden çıkılıyorsa modemin adresini, yoksa "" döndürür.
func homeRouter() string {
	out, err := run("", "ip", "-4", "route", "get", "1.1.1.1")
	if err != nil {
		return ""
	}
	return parseRoute(out)
}

func parseRoute(out string) string {
	via, dev := "", ""
	w := strings.Fields(out)
	for i := range len(w) - 1 {
		switch w[i] {
		case "via":
			via = w[i+1]
		case "dev":
			dev = w[i+1]
		}
	}
	ip, err := netip.ParseAddr(via)
	if err != nil || !ip.Is4() || !ip.IsPrivate() || !(strings.HasPrefix(dev, "wlan") || strings.HasPrefix(dev, "eth")) {
		return ""
	}
	return ip.String()
}

// question, tek sorulu bir DNS paketinde adı ve soru bölümünün sonunu bulur.
func question(q []byte) (name string, end int) {
	if len(q) < 17 || q[2]&0xf8 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return "", 0
	}
	var labels []string
	p := 12
	for p < len(q) && q[p] != 0 {
		n := int(q[p])
		if n > 63 || p+1+n >= len(q) {
			return "", 0
		}
		labels = append(labels, string(q[p+1:p+1+n]))
		p += n + 1
	}
	if p+5 > len(q) {
		return "", 0
	}
	return strings.Join(labels, "."), p + 5
}

func (d *Daemon) startLocalNames() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.localOn || !d.cfg.LocalNames {
		return nil
	}
	pc, err := net.ListenPacket("udp4", localListen)
	if err != nil {
		return err
	}
	d.localOn = true
	slots := make(chan struct{}, 32)
	go func() {
		for {
			buf := make([]byte, 1500)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			slots <- struct{}{}
			go func() {
				defer func() { <-slots }()
				if r := d.answerLocal(buf[:n]); r != nil {
					pc.WriteTo(r, from)
				}
			}()
		}
	}()
	return nil
}

func (d *Daemon) answerLocal(q []byte) []byte {
	name, end := question(q)
	if end == 0 {
		return nil
	}
	reply := func(rcode byte) []byte {
		r := bytes.Clone(q[:end])
		r[2], r[3] = 0x80|q[2]&1, 0x80|rcode
		clear(r[6:12])
		return r
	}
	if !isLocalName(name) {
		return reply(5) // REFUSED
	}
	d.mu.Lock()
	router := d.router
	if !d.cfg.LocalNames || d.mode != ModeOpen {
		router = ""
	}
	d.mu.Unlock()
	if router == "" {
		return reply(3) // NXDOMAIN: ev ağında değiliz
	}
	up := bytes.Clone(q[:end])
	up[2], up[3] = 1, 0
	clear(up[6:12])
	dialer := net.Dialer{Control: func(_, _ string, c syscall.RawConn) (err error) {
		if e := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, localMark) }); e != nil {
			return e
		}
		return err
	}}
	for range 2 {
		if r := askRouter(&dialer, net.JoinHostPort(router, "53"), up); r != nil {
			copy(r, q[:2])
			return r
		}
	}
	return reply(2) // SERVFAIL
}

func askRouter(dialer *net.Dialer, addr string, q []byte) []byte {
	binary.BigEndian.PutUint16(q, uint16(rand.Uint32()))
	c, err := dialer.DialContext(context.Background(), "udp4", addr)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(900 * time.Millisecond))
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		if n >= len(q) && bytes.Equal(buf[:2], q[:2]) && buf[2]&0x80 != 0 && bytes.EqualFold(buf[12:len(q)], q[12:]) {
			return buf[:n]
		}
	}
}
