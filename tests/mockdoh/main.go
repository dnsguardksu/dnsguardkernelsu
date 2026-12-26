// mockdoh: test ortamı için sahte DoH sunucuları. Her biri ayrı IP'de TLS+HTTP/2 dinler.
// Denetim: dosya tabanlı (-ctl DIR/<ad>): "ok" | "drop" (kara delik) | "reset" | "noad" (DNSSEC doğrulamıyor) | "slow:<ms>" | "refused" (hız sınırı)
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
	"codeberg.org/miekg/dns/svcb"
)

type srv struct {
	name, host string
	ips        []string
	rtt        time.Duration
	n          atomic.Int64
}

var ctl string

func (s *srv) mode() string {
	b, _ := os.ReadFile(filepath.Join(ctl, s.name))
	if m := strings.TrimSpace(string(b)); m != "" {
		return m
	}
	return "ok"
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func a(n, ip string) dns.RR {
	r := new(dns.A)
	r.Hdr = dns.Header{Name: n, Class: dns.ClassINET, TTL: 30}
	r.A = rdata.A{Addr: netip.MustParseAddr(ip)}
	return r
}
func aaaa(n, ip string) dns.RR {
	r := new(dns.AAAA)
	r.Hdr = dns.Header{Name: n, Class: dns.ClassINET, TTL: 30}
	r.AAAA = rdata.AAAA{Addr: netip.MustParseAddr(ip)}
	return r
}

// rebind testleri: ad -> yanıt
var zone4 = map[string][]string{
	"rebind10.attacker.com.": {"10.0.0.5"}, "rebind192.attacker.com.": {"192.168.1.1"}, "rebind127.attacker.com.": {"127.0.0.1"},
	"rebind0.attacker.com.": {"0.0.0.0"}, "rebind169.attacker.com.": {"169.254.169.254"}, "rebind100.attacker.com.": {"100.64.0.1"},
	"rebind172.attacker.com.": {"172.16.5.5"}, "rebindmix.attacker.com.": {"93.184.216.34", "192.168.1.1"}, "router.allowed.attacker.com.": {"192.168.1.1"},
}
var zone6 = map[string][]string{
	"rebind6lo.attacker.com.": {"::1"}, "rebind6ula.attacker.com.": {"fd00::1"}, "rebind6ll.attacker.com.": {"fe80::1"},
	"rebind6map.attacker.com.": {"::ffff:192.168.1.1"}, "rebind6nat64.attacker.com.": {"64:ff9b::c0a8:101"}, "rebind6un.attacker.com.": {"::"},
	"rebind6to4.attacker.com.": {"2002:c0a8:101::1"},
}

func (s *srv) answer(q *dns.Msg, m string) *dns.Msg {
	r := new(dns.Msg)
	r.ID, r.Response, r.RecursionDesired, r.RecursionAvailable = q.ID, true, true, true
	r.Question = q.Question
	r.AuthenticatedData = m != "noad"
	h := q.Question[0].Header()
	n, t := strings.ToLower(h.Name), dns.RRToType(q.Question[0])
	switch {
	case m == "refused" && !strings.HasSuffix(n, ".dnscrypt.") && n != ".":
		r.Rcode, r.AuthenticatedData = dns.RcodeRefused, false
	case n == "shortlived.example.net.": // her soruda değişen, 1 saniyelik yanıt
		if t == dns.TypeA {
			x := a(h.Name, fmt.Sprintf("93.184.216.%d", 1+s.n.Load()%250))
			x.Header().TTL = 1
			r.Answer = append(r.Answer, x)
		}
	case n == "adblocked.example.net.": // süzgeçli sunucuların engel yanıtı
		if t == dns.TypeA {
			r.Answer = append(r.Answer, a(h.Name, "0.0.0.0"))
		} else if t == dns.TypeAAAA {
			r.Answer = append(r.Answer, aaaa(h.Name, "::"))
		}
	case n == ".":
		ns := new(dns.NS)
		ns.Hdr = dns.Header{Name: ".", Class: dns.ClassINET, TTL: 30}
		ns.NS = rdata.NS{Ns: "a.root-servers.net."}
		r.Answer = append(r.Answer, ns)
	case strings.HasSuffix(n, ".dnscrypt."):
		r.Rcode = dns.RcodeNameError
	case n == "dnssec-failed.org.":
		if m != "noad" {
			r.Rcode, r.AuthenticatedData = dns.RcodeServerFailure, false
		} else if t == dns.TypeA {
			r.Answer = append(r.Answer, a(h.Name, "93.184.216.34"))
		}
	case strings.HasSuffix(n, ".nip.io."):
		if t == dns.TypeA {
			r.Answer = append(r.Answer, a(h.Name, strings.TrimSuffix(n, ".nip.io.")))
		}
	case zone4[n] != nil:
		if t == dns.TypeA {
			for _, ip := range zone4[n] {
				r.Answer = append(r.Answer, a(h.Name, ip))
			}
		}
	case zone6[n] != nil:
		if t == dns.TypeAAAA {
			for _, ip := range zone6[n] {
				r.Answer = append(r.Answer, aaaa(h.Name, ip))
			}
		}
	case (n == "rebindsvcb.attacker.com." || n == "goodsvcb.attacker.com.") && t == dns.TypeHTTPS:
		ip := "192.168.1.1"
		if n == "goodsvcb.attacker.com." {
			ip = "93.184.216.34"
		}
		x := new(dns.HTTPS)
		x.Hdr = dns.Header{Name: h.Name, Class: dns.ClassINET, TTL: 30}
		x.SVCB.SVCB = rdata.SVCB{Priority: 1, Target: ".", Value: []svcb.Pair{&svcb.IPV4HINT{Hint: []netip.Addr{netip.MustParseAddr(ip)}}}}
		r.Answer = append(r.Answer, x)
	default:
		if t == dns.TypeA {
			r.Answer = append(r.Answer, a(h.Name, "93.184.216.34"))
		} else if t == dns.TypeAAAA {
			r.Answer = append(r.Answer, aaaa(h.Name, "2606:2800:220:1::1"))
		}
	}
	return r
}

func (s *srv) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	m := s.mode()
	if m == "drop" {
		<-req.Context().Done()
		return
	}
	if m == "reset" {
		panic(http.ErrAbortHandler)
	}
	d := s.rtt
	if v, ok := strings.CutPrefix(m, "slow:"); ok {
		x, _ := strconv.Atoi(v)
		d = time.Duration(x) * time.Millisecond
	}
	time.Sleep(d)
	q := &dns.Msg{Data: body}
	if q.Unpack() != nil || len(q.Question) == 0 {
		w.WriteHeader(400)
		return
	}
	n := q.Question[0].Header().Name
	if !strings.HasSuffix(n, ".dnscrypt.") && n != "." {
		s.n.Add(1)
		fmt.Printf("%s Q %s %s\n", time.Now().Format("15:04:05.000"), s.name, n)
	}
	r := s.answer(q, m)
	must(r.Pack())
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(r.Data)
}

type gate struct {
	net.Listener
	s *srv
}

func (g gate) Accept() (net.Conn, error) {
	for {
		c, err := g.Listener.Accept()
		if err != nil {
			return c, err
		}
		switch g.s.mode() {
		case "reset":
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
			continue
		case "drop":
			go func() { time.Sleep(time.Minute); c.Close() }()
			continue
		}
		return c, nil
	}
}

func main() {
	caOut := flag.String("ca", "ca.pem", "")
	port := flag.String("port", "443", "")
	flag.StringVar(&ctl, "ctl", "/tmp/ctl", "")
	flag.Parse()
	os.MkdirAll(ctl, 0o755)
	var S []*srv
	for _, x := range flag.Args() { // ad,host,rttms,ip,ip...
		f := strings.Split(x, ",")
		ms, _ := strconv.Atoi(f[2])
		S = append(S, &srv{name: f[0], host: f[1], rtt: time.Duration(ms) * time.Millisecond, ips: f[3:]})
	}
	cak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cat := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour * 24 * 900), NotAfter: time.Now().Add(time.Hour * 24 * 900), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cad, err := x509.CreateCertificate(rand.Reader, cat, cat, &cak.PublicKey, cak)
	must(err)
	must(os.WriteFile(*caOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cad}), 0o644))
	for i, s := range S {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		t := &x509.Certificate{SerialNumber: big.NewInt(int64(i) + 2), Subject: pkix.Name{CommonName: s.host}, DNSNames: []string{s.host}, NotBefore: cat.NotBefore, NotAfter: cat.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		d, err := x509.CreateCertificate(rand.Reader, t, cat, &k.PublicKey, cak)
		must(err)
		cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{d}, PrivateKey: k}}, NextProtos: []string{"h2"}}
		for _, ip := range s.ips {
			l, err := net.Listen("tcp", net.JoinHostPort(ip, *port))
			must(err)
			hs := &http.Server{Handler: s, TLSConfig: cfg, ErrorLog: log.New(io.Discard, "", 0)}
			go hs.ServeTLS(gate{l, s}, "", "")
		}
	}
	fmt.Println("mockdoh hazır")
	select {}
}
