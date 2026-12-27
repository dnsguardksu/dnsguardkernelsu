package guard

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	proxyListen  = "127.0.0.1:5354"
	proxyPort    = 5354
	tproxyPort   = 5356
	tproxyMark   = "0x8000000/0x8000000" // Android fwmark'ında ayrılmış (kullanılmayan) bit
	tproxyTable  = "53053"
	tproxyPref   = "5000" // netd kuralları 10000'den başlar
	checkName    = "check.dnsguard.internal"
	checkAddress = "192.0.2.53"
	localListen  = "127.0.0.1:5358"
	localMark    = 0x10000000 // modeme giden .lan sorgusunun işareti (Android fwmark'ında ayrılmış bit)
	uidRadio     = 1001       // telefon/VoLTE: kill-switch aramaları (112 dahil) kesmez
	uidGPS       = 1021       // acil çağrı konumu (AGPS/SUPL)
)

type Server struct {
	Name      string   `json:"name"`
	Host      string   `json:"host"`
	Path      string   `json:"path"`
	Addresses []string `json:"addresses"`
}

type Config struct {
	Language      string   `json:"language"`    // "auto" | "tr" | "en"
	KillSwitch    string   `json:"kill_switch"` // "internet" | "dns"
	BlockAppDoH   bool     `json:"block_app_doh"`
	Notify        bool     `json:"notify"`
	PortalMinutes int      `json:"portal_minutes"`
	KeepEvents    bool     `json:"keep_events"`              // olayları ve günlük dosyalarını tut
	ServeExpired  bool     `json:"serve_expired"`            // bilinen adresi bekletmeden ver, arka planda yenile
	AskBackup     bool     `json:"ask_backup"`               // yanıt gecikirse yedek sunucuya da sor
	LocalNames    bool     `json:"local_names"`              // .lan adlarını Wi-Fi'nin modemine sor
	Active        []string `json:"active"`                   // kullanılan sunucuların adları
	Custom        []Server `json:"custom_servers,omitempty"` // kullanıcının eklediği sunucular
	Servers       []Server `json:"-"`                        // Active listesinin çözülmüş hali
	Router        string   `json:"-"`                        // LocalNames için şu anki modemin adresi
}

func defaultConfig() Config {
	c := Config{Language: "auto", KillSwitch: "internet", BlockAppDoH: true, Notify: true, PortalMinutes: 5,
		KeepEvents: true, ServeExpired: true, AskBackup: true,
		Active: []string{"cloudflare", "quad9", "adguard"}}
	c.validate()
	return c
}

// validate ayarları denetler ve Active listesindeki adları sunucu tanımlarına çevirir.
func (c *Config) validate() error {
	if c.KillSwitch != "internet" && c.KillSwitch != "dns" {
		return msg("e_ks")
	}
	if c.PortalMinutes < 1 || c.PortalMinutes > 60 {
		return msg("e_pm")
	}
	if c.Language != "auto" && c.Language != "tr" && c.Language != "en" {
		return msg("e_lang")
	}
	known := map[string]Server{}
	for _, e := range catalog {
		known[e.Name] = e.Server
	}
	for _, s := range c.Custom {
		if _, dup := known[s.Name]; dup || s.Name == "" || len(s.Name) > 60 || strings.ContainsAny(s.Name, "'\"\n], ") {
			return msg("e_name", s.Name)
		}
		if s.Host == "" || len(s.Host) > 250 || strings.ContainsAny(s.Host, "'\" \n/") || !strings.HasPrefix(s.Path, "/") || len(s.Path) > 250 {
			return msg("e_host", s.Name)
		}
		if len(s.Addresses) == 0 {
			return msg("e_noip", s.Name)
		}
		for _, a := range s.Addresses {
			if _, err := netip.ParseAddr(a); err != nil {
				return msg("e_ip", s.Name, a)
			}
		}
		known[s.Name] = s
	}
	c.Servers = nil
	seen := map[string]bool{}
	for _, n := range c.Active {
		s, ok := known[n]
		if !ok {
			return msg("e_unknown", n)
		}
		if !seen[n] {
			seen[n] = true
			c.Servers = append(c.Servers, s)
		}
	}
	if len(c.Servers) == 0 {
		return msg("e_no_server")
	}
	if len(c.Servers) > maxServers {
		return msg("e_many", maxServers)
	}
	return nil
}

// migrate, ilk derlemenin "servers" listesini yeni biçime taşır. Elle eklenen sunucular korunur.
func (c *Config) migrate(old []Server) {
	c.Active, c.Custom = nil, nil
	for _, s := range old {
		if e, ok := catalogEntry(s.Name); ok && e.Host == s.Host && e.Path == s.Path {
			c.Active = append(c.Active, s.Name)
			continue
		} else if ok {
			s.Name += "-2"
		}
		c.Custom = append(c.Custom, s)
		c.Active = append(c.Active, s.Name)
	}
}

// all, seçilebilecek bütün sunucular (hız testi hepsini ölçer).
func (c *Config) all() (out []Server) {
	for _, e := range catalog {
		out = append(out, e.Server)
	}
	return append(out, c.Custom...)
}

func addresses(list []Server, v4 bool) (out []string) {
	for _, s := range list {
		for _, a := range s.Addresses {
			if ip := netip.MustParseAddr(a); ip.Is4() == v4 && !slices.Contains(out, ip.String()) {
				out = append(out, ip.String())
			}
		}
	}
	return
}

type Paths struct{ mod, data string }

func (p Paths) config() string { return filepath.Join(p.data, "config.json") }
func (p Paths) socket() string { return filepath.Join(p.data, "run", "ctl.sock") }
func (p Paths) allow() string  { return filepath.Join(p.data, "allowed-names.txt") }
func (p Paths) log() string    { return filepath.Join(p.data, "log", "dnsguard.log") }

// proxy, DNS servisini başlatacak komutu hazırlar. dnscrypt-proxy ayrı bir dosya değildir: aynı program "proxy"
// sözcüğüyle çağrılınca onun yerine geçer. Böylece Go altyapısı telefonda iki kez yer kaplamaz.
func (p Paths) proxy(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, filepath.Join(p.mod, "bin", "dnsguard"), append([]string{"proxy"}, args...)...)
}

// loadConfig okur; dosya yoksa ya da bozuksa güvenli varsayılana döner (koruma asla kapanmaz).
func loadConfig(p Paths) (Config, error) {
	c := defaultConfig()
	b, err := os.ReadFile(p.config())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return c, saveConfig(p, c)
		}
		return defaultConfig(), err
	}
	c.Active = nil
	if err := json.Unmarshal(b, &c); err != nil {
		return defaultConfig(), err
	}
	if c.Active == nil {
		var old struct {
			Servers []Server `json:"servers"`
		}
		json.Unmarshal(b, &old)
		if len(old.Servers) == 0 {
			c.Active = defaultConfig().Active
		} else {
			c.migrate(old.Servers)
		}
		if err := c.validate(); err == nil {
			saveConfig(p, c)
		}
	}
	if err := c.validate(); err != nil {
		return defaultConfig(), err
	}
	return c, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func saveConfig(p Paths, c Config) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeAtomic(p.config(), append(b, '\n'), 0o600)
}

func stamp(s Server) string {
	lp := func(x string) []byte { return append([]byte{byte(len(x))}, x...) }
	b := []byte{0x02}
	b = binary.LittleEndian.AppendUint64(b, 3) // DNSSEC | kayıt tutmaz
	addr := s.Addresses[0]
	if strings.Contains(addr, ":") {
		addr = "[" + addr + "]"
	}
	b = append(b, lp(addr)...)
	b = append(b, 0) // sertifika sabitleme yok, normal WebPKI doğrulaması
	b = append(b, lp(s.Host)...)
	b = append(b, lp(s.Path)...)
	return "sdns://" + base64.RawURLEncoding.EncodeToString(b)
}

func quote(xs []string) string { return "'" + strings.Join(xs, "', '") + "'" }

// serverSections, sunucu listesini dnscrypt-proxy'nin beklediği biçimde yazar.
func serverSections(list []Server) string {
	var sb strings.Builder
	sb.WriteString("\n[failover.addresses]\n")
	for _, s := range list {
		fmt.Fprintf(&sb, "'%s' = [%s]\n", s.Name, quote(s.Addresses))
	}
	for _, s := range list {
		fmt.Fprintf(&sb, "\n[static.'%s']\nstamp = '%s'\n", s.Name, stamp(s))
	}
	return sb.String()
}

func names(list []Server) (out []string) {
	for _, s := range list {
		out = append(out, s.Name)
	}
	return
}

// writeSpeedConfig, hız testinde bütün sunucuları bir kez ölçmek için kullanılan yapılandırma.
func writeSpeedConfig(p Paths, list []Server) (string, error) {
	path := filepath.Join(p.data, "run", "speedtest.toml")
	return path, os.WriteFile(path, []byte(fmt.Sprintf(`listen_addresses = ['%s']
server_names = [%s]
lb_strategy = 'failover'
ignore_system_dns = true
bootstrap_resolvers = ['%s']
netprobe_timeout = 0
log_level = 4

[failover]
require_dnssec = true
%s`, proxyListen, quote(names(list)), proxyListen, serverSections(list))), 0o600)
}

// writeProxyConfig, dnscrypt-proxy yapılandırmasını config.json'dan üretir.
func writeProxyConfig(p Paths, c Config) (string, error) {
	run, logs := filepath.Join(p.data, "run"), filepath.Join(p.data, "log")
	for _, d := range []string{run, logs} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", err
		}
	}
	blocked := ""
	if c.BlockAppDoH {
		blocked = strings.Join(dohNames, "\n") + "\n"
	}
	allow := p.allow()
	if _, err := os.Stat(allow); err != nil {
		if err := os.WriteFile(allow, []byte(allowTemplate), 0o600); err != nil {
			return "", err
		}
	}
	files := map[string]string{
		"blocked-ips.txt": rebindRules, "blocked-names.txt": blocked,
		"cloaking.txt": "=" + checkName + " " + checkAddress + "\n", "forwarding.txt": localForwards,
	}
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(run, n), []byte(s), 0o600); err != nil {
			return "", err
		}
	}
	var sb strings.Builder
	in := func(dir, name string) string { return filepath.Join(dir, name) }
	fmt.Fprintf(&sb, `# DNSGuard tarafından üretildi. Elle değiştirme; %s dosyasını düzenle.
listen_addresses = ['%s']
max_clients = 512
server_names = [%s]
lb_strategy = 'failover'
doh_servers = true
dnscrypt_servers = false
odoh_servers = false
require_dnssec = true
timeout = 5000
cert_refresh_delay = 240
# Düz DNS'e giden tek yol da kapalı: bootstrap kendimize döner, sistem DNS'i yok sayılır.
ignore_system_dns = true
bootstrap_resolvers = ['%s']
netprobe_timeout = 0
blocked_query_response = 'hinfo'
block_unqualified = true
block_undelegated = true
reject_ttl = 10
cache = true
cache_size = 4096
cache_min_ttl = 60
cache_max_ttl = 86400
cache_neg_min_ttl = 30
cache_neg_max_ttl = 300
cloaking_rules = '%s'
enable_hot_reload = true
log_level = 2
`, p.config(), proxyListen, quote(names(c.Servers)), proxyListen, in(run, "cloaking.txt"))
	if c.LocalNames { // .lan ve .home.arpa: local.go
		fmt.Fprintf(&sb, "forwarding_rules = '%s'\n", in(run, "forwarding.txt"))
	}
	if c.KeepEvents {
		fmt.Fprintf(&sb, "log_file = '%s'\nlog_files_max_size = 1\nlog_files_max_age = 7\nlog_files_max_backups = 1\n", in(logs, "dnscrypt-proxy.log"))
	}
	fmt.Fprintf(&sb, "\n[blocked_ips]\nblocked_ips_file = '%s'\n", in(run, "blocked-ips.txt"))
	if c.KeepEvents {
		fmt.Fprintf(&sb, "log_file = '%s'\nlog_format = 'tsv'\n", in(logs, "rebinding.log"))
	}
	fmt.Fprintf(&sb, `
[blocked_names]
blocked_names_file = '%s'

[allowed_names]
allowed_names_file = '%s'

[failover]
probe_interval = 300
retry_min = 2
retry_max = 20
require_dnssec = true
hedge = %t
serve_expired = %t
%s`, in(run, "blocked-names.txt"), allow, c.AskBackup, c.ServeExpired, serverSections(c.Servers))
	path := in(run, "dnscrypt-proxy.toml")
	return path, os.WriteFile(path, []byte(sb.String()), 0o600)
}

const allowTemplate = `# *.plex.direct
# nas.example.com
`

// Genel DNS yanıtında asla görünmemesi gereken adresler (DNS rebinding).
const rebindRules = `# IPv4 (IPv4-mapped IPv6 de bu kurallarla yakalanır)
0.0.0.0/8
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.168.0.0/16
198.18.0.0/15
224.0.0.0/4
240.0.0.0/4
# IPv6: belirsiz, loopback, IPv4-uyumlu
::/96
# ULA, link-local, eski site-local, multicast
fc00::/7
fe80::/10
fec0::/10
ff00::/8
# İçine özel IPv4 gömülmüş NAT64 (64:ff9b::/96) ve 6to4 (2002::/16) adresleri
64:ff9b::/104
64:ff9b::a00:0/104
64:ff9b::6440:0/106
64:ff9b::7f00:0/104
64:ff9b::a9fe:0/112
64:ff9b::ac10:0/108
64:ff9b::c0a8:0/112
64:ff9b:1::/48
2002::/24
2002:a00::/24
2002:6440::/26
2002:7f00::/24
2002:a9fe::/32
2002:ac10::/28
2002:c0a8::/32
`

// Uygulamaların kendi şifreli DNS'i için bilinen çözümleyici adresleri. Kendi sunucularımızın
// IP'leri de otomatik eklenir: onlara yalnızca root (proxy) ulaşabilir.
var dohV4 = []string{
	"1.0.0.1", "1.0.0.2", "1.0.0.3", "1.1.1.1", "1.1.1.2", "1.1.1.3", "162.159.36.1", "162.159.46.1", // Cloudflare
	"8.8.4.4", "8.8.8.8", "8.8.8.0/24", "8.8.4.0/24", // Google
	"9.9.9.0/24", "149.112.112.0/24", // Quad9
	"94.140.14.0/24", "94.140.15.0/24", // AdGuard
	"208.67.220.0/24", "208.67.222.0/24", "146.112.41.0/24", // OpenDNS
	"45.90.28.0/22",                 // NextDNS
	"76.76.2.0/24", "76.76.10.0/24", // Control D
	"194.242.2.0/24",                       // Mullvad
	"185.228.168.0/24", "185.228.169.0/24", // CleanBrowsing
	"77.88.8.0/24",                   // Yandex
	"185.222.222.222", "45.11.45.11", // DNS.SB
	"223.5.5.5", "223.6.6.6", "1.12.12.12", "120.53.53.53", // AliDNS, DNSPod
	"193.110.81.0/24", "185.253.5.0/24", // DNS0
	"86.54.11.0/24", // DNS4EU
}

var dohV6 = []string{
	"2606:4700:4700::/48", "2001:4860:4860::/48", "2620:fe::/48", "2a10:50c0::/32",
	"2620:119:35::/48", "2620:119:53::/48", "2620:119:fc::/48", "2620:0:ccc::/48", "2620:0:ccd::/48",
	"2a07:a8c0::/29", "2606:1a40::/32", "2a07:e340::/64", "2a0d:2a00::/29", "2a02:6b8::feed:0/112",
	"2a09::/32", "2a11::/32", "2400:3200::/32", "2a0f:fc80::/32", "2a00:5a60::/32", "2a13:1001::/32",
}

var dohNames = []string{
	"dns.google", "dns.google.com", "dns64.dns.google", "8888.google",
	"cloudflare-dns.com", "dns.cloudflare.com", "cloudflare-gateway.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
	"quad9.net", "dns.adguard.com", "dns.adguard-dns.com", "d.adguard-dns.com", "unfiltered.adguard-dns.com", "family.adguard-dns.com",
	"doh.opendns.com", "dns.opendns.com", "doh.familyshield.opendns.com", "dns.umbrella.com", "doh.umbrella.com",
	"dns.nextdns.io", "anycast.dns.nextdns.io", "firefox.dns.nextdns.io", "chromium.dns.nextdns.io",
	"dns.controld.com", "freedns.controld.com", "dns.mullvad.net", "doh.mullvad.net", "doh.cleanbrowsing.org",
	"doh.dns.sb", "dot.sb", "dns.alidns.com", "doh.pub", "dot.pub", "doh.360.cn", "common.dot.dns.yandex.net",
	"dns0.eu", "joindns4.eu", "doh.libredns.gr", "dns.digitale-gesellschaft.ch", "doh.applied-privacy.net",
	"dns.switch.ch", "doh.xfinity.com", "doh.tiar.app", "dns.brahma.world", "doh.ffmuc.net", "dns.njal.la",
	"use-application-dns.net",
}
