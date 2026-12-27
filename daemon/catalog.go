package guard

// Panelden seçilebilen sunucular. Listeye giriş koşulu: adresleri sağlayıcının kendi kaydından alınmış,
// POST ile DoH çalışıyor ve DNSSEC doğruluyor (bozuk imza SERVFAIL, geçerli imza AD=1). 26.12.2026'da sınandı.
type CatalogEntry struct {
	Server
	Label string
	Group string // plain | malware | ads | family
	Desc  string // texts anahtarı
}

const maxServers = 6

var catalog = []CatalogEntry{
	{Server{"cloudflare", "cloudflare-dns.com", "/dns-query", []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"}}, "Cloudflare", "plain", "s_plain"},
	{Server{"google", "dns.google", "/dns-query", []string{"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888"}}, "Google", "plain", "s_plain_log"},
	{Server{"controld", "freedns.controld.com", "/p0", []string{"76.76.2.11", "2606:1a40::11"}}, "Control D", "plain", "s_plain"},

	{Server{"quad9", "dns.quad9.net", "/dns-query", []string{"9.9.9.9", "149.112.112.112", "2620:fe::fe"}}, "Quad9", "malware", "s_malware"},
	{Server{"cloudflare-security", "security.cloudflare-dns.com", "/dns-query", []string{"1.1.1.2", "1.0.0.2", "2606:4700:4700::1112"}}, "Cloudflare Security", "malware", "s_malware"},
	{Server{"controld-malware", "freedns.controld.com", "/p1", []string{"76.76.2.11", "2606:1a40::11"}}, "Control D Malware", "malware", "s_malware"},
	{Server{"dns4eu", "protective.joindns4.eu", "/dns-query", []string{"86.54.11.1", "86.54.11.201", "2a13:1001::86:54:11:1"}}, "DNS4EU", "malware", "s_malware"},
	{Server{"opendns", "doh.opendns.com", "/dns-query", []string{"146.112.41.2", "2620:119:fc::2"}}, "OpenDNS (Cisco)", "malware", "s_phish_log"},

	{Server{"adguard", "dns.adguard-dns.com", "/dns-query", []string{"94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff"}}, "AdGuard", "ads", "s_ads"},
	{Server{"controld-ads", "freedns.controld.com", "/p2", []string{"76.76.2.11", "2606:1a40::11"}}, "Control D Ads & Tracking", "ads", "s_adsmal"},
	{Server{"dns4eu-noads", "noads.joindns4.eu", "/dns-query", []string{"86.54.11.13", "86.54.11.213", "2a13:1001::86:54:11:13"}}, "DNS4EU No Ads", "ads", "s_malads"},

	{Server{"cloudflare-family", "family.cloudflare-dns.com", "/dns-query", []string{"1.1.1.3", "1.0.0.3", "2606:4700:4700::1113"}}, "Cloudflare Family", "family", "s_fam"},
	{Server{"controld-family", "freedns.controld.com", "/family", []string{"76.76.2.11", "2606:1a40::11"}}, "Control D Family", "family", "s_fam_adsmal"},
	{Server{"adguard-family", "family.adguard-dns.com", "/dns-query", []string{"94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff"}}, "AdGuard Family", "family", "s_fam_ads"},
	{Server{"dns4eu-family", "child-noads.joindns4.eu", "/dns-query", []string{"86.54.11.11", "86.54.11.211", "2a13:1001::86:54:11:11"}}, "DNS4EU Family", "family", "s_fam_adsmal"},
}

func catalogEntry(name string) (CatalogEntry, bool) {
	for _, e := range catalog {
		if e.Name == name {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

func label(name string) string {
	if e, ok := catalogEntry(name); ok {
		return e.Label
	}
	return name
}

type Choice struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Group  string `json:"group"`
	Desc   string `json:"desc"`
	Active bool   `json:"active"`
}

func (c *Config) choices() (out []Choice) {
	active := map[string]bool{}
	for _, n := range c.Active {
		active[n] = true
	}
	for _, e := range catalog {
		out = append(out, Choice{e.Name, e.Label, e.Group, msg(e.Desc).String(), active[e.Name]})
	}
	for _, s := range c.Custom {
		out = append(out, Choice{s.Name, s.Name, "custom", msg("s_custom").String() + " (" + s.Host + ")", active[s.Name]})
	}
	return
}
