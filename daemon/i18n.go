package guard

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// Dil desteği. Olaylar metin olarak değil, kod + değer olarak saklanır; böylece dil değişince
// geçmiş olaylar da yeni dilde görünür.

var english atomic.Bool

// M çevrilebilir bir iletidir. İç içe kullanılabilir ve hata olarak döndürülebilir.
type M struct {
	Code string
	Args []any
}

func msg(code string, args ...any) M { return M{code, args} }

func (m M) String() string {
	t, ok := texts[m.Code]
	if !ok {
		return m.Code
	}
	f := t[0]
	if english.Load() {
		f = t[1]
	}
	if len(m.Args) == 0 {
		return f
	}
	return fmt.Sprintf(f, m.Args...)
}
func (m M) Error() string { return m.String() }

func phoneIsTurkish() bool {
	for _, k := range []string{"persist.sys.locale", "ro.product.locale"} {
		if v, err := run("", "/system/bin/getprop", k); err == nil && strings.TrimSpace(v) != "" {
			return strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "tr")
		}
	}
	return false
}

func applyLanguage(setting string) {
	switch setting {
	case "tr":
		english.Store(false)
	case "en":
		english.Store(true)
	default:
		english.Store(!phoneIsTurkish())
	}
}

func langCode() string {
	if english.Load() {
		return "en"
	}
	return "tr"
}

// updateDescription, KernelSU'nun modül listesinde görünen açıklamayı seçili dile çevirir.
func updateDescription(p Paths) {
	path := p.mod + "/module.prop"
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	want := "description=" + msg("description").String()
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "description=") {
			if l == want {
				return
			}
			lines[i] = want
			writeAtomic(path, []byte(strings.Join(lines, "\n")), 0o644)
			return
		}
	}
}

// reasonOf, dnscrypt-proxy'nin teknik hata metnini anlaşılır bir nedene çevirir.
func reasonOf(raw string) M {
	has := func(xs ...string) bool {
		for _, x := range xs {
			if strings.Contains(raw, x) {
				return true
			}
		}
		return false
	}
	switch {
	case raw == "":
		return msg("r_wait")
	case has("validate DNSSEC"):
		return msg("r_dnssec")
	case has("unstable"):
		return msg("r_unstable")
	case has("not yet valid", "has expired"):
		return msg("r_clock")
	case has("x509", "certificate"):
		return msg("r_cert")
	case has("unreachable", "no route"):
		return msg("r_nonet")
	case has("timeout", "deadline"):
		return msg("r_timeout")
	case has("lying resolver"):
		return msg("r_lying")
	case has("HTTP status"):
		return msg("r_http")
	case has("refused", "reset", "stream error", "EOF", "closed", "GOAWAY", "tls:"):
		return msg("r_refused")
	}
	return msg("r_other", raw)
}

var texts = map[string][2]string{
	"description": {
		"Telefondaki bütün DNS sorgularını şifreler (DoH) ve sızıntıyı önler. Sunucu koparsa hemen yedeğe geçer, hiçbirine ulaşılamazsa interneti kapatır. Ayarlar için modülün panelini aç.",
		"Encrypts every DNS query on the phone (DoH) and prevents leaks. Switches to a backup server instantly, and blocks internet access if none is reachable. Open the module panel for settings."},

	// olaylar
	"ev_started":      {"DNSGuard %s başladı", "DNSGuard %s started"},
	"ev_config":       {"Ayar dosyasında sorun var, varsayılan ayarlar kullanılıyor: %v", "There is a problem with the settings file, using defaults: %v"},
	"ev_open":         {"Koruma açık, DNS sorguları %s üzerinden gidiyor", "Protection is on, DNS goes through %s"},
	"ev_lock_net":     {"Hiçbir DNS sunucusuna ulaşılamadı, internet kapatıldı", "No DNS server could be reached, internet access was blocked"},
	"ev_lock_dns":     {"Hiçbir DNS sunucusuna ulaşılamadı, DNS kapatıldı", "No DNS server could be reached, DNS was blocked"},
	"ev_lock_nonet":   {"İnternet bağlantısı yok, bağlantı bekleniyor", "No network connection, waiting for one"},
	"ev_paused":       {"Koruma duraklatıldı, DNS şu an şifresiz", "Protection paused, DNS is not encrypted for now"},
	"ev_off":          {"Koruma kapatıldı", "Protection was turned off"},
	"ev_portal_done":  {"Ağa giriş yapıldı, koruma yeniden açılıyor", "Signed in to the network, turning protection back on"},
	"ev_resumed":      {"Duraklatma bitirildi", "Pause ended"},
	"ev_down":         {"%s kullanılamıyor: %s", "%s is unavailable: %s"},
	"ev_up":           {"%s yeniden çalışıyor (%.0f ms)", "%s is working again (%.0f ms)"},
	"ev_lost":         {"Bağlantı yanıt vermiyor, yeniden deneniyor", "The connection is not responding, trying again"},
	"ev_back":         {"Bağlantı geri geldi", "The connection is back"},
	"ev_switch":       {"%s yerine artık %s kullanılıyor", "Switched from %s to %s"},
	"ev_network":      {"Ağ değişti, sunuculara yeniden bağlanılıyor", "Network changed, reconnecting to the servers"},
	"ev_fw_error":     {"Güvenlik duvarı kuralları yüklenemedi: %v", "Could not load the firewall rules: %v"},
	"ev_fw_back":      {"Güvenlik duvarı kuralları yüklendi", "The firewall rules are loaded now"},
	"ev_fw_repair":    {"Güvenlik duvarı kuralları dışarıdan değiştirilmiş, eski haline getiriliyor", "Something changed the firewall rules, restoring them"},
	"ev_proxy_died":   {"DNS servisi beklenmedik şekilde kapandı, yeniden başlatılıyor (%v)", "The DNS service stopped unexpectedly, restarting it (%v)"},
	"ev_proxy_hang":   {"DNS servisi yanıt vermiyor, yeniden başlatılıyor", "The DNS service is not responding, restarting it"},
	"ev_v6":           {"IPv6 DNS yönlendirilemiyor, onun yerine engellenecek (%v)", "IPv6 DNS cannot be redirected, it will be blocked instead (%v)"},
	"ev_socket":       {"Panel bağlantısı açılamadı: %v", "Could not open the panel connection: %v"},
	"ev_private_dns":  {"Android'in Özel DNS ayarı kapatıldı (önceki değer: %s)", "Android's Private DNS setting was turned off (was: %s)"},
	"ev_private_fail": {"Android'in Özel DNS ayarı kapatılamadı, siteler açılmazsa Ayarlar'dan kendin kapat (%v)", "Could not turn off Android's Private DNS setting. If sites do not open, turn it off in Settings (%v)"},
	"ev_crashed":      {"DNSGuard beklenmedik şekilde kapanmıştı, yeniden başlatıldı (%s)", "DNSGuard had stopped unexpectedly and was restarted (%s)"},
	"ev_reload":       {"Ayar dosyası yeniden okundu", "Settings file reloaded"},

	"ev_set_ks_internet": {"Sunuculara ulaşılamazsa bütün internet kapatılacak", "All internet access will be blocked if no server is reachable"},
	"ev_set_ks_dns":      {"Sunuculara ulaşılamazsa sadece DNS kapatılacak", "Only DNS will be blocked if no server is reachable"},
	"ev_set_doh_on":      {"Uygulamaların kendi DNS'ini kullanması engellendi", "Apps can no longer use their own DNS"},
	"ev_set_doh_off":     {"Uygulamaların kendi DNS'ini kullanmasına izin verildi", "Apps may use their own DNS"},
	"ev_set_ntf_on":      {"Bildirimler açıldı", "Notifications turned on"},
	"ev_set_ntf_off":     {"Bildirimler kapatıldı", "Notifications turned off"},
	"ev_set_pm":          {"Duraklatma süresi %d dakika oldu", "Pause length set to %d minutes"},
	"ev_set_servers":     {"Sunucu seçimi değişti: %s", "Server selection changed: %s"},
	"ev_set_log_on":      {"Olay kaydı açıldı", "Event log turned on"},
	"ev_set_exp_on":      {"Sık girilen siteler bekletilmeden açılacak", "Sites you visit often will open without waiting"},
	"ev_set_exp_off":     {"Sık girilen siteleri hızlandırma kapatıldı", "Speeding up frequent sites turned off"},
	"ev_set_bak_on":      {"Yanıt gecikirse yedek sunucuya da sorulacak", "A backup server will also be asked when a reply is slow"},
	"ev_set_bak_off":     {"Yanıt gecikince yedeğe sorma kapatıldı", "Asking a backup server on slow replies turned off"},
	"ev_set_loc_on":      {".lan adları bağlı olduğun Wi-Fi'nin modemine sorulacak", ".lan names will be looked up on the router of your Wi-Fi"},
	"ev_set_loc_off":     {".lan adları artık modeme sorulmuyor", ".lan names are no longer looked up on the router"},
	"ev_local":           {"Ev cihazlarının adları çözülemeyecek: %v", "Names of home devices cannot be looked up: %v"},
	"ev_set_lang":        {"Dil değiştirildi: Türkçe", "Language changed: English"},

	// sunucunun neden kullanılamadığı
	"r_wait":     {"bağlanılıyor", "connecting"},
	"r_dnssec":   {"DNSSEC doğrulaması yapmıyor", "it does not validate DNSSEC"},
	"r_unstable": {"sık sık kopuyor, biraz bekletiliyor", "it keeps dropping, giving it a short rest"},
	"r_clock":    {"telefonun tarihi ya da saati yanlış görünüyor", "the phone's date or time looks wrong"},
	"r_cert":     {"sertifikası güvenilir değil, bağlantıya müdahale ediliyor olabilir", "its certificate is not trusted, someone may be tampering with the connection"},
	"r_nonet":    {"internet bağlantısı yok", "no network connection"},
	"r_timeout":  {"yanıt vermiyor", "not responding"},
	"r_lying":    {"var olmayan adlara sahte yanıt veriyor", "it gives fake answers for names that do not exist"},
	"r_http":     {"sunucu hata verdi", "the server returned an error"},
	"r_refused":  {"bağlantı reddedildi", "connection refused"},
	"r_other":    {"%s", "%s"},

	// bildirimler
	"n_lock_title": {"İnternet kapatıldı", "Internet access blocked"},
	"n_lock":       {"DNS sunucularına ulaşılamıyor. Bağlantı düzelince kendiliğinden açılır. Otel ya da kafe Wi-Fi'ındaysan DNSGuard panelinden korumayı duraklatıp ağa giriş yap.", "The DNS servers cannot be reached. Access returns by itself once they can. On hotel or café Wi-Fi, pause protection in the DNSGuard panel and sign in to the network."},
	"n_clock":      {"Telefonun tarihi ya da saati yanlış görünüyor. Düzeltince internet açılır.", "The phone's date or time looks wrong. Internet access returns once you fix it."},
	"n_back":       {"İnternet yeniden açıldı, koruma çalışıyor.", "Internet access is back and protection is on."},

	// hatalar
	"e_ks":         {"Bu ayar yalnızca 'internet' ya da 'dns' olabilir", "This setting must be 'internet' or 'dns'"},
	"e_pm":         {"Süre 1 ile 60 dakika arasında olmalı", "The length must be between 1 and 60 minutes"},
	"e_lang":       {"Dil 'auto', 'tr' ya da 'en' olmalı", "The language must be 'auto', 'tr' or 'en'"},
	"e_bool":       {"Bu ayar 'true' ya da 'false' olmalı", "This setting must be 'true' or 'false'"},
	"e_no_server":  {"En az bir sunucu seçmelisin", "Select at least one server"},
	"e_many":       {"En fazla %d sunucu seçebilirsin", "You can select up to %d servers"},
	"e_unknown":    {"Bilinmeyen sunucu: %s", "Unknown server: %s"},
	"e_name":       {"Sunucu adı geçersiz ya da iki kez yazılmış: %q", "Server name is invalid or used twice: %q"},
	"e_host":       {"%s: sunucu adresi ya da yolu geçersiz", "%s: invalid host or path"},
	"e_noip":       {"%s: en az bir IP adresi yazılmalı, yoksa adresi bulmak için şifresiz DNS gerekir", "%s: at least one IP address is needed, otherwise finding it would require unencrypted DNS"},
	"e_ip":         {"%s: geçersiz IP adresi %q", "%s: invalid IP address %q"},
	"e_setting":    {"Bilinmeyen ayar: %s", "Unknown setting: %s"},
	"e_command":    {"Bilinmeyen komut: %s", "Unknown command: %s"},
	"e_is_off":     {"Koruma zaten kapalı", "Protection is already off"},
	"e_service":    {"DNSGuard çalışmıyor. Telefonu yeni kurulumdan sonra yeniden başlattın mı?", "DNSGuard is not running. Did you restart the phone after installing it?"},
	"e_running":    {"DNSGuard zaten çalışıyor", "DNSGuard is already running"},
	"e_content":    {"İçerik eksik", "Missing content"},
	"e_allow":      {"Bu satır bir alan adına benzemiyor: %q", "This line does not look like a domain name: %q"},
	"e_allow_all":  {"%q çok geniş. Tam bir ad yaz, örneğin *.plex.direct", "%q is too broad. Enter a full name, for example *.plex.direct"},
	"e_speed":      {"Hız testi için korumanın açık ve internetin bağlı olması gerekir", "The speed test needs protection to be on and a working connection"},
	"e_speed_busy": {"Hız testi zaten sürüyor", "A speed test is already running"},
	"e_generic":    {"Hata: %v", "Error: %v"},

	// terminal
	"c_status":  {"Durum: %s", "Status: %s"},
	"c_open":    {"koruma açık", "protection is on"},
	"c_paused":  {"duraklatıldı, DNS şifresiz (kalan %d:%02d)", "paused, DNS is not encrypted (%d:%02d left)"},
	"c_off":     {"koruma kapalı", "protection is off"},
	"c_lock":    {"internet kapalı, DNS sunucularına ulaşılamıyor", "internet access blocked, DNS servers unreachable"},
	"c_lockdns": {"DNS kapalı, sunuculara ulaşılamıyor", "DNS blocked, servers unreachable"},
	"c_count":   {"%d sorgu, %d hata", "%d queries, %d errors"},
	"c_totals":  {"Engellenen rebinding yanıtı: %d, kural onarımı: %d, yeniden başlatma: %d", "Rebinding answers blocked: %d, rule repairs: %d, restarts: %d"},
	"c_fw":      {"Dikkat: güvenlik duvarı kuralları yüklenemedi. Ayrıntı için: dnsguard log", "Warning: the firewall rules could not be loaded. Details: dnsguard log"},
	"c_ok":      {"TAMAM", "OK"},
	"c_fail":    {"SORUN", "FAIL"},
	"c_skip":    {"ATLANDI", "SKIPPED"},
	"a_pause":   {"Koruma duraklatılıyor. Bu sürede DNS sorguların şifresiz gider.\nWi-Fi giriş sayfasını tamamla, koruma kendiliğinden geri açılır.\n", "Pausing protection. DNS is not encrypted during this time.\nFinish signing in to the Wi-Fi; protection turns itself back on.\n"},
	"a_resume":  {"Koruma geri açılıyor.\n", "Turning protection back on.\n"},
	"usage": {`DNSGuard ` + version + `
  dnsguard status             durumu göster
  dnsguard test               sızıntı testi
  dnsguard speedtest          bütün sunucuların hızını ölç
  dnsguard pause [dakika]     otel/kafe Wi-Fi girişi için duraklat
  dnsguard resume             duraklatmayı bitir
  dnsguard off | on           korumayı kapat / aç (yeniden başlatınca açılır)
  dnsguard servers            seçilebilecek sunucular
  dnsguard set AYAR DEĞER     servers cloudflare,quad9,google
                              kill_switch internet|dns
                              block_app_doh true|false
                              serve_expired true|false
                              ask_backup true|false
                              local_names true|false
                              keep_events true|false
                              notify true|false
                              portal_minutes 1-60
                              language auto|tr|en
  dnsguard reload             config.json dosyasını yeniden oku
  dnsguard log                son olaylar
Çıktıyı JSON olarak almak için --json ekle.`, `DNSGuard ` + version + `
  dnsguard status             show status
  dnsguard test               leak test
  dnsguard speedtest          measure the speed of every server
  dnsguard pause [minutes]    pause to sign in to hotel/café Wi-Fi
  dnsguard resume             end the pause
  dnsguard off | on           turn protection off / on (a restart turns it on)
  dnsguard servers            servers you can choose from
  dnsguard set NAME VALUE     servers cloudflare,quad9,google
                              kill_switch internet|dns
                              block_app_doh true|false
                              serve_expired true|false
                              ask_backup true|false
                              local_names true|false
                              keep_events true|false
                              notify true|false
                              portal_minutes 1-60
                              language auto|tr|en
  dnsguard reload             read config.json again
  dnsguard log                recent events
Add --json for JSON output.`},

	// sızıntı testi
	"t_off":        {"Koruma", "Protection"},
	"t_off_d":      {"Koruma şu an kapalı, önce aç", "Protection is off, turn it on first"},
	"t_fw":         {"Güvenlik duvarı", "Firewall"},
	"t_fw_ok":      {"kurallar yerinde", "rules are in place"},
	"t_fw_bad":     {"kurallar eksik ya da değiştirilmiş, yeniden yükleniyor", "rules are missing or changed, reloading them"},
	"t_dns":        {"Şifresiz DNS dışarı çıkamıyor (%s)", "Unencrypted DNS cannot get out (%s)"},
	"t_dns_ok":     {"sorgu telefonun içinde yakalandı", "the query was caught inside the phone"},
	"t_dns_leak":   {"SIZINTI: sorguyu dışarıdaki bir sunucu yanıtladı", "LEAK: an outside server answered the query"},
	"t_blocked":    {"engellendi", "blocked"},
	"t_no6":        {"bu ağda IPv6 yok", "this network has no IPv6"},
	"t_nonet":      {"internet bağlantısı yok", "no network connection"},
	"t_noreply":    {"ağ yanıt vermedi, sınanamadı", "the network did not answer, could not be tested"},
	"t_open":       {"engellenmedi, bağlantı kuruldu", "not blocked, the connection went through"},
	"t_unexpected": {"beklenmeyen sonuç: %s", "unexpected result: %s"},
	"t_app":        {"Uygulamalar korumayı atlayamıyor (%s)", "Apps cannot bypass protection (%s)"},
	"t_app_any":    {"Uygulamaların kendi DNS'i", "Apps' own DNS"},
	"t_app_off":    {"ayarlardan izin verilmiş", "allowed in settings"},
	"t_kill":       {"İnternet gerçekten kapalı", "Internet access is really blocked"},
	"t_rest":       {"DNSSEC ve rebinding", "DNSSEC and rebinding"},
	"t_rest_d":     {"sunuculara ulaşılamadan sınanamaz", "cannot be tested until a server is reachable"},
	"t_servers":    {"DNS sunucuları", "DNS servers"},
	"t_servers_d":  {"%d sunucudan %d tanesi çalışıyor, kullanılan: %s", "of %d servers, %d working, in use: %s"},
	"t_bogus":      {"Sahte DNSSEC imzası reddediliyor", "Fake DNSSEC signature is rejected"},
	"t_bogus_ok":   {"reddedildi", "rejected"},
	"t_bogus_bad":  {"kabul edildi (kod %d)", "accepted (code %d)"},
	"t_valid":      {"Geçerli DNSSEC imzası onaylanıyor", "Valid DNSSEC signature is confirmed"},
	"t_valid_ok":   {"onaylandı", "confirmed"},
	"t_valid_bad":  {"sunucu doğrulama yaptığını bildirmedi", "the server did not report validation"},
	"t_rebind":     {"DNS rebinding engelleniyor (%s)", "DNS rebinding is blocked (%s)"},
	"t_rebind_bad": {"yerel adres içeren yanıt geçti", "an answer with a local address got through"},
	"t_noanswer":   {"yanıt alınamadı (%v)", "no answer (%v)"},

	// sunucu açıklamaları
	"s_plain":      {"Filtresiz, hiçbir siteyi engellemez", "Unfiltered, blocks nothing"},
	"s_plain_log":  {"Filtresiz, ama sorguları bir süre kaydeder", "Unfiltered, but keeps query logs for a while"},
	"s_malware":    {"Zararlı ve sahte siteleri engeller", "Blocks malicious and phishing sites"},
	"s_ads":        {"Reklamları ve izleyicileri engeller", "Blocks ads and trackers"},
	"s_adsmal":     {"Reklamları, izleyicileri ve zararlı siteleri engeller", "Blocks ads, trackers and malicious sites"},
	"s_malads":     {"Zararlı siteleri ve reklamların bir bölümünü engeller", "Blocks malicious sites and some of the ads"},
	"s_fam":        {"Yetişkin içeriği ve zararlı siteleri engeller", "Blocks adult content and malicious sites"},
	"s_fam_ads":    {"Yetişkin içeriği ve reklamları engeller", "Blocks adult content and ads"},
	"s_fam_adsmal": {"Yetişkin içeriği, reklamları ve zararlı siteleri engeller", "Blocks adult content, ads and malicious sites"},
	"s_phish_log":  {"Oltalama sitelerini engeller, ama sorguları kaydeder", "Blocks phishing sites, but keeps query logs"},
	"s_custom":     {"Kendi eklediğin sunucu", "Server you added"},
}
