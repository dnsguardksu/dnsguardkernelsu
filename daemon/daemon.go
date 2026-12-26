package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const version = "1.0.2"

func itoa(n int) string { return strconv.Itoa(n) }

type ServerState struct {
	Name     string  `json:"name"`
	Host     string  `json:"host"`
	Addr     string  `json:"addr"`
	Up       bool    `json:"up"`
	RTT      float64 `json:"rtt_ms"`
	Reason   string  `json:"reason,omitempty"`
	Queries  uint64  `json:"queries"`
	Failures uint64  `json:"failures"`
}

type ProxyState struct {
	Healthy bool          `json:"healthy"`
	Usable  bool          `json:"usable"` // şu anki ağda çalıştığı doğrulanmış sunucu var
	Ready   bool          `json:"ready"`
	Active  string        `json:"active"`
	Fastest string        `json:"fastest"`
	Rebind  uint64        `json:"rebind_blocked"`
	Servers []ServerState `json:"servers"`
}

type Event struct {
	Time  string `json:"time"`
	Level string `json:"level"` // info | warn | bad | good
	Text  string `json:"text"`
}

// record, saklanan olay. Metni ancak gösterilirken, o anki dilde üretilir.
type record struct {
	at    time.Time
	level string
	m     M
}

type ServerView struct {
	ServerState
	Label  string `json:"label"`
	Status string `json:"status"` // seçili dilde kısa açıklama
}

type Status struct {
	Version    string       `json:"version"`
	Lang       string       `json:"lang"`
	Choices    []Choice     `json:"choices"`
	MaxServers int          `json:"max_servers"`
	Mode       Mode         `json:"mode"`
	Since      int64        `json:"since"`
	PauseLeft  int          `json:"pause_left"`
	Config     Config       `json:"config"`
	Active     string       `json:"active"`
	Rebind     uint64       `json:"rebind_blocked"`
	Servers    []ServerView `json:"servers"`
	ProxyPID   int          `json:"proxy_pid"`
	Restarts   int          `json:"restarts"`
	Network    string       `json:"network"`
	FirewallOK bool         `json:"firewall_ok"`
	Repairs    int          `json:"repairs"`
	IPv6       bool         `json:"ipv6_redirect"`
	ClockHint  bool         `json:"clock_hint"`
	Events     []Event      `json:"events"`
}

type Daemon struct {
	p        Paths
	fw       *Firewall
	mu       sync.Mutex
	applyMu  sync.Mutex
	cfg      Config
	mode     Mode
	since    time.Time
	state    ProxyState
	off      bool
	pauseEnd time.Time
	pauseBad bool // duraklatma sırasında DoH erişilemez görüldü (giriş sayfası var)
	pid      int
	restarts int
	rebind   uint64
	net      string
	fwOK     bool
	fwErr    string
	repairs  int
	v6       bool
	events   []record
	kick     chan struct{}
	lockNote bool
	quiet    time.Time     // bilerek yeniden başlatma sürüyor: kısa kilidi olay olarak yazma
	bad      time.Duration // ağ varken ama hiçbir sunucuya ulaşılamazken açık geçen toplam süre
	badOn    bool
	badLast  time.Time
	noNetAt  time.Time
	lostAt   time.Time // sunuculara ulaşılamayan dönemin başı
	lostSaid bool
	downAt   map[string]time.Time // yanıt vermeyen sunucular; olayı birkaç saniye sonra yazılır
	downSaid map[string]bool
	inUse    string    // olaylara yazılmış son etkin sunucu
	inUseAt  time.Time // etkin sunucunun son değiştiği an
	expected bool      // proxy'yi bilerek yeniden başlatıyoruz
	logf     *os.File
	router   string // LocalNames açıkken: bağlı olunan Wi-Fi'nin modemi
	localOn  bool
	speedMu  sync.Mutex
}

const maxEvents = 60 // önemliler ve önemsizler için ayrı ayrı

func important(level string) bool { return level == "warn" || level == "bad" }

func (d *Daemon) event(level, code string, a ...any) {
	e := record{time.Now(), level, msg(code, a...)}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.cfg.KeepEvents {
		return
	}
	d.events = append(d.events, e)
	n := 0
	for _, x := range d.events {
		if important(x.level) == important(level) {
			n++
		}
	}
	if n > maxEvents { // sıradan olaylar, uyarıları listeden düşürmesin
		i := slices.IndexFunc(d.events, func(x record) bool { return important(x.level) == important(level) })
		d.events = slices.Delete(d.events, i, i+1)
	}
	if d.logf == nil {
		return
	}
	if st, err := d.logf.Stat(); err == nil && st.Size() > 512<<10 {
		d.logf.Close()
		os.Rename(d.p.log(), d.p.log()+".1")
		d.openLogLocked()
	}
	fmt.Fprintf(d.logf, "%s [%s] %s\n", e.at.Format("2006-01-02 15:04:05"), e.level, e.m)
}

func (d *Daemon) openLogLocked() {
	d.logf = nil
	if f, err := os.OpenFile(d.p.log(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		d.logf = f
	}
}

// applyKeepEvents, olay kaydı ayarını uygular. Kapatılınca eski kayıtlar ve günlük dosyaları da silinir.
func (d *Daemon) applyKeepEvents() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg.KeepEvents {
		if d.logf == nil {
			d.openLogLocked()
		}
		return
	}
	d.events = nil
	if d.logf != nil {
		d.logf.Close()
		d.logf = nil
	}
	files, _ := filepath.Glob(filepath.Join(d.p.data, "log", "*"))
	for _, f := range files {
		if filepath.Base(f) != "service.err" { // yalnızca çökme metni; watchdog.sh açık tutuyor
			os.Remove(f)
		}
	}
}

// Şebeke türü değişirken (5G, 4G, 3G, 2G) bağlantı birkaç saniye susar. DNS yönlendirmesi ve DoH engelleri
// bu sırada yerinde durduğu için sorgu sızmaz; hemen kilitlemek yalnızca uygulamaların bağlantılarını koparır
// ve Android'in ağı "internetsiz" saymasına yol açar. Kesinti sürerse kill-switch devreye girer.
const (
	graceMax = 15 * time.Second // toplam süre; ağ değişse de baştan başlamaz, yalnızca bir sunucu yanıt verince sıfırlanır
	sayAfter = 4 * time.Second  // bundan kısa aksaklıklar olaylara yazılmaz
)

func (d *Daemon) poke() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

// countBad, ağ varken hiçbir sunucuya ulaşılamayan süreyi toplar (kilit altında çağrılır). Ağ olaylarında
// sıfırlanmaz: adres sık sık değişse bile kill-switch sonunda devreye girer.
func (d *Daemon) countBad(now time.Time) {
	if d.badOn {
		d.bad += now.Sub(d.badLast)
	}
	if d.net != "" {
		d.noNetAt = time.Time{}
	} else if d.noNetAt.IsZero() {
		d.noNetAt = now
	}
	if d.state.Usable || !d.noNetAt.IsZero() && now.Sub(d.noNetAt) > graceMax {
		d.bad = 0
	}
	d.badLast, d.badOn = now, d.net != "" && d.pid != 0 && !d.state.Usable
}

// desired, o anda olması gereken kipi hesaplar. Kuşkulu her durumda sonuç "locked"dır.
func (d *Daemon) desired(now time.Time) Mode {
	d.countBad(now)
	switch {
	case d.off:
		return ModeOff
	case now.Before(d.pauseEnd):
		return ModePaused
	case d.pid != 0 && d.state.Usable:
		return ModeOpen
	case d.mode == ModeOpen && d.net != "" && now.Before(d.quiet):
		// Ayar değişti, proxy yeniden başlıyor: DNS yönlendirmesi yerinde olduğu için sızıntı olmaz,
		// açık bağlantıları birkaç saniyeliğine koparmaya da gerek yok.
		return ModeOpen
	case d.mode == ModeOpen && d.pid != 0 && (d.net == "" || d.bad < graceMax):
		// Ağ hiç yoksa korunacak bir şey de yok; varsa kısa bir süre bağlantının oturması beklenir.
		return ModeOpen
	default:
		return ModeLocked
	}
}

// reconcile, güvenlik duvarını istenen kipe getirir.
func (d *Daemon) reconcile(force bool) {
	// Hesaplama ve uygulama tek sırada: yoksa eski bir "aç" kararı yeni bir "kilitle"nin üstüne yazabilirdi.
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	d.mu.Lock()
	want, cfg, was := d.desired(time.Now()), d.cfg, d.mode
	if cfg.LocalNames && want == ModeOpen {
		cfg.Router = d.router
	}
	d.mu.Unlock()
	if want == was && !force {
		return
	}
	err := d.fw.Apply(cfg, want)
	d.mu.Lock()
	d.fwOK, d.fwErr = err == nil, ""
	if err != nil {
		d.fwErr = err.Error()
	}
	if want != was {
		d.mode, d.since = want, time.Now()
	}
	active, net := d.state.Active, d.net
	if want == ModeOpen && active != "" {
		d.inUse = active
	}
	quiet := time.Now().Before(d.quiet)
	d.mu.Unlock()
	if err != nil {
		d.event("bad", "ev_fw_error", err)
	}
	if want == was {
		return
	}
	switch want {
	case ModeOpen:
		d.event("good", "ev_open", label(active))
		d.clearLockNote()
		go revalidate()
	case ModeLocked:
		switch {
		case quiet || was == "": // bilerek yeniden başlatma ya da servis açılışı
		case net == "":
			d.event("warn", "ev_lock_nonet")
		case cfg.KillSwitch == "dns":
			d.event("bad", "ev_lock_dns")
		default:
			d.event("bad", "ev_lock_net")
		}
	case ModePaused:
		d.event("warn", "ev_paused")
		d.clearLockNote()
	case ModeOff:
		d.event("bad", "ev_off")
		d.clearLockNote()
	}
}

func (d *Daemon) onState(st ProxyState) {
	d.mu.Lock()
	old := d.state
	d.state = st
	if st.Healthy && !d.expected {
		d.quiet = time.Time{}
	}
	paused := time.Now().Before(d.pauseEnd)
	resumed := false
	if paused {
		if st.Ready && !st.Healthy {
			d.pauseBad = true
		} else if st.Healthy && d.pauseBad {
			d.pauseEnd, resumed = time.Time{}, true
		}
	}
	d.mu.Unlock()
	if resumed {
		d.event("good", "ev_portal_done")
	}
	d.follow(old, st)
	d.reconcile(false)
}

// follow, durum değişimlerini olaylara çevirir. Bütün sunucular birden susarsa sorun sunucularda değil
// bağlantıdadır: üç ayrı uyarı yerine tek satır yazılır, kısa aksaklıklar hiç yazılmaz.
func (d *Daemon) follow(old, st ProxyState) {
	now := time.Now()
	type ev struct {
		level, code string
		a           []any
	}
	var out []ev
	d.mu.Lock()
	if old.Usable && !st.Usable && !d.expected {
		d.lostAt, d.lostSaid = now, false
	}
	back := st.Usable && !d.lostAt.IsZero()
	long := back && d.mode == ModeOpen && now.Sub(d.lostAt) > 8*time.Second // kilitliyse reconcile() açınca yapar
	if back {
		if d.lostSaid && d.mode == ModeOpen {
			out = append(out, ev{"good", "ev_back", nil})
		}
		d.lostAt, d.lostSaid = time.Time{}, false
	}
	if old.Active != st.Active {
		d.inUseAt = now
	}
	if !slices.ContainsFunc(st.Servers, func(s ServerState) bool { return s.Up }) {
		clear(d.downAt) // kesinti genel: tek tek sunuculara yazma
	}
	for _, s := range st.Servers {
		switch {
		case s.Up:
			if d.downSaid[s.Name] {
				out = append(out, ev{"good", "ev_up", []any{label(s.Name), s.RTT}})
			}
			delete(d.downAt, s.Name)
			delete(d.downSaid, s.Name)
		case s.Reason != "" && d.downAt[s.Name].IsZero() && st.Usable:
			d.downAt[s.Name] = now
		}
	}
	d.mu.Unlock()
	for _, e := range out {
		d.event(e.level, e.code, e.a...)
	}
	if long {
		go revalidate()
	}
}

// sayDown, birkaç saniyedir süren arızaları ve sunucu değişimini olaylara yazar.
func (d *Daemon) sayDown() {
	now := time.Now()
	var names []string
	var why []M
	from, to, lost := "", "", false
	d.mu.Lock()
	if anyUp := slices.ContainsFunc(d.state.Servers, func(s ServerState) bool { return s.Up }); anyUp {
		for _, s := range d.state.Servers {
			if at := d.downAt[s.Name]; !at.IsZero() && !d.downSaid[s.Name] && now.Sub(at) > sayAfter {
				d.downSaid[s.Name] = true
				names, why = append(names, label(s.Name)), append(why, reasonOf(s.Reason))
			}
			if s.Up && s.Name == d.state.Active && s.Name != d.inUse && now.Sub(d.inUseAt) > sayAfter {
				from, to = d.inUse, s.Name
				d.inUse = s.Name
			}
		}
	} else if !d.lostAt.IsZero() && !d.lostSaid && d.net != "" && d.mode == ModeOpen && now.Sub(d.lostAt) > sayAfter {
		d.lostSaid, lost = true, true
	}
	d.mu.Unlock()
	for i := range names {
		d.event("warn", "ev_down", names[i], why[i])
	}
	if from != "" {
		d.event("info", "ev_switch", label(from), label(to))
	}
	if lost {
		d.event("warn", "ev_lost")
	}
}

var lastRevalidate atomic.Int64

// revalidate, Android'e ağı yeniden denetletir. Yoksa bir kez "internet yok" dediği ağı, bağlantı düzelse
// bile dakikalarca öyle sayar ve uygulamalar çevrimdışı kalır.
func revalidate() {
	if _, err := os.Stat("/system/bin/cmd"); err != nil {
		return
	}
	now := time.Now().Unix()
	if last := lastRevalidate.Load(); now-last < 5 || !lastRevalidate.CompareAndSwap(last, now) {
		return
	}
	time.Sleep(300 * time.Millisecond) // güvenlik duvarı kuralları yerleşsin
	run("", "/system/bin/cmd", "connectivity", "reevaluate")
}

func caDirs() string {
	var dirs []string
	for _, p := range []string{"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"} {
		if e, err := os.ReadDir(p); err == nil && len(e) > 0 {
			dirs = append(dirs, p)
			break // kullanıcının eklediği sertifikalar bilerek dışarıda: araya girme (MITM) riski
		}
	}
	return strings.Join(dirs, ":")
}

// superviseProxy, dnscrypt-proxy'yi çalışır tutar. Ölürse kilit, yeniden başlatmadan ÖNCE devreye girer.
func (d *Daemon) superviseProxy(ctx context.Context) {
	runtime.LockOSThread() // Pdeathsig, süreci başlatan iş parçacığına bağlıdır
	delay := 300 * time.Millisecond
	for ctx.Err() == nil {
		d.mu.Lock()
		off, cfg := d.off, d.cfg
		d.mu.Unlock()
		if off {
			select {
			case <-ctx.Done():
				return
			case <-time.After(300 * time.Millisecond):
			}
			continue
		}
		started := time.Now()
		err := d.runProxy(cfg)
		d.mu.Lock()
		d.rebind += d.state.Rebind // proxy yeniden başlayınca sayaç sıfırlanmasın
		d.pid, d.state = 0, ProxyState{Servers: d.state.Servers}
		for i := range d.state.Servers {
			d.state.Servers[i].Up, d.state.Servers[i].Reason = false, ""
		}
		clear(d.downAt)
		clear(d.downSaid)
		d.lostAt = time.Time{}
		off = d.off
		expected := d.expected || off
		d.expected = false
		if !expected {
			d.restarts++
		}
		d.mu.Unlock()
		d.reconcile(false)
		if ctx.Err() != nil {
			return
		}
		if off {
			continue
		}
		if expected || time.Since(started) > time.Minute {
			delay = 300 * time.Millisecond
		}
		if !expected {
			d.event("bad", "ev_proxy_died", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if !expected {
			delay = min(delay*2, 15*time.Second)
		}
	}
}

func (d *Daemon) proxyEnv() []string {
	return []string{"PATH=/system/bin", "HOME=" + d.p.data, "SSL_CERT_DIR=" + caDirs(), "SSL_CERT_FILE=/dev/null", "GOMEMLIMIT=96MiB", "GOGC=60"}
}

func (d *Daemon) runProxy(cfg Config) error {
	conf, err := writeProxyConfig(d.p, cfg)
	if err != nil {
		return err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd := exec.Command(d.p.proxy(), "-config", conf)
	cmd.Dir = filepath.Dir(conf)
	cmd.Env = append(d.proxyEnv(), "DNSGUARD_STATE_FD=3")
	cmd.ExtraFiles = []*os.File{w}
	d.applyKeepEvents()
	if cfg.KeepEvents {
		if f, err := os.OpenFile(filepath.Join(d.p.data, "log", "dnscrypt-proxy.err"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
			cmd.Stderr = f
			defer f.Close()
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		w.Close()
		return err
	}
	w.Close()
	os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", cmd.Process.Pid), []byte("-900"), 0)
	d.mu.Lock()
	d.pid = cmd.Process.Pid
	d.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(r)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var st ProxyState
			if json.Unmarshal(sc.Bytes(), &st) == nil {
				d.onState(st)
			}
		}
	}()
	err = cmd.Wait()
	<-done // eski sürecin son durumu, yenisininkinin üstüne yazılmasın
	return err
}

func (d *Daemon) signalProxy(s syscall.Signal) {
	d.mu.Lock()
	pid := d.pid
	d.mu.Unlock()
	if pid > 0 {
		syscall.Kill(pid, s)
	}
}

// networkID, varsayılan ağın imzası: hiçbir paket göndermeden kaynak adresini öğrenir.
func networkID() string {
	var out []string
	for _, x := range [][2]string{{"udp4", "1.1.1.1:443"}, {"udp6", "[2606:4700:4700::1111]:443"}} {
		c, err := net.Dial(x[0], x[1])
		if err != nil {
			continue
		}
		ip := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		if ip.To4() == nil {
			ip = ip.Mask(net.CIDRMask(64, 128)) // gizlilik adresleri değiştikçe tetiklenmesin
		}
		out = append(out, ip.String())
	}
	return strings.Join(out, " ")
}

func addedOnly(was, now string) bool {
	have := strings.Fields(now)
	for _, a := range strings.Fields(was) {
		if !slices.Contains(have, a) {
			return false
		}
	}
	return true
}

// watchNetwork, çekirdekten adres/yönlendirme olaylarını dinler.
func (d *Daemon) watchNetwork(ctx context.Context) {
	groups := uint32(0)
	for _, g := range []int{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV6_IFADDR, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE} {
		groups |= 1 << (g - 1)
	}
	changed := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 1<<16)
		for ctx.Err() == nil {
			fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
			if err == nil {
				err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups})
			}
			for err == nil {
				select { // ilk turda: dinlemeye başlamadan önce olmuş bir değişimi kaçırma
				case changed <- struct{}{}:
				default:
				}
				_, _, err = unix.Recvfrom(fd, buf, 0)
				if errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EINTR) {
					err = nil
				}
			}
			unix.Close(fd)
			time.Sleep(5 * time.Second)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
		time.Sleep(250 * time.Millisecond) // olay yağmurunu birleştir
		select {
		case <-changed:
		default:
		}
		id := networkID()
		d.mu.Lock()
		was := d.net
		d.net = id
		usable := d.state.Usable
		d.mu.Unlock()
		switch {
		case id == "" && was == "":
			continue
		case id == was:
			if !usable { // adres aynı ama şebekede bir şey oldu: beklemeden yeniden dene
				d.signalProxy(syscall.SIGUSR2)
			}
			continue
		case id == "":
			// Ağ gitti. Bağlantıları sıfırlamak yeni ağ gelince yapılır.
		case was != "" && addedOnly(was, id):
			d.signalProxy(syscall.SIGUSR2) // IPv4'ün yanına IPv6 geldi (ya da tersi): kurulu bağlantılar geçerli
		default:
			d.event("info", "ev_network")
			d.signalProxy(syscall.SIGUSR1)
		}
		d.updateRouter()
		d.poke()
	}
}

// updateRouter, ağ ya da ayar değişince .lan sorularının gideceği modemi belirler.
func (d *Daemon) updateRouter() {
	d.mu.Lock()
	on := d.cfg.LocalNames
	d.mu.Unlock()
	router := ""
	if on {
		router = homeRouter()
	}
	d.mu.Lock()
	changed := router != d.router
	d.router = router
	d.mu.Unlock()
	if changed {
		d.reconcile(true)
	}
	if err := d.startLocalNames(); err != nil {
		d.event("warn", "ev_local", err)
	}
}

func notify(title, text string) {
	if _, err := os.Stat("/system/bin/cmd"); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/system/bin/cmd", "notification", "post", "-S", "bigtext", "-t", title, "dnsguard", text)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 2000, Gid: 2000}} // shell
	cmd.Run()
}

func (d *Daemon) clearLockNote() {
	d.mu.Lock()
	had := d.lockNote
	d.lockNote = false
	mode := d.mode
	d.mu.Unlock()
	if had && mode == ModeOpen {
		go notify("DNSGuard", msg("n_back").String())
	}
}

// Android "Özel DNS" açık kalırsa sorgular bizim yerimize 853'e gider ve engellenir; kapalı tutulur.
func (d *Daemon) enforcePrivateDNS() {
	if _, err := os.Stat("/system/bin/settings"); err != nil {
		return
	}
	cur, err := run("", "/system/bin/settings", "get", "global", "private_dns_mode")
	cur = strings.TrimSpace(cur)
	if err != nil || cur == "off" {
		return
	}
	bak := filepath.Join(d.p.data, "private_dns.bak")
	if _, err := os.Stat(bak); err != nil {
		os.WriteFile(bak, []byte(cur+"\n"), 0o600)
	}
	if _, err := run("", "/system/bin/settings", "put", "global", "private_dns_mode", "off"); err == nil {
		d.event("info", "ev_private_dns", cur)
	}
}

func (d *Daemon) tick(n int) {
	d.mu.Lock()
	mode, pid, off := d.mode, d.pid, d.off
	lockedFor := time.Since(d.since)
	note := mode == ModeLocked && d.net != "" && !d.lockNote && d.cfg.Notify && lockedFor > 12*time.Second
	if note {
		d.lockNote = true
	}
	hint := d.clockHintLocked()
	d.mu.Unlock()
	if note {
		text := msg("n_lock")
		if hint {
			text = msg("n_clock")
		}
		go notify(msg("n_lock_title").String(), text.String())
	}
	if off {
		return
	}
	d.sayDown()
	full := n%30 == 0 // dakikada bir tam denetim; arada yalnızca tablo boyutu değiştiyse
	if (full || d.fw.Suspicious()) && !d.fw.Intact(mode) {
		d.mu.Lock()
		d.repairs++
		d.mu.Unlock()
		d.event("warn", "ev_fw_repair")
		d.reconcile(true)
	}
	if !full {
		return
	}
	if pid != 0 && !d.proxyAnswers() {
		d.mu.Lock()
		same := d.pid == pid && !d.off && !d.expected // bu arada bilerek kapatılmış olabilir
		d.mu.Unlock()
		if same {
			d.event("bad", "ev_proxy_hang")
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	if n%150 == 0 && mode != ModePaused {
		go d.enforcePrivateDNS()
	}
}

func (d *Daemon) proxyAnswers() bool {
	for range 3 {
		if r, err := query("udp4", proxyListen, checkName, 1, 2*time.Second); err == nil && r.hasA(checkAddress) {
			return true
		}
	}
	return false
}

func (d *Daemon) clockHintLocked() bool {
	bad := 0
	for _, s := range d.state.Servers {
		if strings.Contains(s.Reason, "certificate has expired or is not yet valid") {
			bad++
		}
	}
	return bad > 0 && bad == len(d.state.Servers)
}

func (d *Daemon) status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := Status{Version: version, Lang: langCode(), Choices: d.cfg.choices(), MaxServers: maxServers,
		Mode: d.mode, Since: d.since.Unix(), Config: d.cfg, Active: d.state.Active, Rebind: d.rebind + d.state.Rebind,
		ProxyPID: d.pid, Restarts: d.restarts, Network: d.net, FirewallOK: d.fwOK, Repairs: d.repairs, IPv6: d.v6,
		ClockHint: d.clockHintLocked(), Events: []Event{}, Servers: []ServerView{}}
	for _, e := range d.events {
		st.Events = append(st.Events, Event{e.at.Format("2006-01-02 15:04:05"), e.level, e.m.String()})
	}
	for _, s := range d.state.Servers {
		st.Servers = append(st.Servers, ServerView{s, label(s.Name), reasonOf(s.Reason).String()})
	}
	if left := time.Until(d.pauseEnd); left > 0 {
		st.PauseLeft = int(left.Seconds()) + 1
	}
	return st
}

func (d *Daemon) pause(minutes int) error {
	d.mu.Lock()
	if minutes == 0 {
		minutes = d.cfg.PortalMinutes
	}
	if minutes < 1 || minutes > 60 {
		d.mu.Unlock()
		return msg("e_pm")
	}
	if d.off {
		d.mu.Unlock()
		return msg("e_is_off")
	}
	d.pauseEnd = time.Now().Add(time.Duration(minutes) * time.Minute)
	d.pauseBad = d.state.Ready && !d.state.Healthy
	d.mu.Unlock()
	d.reconcile(false)
	return nil
}

func (d *Daemon) resume() {
	d.mu.Lock()
	was := time.Now().Before(d.pauseEnd)
	d.pauseEnd = time.Time{}
	d.mu.Unlock()
	if was {
		d.event("info", "ev_resumed")
	}
	d.reconcile(false)
}

func (d *Daemon) setOff(off bool) {
	d.mu.Lock()
	d.off, d.pauseEnd = off, time.Time{}
	d.mu.Unlock()
	if off {
		d.signalProxy(syscall.SIGTERM)
	}
	d.reconcile(false)
}

func (d *Daemon) set(key, val string) error {
	d.mu.Lock()
	c := d.cfg
	d.mu.Unlock()
	onoff := func(p *bool) error {
		if val != "true" && val != "false" {
			return msg("e_bool")
		}
		*p = val == "true"
		return nil
	}
	pick := func(b bool, yes, no string) M {
		if b {
			return msg(yes)
		}
		return msg(no)
	}
	var note M
	var err error
	switch key {
	case "kill_switch":
		c.KillSwitch = val
		note = pick(val == "internet", "ev_set_ks_internet", "ev_set_ks_dns")
	case "block_app_doh":
		err = onoff(&c.BlockAppDoH)
		note = pick(c.BlockAppDoH, "ev_set_doh_on", "ev_set_doh_off")
	case "notify":
		err = onoff(&c.Notify)
		note = pick(c.Notify, "ev_set_ntf_on", "ev_set_ntf_off")
	case "keep_events":
		err = onoff(&c.KeepEvents)
		note = msg("ev_set_log_on")
	case "serve_expired":
		err = onoff(&c.ServeExpired)
		note = pick(c.ServeExpired, "ev_set_exp_on", "ev_set_exp_off")
	case "ask_backup":
		err = onoff(&c.AskBackup)
		note = pick(c.AskBackup, "ev_set_bak_on", "ev_set_bak_off")
	case "local_names":
		err = onoff(&c.LocalNames)
		note = pick(c.LocalNames, "ev_set_loc_on", "ev_set_loc_off")
	case "portal_minutes":
		c.PortalMinutes, _ = strconv.Atoi(val)
		note = msg("ev_set_pm", c.PortalMinutes)
	case "language":
		c.Language = val
		note = msg("ev_set_lang")
	case "servers":
		c.Active = strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' })
	default:
		return msg("e_setting", key)
	}
	if err == nil {
		err = c.validate()
	}
	if err != nil {
		return err
	}
	if key == "servers" {
		var names []string
		c.Active = nil
		for _, s := range c.Servers { // yinelenenler ayıklanmış hali
			c.Active = append(c.Active, s.Name)
			names = append(names, label(s.Name))
		}
		note = msg("ev_set_servers", strings.Join(names, ", "))
	}
	if err := saveConfig(d.p, c); err != nil {
		return err
	}
	d.mu.Lock()
	d.cfg = c
	d.mu.Unlock()
	if key == "language" {
		applyLanguage(c.Language)
		updateDescription(d.p)
	}
	if key == "keep_events" {
		d.applyKeepEvents()
	}
	d.event("info", note.Code, note.Args...)
	switch key {
	case "language", "notify", "portal_minutes":
		return nil
	case "servers", "keep_events", "serve_expired", "ask_backup", "local_names": // proxy yalnızca açılışta okur
		if key == "servers" {
			d.reconcile(true)
		}
		if key == "local_names" {
			d.updateRouter()
		}
		d.restartProxy()
		return nil
	}
	d.reconcile(true)
	if key == "block_app_doh" { // dnscrypt-proxy liste dosyalarını çalışırken kendisi yeniden okur
		_, err := writeProxyConfig(d.p, c)
		return err
	}
	return nil
}

func (d *Daemon) reload() error {
	c, err := loadConfig(d.p)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.cfg = c
	d.mu.Unlock()
	applyLanguage(c.Language)
	updateDescription(d.p)
	d.applyKeepEvents()
	d.event("info", "ev_reload")
	d.updateRouter()
	d.reconcile(true)
	d.restartProxy()
	return nil
}

func (d *Daemon) restartProxy() {
	d.mu.Lock()
	d.expected = true
	d.quiet = time.Now().Add(8 * time.Second)
	d.mu.Unlock()
	d.signalProxy(syscall.SIGTERM)
}

func setTimezone() { // Go, Android'in saat dilimini kendisi okumaz
	if v, err := run("", "/system/bin/getprop", "persist.sys.timezone"); err == nil {
		if loc, err := time.LoadLocation(strings.TrimSpace(v)); err == nil {
			time.Local = loc
		}
	}
}

func runDaemon(p Paths) error {
	setTimezone()
	for _, dir := range []string{p.data, filepath.Join(p.data, "run"), filepath.Join(p.data, "log")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	lock, err := os.OpenFile(filepath.Join(p.data, "run", "lock"), os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errAlreadyRunning
	}
	os.WriteFile("/proc/self/oom_score_adj", []byte("-1000"), 0)
	d := &Daemon{p: p, fw: newFirewall(), kick: make(chan struct{}, 1), since: time.Now(), net: networkID(), downAt: map[string]time.Time{}, downSaid: map[string]bool{}}
	cfg, cerr := loadConfig(p)
	d.cfg = cfg
	d.applyKeepEvents()
	applyLanguage(cfg.Language)
	updateDescription(p)
	d.event("info", "ev_started", version)
	if cerr != nil {
		d.event("bad", "ev_config", cerr)
	}
	d.reconcile(false) // ilk iş: kilitli başla
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := serveTProxy6(ctx); err != nil {
		d.event("warn", "ev_v6", err)
	} else {
		d.fw.mu.Lock()
		d.fw.tproxy = true
		d.fw.mu.Unlock()
		d.v6 = true
		d.reconcile(true)
	}
	if err := d.serveControl(ctx); err != nil {
		d.event("bad", "ev_socket", err)
	}
	go d.superviseProxy(ctx)
	go d.watchNetwork(ctx)
	d.updateRouter()
	go func() { // Android ayar servisi açılışta geç gelir
		for range 40 {
			if v, err := run("", "/system/bin/getprop", "sys.boot_completed"); err == nil && strings.TrimSpace(v) == "1" {
				d.mu.Lock()
				lang := d.cfg.Language
				d.mu.Unlock()
				applyLanguage(lang)
				updateDescription(p)
				d.enforcePrivateDNS()
				return
			}
			time.Sleep(5 * time.Second)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-sig:
			cancel()
			d.signalProxy(syscall.SIGTERM)
			d.mu.Lock()
			cfg, off := d.cfg, d.off
			d.mu.Unlock()
			if !off {
				d.fw.Apply(cfg, ModeLocked) // servis durursa ağ kilitli kalır
			}
			return nil
		case <-d.kick:
			d.reconcile(false)
		case <-t.C:
			d.reconcile(false)
			d.tick(n)
		}
	}
}
