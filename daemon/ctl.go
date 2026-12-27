package guard

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var errAlreadyRunning = msg("e_running")

type request struct {
	Cmd  string   `json:"cmd"`
	Args []string `json:"args"`
}
type response struct {
	Error string `json:"error,omitempty"`
	Data  any    `json:"data,omitempty"`
}

func (d *Daemon) serveControl(ctx context.Context) error {
	os.Remove(d.p.socket())
	ln, err := net.Listen("unix", d.p.socket())
	if err != nil {
		return err
	}
	os.Chmod(d.p.socket(), 0o600)
	go func() { <-ctx.Done(); ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(90 * time.Second))
				var q request
				if json.NewDecoder(bufio.NewReader(c)).Decode(&q) != nil {
					return
				}
				data, err := d.handle(q)
				r := response{Data: data}
				if err != nil {
					r.Error = err.Error()
				}
				json.NewEncoder(c).Encode(r)
			}()
		}
	}()
	return nil
}

func (d *Daemon) handle(q request) (any, error) {
	arg := func(i int) string {
		if i < len(q.Args) {
			return q.Args[i]
		}
		return ""
	}
	switch q.Cmd {
	case "status":
	case "pause":
		m, _ := strconv.Atoi(arg(0))
		if err := d.pause(m); err != nil {
			return nil, err
		}
	case "resume":
		d.resume()
	case "off":
		d.setOff(true)
	case "on":
		d.setOff(false)
	case "set":
		if err := d.set(arg(0), arg(1)); err != nil {
			return nil, err
		}
	case "reload":
		if err := d.reload(); err != nil {
			return nil, err
		}
	case "probe":
		d.signalProxy(10) // SIGUSR1
	case "test":
		return d.selfTest(), nil
	case "speedtest":
		return d.speedTest()
	default:
		return nil, msg("e_command", q.Cmd)
	}
	return d.status(), nil
}

func call(p Paths, cmd string, args ...string) (json.RawMessage, error) {
	c, err := net.DialTimeout("unix", p.socket(), 2*time.Second)
	if err != nil {
		return nil, msg("e_service")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(90 * time.Second))
	if err := json.NewEncoder(c).Encode(request{cmd, args}); err != nil {
		return nil, err
	}
	var r struct {
		Error string          `json:"error"`
		Data  json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return nil, err
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	return r.Data, nil
}

var allowLine = regexp.MustCompile(`^[=*]?[a-zA-Z0-9_*.-]+$`)

// checkAllow: bir istisna satırı bütün korumayı kapatacak kadar geniş olamaz.
func checkAllow(text string) error {
	for l := range strings.Lines(text) {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if !allowLine.MatchString(l) || len(l) > 253 {
			return msg("e_allow", l)
		}
		if name := strings.Trim(l, "=*."); !strings.Contains(name, ".") {
			return msg("e_allow_all", l)
		}
	}
	return nil
}

func modeText(s Status) M {
	switch s.Mode {
	case ModeOpen:
		return msg("c_open")
	case ModePaused:
		return msg("c_paused", s.PauseLeft/60, s.PauseLeft%60)
	case ModeOff:
		return msg("c_off")
	}
	if s.Config.KillSwitch == "dns" {
		return msg("c_lockdns")
	}
	return msg("c_lock")
}

func printStatus(raw json.RawMessage) {
	var s Status
	json.Unmarshal(raw, &s)
	fmt.Println(msg("c_status", modeText(s)))
	for _, x := range s.Servers {
		mark, info := "x", x.Status
		if x.Up {
			mark, info = "-", fmt.Sprintf("%.0f ms", x.RTT)
			if x.Name == s.Active {
				mark = "*"
			}
		}
		fmt.Printf(" %s %-20s %s (%s)\n", mark, x.Label, info, msg("c_count", x.Queries, x.Failures))
	}
	fmt.Println(msg("c_totals", s.Rebind, s.Repairs, s.Restarts))
	if !s.FirewallOK {
		fmt.Println(msg("c_fw"))
	}
}

// Main, "dnsguard" komutunun giriş noktası.
func Main() {
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	p := Paths{mod: filepath.Dir(filepath.Dir(exe)), data: "/data/adb/dnsguard"}
	if v := os.Getenv("DNSGUARD_DATA"); v != "" {
		p.data = v
	}
	if os.Getenv("PATH") == "" {
		os.Setenv("PATH", "/system/bin")
	}
	os.Setenv("PATH", "/system/bin:"+os.Getenv("PATH"))
	var args []string
	js := false
	for _, a := range os.Args[1:] {
		if a == "--json" {
			js = true
		} else {
			args = append(args, a)
		}
	}
	c, cerr := loadConfig(p)
	applyLanguage(c.Language)
	if len(args) == 0 {
		fmt.Println(msg("usage"))
		return
	}
	fail := func(err error) {
		if js {
			b, _ := json.Marshal(map[string]string{"error": err.Error()})
			fmt.Println(string(b))
		} else {
			fmt.Fprintln(os.Stderr, msg("e_generic", err))
		}
		os.Exit(1)
	}
	switch args[0] {
	case "run":
		if err := runDaemon(p); err != nil {
			fmt.Fprintln(os.Stderr, err)
			if m, ok := err.(M); ok && m.Code == errAlreadyRunning.Code {
				os.Exit(3)
			}
			os.Exit(1)
		}
	case "lock", "cleanup": // servis olmadan: açılışta erken kilit / modül kaldırılırken temizlik
		mode := ModeLocked
		if args[0] == "cleanup" {
			mode = ModeOff
		}
		if err := newFirewall().Apply(c, mode); err != nil {
			fail(err)
		}
	case "check": // kurulum sırasında: yapılandırmayı üret ve yolunu yazdır
		if cerr != nil { // bozuk ayar dosyası kurulumu durdurmasın; servis varsayılanla başlar
			fmt.Fprintln(os.Stderr, msg("ev_config", cerr))
		}
		updateDescription(p)
		f, err := writeProxyConfig(p, c)
		if err != nil {
			fail(err)
		}
		fmt.Println(f)
	case "probe-as": // iç kullanım: yetkisiz bir uygulama gibi bağlanmayı dener
		probeAs(args[1:])
	case "allow-get":
		b, _ := os.ReadFile(p.allow())
		b, _ = json.Marshal(string(b))
		fmt.Println(string(b))
	case "allow-set": // argüman: base64 metin
		if len(args) < 2 {
			fail(msg("e_content"))
		}
		b, err := base64.StdEncoding.DecodeString(args[1])
		if err != nil {
			fail(err)
		}
		if err := checkAllow(string(b)); err != nil {
			fail(err)
		}
		// Dosya yerinde yazılır: dnscrypt-proxy değişikliği kendisi fark edip yükler.
		if err := os.WriteFile(p.allow(), b, 0o600); err != nil {
			fail(err)
		}
		fmt.Println("{}")
	case "lang": // kurulum betiği için
		fmt.Println(langCode())
	case "servers":
		for _, x := range c.choices() {
			mark := " "
			if x.Active {
				mark = "*"
			}
			fmt.Printf("%s %-20s %s: %s\n", mark, x.Name, x.Label, x.Desc)
		}
	case "action": // KernelSU'daki Eylem düğmesi: duraklat ya da duraklatmayı bitir
		raw, err := call(p, "status")
		if err != nil {
			fail(err)
		}
		var s Status
		json.Unmarshal(raw, &s)
		cmd, text := "pause", "a_pause"
		if s.Mode == ModePaused {
			cmd, text = "resume", "a_resume"
		} else if s.Mode == ModeOff {
			cmd, text = "on", "a_resume"
		}
		fmt.Println(msg(text))
		if raw, err = call(p, cmd); err != nil {
			fail(err)
		}
		printStatus(raw)
	case "log":
		raw, err := call(p, "status")
		if err != nil {
			fail(err)
		}
		var s Status
		json.Unmarshal(raw, &s)
		for _, e := range s.Events {
			fmt.Println(e.Time, e.Text)
		}
	case "status", "pause", "resume", "off", "on", "set", "reload", "probe", "test", "speedtest":
		raw, err := call(p, args[0], args[1:]...)
		if err != nil {
			fail(err)
		}
		switch {
		case js:
			fmt.Println(string(raw))
		case args[0] == "speedtest":
			var rs []SpeedView
			json.Unmarshal(raw, &rs)
			slices.SortStableFunc(rs, func(a, b SpeedView) int {
				if (a.RTT == 0) != (b.RTT == 0) {
					return int(b.RTT - a.RTT)
				}
				return int(a.RTT - b.RTT)
			})
			for _, r := range rs {
				v := fmt.Sprintf("%.0f ms", r.RTT)
				if r.RTT == 0 {
					v = r.Status
				}
				fmt.Printf(" %-26s %s\n", r.Label, v)
			}
		case args[0] == "test":
			var rs []TestResult
			json.Unmarshal(raw, &rs)
			bad := 0
			for _, r := range rs {
				m := msg(map[string]string{"ok": "c_ok", "fail": "c_fail", "skip": "c_skip"}[r.Result])
				if r.Result == "fail" {
					bad++
				}
				fmt.Printf("%-8s %s: %s\n", m, r.Name, r.Detail)
			}
			if bad > 0 {
				os.Exit(2)
			}
		default:
			printStatus(raw)
		}
	default:
		fmt.Println(msg("usage"))
		os.Exit(1)
	}
}
