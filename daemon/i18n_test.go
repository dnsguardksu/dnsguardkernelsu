package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

var verbs = regexp.MustCompile(`%[0-9.]*[a-z]`)

func TestTexts(t *testing.T) {
	for k, v := range texts {
		if v[0] == "" || v[1] == "" {
			t.Errorf("%s: eksik çeviri", k)
		}
		if a, b := verbs.FindAllString(v[0], -1), verbs.FindAllString(v[1], -1); !slices.Equal(a, b) {
			t.Errorf("%s: değerler uyuşmuyor %v / %v", k, a, b)
		}
	}
	used := regexp.MustCompile(`"((?:ev|r|n|e|c|a|t|s)_[a-z0-9_]+)"`)
	files, _ := filepath.Glob("*.go")
	seen := map[string]bool{}
	for _, f := range files {
		if f == "i18n.go" || f == "i18n_test.go" {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range used.FindAllStringSubmatch(string(b), -1) {
			seen[m[1]] = true
			if _, ok := texts[m[1]]; !ok && m[1] != "e_go" {
				t.Errorf("%s: tanımsız ileti %q", f, m[1])
			}
		}
	}
	b, _ := os.ReadFile("i18n.go")
	for _, m := range regexp.MustCompile(`msg\("([a-z0-9_]+)"`).FindAllStringSubmatch(string(b), -1) {
		seen[m[1]] = true
	}
	for k := range texts {
		if !seen[k] && k != "usage" && k != "description" {
			t.Errorf("kullanılmayan ileti: %s", k)
		}
	}
}

func TestMigration(t *testing.T) {
	d := t.TempDir()
	p := Paths{data: d, mod: d}
	os.WriteFile(p.config(), []byte(`{"kill_switch":"dns","block_app_doh":false,"notify":true,"portal_minutes":10,"servers":[
	 {"name":"quad9","host":"dns.quad9.net","path":"/dns-query","addresses":["9.9.9.9"]},
	 {"name":"evim","host":"dns.example.com","path":"/q","addresses":["203.0.113.5"]},
	 {"name":"google","host":"baska.example.com","path":"/dns-query","addresses":["203.0.113.6"]}]}`), 0o600)
	c, err := loadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Active, []string{"quad9", "evim", "google-2"}) || len(c.Custom) != 2 || c.KillSwitch != "dns" || c.BlockAppDoH || c.PortalMinutes != 10 || c.Language != "auto" {
		t.Fatalf("%+v", c)
	}
	again, err := loadConfig(p) // yeni biçimde kaydedildi mi?
	if err != nil || !slices.Equal(again.Active, c.Active) {
		t.Fatal(err, again.Active)
	}
	var raw map[string]any
	b, _ := os.ReadFile(p.config())
	json.Unmarshal(b, &raw)
	if raw["servers"] != nil {
		t.Fatal("eski alan kaldı")
	}
}

func TestValidate(t *testing.T) {
	for _, bad := range [][]string{{}, {"yok"}, {"cloudflare", "quad9", "adguard", "google", "controld", "dns4eu", "opendns"}} {
		c := defaultConfig()
		c.Active = bad
		if c.validate() == nil {
			t.Errorf("kabul edildi: %v", bad)
		}
	}
	c := defaultConfig()
	c.Active = []string{"google", "google", "dns4eu"}
	if err := c.validate(); err != nil || len(c.Servers) != 2 {
		t.Error(err, len(c.Servers))
	}
	// Her katalog adresi, uygulamalara kapatılan adreslerin içinde olmalı.
	all := defaultConfig()
	for _, e := range catalog {
		for _, a := range e.Addresses {
			list := dohV4
			if a[0] == '2' && regexp.MustCompile(`:`).MatchString(a) {
				list = dohV6
			}
			if !slices.Equal(compact(append(slices.Clone(list), a)), compact(list)) {
				t.Errorf("%s adresi DoH engel listesinde yok: %s", e.Name, a)
			}
		}
	}
	_ = all
}
