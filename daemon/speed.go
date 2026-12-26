package main

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

type SpeedView struct {
	Name   string  `json:"name"`
	Label  string  `json:"label"`
	RTT    float64 `json:"rtt_ms"` // 0: ölçülemedi
	Status string  `json:"status,omitempty"`
}

// speedTest, seçili olmayanlar dahil bütün sunucuları bir kez ölçer. Ölçümü ayrı bir dnscrypt-proxy süreci
// yapar: aynı bağlantı kodu, aynı DNSSEC denetimi, ama çalışan proxy'ye dokunmadan.
func (d *Daemon) speedTest() ([]SpeedView, error) {
	d.mu.Lock()
	mode, cfg := d.mode, d.cfg
	d.mu.Unlock()
	if mode != ModeOpen {
		return nil, msg("e_speed")
	}
	if !d.speedMu.TryLock() {
		return nil, msg("e_speed_busy")
	}
	defer d.speedMu.Unlock()
	conf, err := writeSpeedConfig(d.p, cfg.all())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, d.p.proxy(), "-config", conf, "-check")
	cmd.Dir = filepath.Dir(conf)
	cmd.Env = append(d.proxyEnv(), "DNSGUARD_SPEEDTEST=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Name  string  `json:"name"`
		RTT   float64 `json:"rtt_ms"`
		Error string  `json:"error"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, err
	}
	var res []SpeedView
	for _, r := range raw {
		v := SpeedView{Name: r.Name, Label: label(r.Name), RTT: r.RTT}
		if r.Error != "" {
			v.RTT, v.Status = 0, reasonOf(r.Error).String()
		}
		res = append(res, v)
	}
	return res, nil
}
