package main

import (
	"os"
	"os/exec"
	"strings"
	"sync"
)

var coreCache struct {
	sync.Mutex
	file os.FileInfo
	ok   bool
}

func coreReady() bool {
	info, err := os.Stat(hy2Core)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
		return false
	}
	coreCache.Lock()
	defer coreCache.Unlock()
	old := coreCache.file
	if old == nil || !os.SameFile(old, info) || old.Size() != info.Size() || !old.ModTime().Equal(info.ModTime()) {
		coreCache.file = info
		coreCache.ok = verifyHY2Core() == nil
	}
	return coreCache.ok
}

type runtimeStatus struct {
	Name, Protocol   string
	Ready            bool
	Enabled, Running int
}

func toolsPresent(names ...string) bool {
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			return false
		}
	}
	return true
}

func (p *panel) runtimes(data *model) {
	data.Health = readHealth(p.config)
	x := runtimeStatus{Name: "Xray", Protocol: "VLESS / TLS", Ready: toolsPresent("xray")}
	hy := runtimeStatus{Name: "HY2", Protocol: "QUIC / UDP", Ready: coreReady()}
	wg := runtimeStatus{Name: "BFT", Protocol: "UDP", Ready: data.Health.Forward && data.Health.Error == "" && toolsPresent("wg", "ip", "nft")}
	for _, e := range p.config.VLESS {
		if e.Enabled {
			x.Enabled++
		}
	}
	if x.Enabled > 0 {
		_, err := run("systemctl", "", "is-active", "--quiet", vlessUnit)
		data.VLESSUp = err == nil
		if data.VLESSUp {
			x.Running = x.Enabled
		}
	}
	data.HY2Up = make(map[string]bool)
	for _, e := range p.config.HY2 {
		if !e.Enabled {
			continue
		}
		hy.Enabled++
		if !p.hy2FirewallBlocked && hy2Listening(&e) {
			data.HY2Up[e.ID] = true
			hy.Running++
		}
	}
	if p.config.Enabled {
		wg.Enabled = 1
	}
	if data.Health.Up && data.Health.Guard {
		wg.Running = 1
	}
	data.Services = []runtimeStatus{x, hy, wg}
	data.NeedsSetup = !x.Ready || !hy.Ready || !data.Health.Forward
	if p.stateDir == defaultStateDir {
		state, err := run("systemctl", "", "show", "-p", "ActiveState", "--value", setupUnit)
		if err == nil {
			data.SetupState = strings.TrimSpace(state)
		}
	}
}
