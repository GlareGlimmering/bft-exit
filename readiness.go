package main

import (
	"net"
	"os"
	"os/exec"
	"strconv"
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
	data.XrayReady, data.HY2Ready = x.Ready, hy.Ready
	for _, e := range p.config.VLESS {
		if e.Enabled {
			x.Enabled++
		}
	}
	data.VLESSUp = make(map[string]bool)
	if x.Enabled > 0 {
		pid, err := run("systemctl", "", "show", "-p", "MainPID", "--value", vlessUnit)
		pid = strings.TrimSpace(pid)
		if err == nil && pid != "" && pid != "0" {
			sockets, _ := run("ss", "", "-H", "-ltnpe")
			for _, v := range p.config.VLESS {
				if !v.Enabled {
					continue
				}
				port := strconv.Itoa(v.Port)
				for _, line := range strings.Split(sockets, "\n") {
					fields := strings.Fields(line)
					if len(fields) < 5 || !xraySocket(line, pid) {
						continue
					}
					if fields[3] == net.JoinHostPort(v.ListenAddress(), port) || (v.ListenAddress() == "0.0.0.0" && fields[3] == "*:"+port) {
						data.VLESSUp[v.ID] = true
						x.Running++
						break
					}
				}
			}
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
	data.ForwardSetup = !data.Health.Forward || !forwardingConfigured(forwardingFile)
	data.NeedsSetup = !x.Ready || !hy.Ready || data.ForwardSetup
	if p.stateDir == defaultStateDir {
		state, err := run("systemctl", "", "show", "-p", "ActiveState", "--value", setupUnit)
		if err == nil {
			data.SetupState = strings.TrimSpace(state)
		}
	}
}

// DynamicUser hides process metadata from the sandboxed panel. On cgroup v2
// ss -e still identifies the systemd unit that owns the listening socket.
func xraySocket(line, pid string) bool {
	if strings.Contains(line, "pid="+pid+",") {
		return true
	}
	if strings.Contains(line, "pid=") {
		return false
	}
	for _, field := range strings.Fields(line) {
		if field == "cgroup:/system.slice/"+vlessUnit {
			return true
		}
	}
	return false
}
