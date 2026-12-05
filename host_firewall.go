package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
)

const hostInput = "bft_exit_input"
const hostForward = "bft_exit_forward"
const hostOwner = "BFT Exit integration"

func hostRules(c configuration) string {
	var b strings.Builder
	for _, entry := range c.VLESS {
		if !entry.Enabled || entry.RelayIPv4 == "" {
			continue
		}
		destination := ""
		if entry.ListenAddress() != "0.0.0.0" {
			destination = " ip daddr " + entry.ListenAddress()
		}
		fmt.Fprintf(&b, "add rule inet filter %s ip saddr %s%s tcp dport %d accept\n",
			hostInput, entry.RelayIPv4, destination, entry.Port)
		// Reject other external sources while leaving local TLS health checks to the host policy.
		fmt.Fprintf(&b, "add rule inet filter %s iifname != %q%s tcp dport %d drop\n",
			hostInput, "lo", destination, entry.Port)
	}
	for _, entry := range c.HY2 {
		if !entry.Enabled {
			continue
		}
		destination := ""
		if entry.Listen != "0.0.0.0" {
			destination = " ip daddr " + entry.Listen
		}
		for _, source := range entry.Sources {
			fmt.Fprintf(&b, "add rule inet filter %s ip saddr %s%s udp dport %d accept\n",
				hostInput, source, destination, entry.Port)
		}
		fmt.Fprintf(&b, "add rule inet filter %s meta nfproto ipv4%s udp dport %d drop\n",
			hostInput, destination, entry.Port)
	}
	if c.Enabled {
		destination := ""
		if c.Listen != "" && c.Listen != "0.0.0.0" {
			destination = " ip daddr " + c.Listen
		}
		for _, source := range c.relaySources() {
			fmt.Fprintf(&b, "add rule inet filter %s iifname %q ip saddr %s%s udp dport %d accept\n",
				hostInput, c.WAN, source, destination, c.Port)
		}
		for _, peer := range c.activePeers() {
			for _, source := range hostSources(peer) {
				fmt.Fprintf(&b, "add rule inet filter %s iifname %q oifname %q ip saddr %s accept\n",
					hostForward, interfaceName, c.WAN, source)
				fmt.Fprintf(&b, "add rule inet filter %s iifname %q oifname %q ip daddr %s ct state established,related accept\n",
					hostForward, c.WAN, interfaceName, source)
			}
		}
	}
	return b.String()
}

func syncHostFirewall(c configuration) error {
	if hy2Enabled(c) {
		for _, entry := range c.HY2 {
			if entry.Enabled {
				if err := entry.validateNetwork(c.Port); err != nil {
					return err
				}
			}
		}
		input, err := run("nft", "", "list", "chain", "inet", "filter", "input")
		if err != nil || !strings.Contains(input, "jump "+hostInput+"\n") ||
			!strings.Contains(input, "hook input ") {
			return fmt.Errorf("HY2 requires the BFT Exit jump in the host input chain")
		}
	}
	rules := hostRules(c)
	table, err := run("nft", "", "list", "table", "inet", "filter")
	if err != nil {
		if rules == "" {
			return nil
		}
		return fmt.Errorf("宿主防火墙未接入 BFT Exit，请按安装文档配置")
	}

	mark := fmt.Sprintf("bft-exit rules %x", sha256.Sum256([]byte(rules)))
	for _, chain := range []string{hostInput, hostForward} {
		if !strings.Contains(table, "jump "+chain+"\n") {
			if rules == "" && !strings.Contains(table, "jump bft_exit_") {
				return nil
			}
			return fmt.Errorf("宿主防火墙缺少 %s 跳转，请按安装文档配置", chain)
		}
		state, err := run("nft", "", "list", "chain", "inet", "filter", chain)
		if err != nil {
			return err
		}
		if !strings.Contains(state, "comment \""+hostOwner+"\"") {
			return fmt.Errorf("宿主防火墙链 %s 的归属无法确认", chain)
		}
	}
	if strings.Count(table, "comment \""+mark+"\"") == 2 {
		return nil
	}
	batch := fmt.Sprintf("flush chain inet filter %s\nflush chain inet filter %s\n", hostInput, hostForward) + rules +
		fmt.Sprintf("add rule inet filter %s counter comment %q\nadd rule inet filter %s counter comment %q\n",
			hostInput, mark, hostForward, mark)
	_, err = run("nft", batch, "-f", "-")
	return err
}

func (p *panel) reconcileFirewallLocked() {
	var issues []string
	if p.config.Enabled {
		hasLink, hasTable, err := checkOwnership()
		if err == nil && hasLink && !hasTable {
			_, err = run("nft", firewall(p.config, false), "-f", "-")
		}
		if err == nil && !hasLink {
			err = p.net.apply(p.config)
		}
		if err != nil {
			issues = append(issues, "WireGuard 防火墙恢复失败："+err.Error())
		}
	}
	if err := syncHostFirewall(p.config); err != nil {
		issues = append(issues, err.Error())
		if hy2Enabled(p.config) {
			p.hy2FirewallBlocked = true
			for _, entry := range p.config.HY2 {
				if entry.Enabled {
					if _, stopErr := run("systemctl", "", "stop", entry.unit()); stopErr != nil {
						issues = append(issues, "Could not stop HY2 after the firewall check failed")
					}
				}
			}
		}
	} else if p.hy2FirewallBlocked {
		p.hy2FirewallBlocked = false
		if hy2Enabled(p.config) {
			if err := startEnabledHY2(p.stateDir, p.config); err != nil {
				p.hy2Err = err.Error()
			} else {
				p.hy2Err = ""
			}
		}
	}
	p.firewallErr = strings.Join(issues, "。")
}

func (p *panel) watchFirewall(done <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			p.mu.Lock()
			p.reconcileFirewallLocked()
			p.mu.Unlock()
		}
	}
}
