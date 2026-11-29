package main

import (
	"strings"
	"testing"
)

func TestManagedFirewallRules(t *testing.T) {
	c := configuration{
		Enabled: true, WAN: "eth0", Port: 51820, Relay: "203.0.113.10",
		Peers: []peer{{Address: "10.77.0.2", Sources: "192.168.50.10/32"}},
		VLESS: []vlessConfig{
			{Enabled: true, Port: 8443, RelayIPv4: "203.0.113.20"},
			{Enabled: false, Port: 8444, RelayIPv4: "203.0.113.21"},
			{Enabled: true, Port: 8445},
		},
	}
	rules := hostRules(c)
	for _, rule := range []string{
		"ip saddr 203.0.113.20 tcp dport 8443 accept",
		"iifname != \"lo\" tcp dport 8443 drop",
		"ip saddr 203.0.113.10 udp dport 51820 accept",
		"ip saddr 192.168.50.10/32 accept",
		"ip daddr 192.168.50.10/32 ct state established,related accept",
	} {
		if !strings.Contains(rules, rule) {
			t.Fatalf("missing rule %q", rule)
		}
	}
	if strings.Contains(rules, "8444") || strings.Contains(rules, "8445") {
		t.Fatal("inactive or unmanaged listeners were allowed")
	}
}
