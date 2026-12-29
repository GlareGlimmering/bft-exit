package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const tableName = "bft_exit"
const interfaceAlias = "managed by bft-exit"

type network struct {
	privateKey string
}

func run(name, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	output, err := cmd.CombinedOutput()
	if err == nil {
		return string(output), nil
	}
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s: %w", name, ctx.Err())
	}
	// Configuration diagnostics may include key material.
	if input != "" && (name == "wg" || name == "xray") {
		return "", fmt.Errorf("%s 配置失败：%w", name, err)
	}
	return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(output)))
}

type link struct {
	Name  string   `json:"ifname"`
	Alias string   `json:"ifalias"`
	Flags []string `json:"flags"`
}

func links() (map[string]link, error) {
	data, err := run("ip", "", "-j", "link", "show")
	if err != nil {
		return nil, err
	}
	var list []link
	if err := json.Unmarshal([]byte(data), &list); err != nil {
		return nil, err
	}
	result := make(map[string]link, len(list))
	for _, item := range list {
		result[item.Name] = item
	}
	return result, nil
}

func checkOwnership() (bool, bool, error) {
	list, err := links()
	if err != nil {
		return false, false, err
	}
	item, hasLink := list[interfaceName]
	if hasLink && item.Alias != interfaceAlias {
		return false, false, errors.New("同名接口已由其他服务使用")
	}
	tables, err := run("nft", "", "list", "tables")
	if err != nil {
		return false, false, err
	}
	hasTable := strings.Contains("\n"+tables, "\ntable inet "+tableName+"\n")
	if hasTable {
		table, err := run("nft", "", "list", "table", "inet", tableName)
		if err != nil {
			return false, false, err
		}
		if !strings.Contains(table, `comment "managed by bft-exit"`) {
			return false, false, errors.New("同名防火墙表已由其他服务使用")
		}
	}
	return hasLink, hasTable, nil
}

func forwardEnabled() bool {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	return err == nil && strings.TrimSpace(string(data)) == "1"
}

func firewall(c configuration, existing bool) string {
	var b strings.Builder
	if existing {
		fmt.Fprintf(&b, "delete table inet %s\n", tableName)
	}
	fmt.Fprintf(&b, "table inet %s {\n  comment %q\n", tableName, interfaceAlias)
	destination := ""
	if c.Listen != "" && c.Listen != "0.0.0.0" {
		destination = " ip daddr " + netip.MustParseAddr(c.Listen).String()
	}
	relayRule := ""
	if sources := c.relaySources(); len(sources) > 0 {
		relayRule = fmt.Sprintf("    iifname %q ip saddr { %s }%s udp dport %d accept\n",
			c.WAN, strings.Join(sources, ", "), destination, c.Port)
	}
	fmt.Fprintf(&b, `  chain ingress {
    type filter hook input priority -10; policy accept;
    iifname %q ip daddr %s icmp type echo-request accept
    iifname %q drop
%s    udp dport %d drop
  }
  chain transit {
    type filter hook forward priority -10; policy accept;
    iifname %q ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } drop
    iifname %q oifname %q meta nfproto ipv4 accept
    iifname %q drop
    iifname %q oifname %q meta nfproto ipv4 ct state established,related accept
    oifname %q drop
  }
  chain egress {
    type nat hook postrouting priority srcnat; policy accept;
    iifname %q oifname %q meta nfproto ipv4 masquerade
  }
}
`, interfaceName, netip.MustParsePrefix(c.Address).Addr(), interfaceName,
		relayRule, c.Port, interfaceName, interfaceName, c.WAN,
		interfaceName, c.WAN, interfaceName, interfaceName, interfaceName, c.WAN)
	return b.String()
}

func (n network) apply(c configuration) error {
	hasLink, hasTable, err := checkOwnership()
	if err != nil {
		return err
	}
	if c.Enabled {
		if !forwardEnabled() {
			return errors.New("宿主机尚未启用 IPv4 转发")
		}
		if _, err := run("ip", "", "link", "show", "dev", c.WAN); err != nil {
			return err
		}
		if _, err := run("nft", firewall(c, hasTable), "-c", "-f", "-"); err != nil {
			return err
		}
	}
	if hasLink {
		if _, err := run("ip", "", "link", "delete", "dev", interfaceName); err != nil {
			return err
		}
	}
	if !c.Enabled {
		if hasTable {
			_, err = run("nft", "", "delete", "table", "inet", tableName)
		}
		return err
	}
	if _, err := run("nft", firewall(c, hasTable), "-f", "-"); err != nil {
		return err
	}
	if _, err := run("ip", "", "link", "add", "dev", interfaceName, "type", "wireguard"); err != nil {
		return err
	}
	if _, err := run("ip", "", "link", "set", "dev", interfaceName, "alias", interfaceAlias); err != nil {
		_, removeErr := run("ip", "", "link", "delete", "dev", interfaceName)
		return errors.Join(err, removeErr)
	}
	var wg strings.Builder
	fmt.Fprintf(&wg, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", n.privateKey, c.Port)
	for _, p := range c.activePeers() {
		fmt.Fprintf(&wg, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", p.Key, strings.Join(hostSources(p), ", "))
	}
	if err := installShaping(c); err != nil {
		return err
	}
	if _, err := run("ip", "", "address", "add", c.Address, "dev", interfaceName); err != nil {
		return err
	}
	if _, err := run("ip", "", "link", "set", "dev", interfaceName, "up"); err != nil {
		return err
	}
	for _, p := range c.activePeers() {
		for _, source := range hostSources(p)[1:] {
			if _, err := run("ip", "", "-4", "route", "add", source, "dev", interfaceName); err != nil {
				return err
			}
		}
	}
	_, err = run("wg", wg.String(), "setconf", interfaceName, "/dev/stdin")
	return err
}

func updatePeer(next configuration, p peer) error {
	hasLink, hasTable, err := checkOwnership()
	if err != nil {
		return err
	}
	if !hasLink || !hasTable {
		return errors.New("BFT 入口未就绪，请检查入口状态后重试")
	}

	type change struct {
		apply func() error
		undo  func() error
	}
	sources := hostSources(p)
	var changes []change
	for _, source := range sources[1:] {
		route := func(action string) error {
			_, err := run("ip", "", "-4", "route", action, source, "dev", interfaceName)
			return err
		}
		changes = append(changes, change{
			apply: func() error { return route("add") },
			undo:  func() error { return route("del") },
		})
	}
	setPeer := func(args ...string) error {
		_, err := run("wg", "", append([]string{"set", interfaceName, "peer", p.Key}, args...)...)
		return err
	}
	changes = append(changes, change{
		apply: func() error { return setPeer("allowed-ips", strings.Join(sources, ",")) },
		undo:  func() error { return setPeer("remove") },
	})
	if p.Disabled {
		slices.Reverse(changes)
		for i := range changes {
			changes[i].apply, changes[i].undo = changes[i].undo, changes[i].apply
		}
	}
	// nft applies the batch atomically. Run it last so only the peer and routes
	// need to be rolled back if it fails.
	changes = append(changes, change{apply: func() error {
		_, err := run("nft", firewall(next, true), "-f", "-")
		return err
	}})
	for i, step := range changes {
		if err := step.apply(); err != nil {
			for j := i - 1; j >= 0; j-- {
				err = errors.Join(err, changes[j].undo())
			}
			return err
		}
	}
	return nil
}

type traffic struct {
	Handshake      string
	LastConnection string
	Received       string
	Sent           string
	Route          string
}

func (t traffic) RouteOK() bool { return t.Route == "就绪" }
func (t traffic) Seen() bool    { return t.Handshake != "" && t.Handshake != "尚未握手" }

type health struct {
	Up      bool
	Guard   bool
	Forward bool
	Traffic map[string]traffic
	Error   string
}

func readHealth(c configuration) health {
	h := health{Forward: forwardEnabled(), Traffic: make(map[string]traffic)}
	hasLink, hasTable, err := checkOwnership()
	if err != nil {
		h.Error = err.Error()
		return h
	}
	h.Guard = hasTable
	if !hasLink {
		return h
	}
	list, err := links()
	if err != nil {
		h.Error = err.Error()
		return h
	}
	for _, flag := range list[interfaceName].Flags {
		h.Up = h.Up || flag == "UP"
	}
	handshakes, err := run("wg", "", "show", interfaceName, "latest-handshakes")
	if err != nil {
		h.Error = err.Error()
		return h
	}
	transfers, err := run("wg", "", "show", interfaceName, "transfer")
	if err != nil {
		h.Error = err.Error()
		return h
	}
	for _, line := range strings.Split(handshakes, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		h.Traffic[fields[0]] = traffic{Handshake: "尚未握手", Received: "0 B", Sent: "0 B"}
		if seconds, err := strconv.ParseInt(fields[1], 10, 64); err == nil && seconds > 0 {
			last := time.Unix(seconds, 0)
			entry := h.Traffic[fields[0]]
			entry.Handshake = last.UTC().Format("2006-01-02 15:04:05 UTC")
			// An active WireGuard session normally rekeys within this window.
			if time.Since(last) >= 3*time.Minute {
				entry.LastConnection = entry.Handshake
			}
			h.Traffic[fields[0]] = entry
		}
	}
	for _, line := range strings.Split(transfers, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 {
			entry := h.Traffic[fields[0]]
			entry.Received, entry.Sent = volume(fields[1]), volume(fields[2])
			h.Traffic[fields[0]] = entry
		}
	}
	routes, err := run("ip", "", "-j", "-4", "route", "show", "dev", interfaceName)
	if err != nil {
		h.Error = err.Error()
		return h
	}
	var installed []struct {
		Destination string `json:"dst"`
	}
	if err := json.Unmarshal([]byte(routes), &installed); err != nil {
		h.Error = err.Error()
		return h
	}
	live := make(map[netip.Prefix]bool, len(installed))
	for _, route := range installed {
		prefix, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			if addr, addrErr := netip.ParseAddr(route.Destination); addrErr == nil {
				live[netip.PrefixFrom(addr, 32)] = true
			}
			continue
		}
		live[prefix] = true
	}
	subnet := netip.MustParsePrefix(c.Address).Masked()
	for _, p := range c.activePeers() {
		entry := h.Traffic[p.Key]
		entry.Route = "就绪"
		if !h.Up || !live[subnet] || entry.Handshake == "" {
			entry.Route = "待检查"
		}
		for _, source := range hostSources(p)[1:] {
			if !live[netip.MustParsePrefix(source)] {
				entry.Route = "缺少 " + source
				break
			}
		}
		h.Traffic[p.Key] = entry
	}
	return h
}

func volume(raw string) string {
	value, _ := strconv.ParseUint(raw, 10, 64)
	switch {
	case value >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(value)/(1<<30))
	case value >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(value)/(1<<20))
	case value >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(value)/(1<<10))
	default:
		return fmt.Sprintf("%d B", value)
	}
}
