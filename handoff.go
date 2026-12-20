package main

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const version = "v2.0.2"

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func publicHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback()
	}
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}
func (c configuration) relayTarget() string {
	if !publicHost(c.PublicHost) || c.PublicPort < 1 || c.PublicPort > 65535 {
		return ""
	}
	return net.JoinHostPort(c.PublicHost, strconv.Itoa(c.PublicPort))
}
func (p *panel) savePublic(host, port string) error {
	next := p.config
	next.PublicHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	next.PublicPort, _ = strconv.Atoi(strings.TrimSpace(port))
	if (next.PublicHost != "" || port != "") && next.relayTarget() == "" {
		return errors.New("请同时填写公网 IPv4 或域名及映射端口，或同时清空。")
	}
	return p.commitConfig(next, func() error { return nil })
}
