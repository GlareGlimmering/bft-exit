package main

import (
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"strings"
)

// Only used when creating a new config. Never renumber an installed Exit.
func newTunnelAddress() (string, error) {
	var seed [2]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return "", err
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	routes, err := run("ip", "", "-4", "route", "show", "table", "all")
	if err != nil {
		routes = ""
	}
	for _, a := range addresses {
		routes += "\n" + a.String()
	}
	return pickTunnelAddress(routes, uint16(seed[0])<<8|uint16(seed[1]))
}

func pickTunnelAddress(routes string, start uint16) (string, error) {
	var busy [1 << 16]bool
	busy[77<<8] = true // legacy 10.77.0.0/24
	for _, line := range strings.Split(routes, "\n") {
		for _, field := range strings.Fields(line) {
			if field == "default" {
				continue
			}
			p, err := netip.ParsePrefix(field)
			if err != nil {
				ip, e := netip.ParseAddr(field)
				if e != nil {
					continue
				}
				p = netip.PrefixFrom(ip, ip.BitLen())
			}
			if !p.Addr().Is4() || p.Bits() == 0 {
				break
			}
			a := p.Masked().Addr().As4()
			if p.Bits() < 8 && p.Contains(netip.MustParseAddr("10.0.0.0")) {
				return "", errors.New("no free tunnel subnet in 10.0.0.0/8")
			}
			if a[0] != 10 {
				break
			}
			first := int(a[1])<<8 | int(a[2])
			count := 1 << max(0, 24-p.Bits())
			for i := first; i < first+count; i++ {
				busy[i] = true
			}
			break
		}
	}
	for i := range busy {
		n := start + uint16(i)
		if !busy[n] {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(n >> 8), byte(n), 1}), 24).String(), nil
		}
	}
	return "", errors.New("no free tunnel subnet in 10.0.0.0/8")
}
