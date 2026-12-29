package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Exit creates a fresh interface. Keep filters for disabled peers because
// toggling a peer only changes its routes and allowed IPs. Validation reserves
// these addresses while disabled and no traffic can reach the disabled peer.
func shapingBatch(c configuration) (string, error) {
	var b strings.Builder
	for _, p := range c.Peers {
		for _, raw := range strings.Fields(p.Shaped) {
			ip, err := netip.ParsePrefix(raw)
			if err != nil || !ip.Addr().Is4() || !ip.Addr().IsPrivate() || ip.Bits() != 32 || !slices.Contains(p.SourceCIDRs(), raw) {
				return "", errors.New("请选择此 Peer 已登记的设备地址进行下行整形")
			}
			if b.Len() == 0 {
				fmt.Fprintf(&b, "qdisc add dev %s root handle ab25: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n", interfaceName)
				fmt.Fprintf(&b, "qdisc add dev %s parent ab25:2 handle ab26: tbf rate 40mbit burst 12000 latency 100ms\n", interfaceName)
			}
			fmt.Fprintf(&b, "filter add dev %s parent ab25: protocol ip pref 10 u32 match ip dst %s flowid ab25:2\n", interfaceName, ip)
		}
	}
	return b.String(), nil
}

func installShaping(c configuration) error {
	batch, err := shapingBatch(c)
	if err != nil || batch == "" {
		return err
	}
	if _, err = run("tc", batch, "-batch", "-"); err != nil {
		return errors.New("无法应用下行整形，请检查 tc 和内核队列支持")
	}
	return nil
}
