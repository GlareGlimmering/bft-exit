package main

import "testing"

func TestDetectedPublicIPv4(t *testing.T) {
	for _, ip := range []string{"10.77.0.2", "100.64.0.2", "192.168.1.2", "198.18.0.2", "127.0.0.1", "bad"} {
		if routePublicIPv4("default dev eth0 src "+ip) != "" {
			t.Fatal(ip)
		}
	}
	if routePublicIPv4("1.1.1.1 via 10.0.0.1 dev eth0 src 8.8.8.8 uid 0") != "8.8.8.8" {
		t.Fatal("route source")
	}
}

func TestPeerAddressAllocation(t *testing.T) {
	c := configuration{Address: "10.77.0.1/24"}
	first := nextPeerAddress(c, "a")
	if first == "" || first == nextPeerAddress(c, "b") || first != nextPeerAddress(c, "a") {
		t.Fatal(first)
	}
	c.Peers = []peer{{Address: first}}
	if nextPeerAddress(c, "a") == first {
		t.Fatal("duplicate")
	}
	c.Address = "10.77.0.1/30"
	c.Peers[0].Address = "10.77.0.2"
	if nextPeerAddress(c, "a") != "" {
		t.Fatal("full subnet")
	}
}

func TestTunnelPool(t *testing.T) {
	for _, tc := range []struct {
		routes string
		start  uint16
		want   string
	}{
		{"", 77 << 8, "10.77.1.1/24"},
		{"10.32.0.0/16 dev eth0\nlocal 10.33.0.5 dev eth0\n10.33.1.128/25 dev eth1", 32 << 8, "10.33.2.1/24"},
		{"10.255.255.0/24 dev eth0", 65535, "10.0.0.1/24"},
		{"default via 10.1.0.1 dev eth0", 256, "10.1.1.1/24"},
	} {
		got, err := pickTunnelAddress(tc.routes, tc.start)
		if err != nil || got != tc.want {
			t.Fatalf("%s: %s %v", tc.routes, got, err)
		}
	}
	if _, err := pickTunnelAddress("10.0.0.0/8 dev eth0", 0); err == nil {
		t.Fatal("overlapping subnet")
	}
}
func TestTunnelPoolPersists(t *testing.T) {
	dir := t.TempDir()
	if err := initState(dir); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(dir)
	if err != nil || c.Address == "10.77.0.1/24" {
		t.Fatal(c.Address, err)
	}
	c.Address = "10.77.0.1/24"
	if err := writeConfig(dir, c); err != nil {
		t.Fatal(err)
	}
	if err := initState(dir); err != nil {
		t.Fatal(err)
	}
	got, err := loadConfig(dir)
	if err != nil || got.Address != c.Address {
		t.Fatal(got.Address, err)
	}
}
