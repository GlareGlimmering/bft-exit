package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestShapingSelection(t *testing.T) {
	const first = "192.168.50.10/32"
	const second = "192.168.50.11/32"
	c := configuration{Peers: []peer{{Sources: first}, {Sources: second, Disabled: true}}}
	if b, err := shapingBatch(c); err != nil || b != "" {
		t.Fatal("unexpected default queue", b, err)
	}
	c.Peers[0].Shaped = first
	c.Peers[1].Shaped = second
	b, err := shapingBatch(c)
	if err != nil || strings.Count(b, "tbf rate 40mbit burst 12000 latency 100ms") != 1 || strings.Count(b, "filter add") != 2 {
		t.Fatal(b, err)
	}
	for _, bad := range []string{second, "192.168.50.10/24", "0.0.0.0/0", first + "\nqdisc"} {
		c.Peers[0].Shaped = bad
		if _, err := shapingBatch(c); err == nil {
			t.Fatal("unexpected filter", bad)
		}
	}
}

// Run only in a disposable network namespace without a default route.
func TestShapingNamespace(t *testing.T) {
	host := os.Getenv("BFT_EXIT_SHAPING_HOST_NS")
	if host == "" {
		t.Skip("requires isolated Linux namespace")
	}
	here, err := os.Readlink("/proc/self/ns/net")
	if err != nil || here == host || !forwardEnabled() {
		t.Fatal("requires isolated forwarding namespace")
	}
	dir := t.TempDir()
	if err := initState(dir); err != nil {
		t.Fatal(err)
	}
	p, err := openPanel(dir)
	if err != nil {
		t.Fatal(err)
	}
	p.config.WAN = "dummy0"
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	const first = "192.168.50.10/32"
	form := url.Values{"key": {pub}, "relay": {"203.0.113.1"}, "name": {"test"}, "sources": {first + " 192.168.50.11/32"}, "shaping-form": {"1"}, "shape": {first}}
	save := func() error { return p.saveWireGuard(&http.Request{PostForm: form}, "wg-peer") }
	if err := save(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.net.apply(configuration{}); err != nil {
			t.Error(err)
		}
	}()
	check := func(active bool) {
		t.Helper()
		q, err := run("tc", "", "qdisc", "show", "dev", interfaceName)
		if err != nil || strings.Contains(q, "tbf ab26:") != active {
			t.Fatal(q, err)
		}
		if active {
			f, err := run("tc", "", "filter", "show", "dev", interfaceName, "parent", "ab25:")
			if err != nil || !strings.Contains(f, "c0a8320a/ffffffff") || strings.Contains(f, "c0a8320b/ffffffff") {
				t.Fatal(f, err)
			}
		}
	}
	check(true)
	var page bytes.Buffer
	if err := englishPage.Execute(&page, model{Auth: true, Tab: "wireguard", Config: p.config}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.String(), `data-shaped="192.168.50.10/32"`) || !strings.Contains(page.String(), "share 40 Mbps") {
		t.Fatal("missing saved selection or shared rate notice")
	}
	form.Set("old-key", pub)
	form.Set("shape", "192.168.50.15/32")
	if save() == nil {
		t.Fatal("accepted unrelated address")
	}
	check(true)
	p, err = openPanel(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.net.apply(p.config); err != nil {
		t.Fatal(err)
	}
	check(true)
	for _, off := range []bool{true, false} {
		if err := p.changePeerState(pub, off); err != nil {
			t.Fatal(err)
		}
	}
	check(true)
	form.Del("shape")
	if err := save(); err != nil {
		t.Fatal(err)
	}
	check(false)
}
