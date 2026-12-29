package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestForwardingReinstall(t *testing.T) {
	dir := t.TempDir()
	conf, live := dir+"/setting", dir+"/runtime"
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, flag := range []string{"1", "0", "1"} {
		write(live, flag)
		if err := ensureForwarding(conf, live); err != nil {
			t.Fatal(err)
		}
		if !forwardingConfigured(conf) || strings.TrimSpace(read(live)) != "1" {
			t.Fatal("forwarding incomplete")
		}
		if flag == "1" && read(live) != "1" {
			t.Fatal("rewrote live flag")
		}
	}
	write(conf, "net.ipv4.ip_forward = 0")
	write(live, "0")
	if ensureForwarding(conf, live) == nil || read(live) != "0" || read(conf) != "net.ipv4.ip_forward = 0" {
		t.Fatal("overrode host policy")
	}
}
func TestForwardingPersistChoice(t *testing.T) {
	data := model{Auth: true, Tab: "ordinary", NeedsSetup: true, ForwardSetup: true, Services: []runtimeStatus{{Name: "BFT", Ready: true, Enabled: 1}}}
	data.Health.Forward = true
	var b bytes.Buffer
	if err := englishPage.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Persist IPv4 forwarding with BFT") || strings.Contains(b.String(), `value="BFT" checked`) {
		t.Fatal("missing optional persistence choice")
	}
}
