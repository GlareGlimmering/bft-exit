package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSandboxedXraySocket(t *testing.T) {
	for line, want := range map[string]bool{
		"users:((xray,pid=123,fd=3))":                                    true,
		"uid:64995 cgroup:/system.slice/bft-exit-vless.service v6only:0": true,
		"uid:64995 cgroup:/system.slice/bft-exit-vless.service-other":    false,
		"pid=1234,": false,
		"*:8443":    false,
	} {
		if xraySocket(line, "123") != want {
			t.Errorf("unexpected owner for %s", line)
		}
	}
}

func TestInboundReadinessAndSharedChoice(t *testing.T) {
	data := model{Auth: true, Tab: "ordinary", HY2Forms: []hy2Config{{}}, Config: configuration{SharedTLS: &tlsFiles{}}, SharedInfo: "example.com"}
	var b bytes.Buffer
	if err := englishPage.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Set up HY2 first", "Set up Xray first", "Uploaded", "example.com", `value="shared" selected`} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("missing %s", s)
		}
	}
	if strings.Count(b.String(), "data-switch-dialog disabled") != 2 {
		t.Fatal("unavailable options still selectable")
	}
}
