package main

import "testing"

func TestMapping(t *testing.T) {
	p := panel{stateDir: t.TempDir(), config: configuration{Port: 51820}}
	if err := p.savePublic("TEST.example.", "40465"); err != nil || p.config.relayTarget() != "test.example:40465" || p.config.Port != 51820 {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "192.168.1.1", "test.example:443", "https://bad", "-bad.example", ""} {
		if p.savePublic(host, "40465") == nil {
			t.Fatal(host)
		}
	}
	if p.savePublic("", "") != nil || p.config.relayTarget() != "" {
		t.Fatal("clear")
	}
}
