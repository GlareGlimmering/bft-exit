package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestConfigValidation(t *testing.T) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	valid := configuration{
		Port: 51820, Address: "10.77.0.1/30", WAN: "eth0", Relay: "203.0.113.10", Enabled: true,
		Peers: []peer{{Name: "test device", Key: key, Address: "10.77.0.2", Sources: "192.168.50.10/32"}},
	}
	if err := validate(valid, "own"); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*configuration)
	}{
		{"relay injection", func(c *configuration) { c.Relay = "203.0.113.10; drop" }},
		{"missing relay", func(c *configuration) { c.Relay = "" }},
		{"broadcast peer", func(c *configuration) { c.Peers[0].Address = "10.77.0.3" }},
		{"public source", func(c *configuration) { c.Peers[0].Sources = "203.0.113.10/32" }},
		{"duplicate peer", func(c *configuration) { c.Peers = append(c.Peers, c.Peers[0]) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := valid
			c.Peers = append([]peer(nil), c.Peers...)
			test.change(&c)
			if err := validate(c, "own"); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}

func TestPeerSwitchPersistsAcrossReload(t *testing.T) {
	dir := t.TempDir()
	if err := initState(dir); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	c.Peers = []peer{{Key: "first"}, {Key: "second"}}
	p := &panel{stateDir: dir, config: c}
	if err := p.changePeerState("first", true); err != nil {
		t.Fatal(err)
	}
	saved, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Peers[0].Enabled() || !saved.Peers[1].Enabled() {
		t.Fatal("switch did not persist for just the selected peer")
	}
	if err := p.changePeerState("first", false); err != nil {
		t.Fatal(err)
	}
	if len(p.config.activePeers()) != 2 {
		t.Fatal("re-enabling the selected peer did not restore both peers")
	}
}

func TestManagementSession(t *testing.T) {
	dir := t.TempDir()
	if err := initState(dir); err != nil {
		t.Fatal(err)
	}
	p, err := openPanel(dir)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://exit.example.com/", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Administrator sign-in") || strings.Contains(w.Body.String(), p.public) {
		t.Fatal("public page must show only sign-in")
	}
	if w.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatal("sign-in page must preserve Origin for same-origin form submissions")
	}
	post := func(path, origin string, data url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "https://exit.example.com"+path, strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		p.ServeHTTP(w, r)
		return w
	}
	form := url.Values{"key": {string(p.admin)}}
	if got := post("/login", "https://other.example.com", form, nil); got.Code != http.StatusForbidden {
		t.Fatalf("cross-origin sign-in returned %d", got.Code)
	}
	if got := post("/login", "null", form, nil); got.Code != http.StatusForbidden {
		t.Fatalf("opaque-origin sign-in returned %d", got.Code)
	}
	signedIn := post("/login", "https://exit.example.com", form, nil)
	if signedIn.Code != http.StatusSeeOther {
		t.Fatalf("sign-in returned %d", signedIn.Code)
	}
	cookie := signedIn.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("insecure session cookie")
	}
	logout := url.Values{"action": {"logout"}}
	if got := post("/", "https://exit.example.com", logout, cookie); got.Code != http.StatusForbidden {
		t.Fatalf("missing form token returned %d", got.Code)
	}
	logout.Set("csrf", p.sign("csrf", cookie.Value))
	if got := post("/", "https://exit.example.com", logout, cookie); got.Code != http.StatusSeeOther {
		t.Fatalf("sign-out returned %d", got.Code)
	}
}
