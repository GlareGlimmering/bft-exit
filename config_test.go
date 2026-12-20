package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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
		Peers: []peer{{Name: "test device", Key: key, Address: "10.77.0.2", Sources: "192.168.50.10/32 192.168.50.11/32"}},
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
		{"duplicate source", func(c *configuration) { c.Peers[0].Sources = "192.168.50.10/32 192.168.50.10/32" }},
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
	setup := url.Values{"action": {"setup"}, "revision": {"1"}}
	if got := post("/", "https://exit.example.com", setup, cookie); got.Code != http.StatusForbidden {
		t.Fatal("setup accepted a missing CSRF token")
	}
	setup.Set("csrf", p.sign("csrf", cookie.Value))
	if got := post("/", "https://other.example.com", setup, cookie); got.Code != http.StatusForbidden {
		t.Fatal("setup accepted a foreign origin")
	}
	for _, lang := range []string{"en", "zh-CN"} {
		page := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://exit.example.com/?tab=wireguard&lang="+lang, nil)
		r.AddCookie(cookie)
		p.ServeHTTP(page, r)
		html := page.Body.String()
		if strings.Count(html, `class="runtime-card"`) != 3 || strings.Count(html, `class="wide peer-origin"`) != 3 {
			t.Fatalf("missing readiness cards or peer steps in %s", lang)
		}
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("insecure session cookie")
	}
	relayKey := strings.Repeat("a", 64)
	p.config.HY2 = []hy2Config{{ID: legacyHY2ID, Users: map[string]string{"relay-test": relayKey}}}
	req = httptest.NewRequest(http.MethodGet, "https://exit.example.com/?tab=ordinary", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `data-copy-relay="relay-test"`) ||
		strings.Contains(w.Body.String(), relayKey) {
		t.Fatal("saved credential must render a copy control without the key")
	}

	copyForm := url.Values{"action": {"hy2-copy-credential"}, "hy2-relay-name": {"relay-test"}, "hy2-id": {legacyHY2ID}, "revision": {strconv.FormatUint(p.revision, 10)}}
	if got := post("/", "https://exit.example.com", copyForm, cookie); got.Code != http.StatusForbidden {
		t.Fatalf("copy without a form token returned %d", got.Code)
	}
	copyForm.Set("csrf", p.sign("csrf", cookie.Value))
	if got := post("/", "https://other.example.com", copyForm, cookie); got.Code != http.StatusForbidden {
		t.Fatalf("cross-origin copy returned %d", got.Code)
	}
	if got := post("/", "https://exit.example.com", copyForm, cookie); got.Code != http.StatusOK ||
		got.Body.String() != "relay-test:"+relayKey || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("copy must return the requested credential in an uncached response")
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

func TestBFTHandoff(t *testing.T) {
	p := panel{
		public:     "exit-public-key",
		publicIPv4: "203.0.113.20",
		config: configuration{Port: 40465, Peers: []peer{{
			Name: "Router", Address: "10.77.0.2", Key: "local-public-key", Sources: "192.168.50.10/32 192.168.50.11/32",
		}}},
	}
	render := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		p.render(w, httptest.NewRequest(http.MethodGet, "/?tab=wireguard&lang=en", nil), http.StatusOK, p.page("test-session", "wireguard", ""))
		if w.Code != http.StatusOK {
			t.Fatalf("BFT page status = %d", w.Code)
		}
		return w.Body.String()
	}
	page := render()
	if !strings.Contains(page, "Check route") {
		t.Error("missing English route status")
	}
	if !strings.Contains(page, "<code>203.×.×.×:40465</code>") || strings.Contains(page, "Copy full public IPv4") || strings.Contains(page, `data-copy-value="203.0.113.20"`) {
		t.Fatal("unexpected public IP display")
	}
	p.config.PublicHost = "198.51.100.9"
	p.config.PublicPort = 42000
	ipPage := render()
	if !strings.Contains(ipPage, "<code>198.×.×.×:42000</code>") || !strings.Contains(ipPage, `data-copy-value="198.51.100.9:42000"`) {
		t.Fatal("mapped address must be masked for display and intact for copy")
	}
	p.config.PublicHost = "exit.example"
	p.config.PublicPort = 42000
	mapped := render()
	if !strings.Contains(mapped, "exit.example:42000") || strings.Contains(mapped, "203.0.113.20:40465") {
		t.Error("mapping did not override listener")
	}
	p.config.PublicHost = ""
	p.config.PublicPort = 0
	for _, expected := range []string{
		"Setup parameters", "Copy relay target", "Copy local setup", "Local public key",
		"203.0.113.20:40465", "exit-public-key:10.77.0.2", "<code>192.168.50.10/32</code>",
		"type=\"password\" name=\"key\"", "data-rotate-peer-key",
	} {
		if !strings.Contains(page, expected) {
			t.Fatalf("BFT page missing %q", expected)
		}
	}
	for _, obsolete := range []string{"WireGuard", "Rotate exit public key", "name=\"wg-listen\"", "name=\"wan\""} {
		if strings.Contains(page, obsolete) {
			t.Fatalf("BFT page includes old listener control %q", obsolete)
		}
	}
	p.publicIPv4 = ""
	page = render()
	if !strings.Contains(page, "DDNS hostname") || !strings.Contains(page, "data-copy-value=\"40465\"") {
		t.Fatal("BFT page missing the DDNS fallback")
	}
}
