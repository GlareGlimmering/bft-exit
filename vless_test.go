package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVLESSConfig(t *testing.T) {
	dir := t.TempDir()
	fixtureUUID := newUUID()
	entry := vlessConfig{Enabled: true, Port: 8443, Users: []string{fixtureUUID}}
	if err := entry.validate(); err != nil {
		t.Fatal(err)
	}
	duplicate := entry
	duplicate.Users = []string{fixtureUUID, fixtureUUID}
	if duplicate.validate() == nil {
		t.Fatal("duplicated credential was accepted")
	}
	if _, _, err := vlessRuntimeConfig(dir, entry); err == nil {
		t.Fatal("missing certificate was accepted")
	}

	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	cert := fixture.TLS.Certificates[0]
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	sharedConfig := configuration{Port: 51820, SharedTLS: &tlsFiles{Cert: certPEM, Key: keyPEM}}
	h := hy2Config{UseShared: true, Port: 2443, Listen: "0.0.0.0", Sources: []string{"192.0.2.2"}, Users: map[string]string{"lab": strings.Repeat("a", 43)}, ServerName: "example.com"}
	resolved, err := h.resolveTLS(sharedConfig)
	if err != nil || !bytes.Equal(resolved.TLS.Cert, certPEM) || h.TLS.Key != nil {
		t.Fatalf("shared certificate resolution: %v", err)
	}
	h.ServerName = "mismatch.invalid"
	if _, err := h.resolveTLS(sharedConfig); err == nil {
		t.Fatal("accepted wrong certificate name")
	}
	for filename, data := range map[string][]byte{"vless.crt": certPEM, "vless.key": keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, filename), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := &panel{stateDir: dir}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for field, data := range map[string][]byte{"vless-cert": certPEM, "vless-key": keyPEM} {
		part, err := writer.CreateFormFile(field, field+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if err := req.ParseMultipartForm(112 << 10); err != nil {
		t.Fatal(err)
	}
	defer req.MultipartForm.RemoveAll()
	if err := p.saveSharedTLS(req); err != nil {
		t.Fatal(err)
	}
	saved, err := loadConfig(dir)
	if err != nil || saved.SharedTLS == nil || !bytes.Equal(saved.SharedTLS.Cert, certPEM) {
		t.Fatal("uploaded shared certificate was not persisted")
	}
	if _, err := checkTLSFiles(tlsFiles{Cert: certPEM, Key: []byte("invalid")}); err == nil {
		t.Fatal("invalid shared key was accepted")
	}
	data, leaf, err := vlessRuntimeConfig(dir, entry)
	if err != nil || len(leaf) == 0 {
		t.Fatalf("VLESS config generation failed: %v", err)
	}
	var generated struct {
		Inbounds []struct {
			Protocol string
			Port     int
			Settings struct {
				Clients []struct{ ID string }
			}
			StreamSettings struct{ Security string }
		}
	}
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatal(err)
	}
	inbound := generated.Inbounds[0]
	if inbound.Protocol != "vless" || inbound.Port != 8443 || inbound.StreamSettings.Security != "tls" ||
		len(inbound.Settings.Clients) != 1 || inbound.Settings.Clients[0].ID != fixtureUUID {
		t.Fatal("generated listener must use TLS and the configured UUID and port")
	}
	second := entry
	second.Port = 9443
	second.Users = []string{newUUID()}
	second.UseShared = true
	if _, err := second.withShared(nil); err == nil {
		t.Fatal("missing shared certificate was accepted")
	}
	second, err = second.withShared(saved.SharedTLS)
	if err != nil || !bytes.Equal(second.Cert, certPEM) {
		t.Fatal("shared certificate did not resolve for the selected entry")
	}
	combined, leaves, err := combinedVLESSConfig(dir, []vlessConfig{entry, second})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(combined, &generated); err != nil || len(generated.Inbounds) != 2 || len(leaves) != 2 ||
		generated.Inbounds[0].Port != 8443 || generated.Inbounds[1].Port != 9443 ||
		generated.Inbounds[1].Settings.Clients[0].ID != second.Users[0] {
		t.Fatal("combined runtime config did not preserve both entries")
	}
	if xray, err := exec.LookPath("xray"); err == nil {
		testXrayListener(t, xray, dir, entry, certPEM)
	}
}

func testXrayListener(t *testing.T, xray, dir string, entry vlessConfig, certPEM []byte) {
	t.Helper()
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entry.Port = reserved.Addr().(*net.TCPAddr).Port
	addr := reserved.Addr().String()
	reserved.Close()
	data, _, err := vlessRuntimeConfig(dir, entry)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"listen":"0.0.0.0"`), []byte(`"listen":"127.0.0.1"`), 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, xray, args...)
		cmd.Stdin = strings.NewReader(string(data))
		return cmd
	}
	args := []string{"-format", "json", "-config", "stdin:"}
	if err := command(append([]string{"run", "-test"}, args...)...).Run(); err != nil {
		t.Fatalf("preinstalled Xray rejected generated configuration: %v", err)
	}
	server := command(append([]string{"run"}, args...)...)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		server.Wait()
	}()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("invalid test certificate")
	}
	dialer := &net.Dialer{Timeout: 250 * time.Millisecond}
	config := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	for range 40 {
		var conn *tls.Conn
		conn, err = tls.DialWithDialer(dialer, "tcp4", addr, config)
		if err == nil {
			conn.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("trusted TLS handshake failed: %v", err)
	}
	config.RootCAs = x509.NewCertPool()
	if conn, err := tls.DialWithDialer(dialer, "tcp4", addr, config); err == nil {
		conn.Close()
		t.Fatal("client accepted an untrusted server certificate")
	}
}

func TestOrdinaryListenerMigrationAndRowOperations(t *testing.T) {
	dir := t.TempDir()
	if err := initState(dir); err != nil {
		t.Fatal(err)
	}
	firstID, secondID := newUUID(), newUUID()
	legacy := `{"enabled":true,"port":51900,"address":"10.78.0.1/24","relay":"203.0.113.10","wan":"eth0","vless":{"port":8443,"users":["` + firstID + `"]}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := openPanel(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.config.VLESS) != 1 || p.config.VLESS[0].ID != firstID || p.config.VLESS[0].Port != 8443 {
		t.Fatal("legacy listener did not migrate")
	}
	next := p.config
	next.VLESS = append(next.VLESS, vlessConfig{ID: secondID, Name: "Second", Port: 9443, Users: []string{secondID}})
	if err := p.applyConfig(next, true); err != nil {
		t.Fatal(err)
	}
	conflict := next.VLESS[1]
	conflict.Port, conflict.Listen = 8443, "127.0.0.1"
	if validateVLESS([]vlessConfig{next.VLESS[0], conflict}) == nil {
		t.Fatal("a wildcard listener overlapped a specific address on the same port")
	}
	if err := p.changeVLESS(secondID, "vless-start"); err == nil || p.config.VLESS[1].Enabled {
		t.Fatal("failed startup replaced the saved configuration")
	}
	w := httptest.NewRecorder()
	p.render(w, httptest.NewRequest(http.MethodGet, "/?lang=zh-CN", nil), http.StatusOK, p.page("test-session", "ordinary", ""))
	for _, expected := range []string{firstID, secondID, "新增入站", "编辑", "证书管理", `value="vless-start"`} {
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), expected) {
			t.Fatalf("ordinary page missing %q", expected)
		}
	}
	if strings.Contains(w.Body.String(), `id="wireguard"`) {
		t.Fatal("ordinary page rendered the WireGuard section")
	}
	p.config.Relay = "203.0.113.25"
	w = httptest.NewRecorder()
	p.render(w, httptest.NewRequest(http.MethodGet, "/?lang=zh-CN", nil), http.StatusOK, p.page("test-session", "wireguard", ""))
	if strings.Contains(w.Body.String(), p.config.Relay) || !strings.Contains(w.Body.String(), `placeholder="192.168.50.10/32"`) {
		t.Fatal("the add-peer form prefilled the relay or omitted the source example")
	}
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="wireguard"`) || !strings.Contains(w.Body.String(), "部署参数") || strings.Contains(w.Body.String(), ">复制公钥<") || strings.Contains(w.Body.String(), "wg-stop") || strings.Contains(w.Body.String(), secondID) {
		t.Fatal("WireGuard navigation did not isolate the sections")
	}
	if err := p.changeVLESS(secondID, "vless-delete"); err != nil {
		t.Fatal(err)
	}
	saved, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !saved.Enabled || saved.Port != 51900 || len(saved.VLESS) != 1 || saved.VLESS[0].ID != firstID {
		t.Fatal("deleting the selected row changed an unrelated listener")
	}
}
