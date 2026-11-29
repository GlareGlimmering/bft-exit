package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fixtureUUID = "00000000-0000-4000-8000-000000000001"

func TestVLESSConfig(t *testing.T) {
	dir := t.TempDir()
	entry, err := parseVLESS(url.Values{
		"vless-enabled": {"on"},
		"vless-port":    {"8443"},
		"vless-users":   {strings.ToUpper(fixtureUUID)},
	})
	if err != nil || len(entry.Users) != 1 || entry.Users[0] != fixtureUUID {
		t.Fatalf("valid entry rejected: %v", err)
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
	for filename, data := range map[string][]byte{"vless.crt": certPEM, "vless.key": keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, filename), data, 0600); err != nil {
			t.Fatal(err)
		}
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

func TestOrdinaryListenerPreservesLegacyWireGuardState(t *testing.T) {
	dir := t.TempDir()
	if err := initState(dir); err != nil {
		t.Fatal(err)
	}
	legacy := `{"enabled":true,"port":51900,"address":"10.78.0.1/24","relay":"203.0.113.10","wan":"eth0"}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := openPanel(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.config.VLESS.Port != 8443 || p.config.VLESS.Enabled {
		t.Fatal("legacy settings must default to a disabled ordinary listener")
	}
	form := url.Values{"action": {"vless"}, "vless-port": {"9443"}, "vless-users": {fixtureUUID}}
	if err := p.update(form); err != nil {
		t.Fatal(err)
	}
	form.Set("vless-enabled", "on")
	if err := p.update(form); err == nil {
		t.Fatal("attempt to apply from an unmanaged state directory succeeded")
	}
	saved, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !saved.Enabled || saved.Port != 51900 || saved.Relay != "203.0.113.10" ||
		saved.VLESS.Port != 9443 || saved.VLESS.Enabled {
		t.Fatal("ordinary settings must preserve WireGuard and restore the previous settings on error")
	}
}
