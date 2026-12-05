package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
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

func TestHY2ListenerMigration(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"),
		[]byte(`{"port":51820,"hy2Inbound":{"enabled":true,"listen":"0.0.0.0","port":2443,"users":{"relay":"legacy-key"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfig(dir)
	if err != nil || len(config.HY2) != 1 {
		t.Fatalf("legacy HY2 listener could not be loaded: %v", err)
	}
	first := config.HY2[0]
	if !first.Enabled || first.Users["relay"] != "legacy-key" || first.unit() != hy2Unit {
		t.Fatal("legacy HY2 listener changed during migration")
	}
	config.HY2 = append(config.HY2, hy2Config{ID: newUUID(), Port: 2444})
	if err := validateHY2Layout(config.HY2, config.Port); err != nil {
		t.Fatal(err)
	}
	if config.HY2[1].unit() == first.unit() || config.HY2[1].runtimeBase(dir) == first.runtimeBase(dir) {
		t.Fatal("HY2 listeners must use separate units and runtime files")
	}
	if err := writeConfig(dir, config); err != nil {
		t.Fatal(err)
	}
	saved, err := loadConfig(dir)
	if err != nil || len(saved.HY2) != 2 {
		t.Fatalf("HY2 listener list did not survive reload: %v", err)
	}
	saved.HY2[1].Port = first.Port
	if err := validateHY2Layout(saved.HY2, saved.Port); err == nil {
		t.Fatal("duplicate HY2 UDP port was accepted")
	}
}

func TestMergeHY2Users(t *testing.T) {
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	saved := map[string]string{"relay-a": first}

	appended, err := mergeHY2Users(saved, "relay-b:"+second, false)
	if err != nil || !maps.Equal(appended, map[string]string{"relay-a": first, "relay-b": second}) {
		t.Fatal("appending should preserve saved credentials")
	}
	if _, err := mergeHY2Users(saved, "relay-a:"+second, false); err == nil {
		t.Fatal("adding an existing identity should fail")
	}
	replaced, err := mergeHY2Users(saved, "relay-a:"+second, true)
	if err != nil || !maps.Equal(replaced, map[string]string{"relay-a": second}) {
		t.Fatal("explicit replacement should accept the new key")
	}
	if !maps.Equal(saved, map[string]string{"relay-a": first}) {
		t.Fatal("edits should leave the saved map untouched until committed")
	}
}

func TestHY2CoreInterop(t *testing.T) {
	core := os.Getenv("BFT_EXIT_TEST_CORE")
	if core == "" {
		t.Skip("set BFT_EXIT_TEST_CORE in an isolated network namespace with 192.0.2.2 on loopback")
	}
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	pair := fixture.TLS.Certificates[0]
	fixture.Close()
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "192.0.2.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}
	}()
	packet, err := net.ListenPacket("udp4", "192.0.2.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	go func() {
		buf := make([]byte, 128)
		if n, addr, err := packet.ReadFrom(buf); err == nil {
			_, _ = packet.WriteTo(buf[:n], addr)
		}
	}()

	v := &hy2Config{
		Enabled: true, Listen: "0.0.0.0", Port: 35424, ServerName: "example.com",
		Sources: []string{"192.0.2.2"}, Users: map[string]string{"lab-relay": strings.Repeat("a", 43)},
		TLS: tlsFiles{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})},
	}
	if err := v.validate(51820); err != nil {
		t.Fatal(err)
	}
	if err := v.validate(v.Port); err == nil {
		t.Fatal("WireGuard and HY2 must use distinct UDP ports")
	}
	rules := hostRules(configuration{HY2: []hy2Config{*v}})
	if !strings.Contains(rules, "ip saddr 192.0.2.2 udp dport 35424 accept\n") ||
		!strings.Contains(rules, "udp dport 35424 drop\n") {
		t.Fatalf("missing HY2 firewall rules: %s", rules)
	}
	dir := t.TempDir()
	_, err = run("nft", `table inet filter {
		chain bft_exit_input { comment "BFT Exit integration"; }
		chain bft_exit_forward { comment "BFT Exit integration"; }
		chain input { type filter hook input priority filter; policy drop; iifname "lo" accept; jump bft_exit_input; }
		chain forward { type filter hook forward priority filter; policy drop; jump bft_exit_forward; }
	}`, "-f", "-")
	if err != nil {
		t.Fatal(err)
	}
	if err := syncHostFirewall(configuration{HY2: []hy2Config{*v}, Port: 51820}); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cert, key := write("cert.pem", v.TLS.Cert), write("key.pem", v.TLS.Key)
	server, err := hy2CoreConfig(v, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	start := func(mode string, config []byte, ready string) {
		log := write(mode+".log", nil)
		file, err := os.OpenFile(log, os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(core, mode, "-c", write(mode+".json", config))
		cmd.Stdout, cmd.Stderr = file, file
		if err := cmd.Start(); err != nil {
			file.Close()
			t.Fatal(err)
		}
		_ = file.Close()
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if output, _ := os.ReadFile(log); bytes.Contains(output, []byte(ready)) {
				return
			}
		}
		output, _ := os.ReadFile(log)
		t.Fatalf("%s did not become ready: %s", mode, output)
	}
	start("server", server, "server up and running")
	if !hy2SocketListening(v) {
		t.Fatal("the real Core UDP socket was not found")
	}
	client, err := json.Marshal(map[string]any{
		"server":        fmt.Sprintf("127.0.0.1:%d", v.Port),
		"auth":          "lab-relay:" + v.Users["lab-relay"],
		"tls":           map[string]any{"sni": v.ServerName, "ca": cert, "insecure": false},
		"tcpForwarding": []map[string]string{{"listen": "127.0.0.1:35425", "remote": listener.Addr().String()}},
		"udpForwarding": []map[string]string{{"listen": "127.0.0.1:35426", "remote": packet.LocalAddr().String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	start("client", client, "UDP forwarding listening")
	for network, addr := range map[string]string{"tcp": "127.0.0.1:35425", "udp": "127.0.0.1:35426"} {
		conn, err := net.DialTimeout(network, addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		payload := []byte("exit " + network + " echo")
		reply := make([]byte, len(payload))
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(payload, reply) {
			t.Fatalf("%s echo: %q, %v", network, reply, err)
		}
	}
}
