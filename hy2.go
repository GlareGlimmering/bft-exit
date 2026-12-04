package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed deploy/hy2-core.sha256
var hy2Checksums string

const (
	hy2Unit = "bft-exit-hy2.service"
	hy2Core = "/usr/local/bin/bft-exit-hy2-core"
)

var (
	hy2User = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,48}$`)
	hy2Key  = regexp.MustCompile(`^[a-zA-Z0-9_-]{32,128}$`)
)

type hy2Config struct {
	Enabled    bool              `json:"enabled"`
	Listen     string            `json:"listen"`
	Port       int               `json:"port"`
	ServerName string            `json:"serverName"`
	Sources    []string          `json:"sources"`
	Users      map[string]string `json:"users"`
	TLS        tlsFiles          `json:"tls"`
}

func (v *hy2Config) validate(wgPort int) error {
	if v == nil {
		return nil
	}
	ip, err := netip.ParseAddr(v.Listen)
	if err != nil || !ip.Is4() || v.Port < 1024 || v.Port > 65535 || v.Port == wgPort {
		return errors.New("Use an IPv4 address and a UDP port from 1024 to 65535 distinct from the WireGuard port.")
	}
	if len(v.Sources) == 0 || len(v.Sources) > 64 || len(v.Users) == 0 || len(v.Users) > 64 {
		return errors.New("Set 1–64 relay source IPv4 addresses and 1–64 relay identities.")
	}
	for _, source := range v.Sources {
		if !validRelay(source) {
			return errors.New("Invalid relay source IPv4 address.")
		}
	}
	keys := make(map[string]bool, len(v.Users))
	for username, key := range v.Users {
		if !hy2User.MatchString(username) || !hy2Key.MatchString(key) || keys[key] {
			return errors.New("Use a valid identity and a distinct random URL-safe key of 32–128 characters for each relay.")
		}
		keys[key] = true
	}
	leaf, err := checkTLSFiles(v.TLS)
	if err != nil {
		return errors.New("The HY2 certificate and private key must match and be valid now.")
	}
	if _, err := netip.ParseAddr(v.ServerName); v.ServerName == "" || err == nil || leaf.VerifyHostname(v.ServerName) != nil {
		return errors.New("The certificate must cover the configured DNS name.")
	}
	return nil
}

func (p *panel) changeHY2(r *http.Request, action string) error {
	next := p.config
	previous := p.config
	v := hy2Config{}
	if previous.HY2 != nil {
		v = *previous.HY2
	}
	next.HY2 = &v
	switch action {
	case "hy2-save":
		f := r.PostForm
		v.Listen = strings.TrimSpace(f.Get("hy2-listen"))
		v.Port, _ = strconv.Atoi(f.Get("hy2-port"))
		v.ServerName = strings.TrimSpace(f.Get("hy2-name"))
		v.Sources = strings.Fields(f.Get("hy2-sources"))
		if identities := strings.TrimSpace(f.Get("hy2-identities")); identities != "" {
			users, err := mergeHY2Users(v.Users, identities, f.Get("hy2-replace-identities") == "1")
			if err != nil {
				return err
			}
			v.Users = users
		}
		files, err := uploadTLSFiles(r)
		if err != nil {
			return err
		}
		if len(files.Cert) != 0 {
			v.TLS = files
		}
	case "hy2-start", "hy2-stop", "hy2-delete":
		if previous.HY2 == nil {
			return errors.New("Save an HY2 listener first.")
		}
		v.Enabled = action == "hy2-start"
		if action == "hy2-delete" {
			next.HY2 = nil
		}
	}
	if err := next.HY2.validate(next.Port); err != nil {
		return err
	}
	err := p.commitConfig(next, func() error {
		if !hy2Enabled(next) && !hy2Enabled(previous) {
			return nil
		}
		if err := applyHY2(p.stateDir, next); err != nil {
			return errors.Join(err, applyHY2(p.stateDir, previous))
		}
		return nil
	})
	if err == nil {
		p.hy2Err = ""
	}
	return err
}

func mergeHY2Users(existing map[string]string, input string, replace bool) (map[string]string, error) {
	users := make(map[string]string)
	if !replace {
		maps.Copy(users, existing)
	}
	for _, line := range strings.Split(input, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, key, found := strings.Cut(line, ":")
		if !found || !hy2User.MatchString(name) || !hy2Key.MatchString(key) {
			return nil, errors.New("Enter one valid relay identity and key per line as username:key.")
		}
		if _, exists := users[name]; exists {
			return nil, errors.New("This relay identity is already listed. Choose a different name or replace the credential list.")
		}
		users[name] = key
	}
	return users, nil
}

func hy2Enabled(c configuration) bool { return c.HY2 != nil && c.HY2.Enabled }

func verifyHY2Core() error {
	asset := "bft-core-linux-" + runtime.GOARCH
	for _, line := range strings.Split(hy2Checksums, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != asset {
			continue
		}
		core, err := os.Open(hy2Core)
		if err != nil {
			return errors.New("Install the paired BFT Core with install.sh --with-hy2.")
		}
		defer core.Close()
		hash := sha256.New()
		if _, err := io.Copy(hash, core); err != nil || fmt.Sprintf("%x", hash.Sum(nil)) != fields[0] {
			return errors.New("The installed HY2 Core does not match the release checksum.")
		}
		return nil
	}
	return errors.New("No paired HY2 Core is available for this architecture.")
}

func hy2CoreConfig(v *hy2Config, cert, key string) ([]byte, error) {
	// Keep private services and cloud metadata outside the relay's reachable destinations.
	excluded := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	rules := make([]string, 0, len(excluded))
	for _, prefix := range excluded {
		rules = append(rules, "reject("+prefix+")")
	}
	return json.Marshal(map[string]any{
		"listen": net.JoinHostPort(v.Listen, strconv.Itoa(v.Port)),
		"tls":    map[string]string{"cert": cert, "key": key, "sniGuard": "strict"},
		"auth":   map[string]any{"type": "userpass", "userpass": v.Users},
		"acl":    map[string]any{"inline": rules},
	})
}

func applyHY2(dir string, c configuration) error {
	if dir != defaultStateDir {
		return errors.New("HY2 requires the standard BFT Exit state directory.")
	}
	if hy2Enabled(c) {
		if err := verifyHY2Core(); err != nil {
			return err
		}
	}
	// Stop the old process before changing its port or source allowlist.
	if _, err := run("systemctl", "", "stop", hy2Unit); err != nil {
		return errors.New("Could not stop the HY2 service.")
	}
	if err := syncHostFirewall(c); err != nil {
		return err
	}
	path := filepath.Join(dir, "hy2.json")
	cert := filepath.Join(dir, "hy2.crt")
	key := filepath.Join(dir, "hy2.key")
	if !hy2Enabled(c) {
		return errors.Join(removeInstalledFile(path), removeInstalledFile(cert), removeInstalledFile(key))
	}
	v := c.HY2
	if sockets, err := run("ss", "", "-H", "-uln", "sport", "=", ":"+strconv.Itoa(v.Port)); err != nil || strings.TrimSpace(sockets) != "" {
		return errors.New("Could not reserve the HY2 UDP port. Check for another listener.")
	}
	const credentials = "/run/credentials/bft-exit-hy2.service/"
	data, err := hy2CoreConfig(v, credentials+"server.crt", credentials+"server.key")
	if err != nil {
		return err
	}
	for _, file := range []struct {
		name string
		data []byte
	}{{path, data}, {cert, v.TLS.Cert}, {key, v.TLS.Key}} {
		if err := writePrivateFile(file.name, file.data); err != nil {
			return err
		}
	}
	if _, err := run("systemctl", "", "start", hy2Unit); err != nil {
		return errors.New("Could not start HY2. Check the Core installation and the service journal.")
	}
	for limit := time.Now().Add(2 * time.Second); time.Now().Before(limit); time.Sleep(100 * time.Millisecond) {
		if hy2Listening(v) {
			return nil
		}
	}
	_, err = run("systemctl", "", "stop", hy2Unit)
	return errors.Join(fmt.Errorf("HY2 did not start listening on UDP %d. Check its service journal.", v.Port), err)
}

func hy2Listening(v *hy2Config) bool {
	if _, err := run("systemctl", "", "is-active", "--quiet", hy2Unit); err != nil {
		return false
	}
	return hy2SocketListening(v)
}

func hy2SocketListening(v *hy2Config) bool {
	output, err := run("ss", "", "-H", "-4", "-uln", "sport", "=", ":"+strconv.Itoa(v.Port))
	if err != nil {
		return false
	}
	address := net.JoinHostPort(v.Listen, strconv.Itoa(v.Port))
	for _, line := range strings.Split(output, "\n") {
		if fields := strings.Fields(line); len(fields) >= 5 && fields[3] == address {
			return true
		}
	}
	return false
}
