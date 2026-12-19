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
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed deploy/hy2-core.sha256
var hy2Checksums string

const (
	legacyHY2ID = "legacy"
	hy2Unit     = "bft-exit-hy2.service"
	hy2Core     = "/usr/local/bin/bft-exit-hy2-core"
)

var (
	hy2User = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,48}$`)
	hy2Key  = regexp.MustCompile(`^[a-zA-Z0-9_-]{32,128}$`)
)

type hy2Config struct {
	ID         string            `json:"id"`
	Enabled    bool              `json:"enabled"`
	Listen     string            `json:"listen"`
	Port       int               `json:"port"`
	ServerName string            `json:"serverName"`
	Sources    []string          `json:"sources"`
	Users      map[string]string `json:"users"`
	UseShared  bool              `json:"useShared,omitempty"`
	TLS        tlsFiles          `json:"tls"`
}

func (v *hy2Config) validateNetwork(wgPort int) error {
	ip, err := netip.ParseAddr(v.Listen)
	if err != nil || !ip.Is4() || v.Port < 1024 || v.Port > 65535 || v.Port == wgPort {
		return errors.New("Use an IPv4 address and a UDP port from 1024 to 65535 distinct from the BFT port.")
	}
	if len(v.Sources) == 0 || len(v.Sources) > 64 {
		return errors.New("Set 1–64 relay source IPv4 addresses.")
	}
	for _, source := range v.Sources {
		if !validRelay(source) {
			return errors.New("Invalid relay source IPv4 address.")
		}
	}
	return nil
}

func (v hy2Config) resolveTLS(c configuration) (hy2Config, error) {
	if v.UseShared {
		if c.SharedTLS == nil {
			return v, errors.New("请先在证书管理中上传共享证书和私钥")
		}
		v.TLS = *c.SharedTLS
	}
	return v, v.validate(c.Port)
}

func (v *hy2Config) validate(wgPort int) error {
	if err := v.validateNetwork(wgPort); err != nil {
		return err
	}
	if len(v.Users) == 0 || len(v.Users) > 64 {
		return errors.New("Set 1–64 relay identities.")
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
	next.HY2 = slices.Clone(next.HY2)
	id := r.PostForm.Get("hy2-id")
	previous := findHY2(p.config.HY2, id)
	if previous == nil && (id != "" || action != "hy2-save") {
		return errors.New("HY2 listener not found. Refresh and try again.")
	}
	v := hy2Config{}
	if previous != nil {
		v = *previous
	} else {
		if !coreReady() {
			return errors.New("请先初始化 HY2")
		}
		v.ID = newUUID()
		v.Enabled = true
	}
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
		switch f.Get("tls-source") {
		case "shared":
			v.UseShared = true
			v.TLS = tlsFiles{}
		case "custom", "":
			files, err := uploadTLSFiles(r)
			if err != nil {
				return err
			}
			if len(files.Cert) != 0 {
				v.TLS = files
				v.UseShared = false
			} else if f.Get("tls-source") == "custom" && v.UseShared {
				return errors.New("请上传自定义证书和私钥")
			}
		default:
			return errors.New("Invalid TLS source")
		}
	case "hy2-start", "hy2-stop":
		v.Enabled = action == "hy2-start"
	}
	index := slices.IndexFunc(next.HY2, func(entry hy2Config) bool { return entry.ID == v.ID })
	var current *hy2Config
	if action == "hy2-delete" {
		next.HY2 = slices.Delete(next.HY2, index, index+1)
	} else {
		if action == "hy2-save" || v.Enabled {
			if _, err := v.resolveTLS(next); err != nil {
				return err
			}
		}
		if index < 0 {
			next.HY2 = append(next.HY2, v)
		} else {
			next.HY2[index] = v
		}
		current = &v
	}
	if err := validateHY2Layout(next.HY2, next.Port); err != nil {
		return err
	}
	err := p.commitConfig(next, func() error {
		if (current == nil || !current.Enabled) && (previous == nil || !previous.Enabled) {
			return nil
		}
		if err := applyHY2(p.stateDir, next, &v, current != nil && current.Enabled); err != nil {
			rollback := previous
			if rollback == nil {
				rollback = &v
			}
			return errors.Join(err, applyHY2(p.stateDir, p.config, rollback, previous != nil && previous.Enabled))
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

func findHY2(entries []hy2Config, id string) *hy2Config {
	for i := range entries {
		if entries[i].ID == id {
			return &entries[i]
		}
	}
	return nil
}

func validateHY2Layout(entries []hy2Config, wgPort int) error {
	if len(entries) > 16 {
		return errors.New("Up to 16 HY2 listeners are supported.")
	}
	ids := make(map[string]bool, len(entries))
	ports := map[int]bool{wgPort: true}
	for _, v := range entries {
		if (v.ID != legacyHY2ID && !uuidPattern.MatchString(v.ID)) || ids[v.ID] {
			return errors.New("Invalid or duplicate HY2 listener identity.")
		}
		if ports[v.Port] {
			return errors.New("Each HY2 and BFT listener requires a distinct UDP port.")
		}
		ids[v.ID], ports[v.Port] = true, true
	}
	return nil
}

func (v *hy2Config) unit() string {
	if v.ID == legacyHY2ID {
		return hy2Unit
	}
	return "bft-exit-hy2@" + v.ID + ".service"
}

func (v *hy2Config) runtimeBase(dir string) string {
	if v.ID == legacyHY2ID {
		return filepath.Join(dir, "hy2")
	}
	return filepath.Join(dir, "hy2-"+v.ID)
}

func hy2Enabled(c configuration) bool {
	return slices.ContainsFunc(c.HY2, func(entry hy2Config) bool { return entry.Enabled })
}

func (p *panel) copyHY2Credential(w http.ResponseWriter, id, name string) {
	if entry := findHY2(p.config.HY2, id); entry != nil {
		if key, exists := entry.Users[name]; exists {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprint(w, name, ":", key)
			return
		}
	}
	http.Error(w, "Relay identity not found.", http.StatusNotFound)
}

func startEnabledHY2(dir string, c configuration) error {
	var result error
	for _, entry := range c.HY2 {
		if entry.Enabled {
			result = errors.Join(result, applyHY2(dir, c, &entry, true))
		}
	}
	return result
}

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

func applyHY2(dir string, c configuration, v *hy2Config, enabled bool) error {
	if dir != defaultStateDir {
		return errors.New("HY2 requires the standard BFT Exit state directory.")
	}
	if enabled {
		resolved, err := v.resolveTLS(c)
		if err != nil {
			return err
		}
		v = &resolved
		if err := verifyHY2Core(); err != nil {
			return err
		}
	}
	// Stop the old process before changing its port or source allowlist.
	if _, err := run("systemctl", "", "stop", v.unit()); err != nil {
		return errors.New("Could not stop the HY2 service.")
	}
	if err := syncHostFirewall(c); err != nil {
		return err
	}
	base := v.runtimeBase(dir)
	path, cert, key := base+".json", base+".crt", base+".key"
	if !enabled {
		return errors.Join(removeInstalledFile(path), removeInstalledFile(cert), removeInstalledFile(key))
	}
	if sockets, err := run("ss", "", "-H", "-uln", "sport", "=", ":"+strconv.Itoa(v.Port)); err != nil || strings.TrimSpace(sockets) != "" {
		return errors.New("Could not reserve the HY2 UDP port. Check for another listener.")
	}
	credentials := "/run/credentials/" + v.unit() + "/"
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
	if _, err := run("systemctl", "", "start", v.unit()); err != nil {
		return errors.New("Could not start HY2. Check the Core installation and the service journal.")
	}
	for limit := time.Now().Add(2 * time.Second); time.Now().Before(limit); time.Sleep(100 * time.Millisecond) {
		if hy2Listening(v) {
			return nil
		}
	}
	_, err = run("systemctl", "", "stop", v.unit())
	return errors.Join(fmt.Errorf("HY2 did not start listening on UDP %d. Check its service journal.", v.Port), err)
}

func hy2Listening(v *hy2Config) bool {
	if _, err := run("systemctl", "", "is-active", "--quiet", v.unit()); err != nil {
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
