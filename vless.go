package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const defaultStateDir = "/var/lib/bft-exit"
const vlessUnit = "bft-exit-vless.service"
const defaultVLESSPort = 8443

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type tlsFiles struct {
	Cert []byte `json:"cert"`
	Key  []byte `json:"key"`
}

type vlessConfig struct {
	RelayIPv4 string   `json:"relayIPv4,omitempty"`
	UseShared bool     `json:"useShared,omitempty"`
	ID        string   `json:"id,omitempty"`
	Name      string   `json:"name,omitempty"`
	Enabled   bool     `json:"enabled"`
	Port      int      `json:"port"`
	Users     []string `json:"users,omitempty"`
	Listen    string   `json:"listen,omitempty"`
	Cert      []byte   `json:"cert,omitempty"`
	Key       []byte   `json:"key,omitempty"`
}

func (v vlessConfig) validate() error {
	if v.RelayIPv4 != "" && !validRelay(v.RelayIPv4) {
		return errors.New("中转来源须为有效 IPv4 地址")
	}
	if v.Listen != "" {
		addr, err := netip.ParseAddr(v.Listen)
		if err != nil || !addr.Is4() {
			return errors.New("普通入站监听地址须为 IPv4")
		}
	}
	if v.Port < 1024 || v.Port > 65535 {
		return errors.New("VLESS TCP 端口须在 1024–65535 之间")
	}
	if len(v.Users) > 64 || (v.Enabled && len(v.Users) == 0) {
		return errors.New("启用 VLESS 须登记 1–64 个中转 UUID")
	}
	seen := make(map[string]bool, len(v.Users))
	for _, id := range v.Users {
		if !uuidPattern.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" || seen[id] {
			return errors.New("VLESS UUID 格式无效或重复")
		}
		seen[id] = true
	}
	return nil
}

func validateVLESS(entries []vlessConfig) error {
	if len(entries) > 64 {
		return errors.New("最多可添加 64 个普通入站")
	}
	ids := make(map[string]bool)
	for i, v := range entries {
		if !uuidPattern.MatchString(v.ID) || ids[v.ID] || v.Name == "" || len([]rune(v.Name)) > 48 {
			return errors.New("普通入站标识无效或名称须为 1–48 个字符")
		}
		ids[v.ID] = true
		if err := v.validate(); err != nil {
			return err
		}
		for _, other := range entries[:i] {
			a, b := v.ListenAddress(), other.ListenAddress()
			if v.Port == other.Port && (a == b || a == "0.0.0.0" || b == "0.0.0.0") {
				return fmt.Errorf("%s 与 %s 的监听地址和端口冲突", v.Name, other.Name)
			}
		}
	}
	return nil
}

func combinedVLESSConfig(dir string, entries []vlessConfig) ([]byte, [][]byte, error) {
	var config map[string]json.RawMessage
	var listeners []json.RawMessage
	var leaves [][]byte
	for _, entry := range entries {
		data, leaf, err := vlessRuntimeConfig(dir, entry)
		if err != nil {
			return nil, nil, fmt.Errorf("%s：%w", entry.Name, err)
		}
		if err := json.Unmarshal(data, &config); err != nil {
			return nil, nil, err
		}
		var inbound []json.RawMessage
		if err := json.Unmarshal(config["inbounds"], &inbound); err != nil {
			return nil, nil, err
		}
		listeners = append(listeners, inbound...)
		leaves = append(leaves, leaf)
	}
	encoded, err := json.Marshal(listeners)
	if err != nil {
		return nil, nil, err
	}
	config["inbounds"] = encoded
	data, err := json.Marshal(config)
	return data, leaves, err
}

func vlessRuntimeConfig(dir string, v vlessConfig) ([]byte, []byte, error) {
	cert, key := v.Cert, v.Key
	var err error
	if len(cert) == 0 {
		cert, err = os.ReadFile(filepath.Join(dir, "vless.crt"))
		if err != nil {
			return nil, nil, errors.New("请先安装 VLESS 证书 vless.crt")
		}
		key, err = os.ReadFile(filepath.Join(dir, "vless.key"))
		if err != nil {
			return nil, nil, errors.New("请先安装 VLESS 私钥 vless.key")
		}
	}
	leaf, err := checkTLSFiles(tlsFiles{Cert: cert, Key: key})
	if err != nil {
		return nil, nil, err
	}

	users := make([]map[string]string, 0, len(v.Users))
	for _, id := range v.Users {
		users = append(users, map[string]string{"id": id})
	}
	data, err := json.Marshal(map[string]any{
		"log": map[string]string{"access": "none", "loglevel": "warning"},
		"inbounds": []map[string]any{{
			"listen": v.ListenAddress(), "port": v.Port, "protocol": "vless",
			"settings": map[string]any{"clients": users, "decryption": "none"},
			"streamSettings": map[string]any{
				"network": "tcp", "security": "tls",
				"tlsSettings": map[string]any{
					"minVersion": "1.2",
					"certificates": []map[string][]string{{
						"certificate": strings.Split(strings.TrimSpace(string(cert)), "\n"),
						"key":         strings.Split(strings.TrimSpace(string(key)), "\n"),
					}},
				},
			},
		}},
		"outbounds": []map[string]string{
			{"protocol": "freedom", "tag": "internet"},
			{"protocol": "blackhole", "tag": "blocked"},
		},
		"routing": map[string]any{
			"domainStrategy": "IPOnDemand",
			"rules": []map[string]any{{
				"type": "field", "outboundTag": "blocked",
				"ip": []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
					"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
					"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"},
			}},
		},
	})
	return data, leaf.Raw, err
}

func checkTLSFiles(files tlsFiles) (*x509.Certificate, error) {
	cert, key := files.Cert, files.Key
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("VLESS 证书与私钥格式无效或无法配对")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, errors.New("VLESS 证书格式无效")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("VLESS 证书已过期或尚未生效")
	}

	return leaf, nil
}

func (v vlessConfig) withShared(files *tlsFiles) (vlessConfig, error) {
	if v.UseShared {
		if files == nil {
			return v, errors.New("请先在证书管理中上传共享证书和私钥")
		}
		v.Cert, v.Key = files.Cert, files.Key
	}
	return v, nil
}

func (v vlessConfig) ListenAddress() string {
	if v.Listen == "" {
		return "0.0.0.0"
	}
	return v.Listen
}

func checkXrayConfig(data []byte) error {
	if _, err := run("xray", string(data), "run", "-test", "-format", "json", "-config", "stdin:"); err != nil {
		return fmt.Errorf("预装 Xray 配置检查失败：%w", err)
	}
	return nil
}

func applyVLESS(dir string, entries []vlessConfig, shared *tlsFiles) error {
	var active []vlessConfig
	for _, v := range entries {
		if v.Enabled {
			entry, err := v.withShared(shared)
			if err != nil {
				return fmt.Errorf("%s：%w", v.Name, err)
			}
			active = append(active, entry)
		}
	}
	activePath := filepath.Join(dir, "xray.json")
	previous, err := os.ReadFile(activePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(active) == 0 && previous == nil {
		return nil
	}
	if dir != defaultStateDir {
		return errors.New("VLESS 服务要求使用 /var/lib/bft-exit 状态目录")
	}
	if len(active) == 0 {
		if _, err := run("systemctl", "", "stop", vlessUnit); err != nil {
			return err
		}
		if err := os.Remove(activePath); err != nil {
			return restoreVLESS(activePath, previous, err)
		}
		return nil
	}
	data, leaves, err := combinedVLESSConfig(dir, active)
	if err != nil {
		return err
	}
	if err := checkXrayConfig(data); err != nil {
		return err
	}
	if err := writePrivateFile(activePath, data); err != nil {
		return err
	}
	if _, err := run("systemctl", "", "restart", vlessUnit); err != nil {
		return restoreVLESS(activePath, previous, err)
	}
	for i, entry := range active {
		if err := waitVLESS(entry, leaves[i]); err != nil {
			return restoreVLESS(activePath, previous, fmt.Errorf("%s：%w", entry.Name, err))
		}
	}
	return nil
}

func restoreVLESS(path string, previous []byte, cause error) error {
	if previous == nil {
		_, stopErr := run("systemctl", "", "stop", vlessUnit)
		removeErr := os.Remove(path)
		return errors.Join(cause, stopErr, removeErr)
	}
	if err := writePrivateFile(path, previous); err != nil {
		_, stopErr := run("systemctl", "", "stop", vlessUnit)
		return errors.Join(cause, err, stopErr)
	}
	_, err := run("systemctl", "", "restart", vlessUnit)
	return errors.Join(cause, err)
}

func waitVLESS(v vlessConfig, leaf []byte) error {
	host := v.ListenAddress()
	if host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(v.Port))
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Probe the local listener using the exact certificate we just applied.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, leaf) {
				return errors.New("unexpected local listener certificate")
			}
			return nil
		},
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 200 * time.Millisecond}, "tcp4", addr, cfg)
		if err == nil {
			conn.Close()
			if _, err = run("systemctl", "", "is-active", "--quiet", vlessUnit); err == nil {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("VLESS 未在指定端口启动 TLS 监听，请检查端口和服务状态")
}
