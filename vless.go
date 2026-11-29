package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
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

type vlessConfig struct {
	Enabled bool     `json:"enabled"`
	Port    int      `json:"port"`
	Users   []string `json:"users,omitempty"`
}

func (v vlessConfig) validate() error {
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

func parseVLESS(form url.Values) (vlessConfig, error) {
	port, _ := strconv.Atoi(form.Get("vless-port"))
	next := vlessConfig{
		Enabled: form.Get("vless-enabled") == "on",
		Port:    port,
		Users:   strings.Fields(strings.ToLower(form.Get("vless-users"))),
	}
	return next, next.validate()
}

func vlessRuntimeConfig(dir string, v vlessConfig) ([]byte, []byte, error) {
	cert, err := os.ReadFile(filepath.Join(dir, "vless.crt"))
	if err != nil {
		return nil, nil, errors.New("请先安装 VLESS 证书 vless.crt")
	}
	key, err := os.ReadFile(filepath.Join(dir, "vless.key"))
	if err != nil {
		return nil, nil, errors.New("请先安装 VLESS 私钥 vless.key")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, nil, errors.New("VLESS 证书与私钥格式无效或无法配对")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, errors.New("VLESS 证书格式无效")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, nil, errors.New("VLESS 证书已过期或尚未生效")
	}

	users := make([]map[string]string, 0, len(v.Users))
	for _, id := range v.Users {
		users = append(users, map[string]string{"id": id})
	}
	data, err := json.Marshal(map[string]any{
		"log": map[string]string{"access": "none", "loglevel": "warning"},
		"inbounds": []map[string]any{{
			"listen": "0.0.0.0", "port": v.Port, "protocol": "vless",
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
	return data, pair.Certificate[0], err
}

func applyVLESS(dir string, v vlessConfig) error {
	activePath := filepath.Join(dir, "xray.json")
	previous, err := os.ReadFile(activePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !v.Enabled && previous == nil {
		return nil
	}
	if dir != defaultStateDir {
		return errors.New("VLESS 服务要求使用 /var/lib/bft-exit 状态目录")
	}
	if !v.Enabled {
		if _, err := run("systemctl", "", "stop", vlessUnit); err != nil {
			return err
		}
		if err := os.Remove(activePath); err != nil {
			return restoreVLESS(activePath, previous, err)
		}
		return nil
	}
	if err := v.validate(); err != nil {
		return err
	}
	data, leaf, err := vlessRuntimeConfig(dir, v)
	if err != nil {
		return err
	}
	if _, err := run("xray", string(data), "run", "-test", "-format", "json", "-config", "stdin:"); err != nil {
		return fmt.Errorf("预装 Xray 配置检查失败：%w", err)
	}
	if err := writePrivateFile(activePath, data); err != nil {
		return err
	}
	if _, err := run("systemctl", "", "restart", vlessUnit); err != nil {
		return restoreVLESS(activePath, previous, err)
	}
	if err := waitVLESS(v.Port, leaf); err != nil {
		return restoreVLESS(activePath, previous, err)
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

func waitVLESS(port int, leaf []byte) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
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
