package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const interfaceName = "bft-exit"

var validInterface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

type configuration struct {
	PublicHost string        `json:"publicHost,omitempty"`
	PublicPort int           `json:"publicPort,omitempty"`
	HY2        []hy2Config   `json:"hy2Inbounds,omitempty"`
	Enabled    bool          `json:"enabled"`
	Port       int           `json:"port"`
	Relay      string        `json:"relay"`
	WAN        string        `json:"wan"`
	Address    string        `json:"address"`
	Peers      []peer        `json:"peers"`
	VLESS      []vlessConfig `json:"ordinaryInbounds,omitempty"`
	SharedTLS  *tlsFiles     `json:"sharedTLS,omitempty"`
	Listen     string        `json:"listen,omitempty"`
	WGKey      string        `json:"wgKey,omitempty"`
}

type peer struct {
	Shaped   string `json:"shapedSources,omitempty"`
	Name     string `json:"name"`
	Key      string `json:"key"`
	Address  string `json:"address"`
	Sources  string `json:"sources,omitempty"`
	Relay    string `json:"relay,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

func (p peer) Enabled() bool { return !p.Disabled }

func (p peer) SourceCIDRs() []string { return strings.Fields(p.Sources) }

func (c configuration) activePeers() []peer {
	return slices.DeleteFunc(slices.Clone(c.Peers), func(p peer) bool { return p.Disabled })
}

func (c configuration) RelayFor(p peer) string {
	if p.Relay != "" {
		return p.Relay
	}
	return c.Relay
}

func (c configuration) relaySources() []string {
	var sources []string
	for _, p := range c.activePeers() {
		relay := c.RelayFor(p)
		if relay != "" && !slices.Contains(sources, relay) {
			sources = append(sources, relay)
		}
	}
	return sources
}

func validRelay(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast()
}

func hostSources(p peer) []string {
	return append([]string{p.Address + "/32"}, strings.Fields(p.Sources)...)
}

func validate(c configuration, ownKey string) error {
	if c.Listen != "" {
		addr, err := netip.ParseAddr(c.Listen)
		if err != nil || !addr.Is4() {
			return errors.New("BFT 监听地址须为 IPv4")
		}
	}
	tunnel, err := netip.ParsePrefix(c.Address)
	if err != nil || !tunnel.Addr().Is4() || !tunnel.Addr().IsPrivate() ||
		tunnel.Bits() < 24 || tunnel.Bits() > 30 || !usable(tunnel, tunnel.Addr()) {
		return errors.New("入口地址须为私有 IPv4 主机地址，前缀长度为 /24 至 /30")
	}
	if c.Port < 1024 || c.Port > 65535 {
		return errors.New("监听端口须在 1024–65535 之间")
	}
	if c.WAN != "" && (!validInterface.MatchString(c.WAN) || c.WAN == "lo" || c.WAN == interfaceName) {
		return errors.New("出口网卡名称无效")
	}
	if c.Relay != "" && !validRelay(c.Relay) {
		return errors.New("请输入中转机的实际 IPv4 来源地址")
	}
	if c.Enabled && c.WAN == "" {
		return errors.New("启用前须填写出口网卡")
	}
	keys := map[string]bool{ownKey: true}
	addresses := map[netip.Addr]bool{tunnel.Addr(): true}
	if len(c.Peers) > 128 {
		return errors.New("最多可登记 128 个 Peer")
	}
	for _, p := range c.Peers {
		if relay := c.RelayFor(p); (c.Enabled || relay != "") && !validRelay(relay) {
			return errors.New("请输入 Peer 的中转来源 IPv4")
		}
		if p.Name == "" || len([]rune(p.Name)) > 48 {
			return errors.New("Peer 名称须为 1–48 个字符")
		}
		key, err := base64.StdEncoding.Strict().DecodeString(p.Key)
		// ECDH rejects small-order public keys during key agreement. A fixed
		// validation key here never participates in a tunnel.
		if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != p.Key {
			return fmt.Errorf("%s：公钥格式无效", p.Name)
		}
		if keys[p.Key] {
			if p.Key == ownKey {
				return fmt.Errorf("%s：请填写 BFT Local 的公钥", p.Name)
			}
			return fmt.Errorf("%s：该公钥已绑定到一个 Peer，请编辑原 Peer 的源 IPv4 CIDR 添加设备", p.Name)
		}
		public, _ := ecdh.X25519().NewPublicKey(key)
		check, _ := ecdh.X25519().NewPrivateKey(make([]byte, 32))
		if _, err := check.ECDH(public); err != nil {
			return fmt.Errorf("%s：公钥无效", p.Name)
		}
		keys[p.Key] = true
		addr, err := netip.ParseAddr(p.Address)
		if err != nil || !usable(tunnel, addr) {
			return fmt.Errorf("%s：隧道地址须位于入口子网的可用地址范围", p.Name)
		}
		seen := map[string]bool{}
		for _, selected := range strings.Fields(p.Shaped) {
			if seen[selected] || !slices.Contains(p.SourceCIDRs(), selected) {
				return errors.New("请选择此 Peer 已登记的设备地址进行下行整形")
			}
			seen[selected] = true
		}
		sources := hostSources(p)
		if len(sources) > 33 {
			return fmt.Errorf("%s：最多可登记 32 个额外源地址", p.Name)
		}
		for i, source := range sources {
			allow, err := netip.ParsePrefix(source)
			if err != nil || !allow.Addr().Is4() || !allow.Addr().IsPrivate() || allow.Bits() != 32 ||
				addresses[allow.Addr()] || (i > 0 && tunnel.Contains(allow.Addr())) {
				return fmt.Errorf("%s：额外源地址须为隧道子网之外的私有 IPv4 /32，各 Peer 地址不得重复", p.Name)
			}
			addresses[allow.Addr()] = true
		}
	}
	return nil
}

func usable(prefix netip.Prefix, addr netip.Addr) bool {
	if !prefix.Contains(addr) || addr == prefix.Masked().Addr() {
		return false
	}
	octets := addr.As4()
	mask := byte((1 << (32 - prefix.Bits())) - 1)
	return octets[3]&mask != mask
}

func writeConfig(dir string, c configuration) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFile(filepath.Join(dir, "config.json"), append(data, '\n'))
}

func writePrivateFile(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".config-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func loadConfig(dir string) (configuration, error) {
	var c struct {
		configuration
		Legacy    vlessConfig `json:"vless"`
		LegacyHY2 *hy2Config  `json:"hy2Inbound"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return c.configuration, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c.configuration, err
	}
	if len(c.VLESS) == 0 && len(c.Legacy.Users) > 0 {
		c.Legacy.ID = c.Legacy.Users[0]
		c.Legacy.Name = "普通入站"
		c.VLESS = []vlessConfig{c.Legacy}
	}
	if len(c.HY2) == 0 && c.LegacyHY2 != nil {
		c.LegacyHY2.ID = legacyHY2ID
		c.HY2 = []hy2Config{*c.LegacyHY2}
	}
	return c.configuration, errors.Join(validateVLESS(c.VLESS), validateHY2Layout(c.HY2, c.Port))
}

func initState(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	admin := make([]byte, 32)
	if _, err := rand.Read(admin); err != nil {
		return err
	}
	for name, value := range map[string]string{
		"admin.key":     base64.RawURLEncoding.EncodeToString(admin),
		"wireguard.key": base64.StdEncoding.EncodeToString(private.Bytes()),
	} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(f, value); err != nil {
			f.Close()
			os.Remove(f.Name())
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); errors.Is(err, os.ErrNotExist) {
		address, err := newTunnelAddress()
		if err != nil {
			return err
		}
		return writeConfig(dir, configuration{
			Port: 51820, Address: address,
		})
	} else {
		return err
	}
}
