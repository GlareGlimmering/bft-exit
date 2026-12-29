package main

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func (p *panel) wireguardIdentity(c configuration) (network, string, error) {
	if c.WGKey == "" {
		return p.original, p.originalPublic, nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(c.WGKey)
	if err != nil {
		return network{}, "", errors.New("WireGuard 私钥格式无效")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return network{}, "", errors.New("WireGuard 私钥格式无效")
	}
	return network{privateKey: c.WGKey}, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func uploaded(r *http.Request, name string) ([]byte, error) {
	if r.MultipartForm == nil || len(r.MultipartForm.File[name]) == 0 {
		return nil, nil
	}
	file, _, err := r.FormFile(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 48<<10+1))
	if err != nil || len(data) == 0 || len(data) > 48<<10 {
		return nil, errors.New("PEM 文件须为 1–48 KiB")
	}
	return data, nil
}

func (p *panel) saveVLESS(r *http.Request) error {
	form := r.PostForm
	next := p.config
	next.VLESS = slices.Clone(next.VLESS)
	id := form.Get("inbound-id")
	index := vlessIndex(next.VLESS, id)
	v := vlessConfig{Enabled: true}
	if index >= 0 {
		v = next.VLESS[index]
	} else if id != "" {
		return errors.New("入站已变更，请刷新页面")
	}
	if index < 0 && !toolsPresent("xray") {
		return errors.New("请先初始化 Xray")
	}
	v.Name = strings.TrimSpace(form.Get("vless-name"))
	v.RelayIPv4 = strings.TrimSpace(form.Get("vless-relay"))
	if !validRelay(v.RelayIPv4) {
		return errors.New("请填写中转机的来源 IPv4")
	}
	v.Listen = strings.TrimSpace(form.Get("vless-listen"))
	v.Port, _ = strconv.Atoi(form.Get("vless-port"))
	if len(v.Users) == 0 || form.Get("rotate-uuid") == "1" {
		uuid, proof := form.Get("candidate-uuid"), form.Get("candidate-proof")
		if !uuidPattern.MatchString(uuid) || !hmac.Equal([]byte(proof), []byte(p.uuidProof(uuid))) {
			return errors.New("UUID 校验已失效，请刷新页面")
		}
		users := append([]string(nil), v.Users...)
		if len(users) == 0 {
			users = append(users, uuid)
		} else {
			users[0] = uuid
		}
		v.Users = users
	}
	switch form.Get("tls-source") {
	case "shared":
		if next.SharedTLS == nil {
			return errors.New("请先在证书管理中上传共享证书和私钥")
		}
		v.UseShared = true
	case "custom":
		files, err := uploadTLSFiles(r)
		if err != nil {
			return err
		}
		if len(files.Cert) > 0 {
			v.Cert, v.Key = files.Cert, files.Key
		}
		if len(v.Cert) == 0 {
			return errors.New("请上传此入站的证书和私钥")
		}
		v.UseShared = false
	case "legacy":
		if index < 0 || v.UseShared || len(v.Cert) > 0 {
			return errors.New("请选择证书来源")
		}
	default:
		return errors.New("请选择证书来源")
	}
	if !v.Enabled {
		if err := v.validate(); err != nil {
			return err
		}
		entry, err := v.withShared(next.SharedTLS)
		if err != nil {
			return err
		}
		data, _, err := vlessRuntimeConfig(p.stateDir, entry)
		if err != nil {
			return err
		}
		if err := checkXrayConfig(data); err != nil {
			return err
		}
	}
	if index < 0 {
		v.ID = v.Users[0]
		next.VLESS = append(next.VLESS, v)
	} else {
		next.VLESS[index] = v
	}
	return p.applyConfig(next, true)
}

func uploadTLSFiles(r *http.Request) (tlsFiles, error) {
	cert, err := uploaded(r, "vless-cert")
	if err != nil {
		return tlsFiles{}, err
	}
	key, err := uploaded(r, "vless-key")
	if err != nil {
		return tlsFiles{}, err
	}
	if (len(cert) == 0) != (len(key) == 0) {
		return tlsFiles{}, errors.New("请同时上传证书和私钥")
	}
	return tlsFiles{Cert: cert, Key: key}, nil
}

func (p *panel) saveSharedTLS(r *http.Request) error {
	files, err := uploadTLSFiles(r)
	if err != nil {
		return err
	}
	if len(files.Cert) == 0 {
		return errors.New("请上传共享证书和私钥")
	}
	if _, err := checkTLSFiles(files); err != nil {
		return err
	}
	next := p.config
	next.SharedTLS = &files
	var listeners []hy2Config
	for _, v := range next.HY2 {
		if !v.UseShared {
			continue
		}
		if _, err := v.resolveTLS(next); err != nil {
			return fmt.Errorf("HY2 UDP %d: %w", v.Port, err)
		}
		if v.Enabled {
			listeners = append(listeners, v)
		}
	}
	return p.commitConfig(next, func() error {
		rollback := func(count int, cause error) error {
			for i := count - 1; i >= 0; i-- {
				cause = errors.Join(cause, applyHY2(p.stateDir, p.config, &listeners[i], true))
			}
			return cause
		}
		for i := range listeners {
			if err := applyHY2(p.stateDir, next, &listeners[i], true); err != nil {
				return rollback(i+1, err)
			}
		}
		for _, v := range next.VLESS {
			if v.Enabled && v.UseShared {
				if err := applyVLESS(p.stateDir, next.VLESS, next.SharedTLS); err != nil {
					return rollback(len(listeners), err)
				}
				p.vlessErr = ""
				break
			}
		}
		return nil
	})
}

func (p *panel) uuidProof(uuid string) string {
	return p.sign("vless-uuid-"+strconv.FormatUint(p.revision, 10), uuid)
}

func newUUID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return ""
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func nextPeerAddress(c configuration, key string) string {
	subnet, err := netip.ParsePrefix(c.Address)
	if err != nil {
		return ""
	}
	var available []string
	used := map[string]bool{subnet.Addr().String(): true}
	for _, p := range c.Peers {
		used[p.Address] = true
	}
	for addr := subnet.Masked().Addr().Next(); usable(subnet, addr); addr = addr.Next() {
		if !used[addr.String()] {
			available = append(available, addr.String())
		}
	}
	if len(available) == 0 {
		return ""
	}
	// Spread independent routes across the subnet instead of always assigning .2.
	sum := sha256.Sum256([]byte(key))
	return available[int(sum[0])%len(available)]
}

func (p *panel) saveWireGuard(r *http.Request, action string) error {
	form := r.PostForm
	next := p.config
	next.Peers = append([]peer(nil), next.Peers...)
	if action == "wg-save" {
		next.Port, _ = strconv.Atoi(form.Get("port"))
		if err := validateHY2Layout(next.HY2, next.Port); err != nil {
			return err
		}
	}
	switch action {
	case "wg-peer":
		old := form.Get("old-key")
		index := -1
		address := ""
		if old == "" {
			address = nextPeerAddress(next, strings.TrimSpace(form.Get("key")))
		} else {
			index = peerIndex(next.Peers, old)
			if index < 0 {
				return errors.New("Peer 已变更，请刷新")
			}
			address = next.Peers[index].Address
			if form.Has("tunnel-ip") {
				address = strings.TrimSpace(form.Get("tunnel-ip"))
				if address == "" {
					return errors.New("请填写隧道 IPv4")
				}
			}
		}
		relay := strings.TrimSpace(form.Get("relay"))
		if !validRelay(relay) {
			return errors.New("请输入 Peer 的中转来源 IPv4")
		}
		name := strings.TrimSpace(form.Get("name"))
		if name == "" {
			name = "Peer " + address
		}
		entry := peer{Name: name, Address: address, Key: strings.TrimSpace(form.Get("key")),
			Sources: strings.Join(strings.Fields(form.Get("sources")), " "), Relay: relay,
			Shaped: strings.Join(form["shape"], " ")}
		if index >= 0 && !form.Has("shaping-form") && !form.Has("shape") {
			entry.Shaped = next.Peers[index].Shaped
		}
		if index < 0 {
			if next.WAN == "" {
				next.WAN = defaultIPv4Uplink()
				if next.WAN == "" {
					return errors.New("无法检测出口网卡，请先配置服务器的 IPv4 默认路由")
				}
			}
			next.Peers = append(next.Peers, entry)
		} else {
			entry.Disabled = next.Peers[index].Disabled
			next.Peers[index] = entry
		}
	case "wg-remove":
		index := peerIndex(next.Peers, form.Get("old-key"))
		if index < 0 {
			return errors.New("Peer 已变更，请刷新")
		}
		next.Peers = append(next.Peers[:index], next.Peers[index+1:]...)
	}
	next.Enabled = wireGuardEnabled(next)
	return p.applyConfig(next, false)
}

func (p *panel) changePeerState(key string, disabled bool) error {
	next := p.config
	next.Peers = slices.Clone(next.Peers)
	index := peerIndex(next.Peers, key)
	if index < 0 {
		return errors.New("Peer 已变更，请刷新")
	}
	entry := &next.Peers[index]
	if entry.Disabled == disabled {
		return nil
	}
	entry.Disabled = disabled
	if err := p.commitConfig(next, func() error {
		if !next.Enabled {
			return nil
		}
		return updatePeer(next, *entry)
	}); err != nil {
		return err
	}
	if p.stateDir == defaultStateDir {
		p.reconcileFirewallLocked()
	}
	p.lastErr = ""
	return nil
}

func peerIndex(entries []peer, key string) int {
	for i, p := range entries {
		if p.Key == key {
			return i
		}
	}
	return -1
}

func vlessIndex(entries []vlessConfig, id string) int {
	return slices.IndexFunc(entries, func(entry vlessConfig) bool { return entry.ID == id })
}

func (p *panel) changeVLESS(id, action string) error {
	next := p.config
	next.VLESS = slices.Clone(next.VLESS)
	index := vlessIndex(next.VLESS, id)
	if index < 0 {
		return errors.New("入站已变更，请刷新页面")
	}
	switch action {
	case "vless-delete":
		next.VLESS = slices.Delete(next.VLESS, index, index+1)
	case "vless-start", "vless-stop":
		if action == "vless-start" && !validRelay(next.VLESS[index].RelayIPv4) {
			return errors.New("请先编辑入站并填写中转机的来源 IPv4")
		}
		next.VLESS[index].Enabled = action == "vless-start"
	}
	return p.applyConfig(next, true)
}

func (p *panel) applyConfig(next configuration, ordinary bool) error {
	newNetwork, public := p.net, p.public
	apply := func() error { return applyVLESS(p.stateDir, next.VLESS, next.SharedTLS) }
	if ordinary {
		if err := validateVLESS(next.VLESS); err != nil {
			return err
		}
	} else {
		var err error
		newNetwork, public, err = p.wireguardIdentity(next)
		if err != nil {
			return err
		}
		if err := validate(next, public); err != nil {
			return err
		}
		apply = func() error {
			if !next.Enabled && !p.config.Enabled {
				return nil
			}
			if err := newNetwork.apply(next); err != nil {
				return errors.Join(err, p.net.apply(p.config))
			}
			return nil
		}
	}
	if err := p.commitConfig(next, apply); err != nil {
		return err
	}
	p.net, p.public = newNetwork, public
	if p.stateDir == defaultStateDir {
		p.reconcileFirewallLocked()
	}
	if ordinary {
		p.vlessErr = ""
	} else {
		p.lastErr = ""
	}
	return nil
}

func (p *panel) commitConfig(next configuration, apply func() error) error {
	if err := writeConfig(p.stateDir, next); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return errors.Join(err, writeConfig(p.stateDir, p.config))
	}
	p.config = next
	p.revision++
	return nil
}
