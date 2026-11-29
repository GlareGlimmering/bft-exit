package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var assets embed.FS

var pageTemplate = template.Must(template.ParseFS(assets, "web/index.html"))

type panel struct {
	mu       sync.Mutex
	config   configuration
	net      network
	stateDir string
	admin    []byte
	session  []byte
	public   string
	lastErr  string
	vlessErr string
	loginAt  time.Time
	revision uint64
}

type model struct {
	Auth       bool
	CSRF       string
	Error      string
	Public     string
	Config     configuration
	Health     health
	VLESSUp    bool
	Xray       bool
	VLESSError string
	Revision   uint64
}

func main() {
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: bft-exit [-state-dir DIR] [-listen 127.0.0.1:8000] {init|serve|down}\n")
	}
	dir := flag.String("state-dir", defaultStateDir, "configuration and key directory")
	address := flag.String("listen", "127.0.0.1:8000", "loopback HTTP listener")
	flag.Parse()
	if err := start(*dir, *address, flag.Args()); err != nil {
		log.Fatal(err)
	}
}

func start(dir, address string, args []string) error {
	if len(args) != 1 {
		flag.Usage()
		return errors.New("choose init, serve or down")
	}
	switch args[0] {
	case "init":
		return initState(dir)
	case "down":
		return (network{}).apply(configuration{})
	case "serve":
	default:
		return errors.New("unknown command")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || !net.ParseIP(host).IsLoopback() || port == "" {
		return errors.New("HTTP listener must use a numeric loopback address and port")
	}
	p, err := openPanel(dir)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := p.net.apply(p.config); err != nil {
		p.lastErr = errors.Join(err, p.net.apply(configuration{})).Error()
		log.Printf("startup configuration: %s", p.lastErr)
	}
	if err := applyVLESS(dir, p.config.VLESS); err != nil {
		p.vlessErr = err.Error()
		log.Printf("startup VLESS: %s", p.vlessErr)
	}
	srv := &http.Server{
		Handler: p, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	log.Printf("bft-exit listening on %s", listener.Addr())
	return srv.Serve(listener)
}

func openPanel(dir string) (*panel, error) {
	admin, err := os.ReadFile(filepath.Join(dir, "admin.key"))
	if err != nil {
		return nil, err
	}
	admin = bytes.TrimSpace(admin)
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(string(admin))
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("invalid administrator key")
	}
	key, err := os.ReadFile(filepath.Join(dir, "wireguard.key"))
	if err != nil {
		return nil, err
	}
	key = bytes.TrimSpace(key)
	raw, err := base64.StdEncoding.Strict().DecodeString(string(key))
	if err != nil {
		return nil, errors.New("invalid WireGuard key")
	}
	private, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("invalid WireGuard key length")
	}
	p := &panel{
		stateDir: dir, admin: admin, net: network{privateKey: string(key)},
		public:  base64.StdEncoding.EncodeToString(private.PublicKey().Bytes()),
		session: make([]byte, 32), revision: 1,
	}
	if _, err := rand.Read(p.session); err != nil {
		return nil, err
	}
	p.config, err = loadConfig(dir)
	if err != nil {
		return nil, err
	}
	return p, validate(p.config, p.public)
}

const cookieName = "bft_exit_session"
const sessionAge = 8 * time.Hour

func (p *panel) sign(purpose, value string) string {
	mac := hmac.New(sha256.New, p.session)
	mac.Write([]byte(purpose + ":" + value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (p *panel) authenticated(r *http.Request) string {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	payload, signature, ok := strings.Cut(cookie.Value, ".")
	expiration, _, _ := strings.Cut(payload, "-")
	unix, err := strconv.ParseInt(expiration, 10, 64)
	if !ok || err != nil || unix <= time.Now().Unix() ||
		!hmac.Equal([]byte(signature), []byte(p.sign("session", payload))) {
		return ""
	}
	return cookie.Value
}

func sameOrigin(r *http.Request) bool {
	origin, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || !strings.EqualFold(origin.Host, r.Host) || origin.User != nil || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	return origin.Scheme == "https" || (origin.Scheme == "http" && net.ParseIP(origin.Hostname()).IsLoopback())
}

func (p *panel) serveLogin(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	p.mu.Lock()
	if time.Since(p.loginAt) < time.Second {
		p.mu.Unlock()
		p.render(w, http.StatusTooManyRequests, model{Error: "请稍候一秒再试"})
		return
	}
	p.loginAt = time.Now()
	p.mu.Unlock()
	if !hmac.Equal(p.admin, []byte(strings.TrimSpace(r.PostForm.Get("key")))) {
		p.render(w, http.StatusUnauthorized, model{Error: "管理密钥无效"})
		return
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		http.Error(w, "Session initialization failed", http.StatusInternalServerError)
		return
	}
	expiry := time.Now().Add(sessionAge)
	payload := strconv.FormatInt(expiry.Unix(), 10) + "-" + base64.RawURLEncoding.EncodeToString(nonce)
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: payload + "." + p.sign("session", payload), Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: expiry,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Same-origin form POSTs must retain their Origin for the CSRF check.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	if r.Method == http.MethodGet && r.URL.Path == "/style.css" {
		data, _ := assets.ReadFile("web/style.css")
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(data)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Malformed form", http.StatusBadRequest)
			return
		}
	}
	if r.Method == http.MethodPost && r.URL.Path == "/login" {
		p.serveLogin(w, r)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	session := p.authenticated(r)
	if r.Method == http.MethodGet {
		if session == "" {
			p.render(w, http.StatusOK, model{})
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.render(w, http.StatusOK, p.page(session, p.lastErr))
		return
	}
	if r.Method != http.MethodPost || session == "" || !sameOrigin(r) ||
		!hmac.Equal([]byte(r.PostForm.Get("csrf")), []byte(p.sign("csrf", session))) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if r.PostForm.Get("action") == "logout" {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.PostForm.Get("revision") != strconv.FormatUint(p.revision, 10) {
		p.render(w, http.StatusConflict, p.page(session, "配置已更新。请根据当前页面重新提交。"))
		return
	}
	if err := p.update(r.PostForm); err != nil {
		p.render(w, http.StatusBadRequest, p.page(session, err.Error()))
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *panel) page(session, message string) model {
	_, xrayErr := exec.LookPath("xray")
	vlessUp := false
	if p.config.VLESS.Enabled {
		_, err := run("systemctl", "", "is-active", "--quiet", vlessUnit)
		vlessUp = err == nil
	}
	return model{
		Auth: true, CSRF: p.sign("csrf", session), Error: message, Public: p.public,
		Config: p.config, Health: readHealth(p.config), Revision: p.revision,
		VLESSUp: vlessUp, Xray: xrayErr == nil, VLESSError: p.vlessErr,
	}
}

func (p *panel) render(w http.ResponseWriter, status int, data model) {
	var output bytes.Buffer
	if err := pageTemplate.Execute(&output, data); err != nil {
		log.Printf("render: %v", err)
		http.Error(w, "Page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(output.Bytes())
}

func (p *panel) update(form url.Values) error {
	next := p.config
	next.Peers = append([]peer(nil), next.Peers...)
	action := form.Get("action")
	switch action {
	case "vless":
		return p.updateVLESS(form)
	case "entry":
		next.Port, _ = strconv.Atoi(form.Get("port"))
		next.Address = strings.TrimSpace(form.Get("address"))
		next.Relay = strings.TrimSpace(form.Get("relay"))
		next.WAN = strings.TrimSpace(form.Get("wan"))
		next.Enabled = form.Get("enabled") == "on"
	case "add":
		next.Peers = append(next.Peers, peer{
			Name: strings.TrimSpace(form.Get("name")), Key: strings.TrimSpace(form.Get("key")),
			Address: strings.TrimSpace(form.Get("peer-address")),
			Sources: strings.Join(strings.Fields(form.Get("sources")), " "),
		})
	case "remove":
		index := -1
		for i, entry := range next.Peers {
			if entry.Key == form.Get("key") {
				index = i
				break
			}
		}
		if index < 0 {
			return errors.New("该 Peer 已被移除")
		}
		next.Peers = append(next.Peers[:index], next.Peers[index+1:]...)
	default:
		return errors.New("未知操作")
	}
	if err := validate(next, p.public); err != nil {
		return err
	}
	if err := p.net.apply(next); err != nil {
		return p.rollback(err)
	}
	if err := writeConfig(p.stateDir, next); err != nil {
		return p.rollback(err)
	}
	p.config = next
	p.revision++
	p.lastErr = ""
	log.Printf("configuration applied: action=%s enabled=%t peers=%d", action, next.Enabled, len(next.Peers))
	return nil
}

func (p *panel) updateVLESS(form url.Values) error {
	vless, err := parseVLESS(form)
	if err != nil {
		return err
	}
	next := p.config
	next.VLESS = vless
	if err := writeConfig(p.stateDir, next); err != nil {
		return err
	}
	if err := applyVLESS(p.stateDir, vless); err != nil {
		if restoreErr := writeConfig(p.stateDir, p.config); restoreErr != nil {
			p.vlessErr = fmt.Sprintf("VLESS 配置恢复失败：%v", restoreErr)
			return errors.Join(err, errors.New(p.vlessErr))
		}
		return err
	}
	p.config = next
	p.revision++
	p.vlessErr = ""
	log.Printf("VLESS configuration applied: enabled=%t, accounts=%d", vless.Enabled, len(vless.Users))
	return nil
}

func (p *panel) rollback(cause error) error {
	if err := p.net.apply(p.config); err != nil {
		closed := p.net.apply(configuration{})
		p.lastErr = fmt.Sprintf("应用失败，旧配置恢复失败：%v。关闭入口结果：%v。初始错误：%v", err, closed, cause)
		log.Print(p.lastErr)
		return errors.New(p.lastErr)
	}
	log.Printf("previous configuration restored after apply error: %v", cause)
	return fmt.Errorf("应用失败，已恢复上次配置：%w", cause)
}
