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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var assets embed.FS

var assetRevision = func() string {
	hash := sha256.New()
	for _, name := range []string{"form.js", "style.css", "logo.svg", "favicon.svg"} {
		data, _ := assets.ReadFile("web/" + name)
		hash.Write(data)
	}
	return fmt.Sprintf("%x", hash.Sum(nil)[:12])
}()

var pageTemplate = template.Must(template.New("index.html").
	Funcs(template.FuncMap{"assetRevision": func() string { return assetRevision }}).
	ParseFS(assets, "web/index.html"))

type panel struct {
	mu                 sync.Mutex
	config             configuration
	net                network
	stateDir           string
	publicIPv4         string
	admin              []byte
	session            []byte
	public             string
	lastErr            string
	firewallErr        string
	vlessErr           string
	hy2Err             string
	hy2FirewallBlocked bool
	loginAt            time.Time
	revision           uint64
	original           network
	originalPublic     string
}

type model struct {
	Language             string
	Auth                 bool
	CSRF                 string
	Error                string
	Public               string
	PublicIPv4           string
	MaskedIPv4           string
	Config               configuration
	Health               health
	FirewallStatus       string
	XrayReady, HY2Ready  bool
	SharedInfo           string
	HY2Up                map[string]bool
	HY2Forms             []hy2Config
	HY2Error             string
	VLESSUp              map[string]bool
	RelayTarget, Version string
	Services             []runtimeStatus
	NeedsSetup           bool
	ForwardSetup         bool
	SetupState           string
	VLESSError           string
	Revision             uint64
	CandidateUUID        string
	UUIDProof            string
	Tab                  string
	InboundForms         []vlessConfig
	Notice               string
}

func main() {
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: bftexit [-state-dir DIR] [-listen 127.0.0.1:8000] {init|serve|down}")
		fmt.Fprintln(flag.CommandLine.Output(), "       bftexit start | end | stop")
		fmt.Fprintln(flag.CommandLine.Output(), "       bftexit update [vX.Y.Z | --prerelease] | version | status | doctor")
		fmt.Fprintln(flag.CommandLine.Output(), "       bftexit uninstall [--purge | --keep-data]  deletes data by default")
	}
	dir := flag.String("state-dir", defaultStateDir, "configuration and key directory")
	address := flag.String("listen", "127.0.0.1:8000", "loopback HTTP listener")
	flag.Parse()
	if err := start(*dir, *address, flag.Args()); err != nil {
		log.Fatal(err)
	}
}

func start(dir, address string, args []string) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println("BFT Exit", version)
		return nil
	}
	if len(args) == 1 && (args[0] == "status" || args[0] == "doctor") {
		return diagnose(dir)
	}
	if len(args) > 0 && args[0] == "update" {
		return updatePanel(dir, args[1:])
	}
	if len(args) > 0 && args[0] == "uninstall" {
		return uninstall(dir, args[1:], os.Stdin, os.Stdout)
	}
	if len(args) != 1 {
		flag.Usage()
		return errors.New("choose one command")
	}
	switch args[0] {
	case "start", "end", "stop":
		return manage(dir, args[0])
	case "prepare-runtimes":
		return prepareRuntimes()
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
	publicIPv4 := strings.TrimSpace(os.Getenv("BFT_EXIT_PUBLIC_IPV4"))
	if publicIPv4 != "" && !validRelay(publicIPv4) {
		return errors.New("BFT_EXIT_PUBLIC_IPV4 must be a valid unicast IPv4 address")
	}
	p, err := openPanel(dir)
	if err != nil {
		return err
	}
	p.publicIPv4 = publicIPv4
	if p.publicIPv4 == "" {
		// ip route get does a local lookup without sending any packets.
		if route, err := run("ip", "", "-4", "route", "get", "1.1.1.1"); err == nil {
			p.publicIPv4 = routePublicIPv4(route)
		}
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
	// Replace stale ingress rules before probing a locally bound TLS listener.
	p.reconcileFirewallLocked()
	if err := applyVLESS(dir, p.config.VLESS, p.config.SharedTLS); err != nil {
		p.vlessErr = err.Error()
		log.Printf("startup VLESS: %s", p.vlessErr)
	}
	if hy2Enabled(p.config) && !p.hy2FirewallBlocked {
		if err := startEnabledHY2(dir, p.config); err != nil {
			p.hy2Err = err.Error()
			log.Printf("startup HY2: %s", p.hy2Err)
		}
	}
	done := make(chan struct{})
	defer close(done)
	go p.watchFirewall(done)
	srv := &http.Server{
		Handler: p, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	log.Printf("bft-exit listening on %s", listener.Addr())
	return srv.Serve(listener)
}

func routePublicIPv4(route string) string {
	fields := strings.Fields(route)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] != "src" {
			continue
		}
		ip, err := netip.ParseAddr(fields[i+1])
		if err != nil || !ip.Is4() || !publicHost(ip.String()) {
			return ""
		}
		for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
			if netip.MustParsePrefix(block).Contains(ip) {
				return ""
			}
		}
		return ip.String()
	}
	return ""
}

func defaultIPv4Uplink() string {
	routes, err := run("ip", "", "-4", "route", "show", "default")
	if err != nil {
		return ""
	}
	fields := strings.Fields(routes)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" && fields[i+1] != "lo" && fields[i+1] != interfaceName && validInterface.MatchString(fields[i+1]) {
			return fields[i+1]
		}
	}
	return ""
}

func wireGuardEnabled(c configuration) bool {
	return c.Enabled || (c.WAN != "" && len(c.Peers) > 0)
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
	p.config.Enabled = wireGuardEnabled(p.config)
	p.original, p.originalPublic = p.net, p.public
	p.net, p.public, err = p.wireguardIdentity(p.config)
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
		p.render(w, r, http.StatusTooManyRequests, model{Error: "请稍候一秒再试"})
		return
	}
	p.loginAt = time.Now()
	p.mu.Unlock()
	if !hmac.Equal(p.admin, []byte(strings.TrimSpace(r.PostForm.Get("key")))) {
		p.render(w, r, http.StatusUnauthorized, model{Error: "管理密钥无效"})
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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	if r.Method == http.MethodGet {
		var contentType string
		switch r.URL.Path {
		case "/logo.svg", "/favicon.svg":
			contentType = "image/svg+xml"
		case "/form.js":
			contentType = "application/javascript; charset=utf-8"
		case "/style.css":
			contentType = "text/css; charset=utf-8"
		}
		if contentType != "" {
			data, _ := assets.ReadFile("web" + r.URL.Path)
			if r.URL.Query().Get("v") == assetRevision {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			w.Header().Set("Content-Type", contentType)
			w.Write(data)
			return
		}
	}
	if r.Method == http.MethodPost {
		var err error
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data;") {
			if r.URL.Path != "/" || p.authenticated(r) == "" || !sameOrigin(r) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 112<<10)
			err = r.ParseMultipartForm(112 << 10)
			if r.MultipartForm != nil {
				defer r.MultipartForm.RemoveAll()
			}
		} else {
			r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
			err = r.ParseForm()
		}
		if err != nil {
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
			p.render(w, r, http.StatusOK, model{})
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		tab, message := "ordinary", ""
		if r.URL.Query().Get("tab") == "wireguard" {
			tab, message = "wireguard", p.lastErr
		}
		data := p.page(session, tab, message)
		switch r.URL.Query().Get("status") {
		case "vless-start":
			data.Notice = "普通入站已启动"
		case "vless-stop":
			data.Notice = "入站已停止"
		case "saved":
			data.Notice = "配置已保存"
		case "vless-delete":
			data.Notice = "普通入站已删除"
		case "wg-peer-start":
			data.Notice = "Peer 已开启"
		case "wg-peer-stop":
			data.Notice = "Peer 已关闭"
		}
		p.render(w, r, http.StatusOK, data)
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
	action := r.PostForm.Get("action")
	tab := "ordinary"
	if strings.HasPrefix(action, "wg-") || (action == "setup" && r.PostForm.Get("tab") == "wireguard") {
		tab = "wireguard"
	}
	renderError := func(code int, message string) {
		p.render(w, r, code, p.page(session, tab, message))
	}
	if r.PostForm.Get("revision") != strconv.FormatUint(p.revision, 10) {
		renderError(http.StatusConflict, "配置已更新，请刷新后再提交。")
		return
	}
	var err error
	status := "saved"
	switch action {
	case "setup":
		if p.stateDir != defaultStateDir {
			renderError(http.StatusForbidden, "Standard installation required.")
			return
		}
		if err = p.requestSetup(r.PostForm["component"]); err != nil {
			renderError(400, err.Error())
			return
		}
		if _, err = run("systemctl", "", "start", "--no-block", setupUnit); err != nil {
			renderError(http.StatusServiceUnavailable, "Could not start setup. Check bft-exit-setup.service.")
			return
		}
		status = "setup"
	case "hy2-copy-credential":
		p.copyHY2Credential(w, r.PostForm.Get("hy2-id"), r.PostForm.Get("hy2-relay-name"))
		return
	case "hy2-save", "hy2-start", "hy2-stop", "hy2-delete":
		err = p.changeHY2(r, action)
	case "tls-save":
		err = p.saveSharedTLS(r)
	case "vless-save":
		err = p.saveVLESS(r)
	case "vless-delete", "vless-start", "vless-stop":
		status = action
		err = p.changeVLESS(r.PostForm.Get("inbound-id"), action)
	case "wg-public":
		err = p.savePublic(r.PostForm.Get("public-host"), r.PostForm.Get("public-port"))
	case "wg-save", "wg-peer", "wg-remove":
		err = p.saveWireGuard(r, action)
	case "wg-peer-start", "wg-peer-stop":
		status = action
		err = p.changePeerState(r.PostForm.Get("old-key"), action == "wg-peer-stop")
	default:
		err = errors.New("未知操作")
	}
	if err != nil {
		renderError(http.StatusBadRequest, err.Error())
		return
	}
	http.Redirect(w, r, "/?tab="+tab+"&status="+status, http.StatusSeeOther)
}

func (p *panel) page(session, tab, message string) model {
	data := model{
		Tab: tab, Auth: true, CSRF: p.sign("csrf", session), Error: message,
		Public: p.public, Config: p.config, Revision: p.revision, FirewallStatus: p.firewallErr,
	}
	data.Version = version
	data.RelayTarget = p.config.relayTarget()
	displayIP := p.publicIPv4
	if data.RelayTarget != "" {
		displayIP = p.config.PublicHost
	}
	if addr, err := netip.ParseAddr(displayIP); err == nil && addr.Is4() {
		data.PublicIPv4 = addr.String()
		prefix, _, _ := strings.Cut(data.PublicIPv4, ".")
		data.MaskedIPv4 = prefix + ".×.×.×"
	}
	p.runtimes(&data)
	if tab == "wireguard" {
		if data.Config.WAN == "" {
			data.Config.WAN = defaultIPv4Uplink()
		}
		return data
	}
	candidate := newUUID()
	used := make(map[int]bool)
	for _, entry := range data.Config.VLESS {
		used[entry.Port] = true
	}
	port := defaultVLESSPort
	for used[port] {
		port++
	}
	data.InboundForms = append(slices.Clone(data.Config.VLESS), vlessConfig{Port: port})
	if files := p.config.SharedTLS; files != nil {
		if cert, err := checkTLSFiles(*files); err == nil {
			data.SharedInfo = strings.Join(cert.DNSNames, ", ") + " · " + cert.NotAfter.UTC().Format("2006-01-02 15:04 UTC")
		}
	}
	data.HY2Error = p.hy2Err
	data.HY2Forms = append(slices.Clone(p.config.HY2), hy2Config{Listen: "0.0.0.0"})
	data.VLESSError = p.vlessErr
	data.CandidateUUID, data.UUIDProof = candidate, p.uuidProof(candidate)
	return data
}

func (p *panel) render(w http.ResponseWriter, r *http.Request, status int, data model) {
	var output bytes.Buffer
	renderer := englishPage
	data.Language = "en"
	if cookie, err := r.Cookie("bft_exit_language"); err == nil && cookie.Value == "zh-CN" {
		data.Language = "zh-CN"
	}
	if selected := r.URL.Query().Get("lang"); r.Method == http.MethodGet && (selected == "en" || selected == "zh-CN") {
		data.Language = selected
		http.SetCookie(w, &http.Cookie{Name: "bft_exit_language", Value: selected, Path: "/", SameSite: http.SameSiteLaxMode, MaxAge: 31536000})
	}
	if data.Language == "zh-CN" {
		renderer = pageTemplate
	} else {
		data.Notice = englishText.Replace(data.Notice)
		data.Error = englishText.Replace(data.Error)
	}
	if err := renderer.Execute(&output, data); err != nil {
		log.Printf("render: %v", err)
		http.Error(w, "Page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(output.Bytes())
}
