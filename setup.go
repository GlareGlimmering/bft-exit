package main

import (
	"archive/zip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const setupUnit = "bft-exit-setup.service"
const privateXray = "/usr/local/lib/bft-exit/xray"
const forwardingFile = "/etc/sysctl.d/99-z-bft-exit.conf"
const forwardingSetting = "net.ipv4.ip_forward = 1\n"

type releaseFile struct{ url, digest string }

func releases(arch string) (releaseFile, releaseFile, error) {
	var x, core releaseFile
	const xr = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-"
	switch arch {
	case "amd64":
		x = releaseFile{xr + "64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"}
		core.url = "https://github.com/GlareGlimmering/better-fingerprint-transmission/releases/download/v2.0.1-rc.1/"
	case "arm64":
		x = releaseFile{xr + "arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"}
		core.url = "https://github.com/GlareGlimmering/bft-exit/releases/download/v1.0.1-rc.2/"
	default:
		return x, core, errors.New("unsupported architecture")
	}
	asset := "bft-core-linux-" + arch
	core.url += asset
	for _, line := range strings.Split(hy2Checksums, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == asset {
			core.digest = f[0]
			return x, core, nil
		}
	}
	return x, core, errors.New("missing Core checksum")
}

func installRuntime(asset releaseFile, dest string) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".bft-runtime-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	h := sha256.New()
	cmd := exec.Command("/usr/bin/curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "12", "--max-time", "140", "--max-filesize", "100000000", asset.url)
	cmd.Stdout = io.MultiWriter(temp, h)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != asset.digest {
		return errors.New("download checksum mismatch")
	}
	bin := temp
	if dest == privateXray {
		z, err := zip.OpenReader(temp.Name())
		if err != nil {
			return err
		}
		defer z.Close()
		src, err := z.Open("xray")
		if err != nil {
			return err
		}
		defer src.Close()
		bin, err = os.CreateTemp(dir, ".bft-xray-*")
		if err != nil {
			return err
		}
		defer os.Remove(bin.Name())
		defer bin.Close()
		if _, err = io.Copy(bin, src); err != nil {
			return err
		}
	}
	if err = bin.Chmod(0755); err != nil {
		return err
	}
	if err = bin.Close(); err != nil {
		return err
	}
	if err = exec.Command(bin.Name(), "version").Run(); err != nil {
		return fmt.Errorf("binary validation: %w", err)
	}
	return os.Rename(bin.Name(), dest)
}

func (p *panel) requestSetup(parts []string) error {
	if len(parts) == 0 {
		return errors.New("请至少选择一个组件。")
	}
	for _, part := range parts {
		if part != "Xray" && part != "HY2" && part != "BFT" {
			return errors.New("Invalid component")
		}
	}
	if state, err := run("systemctl", "", "show", "-p", "ActiveState", "--value", setupUnit); err != nil || strings.TrimSpace(state) == "activating" {
		return errors.New("请稍后重试。")
	}
	return writePrivateFile(filepath.Join(p.stateDir, "setup-selection"), []byte(strings.Join(parts, " ")))
}
func prepareRuntimes() error {
	data, err := os.ReadFile(filepath.Join(defaultStateDir, "setup-selection"))
	if err != nil {
		return err
	}
	selected := func(name string) bool { return strings.Contains(" "+string(data)+" ", " "+name+" ") }
	x, core, err := releases(runtime.GOARCH)
	if err != nil {
		return err
	}
	var failures []error
	if _, err := exec.LookPath("xray"); selected("Xray") && err != nil {
		if err = installRuntime(x, privateXray); err != nil {
			failures = append(failures, fmt.Errorf("Xray: %w", err))
		}
	}
	if selected("HY2") && !coreReady() {
		if err = installRuntime(core, hy2Core); err != nil {
			failures = append(failures, fmt.Errorf("HY2: %w", err))
		}
	}
	if selected("BFT") {
		if err = ensureForwarding(forwardingFile, "/proc/sys/net/ipv4/ip_forward"); err != nil {
			failures = append(failures, fmt.Errorf("forwarding: %w", err))
		}
	}
	return errors.Join(failures...)
}

func forwardingConfigured(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && string(data) == forwardingSetting
}

func ensureForwarding(path, runtimePath string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if errors.Is(err, os.ErrExist) {
		if !forwardingConfigured(path) {
			return errors.New("existing forwarding settings differ")
		}
	} else if err != nil {
		return err
	} else {
		_, err = f.WriteString(forwardingSetting)
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			os.Remove(path)
			return err
		}
	}
	// A previous installation may have left only the live kernel flag enabled.
	if data, err := os.ReadFile(runtimePath); err == nil && strings.TrimSpace(string(data)) == "1" {
		return nil
	}
	return os.WriteFile(runtimePath, []byte("1\n"), 0644)
}
