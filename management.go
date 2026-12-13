package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

//go:embed deploy/update.sh
var updateScript string

func manage(dir, action string) error {
	if dir != defaultStateDir || os.Geteuid() != 0 {
		return errors.New("use sudo with the standard BFT Exit installation")
	}
	switch action {
	case "start":
		return systemctl("start", panelUnit)
	case "end", "stop":
		if err := systemctl("stop", panelUnit); err != nil {
			return err
		}
		return clearManagedHostRules()

	}
	return errors.New("unknown management command")
}

// Let systemd enforce its own stop timeout, including ExecStopPost.
func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl %s: %w", args[0], err)
	}
	return nil
}

var releaseTag = regexp.MustCompile("^v[0-9]+[.][0-9]+[.][0-9]+(-rc[.][0-9]+)?$")

func updatePanel(dir string, args []string) error {
	if dir != defaultStateDir || os.Geteuid() != 0 {
		return errors.New("use sudo with the standard installation")
	}
	if len(args) > 1 {
		return errors.New("choose one version or --prerelease")
	}
	tag := ""
	if len(args) > 0 {
		tag = args[0]
	}
	if tag == "" || tag == "--prerelease" {
		client := http.Client{Timeout: 15 * time.Second}
		res, err := client.Get("https://api.github.com/repos/GlareGlimmering/bft-exit/releases?per_page=100")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("release lookup: HTTP %d", res.StatusCode)
		}
		var list []struct {
			Tag               string `json:"tag_name"`
			Draft, Prerelease bool
			Published         time.Time `json:"published_at"`
		}
		if err = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&list); err != nil {
			return err
		}
		pre := tag != ""
		tag = ""
		var latest time.Time
		for _, r := range list {
			if !r.Draft && pre == r.Prerelease && releaseTag.MatchString(r.Tag) && strings.Contains(r.Tag, "-rc.") == pre && r.Published.After(latest) {
				tag = r.Tag
				latest = r.Published
			}
		}
	}
	if !releaseTag.MatchString(tag) {
		return errors.New("no matching release. Use vX.Y.Z or vX.Y.Z-rc.N")
	}
	cmd := exec.Command("/bin/sh", "-eu", "-c", strings.ReplaceAll(updateScript, "\r\n", "\n"), "bftexit", tag)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
func diagnose(dir string) error {
	fmt.Println("BFT Exit", version)
	os.Setenv("PATH", "/usr/local/lib/bft-exit:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	state, _ := run("systemctl", "", "is-active", panelUnit)
	fmt.Println("Panel:", strings.TrimSpace(state))
	cfg, err := loadConfig(dir)
	if err != nil {
		return errors.New("cannot read configuration. Run sudo bftexit doctor")
	}
	p := panel{config: cfg, stateDir: dir}
	var d model
	p.runtimes(&d)
	for _, s := range d.Services {
		fmt.Printf("%s ready=%t running=%d/%d\n", s.Name, s.Ready, s.Running, s.Enabled)
	}
	fmt.Printf("BFT peers=%d enabled=%d forwarding=%t firewall=%t public mapping=%t\n", len(cfg.Peers), len(cfg.activePeers()), d.Health.Forward, d.Health.Guard, cfg.relayTarget() != "")
	return nil
}
