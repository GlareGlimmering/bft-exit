package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUninstallModes(t *testing.T) {
	for _, c := range []struct {
		arg            string
		purge, invalid bool
	}{
		{"", true, false}, {"--purge", true, false}, {"--keep-data", false, false},
		{"--keep-data --purge", false, true}, {"--yes", false, true},
	} {
		purge, err := uninstallMode(strings.Fields(c.arg))
		if purge != c.purge || (err != nil) != c.invalid {
			t.Fatal(c.arg, purge, err)
		}
	}
}

func TestPanelUpdate(t *testing.T) {
	for _, state := range []string{"active", "inactive", "failure"} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, data string) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0755); err != nil {
					t.Fatal(err)
				}
			}
			write("panel", "old")
			write("config.json", "keep")
			write("bft-exit.service", "old unit")
			write("systemctl", `#!/bin/sh
echo "$*" >> "$ROOT/log"
if [ "$1" = show ]; then echo "$STATE"; fi
`)
			write("curl", `#!/bin/sh
[ "$MOCK" != failure ]
`)
			write("git", `#!/bin/sh
case "$1" in
ls-remote) printf 'abc refs/tags/v1.0.10\ndef refs/tags/v1.0.11-rc.1\nghi refs/tags/v1.0.9\n' ;;
rev-parse) echo abc ;;
clone)
    [ "$6" = v1.0.10 ] || exit 1
    mkdir -p "$8/deploy"
    touch "$8/deploy/update.sh"
    for n in bft-exit bft-exit-setup bft-exit-vless bft-exit-hy2 bft-exit-hy2@; do echo new > "$8/deploy/$n.service"; done ;;
esac
`)
			write("go", `#!/bin/sh
printf '#!/bin/sh\necho bftexit update\n' > "$4"
chmod +x "$4"
`)
			script := strings.NewReplacer("/usr/local/bin/bft-exit", dir+"/panel", "/etc/systemd/system", dir, "/var/lib/bft-exit", dir, "/usr/lib/go-1.24/bin/go", dir+"/go").Replace(updateScript)
			active := state
			if state == "failure" {
				active = "active"
			}
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = append(os.Environ(), "ROOT="+dir, "PATH="+dir+":/usr/bin:/bin", "MOCK="+state, "STATE="+active)
			out, err := cmd.CombinedOutput()
			if (err != nil) != (state == "failure") {
				t.Fatalf("%s %v", out, err)
			}
			read := func(name string) string {
				v, e := os.ReadFile(filepath.Join(dir, name))
				if e != nil {
					t.Fatal(e)
				}
				return string(v)
			}
			if read("config.json") != "keep" || (read("panel") == "old") != (state == "failure") || (read("bft-exit.service") == "old unit") != (state == "failure") {
				t.Fatal(string(out))
			}
			if strings.Count(read("log"), "restart ") != map[string]int{"inactive": 0, "active": 1, "failure": 2}[state] {
				t.Fatal(read("log"))
			}
		})
	}
}
