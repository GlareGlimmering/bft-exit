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
	for _, state := range []string{"active", "inactive", "failure", "corrupt"} {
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
case "$*" in *127.0.0.1*) [ "$MOCK" != failure ]; exit $?;; esac
while [ "$1" != -o ];do shift;done
cp "$ROOT/$2" "$2"
`)
			prep := exec.Command("sh", "-ec", `mkdir deploy
for n in bft-exit bft-exit-setup bft-exit-vless bft-exit-hy2 bft-exit-hy2@; do echo new > "deploy/$n.service"; done
tar -czf bft-exit-installer-v1.0.10.tar.gz deploy
for arch in amd64 arm64; do printf '#!/bin/sh\necho bftexit update\n' > bft-exit-linux-$arch; done
sha256sum bft-exit-* > SHA256SUMS`)
			prep.Dir = dir
			if err := prep.Run(); err != nil {
				t.Fatal(err)
			}
			if state == "corrupt" {
				write("SHA256SUMS", "invalid")
			}
			script := strings.NewReplacer("/usr/local/bin/bft-exit", dir+"/panel", "/etc/systemd/system", dir, "/var/lib/bft-exit", dir, "/usr/lib/go-1.24/bin/go", dir+"/go").Replace(updateScript)
			active := state
			if state == "failure" {
				active = "active"
			}
			cmd := exec.Command("sh", "-ec", script, "bftexit", "v1.0.10")
			cmd.Env = append(os.Environ(), "ROOT="+dir, "PATH="+dir+":/usr/bin:/bin", "MOCK="+state, "STATE="+active)
			out, err := cmd.CombinedOutput()
			failed := state == "failure" || state == "corrupt"
			if (err != nil) != failed {
				t.Fatalf("%s %v", out, err)
			}
			read := func(name string) string {
				v, e := os.ReadFile(filepath.Join(dir, name))
				if e != nil {
					t.Fatal(e)
				}
				return string(v)
			}
			if read("config.json") != "keep" || (read("panel") == "old") != failed || (read("bft-exit.service") == "old unit") != failed {
				t.Fatal(string(out))
			}
			if state != "corrupt" && strings.Count(read("log"), "restart ") != map[string]int{"inactive": 0, "active": 1, "failure": 2}[state] {
				t.Fatal(read("log"))
			}
		})
	}
}
