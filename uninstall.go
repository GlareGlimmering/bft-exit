package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const (
	panelUnit        = "bft-exit.service"
	panelBinary      = "/usr/local/bin/bft-exit"
	panelCLI         = "/usr/local/bin/bftexit"
	panelEnvironment = "/etc/default/bft-exit"
	unitDirectory    = "/etc/systemd/system/"
)

func uninstallMode(args []string) (bool, error) {
	if len(args) == 0 || (len(args) == 1 && args[0] == "--purge") {
		return true, nil
	}
	if len(args) == 1 && args[0] == "--keep-data" {
		return false, nil
	}
	return false, errors.New("usage: bftexit uninstall [--purge | --keep-data]")
}

func uninstall(dir string, args []string, input io.Reader, output io.Writer) error {
	purge, err := uninstallMode(args)
	if err != nil {
		return err
	}
	if dir != defaultStateDir {
		return errors.New("uninstall only supports the standard installation")
	}
	if os.Geteuid() != 0 {
		return errors.New("run uninstall with sudo")
	}

	fmt.Fprintln(output, "This stops BFT Exit and removes its systemd units, program, and managed network rules.")
	confirmation := "UNINSTALL"
	if purge {
		confirmation = "PURGE"
		fmt.Fprintf(output, "This also permanently deletes %s and %s, including keys, certificates, and settings.\n", defaultStateDir, panelEnvironment)
	} else {
		fmt.Fprintf(output, "Settings and keys are kept in %s.\n", defaultStateDir)
	}
	fmt.Fprintf(output, "Type %s to continue: ", confirmation)
	answer := bufio.NewScanner(input)
	if !answer.Scan() || strings.TrimSpace(answer.Text()) != confirmation {
		fmt.Fprintln(output, "Uninstall cancelled.")
		return answer.Err()
	}
	for _, unit := range []string{panelUnit, setupUnit, vlessUnit, hy2Unit} {
		if _, err := os.Lstat(unitDirectory + unit); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		args := []string{"stop", unit}
		if unit == panelUnit {
			args = []string{"disable", "--now", unit}
		}
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	if err := systemctl("stop", "bft-exit-hy2@*.service"); err != nil {
		return err
	}
	if err := (network{}).apply(configuration{}); err != nil {
		return err
	}
	if err := clearManagedHostRules(); err != nil {
		return err
	}
	for _, unit := range []string{panelUnit, setupUnit, vlessUnit, hy2Unit, "bft-exit-hy2@.service"} {
		if err := removeInstalledFile(unitDirectory + unit); err != nil {
			return err
		}
	}
	if purge {
		if err := removeLegacyPublicIP(unitDirectory + panelUnit + ".d"); err != nil {
			return err
		}
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	for _, name := range []string{"hy2.json", "hy2.crt", "hy2.key"} {
		if err := removeInstalledFile(defaultStateDir + "/" + name); err != nil {
			return err
		}
	}
	for _, ext := range []string{".json", ".crt", ".key"} {
		paths, err := filepath.Glob(filepath.Join(dir, "hy2-*"+ext))
		if err != nil {
			return err
		}
		for _, path := range paths {
			id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "hy2-"), ext)
			if uuidPattern.MatchString(id) {
				if err := removeInstalledFile(path); err != nil {
					return err
				}
			}
		}
	}
	if purge {
		if err := os.RemoveAll(defaultStateDir); err != nil {
			return err
		}
		if err := removeInstalledFile(panelEnvironment); err != nil {
			return err
		}
	}
	link, err := os.Readlink(panelCLI)
	if err == nil && (link == panelBinary || link == "bft-exit") {
		if err := removeInstalledFile(panelCLI); err != nil {
			return err
		}
	}
	if err := removeInstalledFile(panelBinary); err != nil {
		return err
	}
	if err := removeInstalledFile(privateXray); err != nil {
		return err
	}
	if entries, err := os.ReadDir(filepath.Dir(privateXray)); err == nil && len(entries) == 0 {
		_ = os.Remove(filepath.Dir(privateXray))
	}
	if data, err := os.ReadFile(forwardingFile); err == nil && string(data) == forwardingSetting {
		if err := removeInstalledFile(forwardingFile); err != nil {
			return err
		}
	}
	if err := removeInstalledFile(hy2Core); err != nil {
		return err
	}
	fmt.Fprintln(output, "BFT Exit uninstalled.")
	return nil
}

func removeLegacyPublicIP(dir string) error {
	path := filepath.Join(dir, "90-public-ip.conf")
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	value, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "[Service]\nEnvironment=BFT_EXIT_PUBLIC_IPV4=")
	if ip, err := netip.ParseAddr(value); !ok || err != nil || !ip.Is4() {
		return nil
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		return err
	}
	return os.Remove(dir)
}

func removeInstalledFile(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func clearManagedHostRules() error {
	tables, err := run("nft", "", "list", "tables")
	if err != nil || !strings.Contains("\n"+tables, "\ntable inet filter\n") {
		return err
	}
	table, err := run("nft", "", "list", "table", "inet", "filter")
	if err != nil {
		return err
	}
	var batch strings.Builder
	for _, chain := range []string{hostInput, hostForward} {
		if !strings.Contains(table, "\n\tchain "+chain+" {\n") {
			continue
		}
		state, err := run("nft", "", "list", "chain", "inet", "filter", chain)
		if err != nil {
			return err
		}
		if !strings.Contains(state, "comment \""+hostOwner+"\"") {
			return fmt.Errorf("cannot verify ownership of nftables chain %s", chain)
		}
		fmt.Fprintf(&batch, "flush chain inet filter %s\n", chain)
	}
	if batch.Len() == 0 {
		return nil
	}
	_, err = run("nft", batch.String(), "-f", "-")
	return err
}
