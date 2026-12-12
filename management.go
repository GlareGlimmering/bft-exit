package main

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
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
	case "update":
		cmd := exec.Command("/bin/sh", "-eu", "-c", strings.ReplaceAll(updateScript, "\r\n", "\n"))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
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
