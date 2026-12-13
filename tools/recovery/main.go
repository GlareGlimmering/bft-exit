//go:build linux

// bft-recovery stores an authenticated, encrypted configuration snapshot.
// Recovery always targets a new directory. It never reconfigures live interfaces.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var role string

const limit = 24 << 20
const magic = "BFT-BACKUP-1\n"

type files map[string][]byte

func crypt(data, secret []byte, decrypt bool) ([]byte, error) {
	header := []byte(magic + role + "\n")
	salt := make([]byte, 16)
	if decrypt {
		if len(data) < len(header)+16+28 || !bytes.HasPrefix(data, header) {
			return nil, errors.New("incorrect backup format or device role")
		}
		salt = data[len(header) : len(header)+16]
		data = data[len(header)+16:]
	} else {
		rand.Read(salt)
	}
	key, err := pbkdf2.Key(sha256.New, string(secret), salt, 600000, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	if decrypt {
		return a.Open(nil, nil, data, header)
	}
	return a.Seal(append(header, salt...), nil, data, header), nil
}

func read(path string, max int) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(max) {
		return nil, fmt.Errorf("invalid file %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if len(data) > max {
		return nil, errors.New("snapshot too large")
	}
	return data, err
}

func snapshot() (files, error) {
	out := files{}
	root := "/etc/device-egress"
	if role == "exit" {
		root = "/var/lib/bft-exit"
	}
	remaining := limit
	add := func(path string) error {
		data, err := read(path, remaining)
		if err != nil {
			return err
		}
		remaining -= len(data)
		out[strings.TrimPrefix(path, "/")] = data
		return nil
	}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		return add(path)
	})
	if err != nil {
		return nil, err
	}
	if role == "local" {
		raw, err := exec.Command("uci", "export", "network").Output()
		if err != nil {
			return nil, err
		}
		valid := regexp.MustCompile("^'(wg_egress|bft_exit_peer)[2-9]?'$")
		var network bytes.Buffer
		network.WriteString("package network\n")
		keep := false
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "config ") {
				parts := strings.Fields(line)
				keep = len(parts) == 3 && valid.MatchString(parts[2])
			}
			if keep {
				network.WriteString(line + "\n")
			}
		}
		out["network.uci"] = network.Bytes()
		for _, pattern := range []string{"/etc/init.d/device-egress-hy2-*", "/etc/nftables.d/86-device-egress-shared.nft"} {
			matches, _ := filepath.Glob(pattern)
			for _, path := range matches {
				if err := add(path); err != nil {
					return nil, err
				}
			}
		}
	} else if _, err := os.Lstat("/etc/default/bft-exit"); err == nil {
		if err := add("/etc/default/bft-exit"); err != nil {
			return nil, err
		}
	}
	return out, nil
}
func write(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		os.Remove(path)
	}
	return err
}
func decode(data, key []byte) (files, error) {
	plain, err := crypt(data, key, true)
	if err != nil {
		return nil, err
	}
	var items files
	if err = json.Unmarshal(plain, &items); err != nil {
		return nil, err
	}
	for path := range items {
		if !filepath.IsLocal(path) || filepath.Clean(path) != path || path == "." {
			return nil, errors.New("invalid path")
		}
	}
	if role == "exit" && !json.Valid(items["var/lib/bft-exit/config.json"]) || role == "local" && !bytes.HasPrefix(items["network.uci"], []byte("package network\n")) {
		return nil, errors.New("missing configuration")
	}
	return items, nil
}
func run(args []string) error {
	if role != "local" && role != "exit" {
		return errors.New("build with -ldflags '-X main.role=local' or exit")
	}
	if len(args) == 2 && args[0] == "keygen" {
		b := make([]byte, 32)
		rand.Read(b)
		return write(args[1], b)
	}
	if len(args) < 3 || len(args) > 4 {
		return errors.New("usage: bft-recovery keygen NEW_KEY | backup KEY NEW_FILE | verify KEY FILE | restore KEY FILE NEW_DIRECTORY")
	}
	key, err := read(args[1], 32)
	if err != nil {
		return err
	}
	if len(key) != 32 {
		return errors.New("expected a 32-byte recovery key")
	}
	if args[0] == "backup" && len(args) == 3 {
		items, err := snapshot()
		if err != nil {
			return err
		}
		plain, err := json.Marshal(items)
		if err != nil {
			return err
		}
		data, err := crypt(plain, key, false)
		if err != nil {
			return err
		}
		if len(data) > 2*limit {
			return errors.New("archive too large")
		}
		if _, err = decode(data, key); err != nil {
			return err
		}
		return write(args[2], data)
	}
	data, err := read(args[2], 2*limit)
	if err != nil {
		return err
	}
	items, err := decode(data, key)
	if err != nil {
		return err
	}
	if args[0] == "verify" && len(args) == 3 {
		return nil
	}
	if args[0] != "restore" || len(args) != 4 {
		return errors.New("expected restore KEY FILE NEW_DIRECTORY")
	}
	if err = os.Mkdir(args[3], 0700); err != nil {
		return err
	}
	for path, content := range items {
		target := filepath.Join(args[3], path)
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		if err = write(target, content); err != nil {
			return err
		}
	}
	fmt.Println("Recovered files only. Review network settings and service permissions before activation.")
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("OK", role)
}
