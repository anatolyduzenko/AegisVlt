package envelope

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

const masterKeySize = 32

// LoadKeyFile reads master keys from a file with one "<id>:<base64 of 32
// bytes>" per line. Blank lines and lines starting with # are ignored. The
// first key is active, and the rest only unwrap.
//
// Files accessible by "other" are refused. Group access is allowed, because
// Kubernetes secret mounts need it. Errors name the line number and never
// its content, because any part of a malformed line may be key material.
func LoadKeyFile(path string) (MasterKeys, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("master key file: %w", err)
	}
	defer f.Close()

	// Stat the open file, so that the check covers the file being read.
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("master key file: %w", err)
	}
	if mode := info.Mode().Perm(); mode&0o007 != 0 {
		return nil, fmt.Errorf("master key file %s: mode %04o gives access to other users, expected 0600 or 0640", path, mode)
	}

	loaded := &localKeys{keys: make(map[string][]byte)}
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, key, err := parseKeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("master key file %s: line %d: %w", path, n, err)
		}
		if loaded.Has(id) {
			return nil, fmt.Errorf("master key file %s: line %d: duplicate key ID", path, n)
		}
		if loaded.activeID == "" {
			loaded.activeID = id
		}
		loaded.keys[id] = key
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("master key file %s: %w", path, err)
	}
	if loaded.activeID == "" {
		return nil, fmt.Errorf("master key file %s: no keys", path)
	}
	return loaded, nil
}

func parseKeyLine(line string) (id string, key []byte, err error) {
	id, encoded, ok := strings.Cut(line, ":")
	if !ok || id == "" {
		return "", nil, errors.New("expected <id>:<base64 key>")
	}
	key, err = base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return "", nil, errors.New("key is not valid base64")
	}
	if len(key) != masterKeySize {
		return "", nil, fmt.Errorf("key must be %d bytes", masterKeySize)
	}
	return id, key, nil
}

// GenerateKeyLine returns a key file line, without a newline, holding a new
// random master key under a random ID of 8 hex characters.
func GenerateKeyLine() (string, error) {
	id := make([]byte, 4)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	key := make([]byte, masterKeySize)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return hex.EncodeToString(id) + ":" + base64.StdEncoding.EncodeToString(key), nil
}
