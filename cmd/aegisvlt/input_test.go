package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSecretValue(t *testing.T) {
	const limit = 64 << 10
	for in, want := range map[string]string{
		"pw\n": "pw", "pw\r\n": "pw", "pw\n\n": "pw\n", "pw": "pw", "": "", "\n": "", "pw\r": "pw\r", "a\nb\n": "a\nb",
		strings.Repeat("x", limit) + "\r\n": strings.Repeat("x", limit),
	} {
		got, err := readSecretValue(strings.NewReader(in), "")
		if err != nil || got != want {
			t.Errorf("stdin of %d bytes: got %d bytes, %v, want %d bytes", len(in), len(got), err, len(want))
		}
	}

	path := filepath.Join(t.TempDir(), "value")
	if err := os.WriteFile(path, []byte("pw\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if got, err := readSecretValue(strings.NewReader("ignored"), path); err != nil || got != "pw\n" {
		t.Errorf("file: got %q, %v, want it exactly", got, err)
	}
}

func TestReadSecretValueRejects(t *testing.T) {
	for name, in := range map[string]string{
		"too long": strings.Repeat("x", 64<<10+1), "invalid UTF-8": "hunter2\xff", "NUL": "hunter2\x00",
	} {
		got, err := readSecretValue(strings.NewReader(in), "")
		if err == nil || got != "" {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: error repeats the value", name)
		}
	}
	if _, err := readSecretValue(strings.NewReader("pw"), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file: accepted")
	}
}
