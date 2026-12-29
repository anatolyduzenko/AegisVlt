package envelope

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// keyLine returns a key file line whose 32 key bytes all equal fill.
func keyLine(id string, fill byte) string {
	return id + ":" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func writeKeyFile(t *testing.T, mode os.FileMode, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// Chmod separately, so that the umask cannot change the mode under test.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	return path
}

func mustLoad(t *testing.T, lines ...string) MasterKeys {
	t.Helper()
	keys, err := LoadKeyFile(writeKeyFile(t, 0o600, lines...))
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	return keys
}

func mustWrap(t *testing.T, keys MasterKeys, environmentID string) (dataKey []byte, w Wrapped) {
	t.Helper()
	dataKey, err := NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	w, err = keys.Wrap(dataKey, environmentID)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	return dataKey, w
}

func TestKeyFileRoundTrip(t *testing.T) {
	line, err := GenerateKeyLine()
	if err != nil {
		t.Fatalf("GenerateKeyLine: %v", err)
	}
	id, _, _ := strings.Cut(line, ":")
	if !regexp.MustCompile(`^[0-9a-f]{8}$`).MatchString(id) {
		t.Fatalf("generated ID %q is not 8 hex characters", id)
	}

	keys := mustLoad(t, "# master keys", "", line)
	if keys.ActiveID() != id {
		t.Fatalf("ActiveID = %q, want %q", keys.ActiveID(), id)
	}
	dataKey, w := mustWrap(t, keys, "e1")
	if w.KeyID != id {
		t.Fatalf("Wrapped.KeyID = %q, want %q", w.KeyID, id)
	}
	got, err := keys.Unwrap(w, "e1")
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, dataKey) {
		t.Fatal("unwrapped data key differs from the original")
	}
}

func TestGeneratedKeyLinesDiffer(t *testing.T) {
	a, err := GenerateKeyLine()
	if err != nil {
		t.Fatalf("GenerateKeyLine: %v", err)
	}
	b, err := GenerateKeyLine()
	if err != nil {
		t.Fatalf("GenerateKeyLine: %v", err)
	}
	_, keyA, _ := strings.Cut(a, ":")
	_, keyB, _ := strings.Cut(b, ":")
	if keyA == keyB {
		t.Fatal("two generated lines hold the same key")
	}
}

func TestSecondKeyStillUnwraps(t *testing.T) {
	dataKey, w := mustWrap(t, mustLoad(t, keyLine("A", 1)), "e1")

	keys := mustLoad(t, keyLine("B", 2), keyLine("A", 1))
	if keys.ActiveID() != "B" {
		t.Fatalf("ActiveID = %q, want B", keys.ActiveID())
	}
	if !keys.Has("A") || !keys.Has("B") || keys.Has("C") {
		t.Fatalf("Has: A=%v B=%v C=%v, want true true false", keys.Has("A"), keys.Has("B"), keys.Has("C"))
	}
	got, err := keys.Unwrap(w, "e1")
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, dataKey) {
		t.Fatal("unwrapped data key differs from the original")
	}
	if _, w := mustWrap(t, keys, "e1"); w.KeyID != "B" {
		t.Fatalf("new data key wrapped by %q, want B", w.KeyID)
	}
}

func TestUnwrapWithUnknownKey(t *testing.T) {
	_, w := mustWrap(t, mustLoad(t, keyLine("A", 1)), "e1")

	_, err := mustLoad(t, keyLine("B", 2)).Unwrap(w, "e1")
	var unknown UnknownKeyError
	if !errors.As(err, &unknown) {
		t.Fatalf("err = %v, want UnknownKeyError", err)
	}
	if unknown.KeyID != "A" {
		t.Fatalf("KeyID = %q, want A", unknown.KeyID)
	}
}

func TestUnwrapRejectsOtherEnvironment(t *testing.T) {
	keys := mustLoad(t, keyLine("A", 1))
	_, w := mustWrap(t, keys, "e1")
	if _, err := keys.Unwrap(w, "e2"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}

func TestLoadKeyFileRejects(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	good := keyLine("A", 1)
	tests := []struct {
		name  string
		mode  os.FileMode
		lines []string
		want  string // part of the error, so each case fails for its own reason
	}{
		{"empty file", 0o600, nil, "no keys"},
		{"only comments", 0o600, []string{"# nothing", ""}, "no keys"},
		{"16-byte key", 0o600, []string{"A:" + short}, "32 bytes"},
		{"bad base64", 0o600, []string{"A:!!!"}, "base64"},
		{"missing colon", 0o600, []string{"A"}, "<id>:<base64"},
		{"empty ID", 0o600, []string{keyLine("", 1)}, "<id>:<base64"},
		{"duplicate ID", 0o600, []string{good, keyLine("A", 2)}, "duplicate"},
		{"readable by other", 0o604, []string{good}, "0604"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadKeyFile(writeKeyFile(t, tt.mode, tt.lines...))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestLoadKeyFileAllowsGroupRead(t *testing.T) {
	if _, err := LoadKeyFile(writeKeyFile(t, 0o640, keyLine("A", 1))); err != nil {
		t.Fatalf("mode 0640: %v", err)
	}
}

func TestKeyFileErrorsDoNotLeakKey(t *testing.T) {
	const secret = "c2VjcmV0"
	tests := map[string]string{
		"bad base64":    "leakyid:" + secret + "!",
		"wrong length":  "leakyid:" + secret,
		"missing colon": secret,
		"duplicate ID":  keyLine("A", 2),
	}
	for name, line := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := LoadKeyFile(writeKeyFile(t, 0o600, "# comment", keyLine("A", 1), line))
			if err == nil {
				t.Fatal("malformed line accepted")
			}
			msg := err.Error()
			if !strings.Contains(msg, "line 3") {
				t.Errorf("error %q does not give the line number", msg)
			}
			_, key, _ := strings.Cut(line, ":")
			for _, leak := range []string{secret, "leakyid", key} {
				if leak != "" && strings.Contains(msg, leak) {
					t.Errorf("error %q repeats the line's content", msg)
				}
			}
		})
	}
}
