package envelope

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key, err := NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("NewDataKey returned %d bytes, want 32", len(key))
	}
	aad := SecretID{ProjectID: "p1", EnvironmentID: "e1", Name: "DB_URL", Version: 1}.AAD()

	inputs := [][]byte{
		[]byte(""),
		[]byte("hunter2"),
		[]byte("пароль"),
	}
	big := make([]byte, 64*1024)
	if _, err := rand.Read(big); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	inputs = append(inputs, big)

	for _, in := range inputs {
		blob, err := Seal(key, in, aad)
		if err != nil {
			t.Fatalf("Seal(len=%d): %v", len(in), err)
		}
		out, err := Open(key, blob, aad)
		if err != nil {
			t.Fatalf("Open(len=%d): %v", len(in), err)
		}
		if !bytes.Equal(out, in) {
			t.Fatalf("round trip mismatch for input of length %d", len(in))
		}
	}
}

func TestSealIsRandomized(t *testing.T) {
	key, err := NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	aad := SecretID{ProjectID: "p1", EnvironmentID: "e1", Name: "DB_URL", Version: 1}.AAD()
	a, err := Seal(key, []byte("hunter2"), aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	b, err := Seal(key, []byte("hunter2"), aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same input produced identical blobs")
	}
}

func TestOpenRejectsFlippedBit(t *testing.T) {
	key, err := NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	aad := SecretID{ProjectID: "p1", EnvironmentID: "e1", Name: "DB_URL", Version: 3}.AAD()
	blob, err := Seal(key, []byte("hunter2"), aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	for i := range blob {
		mutated := append([]byte(nil), blob...)
		mutated[i] ^= 0xFF
		if _, err := Open(key, mutated, aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flipping byte %d: err = %v, want ErrDecrypt", i, err)
		}
	}
}

func TestOpenRejectsTruncatedBlob(t *testing.T) {
	key, err := NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	aad := SecretID{ProjectID: "p1", EnvironmentID: "e1", Name: "DB_URL", Version: 3}.AAD()
	blob, err := Seal(key, []byte("hunter2"), aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	for _, n := range []int{0, 11, 27} {
		if _, err := Open(key, blob[:n], aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("truncated to %d bytes: err = %v, want ErrDecrypt", n, err)
		}
	}
}

func TestOpenRejectsMovedCiphertext(t *testing.T) {
	key, err := NewDataKey()
	if err != nil {
		t.Fatalf("NewDataKey: %v", err)
	}
	base := SecretID{ProjectID: "p1", EnvironmentID: "e1", Name: "DB_URL", Version: 3}
	blob, err := Seal(key, []byte("hunter2"), base.AAD())
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	variants := []SecretID{
		{ProjectID: "p2", EnvironmentID: "e1", Name: "DB_URL", Version: 3},
		{ProjectID: "p1", EnvironmentID: "e2", Name: "DB_URL", Version: 3},
		{ProjectID: "p1", EnvironmentID: "e1", Name: "DB_URI", Version: 3},
		{ProjectID: "p1", EnvironmentID: "e1", Name: "DB_URL", Version: 4},
	}
	for _, v := range variants {
		if _, err := Open(key, blob, v.AAD()); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("AAD %+v: err = %v, want ErrDecrypt", v, err)
		}
	}
}

func TestAADIsUnambiguous(t *testing.T) {
	a := SecretID{ProjectID: "ab", EnvironmentID: "c", Name: "N", Version: 1}.AAD()
	b := SecretID{ProjectID: "a", EnvironmentID: "bc", Name: "N", Version: 1}.AAD()
	if bytes.Equal(a, b) {
		t.Fatal("field boundaries are ambiguous")
	}
}
