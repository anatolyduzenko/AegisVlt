// Package envelope seals and opens secret values with AES-256-GCM and
// derives the additional authenticated data that binds a ciphertext to
// its project, environment, name and version.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
)

// ErrDecrypt is returned for every failure to open a blob, without detail,
// so that error messages never reveal why decryption failed.
var ErrDecrypt = errors.New("aegisvlt: cannot decrypt")

// Overhead is how much longer a sealed blob is than its plaintext: a 12-byte
// nonce and a 16-byte tag.
const Overhead = 28

// aadPrefix names the AAD scheme. It is never changed for an existing
// deployment, because every stored ciphertext was sealed under it.
const aadPrefix = "aegisvlt/secret/v1"

// SecretID identifies where a sealed value belongs. All four fields are
// part of the AAD, so a ciphertext cannot be moved between rows.
type SecretID struct {
	ProjectID     string
	EnvironmentID string
	Name          string
	Version       int64
}

// AAD returns the additional authenticated data for this identifier:
// the scheme name, then each string field as a 4-byte big-endian length
// followed by its bytes, then the version as 8 bytes big-endian.
// Length prefixes make the field boundaries unambiguous.
func (id SecretID) AAD() []byte {
	buf := []byte(aadPrefix)
	for _, s := range []string{id.ProjectID, id.EnvironmentID, id.Name} {
		buf = appendField(buf, s)
	}
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], uint64(id.Version))
	return append(buf, v[:]...)
}

// appendField appends s to buf as a 4-byte big-endian length followed by
// its bytes.
func appendField(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
	return append(buf, s...)
}

// NewDataKey returns 32 random bytes for use as an AES-256-GCM data key.
func NewDataKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// Seal encrypts plaintext under key. The random 96-bit nonce is
// generated inside the AEAD and prepended to the ciphertext, so the
// result is nonce-ciphertext-tag. aad binds the result to its SecretID.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newRandomNonceGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nil, plaintext, aad), nil
}

// Open decrypts a blob produced by Seal. Every failure, including a short
// or malformed blob, a wrong key and a wrong AAD, returns ErrDecrypt.
func Open(key, blob, aad []byte) ([]byte, error) {
	gcm, err := newRandomNonceGCM(key)
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(blob) < gcm.Overhead() {
		return nil, ErrDecrypt
	}
	plaintext, err := gcm.Open(nil, nil, blob, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

func newRandomNonceGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
