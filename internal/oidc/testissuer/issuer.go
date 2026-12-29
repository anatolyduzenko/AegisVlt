// Package testissuer is an OIDC issuer for tests and the demo. It signs any
// claims for anyone who asks, so it must never be trusted by a real server.
package testissuer

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// keyID is the same for every issuer, so that a token signed by another
	// issuer's key fails on its signature and not on an unknown key ID.
	keyID         = "test"
	tokenLifetime = 5 * time.Minute
	maxBody       = 64 << 10
)

// Issuer signs tokens with an RSA key that exists only in memory.
type Issuer struct {
	url    string
	public jose.JSONWebKey
	signer jose.Signer
}

// New returns an issuer that is reachable at issuerURL.
func New(issuerURL string) (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, fmt.Errorf("test issuer: %w", err)
	}
	private := jose.JSONWebKey{Key: key, KeyID: keyID, Algorithm: string(jose.RS256), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: private}, nil)
	if err != nil {
		return nil, fmt.Errorf("test issuer: %w", err)
	}
	return &Issuer{url: issuerURL, public: private.Public(), signer: signer}, nil
}

// Mint signs the claims. It fills in iss, iat, exp and jti when they are
// missing. A claim that is present with the value nil is left out.
func (i *Issuer) Mint(claims map[string]any) (string, error) {
	now := time.Now()
	all := map[string]any{
		"iss": i.url,
		"iat": now.Unix(),
		"exp": now.Add(tokenLifetime).Unix(),
		"jti": rand.Text(),
	}
	maps.Copy(all, claims)
	maps.DeleteFunc(all, func(_ string, value any) bool { return value == nil })

	payload, err := json.Marshal(all)
	if err != nil {
		return "", fmt.Errorf("test issuer: %w", err)
	}
	signed, err := i.signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("test issuer: %w", err)
	}
	return signed.CompactSerialize()
}

// Handler serves the discovery document, the public key, and POST /token,
// which takes a JSON object of claims and returns a raw token.
func (i *Issuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                i.url,
			"jwks_uri":                              i.url + "/jwks",
			"id_token_signing_alg_values_supported": []string{string(jose.RS256)},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{i.public}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		var claims map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&claims); err != nil {
			http.Error(w, "body must be a JSON object of claims", http.StatusBadRequest)
			return
		}
		token, err := i.Mint(claims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, token)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
