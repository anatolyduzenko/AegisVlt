package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/anatolyduzenko/AegisVlt/internal/oidc/testissuer"
)

const audience = "aegisvlt-test"

// serve starts a server whose handler needs to know the server's URL.
func serve(t *testing.T, handler func(url string) http.Handler) (url string) {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	url = "http://" + server.Listener.Addr().String()
	server.Config.Handler = handler(url)
	server.Start()
	t.Cleanup(server.Close)
	return url
}

func newIssuer(t *testing.T, url string) *testissuer.Issuer {
	t.Helper()
	issuer, err := testissuer.New(url)
	if err != nil {
		t.Fatalf("testissuer.New: %v", err)
	}
	return issuer
}

func startIssuer(t *testing.T) (issuer *testissuer.Issuer, url string) {
	t.Helper()
	url = serve(t, func(url string) http.Handler {
		issuer = newIssuer(t, url)
		return issuer.Handler()
	})
	return issuer, url
}

func newVerifier(t *testing.T, url string) *Verifier {
	t.Helper()
	v, err := NewVerifier(t.Context(), url, audience)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func mint(t *testing.T, issuer *testissuer.Issuer, claims map[string]any) string {
	t.Helper()
	token, err := issuer.Mint(claims)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	return token
}

func segment(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func hs256(input string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// publishedKey returns the issuer's public key, as an attacker would get it.
func publishedKey(t *testing.T, url string) jose.JSONWebKey {
	t.Helper()
	resp, err := http.Get(url + "/jwks")
	if err != nil {
		t.Fatalf("GET /jwks: %v", err)
	}
	defer resp.Body.Close()
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil || len(set.Keys) != 1 {
		t.Fatalf("decode JWKS: %d keys, %v", len(set.Keys), err)
	}
	return set.Keys[0]
}

func TestVerifyAcceptsValidToken(t *testing.T) {
	issuer, url := startIssuer(t)
	expiry := time.Now().Add(time.Minute).Truncate(time.Second)
	raw := mint(t, issuer, map[string]any{
		"aud": []string{"other", audience}, "sub": "repo:shop", "jti": "id-1", "exp": expiry.Unix(),
	})
	got, err := newVerifier(t, url).Verify(t.Context(), raw)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Subject != "repo:shop" || got.TokenID != "id-1" || !got.Expiry.Equal(expiry) {
		t.Fatalf("Claims = %+v", got)
	}
}

func TestIssuerFillsInClaims(t *testing.T) {
	issuer, url := startIssuer(t)
	v := newVerifier(t, url)
	a, err := v.Verify(t.Context(), mint(t, issuer, map[string]any{"aud": audience}))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	b, err := v.Verify(t.Context(), mint(t, issuer, map[string]any{"aud": audience}))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if a.TokenID == "" || a.TokenID == b.TokenID {
		t.Fatalf("token IDs %q and %q, want two different ones", a.TokenID, b.TokenID)
	}
	if left := time.Until(a.Expiry); left > 5*time.Minute || left < 4*time.Minute {
		t.Fatalf("token expires in %v, want about 5m", left)
	}
}

func TestTokenEndpoint(t *testing.T) {
	_, url := startIssuer(t)
	v := newVerifier(t, url)
	resp, err := http.Post(url+"/token", "application/json", strings.NewReader(`{"aud":"`+audience+`","sub":"demo"}`))
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /token: %s, %v", resp.Status, err)
	}
	got, err := v.Verify(t.Context(), string(body))
	if err != nil || got.Subject != "demo" {
		t.Fatalf("Verify = %+v, %v", got, err)
	}
}

func TestVerifyRejects(t *testing.T) {
	issuer, url := startIssuer(t)
	v := newVerifier(t, url)
	public := publishedKey(t, url)
	der, err := x509.MarshalPKIXPublicKey(public.Key)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	good := map[string]any{
		"iss": url, "aud": audience, "sub": "attacker", "jti": "x",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
	with := func(name string, value any) map[string]any {
		claims := map[string]any{"aud": audience, "sub": "s"}
		claims[name] = value
		return claims
	}
	unsigned := segment(t, map[string]string{"alg": "none"}) + "." + segment(t, good) + "."
	hsInput := segment(t, map[string]string{"alg": "HS256", "kid": public.KeyID}) + "." + segment(t, good)
	valid := mint(t, issuer, good)
	if _, err := v.Verify(t.Context(), valid); err != nil {
		t.Fatalf("the unmodified token must be valid: %v", err)
	}
	parts := strings.Split(valid, ".")

	for name, raw := range map[string]string{
		"wrong audience":   mint(t, issuer, with("aud", "someone-else")),
		"missing audience": mint(t, issuer, with("aud", nil)),
		"wrong issuer":     mint(t, issuer, with("iss", "https://evil.example")),
		"expired":          mint(t, issuer, with("exp", time.Now().Add(-time.Minute).Unix())),
		"missing exp":      mint(t, issuer, with("exp", nil)),
		"not yet valid":    mint(t, issuer, with("nbf", time.Now().Add(time.Hour).Unix())),
		"other key":        mint(t, newIssuer(t, url), good),
		"alg none":         unsigned,
		"HS256 with DER":   hs256(hsInput, der),
		"HS256 with PEM":   hs256(hsInput, publicPEM),
		"changed claims":   parts[0] + "." + segment(t, with("sub", "admin")) + "." + parts[2],
		"no signature":     parts[0] + "." + parts[1] + ".",
		"garbage":          "garbage",
		"empty":            "",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := v.Verify(t.Context(), raw)
			if !errors.Is(err, ErrInvalidToken) || got != (Claims{}) {
				t.Fatalf("Verify = %+v, %v, want ErrInvalidToken", got, err)
			}
			// Errors are logged, so they must not repeat any part of a token.
			for _, part := range strings.Split(raw, ".") {
				if part != "" && part != "garbage" && strings.Contains(err.Error(), part) {
					t.Errorf("error repeats part of the token: %v", err)
				}
			}
		})
	}
}

// The library accepts every algorithm that the issuer advertises, unless
// told otherwise.
func TestVerifyAcceptsOnlyRS256(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	url := serve(t, func(url string) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{
				"issuer": url, "jwks_uri": url + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256", "RS512"},
			})
		})
		mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k"}}})
		})
		return mux
	})
	v := newVerifier(t, url)
	for alg, accepted := range map[jose.SignatureAlgorithm]bool{jose.RS256: true, jose.RS512: false, jose.PS256: false} {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		claims, err := json.Marshal(map[string]any{
			"iss": url, "aud": audience, "sub": "s", "exp": time.Now().Add(time.Minute).Unix(),
		})
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		signed, err := signer.Sign(claims)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatalf("CompactSerialize: %v", err)
		}
		if _, err := v.Verify(t.Context(), raw); accepted != (err == nil) || !accepted && !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: err = %v, want accepted = %v", alg, err, accepted)
		}
	}
}

func TestNewVerifierWaitsForIssuer(t *testing.T) {
	var calls atomic.Int32
	url := serve(t, func(url string) http.Handler {
		ready := newIssuer(t, url).Handler()
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) <= 2 {
				http.Error(w, "starting", http.StatusServiceUnavailable)
				return
			}
			ready.ServeHTTP(w, r)
		})
	})
	newVerifier(t, url)
	if got := calls.Load(); got != 3 {
		t.Fatalf("discovery called %d times, want 3", got)
	}
}

func TestNewVerifierStopsWithContext(t *testing.T) {
	url := serve(t, func(string) http.Handler { return http.NotFoundHandler() })
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := NewVerifier(ctx, url, audience); err == nil {
		t.Fatal("NewVerifier succeeded without an issuer")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("NewVerifier took %v after its context ended", took)
	}
}

func TestNewVerifierRejectsAtOnce(t *testing.T) {
	_, url := startIssuer(t)
	for name, in := range map[string][2]string{
		"empty audience":  {url, ""},
		"empty issuer":    {"", audience},
		"issuer mismatch": {url + "/", audience},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, err := NewVerifier(ctx, in[0], in[1]); err == nil {
				t.Fatal("NewVerifier accepted it")
			}
			if ctx.Err() != nil {
				t.Fatal("NewVerifier kept retrying an error that cannot go away")
			}
		})
	}
}

// The keys are fetched when the first token arrives, and again for a key ID
// that is not known.
func TestVerifyWithoutKeys(t *testing.T) {
	var issuer *testissuer.Issuer
	var down atomic.Bool
	down.Store(true)
	url := serve(t, func(url string) http.Handler {
		issuer = newIssuer(t, url)
		handler := issuer.Handler()
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/jwks" && down.Load() {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			handler.ServeHTTP(w, r)
		})
	})
	v := newVerifier(t, url)
	raw := mint(t, issuer, map[string]any{"aud": audience})
	if _, err := v.Verify(t.Context(), raw); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	if _, err := v.Verify(t.Context(), "garbage"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("garbage: err = %v, want ErrInvalidToken", err)
	}
	down.Store(false)
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Fatalf("after the outage: %v", err)
	}
	down.Store(true)
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Fatalf("with cached keys: %v", err)
	}
}
