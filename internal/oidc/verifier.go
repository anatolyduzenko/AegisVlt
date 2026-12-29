// Package oidc verifies the OIDC tokens that workloads present.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
)

const (
	discoveryTimeout = 30 * time.Second
	discoveryRetry   = 500 * time.Millisecond
	requestTimeout   = 5 * time.Second
)

// ErrInvalidToken is returned for every token that fails verification. The
// wrapping error says why, and is meant for logs, not for the caller.
var ErrInvalidToken = errors.New("invalid OIDC token")

// ErrUnavailable is returned when a token cannot be checked, because the
// issuer's keys cannot be fetched. The token may be valid.
var ErrUnavailable = errors.New("cannot check OIDC token")

// Claims are the verified claims of a token.
type Claims struct {
	Subject string
	TokenID string
	Expiry  time.Time
}

// Verifier checks tokens from one issuer for one audience. It is safe for
// concurrent use.
type Verifier struct {
	verifier *gooidc.IDTokenVerifier
}

// NewVerifier reads the issuer's discovery document. It retries for up to
// 30 seconds, so that the issuer may start after the server.
func NewVerifier(ctx context.Context, issuer, audience string) (*Verifier, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("OIDC issuer and audience must not be empty")
	}
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	// The provider keeps this client for fetching signing keys later.
	ctx = gooidc.ClientContext(ctx, &http.Client{Timeout: requestTimeout})

	provider, err := discover(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	var metadata struct {
		KeysURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	keys := keySet{gooidc.NewRemoteKeySet(ctx, metadata.KeysURL)}
	return &Verifier{verifier: gooidc.NewVerifier(issuer, keys, &gooidc.Config{
		ClientID: audience,
		// Without this, every algorithm that the issuer advertises is accepted.
		SupportedSigningAlgs: []string{gooidc.RS256},
	})}, nil
}

func discover(ctx context.Context, issuer string) (*gooidc.Provider, error) {
	for {
		provider, err := gooidc.NewProvider(ctx, issuer)
		if err == nil {
			return provider, nil
		}
		// Waiting does not fix a wrong issuer URL.
		var mismatch *gooidc.IssuerMismatchError
		if errors.As(err, &mismatch) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(discoveryRetry):
		}
	}
}

// Verify checks the signature, issuer, audience and expiry of a token.
func (v *Verifier) Verify(ctx context.Context, raw string) (Claims, error) {
	var fetchErr error
	token, err := v.verifier.Verify(context.WithValue(ctx, fetchErrKey{}, &fetchErr), raw)
	if fetchErr != nil {
		return Claims{}, fmt.Errorf("%w: %w", ErrUnavailable, fetchErr)
	}
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	var extra struct {
		TokenID string `json:"jti"`
	}
	if err := token.Claims(&extra); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	return Claims{Subject: token.Subject, TokenID: extra.TokenID, Expiry: token.Expiry}, nil
}

// keySet reports a failure to fetch keys through the context, because the
// library turns it into the same kind of error as a wrong signature.
type keySet struct {
	remote gooidc.KeySet
}

// fetchErrKey is the context key of an *error that keySet sets.
type fetchErrKey struct{}

func (k keySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.remote.VerifySignature(ctx, jwt)
	// The library has no error value for this. TestVerifyWithoutKeys fails if
	// the text changes.
	if err != nil && strings.HasPrefix(err.Error(), "fetching keys") {
		if target, ok := ctx.Value(fetchErrKey{}).(*error); ok {
			*target = err
		}
	}
	return payload, err
}
