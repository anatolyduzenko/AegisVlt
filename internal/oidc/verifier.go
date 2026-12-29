// Package oidc verifies the OIDC tokens that workloads present.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
	return &Verifier{verifier: provider.VerifierContext(ctx, &gooidc.Config{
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
	token, err := v.verifier.Verify(ctx, raw)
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
