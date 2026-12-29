package api

import (
	"errors"
	"net/http"

	"github.com/anatolyduzenko/AegisVlt/internal/oidc"
	"github.com/anatolyduzenko/AegisVlt/internal/vault"
)

// fetch returns an environment to a workload with a valid OIDC token. There
// are no policies yet, so every valid token may fetch every environment.
func (s *server) fetch(c *call) error {
	claims, err := s.Verifier.Verify(c.r.Context(), c.bearer())
	if errors.Is(err, oidc.ErrInvalidToken) {
		return unauthorized(err)
	}
	if errors.Is(err, oidc.ErrUnavailable) {
		return &apiError{status: http.StatusServiceUnavailable, code: CodeUnavailable,
			message: "the token cannot be checked at the moment, try again later", cause: err}
	}
	if err != nil {
		return err
	}
	c.caller = claims.Subject

	var req FetchRequest
	if err := c.decode(&req, maxBodyBytes); err != nil {
		return err
	}
	bundle, err := s.Fetcher.Fetch(c.r.Context(), req.Project, req.Environment)
	if errors.Is(err, vault.ErrNotFound) {
		// The same answer as for a denial, so that workloads cannot find out
		// which projects and environments exist.
		return &apiError{status: http.StatusForbidden, code: CodeDenied, message: "access denied"}
	}
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, FetchResponse{Version: bundle.Version, Secrets: bundle.Secrets})
}
