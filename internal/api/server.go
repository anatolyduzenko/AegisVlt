// Package api is the HTTP API of the server.
package api

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anatolyduzenko/AegisVlt/internal/admin"
	"github.com/anatolyduzenko/AegisVlt/internal/oidc"
	"github.com/anatolyduzenko/AegisVlt/internal/vault"
)

const (
	maxBodyBytes = 64 << 10
	// maxChangeBytes is for changes of secrets. An environment holds up to
	// 1 MiB of values, and JSON may need six bytes for one, as in \u0001.
	maxChangeBytes = 8 << 20
	readyTimeout   = 2 * time.Second
)

// Fetcher returns the secrets of an environment.
type Fetcher interface {
	Fetch(ctx context.Context, project, env string) (vault.Bundle, error)
}

// Config holds what the API needs. All fields are required.
type Config struct {
	Vault    *vault.Vault
	Fetcher  Fetcher
	Pool     *pgxpool.Pool
	Verifier *oidc.Verifier
	Log      *slog.Logger
}

type server struct {
	Config
}

// New returns the handler for all routes.
func New(config Config) http.Handler {
	s := &server{config}
	const environment = "/v1/admin/projects/{project}/environments/{environment}"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handle(s.health))
	mux.HandleFunc("GET /readyz", s.handle(s.ready))
	mux.HandleFunc("POST /v1/fetch", s.handle(s.fetch))
	mux.HandleFunc("GET /v1/admin/projects", s.handle(s.anyRole(s.listProjects)))
	mux.HandleFunc("POST /v1/admin/projects", s.handle(s.adminOnly(s.createProject)))
	mux.HandleFunc("POST /v1/admin/projects/{project}/environments", s.handle(s.adminOnly(s.createEnvironment)))
	mux.HandleFunc("GET "+environment+"/secrets", s.handle(s.anyRole(s.listSecrets)))
	mux.HandleFunc("PATCH "+environment+"/secrets", s.handle(s.adminOnly(s.changeSecrets)))
	mux.HandleFunc("GET "+environment+"/versions", s.handle(s.anyRole(s.listVersions)))
	mux.HandleFunc("POST "+environment+"/rollback", s.handle(s.adminOnly(s.rollback)))
	mux.HandleFunc("POST /v1/admin/keys/rewrap", s.handle(s.adminOnly(s.rewrap)))
	mux.HandleFunc("/", s.handle(func(*call) error {
		return &apiError{status: http.StatusNotFound, code: CodeNotFound, message: "no such route"}
	}))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// call is one request, and what the log says about it.
type call struct {
	w      http.ResponseWriter
	r      *http.Request
	caller string // admin name or token subject, once authenticated
	status int
}

// handle turns a returned error into a response, and logs every request.
//
// The log has the route pattern and not the path, because callers may put
// anything into a URL by mistake.
func (s *server) handle(next func(*call) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		c := &call{w: w, r: r}
		err := next(c)
		level := slog.LevelInfo
		var cause error
		if err != nil {
			e := toAPIError(err)
			cause = e.cause
			if e.status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
			if e.status >= http.StatusInternalServerError {
				level = slog.LevelError
			}
			c.json(e.status, ErrorResponse{ErrorDetail{Code: e.code, Message: e.message}})
		}

		_, route, found := strings.Cut(r.Pattern, " ")
		if !found {
			route = r.Pattern
		}
		attrs := []slog.Attr{
			slog.String("method", r.Method),
			slog.String("route", route),
			slog.Int("status", c.status),
			slog.Duration("duration", time.Since(start)),
		}
		if c.caller != "" {
			attrs = append(attrs, slog.String("caller", c.caller))
		}
		if cause != nil {
			attrs = append(attrs, slog.String("error", cause.Error()))
		}
		s.Log.LogAttrs(r.Context(), level, "request", attrs...)
	}
}

// empty responds without a body.
func (c *call) empty(status int) error {
	c.status = status
	c.w.WriteHeader(status)
	return nil
}

func (c *call) json(status int, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	c.w.Header().Set("Content-Type", "application/json")
	c.status = status
	c.w.WriteHeader(status)
	c.w.Write(data) // fails only if the client is gone
	return nil
}

// decode reads the request body, of at most limit bytes, into target.
//
// It uses encoding/json/v2, because v1 replaces invalid UTF-8 and lone
// surrogates without an error, which would store another value than the
// caller sent. Decoding errors may quote the body, so they are dropped.
func (c *call) decode(target any, limit int64) error {
	body, err := io.ReadAll(http.MaxBytesReader(c.w, c.r.Body, limit))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return &apiError{status: http.StatusRequestEntityTooLarge, code: CodeTooLarge, message: fmt.Sprintf("request body is larger than %d bytes", limit)}
	}
	if err != nil {
		return &apiError{status: http.StatusBadRequest, code: CodeInvalid, message: "cannot read the request body"}
	}
	if err := json.Unmarshal(body, target, json.RejectUnknownMembers(true), rejectNullStrings); err != nil {
		return &apiError{status: http.StatusBadRequest, code: CodeInvalid,
			message: "request body must be valid JSON in UTF-8, with only the fields of this route, no duplicate names and no null values"}
	}
	return nil
}

// rejectNullStrings makes null an error where a string is expected. By
// default it becomes "", which would replace a secret with an empty one.
var rejectNullStrings = json.WithUnmarshalers(json.UnmarshalFromFunc(func(d *jsontext.Decoder, _ *string) error {
	if d.PeekKind() == 'n' {
		return errors.New("null is not a string")
	}
	return errors.ErrUnsupported // decode it as usual
}))

// bearer returns the token of the request, or "".
func (c *call) bearer() string {
	scheme, token, _ := strings.Cut(c.r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return token
}

// apiError is an error with a response. The cause is logged only.
type apiError struct {
	status  int
	code    string
	message string
	cause   error
}

func (e *apiError) Error() string { return e.message }

func unauthorized(cause error) error {
	return &apiError{status: http.StatusUnauthorized, code: CodeUnauthorized, message: "missing or invalid token", cause: cause}
}

// toAPIError decides what the caller learns. Anything unexpected becomes a
// plain internal error.
func toAPIError(err error) *apiError {
	var known *apiError
	var invalid vault.InvalidError
	switch {
	case errors.As(err, &known):
		return known
	case errors.As(err, &invalid):
		return &apiError{status: http.StatusBadRequest, code: CodeInvalid, message: invalid.Reason}
	case errors.Is(err, vault.ErrNotFound):
		return &apiError{status: http.StatusNotFound, code: CodeNotFound, message: "no such project or environment"}
	case errors.Is(err, vault.ErrExists):
		return &apiError{status: http.StatusConflict, code: CodeExists, message: "name is already in use"}
	default:
		return &apiError{status: http.StatusInternalServerError, code: CodeInternal, message: "internal error", cause: err}
	}
}

func (s *server) health(c *call) error { return c.empty(http.StatusOK) }

func (s *server) ready(c *call) error {
	ctx, cancel := context.WithTimeout(c.r.Context(), readyTimeout)
	defer cancel()
	if err := s.Pool.Ping(ctx); err != nil {
		return c.empty(http.StatusServiceUnavailable)
	}
	return c.empty(http.StatusOK)
}

// anyRole lets admins and auditors through.
func (s *server) anyRole(next func(*call) error) func(*call) error {
	return s.withRole(next, admin.RoleAdmin, admin.RoleAuditor)
}

func (s *server) adminOnly(next func(*call) error) func(*call) error {
	return s.withRole(next, admin.RoleAdmin)
}

func (s *server) withRole(next func(*call) error, allowed ...admin.Role) func(*call) error {
	return func(c *call) error {
		id, err := admin.Authenticate(c.r.Context(), s.Pool, c.bearer())
		if errors.Is(err, admin.ErrUnauthorized) {
			return unauthorized(nil)
		}
		if err != nil {
			return err
		}
		c.caller = id.Name
		for _, role := range allowed {
			if id.Role == role {
				return next(c)
			}
		}
		return &apiError{status: http.StatusForbidden, code: CodeDenied, message: "this needs the admin role"}
	}
}
