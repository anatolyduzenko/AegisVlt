// Package client calls the server's HTTP API.
package client

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/anatolyduzenko/AegisVlt/internal/api"
)

const (
	timeout = 30 * time.Second
	// maxResponseBytes leaves room for 1 MiB of values with every byte
	// escaped, and for a long history.
	maxResponseBytes = 32 << 20
)

// Error is an error that the server reported.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

// Client is safe for concurrent use.
type Client struct {
	base string
	http *http.Client
}

// New returns a client for the server at serverURL. Without allowPlainHTTP
// it accepts only https URLs, and http URLs on this machine.
func New(serverURL string, allowPlainHTTP bool) (*Client, error) {
	u, err := url.Parse(serverURL)
	switch {
	// The URL is not repeated, because it may contain a password.
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "":
		return nil, errors.New("server URL must look like https://host:port")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("server URL must not contain credentials, a query or a fragment")
	case u.Scheme == "http" && !allowPlainHTTP && !isLoopback(u.Hostname()):
		return nil, fmt.Errorf("refusing to send secrets to %s without TLS: use https, or set AEGISVLT_ALLOW_PLAIN_HTTP=true", u.Host)
	}
	return &Client{
		base: strings.TrimSuffix(u.String(), "/"),
		http: &http.Client{
			Timeout: timeout,
			// A redirect could send the token or a value to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// Fetch returns the secrets of an environment to the holder of an OIDC
// token.
func (c *Client) Fetch(ctx context.Context, oidcToken, project, env string) (api.FetchResponse, error) {
	var resp api.FetchResponse
	err := c.do(ctx, oidcToken, "POST", "/v1/fetch", api.FetchRequest{Project: project, Environment: env}, &resp)
	return resp, err
}

// Admin returns the admin part of the API, used with an admin token.
func (c *Client) Admin(token string) *Admin { return &Admin{client: c, token: token} }

// Admin has one method per admin route.
type Admin struct {
	client *Client
	token  string
}

const adminBase = "/v1/admin/projects"

func (a *Admin) ListProjects(ctx context.Context) ([]api.Project, error) {
	var resp api.ProjectsResponse
	err := a.client.do(ctx, a.token, "GET", adminBase, nil, &resp)
	return resp.Projects, err
}

func (a *Admin) CreateProject(ctx context.Context, name string) error {
	return a.client.do(ctx, a.token, "POST", adminBase, api.CreateRequest{Name: name}, nil)
}

func (a *Admin) CreateEnvironment(ctx context.Context, project, name string) error {
	p, err := segment("project", project)
	if err != nil {
		return err
	}
	return a.client.do(ctx, a.token, "POST", adminBase+p+"/environments", api.CreateRequest{Name: name}, nil)
}

func (a *Admin) ListSecrets(ctx context.Context, project, env string) ([]api.Secret, error) {
	var resp api.SecretsResponse
	err := a.inEnvironment(ctx, "GET", project, env, "/secrets", nil, &resp)
	return resp.Secrets, err
}

// ChangeSecrets returns the version that the change created.
func (a *Admin) ChangeSecrets(ctx context.Context, project, env string, change api.ChangeRequest) (int64, error) {
	var resp api.VersionResponse
	err := a.inEnvironment(ctx, "PATCH", project, env, "/secrets", change, &resp)
	return resp.Version, err
}

func (a *Admin) ListVersions(ctx context.Context, project, env string) ([]api.Version, error) {
	var resp api.VersionsResponse
	err := a.inEnvironment(ctx, "GET", project, env, "/versions", nil, &resp)
	return resp.Versions, err
}

// Rollback returns the version that it created.
func (a *Admin) Rollback(ctx context.Context, project, env string, to int64) (int64, error) {
	var resp api.VersionResponse
	err := a.inEnvironment(ctx, "POST", project, env, "/rollback", api.RollbackRequest{To: to}, &resp)
	return resp.Version, err
}

func (a *Admin) Rewrap(ctx context.Context) (api.RewrapResponse, error) {
	var resp api.RewrapResponse
	err := a.client.do(ctx, a.token, "POST", "/v1/admin/keys/rewrap", nil, &resp)
	return resp, err
}

func (a *Admin) inEnvironment(ctx context.Context, method, project, env, suffix string, body, target any) error {
	p, err := segment("project", project)
	if err != nil {
		return err
	}
	e, err := segment("environment", env)
	if err != nil {
		return err
	}
	return a.client.do(ctx, a.token, method, adminBase+p+"/environments"+e+suffix, body, target)
}

// segment returns name as one escaped path segment, with a leading slash.
// It refuses names that would turn the path into another one.
func segment(kind, name string) (string, error) {
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("%s name is not valid", kind)
	}
	return "/" + url.PathEscape(name), nil
}

// do sends a request. body and target may be nil. Errors never repeat what
// was sent or received, except for the server's own error message.
func (c *Client) do(ctx context.Context, token, method, path string, body, target any) error {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errors.New("the request contains text that is not valid UTF-8")
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read the server's answer: %w", err)
	}
	if len(data) > maxResponseBytes {
		return errors.New("the server's answer is too large")
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var failure api.ErrorResponse
		if json.Unmarshal(data, &failure) != nil || failure.Error.Message == "" {
			return &Error{Status: resp.StatusCode, Message: fmt.Sprintf("unexpected answer: HTTP status %d", resp.StatusCode)}
		}
		return &Error{Status: resp.StatusCode, Code: failure.Error.Code, Message: failure.Error.Message}
	}
	if target == nil {
		return nil
	}
	if json.Unmarshal(data, target) != nil {
		return errors.New("the server's answer is not in the expected format")
	}
	return nil
}
