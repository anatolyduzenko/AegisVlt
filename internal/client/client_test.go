package client

import (
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anatolyduzenko/AegisVlt/internal/api"
	"github.com/anatolyduzenko/AegisVlt/internal/api/apitest"
)

func mustNew(t *testing.T, url string) *Client {
	t.Helper()
	c, err := New(url, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return mustNew(t, server.URL)
}

func TestPlainHTTPRefused(t *testing.T) {
	for url, accepted := range map[string]bool{
		"https://example.com":         true,
		"https://example.com:8443/":   true,
		"http://127.0.0.1:8443":       true,
		"http://[::1]:8443":           true,
		"http://localhost:8443":       true,
		"http://example.com":          false,
		"http://localhost.evil.com":   false,
		"http://127.0.0.1.evil.com":   false,
		"http://127.0.0.1@evil.com":   false,
		"http://0.0.0.0:8443":         false,
		"https://u:hunter2@localhost": false,
		"ftp://127.0.0.1":             false,
		"example.com":                 false,
		"https://":                    false,
		"":                            false,
	} {
		_, err := New(url, false)
		if (err == nil) != accepted {
			t.Errorf("New(%q): err = %v, want accepted = %v", url, err, accepted)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error repeats a password: %v", err)
		}
	}
	if _, err := New("http://example.com", true); err != nil {
		t.Errorf("plain HTTP allowed explicitly: %v", err)
	}
}

func TestFetch(t *testing.T) {
	server := apitest.New(t)
	c := mustNew(t, server.URL+"/") // a trailing slash must not matter
	a := c.Admin(server.AdminToken)
	if err := a.CreateProject(t.Context(), "shop"); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := a.CreateEnvironment(t.Context(), "shop", "prod"); err != nil {
		t.Fatalf("CreateEnvironment: %v", err)
	}
	want := map[string]string{
		"PEM": "-----BEGIN-----\nabc\r\n", "UNICODE": "пароль 🔑", "EMPTY": "", "HTML": "<a href=\"x\">&'\u2028</a>", "CONTROL": "\x01\t\x7f",
	}
	if _, err := a.ChangeSecrets(t.Context(), "shop", "prod", api.ChangeRequest{Set: want}); err != nil {
		t.Fatalf("ChangeSecrets: %v", err)
	}
	got, err := c.Fetch(t.Context(), server.WorkloadToken, "shop", "prod")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if got.Version != 1 || !maps.Equal(got.Secrets, want) {
		t.Fatalf("Fetch = version %d, %q, want %q", got.Version, got.Secrets, want)
	}

	_, err = c.Fetch(t.Context(), server.WorkloadToken, "shop", "nope")
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != 403 || apiErr.Code != api.CodeDenied || apiErr.Message == "" {
		t.Fatalf("err = %#v, want a 403 denied", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var reached bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	for _, status := range []int{301, 302, 307, 308} {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, status) })
		if _, err := c.Admin("token").ListProjects(t.Context()); err == nil {
			t.Errorf("GET with %d succeeded", status)
		}
		if _, err := c.Fetch(t.Context(), "token", "p", "e"); err == nil {
			t.Errorf("POST with %d succeeded", status)
		}
	}
	if reached {
		t.Error("the client followed a redirect")
	}
}

// A proxy or a broken server may echo anything, secrets included.
func TestOddAnswersAreNotRepeated(t *testing.T) {
	const canary = "PLAINTEXT-CANARY-7f3a"
	for name, handler := range map[string]http.HandlerFunc{
		"error page": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, canary, 502) },
		"broken JSON": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"secrets":{"A":"`+canary+`\ud800"}}`)
		},
		"not an object":  func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `"`+canary+`"`) },
		"duplicate name": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"`+canary+`":1,"`+canary+`":2}`) },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := serve(t, handler).Fetch(t.Context(), "token", "p", "e")
			if err == nil {
				t.Fatal("Fetch succeeded")
			}
			if strings.Contains(err.Error(), canary) {
				t.Errorf("error repeats the answer: %v", err)
			}
		})
	}
}

func TestHugeAnswerIsRefused(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		chunk := []byte(strings.Repeat(" ", 1<<20))
		for range 40 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		io.WriteString(w, `{}`)
	})
	if _, err := c.Fetch(t.Context(), "token", "p", "e"); err == nil {
		t.Fatal("Fetch accepted 40 MiB")
	}
}

func TestNamesCannotChangeThePath(t *testing.T) {
	var paths []string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		io.WriteString(w, `{"secrets":[]}`)
	})
	a := c.Admin("token")
	for _, name := range []string{"", ".", ".."} {
		if _, err := a.ListSecrets(t.Context(), name, "prod"); err == nil {
			t.Errorf("project %q accepted", name)
		}
	}
	if _, err := a.ListSecrets(t.Context(), "a/b?c#d", "prod"); err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if want := "/v1/admin/projects/a%2Fb%3Fc%23d/environments/prod/secrets"; len(paths) != 1 || paths[0] != want {
		t.Fatalf("paths = %q, want only %q", paths, want)
	}
}
