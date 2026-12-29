package main

import (
	"maps"
	"strings"
	"testing"
)

func validEnv() map[string]string {
	return map[string]string{
		"AEGISVLT_DATABASE_URL":       "postgres://u:hunter2@db/aegisvlt",
		"AEGISVLT_MASTER_KEY_FILE":    "/keys/master.key",
		"AEGISVLT_TLS_CERT":           "/tls/cert.pem",
		"AEGISVLT_TLS_KEY":            "/tls/key.pem",
		"AEGISVLT_OIDC_ISSUER":        "http://issuer:9000",
		"AEGISVLT_OIDC_AUDIENCE":      "aegisvlt",
		"AEGISVLT_UNSAFE_TEST_ISSUER": "true",
	}
}

func getenv(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

func TestConfigAccepts(t *testing.T) {
	cfg, err := loadConfig(getenv(validEnv()))
	if err != nil {
		t.Fatalf("with TLS: %v", err)
	}
	if cfg.listen != "127.0.0.1:8443" {
		t.Errorf("default listen = %q, want 127.0.0.1:8443", cfg.listen)
	}
	env := validEnv()
	delete(env, "AEGISVLT_TLS_CERT")
	delete(env, "AEGISVLT_TLS_KEY")
	env["AEGISVLT_ALLOW_PLAIN_HTTP"] = "true"
	env["AEGISVLT_LISTEN"] = ":80"
	if cfg, err = loadConfig(getenv(env)); err != nil {
		t.Fatalf("plain HTTP: %v", err)
	}
	if cfg.listen != ":80" {
		t.Errorf("listen = %q, want :80", cfg.listen)
	}
}

func TestConfigRejects(t *testing.T) {
	const (
		issuer = "AEGISVLT_OIDC_ISSUER"
		unsafe = "AEGISVLT_UNSAFE_TEST_ISSUER"
		plain  = "AEGISVLT_ALLOW_PLAIN_HTTP"
	)
	noTLS := map[string]string{"AEGISVLT_TLS_CERT": "", "AEGISVLT_TLS_KEY": ""}
	with := func(base map[string]string, name, value string) map[string]string {
		changed := maps.Clone(base)
		changed[name] = value
		return changed
	}
	tests := map[string]struct {
		change map[string]string
		want   []string // parts of the message
	}{
		"no database URL": {map[string]string{"AEGISVLT_DATABASE_URL": ""}, []string{"AEGISVLT_DATABASE_URL"}},
		"no key file":     {map[string]string{"AEGISVLT_MASTER_KEY_FILE": ""}, []string{"AEGISVLT_MASTER_KEY_FILE"}},
		"no issuer":       {map[string]string{issuer: ""}, []string{issuer}},
		"no audience":     {map[string]string{"AEGISVLT_OIDC_AUDIENCE": ""}, []string{"AEGISVLT_OIDC_AUDIENCE"}},
		"cert only":       {map[string]string{"AEGISVLT_TLS_KEY": ""}, []string{"AEGISVLT_TLS_KEY"}},
		"key only":        {map[string]string{"AEGISVLT_TLS_CERT": ""}, []string{"AEGISVLT_TLS_CERT"}},
		"cert only, with plain HTTP allowed": {
			map[string]string{"AEGISVLT_TLS_KEY": "", plain: "true"}, []string{"AEGISVLT_TLS_KEY"}},
		"no TLS":           {noTLS, []string{plain}},
		"no TLS, 1":        {with(noTLS, plain, "1"), []string{plain}},
		"unsafe not set":   {map[string]string{unsafe: ""}, []string{unsafe, "policies do not exist yet", "every secret"}},
		"unsafe is 1":      {map[string]string{unsafe: "1"}, []string{unsafe}},
		"issuer not a URL": {map[string]string{issuer: "issuer:9000"}, []string{issuer}},
		"GitHub":           {map[string]string{issuer: "https://token.actions.githubusercontent.com"}, []string{issuer, "GitHub"}},
		"GitHub, disguised": {
			map[string]string{issuer: "https://Token.Actions.GitHubUserContent.com.:443/my-enterprise"}, []string{issuer, "GitHub"}},
		"several at once": {
			map[string]string{"AEGISVLT_DATABASE_URL": "", issuer: ""}, []string{"AEGISVLT_DATABASE_URL", issuer}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			env := validEnv()
			maps.Copy(env, tt.change)
			_, err := loadConfig(getenv(env))
			if err == nil {
				t.Fatal("accepted")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error repeats the database password: %v", err)
			}
		})
	}
}
