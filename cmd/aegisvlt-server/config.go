package main

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const configHelp = `Environment:
  AEGISVLT_DATABASE_URL        Postgres URL
  AEGISVLT_MASTER_KEY_FILE     file with master keys, see "keygen"
  AEGISVLT_LISTEN              address to listen on (default 127.0.0.1:8443)
  AEGISVLT_TLS_CERT            certificate file
  AEGISVLT_TLS_KEY             private key file of the certificate
  AEGISVLT_ALLOW_PLAIN_HTTP    "true" to serve without TLS
  AEGISVLT_OIDC_ISSUER         URL of the trusted OIDC issuer
  AEGISVLT_OIDC_AUDIENCE       audience that tokens must have
  AEGISVLT_UNSAFE_TEST_ISSUER  must be "true": any token from the issuer can
                               read every secret, so use a test issuer only`

const (
	defaultListen = "127.0.0.1:8443"
	gitHubIssuer  = "token.actions.githubusercontent.com"
)

// config is the configuration of the serve command.
type config struct {
	databaseURL string
	keyFile     string
	listen      string
	tlsCert     string // empty with tlsKey for plain HTTP
	tlsKey      string
	issuer      string
	audience    string
}

func databaseURL(getenv func(string) string) (string, error) {
	url := getenv("AEGISVLT_DATABASE_URL")
	if url == "" {
		return "", errors.New("AEGISVLT_DATABASE_URL is not set")
	}
	return url, nil
}

// loadConfig reports all problems at once. Errors never hold the database
// URL, because it may contain a password.
func loadConfig(getenv func(string) string) (config, error) {
	var problems []error
	problem := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	required := func(name string) string {
		value := getenv(name)
		if value == "" {
			problem("%s is not set", name)
		}
		return value
	}

	cfg := config{
		databaseURL: required("AEGISVLT_DATABASE_URL"),
		keyFile:     required("AEGISVLT_MASTER_KEY_FILE"),
		listen:      getenv("AEGISVLT_LISTEN"),
		tlsCert:     getenv("AEGISVLT_TLS_CERT"),
		tlsKey:      getenv("AEGISVLT_TLS_KEY"),
		issuer:      required("AEGISVLT_OIDC_ISSUER"),
		audience:    required("AEGISVLT_OIDC_AUDIENCE"),
	}
	if cfg.listen == "" {
		cfg.listen = defaultListen
	}

	switch {
	case cfg.tlsCert != "" && cfg.tlsKey == "":
		problem("AEGISVLT_TLS_CERT is set, but AEGISVLT_TLS_KEY is not")
	case cfg.tlsCert == "" && cfg.tlsKey != "":
		problem("AEGISVLT_TLS_KEY is set, but AEGISVLT_TLS_CERT is not")
	case cfg.tlsCert == "" && getenv("AEGISVLT_ALLOW_PLAIN_HTTP") != "true":
		problem("set AEGISVLT_TLS_CERT and AEGISVLT_TLS_KEY, or AEGISVLT_ALLOW_PLAIN_HTTP=true to send secrets unencrypted")
	}

	if cfg.issuer != "" {
		if err := checkIssuer(cfg.issuer); err != nil {
			problem("AEGISVLT_OIDC_ISSUER %w", err)
		}
	}
	if getenv("AEGISVLT_UNSAFE_TEST_ISSUER") != "true" {
		problem("AEGISVLT_UNSAFE_TEST_ISSUER is not \"true\": policies do not exist yet, " +
			"so any token from the issuer can read every secret; set it only with a test issuer")
	}
	if len(problems) > 0 {
		return config{}, errors.Join(problems...)
	}
	return cfg, nil
}

func checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("must be an http or https URL")
	}
	if strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), gitHubIssuer) {
		return errors.New("must not be GitHub's issuer: policies do not exist yet, " +
			"and anyone on GitHub can get a token from it")
	}
	return nil
}
