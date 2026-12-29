package api

import "time"

// Error codes in ErrorResponse.
const (
	CodeInvalid      = "invalid"
	CodeUnauthorized = "unauthorized"
	CodeDenied       = "denied"
	CodeNotFound     = "not_found"
	CodeExists       = "exists"
	CodeTooLarge     = "too_large"
	CodeInternal     = "internal"
	CodeUnavailable  = "unavailable"
)

// ErrorResponse is the body of every error.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type FetchRequest struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
}

type FetchResponse struct {
	Version int64             `json:"version"`
	Secrets map[string]string `json:"secrets"`
}

// CreateRequest creates a project or an environment.
type CreateRequest struct {
	Name string `json:"name"`
}

type ProjectsResponse struct {
	Projects []Project `json:"projects"`
}

type Project struct {
	Name         string   `json:"name"`
	Environments []string `json:"environments"`
}

type SecretsResponse struct {
	Secrets []Secret `json:"secrets"`
}

// Secret has no value, because admins cannot read values back.
type Secret struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
}

type ChangeRequest struct {
	Set    map[string]string `json:"set"`
	Delete []string          `json:"delete"`
}

type RollbackRequest struct {
	To int64 `json:"to"`
}

// VersionResponse holds the version that a change or rollback created.
type VersionResponse struct {
	Version int64 `json:"version"`
}

type VersionsResponse struct {
	Versions []Version `json:"versions"`
}

type Version struct {
	Version      int64     `json:"version"`
	Kind         string    `json:"kind"`
	RolledBackTo *int64    `json:"rolled_back_to,omitzero"`
	Changed      []string  `json:"changed"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

type RewrapResponse struct {
	Rewrapped int    `json:"rewrapped"`
	ActiveKey string `json:"active_key"`
}
