package api

import (
	"net/http"

	"github.com/anatolyduzenko/AegisVlt/internal/vault"
)

// No handler in this file may return a secret value.

func (c *call) project() string     { return c.r.PathValue("project") }
func (c *call) environment() string { return c.r.PathValue("environment") }

func (s *server) listProjects(c *call) error {
	projects, err := s.Vault.ListProjects(c.r.Context())
	if err != nil {
		return err
	}
	resp := ProjectsResponse{Projects: make([]Project, len(projects))}
	for i, p := range projects {
		resp.Projects[i] = Project{Name: p.Name, Environments: p.Environments}
	}
	return c.json(http.StatusOK, resp)
}

func (s *server) createProject(c *call) error {
	var req CreateRequest
	if err := c.decode(&req, maxBodyBytes); err != nil {
		return err
	}
	if err := s.Vault.CreateProject(c.r.Context(), req.Name); err != nil {
		return err
	}
	return c.empty(http.StatusCreated)
}

func (s *server) createEnvironment(c *call) error {
	var req CreateRequest
	if err := c.decode(&req, maxBodyBytes); err != nil {
		return err
	}
	if err := s.Vault.CreateEnvironment(c.r.Context(), c.project(), req.Name); err != nil {
		return err
	}
	return c.empty(http.StatusCreated)
}

func (s *server) listSecrets(c *call) error {
	secrets, err := s.Vault.ListSecrets(c.r.Context(), c.project(), c.environment())
	if err != nil {
		return err
	}
	resp := SecretsResponse{Secrets: make([]Secret, len(secrets))}
	for i, secret := range secrets {
		resp.Secrets[i] = Secret{Name: secret.Name, Version: secret.Version}
	}
	return c.json(http.StatusOK, resp)
}

func (s *server) changeSecrets(c *call) error {
	var req ChangeRequest
	if err := c.decode(&req, maxChangeBytes); err != nil {
		return err
	}
	version, err := s.Vault.Apply(c.r.Context(), c.project(), c.environment(), c.caller,
		vault.Change{Set: req.Set, Delete: req.Delete})
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, VersionResponse{Version: version})
}

func (s *server) listVersions(c *call) error {
	history, err := s.Vault.History(c.r.Context(), c.project(), c.environment())
	if err != nil {
		return err
	}
	resp := VersionsResponse{Versions: make([]Version, len(history))}
	for i, v := range history {
		resp.Versions[i] = Version{
			Version: v.Version, Kind: v.Kind, RolledBackTo: v.RolledBackTo,
			Changed: v.Changed, CreatedBy: v.CreatedBy, CreatedAt: v.CreatedAt,
		}
	}
	return c.json(http.StatusOK, resp)
}

func (s *server) rollback(c *call) error {
	var req RollbackRequest
	if err := c.decode(&req, maxBodyBytes); err != nil {
		return err
	}
	version, err := s.Vault.Rollback(c.r.Context(), c.project(), c.environment(), c.caller, req.To)
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, VersionResponse{Version: version})
}

func (s *server) rewrap(c *call) error {
	count, err := s.Vault.Rewrap(c.r.Context())
	if err != nil {
		return err
	}
	return c.json(http.StatusOK, RewrapResponse{Rewrapped: count, ActiveKey: s.Vault.ActiveKeyID()})
}
