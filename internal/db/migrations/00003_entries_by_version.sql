-- +goose Up
-- The primary key has the name before the version, so finding the entries of
-- one version read all entries of the environment.
create index secret_entries_version on secret_entries (environment_id, version);
