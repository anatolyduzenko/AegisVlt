-- +goose Up
create table projects (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  created_at timestamptz not null default now());

create table environments (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null references projects(id),
  name text not null,
  current_version bigint not null default 0,
  data_key bytea not null,
  master_key_id text not null,
  created_at timestamptz not null default now(),
  unique (project_id, name));

create table environment_versions (
  environment_id uuid not null references environments(id),
  version bigint not null,
  kind text not null check (kind in ('change','rollback')),
  rolled_back_to bigint,
  created_by text not null,
  created_at timestamptz not null default now(),
  primary key (environment_id, version));

create table secret_entries (
  environment_id uuid not null,
  name text not null,
  version bigint not null,
  ciphertext bytea, -- null means the name was deleted in this version
  primary key (environment_id, name, version),
  foreign key (environment_id, version) references environment_versions);
