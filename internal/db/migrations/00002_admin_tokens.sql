-- +goose Up
create table admin_tokens (
  name text primary key,
  role text not null check (role in ('admin','auditor')),
  token_hash bytea not null unique, -- SHA-256 of the whole token
  expires_at timestamptz not null,
  created_at timestamptz not null default now());
