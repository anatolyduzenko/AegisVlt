# AegisVlt

A small self-hosted secrets manager for CI/CD, written in Go with Postgres.

> **Warning:** This is a learning project. Do not use it for real production secrets.

## Why

CI jobs often need secrets, such as API keys or database passwords. To get them, a job usually needs one more secret: a long-lived token stored in the CI settings. If this token leaks, an attacker can use it until someone notices and revokes it.

The goal of this project is to remove that token. A GitHub Actions job will log in with a short-lived OIDC token that GitHub issues for that job. The server will check the token and decide which secrets the job can read.

## Try the demo

You need Docker with Docker Compose.

```bash
docker compose -f deploy/demo/compose.yaml run --rm demo
```

It stores a secret, shows what Postgres holds, passes the secret to a command, and rolls back a change. It publishes no ports. Remove it with:

```bash
docker compose -f deploy/demo/compose.yaml down -v
```

## Status

The project is at an early stage. It works from end to end with a test OIDC issuer, but **it must not hold real secrets**.

**There are no access policies yet.** Any valid token from the configured OIDC issuer can read every secret. The server therefore starts only with an explicit "unsafe" setting, and always refuses GitHub's issuer.

Done:

- [x] Encrypted, versioned secrets in Postgres, with rollback
- [x] Master key rotation
- [x] HTTP API with admin tokens and OIDC token checks
- [x] CLI for administration, and to pass secrets to a command
- [x] Demo and [threat model](docs/threat-model.md)

Next, in this order:

- [ ] Login with GitHub Actions OIDC tokens, and access policies based on repository, branch and environment
- [ ] Audit log that shows when it has been edited
- [ ] Encrypted snapshots, so that servers keep answering while Postgres is down ([why](docs/decisions/0001-snapshots-over-raft.md))
- [ ] Load and failure tests that anyone can repeat, with published results
- [ ] Helm chart and signed images

## How it works

```mermaid
flowchart LR
    admin["Admin<br>aegisvlt secret set"]
    job["CI job<br>aegisvlt run -- cmd"]
    issuer["OIDC issuer"]
    server["aegisvlt-server"]
    keyfile["Master key file"]
    db[("Postgres<br>encrypted values<br>encrypted data keys")]

    admin -- "admin token" --> server
    issuer -- "short-lived token" --> job
    job -- "OIDC token" --> server
    server -- "secrets" --> job
    server -- "fetches public keys" --> issuer
    keyfile --> server
    server <--> db
```

1. An admin stores secrets with the CLI. Admins can list names and versions, but cannot read values back.
2. A job gets a short-lived token from its OIDC issuer, and `aegisvlt run` sends it to the server.
3. The server checks the token, decrypts the secrets of one environment and returns them.
4. `aegisvlt run` starts the command with the secrets as environment variables. Only this command gets them.

## How encryption works

The project uses envelope encryption, which means there are two levels of keys:

1. Each environment of a project, such as `prod`, has its own random 256-bit **data key**. It encrypts the secrets of that environment.
2. A **master key** encrypts the data keys. It is read from a file, and it is never stored in the database.

Postgres stores only encrypted secret values and encrypted data keys. A copy of the database is not enough to read the values without the master key. Names of projects, environments and secrets are not encrypted.

This design also makes it cheaper to change the master key: only the data keys need to be encrypted again, not every secret.

Encryption uses AES-256-GCM from the Go standard library, with a new random nonce for each operation. Each value is bound to its project, environment, name and version through additional authenticated data. If someone moves an encrypted value to another row, decryption fails.

### Rotating the master key

The master key file has one key per line. The first key is active, and the others only decrypt. `aegisvlt-server keygen` prints a new line for it.

With several servers, do each step on all of them before the next one:

1. Add the new key as the **second** line, and restart.
2. Move it to the **first** line, and restart.
3. Run `aegisvlt key rewrap` once. It encrypts all data keys with the new key.
4. Remove the old key, and restart. A server refuses to start if a key that is still needed is missing.

Keep the old key for as long as you keep database backups from before step 3, because they need it.

## Tests

You need Go and Docker. The tests start their own temporary Postgres containers.

```bash
go vet ./...
go test -race ./...
go test -tags e2e ./test/e2e/   # runs the demo
```

## Limitations

- Anyone who can read both the master key and the database can read all secrets.
- The server sees secrets as plain text while it handles a request.
- After a job receives a secret, the server cannot control what the job does with it.

The [threat model](docs/threat-model.md) has the full list, and names the test behind each defence.

## Out of scope 

To keep the project small, the first version will not include a web UI, Terraform support, dynamic database credentials, or CI providers other than GitHub Actions.
