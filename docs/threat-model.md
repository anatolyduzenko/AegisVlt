# Threat model

This page says what AegisVlt protects against today, what it does not, and what is planned. A threat counts as **defended** only if a test proves it, and the test is named. Everything else is **accepted** (a known gap that stays) or **planned** (not built yet).

AegisVlt is a learning project. Do not store real secrets in it.

## What is protected

- **Secret values**, the most important asset.
- **The master key**, which opens all data keys.
- **Tokens**: admin tokens, and the OIDC tokens of workloads.

The server process, its master key file and the configured OIDC issuer are trusted.

## Defended

| Threat | Defence | Test |
|---|---|---|
| Stolen database dump | Values are encrypted with AES-256-GCM, and the master key is not in the database. Names of projects, environments and secrets, and the history of who changed what, are readable. | `TestDatabaseHoldsNoPlaintext` |
| Admin token read from the database | Only a SHA-256 hash of the random token is stored. | `TestAdminTokenNotStored` |
| Encrypted value moved to another row | Each value is bound to its project, environment, name and version. Each data key is bound to its environment. | `TestSwappedRowsDoNotDecrypt`, `TestOpenRejectsMovedCiphertext`, `TestUnwrapRejectsOtherEnvironment` |
| Forged or misused OIDC token | Signature, issuer, audience and expiry are checked. Only RS256 is accepted, whatever the issuer advertises. | `TestVerifyRejects`, `TestVerifyAcceptsOnlyRS256` |
| Values or tokens leaking through logs | Logs hold route patterns instead of URLs, and never request bodies. | `TestLogsHoldNoSecrets` |
| Values leaking through the admin API | No admin route returns a value. | `TestNoAdminRouteReturnsValues` |
| Errors that reveal internals | Unexpected errors are logged, and the caller gets a fixed message. | `TestErrorsHideInternals` |
| Finding out which projects exist | A workload gets the same answer for every environment it cannot have. | `TestFetchHidesWhatExists` |
| Auditor who tries to change something | Roles are checked on every admin route. | `TestAuditorIsReadOnly` |
| Leaked admin token | It expires, and can be revoked. Revoking works from the next request. | `TestAdminTokenRejected`, `TestRevoke` |
| Values in shell history or the process list | The CLI takes values only from stdin, a prompt or a file. | `TestSecretSetRefusesValueArgument`, `TestPromptRefusesSeveralLines` |
| Token sent to another host, or without encryption | The CLI does not follow redirects, and refuses plain HTTP to other machines unless it is allowed explicitly. | `TestRedirectsAreNotFollowed`, `TestPlainHTTPRefused` |
| Command that reads the credentials of `aegisvlt run` | They are removed from its environment. | `TestRunHidesItsCredentials` |
| Trusting GitHub's issuer before policies exist | The server refuses to start with it. | `TestConfigRejects` |

## Accepted

| Threat | Why |
|---|---|
| Compromised server | It holds the master key, so everything is lost. |
| Stolen master key and database | Together they open every value. |
| Write access to Postgres | Equivalent to an admin, because admin tokens are stored there. Older encrypted data can also be put back. |
| Malicious step in the same CI job | Any step that can request a token can use it. `aegisvlt run` limits accidental exposure only. Deploy from a separate job with few third-party actions. |
| Stolen OIDC token | It works until it expires, and can be used more than once. |
| Secret after it was released | A command can do anything with the values it gets. If one leaks, change it where it was issued. |
| Deleted and replaced values | They stay in the version history, encrypted, so that a rollback can restore them. |

## Planned

| Threat | Plan |
|---|---|
| **Workload that reads another project's secrets** | **Not prevented today: any valid token from the issuer can read every environment.** Access policies come next. Until then the server starts only with an explicit "unsafe" setting. |
| Pull request from a fork, or `pull_request_target` | Policies will have to name the event that they allow. |
| Values printed in CI logs | The CLI will register them with GitHub's log masking. |
| Requests from strangers in large numbers | Rate limits, before and after token verification. |
| Access that nobody notices | An audit log that shows when it has been edited. |
| Database outage | An encrypted snapshot in each server. See [decision 0001](decisions/0001-snapshots-over-raft.md), which also explains the cost for revoking access. |
