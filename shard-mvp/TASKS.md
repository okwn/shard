# TASKS — Future Work

This document lists known future work organized by category. Items are roughly ordered by priority within each category.

---

## Backend

### High priority

- **[Wire vault to use crypto/]** — `shard-mvp/backend/internal/crypto/service.go` has its own AES-256-GCM implementation. Should import from `crypto/` (the authoritative library at repository root) and delegate to `crypto/methods/aesgcm` for encryption. The `crypto/` library is now the standalone cryptographic foundation.

- **[Service token middleware]** — `internal/middleware/auth.go` currently only handles JWT user tokens. Service tokens (`shd_st_` prefix) from `POST /v1/orgs/{orgID}/tokens` are issued but cannot be used to authenticate API requests. The SQL query `GetAPITokensByPrefix` is now in `queries/tokens.sql` for prefix-based lookup. Remaining work: extend `Principal` with `TokenID`/`TokenRole`/`IsServiceToken` fields, modify `Authenticate` middleware to detect `shd_st_` prefix and validate via prefix lookup + hash comparison, update `actorFromRequest` to propagate token role, add `TokenRole` to `audit.Actor`.

- **[Refresh token revocation on logout]** — The `handleLogout` handler currently only clears the refresh cookie. It does not revoke the refresh token family, so the old token could theoretically still be used to obtain a new session if captured. Should invalidate the token family in the DB.

- **[Membership invitation flow]** — The `invitations` table exists and `handleInviteMember` creates invitation records, but there is no email-sending implementation, no invitation acceptance endpoint, and no email-based flow. Currently invitations are a no-op (invite is created but never delivered).

- **[Token reuse detection for refresh tokens]** — Token family tracking exists (`refresh_token_family` column), and rotation creates a new family member. However, using an already-rotated token (token reuse attack) currently logs a warning but does not revoke the entire family. Should revoke all tokens in the family if reuse is detected. **DONE: Implemented in `auth/service.go` - if a token's `ReplacedByID` is set, the entire token family is revoked and the replay attempt is rejected.**

### Medium priority

- **[Project create endpoint]** — `POST /v1/orgs/{orgID}/projects` exists in the handler but is not wired to the frontend (no "New Project" button or form). The CLI `project create` is also stubbed.

- **[Environment create endpoint]** — Same situation as project create. `POST /v1/projects/{projectID}/environments` exists in the handler but the frontend "New Environment" flow is not implemented.

- **[Project and environment update/archive endpoints]** — `PATCH /v1/projects/{projectID}` exists but frontend does not expose update or archive for projects or environments.

- **[Member removal]** — No endpoint to remove a member from an organization. `PATCH /v1/orgs/{orgID}/members/{memberID}` can change roles but not remove members.

- **[sqlc generation]** — The `queries/*.sql` files and `sqlc.yaml` exist, but the generated code (models and query methods) is written manually in `internal/db/sqlc/*.go`. Running `sqlc generate` would replace this with auto-generated code. Currently low risk since the generated code is correct, but this should be part of the normal build process.

### Lower priority

- **[Webhook support]** — Audit log entries could trigger outbound webhooks for external integrations (Slack notifications, SIEM forwarding, PagerDuty alerts).

- **[Bulk secret operations]** — `POST /v1/environments/{envID}/secrets/bulk` for creating/rotating multiple secrets at once (useful for config file import).

- **[Secret import/export]** — Import secrets from `.env` files, `.json` config files, or Vault-compatible format. Export secrets as `.env` file for deployment injection.

- **[Secret referencing]** — Secrets referencing other secrets (e.g., `DATABASE_URL = ${postgres.secret}`) with resolution at reveal time. Security and circular dependency considerations apply.

---

## Frontend

### High priority

- **[Project create UI]** — No "New Project" button or form in the Projects page. Users can only see seed data.

- **[Environment create UI]** — No "New Environment" form in the Environments page.

- **[Project/environment update and archive]** — No way to rename or archive projects or environments through the UI.

- **[Secret version history UI]** — The SecretDetailPage shows the current version but has no version history display.

- **[Invitation acceptance flow]** — No UI for accepting organization invitations. Users cannot self-serve org membership.

### Medium priority

- **[Organization settings page]** — SettingsPage exists but is minimal. Org name editing, member management (remove, invite), and org deletion are not implemented.

- **[User profile/settings]** — No way for users to update their own name, email, or password.

- **[Interactive secret value input]** — `shard secrets set` in CLI prompts interactively, but the frontend SecretsPage uses a plain text input for secret values. Should support hidden input with show/hide toggle.

- **[Error toast notifications]** — Errors from API calls show as alert banners. A toast notification system would be less disruptive.

- **[Loading skeletons]** — Pages show empty states or immediate content without loading skeletons for async data fetches.

### Lower priority

- **[Dark mode]** — No dark mode support. CSS variables are set up for theming but only light mode values are defined.

- **[Mobile-responsive layout]** — The UI is not optimized for mobile. Tables overflow on small screens.

- **[Keyboard navigation]** — No keyboard shortcuts for common actions.

- **[Audit log filtering]** — The audit page shows all entries. No filter UI for action type, actor, date range, or resource type.

---

## Infra

### High priority

- **[Production docker-compose.yml]** — Current `docker-compose.yml` is designed for local development. A production variant with resource limits, health check tuning, log rotation, and external service configuration is needed.

- **[Kubernetes manifests]** — No Kubernetes deployment manifests. For teams running on k8s, manifests (Deployment, Service, ConfigMap, Secret, Ingress) are needed.

- **[Environment-specific .env documentation]** — `.env.example` documents all variables but there's no guide for setting up staging vs. production environments.

### Medium priority

- **[Backup strategy]** — No documented backup procedure for PostgreSQL data (including the encryption key management implications).

- **[Redis persistence]** — Redis is configured without AOF persistence by default. For production, Redis persistence configuration should be documented.

- **[Frontend CDN deployment]** — The frontend runs as a Node dev server in Docker. A production build served from a CDN or object storage (S3 + CloudFront) path should be documented.

- **[TLS/SSL termination]** — Docker Compose does not handle TLS. Production deployment docs should cover nginx/Caddy/Traefik termination.

### Lower priority

- **[Metrics and observability]** — No Prometheus metrics endpoint, Grafana dashboards, or distributed tracing (OpenTelemetry).

- **[Alerting]** — No alerting rules for unhealthy services, failed login rate spikes, or secret reveal anomalies.

---

## Security

### High priority

- **[OS keychain for CLI credentials]** — CLI stores credentials in plaintext JSON at `~/.config/shard/credentials.json`. Should use OS-native secret storage: DPAPI on Windows, Keychain on macOS, libsecret on Linux.

- **[MFA (TOTP)]** — No second-factor authentication. Password-only auth means account compromise equals full org compromise.

- **[SSO / SAML / OIDC]** — No integration with external identity providers (Okta, Azure AD, Google Workspace, Keycloak). Large teams need this.

- **[KMS integration for encryption key]** — `SHARD_ENCRYPTION_KEY_B64` is stored as an environment variable. Production deployments need AWS KMS, Google Cloud KMS, or HashiCorp Vault for key management, rotation, and audit.

### Medium priority

- **[Automatic secret rotation]** — No automatic rotation of secrets on a schedule. Rotation must be done manually through the API or CLI.

- **[Break-glass access]** — No emergency access mechanism for incident response where a user needs temporary elevated access without the normal approval flow.

- **[Service token expiry enforcement]** — Service tokens can be created with an optional expiry, but the token validation path (`POST /v1/auth/refresh`) doesn't check token expiry for service tokens (they don't use the refresh flow). Need to verify expiry is checked in the service token validation path.

- **[Secret reuse detection]** — No warning or prevention when a secret value is the same as its previous version (common mistake that provides false confidence in rotation).

- **[IP allowlisting for orgs]** — No ability to restrict API access or login to specific IP ranges per organization.

### Lower priority

- **[Per-secret access policies]** — The RBAC system operates at the org/project/environment level. Per-secret policies (e.g., "only this user can see this secret") are not supported.

- **[Data residency]** — No way to specify which database region/organization data lives in for compliance purposes.

- **[Audit log export]** — Audit logs can only be read via API. Export to SIEM (Splunk, Elastic, Chronicle) requires either webhook delivery or a dedicated export endpoint.

- **[Compliance reporting]** — Access reports, secret access history, and change reports for compliance frameworks (SOC 2, ISO 27001).

---

## DX (Developer Experience)

### High priority

- **[Verify Go build]** — Go is not available in the CI execution environment. `go mod tidy` and `go build` cannot be verified. A local or CI environment with Go 1.23+ needs to confirm the backend builds cleanly.

- **[Database migration tool]** — `make migrate` currently says migrations run automatically on startup. A proper `cmd/migrate/main.go` binary that can run migrations manually (for zero-downtime deployment scenarios) should exist.

- **[Local dev without Docker]** — Docs exist in CONTRIBUTING.md but a streamlined `dev-local` target in Makefile for engineers with Go + Node + Postgres + Redis installed would improve iteration speed.

### Medium priority

- **[Hot reload for backend]** — `gin` or `air` for backend hot reload during local development instead of rebuilding on every change.

- **[Frontend storybook]** — Component storybook for developing UI primitives in isolation.

- **[Interactive API docs]** — Swagger UI or Redoc served alongside the API for interactive endpoint exploration.

- **[Seed data factory]** — More realistic and configurable seed data for development (multiple orgs, projects, envs, secrets with varied patterns).

### Lower priority

- **[Pre-commit hooks]** — `pre-commit` configuration to run `gofmt`, `eslint`, and test locally before pushing.

- **[GitHub Actions caching]** — Go module caching and npm dependency caching in CI to speed up builds.

---

## CLI

### High priority

- **[Service token authentication — DONE]** — `--token` flag added to root command for CI/CD authentication. Accepts `shd_st_` prefixed service tokens. `--org-id` required when using `--token`. `--auth-token` flag (which was dead code) is now wired. `api.NewClientFromCommand()` in `internal/api/client.go` handles all auth modes. `org list` and `org switch` continue to require user login (they use `/v1/auth/me`). Remaining: backend middleware must be extended to validate service tokens (see Backend section above).

- **[OS keychain integration]** — See Security section above.

- **[`shard project create`** — Backend has `POST /v1/orgs/{orgID}/projects`. CLI has stub. Needs wiring.

- **[`shard env create`** — Backend has `POST /v1/projects/{projectID}/environments`. CLI has stub. Needs wiring.

### Medium priority

- **`shard secrets versions`** — Show version history for a secret. Backend `GET /v1/secrets/{id}/versions` endpoint added (`handleListSecretVersions` in `server.go`, `ListVersions` in `secrets/service.go`, `ListSecretVersions` query in `secrets.sql`). CLI stub still needs wiring.

- **[Clipboard integration for `--copy`** flag — On macOS `pbcopy`, Linux `xclip`, Windows `clip`. Currently prints value to stdout.

- **[Shell completion]** — Bash, Zsh, and Fish completion scripts for `shard` commands and flags.

- **[`SHARD_NO_COLOR` and terminal capability detection]** — Currently CLI ignores `NO_COLOR` env var and terminal detection.

- **[`--json` and `--yaml` output for all list commands]** — Some commands already support `--format`, but not all. Standardizing across all commands is needed.

### Lower priority

- **[Pager for long output]** — Audit logs and secret listings could exceed terminal height. Pipe through `$PAGER`.

- **`shard web`** — Open the web UI in a browser from the CLI.

- **[Configurable config directory]** — `SHARD_CONFIG_DIR` env var for CI environments where `~/.config/` is not writable.

- **[Interactive mode (`--interactive`)]** — A guided interactive flow for complex commands (e.g., `shard secrets set` with multi-step prompts).
