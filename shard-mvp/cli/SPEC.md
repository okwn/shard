# SHARD CLI Specification

## Overview

The SHARD CLI (`shard`) is a terminal interface for team operators and automation systems. It provides the same capabilities as the web UI with output optimized for human readability and machine-parseable structured formats.

## Design Principles

1. **Stateless by default** — CLI commands read state, make API calls, and emit output. No local state files unless necessary for token storage.
2. **Explicit over implicit** — Required flags are named explicitly; no positional ambiguity.
3. **Machine-parseable output** — `--format json` flag for automation; human-readable tables for interactive use.
4. **Color and formatting respect NO_COLOR and terminal capabilities.**
5. **Error messages are actionable** — tell the user what went wrong and how to fix it.

## Command Structure

```
shard [global flags] <command> [command flags] [args]
```

### Global Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--api-url` | Override the API base URL | `http://localhost:8080` |
| `--auth-token` | Pass a static access token instead of using stored credentials | — |
| `--format` | Output format: `table`, `json`, `yaml` | `table` |
| `--color` | Force color output: `auto`, `always`, `never` | `auto` |
| `--quiet` | Suppress non-essential output | `false` |
| `--debug` | Print debug information | `false` |

### Auth Commands

#### `shard auth login`

Interactive login. Prompts for email and password, exchanges for a session, and stores the refresh token locally.

```
shard auth login [--email EMAIL] [--password PASSWORD]
```

- `--email` — Pre-fill the email prompt (useful in scripts with `--password`).
- `--password` — Non-interactive login. Use service account tokens in CI.

Exit codes: `0` success, `1` auth failure, `2` network/transport error.

#### `shard auth logout`

Revokes the current refresh token and clears local credential storage.

```
shard auth logout
```

#### `shard auth status`

Prints the current authenticated user and active organization.

```
shard auth status
```

Example output:
```
User:     owner@example.com
Org:      seed-organization (owner)
Session:  active
```

---

### Organization Commands

#### `shard org list`

List organizations the authenticated user belongs to.

```
shard org list [--json]
```

#### `shard org switch <slug>`

Set the active organization context for subsequent commands.

```
shard org switch <slug>
```

Stores the active org in `~/.config/shard/context`.

---

### Project Commands

#### `shard project list [--org <slug>]`

List projects in the active or specified organization.

```
shard project list [--org <slug>] [--json] [--archived]
```

- `--archived` — Include archived projects. Default hides them.

#### `shard project create <name> --org <slug>`

Create a project.

```
shard project create <name> --org <slug> [--description DESCRIPTION]
```

---

### Environment Commands

#### `shard env list --project <name> [--org <slug>]`

List environments for a project.

```
shard env list --project <name> [--org <slug>] [--json]
```

#### `shard env create <name> --project <name>`

Create an environment.

```
shard env create <name> --project <name>
```

---

### Secrets Commands

#### `shard secrets list --project <name> --env <name>`

List secret metadata in an environment. Values are always masked by default.

```
shard secrets list --project <name> --env <name> [--json]
```

Output columns: `KEY`, `DESCRIPTION`, `VERSION`, `UPDATED`

#### `shard secrets set <key> --project <name> --env <name>`

Create or rotate a secret. Prompts for the secret value interactively (with `--echo` to echo the input).

```
shard secrets set <key> --project <name> --env <name> [--value VALUE] [--echo]
```

- `--value` — Pass the secret value directly (useful in automation; use with caution).
- `--echo` — Echo the input character-by-character instead of using hidden input.

Example:
```
$ shard secrets set DATABASE_URL --project platform --env production
? Enter secret value for DATABASE_URL ████████████

✓ Secret stored (version 3)
```

#### `shard secrets reveal <key> --project <name> --env <name>`

Reveal a secret value. Requires confirmation in interactive mode.

```
shard secrets reveal <key> --project <name> --env <name> [--copy] [--no-confirm]
```

- `--copy` — Copy the value to the clipboard instead of printing it.
- `--no-confirm` — Skip the interactive reveal confirmation. Use in automation with caution.

Example:
```
$ shard secrets reveal STRIPE_KEY --project platform --env production --no-confirm
? Revealing secret STRIPE_KEY in production. This action is auditable.
  Value: sk_live_•••••••••••••••••••••••••••••••••

✓ Reveal event logged at 2026-03-20T14:32:01Z
```

#### `shard secrets delete <key> --project <name> --env <name>`

Soft-delete a secret (archives it).

```
shard secrets delete <key> --project <name> --env <name> [--no-confirm]
```

---

### Token Commands

#### `shard tokens list [--org <slug>]`

List service tokens for the active or specified organization.

```
shard tokens list [--org <slug>] [--json]
```

#### `shard tokens create <name> --org <slug> [--role <role>]`

Create a service token.

```
shard tokens create <name> --org <slug> [--role viewer|developer]
```

Example:
```
$ shard tokens create ci-deploy --org seed-organization --role developer
✓ Token created
  Name:    ci-deploy
  Prefix:  shd_st_
  Role:    developer
  Token:   shd_st_Kx9aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT=

  Save this token now — it will not be shown again.
```

#### `shard tokens revoke <id> --org <slug>`

Revoke a service token.

```
shard tokens revoke <id> --org <slug> [--no-confirm]
```

---

### Audit Commands

#### `shard audit list [--org <slug>] [--limit <n>]`

List recent audit events.

```
shard audit list [--org <slug>] [--limit 50] [--json]
```

---

## Output Formats

### Table Format (default for human use)

```
KEY                    DESCRIPTION              VERSION  UPDATED
DATABASE_URL          PostgreSQL connection     v3       2026-03-20
STRIPE_API_KEY         Stripe live key          v1       2026-03-15
```

### JSON Format (`--format json`)

```json
{
  "items": [
    {
      "id": "sec_abc123",
      "key": "DATABASE_URL",
      "version": 3,
      "updated_at": "2026-03-20T14:32:01Z"
    }
  ]
}
```

### YAML Format (`--format yaml`)

```yaml
items:
  - id: sec_abc123
    key: DATABASE_URL
    version: 3
    updated_at: "2026-03-20T14:32:01Z"
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Command failed (auth error, validation error, API error) |
| `2` | Network or transport error |
| `3` | Configuration or environment error |
| `130` | Interrupted (Ctrl+C) |

---

## Configuration Files

CLI configuration lives in `~/.config/shard/`:

```
~/.config/shard/
├── config.yaml          # Global CLI config
├── credentials.json     # Encrypted refresh token storage
└── context             # Active org/project/env context
```

### `config.yaml`

```yaml
api_url: http://localhost:8080
format: table
color: auto
active_org: seed-organization
```

### `credentials.json`

Encrypted with the OS keychain (Keychain on macOS, libsecret on Linux, DPAPI on Windows).

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `SHARD_API_URL` | Default API URL (overridden by `--api-url`) |
| `SHARD_ORG` | Default organization slug |
| `SHARD_NO_COLOR` | Set to `1` to disable color output |
| `SHARD_CONFIG_DIR` | Override config directory path |

---

## Error Output

All errors follow this format:

```
Error: <short description>
  Command: shard secrets reveal DATABASE_URL
  Hint:    Your session may have expired. Run 'shard auth login'.

  Run 'shard --debug' for detailed diagnostic information.
```

Errors are never mixed with output. HTTP response bodies are not leaked unless `--debug` is set.

---

## API Conventions the CLI Depends On

The CLI makes these assumptions about the API, which must hold for future versions:

1. **Base URL**: `http://localhost:8080/v1` in development, configurable via env/flag.
2. **Authentication**: Bearer token in `Authorization` header, or HttpOnly refresh cookie.
3. **Content-Type**: All requests and responses are `application/json`.
4. **Error format**: Consistent `{ "error": { "code": "...", "message": "..." } }` shape.
5. **List pagination**: `{ "items": [...], "next_cursor": "..." }` or `{ "items": [...], "total": N }`.
6. **Resource IDs**: UUIDs are returned as strings, stable across requests.
7. **Timestamps**: ISO 8601 in responses, parsed as UTC.
8. **No action-specific HTTP methods beyond GET/POST/PATCH/DELETE**.
9. **Secrets endpoint**: List returns metadata only; reveal requires explicit `POST /secrets/{id}/reveal`.
10. **Audit log**: Append-only, filterable by `action`, `resource_type`, `actor_user_id`.

---

## Future Commands (Not in MVP Scope)

```
# Not yet implemented:
shard project create <name> --org <slug>  # Create a project
shard env create <name> --project <name>   # Create an environment
shard secrets versions <key>               # Show secret version history
shard agents list                          # List connected deployment agents
shard agents approve <agent-id>           # Approve a pending agent
shard secrets diff --env a --env b        # Diff secrets between environments
shard secrets export --env <name>         # Export secrets as env file or Vault-compatible format
shard web                                 # Open the web UI
shard completion <shell>                  # Generate shell completion script
```
