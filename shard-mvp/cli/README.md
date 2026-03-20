# SHARD CLI

This directory contains the SHARD CLI (`shard`) — a terminal interface for team operators and automation systems.

## Status

**Partially implemented.** Commands are wired to make real HTTP calls to the backend API. Credential storage is implemented but uses plaintext file storage (not OS keychain encryption — see Future Work).

## Directory Structure

```
cli/
|- cmd/shard/           # Application entry point
|- internal/
|   |- api/             # Typed HTTP client and API types
|   |- authcmds/        # auth login, logout, status
|   |- orgcmds/         # org list, switch
|   |- projectcmds/     # project list, env list
|   |- secretscmds/     # secrets list, reveal, set, delete
|   |- tokenscmds/      # tokens list, create, revoke
|   |- auditcmds/       # audit list
|   |- config/          # Config file and credentials management
|- docs/
|   |- command-contracts.md  # API contracts for each CLI command
|- SPEC.md               # Full CLI specification
|- go.mod
|- README.md
```

## Building

The CLI is a separate Go module from the backend:

```bash
cd cli
go mod tidy
go build -o shard ./cmd/shard
```

## Quick Start

```bash
# Login
shard auth login

# List organizations
shard org list

# List projects in active org
shard project list

# List environments in a project
shard env list --project myproject

# List secrets
shard secrets list --project myproject --env production

# Set a secret (prompts for value)
shard secrets set API_KEY --project myproject --env production

# Reveal a secret (with confirmation)
shard secrets reveal API_KEY --project myproject --env production

# Create an API token
shard tokens create ci-deploy --role developer

# Revoke a token
shard tokens revoke <token-id>

# View audit log
shard audit list --limit 20
```

## Key Design Decisions

### 1. Separate Go Module

The CLI is `github.com/shardhq/shard-mvp/cli`, separate from `github.com/shardhq/shard-mvp/backend`. This allows independent versioning, deployment, and distribution.

### 2. Cobra for Command Structure

Uses `spf13/cobra` for command hierarchy and flag parsing. This is the standard for serious Go CLIs (kubectl, docker, helm, etc.).

### 3. Viper for Configuration

Uses `spf13/viper` for layered configuration: config file → environment variables → flags.

### 4. API Client is Thin

The `internal/api/client.go` is a typed HTTP wrapper around the REST API. It does not contain business logic — that's in the command handlers.

## Adding New Commands

### 1. Define the Command Handler

Create a new package under `internal/` (e.g., `internal/orgcmds/org.go`):

```go
func newOrgsListCmd() *cobra.Command {
    cmd := &cobra.Command{
        Use:   "list",
        Short: "List organizations",
        RunE: func(cmd *cobra.Command, args []string) error {
            client, orgID, err := getClient(cmd)
            if err != nil {
                return err
            }
            var orgs api.ListResponse[api.Organization]
            if err := client.Get(fmt.Sprintf("/v1/orgs/%s/projects", orgID), &orgs); err != nil {
                return err
            }
            printOrgsTable(cmd, orgs.Items)
            return nil
        },
    }
    return cmd
}
```

### 2. Wire It Into the Root Command

```go
// internal/cli/root.go
root.AddCommand(orgcmds.NewOrgCommand())
```

### 3. Document the API Contract

Add the contract to `docs/command-contracts.md` with the exact request/response shapes.

## Dependencies

| Package | Purpose |
|---------|---------|
| `spf13/cobra/v2` | CLI command structure |
| `spf13/viper` | Config and env handling |

## Future Work

- [ ] OS keychain integration for credentials storage (DPAPI on Windows, Keychain on macOS, libsecret on Linux)
- [ ] Clipboard integration for secret reveal (`--copy`)
- [ ] Shell completion (bash, zsh, fish)
- [ ] `SHARD_NO_COLOR` and terminal capability detection
- [ ] `shard project create` — create projects via CLI
- [ ] `shard env create` — create environments via CLI
- [ ] `shard secrets versions` — show secret version history
- [ ] `shard web` command to open the web UI