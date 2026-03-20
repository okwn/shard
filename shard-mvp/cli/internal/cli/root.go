package cli

import (
	"github.com/spf13/cobra/v2"
	"github.com/spf13/viper"

	"github.com/shardhq/shard-mvp/cli/internal/auditcmds"
	"github.com/shardhq/shard-mvp/cli/internal/authcmds"
	"github.com/shardhq/shard-mvp/cli/internal/orgcmds"
	"github.com/shardhq/shard-mvp/cli/internal/projectcmds"
	"github.com/shardhq/shard-mvp/cli/internal/secretscmds"
	"github.com/shardhq/shard-mvp/cli/internal/tokenscmds"
)

func NewRootCommand() *cobra.Command {
	v := viper.New()

	root := &cobra.Command{
		Use:   "shard",
		Short: "SHARD CLI — Secure secrets management for teams",
		Long: `SHARD CLI provides terminal access to your SHARD vault.
        
Authentication (user login):
  shard auth login
  shard auth logout
  shard auth status

Authentication (service token — for CI/CD):
  shard secrets list --token <token> --org-id <org-id> --project <p> --env <e>

Secrets:
  shard secrets list   --project <p> --env <e>
  shard secrets reveal <key> --project <p> --env <e>
  shard secrets set <key> --project <p> --env <e>
  shard secrets delete <key> --project <p> --env <e>

Organizations:
  shard org list
  shard org switch <slug>

Projects:
  shard project list [--org <slug>]

Environments:
  shard env list --project <p>

Tokens:
  shard tokens list [--org <slug>]
  shard tokens create <name> --org <slug>
  shard tokens revoke <id> --org <slug>

Audit:
  shard audit list [--org <slug>]

For global flags, run: shard --help
`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	pflags := root.PersistentFlags()

	pflags.String("api-url", "http://localhost:8080", "SHARD API base URL")
	pflags.String("token", "", "Service token (shd_st_...) for CI/CD authentication")
	pflags.String("org-id", "", "Organization ID or slug (required when using --token)")
	pflags.String("auth-token", "", "Access token (overrides stored credentials)")
	pflags.String("format", "table", "Output format: table, json, yaml")
	pflags.String("color", "auto", "Color output: auto, always, never")
	pflags.Bool("quiet", false, "Suppress non-essential output")
	pflags.Bool("debug", false, "Print debug information")

	_ = v.BindPFlags(pflags)

	root.AddCommand(authcmds.NewAuthCommand())
	root.AddCommand(secretscmds.NewSecretsCommand())
	root.AddCommand(orgcmds.NewOrgCommand())
	root.AddCommand(projectcmds.NewProjectCommand())
	root.AddCommand(tokenscmds.NewTokensCommand())
	root.AddCommand(auditcmds.NewAuditCommand())

	return root
}
