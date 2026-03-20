package secretscmds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/shardhq/shard-mvp/cli/internal/api"
)

func NewSecretsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secrets",
		Short: "Secrets management commands",
	}

	cmd.AddCommand(newSecretsListCmd())
	cmd.AddCommand(newSecretsRevealCmd())
	cmd.AddCommand(newSecretsSetCmd())
	cmd.AddCommand(newSecretsDeleteCmd())

	return cmd
}

func resolveEnvironment(client *api.Client, orgID, projectSlug, envSlug string) (envID string, err error) {
	var projects api.ListResponse[api.Project]
	if err := client.Get(fmt.Sprintf("/v1/orgs/%s/projects", orgID), &projects); err != nil {
		return "", fmt.Errorf("list projects: %w", err)
	}

	var projectID string
	for _, p := range projects.Items {
		if p.Slug == projectSlug {
			projectID = p.ID
			break
		}
	}
	if projectID == "" {
		return "", fmt.Errorf("project %q not found", projectSlug)
	}

	var envs api.ListResponse[api.Environment]
	if err := client.Get(fmt.Sprintf("/v1/projects/%s/environments", projectID), &envs); err != nil {
		return "", fmt.Errorf("list environments: %w", err)
	}

	for _, e := range envs.Items {
		if e.Slug == envSlug {
			return e.ID, nil
		}
	}
	return "", fmt.Errorf("environment %q not found", envSlug)
}

func findSecretID(client *api.Client, envID, key string) (secretID string, err error) {
	var secrets api.ListResponse[api.Secret]
	if err := client.Get(fmt.Sprintf("/v1/environments/%s/secrets", envID), &secrets); err != nil {
		return "", err
	}
	for _, s := range secrets.Items {
		if s.Key == key {
			return s.ID, nil
		}
	}
	return "", fmt.Errorf("secret %q not found", key)
}

func newSecretsListCmd() *cobra.Command {
	var project, env, org, format string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List secrets in an environment (values masked)",
			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}
			if orgID == "" {
				return fmt.Errorf("no active organization: use --org, --org-id, or 'shard auth login'")
			}

			envID, err := resolveEnvironment(client, orgID, project, env)
			if err != nil {
				return err
			}

			var secrets api.ListResponse[api.Secret]
			if err := client.Get(fmt.Sprintf("/v1/environments/%s/secrets", envID), &secrets); err != nil {
				return err
			}

			switch format {
			case "json":
				printJSON(cmd, secrets.Items)
			case "yaml":
				printYAML(cmd, secrets.Items)
			default:
				printSecretsTable(cmd, secrets.Items)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&project, "project", "", "Project slug (required)")
	cmd.Flags().StringVar(&env, "env", "", "Environment slug (required)")
	cmd.Flags().StringVar(&org, "org", "", "Organization slug (defaults to active org)")
	cmd.Flags().StringVar(&format, "format", "table", "Output format: table, json, yaml")
	_ = cmd.MarkFlagRequired("project")
	_ = cmd.MarkFlagRequired("env")

	return cmd
}

func newSecretsRevealCmd() *cobra.Command {
	var project, env, org string
	var copyOnly, noConfirm bool

	cmd := &cobra.Command{
		Use:   "reveal <key>",
		Short: "Reveal a secret value (audit-logged)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]

			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}

			envID, err := resolveEnvironment(client, orgID, project, env)
			if err != nil {
				return err
			}

			secretID, err := findSecretID(client, envID, key)
			if err != nil {
				return err
			}

			if !noConfirm {
				fmt.Fprintf(cmd.OutOrStdout(), "? Revealing secret %s in %s/%s. This action is auditable.\n  (y/N) ", key, project, env)
				if !confirmPrompt(cmd) {
					fmt.Fprintln(cmd.OutOrStdout(), "Cancelled.")
					return nil
				}
			}

			var revealed api.RevealedSecret
			if err := client.Post(fmt.Sprintf("/v1/secrets/%s/reveal", secretID), nil, &revealed); err != nil {
				return err
			}

			if copyOnly {
				fmt.Fprintln(cmd.OutOrStdout(), "Value: (copy to clipboard not supported on this platform)")
				fmt.Fprintln(cmd.OutOrStdout(), revealed.Value)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "  Key:     %s\n", revealed.Key)
				fmt.Fprintf(cmd.OutOrStdout(), "  Value:   %s\n", maskValue(revealed.Value))
				fmt.Fprintf(cmd.OutOrStdout(), "  Version: %d\n", revealed.Version)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "  ✓ Reveal event logged\n")
			return nil
		},
	}

	cmd.Flags().StringVar(&project, "project", "", "Project slug (required)")
	cmd.Flags().StringVar(&env, "env", "", "Environment slug (required)")
	cmd.Flags().StringVar(&org, "org", "", "Organization slug")
	cmd.Flags().BoolVar(&copyOnly, "copy", false, "Copy value to clipboard instead of printing")
	cmd.Flags().BoolVar(&noConfirm, "no-confirm", false, "Skip confirmation prompt")
	_ = cmd.MarkFlagRequired("project")
	_ = cmd.MarkFlagRequired("env")

	return cmd
}

func newSecretsSetCmd() *cobra.Command {
	var project, env, org, value string
	var desc string
	var echo bool

	cmd := &cobra.Command{
		Use:   "set <key>",
		Short: "Create or rotate a secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]

			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}

			envID, err := resolveEnvironment(client, orgID, project, env)
			if err != nil {
				return err
			}

			if value == "" && !echo {
				fmt.Fprintf(cmd.OutOrStdout(), "? Enter secret value for %s: ", key)
				value = readSecretValue()
				fmt.Fprintln(cmd.OutOrStdout())
			}

			if value == "" {
				return fmt.Errorf("secret value cannot be empty")
			}

			reqBody, _ := json.Marshal(map[string]string{
				"key":         key,
				"description": desc,
				"value":       value,
			})

			var created api.Secret
			if err := client.Post(fmt.Sprintf("/v1/environments/%s/secrets", envID), bytes.NewReader(reqBody), &created); err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "✓ Secret stored (version %d, id=%s)\n", created.LatestVersion, created.ID)
			return nil
		},
	}

	cmd.Flags().StringVar(&project, "project", "", "Project slug (required)")
	cmd.Flags().StringVar(&env, "env", "", "Environment slug (required)")
	cmd.Flags().StringVar(&org, "org", "", "Organization slug")
	cmd.Flags().StringVar(&value, "value", "", "Secret value (use interactively for security)")
	cmd.Flags().StringVar(&desc, "description", "", "Secret description")
	cmd.Flags().BoolVar(&echo, "echo", false, "Echo input character-by-character")
	_ = cmd.MarkFlagRequired("project")
	_ = cmd.MarkFlagRequired("env")

	return cmd
}

func newSecretsDeleteCmd() *cobra.Command {
	var project, env, org string
	var noConfirm bool

	cmd := &cobra.Command{
		Use:   "delete <key>",
		Short: "Archive a secret (soft-delete)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]

			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}

			envID, err := resolveEnvironment(client, orgID, project, env)
			if err != nil {
				return err
			}

			secretID, err := findSecretID(client, envID, key)
			if err != nil {
				return err
			}

			if !noConfirm {
				fmt.Fprintf(cmd.OutOrStdout(), "? Archive secret %s? This hides it from normal list responses.\n  (y/N) ", key)
				if !confirmPrompt(cmd) {
					fmt.Fprintln(cmd.OutOrStdout(), "Cancelled.")
					return nil
				}
			}

			if err := client.Delete(fmt.Sprintf("/v1/secrets/%s", secretID)); err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "✓ Secret archived\n")
			return nil
		},
	}

	cmd.Flags().StringVar(&project, "project", "", "Project slug (required)")
	cmd.Flags().StringVar(&env, "env", "", "Environment slug (required)")
	cmd.Flags().StringVar(&org, "org", "", "Organization slug")
	cmd.Flags().BoolVar(&noConfirm, "no-confirm", false, "Skip confirmation prompt")
	_ = cmd.MarkFlagRequired("project")
	_ = cmd.MarkFlagRequired("env")

	return cmd
}

func printSecretsTable(cmd *cobra.Command, secrets []api.Secret) {
	if len(secrets) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "  (no secrets found)")
		return
	}
	fmt.Fprintln(cmd.OutOrStdout(), "KEY                  DESCRIPTION              VERSION  ID")
	fmt.Fprintln(cmd.OutOrStdout(), "---                  -----------              -------  --")
	for _, s := range secrets {
		desc := s.Description
		if desc == "" {
			desc = "-"
		}
		if len(desc) > 24 {
			desc = desc[:21] + "..."
		}
		archived := ""
		if s.ArchivedAt != nil {
			archived = " (archived)"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%-20s %-24s v%-7d %s%s\n", s.Key, desc, s.LatestVersion, s.ID[:8], archived)
	}
}

func printJSON(cmd *cobra.Command, v any) {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func printYAML(cmd *cobra.Command, secrets []api.Secret) {
	for _, s := range secrets {
		desc := s.Description
		if desc == "" {
			desc = ""
		} else {
			desc = " # " + desc
		}
		archived := ""
		if s.ArchivedAt != nil {
			archived = " # archived"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s:%s%s\n", s.Key, desc, archived)
		fmt.Fprintf(cmd.OutOrStdout(), "  id:      %s\n", s.ID)
		fmt.Fprintf(cmd.OutOrStdout(), "  version: %d\n", s.LatestVersion)
		fmt.Fprintln(cmd.OutOrStdout())
	}
}

func maskValue(v string) string {
	if len(v) <= 8 {
		return "••••••••"
	}
	return v[:4] + "••••••••••••••••••••" + v[len(v)-4:]
}

func readSecretValue() string {
	buf := make([]byte, 1024)
	n, _ := os.Stdin.Read(buf)
	if n > 0 {
		return string(buf[:n-1])
	}
	return ""
}

func confirmPrompt(cmd *cobra.Command) bool {
	buf := make([]byte, 10)
	n, _ := os.Stdin.Read(buf)
	if n > 0 {
		s := strings.ToLower(strings.TrimSpace(string(buf[:n])))
		return s == "y" || s == "yes"
	}
	return false
}