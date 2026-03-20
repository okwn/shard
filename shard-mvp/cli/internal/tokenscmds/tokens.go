package tokenscmds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/shardhq/shard-mvp/cli/internal/api"
)

func NewTokensCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "API token management",
	}

	cmd.AddCommand(newTokensListCmd())
	cmd.AddCommand(newTokensCreateCmd())
	cmd.AddCommand(newTokensRevokeCmd())

	return cmd
}

func newTokensListCmd() *cobra.Command {
	var org string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List API tokens",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}

			var tokens api.ListResponse[api.APIToken]
			if err := client.Get(fmt.Sprintf("/v1/orgs/%s/tokens", orgID), &tokens); err != nil {
				return err
			}

			if len(tokens.Items) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "  (no tokens)")
				return nil
			}

			fmt.Fprintln(cmd.OutOrStdout(), "NAME                PREFIX         ROLE      EXPIRES")
			fmt.Fprintln(cmd.OutOrStdout(), "----                -------         ----      -------")
			for _, t := range tokens.Items {
				expires := "never"
				if t.ExpiresAt != nil {
					expires = *t.ExpiresAt[:10]
				}
				revoked := ""
				if t.RevokedAt != nil {
					revoked = " (revoked)"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-18s %-14s %-9s %s%s\n", t.Name, t.TokenPrefix, t.Role, expires, revoked)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&org, "org", "", "Organization slug (defaults to active org)")

	return cmd
}

func newTokensCreateCmd() *cobra.Command {
	var org, role string

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create an API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]

			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}

			if role == "" {
				role = "member"
			}

			reqBody := map[string]string{
				"name": name,
				"role": role,
			}

			bodyBytes, _ := json.Marshal(reqBody)
			var result struct {
				Token          api.APIToken `json:"token"`
				PlaintextToken string       `json:"plaintext_token"`
			}
			if err := client.Post(fmt.Sprintf("/v1/orgs/%s/tokens", orgID), bytes.NewReader(bodyBytes), &result); err != nil {
				return err
			}

			fmt.Fprintln(cmd.OutOrStdout(), "✓ Token created")
			fmt.Fprintf(cmd.OutOrStdout(), "  Name:    %s\n", name)
			fmt.Fprintf(cmd.OutOrStdout(), "  Prefix:  %s\n", result.Token.TokenPrefix)
			fmt.Fprintf(cmd.OutOrStdout(), "  Role:    %s\n", result.Token.Role)
			fmt.Fprintf(cmd.OutOrStdout(), "  Token:   %s\n", result.PlaintextToken)
			fmt.Fprintln(cmd.OutOrStdout(), "\n  Save this token now — it will not be shown again.")
			return nil
		},
	}

	cmd.Flags().StringVar(&org, "org", "", "Organization slug (defaults to active org)")
	cmd.Flags().StringVar(&role, "role", "member", "Token role (developer, viewer)")

	return cmd
}

func newTokensRevokeCmd() *cobra.Command {
	var org string

	cmd := &cobra.Command{
		Use:   "revoke <id>",
		Short: "Revoke an API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tokenID := args[0]

			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}

			fmt.Fprintf(cmd.OutOrStdout(), "? Revoke token %s? This cannot be undone.\n  (y/N) ", tokenID)
			if !confirmPrompt(cmd) {
				fmt.Fprintln(cmd.OutOrStdout(), "Cancelled.")
				return nil
			}

			if err := client.Delete(fmt.Sprintf("/v1/orgs/%s/tokens/%s", orgID, tokenID)); err != nil {
				return err
			}

			fmt.Fprintln(cmd.OutOrStdout(), "✓ Token revoked")
			return nil
		},
	}

	cmd.Flags().StringVar(&org, "org", "", "Organization slug (defaults to active org)")

	return cmd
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