package orgcmds

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/shardhq/shard-mvp/cli/internal/api"
	"github.com/shardhq/shard-mvp/cli/internal/config"
)

func NewOrgCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "org",
		Short: "Organization commands",
	}

	cmd.AddCommand(newOrgListCmd())
	cmd.AddCommand(newOrgSwitchCmd())

	return cmd
}

func newOrgListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List organizations you belong to",
		RunE: func(cmd *cobra.Command, args []string) error {
			apiURL, _ := cmd.Root().Flags().GetString("api-url")
			cred, err := config.LoadCredentials(config.DefaultCredentialsPath())
			if err != nil {
				return fmt.Errorf("not logged in: %w", err)
			}

			client := api.NewClient(apiURL, cred.AccessToken)

			var session api.Session
			if err := client.Get("/v1/auth/me", &session); err != nil {
				return err
			}

			if len(session.Memberships) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "  (no organizations)")
				return nil
			}

			activeID := cred.OrgID
			fmt.Fprintln(cmd.OutOrStdout(), "ORG                  SLUG                   ROLE")
			fmt.Fprintln(cmd.OutOrStdout(), "---                  ----                   ----")
			for _, m := range session.Memberships {
				marker := ""
				if m.OrganizationID == activeID {
					marker = " *"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-20s %-22s %s%s\n", m.OrganizationName, m.OrganizationSlug, m.Role, marker)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "\n* = active organization")
			return nil
		},
	}
}

func newOrgSwitchCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "switch <slug>",
		Short: "Switch the active organization",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			apiURL, _ := cmd.Root().Flags().GetString("api-url")
			cred, err := config.LoadCredentials(config.DefaultCredentialsPath())
			if err != nil {
				return fmt.Errorf("not logged in: %w", err)
			}

			client := api.NewClient(apiURL, cred.AccessToken)

			var session api.Session
			if err := client.Get("/v1/auth/me", &session); err != nil {
				return err
			}

			targetSlug := args[0]
			var target api.Membership
			found := false
			for _, m := range session.Memberships {
				if m.OrganizationSlug == targetSlug {
					target = m
					found = true
					break
				}
			}

			if !found {
				return fmt.Errorf("organization %q not found", targetSlug)
			}

			cred.OrgID = target.OrganizationID
			cred.OrgName = target.OrganizationName
			cred.OrgRole = target.Role

			if err := config.StoreCredentials(config.DefaultCredentialsPath(), cred); err != nil {
				return fmt.Errorf("update credentials: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Switched to organization %s (%s) as %s\n", target.OrganizationName, target.OrganizationSlug, target.Role)
			return nil
		},
	}

	return cmd
}

func readAny() string {
	buf := make([]byte, 1024)
	n, _ := os.Stdin.Read(buf)
	if n > 0 {
		return string(buf[:n-1])
	}
	return ""
}