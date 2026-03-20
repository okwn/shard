package auditcmds

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/shardhq/shard-mvp/cli/internal/api"
)

func NewAuditCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Audit log commands",
	}

	cmd.AddCommand(newAuditListCmd())

	return cmd
}

func newAuditListCmd() *cobra.Command {
	var org string
	var limit int

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List audit log entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, orgID, err := api.NewClientFromCommand(cmd)
			if err != nil {
				return err
			}

			if org != "" {
				orgID = org
			}

			if limit <= 0 {
				limit = 50
			}

			var logs api.ListResponse[api.AuditLog]
			url := fmt.Sprintf("/v1/orgs/%s/audit?limit=%d", orgID, limit)
			if err := client.Get(url, &logs); err != nil {
				return err
			}

			if len(logs.Items) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "  (no audit entries)")
				return nil
			}

			fmt.Fprintln(cmd.OutOrStdout(), "ACTION                 RESOURCE                ACTOR                  TIME")
			fmt.Fprintln(cmd.OutOrStdout(), "------                 --------                -----                  ----")
			for _, l := range logs.Items {
				actor := ""
				if l.ActorUserID != nil {
					actor = *l.ActorUserID
					if len(actor) > 8 {
						actor = actor[:8] + "..."
					}
				}
				resource := l.ResourceType
				if l.ResourceID != nil {
					resource = fmt.Sprintf("%s:%s", l.ResourceType, *l.ResourceID)
					if len(resource) > 20 {
						resource = resource[:17] + "..."
					}
				}
				t := l.CreatedAt
				if len(t) > 10 {
					t = t[:10]
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-22s %-22s %-22s %s\n", l.Action, resource, actor, t)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&org, "org", "", "Organization slug (defaults to active org)")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of entries to return")

	return cmd
}

func parseTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.Format("2006-01-02 15:04")
}