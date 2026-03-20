package projectcmds

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/shardhq/shard-mvp/cli/internal/api"
)

func NewProjectCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "project",
		Short: "Project commands",
	}

	cmd.AddCommand(newProjectListCmd())
	cmd.AddCommand(newEnvListCmd())

	return cmd
}

func newProjectListCmd() *cobra.Command {
	var org string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List projects in an organization",
		RunE: func(cmd *cobra.Command, args []string) error {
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

			var projects api.ListResponse[api.Project]
			if err := client.Get(fmt.Sprintf("/v1/orgs/%s/projects", orgID), &projects); err != nil {
				return err
			}

			if len(projects.Items) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "  (no projects)")
				return nil
			}

			fmt.Fprintln(cmd.OutOrStdout(), "SLUG                  NAME                     DESCRIPTION")
			fmt.Fprintln(cmd.OutOrStdout(), "----                  ----                     -----------")
			for _, p := range projects.Items {
				desc := p.Description
				if desc == "" {
					desc = "-"
				}
				if len(desc) > 27 {
					desc = desc[:24] + "..."
				}
				archived := ""
				if p.ArchivedAt != nil {
					archived = " (archived)"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-20s %-24s %s%s\n", p.Slug, p.Name, desc, archived)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&org, "org", "", "Organization slug (defaults to active org)")

	return cmd
}

func newEnvListCmd() *cobra.Command {
	var org string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List environments in a project",
		RunE: func(cmd *cobra.Command, args []string) error {
			project, _ := cmd.Flags().GetString("project")
			if project == "" {
				return fmt.Errorf("--project is required")
			}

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

			var projects api.ListResponse[api.Project]
			if err := client.Get(fmt.Sprintf("/v1/orgs/%s/projects", orgID), &projects); err != nil {
				return err
			}

			var projectID string
			for _, p := range projects.Items {
				if p.Slug == project {
					projectID = p.ID
					break
				}
			}
			if projectID == "" {
				return fmt.Errorf("project %q not found", project)
			}

			var envs api.ListResponse[api.Environment]
			if err := client.Get(fmt.Sprintf("/v1/projects/%s/environments", projectID), &envs); err != nil {
				return err
			}

			if len(envs.Items) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "  (no environments)")
				return nil
			}

			fmt.Fprintln(cmd.OutOrStdout(), "SLUG        NAME")
			fmt.Fprintln(cmd.OutOrStdout(), "----        ----")
			for _, e := range envs.Items {
				archived := ""
				if e.ArchivedAt != nil {
					archived = " (archived)"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-11s %s%s\n", e.Slug, e.Name, archived)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&project, "project", "", "Project slug (required)")
	cmd.Flags().StringVar(&org, "org", "", "Organization slug (defaults to active org)")
	_ = cmd.MarkFlagRequired("project")

	return cmd
}