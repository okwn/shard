package authcmds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/shardhq/shard-mvp/cli/internal/api"
	"github.com/shardhq/shard-mvp/cli/internal/config"
)

func NewAuthCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Authentication commands",
	}

	cmd.AddCommand(newLoginCmd())
	cmd.AddCommand(newLogoutCmd())
	cmd.AddCommand(newStatusCmd())

	return cmd
}

func newLoginCmd() *cobra.Command {
	var email, password string

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Login to SHARD",
		RunE: func(cmd *cobra.Command, args []string) error {
			apiURL, _ := cmd.Parent().Flags().GetString("api-url")

			if email == "" {
				fmt.Print("Email: ")
				_, _ = fmt.Scanln(&email)
			}
			if password == "" {
				fmt.Print("Password: ")
				password = readPassword()
				fmt.Println()
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Logging in as %s...\n", email)

			cred, err := loginUser(apiURL, email, password)
			if err != nil {
				return fmt.Errorf("login failed: %w", err)
			}

			credPath := config.DefaultCredentialsPath()
			if err := config.StoreCredentials(credPath, cred); err != nil {
				return fmt.Errorf("failed to store credentials: %w", err)
			}

			fmt.Fprintln(cmd.OutOrStdout(), "Login successful.")
			return nil
		},
	}

	cmd.Flags().StringVar(&email, "email", "", "Email address")
	cmd.Flags().StringVar(&password, "password", "", "Password (use interactively for security)")

	return cmd
}

func newLogoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Logout and revoke session",
		RunE: func(cmd *cobra.Command, args []string) error {
			apiURL, _ := cmd.Parent().Flags().GetString("api-url")

			cred, err := config.LoadCredentials(config.DefaultCredentialsPath())
			if err == nil && cred.AccessToken != "" {
				client := api.NewClient(apiURL, cred.AccessToken)
				_ = client.Post("/v1/auth/logout", nil, nil)
			}

			if err := clearCredentials(); err != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "Warning: %v\n", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Logged out.")
			return nil
		},
	}
}

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show current authentication status",
		RunE: func(cmd *cobra.Command, args []string) error {
			cred, err := config.LoadCredentials(config.DefaultCredentialsPath())
			if err != nil {
				fmt.Fprintln(cmd.OutOrStdout(), "Not logged in.")
				return nil
			}

			apiURL, _ := cmd.Parent().Flags().GetString("api-url")
			client := api.NewClient(apiURL, cred.AccessToken)

			var session api.Session
			if err := client.Get("/v1/auth/me", &session); err != nil {
				fmt.Fprintln(cmd.OutOrStdout(), "Session expired or invalid.")
				fmt.Fprintln(cmd.OutOrStdout(), "Run 'shard auth login' to re-authenticate.")
				return nil
			}

			activeOrg := ""
			activeRole := ""
			for _, m := range session.Memberships {
				if m.OrganizationID == cred.OrgID {
					activeOrg = m.OrganizationName
					activeRole = m.Role
					break
				}
			}

			if activeOrg == "" && len(session.Memberships) > 0 {
				m := session.Memberships[0]
				activeOrg = m.OrganizationName
				activeRole = m.Role
			}

			fmt.Fprintf(cmd.OutOrStdout(), "User:      %s\n", session.User.Email)
			if activeOrg != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Org:       %s (%s)\n", activeOrg, activeRole)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Session:   active")
			return nil
		},
	}
}

func loginUser(apiURL, email, password string) (*config.Credentials, error) {
	client := api.NewClient(apiURL, "")

	reqBody, _ := json.Marshal(map[string]string{
		"email":    email,
		"password": password,
	})

	var session api.Session
	if err := client.Post("/v1/auth/login", bytes.NewReader(reqBody), &session); err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}

	memberships := session.Memberships
	var activeOrgID, activeOrgName, activeOrgRole string
	if len(memberships) > 0 {
		activeOrgID = memberships[0].OrganizationID
		activeOrgName = memberships[0].OrganizationName
		activeOrgRole = memberships[0].Role
	}

	return &config.Credentials{
		Email:       session.User.Email,
		AccessToken: session.AccessToken,
		OrgID:       activeOrgID,
		OrgName:     activeOrgName,
		OrgRole:     activeOrgRole,
	}, nil
}

func clearCredentials() error {
	path := config.DefaultCredentialsPath()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove credentials: %w", err)
	}
	return nil
}

func readPassword() string {
	buf := make([]byte, 1024)
	n, _ := os.Stdin.Read(buf)
	if n > 0 {
		return string(buf[:n-1])
	}
	return ""
}