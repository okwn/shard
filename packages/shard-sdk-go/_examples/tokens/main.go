// Example: Service token lifecycle — create, list, revoke.
//
// Run:
//	SHARD_API_KEY=xxx SHARD_ORG_ID=yyy go run examples/tokens/main.go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/shardhq/shard-sdk-go"
	"github.com/shardhq/shard-sdk-go/tokens"
)

func main() {
	ctx := context.Background()

	sdk, err := shard.New(&shard.Config{
		APIKey:         os.Getenv("SHARD_API_KEY"),
		OrganizationID: os.Getenv("SHARD_ORG_ID"),
	})
	if err != nil {
		log.Fatal("create SDK:", err)
	}
	defer sdk.Close()

	// Create a service token for a CI pipeline
	token, err := sdk.Tokens.CreateServiceToken(ctx, &tokens.CreateServiceTokenOptions{
		Name:        "github-actions-prod",
		Role:        "secret-reader",
		OrgID:       os.Getenv("SHARD_ORG_ID"),
		ExpiresAt:   time.Now().Add(90 * 24 * time.Hour).Format(time.RFC3339),
		Description: "GitHub Actions production deploy pipeline",
	})
	if err != nil {
		log.Fatal("create token:", err)
	}
	fmt.Println("Service token created!")
	fmt.Println("  Name:", token.Name)
	fmt.Println("  Token:", token.Token) // only shown once — store securely
	fmt.Println("  ID:", token.ID)
	fmt.Println("  Role:", token.Role)
	fmt.Println("  ExpiresAt:", token.ExpiresAt)

	// List all service tokens
	allTokens, err := sdk.Tokens.ListServiceTokens(ctx, os.Getenv("SHARD_ORG_ID"), nil)
	if err != nil {
		log.Fatal("list tokens:", err)
	}
	fmt.Printf("\nTotal tokens: %d\n", len(allTokens))
	for _, t := range allTokens {
		fmt.Printf("  [%s] %s (%s)\n", t.ID, t.Name, t.Role)
	}

	// Revoke expired tokens
	for _, t := range allTokens {
		if !t.ExpiresAt.IsZero() && t.ExpiresAt.Before(time.Now()) {
			fmt.Printf("Revoking expired token: %s (%s)\n", t.Name, t.ID)
			if err := sdk.Tokens.Revoke(ctx, t.ID, os.Getenv("SHARD_ORG_ID")); err != nil {
				log.Printf("revoke %s: %v", t.ID, err)
			}
		}
	}

	// Revoke our test token
	fmt.Println("\nRevoking test token...")
	if err := sdk.Tokens.Revoke(ctx, token.ID, os.Getenv("SHARD_ORG_ID")); err != nil {
		log.Fatal("revoke:", err)
	}
	fmt.Println("Token revoked")
}
