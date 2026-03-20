// Example: Basic SDK usage — list, create, reveal secrets.
//
// Run:
//	SHARD_API_KEY=xxx SHARD_ORG_ID=yyy go run examples/basic/main.go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/shardhq/shard-sdk-go"
	"github.com/shardhq/shard-sdk-go/secrets"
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

	// List secrets in the default project/environment
	allSecrets, _, err := sdk.Secrets.List(ctx, &secrets.ListOptions{
		ProjectID:   "my-project",
		Environment: "production",
	})
	if err != nil {
		log.Fatal("list secrets:", err)
	}

	fmt.Printf("Found %d secrets:\n", len(allSecrets))
	for _, s := range allSecrets {
		fmt.Printf("  %s (ID: %s, versions: %d)\n", s.Key, s.ID, s.Versions)
	}

	// Create a new secret
	created, err := sdk.Secrets.Create(ctx, &secrets.CreateOptions{
		Key:         "EXAMPLE_API_KEY",
		Value:       "sk-live-abcdef1234567890",
		ProjectID:   "my-project",
		Environment: "production",
	})
	if err != nil {
		log.Fatal("create secret:", err)
	}
	fmt.Printf("Created secret: %s\n", created.ID)

	// Reveal the secret (returns plaintext)
	revealed, err := sdk.Secrets.Reveal(ctx, created.ID, nil)
	if err != nil {
		log.Fatal("reveal secret:", err)
	}
	fmt.Printf("Secret value: %s\n", string(revealed.Value))

	// Rotate the secret
	err = sdk.Secrets.Rotate(ctx, created.ID, &secrets.RotateOptions{
		Value: "sk-live-rotated-xyz",
	})
	if err != nil {
		log.Fatal("rotate secret:", err)
	}
	fmt.Println("Secret rotated successfully")

	// Delete the secret
	err = sdk.Secrets.Delete(ctx, created.ID)
	if err != nil {
		log.Fatal("delete secret:", err)
	}
	fmt.Println("Secret deleted")
}
