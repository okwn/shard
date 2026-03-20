// Package shard provides a Go SDK for the SHARD secrets management platform.
//
// The SDK is organized into functional areas:
//
// # Protocol & Crypto
//
// The protocol package provides low-level access to the SHARD envelope format
// and algorithm definitions. The crypto package provides convenient encryption
// and decryption helpers.
//
// Example — encrypt a secret value:
//
//	key := []byte(shardCrypto.DeriveKey(masterKey, "org-1", 1))
//	ciphertext, err := shardCrypto.Encrypt(key, []byte("my-api-key"), &shardCrypto.EncryptOptions{
//		KeyVersion:  1,
//		AAD:         []byte("secret:my-project:production:api-key"),
//		Method:      shardCrypto.MethodAES256GCM,
//	})
//
// Example — decrypt a secret value:
//
//	plaintext, keyVersion, err := shardCrypto.Decrypt(key, ciphertext, nil)
//
// # HTTP Client & Authentication
//
// The client package provides the underlying HTTP transport with automatic
// authentication, retry handling, and timeouts.
//
// Example — create an authenticated client:
//
//	httpClient, err := client.New(client.Config{
//		BaseURL: "https://api.shard.security/v1",
//		APIKey:  os.Getenv("SHARD_API_KEY"),
//		Timeout: 30,
//	})
//
// # Domain Resources
//
// Each resource area has its own package:
//
//   - [github.com/shardhq/shard-sdk-go/organizations] — list and manage organizations
//   - [github.com/shardhq/shard-sdk-go/secrets] — create, read, update, reveal secrets
//   - [github.com/shardhq/shard-sdk-go/tokens] — manage API tokens
//
// # SDK Entry Point
//
// The [github.com/shardhq/shard-sdk-go] package provides the [SDK] client
// which combines all resource areas and handles configuration.
//
// Example:
//
//	sdk, err := shard.New(&shard.Config{
//		APIKey:         os.Getenv("SHARD_API_KEY"),
//		OrganizationID: os.Getenv("SHARD_ORG_ID"),
//		ProjectID:      "my-project",
//		Environment:    "production",
//	})
//
//	ctx := context.Background()
//
//	// List secrets
//	secretList, err := sdk.Secrets.List(ctx, &secrets.ListOptions{ProjectID: "my-project"})
//
//	// Reveal a secret
//	revealed, err := sdk.Secrets.Reveal(ctx, "secret-id", nil)
//
//	// Create a new secret
//	created, err := sdk.Secrets.Create(ctx, &secrets.CreateOptions{
//		Key:   "api-key",
//		Value: "super-secret-value",
//	})
package shard
