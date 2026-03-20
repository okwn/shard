// Package crypto provides high-level cryptographic helpers for the SHARD SDK.
//
// This package is a convenience wrapper around the SHARD protocol layer.
// Use it for encrypting and decrypting data with the SHARD envelope format
// without making direct HTTP calls.
//
// All functions in this package operate entirely offline.
//
// Example:
//
//	key := []byte("32-byte-encryption-key.........")
//	
//	// Encrypt
//	envelope, err := crypto.Encrypt(key, []byte("secret"), &crypto.EncryptOptions{
//	    KeyVersion: 1,
//	    AAD:       []byte("resource:my-app:api-key"),
//	})
//	
//	// Decrypt
//	plaintext, keyVersion, err := crypto.Decrypt(key, envelope, nil)
package crypto
