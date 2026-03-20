// Example: Offline encryption using the crypto package.
//
// This demonstrates encrypting and decrypting data using the SHARD envelope
// format WITHOUT making any API calls. Useful for client-side encryption
// or testing.
//
// Run:
//	go run examples/crypto/main.go
package main

import (
	"fmt"

	"github.com/shardhq/shard-sdk-go/crypto"
)

func main() {
	// In production, derive this from a master key using DeriveKey()
	// or fetch from a KMS.
	key := []byte("0123456789abcdef0123456789abcdef") // 32 bytes

	plaintext := []byte("super-secret-api-key-12345")
	aad := []byte("secret:my-app:production:api-key")

	// Encrypt — produces a SHARD envelope
	envelope, err := crypto.Encrypt(key, plaintext, &crypto.EncryptOptions{
		KeyVersion: 1,
		AAD:        aad,
		Method:     crypto.AES256GCM,
	})
	if err != nil {
		panic("encrypt: " + err.Error())
	}
	fmt.Printf("Envelope (%d bytes): %x...\n", len(envelope), envelope[:32])

	// Parse header without decrypting
	header, err := crypto.Parse(envelope)
	if err != nil {
		panic("parse: " + err.Error())
	}
	fmt.Printf("Header — Method: %s, KeyVersion: %d, NonceLen: %d\n",
		header.Method, header.KeyVersion, header.NonceLen)

	// Decrypt
	decrypted, keyVersion, err := crypto.Decrypt(key, envelope, nil)
	if err != nil {
		panic("decrypt: " + err.Error())
	}
	fmt.Printf("Decrypted (%d bytes, keyVersion: %d): %s\n",
		len(decrypted), keyVersion, string(decrypted))

	// Wrong key fails
	_, _, err = crypto.Decrypt([]byte("wrong-key-wrong-key-wrong-key!!"), envelope, nil)
	if err != nil {
		fmt.Println("Expected error with wrong key:", err)
	}

	// XChaCha20-Poly1305 variant
	xEnvelope, err := crypto.Encrypt(key, plaintext, &crypto.EncryptOptions{
		KeyVersion: 2,
		AAD:        aad,
		Method:     crypto.XChaCha20Poly1305,
	})
	if err != nil {
		panic("xchacha20 encrypt: " + err.Error())
	}
	xDecrypted, _, err := crypto.Decrypt(key, xEnvelope, nil)
	if err != nil {
		panic("xchacha20 decrypt: " + err.Error())
	}
	fmt.Printf("XChaCha20 decrypted: %s\n", string(xDecrypted))

	// Key ring for key rotation
	ring := crypto.NewKeyRing()
	ring.Add(1, key)
	ring.Add(2, []byte("new-key-new-key-new-key-new-key!!")) // 32 bytes

	v2Envelope, _ := crypto.Encrypt([]byte("new-key-new-key-new-key-new-key!!"),
		plaintext, &crypto.EncryptOptions{KeyVersion: 2, AAD: aad})

	// Decrypt using the key ring
	decrypted, kv, _ := crypto.Decrypt(ring.Get(2), v2Envelope, nil)
	fmt.Printf("KeyRing decrypt — keyVersion: %d, value: %s\n", kv, string(decrypted))
}
