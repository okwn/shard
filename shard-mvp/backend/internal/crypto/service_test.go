package crypto

import (
	"bytes"
	"testing"
)

func TestNewServiceRejectsShortKeys(t *testing.T) {
	_, err := NewService([]byte("too-short"))
	if err == nil {
		t.Fatal("NewService() accepted a key shorter than 32 bytes")
	}
}

func TestNewServiceAcceptsExactKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, KeySize)
	_, err := NewService(key)
	if err != nil {
		t.Fatalf("NewService() rejected a %d-byte key: %v", KeySize, err)
	}
}

func TestNewServiceAcceptsLongerKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, KeySize+16)
	svc, err := NewService(key)
	if err != nil {
		t.Fatalf("NewService() rejected a key longer than %d bytes: %v", KeySize, err)
	}
	if !bytes.Equal(svc.key, bytes.Repeat([]byte{0x42}, KeySize)) {
		t.Fatal("service key was not truncated to KeySize")
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	svc, err := NewService(bytes.Repeat([]byte{0x42}, KeySize))
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	plaintext := []byte("super-secret-value")
	aad := []byte("secret:test:v1")

	ciphertext, nonce, err := svc.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("Encrypt() returned ciphertext identical to plaintext")
	}

	if len(nonce) != NonceSize {
		t.Fatalf("Encrypt() nonce len = %d, want %d", len(nonce), NonceSize)
	}

	decrypted, err := svc.Decrypt(ciphertext, nonce, aad)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", decrypted, plaintext)
	}
}

func TestDecryptRejectsAADMismatch(t *testing.T) {
	svc, err := NewService(bytes.Repeat([]byte{0x24}, KeySize))
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	ciphertext, nonce, err := svc.Encrypt([]byte("value"), []byte("secret:test:v1"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	_, err = svc.Decrypt(ciphertext, nonce, []byte("secret:test:v2"))
	if err == nil {
		t.Fatal("Decrypt() error = nil with tampered AAD, want authentication failure")
	}
}

func TestDecryptRejectsWrongKey(t *testing.T) {
	svcA, _ := NewService(bytes.Repeat([]byte{0x41}, KeySize))
	svcB, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))

	ciphertext, nonce, err := svcA.Encrypt([]byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	_, err = svcB.Decrypt(ciphertext, nonce, []byte("aad"))
	if err == nil {
		t.Fatal("Decrypt() with wrong key succeeded, want authentication failure")
	}
}

func TestDecryptRejectsEmptyCiphertext(t *testing.T) {
	svc, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))
	_, err := svc.Decrypt(nil, make([]byte, NonceSize), []byte("aad"))
	if err == nil {
		t.Fatal("Decrypt() with nil ciphertext succeeded")
	}
}

func TestEncryptSecretRoundTrip(t *testing.T) {
	svc, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))

	input := SecretInput{
		SecretID: "sec_abc123",
		Version:  1,
		Value:    "my-database-password",
	}

	encrypted, err := svc.EncryptSecret(input)
	if err != nil {
		t.Fatalf("EncryptSecret() error = %v", err)
	}

	if len(encrypted.Ciphertext) == 0 {
		t.Fatal("EncryptSecret() returned empty ciphertext")
	}
	if len(encrypted.Nonce) != NonceSize {
		t.Fatalf("EncryptSecret() nonce len = %d, want %d", len(encrypted.Nonce), NonceSize)
	}
	if encrypted.KeyVersion != 1 {
		t.Fatalf("EncryptSecret() KeyVersion = %d, want 1", encrypted.KeyVersion)
	}

	decrypted, err := svc.DecryptSecret(input.SecretID, input.Version, encrypted.Ciphertext, encrypted.Nonce)
	if err != nil {
		t.Fatalf("DecryptSecret() error = %v", err)
	}
	if decrypted != input.Value {
		t.Fatalf("DecryptSecret() = %q, want %q", decrypted, input.Value)
	}
}

func TestEncryptSecretRejectsEmptyValue(t *testing.T) {
	svc, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))
	_, err := svc.EncryptSecret(SecretInput{SecretID: "sec_1", Version: 1, Value: ""})
	if err == nil {
		t.Fatal("EncryptSecret() accepted empty value")
	}
}

func TestEncryptSecretRejectsMissingSecretID(t *testing.T) {
	svc, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))
	_, err := svc.EncryptSecret(SecretInput{SecretID: "", Version: 1, Value: "val"})
	if err == nil {
		t.Fatal("EncryptSecret() accepted empty secret ID")
	}
}

func TestEncryptSecretRejectsZeroVersion(t *testing.T) {
	svc, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))
	_, err := svc.EncryptSecret(SecretInput{SecretID: "sec_1", Version: 0, Value: "val"})
	if err == nil {
		t.Fatal("EncryptSecret() accepted zero version")
	}
}

func TestEncryptSecretDifferentVersionsProduceDifferentCiphertext(t *testing.T) {
	svc, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))

	enc1, _ := svc.EncryptSecret(SecretInput{SecretID: "sec_1", Version: 1, Value: "same-value"})
	enc2, _ := svc.EncryptSecret(SecretInput{SecretID: "sec_1", Version: 2, Value: "same-value"})

	if bytes.Equal(enc1.Ciphertext, enc2.Ciphertext) {
		t.Fatal("Different versions produced identical ciphertext")
	}
	if bytes.Equal(enc1.Nonce, enc2.Nonce) {
		t.Fatal("Different versions produced identical nonce")
	}
}

func TestDecryptSecretRejectsWrongVersion(t *testing.T) {
	svc, _ := NewService(bytes.Repeat([]byte{0x42}, KeySize))

	encrypted, _ := svc.EncryptSecret(SecretInput{SecretID: "sec_1", Version: 1, Value: "secret"})

	_, err := svc.DecryptSecret("sec_1", 2, encrypted.Ciphertext, encrypted.Nonce)
	if err == nil {
		t.Fatal("DecryptSecret() succeeded with wrong version, want authentication failure")
	}
}
