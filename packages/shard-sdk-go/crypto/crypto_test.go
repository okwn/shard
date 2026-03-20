package crypto

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptRoundtrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef") // 32 bytes

	tests := []struct {
		name       string
		plaintext  []byte
		aad        []byte
		method     MethodID
		keyVersion uint32
	}{
		{
			name:       "aes-gcm-basic",
			plaintext:  []byte("hello world"),
			aad:        nil,
			method:     AES256GCM,
			keyVersion: 1,
		},
		{
			name:       "aes-gcm-with-aad",
			plaintext:  []byte("secret-value"),
			aad:        []byte("secret:my-app:production:api-key"),
			method:     AES256GCM,
			keyVersion: 1,
		},
		{
			name:       "aes-gcm-empty-plaintext",
			plaintext:  []byte{},
			aad:        []byte("test:aad"),
			method:     AES256GCM,
			keyVersion: 2,
		},
		{
			name:       "xchacha20-basic",
			plaintext:  []byte("hello world"),
			aad:        nil,
			method:     XChaCha20Poly1305,
			keyVersion: 1,
		},
		{
			name:       "xchacha20-with-aad",
			plaintext:  []byte("secret-value"),
			aad:        []byte("secret:my-app:production:api-key"),
			method:     XChaCha20Poly1305,
			keyVersion: 1,
		},
		{
			name:       "aes-gcm-large-plaintext",
			plaintext:  bytes.Repeat([]byte("a"), 4096),
			aad:        []byte("large-secret"),
			method:     AES256GCM,
			keyVersion: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := &EncryptOptions{
				KeyVersion: tt.keyVersion,
				AAD:        tt.aad,
				Method:     tt.method,
			}

			envelope, err := Encrypt(key, tt.plaintext, opts)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			if len(envelope) < 17 {
				t.Fatalf("envelope too short: %d bytes", len(envelope))
			}

			// Parse header
			header, err := Parse(envelope)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if header.Method != tt.method {
				t.Errorf("method: got %s, want %s", header.Method, tt.method)
			}
			if header.KeyVersion != tt.keyVersion {
				t.Errorf("keyVersion: got %d, want %d", header.KeyVersion, tt.keyVersion)
			}

			// Decrypt
			decrypted, kv, err := Decrypt(key, envelope, nil)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if kv != tt.keyVersion {
				t.Errorf("keyVersion from decrypt: got %d, want %d", kv, tt.keyVersion)
			}
			if !bytes.Equal(decrypted, tt.plaintext) {
				t.Errorf("plaintext mismatch: got %x, want %x", decrypted, tt.plaintext)
			}
		})
	}
}

func TestDecryptWithAAD(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plaintext := []byte("secret-value")
	aad := []byte("secret:my-app:production:api-key")

	envelope, err := Encrypt(key, plaintext, &EncryptOptions{
		KeyVersion: 1,
		AAD:        aad,
		Method:     AES256GCM,
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Decrypt without AAD
	_, _, err = Decrypt(key, envelope, nil)
	if err != nil {
		t.Fatalf("Decrypt without AAD failed unexpectedly: %v", err)
	}

	// Decrypt with AAD
	decrypted, _, err := DecryptWithAAD(key, envelope, aad)
	if err != nil {
		t.Fatalf("DecryptWithAAD failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("plaintext mismatch")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	key1 := []byte("0123456789abcdef0123456789abcdef")
	key2 := []byte("fedcba9876543210fedcba9876543210")

	envelope, err := Encrypt(key1, []byte("secret"), &EncryptOptions{
		KeyVersion: 1,
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	_, _, err = Decrypt(key2, envelope, nil)
	if err == nil {
		t.Error("Decrypt with wrong key: expected error, got nil")
	}
}

func TestDecryptTamperedEnvelope(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")

	envelope, err := Encrypt(key, []byte("secret"), &EncryptOptions{
		KeyVersion: 1,
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Flip a bit in the ciphertext
	envelope[len(envelope)-1] ^= 0xFF

	_, _, err = Decrypt(key, envelope, nil)
	if err == nil {
		t.Error("Decrypt with tampered ciphertext: expected error, got nil")
	}
}

func TestKeyRing(t *testing.T) {
	ring := NewKeyRing()

	key1 := []byte("0123456789abcdef0123456789abcdef")
	key2 := []byte("fedcba9876543210fedcba9876543210")

	ring.Add(1, key1)
	ring.Add(2, key2)

	if !bytes.Equal(ring.Get(1), key1) {
		t.Error("Get(1) mismatch")
	}
	if !bytes.Equal(ring.Get(2), key2) {
		t.Error("Get(2) mismatch")
	}
	if ring.Get(99) != nil {
		t.Error("Get(99) should return nil")
	}

	latestV, latestK := ring.Latest()
	if latestV != 2 {
		t.Errorf("Latest version: got %d, want 2", latestV)
	}
	if !bytes.Equal(latestK, key2) {
		t.Error("Latest key mismatch")
	}
}

func TestKeyRingEmpty(t *testing.T) {
	ring := NewKeyRing()
	v, k := ring.Latest()
	if v != 0 || k != nil {
		t.Errorf("Empty ring Latest: got (%d, %v), want (0, nil)", v, k)
	}
}

func TestDeriveKey(t *testing.T) {
	key := []byte("master-key-here!!")
	orgID := "org-1a2b3c"

	// Same inputs always produce same output
	k1 := DeriveKey(key, orgID, 1)
	k2 := DeriveKey(key, orgID, 1)
	if !bytes.Equal(k1, k2) {
		t.Error("DeriveKey not deterministic")
	}

	// Different version produces different key
	k3 := DeriveKey(key, orgID, 2)
	if bytes.Equal(k1, k3) {
		t.Error("Different versions produced same key")
	}

	// Different orgID produces different key
	k4 := DeriveKey(key, "org-different", 1)
	if bytes.Equal(k1, k4) {
		t.Error("Different orgIDs produced same key")
	}

	// Output is 32 bytes
	if len(k1) != 32 {
		t.Errorf("DeriveKey output length: got %d, want 32", len(k1))
	}
}

func TestValidateKey(t *testing.T) {
	validKey := []byte("0123456789abcdef0123456789abcdef") // 32 bytes
	if err := ValidateKey(validKey); err != nil {
		t.Errorf("valid key: got error %v, want nil", err)
	}

	shortKey := []byte("too-short")
	if err := ValidateKey(shortKey); err == nil {
		t.Error("short key: expected error, got nil")
	}

	longKey := []byte("0123456789abcdef0123456789abcdefextra")
	if err := ValidateKey(longKey); err == nil {
		t.Error("long key: expected error, got nil")
	}
}

func TestMethodInfo(t *testing.T) {
	name, nonceSize, tagSize, err := MethodInfo(AES256GCM)
	if err != nil {
		t.Fatalf("MethodInfo(AES256GCM): %v", err)
	}
	if name != "AES-256-GCM" {
		t.Errorf("name: got %s, want AES-256-GCM", name)
	}
	if nonceSize != 12 {
		t.Errorf("nonceSize: got %d, want 12", nonceSize)
	}
	if tagSize != 16 {
		t.Errorf("tagSize: got %d, want 16", tagSize)
	}

	name2, nonceSize2, _, err := MethodInfo(XChaCha20Poly1305)
	if err != nil {
		t.Fatalf("MethodInfo(XChaCha20Poly1305): %v", err)
	}
	if name2 != "XChaCha20-Poly1305" {
		t.Errorf("name: got %s", name2)
	}
	if nonceSize2 != 24 {
		t.Errorf("nonceSize: got %d, want 24", nonceSize2)
	}

	_, _, _, err = MethodInfo(MethodID(0x9999))
	if err == nil {
		t.Error("unknown method: expected error")
	}
}

func TestRegisteredMethods(t *testing.T) {
	methods := RegisteredMethods()
	if len(methods) < 2 {
		t.Errorf("RegisteredMethods: got %d methods, want >= 2", len(methods))
	}
}
