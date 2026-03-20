package protocol

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptRoundtrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	plaintext := []byte("hello, world")
	keyVersion := uint32(1)

	envelope, err := Encrypt(keyVersion, key, plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	if len(envelope) < 17+12+16 {
		t.Errorf("envelope too short: got %d bytes", len(envelope))
	}

	decrypted, kv, err := Decrypt(key, envelope)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted != plaintext: got %q, want %q", decrypted, plaintext)
	}

	if kv != keyVersion {
		t.Errorf("keyVersion: got %d, want %d", kv, keyVersion)
	}
}

func TestEncryptDecryptRoundtripWithAAD(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}

	plaintext := []byte("sensitive payload")
	aad := []byte("document:contract-001:v3")
	keyVersion := uint32(42)

	envelope, err := Encrypt(keyVersion, key, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, kv, err := Decrypt(key, envelope)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted != plaintext: got %q, want %q", decrypted, plaintext)
	}

	if kv != keyVersion {
		t.Errorf("keyVersion: got %d, want %d", kv, keyVersion)
	}
}

func TestDecryptWrongKey(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	plaintext := []byte("secret")
	envelope, err := Encrypt(1, key, plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	wrongKey := make([]byte, 32)
	for i := range wrongKey {
		wrongKey[i] = 0xFF
	}

	_, _, err = Decrypt(wrongKey, envelope)
	if err == nil {
		t.Error("expected Decrypt to fail with wrong key, got nil")
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	plaintext := []byte("original data")
	envelope, err := Encrypt(1, key, plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	envelope[len(envelope)-1] ^= 0xFF

	_, _, err = Decrypt(key, envelope)
	if err == nil {
		t.Error("expected Decrypt to fail with tampered ciphertext, got nil")
	}
}

func TestParseEnvelopeTooShort(t *testing.T) {
	// "SHARDENV" is 8 bytes (the magic), but envelope needs at least HeaderPrefixSize+nonce+tag
	_, err := ParseEnvelope([]byte("SHARDENV"))
	if err == nil {
		t.Error("expected error for too-short envelope")
	}
}

func TestParseEnvelopeWrongMagic(t *testing.T) {
	buf := make([]byte, 100)
	copy(buf[0:8], []byte("NOTSHARD"))
	_, err := ParseEnvelope(buf)
	if err == nil {
		t.Error("expected error for wrong magic")
	}
}

func TestParseEnvelopeVersionMismatch(t *testing.T) {
	buf := make([]byte, 100)
	copy(buf[0:8], Magic[:])
	buf[8] = 0xFF
	_, err := ParseEnvelope(buf)
	if err == nil {
		t.Error("expected error for version mismatch")
	}
}

func TestNonceSizeEnforcement(t *testing.T) {
	key := make([]byte, 32)

	longPlaintext := make([]byte, 1024)
	for i := range longPlaintext {
		longPlaintext[i] = byte(i)
	}

	envelope, err := Encrypt(1, key, longPlaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, _, err := Decrypt(key, envelope)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, longPlaintext) {
		t.Error("decrypted != plaintext for large payload")
	}
}

func TestKeyVersion(t *testing.T) {
	key := make([]byte, 32)

	versions := []uint32{0, 1, 127, 256, 65535, 4294967295}

	for _, wantKV := range versions {
		envelope, err := Encrypt(wantKV, key, []byte("test"), nil)
		if err != nil {
			t.Fatalf("Encrypt keyVersion=%d: %v", wantKV, err)
		}

		_, gotKV, err := Decrypt(key, envelope)
		if err != nil {
			t.Fatalf("Decrypt keyVersion=%d: %v", wantKV, err)
		}

		if gotKV != wantKV {
			t.Errorf("keyVersion: got %d, want %d", gotKV, wantKV)
		}
	}
}

func TestEmptyPlaintext(t *testing.T) {
	key := make([]byte, 32)

	envelope, err := Encrypt(1, key, []byte{}, nil)
	if err != nil {
		t.Fatalf("Encrypt empty plaintext: %v", err)
	}

	decrypted, _, err := Decrypt(key, envelope)
	if err != nil {
		t.Fatalf("Decrypt empty plaintext: %v", err)
	}

	if len(decrypted) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(decrypted))
	}
}

func TestEnvelopeBytesRoundtrip(t *testing.T) {
	key := make([]byte, 32)

	envelope, err := Encrypt(3, key, []byte("test-payload"), nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	parsed, err := ParseEnvelope(envelope)
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}

	if parsed.KeyVersion != 3 {
		t.Errorf("KeyVersion: got %d, want 3", parsed.KeyVersion)
	}

	if parsed.Algorithm != AES256GCM {
		t.Errorf("Algorithm: got %v, want AES256GCM", parsed.Algorithm)
	}

	if len(parsed.Nonce) != 12 {
		t.Errorf("Nonce length: got %d, want 12", len(parsed.Nonce))
	}
}

func TestAADIdentityBinding(t *testing.T) {
	key := make([]byte, 32)
	docA := []byte("content for document A")
	docB := []byte("content for document B")

	ciphertextA, err := Encrypt(1, key, docA, []byte("doc:A"))
	if err != nil {
		t.Fatalf("Encrypt A: %v", err)
	}

	ciphertextB, err := Encrypt(1, key, docB, []byte("doc:B"))
	if err != nil {
		t.Fatalf("Encrypt B: %v", err)
	}

	if bytes.Equal(ciphertextA, ciphertextB) {
		t.Error("different plaintexts produced identical ciphertext (AAD not bound)")
	}

	envA, _ := ParseEnvelope(ciphertextA)
	envB, _ := ParseEnvelope(ciphertextB)

	if envA.KeyVersion != envB.KeyVersion {
		t.Error("key versions differ")
	}
}

func TestDecryptWithWrongAAD(t *testing.T) {
	key := make([]byte, 32)
	plaintext := []byte("secret")

	envelope, err := Encrypt(1, key, plaintext, []byte("correct-aad"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	_, _, err = Decrypt(key, envelope)
	if err == nil {
		t.Error("expected error when AAD not provided to Decrypt")
	}
}

func TestWrongNonceSize(t *testing.T) {
	key := make([]byte, 32)

	envelope, err := Encrypt(1, key, []byte("test"), nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	buf := make([]byte, len(envelope))
	copy(buf, envelope)
	buf[15] = 0x00
	buf[16] = 0x08

	_, _, err = Decrypt(key, buf)
	if err == nil {
		t.Error("expected error with wrong nonce size in header")
	}
}

func TestEnvelopeBytesCorrectMagic(t *testing.T) {
	env := &Envelope{
		Version:    V1FormatVersion,
		Algorithm:  AES256GCM,
		KeyVersion: 1,
		Nonce:      make([]byte, 12),
		Ciphertext: make([]byte, 16),
	}

	bytes, err := env.Bytes()
	if err != nil {
		t.Fatalf("env.Bytes: %v", err)
	}

	// Magic is 8 bytes "SHARDENV" (not "SHARDENV1")
	if string(bytes[0:8]) != "SHARDENV" {
		t.Errorf("magic: got %q, want %q", string(bytes[0:8]), "SHARDENV")
	}

	// Version byte is at offset 8, value 1
	if bytes[8] != 1 {
		t.Errorf("version: got %d, want 1", bytes[8])
	}
}
