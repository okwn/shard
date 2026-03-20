package protocol

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestParseValidEnvelope(t *testing.T) {
	// Manually constructed envelope:
	// Magic(8) + version(1) + algoID(2) + keyVersion(4) + nonceLen(2) + nonce(12) + ct(16)
	// 53 48 41 52 45 4e 56 31  01  00 01  00 00 00 01  00 0c
	// Nonce: 010203040506070809101112
	// CT+tag: 16 bytes of zeros
	hexData := "53484152454e563101000100000001000c01020304050607080910111200000000000000000000000000000000"
	data, err := hex.DecodeString(hexData)
	if err != nil {
		t.Fatal(err)
	}

	env, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if env.Version != 1 {
		t.Errorf("Version: got %d, want 1", env.Version)
	}
	if env.Method != MethodAES256GCM {
		t.Errorf("Method: got %s, want AES-256-GCM", env.Method)
	}
	if env.KeyVersion != 1 {
		t.Errorf("KeyVersion: got %d, want 1", env.KeyVersion)
	}
	if len(env.Nonce) != 12 {
		t.Errorf("Nonce length: got %d, want 12", len(env.Nonce))
	}
	if !bytes.Equal(env.Nonce, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}) {
		t.Errorf("Nonce mismatch")
	}
}

func TestParseWrongMagic(t *testing.T) {
	data := make([]byte, 50)
	data[8] = 1 // version
	_, err := Parse(data)
	if err == nil {
		t.Error("Parse with zero magic: expected error")
	}
}

func TestParseUnsupportedVersion(t *testing.T) {
	data := make([]byte, 50)
	copy(data[:8], Magic)
	data[8] = 99 // unsupported version
	_, err := Parse(data)
	if err == nil {
		t.Error("Parse with version 99: expected error")
	}
}

func TestParseUnknownAlgorithm(t *testing.T) {
	data := make([]byte, 50)
	copy(data[:8], Magic)
	data[8] = 1
	// Algorithm ID = 0xFFFF (unknown)
	data[9] = 0xFF
	data[10] = 0xFF
	_, err := Parse(data)
	if err == nil {
		t.Error("Parse with unknown algorithm: expected error")
	}
}

func TestParseInvalidNonceLen(t *testing.T) {
	data := make([]byte, 50)
	copy(data[:8], Magic)
	data[8] = 1
	data[9] = 0x00
	data[10] = 0x01 // Algorithm ID = 0x0001
	// NonceLen = 11 (below 12 minimum)
	data[15] = 0x00
	data[16] = 0x0B
	_, err := Parse(data)
	if err == nil {
		t.Error("Parse with nonceLen=11: expected error")
	}
}

func TestParseTruncatedData(t *testing.T) {
	// Magic + version + algoID + keyVersion + nonceLen but no nonce
	data := []byte{0x53, 0x48, 0x41, 0x52, 0x45, 0x4e, 0x56, 0x31, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x0c}
	_, err := Parse(data)
	if err == nil {
		t.Error("Parse with truncated data: expected error")
	}
}

func TestParseCiphertextTooShort(t *testing.T) {
	// Full header + nonce but no tag
	data := []byte{
		0x53, 0x48, 0x41, 0x52, 0x45, 0x4e, 0x56, 0x31, // Magic
		0x01,                                           // Version
		0x00, 0x01,                                     // Algorithm AES-GCM
		0x00, 0x00, 0x00, 0x01,                         // KeyVersion = 1
		0x00, 0x0c,                                     // NonceLen = 12
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, // nonce
		// No ciphertext
	}
	_, err := Parse(data)
	if err == nil {
		t.Error("Parse with no ciphertext: expected error")
	}
}

func TestEnvelopeBytesRoundtrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plaintext := []byte("hello world")

	envelope, err := Encrypt(key, plaintext, &EncryptOptions{
		KeyVersion: 42,
		AAD:        []byte("test:aad"),
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Parse the envelope we just created
	env, err := Parse(envelope)
	if err != nil {
		t.Fatalf("Parse of encrypted envelope failed: %v", err)
	}

	if env.KeyVersion != 42 {
		t.Errorf("KeyVersion: got %d, want 42", env.KeyVersion)
	}

	// Re-serialize and verify same bytes
	bytes2, err := env.Bytes()
	if err != nil {
		t.Fatalf("env.Bytes() failed: %v", err)
	}

	if !bytes.Equal(envelope, bytes2) {
		t.Errorf("Bytes roundtrip: got %x, want %x", envelope, bytes2)
	}
}

func TestEnvelopeSerializeAndParse(t *testing.T) {
	env := &Envelope{
		Version:    1,
		Method:     MethodAES256GCM,
		KeyVersion: 7,
		Nonce:      []byte("0123456789ab"), // 12 bytes
		Ciphertext: []byte(" ciphertext-with-tag"),
	}

	bytes, err := env.Bytes()
	if err != nil {
		t.Fatalf("Bytes failed: %v", err)
	}

	parsed, err := Parse(bytes)
	if err != nil {
		t.Fatalf("Parse of serialized envelope failed: %v", err)
	}

	if parsed.Version != env.Version {
		t.Errorf("Version: got %d, want %d", parsed.Version, env.Version)
	}
	if parsed.Method != env.Method {
		t.Errorf("Method: got %s, want %s", parsed.Method, env.Method)
	}
	if parsed.KeyVersion != env.KeyVersion {
		t.Errorf("KeyVersion: got %d, want %d", parsed.KeyVersion, env.KeyVersion)
	}
	if !bytes.Equal(parsed.Nonce, env.Nonce) {
		t.Errorf("Nonce mismatch")
	}
	if !bytes.Equal(parsed.Ciphertext, env.Ciphertext) {
		t.Errorf("Ciphertext mismatch")
	}
}

func TestEncryptDecryptWithAAD(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plaintext := []byte("secret value")
	aad := []byte("secret:my-app:production:api-key")

	envelope, err := Encrypt(key, plaintext, &EncryptOptions{
		KeyVersion: 1,
		AAD:        aad,
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, kv, err := DecryptWithAAD(key, envelope, aad)
	if err != nil {
		t.Fatalf("DecryptWithAAD failed: %v", err)
	}
	if kv != 1 {
		t.Errorf("KeyVersion: got %d, want 1", kv)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("plaintext mismatch")
	}

	// Wrong AAD should fail
	_, _, err = DecryptWithAAD(key, envelope, []byte("wrong-aad"))
	if err == nil {
		t.Error("DecryptWithAAD with wrong AAD: expected error")
	}
}

func TestEncryptDefaultMethod(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plaintext := []byte("test")

	// No method specified — should default to AES-256-GCM
	envelope, err := Encrypt(key, plaintext, &EncryptOptions{
		KeyVersion: 1,
	})
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	env, err := Parse(envelope)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if env.Method != MethodAES256GCM {
		t.Errorf("Default method: got %s, want AES-256-GCM", env.Method)
	}

	decrypted, _, err := Decrypt(key, envelope, nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("plaintext mismatch")
	}
}

func TestNonceGeneration(t *testing.T) {
	nonce1, err := GenerateNonce(MethodAES256GCM)
	if err != nil {
		t.Fatalf("GenerateNonce(AES256GCM) failed: %v", err)
	}
	if len(nonce1) != 12 {
		t.Errorf("AES-GCM nonce length: got %d, want 12", len(nonce1))
	}

	nonce2, err := GenerateNonce(MethodAES256GCM)
	if err != nil {
		t.Fatalf("GenerateNonce(AES256GCM) failed: %v", err)
	}
	if bytes.Equal(nonce1, nonce2) {
		t.Error("Two nonces were identical — crypto/rand may not be random in test")
	}

	nonce3, err := GenerateNonce(MethodXChaCha20)
	if err != nil {
		t.Fatalf("GenerateNonce(XChaCha20) failed: %v", err)
	}
	if len(nonce3) != 24 {
		t.Errorf("XChaCha20 nonce length: got %d, want 24", len(nonce3))
	}

	nonce4, err := GenerateNonce(MethodAES256KeyWrap)
	if err != nil {
		t.Fatalf("GenerateNonce(KeyWrap) failed: %v", err)
	}
	if nonce4 != nil {
		t.Errorf("KeyWrap nonce: got %v, want nil", nonce4)
	}
}

func TestEnvelopeHeaderSize(t *testing.T) {
	if HeaderPrefixSize != 17 {
		t.Errorf("HeaderPrefixSize: got %d, want 17", HeaderPrefixSize)
	}
}

func TestMagic(t *testing.T) {
	expected := []byte{0x53, 0x48, 0x41, 0x52, 0x45, 0x4e, 0x56, 0x31}
	if !bytes.Equal(Magic, expected) {
		t.Errorf("Magic: got %x, want %x", Magic, expected)
	}
}
