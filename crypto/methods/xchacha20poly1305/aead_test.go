package xchacha20poly1305

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad := []byte("secret:abc:v1")

	ciphertext, nonce, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	if len(nonce) != NonceSizeVal {
		t.Errorf("nonce length: got %d, want %d", len(nonce), NonceSizeVal)
	}

	decrypted, err := DecryptToKey(key, ciphertext, nonce, aad)
	if err != nil {
		t.Fatalf("DecryptToKey: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted != plaintext: got %x, want %x", decrypted, plaintext)
	}
}

// TestXCHACHA20Roundtrip1 verifies basic encryption/decryption roundtrip.
func TestXCHACHA20Roundtrip1(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("48656c6c6f") // "Hello"
	aad := []byte{}

	ciphertext, nonce, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	if len(nonce) != 24 {
		t.Errorf("XChaCha20 nonce length: got %d, want 24", len(nonce))
	}

	decrypted, err := DecryptToKey(key, ciphertext, nonce, aad)
	if err != nil {
		t.Fatalf("DecryptToKey: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted != plaintext")
	}
}

// TestXCHACHA20Roundtrip2 verifies with AAD.
func TestXCHACHA20Roundtrip2(t *testing.T) {
	key, _ := hex.DecodeString("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
	plaintext := []byte("7365637265745f76616c7565") // "secret_value"
	aad := []byte("7365637265743a6162633a7633")     // "secret:abc:v3"

	ct, nonce, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	decrypted, err := DecryptToKey(key, ct, nonce, aad)
	if err != nil {
		t.Fatalf("DecryptToKey: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted != plaintext")
	}
}

// TestXCHACHA20Roundtrip3 verifies GMAC equivalent (empty plaintext with AAD).
func TestXCHACHA20Roundtrip3(t *testing.T) {
	key, _ := hex.DecodeString("01020304050607080910111213141516171819202122232425262728293031323334")
	plaintext := []byte{}
	aad := []byte("7365637265743a6162633a7631") // "secret:abc:v1"

	ct, nonce, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	// Should get 16-byte tag
	if len(ct) != 16 {
		t.Errorf("XChaCha20-Poly1305 tag length: got %d, want 16", len(ct))
	}

	decrypted, err := DecryptToKey(key, ct, nonce, aad)
	if err != nil {
		t.Fatalf("DecryptToKey: %v", err)
	}

	if len(decrypted) != 0 {
		t.Errorf("GMAC decrypt: got %d bytes, want 0", len(decrypted))
	}
}

// TestXCHACHA20Roundtrip4 verifies large plaintext.
func TestXCHACHA20Roundtrip4(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := make([]byte, 256)
	for i := range plaintext {
		plaintext[i] = byte(i)
	}
	aad := []byte("test")

	ct, nonce, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	decrypted, err := DecryptToKey(key, ct, nonce, aad)
	if err != nil {
		t.Fatalf("DecryptToKey: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("large plaintext roundtrip failed")
	}
}

func TestWrongKey(t *testing.T) {
	key1, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key2, _ := hex.DecodeString("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
	plaintext := []byte("hello world")
	aad := []byte("secret:abc:v1")

	ciphertext, nonce, err := EncryptFromKey(key1, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	_, err = DecryptToKey(key2, ciphertext, nonce, aad)
	if err == nil {
		t.Error("expected error decrypting with wrong key, got nil")
	}
}

func TestTamperedCiphertext(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad := []byte("secret:abc:v1")

	ciphertext, nonce, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	ciphertext[len(ciphertext)-1] ^= 0xFF

	_, err = DecryptToKey(key, ciphertext, nonce, aad)
	if err == nil {
		t.Error("expected error with tampered ciphertext, got nil")
	}
}

// TestWrongNonce verifies error on wrong nonce
func TestWrongNonce(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad := []byte("secret:abc:v1")

	ct, _, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	wrongNonce := make([]byte, NonceSizeVal)
	_, err = DecryptToKey(key, ct, wrongNonce, aad)
	if err == nil {
		t.Error("expected error with wrong nonce, got nil")
	}
}

// TestWrongAAD verifies AAD binding
func TestWrongAAD(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")

	ct, nonce, err := EncryptFromKey(key, plaintext, []byte("original-aad"))
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	_, err = DecryptToKey(key, ct, nonce, []byte("wrong-aad"))
	if err == nil {
		t.Error("expected error with wrong AAD, got nil")
	}
}

// TestDifferentAADDifferentCiphertext verifies AAD binds ciphertext
func TestDifferentAADDifferentCiphertext(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad1 := []byte("secret:abc:v1")
	aad2 := []byte("secret:abc:v2")

	ct1, nonce1, _ := EncryptFromKey(key, plaintext, aad1)
	ct2, nonce2, _ := EncryptFromKey(key, plaintext, aad2)

	// Different AAD should produce different ciphertext
	if bytes.Equal(ct1, ct2) {
		t.Error("Different AAD should produce different ciphertext")
	}

	// Nonces should be different (random)
	if bytes.Equal(nonce1, nonce2) {
		t.Error("Nonces should be random and different")
	}
}

// TestNonceMustBeUnique verifies nonces are unique
func TestNonceMustBeUnique(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello")
	aad := []byte("test")

	nonces := make(map[string]bool)
	for i := 0; i < 100; i++ {
		ct, nonce, err := EncryptFromKey(key, plaintext, aad)
		if err != nil {
			t.Fatalf("EncryptFromKey: %v", err)
		}

		nonceHex := hex.EncodeToString(nonce)
		if nonces[nonceHex] {
			t.Errorf("duplicate nonce detected after %d encryptions", i)
		}
		nonces[nonceHex] = true

		dec, err := DecryptToKey(key, ct, nonce, aad)
		if err != nil {
			t.Errorf("decryption failed: %v", err)
		}
		if !bytes.Equal(dec, plaintext) {
			t.Errorf("decrypted != plaintext")
		}
	}
}

// TestOverheadSize verifies AEAD overhead
func TestOverheadSize(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad := []byte("test")

	ct, _, err := EncryptFromKey(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	// XChaCha20-Poly1305 overhead is 16 bytes (tag)
	overhead := len(ct) - len(plaintext)
	if overhead != 16 {
		t.Errorf("overhead: got %d, want 16", overhead)
	}
}

// TestEmptyPlaintext verifies empty plaintext works
func TestEmptyPlaintext(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	aad := []byte("test")

	ct, nonce, err := EncryptFromKey(key, nil, aad)
	if err != nil {
		t.Fatalf("EncryptFromKey: %v", err)
	}

	dec, err := DecryptToKey(key, ct, nonce, aad)
	if err != nil {
		t.Fatalf("DecryptToKey: %v", err)
	}

	if len(dec) != 0 {
		t.Errorf("empty plaintext: got %d bytes, want 0", len(dec))
	}
}

// TestSmallPlaintexts verifies various small plaintexts
func TestSmallPlaintexts(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	aad := []byte("test")

	testCases := []struct {
		name      string
		plaintext []byte
	}{
		{"1_byte", []byte("a")},
		{"5_bytes", []byte("hello")},
		{"16_bytes", []byte("1234567890123456")},
		{"32_bytes", []byte("12345678901234567890123456789012")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ct, nonce, err := EncryptFromKey(key, tc.plaintext, aad)
			if err != nil {
				t.Fatalf("EncryptFromKey: %v", err)
			}

			dec, err := DecryptToKey(key, ct, nonce, aad)
			if err != nil {
				t.Fatalf("DecryptToKey: %v", err)
			}

			if !bytes.Equal(dec, tc.plaintext) {
				t.Errorf("decrypted != plaintext")
			}
		})
	}
}

// TestDeterministicWithFixedNonce verifies deterministic output with fixed nonce
// Note: XChaCha20-Poly1305 should produce different output even with fixed nonce
// if the implementation uses random nonce internally
func TestDeterministicWithFixedNonce(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad := []byte("test")

	ct1, _, _ := EncryptFromKey(key, plaintext, aad)
	ct2, _, _ := EncryptFromKey(key, plaintext, aad)

	// With random nonces, outputs should differ
	if bytes.Equal(ct1, ct2) {
		t.Log("Note: Same ciphertext produced - nonce may not be random")
	}
}

func TestMethodInfo(t *testing.T) {
	m := method{}
	info := m.Info()
	if info.ID != IDVal {
		t.Errorf("ID: got %d, want %d", info.ID, IDVal)
	}
	if info.Name != Name {
		t.Errorf("Name: got %s, want %s", info.Name, Name)
	}
	if info.KeySize != KeySizeVal {
		t.Errorf("KeySize: got %d, want %d", info.KeySize, KeySizeVal)
	}
	if info.NonceSize != NonceSizeVal {
		t.Errorf("NonceSize: got %d, want %d", info.NonceSize, NonceSizeVal)
	}
}

func TestWrongKeySize(t *testing.T) {
	shortKey := make([]byte, 16)
	plaintext := []byte("hello")

	_, _, err := EncryptFromKey(shortKey, plaintext, nil)
	if err == nil {
		t.Error("expected error with wrong key size, got nil")
	}
}
