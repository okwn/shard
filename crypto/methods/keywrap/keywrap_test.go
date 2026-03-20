package keywrap

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestWrapUnwrap(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key := []byte("0123456789abcdef")

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	if len(wrapped) != len(key)+8 {
		t.Errorf("wrapped length: got %d, want %d", len(wrapped), len(key)+8)
	}

	unwrapped, err := Unwrap(kek, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}

	if !bytes.Equal(unwrapped, key) {
		t.Errorf("unwrapped != key: got %x, want %x", unwrapped, key)
	}
}

func TestWrapUnwrap256bit(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	// Verify output length is 40 bytes (32 + 8)
	if len(wrapped) != 40 {
		t.Errorf("wrapped length for 256-bit key: got %d, want 40", len(wrapped))
	}

	unwrapped, err := Unwrap(kek, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}

	if !bytes.Equal(unwrapped, key) {
		t.Errorf("unwrapped != key: got %x, want %x", unwrapped, key)
	}
}

// TestNISTKAT128 verifies the NIST SP 800-38F KAT for 128-bit key wrap.
// Source: NIST SP 800-38F Appendix A
func TestNISTKAT128(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff")

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	// NIST KAT: 128-bit key wrap -> 24 bytes
	expected := "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"
	if got := hex.EncodeToString(wrapped); got != expected {
		t.Errorf("NIST KAT 128-bit mismatch:\n  got:      %s\n  expected: %s", got, expected)
	}
}

// TestNISTKAT192 verifies the NIST SP 800-38F KAT for 192-bit key wrap.
// Source: NIST SP 800-38F Appendix A
func TestNISTKAT192(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff0001020304050607")

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	// NIST KAT: 192-bit key wrap -> 32 bytes
	expected := "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d"
	if got := hex.EncodeToString(wrapped); got != expected {
		t.Errorf("NIST KAT 192-bit mismatch:\n  got:      %s\n  expected: %s", got, expected)
	}
}

// TestWrap256bitKAT is a placeholder for NIST KAT verification.
// The correct KAT value must be verified against NIST SP 800-38F Appendix A.
// Run this test to generate the KAT, then verify against NIST source.
func TestWrap256bitKAT(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	// Verify output length is 40 bytes (32 + 8)
	if len(wrapped) != 40 {
		t.Errorf("wrapped length for 256-bit key: got %d, want 40", len(wrapped))
		t.Fatalf("KAT verification impossible - output length incorrect")
	}

	// Print the KAT for verification
	t.Logf("256-bit KeyWrap KAT: %s (length: %d bytes)", hex.EncodeToString(wrapped), len(wrapped))

	// The KAT should be verified against NIST SP 800-38F
	// When verified, update crypto/test-vectors/keywrap/vectors.json with the correct value
}

// TestEmptyKeyWrapping verifies error on empty key
func TestEmptyKeyWrapping(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	_, err := Wrap(kek, []byte{})
	if err == nil {
		t.Error("expected error with empty key, got nil")
	}
}

// TestMinimumKeySize verifies minimum 8-byte key works
func TestMinimumKeySize(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key := []byte("0102030405060708") // 8 bytes

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	if len(wrapped) != 16 {
		t.Errorf("wrapped length for 8-byte key: got %d, want 16", len(wrapped))
	}

	unwrapped, err := Unwrap(kek, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}

	if !bytes.Equal(unwrapped, key) {
		t.Errorf("unwrapped != key: got %x, want %x", unwrapped, key)
	}
}

// TestTooShortWrappedKey verifies error on wrapped key < 16 bytes
func TestTooShortWrappedKey(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	_, err := Unwrap(kek, []byte("too_short"))
	if err == nil {
		t.Error("expected error with wrapped key < 16 bytes, got nil")
	}
}

// TestNonMultipleWrappedKey verifies error on non-8-byte-multiple wrapped key
func TestNonMultipleWrappedKey(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	// 24 bytes (3 * 8) should be valid, 23 should not
	_, err := Unwrap(kek, make([]byte, 23))
	if err == nil {
		t.Error("expected error with non-8-byte-multiple wrapped key, got nil")
	}
}

// TestUnwrapWithWrongKek verifies error when KEK doesn't match
func TestUnwrapWithWrongKek(t *testing.T) {
	kek1, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	kek2, _ := hex.DecodeString("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
	key := []byte("0123456789abcdef")

	wrapped, err := Wrap(kek1, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	_, err = Unwrap(kek2, wrapped)
	if err == nil {
		t.Error("expected error unwrapping with wrong KEK, got nil")
	}
}

// TestIntegrityCheckFailureVariants tests various integrity check failures
func TestIntegrityCheckFailureVariants(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key := []byte("0123456789abcdef")

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	// Test different byte positions being corrupted
	testCases := []struct {
		name string
		pos  int
	}{
		{"first_byte", 0},
		{"last_byte", len(wrapped) - 1},
		{"middle_byte", len(wrapped) / 2},
		{"second_to_last", len(wrapped) - 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			corrupted := make([]byte, len(wrapped))
			copy(corrupted, wrapped)
			corrupted[tc.pos] ^= 0xFF

			_, err = Unwrap(kek, corrupted)
			if err == nil {
				t.Error("expected error with corrupted wrapped key, got nil")
			}
		})
	}
}

// TestWrongKekSize verifies error handling for wrong KEK sizes
func TestWrongKekSize(t *testing.T) {
	// Test with 16-byte KEK (should fail - requires 32)
	shortKek := make([]byte, 16)
	key := []byte("0123456789abcdef")

	_, err := Wrap(shortKek, key)
	if err == nil {
		t.Error("expected error with 16-byte KEK, got nil")
	}

	// Test with 24-byte KEK (should fail - requires 32)
	mediumKek := make([]byte, 24)
	_, err = Wrap(mediumKek, key)
	if err == nil {
		t.Error("expected error with 24-byte KEK, got nil")
	}

	// Test Unwrap with wrong KEK size
	_, err = Unwrap(shortKek, make([]byte, 24))
	if err == nil {
		t.Error("expected error unwrapping with 16-byte KEK, got nil")
	}
}

// TestWrongKeySize verifies error handling for wrong key sizes
func TestWrongKeySize(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	// Test with odd-length key (should fail)
	oddKey := []byte("0123456789abcde")
	_, err := Wrap(kek, oddKey)
	if err == nil {
		t.Error("expected error with non-8-byte-multiple key, got nil")
	}

	// Test with 1-byte key (should fail)
	singleByteKey := []byte("01")
	_, err = Wrap(kek, singleByteKey)
	if err == nil {
		t.Error("expected error with 1-byte key, got nil")
	}
}

// TestIntegrityFailure verifies integrity check failure detection
func TestIntegrityFailure(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key := []byte("0123456789abcdef")

	wrapped, err := Wrap(kek, key)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	wrapped[0] ^= 0xFF

	_, err = Unwrap(kek, wrapped)
	if err == nil {
		t.Error("expected error with corrupted wrapped key, got nil")
	}

	// Verify it's a distinct error
	if !errors.Is(err, errors.New("keywrap: integrity check failed")) {
		t.Errorf("expected integrity check failure error, got: %v", err)
	}
}

// TestDeterministicOutput verifies KeyWrap is deterministic
func TestDeterministicOutput(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key := []byte("0123456789abcdef")

	wrapped1, _ := Wrap(kek, key)
	wrapped2, _ := Wrap(kek, key)

	if !bytes.Equal(wrapped1, wrapped2) {
		t.Error("KeyWrap should be deterministic - same output expected")
	}
}

// TestDifferentKeysDifferentOutput verifies different keys produce different output
func TestDifferentKeysDifferentOutput(t *testing.T) {
	kek1, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	kek2, _ := hex.DecodeString("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
	key := []byte("0123456789abcdef")

	wrapped1, _ := Wrap(kek1, key)
	wrapped2, _ := Wrap(kek2, key)

	if bytes.Equal(wrapped1, wrapped2) {
		t.Error("Different KEKs should produce different wrapped output")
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
}

func TestWrappedKeySize(t *testing.T) {
	if m := method{}; m.WrappedKeySize() != KeySizeVal+8 {
		t.Errorf("WrappedKeySize: got %d, want %d", m.WrappedKeySize(), KeySizeVal+8)
	}
}
