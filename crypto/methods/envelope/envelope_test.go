package envelope

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestRoundtrip(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad := []byte("secret:abc:v1")

	ciphertext, err := Encrypt(key, 1, 0x0001, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if len(ciphertext) < HeaderPrefixSize+MinNonceLen+16 {
		t.Errorf("ciphertext too short: %d bytes", len(ciphertext))
	}

	h, err := ParseHeader(ciphertext)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}

	if h.Version != 1 {
		t.Errorf("version: got %d, want 1", h.Version)
	}
	if h.AlgorithmID != 0x0001 {
		t.Errorf("algorithmID: got 0x%04X, want 0x0001", h.AlgorithmID)
	}
	if h.KeyVersion != 1 {
		t.Errorf("keyVersion: got %d, want 1", h.KeyVersion)
	}
	if h.NonceLen != 12 {
		t.Errorf("nonceLen: got %d, want 12", h.NonceLen)
	}

	decrypted, keyVersion, err := Decrypt(key, ciphertext, aad)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if keyVersion != 1 {
		t.Errorf("keyVersion: got %d, want 1", keyVersion)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted != plaintext: got %x, want %x", decrypted, plaintext)
	}
}

func TestWrongKey(t *testing.T) {
	key1, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key2, _ := hex.DecodeString("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
	plaintext := []byte("hello")
	aad := []byte("secret:abc:v1")

	ciphertext, err := Encrypt(key1, 1, 0x0001, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	_, _, err = Decrypt(key2, ciphertext, aad)
	if err == nil {
		t.Error("expected error with wrong key, got nil")
	}
}

func TestTamperedEnvelope(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello")
	aad := []byte("secret:abc:v1")

	ciphertext, err := Encrypt(key, 1, 0x0001, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	ciphertext[len(ciphertext)-1] ^= 0xFF

	_, _, err = Decrypt(key, ciphertext, aad)
	if err == nil {
		t.Error("expected error with tampered ciphertext, got nil")
	}
}

func TestWrongMagic(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	ciphertext := make([]byte, HeaderPrefixSize+MinNonceLen+16)
	ciphertext[0] = 0x00

	_, _, err := Decrypt(key, ciphertext, nil)
	if err == nil {
		t.Error("expected error with wrong magic, got nil")
	}
}

func TestTruncatedEnvelope(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	ciphertext := make([]byte, 10)

	_, _, err := Decrypt(key, ciphertext, nil)
	if err == nil {
		t.Error("expected error with truncated envelope, got nil")
	}
}

func TestParseHeader(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	ciphertext, err := Encrypt(key, 42, 0x0001, []byte("test"), nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	h, err := ParseHeader(ciphertext)
	if err != nil {
		t.Fatalf("ParseHeader: err")
	}

	if h.KeyVersion != 42 {
		t.Errorf("keyVersion: got %d, want 42", h.KeyVersion)
	}
}

func TestHeaderBytes(t *testing.T) {
	h := Header{
		Version:     1,
		AlgorithmID: 0x0001,
		KeyVersion:  5,
		NonceLen:    12,
	}
	buf := h.Bytes()
	if len(buf) != HeaderPrefixSize {
		t.Errorf("header size: got %d, want %d", len(buf), HeaderPrefixSize)
	}

	parsed, err := ParseHeader(buf)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}

	if parsed.Version != h.Version {
		t.Errorf("version: got %d, want %d", parsed.Version, h.Version)
	}
	if parsed.AlgorithmID != h.AlgorithmID {
		t.Errorf("algorithmID: got 0x%04X, want 0x%04X", parsed.AlgorithmID, h.AlgorithmID)
	}
	if parsed.KeyVersion != h.KeyVersion {
		t.Errorf("keyVersion: got %d, want %d", parsed.KeyVersion, h.KeyVersion)
	}
	if parsed.NonceLen != h.NonceLen {
		t.Errorf("nonceLen: got %d, want %d", parsed.NonceLen, h.NonceLen)
	}
}

func TestEnvelopeBytesRoundtrip(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plaintext := []byte("hello world")
	aad := []byte("secret:abc:v1")

	ciphertext, err := Encrypt(key, 1, 0x0001, plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	parsed, err := Parse(ciphertext)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if parsed.KeyVersion != 1 {
		t.Errorf("KeyVersion: got %d, want 1", parsed.KeyVersion)
	}
	if parsed.AlgorithmID != 0x0001 {
		t.Errorf("AlgorithmID: got 0x%04X, want 0x0001", parsed.AlgorithmID)
	}
	if len(parsed.Nonce) != 12 {
		t.Errorf("Nonce length: got %d, want 12", len(parsed.Nonce))
	}

	rebuilt := parsed.Bytes()
	if !bytes.Equal(rebuilt, ciphertext) {
		t.Errorf("rebuilt != ciphertext: got %x, want %x", rebuilt, ciphertext)
	}

	decrypted, kv, err := Decrypt(key, rebuilt, aad)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if kv != 1 {
		t.Errorf("keyVersion: got %d, want 1", kv)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted != plaintext: got %x, want %x", decrypted, plaintext)
	}
}

func TestEnvelopeBytesCorrectMagic(t *testing.T) {
	h := Header{
		Version:     CurrentVersion,
		AlgorithmID: 0x0001,
		KeyVersion:  1,
		NonceLen:    12,
	}
	nonce := make([]byte, 12)
	e := Envelope{
		Header:     h,
		Nonce:      nonce,
		Ciphertext: make([]byte, 16),
	}

	buf := e.Bytes()
	if len(buf) != HeaderPrefixSize+12+16 {
		t.Errorf("envelope size: got %d, want %d", len(buf), HeaderPrefixSize+12+16)
	}

	parsed, err := Parse(buf)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if parsed.Version != CurrentVersion {
		t.Errorf("version: got %d, want %d", parsed.Version, CurrentVersion)
	}
	if len(parsed.Nonce) != 12 {
		t.Errorf("nonce len: got %d, want 12", len(parsed.Nonce))
	}
	if len(parsed.Ciphertext) != 16 {
		t.Errorf("ciphertext len: got %d, want 16", len(parsed.Ciphertext))
	}
}

func TestNonceLenValidation(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	h := Header{
		Version:     CurrentVersion,
		AlgorithmID: 0x0001,
		KeyVersion:  1,
		NonceLen:    8,
	}
	nonce := make([]byte, 8)
	e := Envelope{
		Header:     h,
		Nonce:      nonce,
		Ciphertext: make([]byte, 16),
	}

	buf := e.Bytes()
	_, err := Parse(buf)
	if err == nil {
		t.Error("expected error for nonce len < MinNonceLen")
	}

	h.NonceLen = 33
	e.Header = h
	buf = e.Bytes()
	_, err = Parse(buf)
	if err == nil {
		t.Error("expected error for nonce len > MaxNonceLen")
	}
}

// TestMagicBytesVerification verifies the canonical magic bytes are correct.
// Magic is exactly 8 bytes: "SHARDENV" (0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56).
// The version byte (value 1) is at offset 8, NOT part of the magic.
func TestMagicBytesVerification(t *testing.T) {
	// Verify MagicBytes is correct
	wantMagic := [8]byte{0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56}
	if MagicBytes != wantMagic {
		t.Errorf("MagicBytes: got %x, want %x", MagicBytes, wantMagic)
	}

	// Verify Magic int64 value produces correct bytes when written
	buf := make([]byte, 8)
	copy(buf, MagicBytes[:])
	gotMagicStr := string(buf)
	if gotMagicStr != "SHARDENV" {
		t.Errorf("magic string: got %q, want %q", gotMagicStr, "SHARDENV")
	}

	// Verify the magic is exactly 8 bytes (not 9)
	if len(MagicBytes) != 8 {
		t.Errorf("MagicBytes length: got %d, want 8", len(MagicBytes))
	}

	// Verify the version byte is NOT part of the magic by checking Header.Bytes
	h := Header{
		Version:     1,
		AlgorithmID: 0x0001,
		KeyVersion:  1,
		NonceLen:   12,
	}
	headerBytes := h.Bytes()

	// Bytes 0-7 should be magic "SHARDENV"
	if string(headerBytes[0:8]) != "SHARDENV" {
		t.Errorf("header magic: got %q, want %q", string(headerBytes[0:8]), "SHARDENV")
	}

	// Byte 8 should be version 1
	if headerBytes[8] != 1 {
		t.Errorf("header version: got %d, want 1", headerBytes[8])
	}
}

// TestEnvelopeWireFormatVerification verifies the complete wire format structure.
// This test creates an envelope and verifies each field is at the correct offset.
func TestEnvelopeWireFormatVerification(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	plaintext := []byte("test payload")
	envelopeBytes, err := Encrypt(key, 42, 0x0001, plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Verify total envelope structure
	// Offset 0-7: Magic (8 bytes)
	magic := envelopeBytes[0:8]
	if string(magic) != "SHARDENV" {
		t.Errorf("magic at offset 0: got %q, want %q", string(magic), "SHARDENV")
	}

	// Offset 8: Version (1 byte)
	version := envelopeBytes[8]
	if version != 1 {
		t.Errorf("version at offset 8: got %d, want 1", version)
	}

	// Offset 9-10: Algorithm ID (2 bytes, big-endian)
	algoID := uint16(envelopeBytes[9])<<8 | uint16(envelopeBytes[10])
	if algoID != 0x0001 {
		t.Errorf("algorithmID at offset 9-10: got 0x%04X, want 0x0001", algoID)
	}

	// Offset 11-14: Key Version (4 bytes, big-endian)
	keyVersion := uint32(envelopeBytes[11])<<24 | uint32(envelopeBytes[12])<<16 |
		uint32(envelopeBytes[13])<<8 | uint32(envelopeBytes[14])
	if keyVersion != 42 {
		t.Errorf("keyVersion at offset 11-14: got %d, want 42", keyVersion)
	}

	// Offset 15-16: Nonce Length (2 bytes, big-endian)
	nonceLen := uint16(envelopeBytes[15])<<8 | uint16(envelopeBytes[16])
	if nonceLen != 12 {
		t.Errorf("nonceLen at offset 15-16: got %d, want 12", nonceLen)
	}

	// Nonce starts at offset 17
	nonceStart := 17
	nonce := envelopeBytes[nonceStart : nonceStart+int(nonceLen)]
	if len(nonce) != 12 {
		t.Errorf("nonce length: got %d, want 12", len(nonce))
	}

	// Ciphertext starts after nonce
	ciphertextStart := nonceStart + int(nonceLen)
	ciphertext := envelopeBytes[ciphertextStart:]
	if len(ciphertext) < 16 {
		t.Errorf("ciphertext too short: got %d, want at least 16", len(ciphertext))
	}
}
