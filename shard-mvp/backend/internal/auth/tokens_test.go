package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestTokenManagerNewValidatesSigningKey(t *testing.T) {
	_, err := NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, []byte("short-key"))
	if err == nil {
		t.Fatal("NewTokenManager() accepted a signing key shorter than 32 bytes")
	}
}

func TestTokenManagerNewValidatesIssuer(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	_, err := NewTokenManager("", 15*time.Minute, 7*24*time.Hour, key)
	if err == nil {
		t.Fatal("NewTokenManager() accepted empty issuer")
	}
}

func TestTokenManagerIssueAndValidateAccessToken(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	mgr, err := NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, key)
	if err != nil {
		t.Fatalf("NewTokenManager() error = %v", err)
	}

	token, expiresAt, err := mgr.IssueAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}
	if token == "" {
		t.Fatal("IssueAccessToken() returned empty token")
	}
	if time.Until(expiresAt) <= 0 {
		t.Fatal("IssueAccessToken() returned expired token")
	}

	claims, err := mgr.ValidateAccessToken(token)
	if err != nil {
		t.Fatalf("ValidateAccessToken() error = %v", err)
	}
	if claims.Subject != "user-123" {
		t.Fatalf("claims.Subject = %q, want %q", claims.Subject, "user-123")
	}
	if claims.Email != "user@example.com" {
		t.Fatalf("claims.Email = %q, want %q", claims.Email, "user@example.com")
	}
}

func TestTokenManagerValidateRejectsWrongSigningKey(t *testing.T) {
	good, _ := NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x21}, 32))
	bad, _ := NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x22}, 32))

	token, _, err := good.IssueAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	_, err = bad.ValidateAccessToken(token)
	if err == nil {
		t.Fatal("ValidateAccessToken() error = nil with wrong signing key")
	}
}

func TestTokenManagerValidateRejectsWrongIssuer(t *testing.T) {
	mgrA, _ := NewTokenManager("issuer-a", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x31}, 32))
	mgrB, _ := NewTokenManager("issuer-b", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x31}, 32))

	token, _, err := mgrA.IssueAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	_, err = mgrB.ValidateAccessToken(token)
	if err == nil {
		t.Fatal("ValidateAccessToken() error = nil with wrong issuer")
	}
}

func TestTokenManagerValidateRejectsEmptyToken(t *testing.T) {
	mgr, _ := NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x41}, 32))
	_, err := mgr.ValidateAccessToken("")
	if err == nil {
		t.Fatal("ValidateAccessToken() error = nil for empty token")
	}
}

func TestTokenManagerValidateRejectsMalformedToken(t *testing.T) {
	mgr, _ := NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x41}, 32))
	_, err := mgr.ValidateAccessToken("not-a-jwt")
	if err == nil {
		t.Fatal("ValidateAccessToken() error = nil for malformed token")
	}
}

func TestTokenManagerValidateAccessTokenCapsExpiryTo24Hours(t *testing.T) {
	mgr, _ := NewTokenManager("shard-test", 48*time.Hour, 7*24*time.Hour, bytes.Repeat([]byte{0x51}, 32))
	_, expiresAt, err := mgr.IssueAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}
	maxExpiry := time.Now().UTC().Add(24 * time.Hour)
	if expiresAt.After(maxExpiry) {
		t.Fatalf("access token expiry %v exceeds 24h hard cap %v", expiresAt, maxExpiry)
	}
}

func TestTokenManagerRefreshAndServiceTokens(t *testing.T) {
	mgr, _ := NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x31}, 32))

	refresh, refreshHash, familyID, expiresAt, err := mgr.NewRefreshToken()
	if err != nil {
		t.Fatalf("NewRefreshToken() error = %v", err)
	}
	if refresh == "" || familyID == "" {
		t.Fatal("NewRefreshToken() returned empty values")
	}
	if len(refreshHash) != 32 {
		t.Fatalf("len(refreshHash) = %d, want 32", len(refreshHash))
	}
	if time.Until(expiresAt) <= 0 {
		t.Fatal("NewRefreshToken() returned expired token")
	}

	rotated, rotatedHash, rotatedExpiry, err := mgr.RotateRefreshToken(familyID)
	if err != nil {
		t.Fatalf("RotateRefreshToken() error = %v", err)
	}
	if rotated == refresh {
		t.Fatal("RotateRefreshToken() reused prior token")
	}
	if bytes.Equal(refreshHash, rotatedHash) {
		t.Fatal("RotateRefreshToken() reused prior token hash")
	}
	if len(rotatedHash) != 32 {
		t.Fatalf("len(rotatedHash) = %d, want 32", len(rotatedHash))
	}
	if time.Until(rotatedExpiry) <= 0 {
		t.Fatal("RotateRefreshToken() returned expired token")
	}

	serviceToken, serviceHash, prefix, err := NewServiceToken()
	if err != nil {
		t.Fatalf("NewServiceToken() error = %v", err)
	}
	if !strings.HasPrefix(serviceToken, ServiceTokenPrefix) {
		t.Fatalf("service token prefix = %q, want %s", serviceToken, ServiceTokenPrefix)
	}
	if len(serviceHash) != 32 {
		t.Fatalf("len(serviceHash) = %d, want 32", len(serviceHash))
	}
	if len(prefix) > 18 {
		t.Fatalf("len(prefix) = %d, want <= 18", len(prefix))
	}
	if !bytes.Equal(HashOpaqueToken(serviceToken), serviceHash) {
		t.Fatal("HashOpaqueToken() did not match service token hash")
	}
}

func TestParseServiceToken(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantOK  bool
		wantLen int
	}{
		{name: "valid token", token: "shd_st_abc123def456hijk", wantOK: true, wantLen: 18},
		{name: "too short", token: "shd_st_short", wantOK: false},
		{name: "wrong prefix", token: "wrong_prefix_token", wantOK: false},
		{name: "empty", token: "", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prefix, hash, ok := ParseServiceToken(tt.token)
			if ok != tt.wantOK {
				t.Fatalf("ParseServiceToken() ok = %v, want %v", ok, tt.wantOK)
			}
			if tt.wantOK && len(prefix) != tt.wantLen {
				t.Fatalf("ParseServiceToken() prefix len = %d, want %d", len(prefix), tt.wantLen)
			}
			if tt.wantOK && len(hash) != 32 {
				t.Fatalf("ParseServiceToken() hash len = %d, want 32", len(hash))
			}
		})
	}
}

func TestValidateRefreshTokenExpiry(t *testing.T) {
	mgr, _ := NewTokenManager("shard", 15*time.Minute, 7*24*time.Hour, bytes.Repeat([]byte{0x61}, 32))

	future := time.Now().UTC().Add(1 * time.Hour)
	if !mgr.ValidateRefreshTokenExpiry(future) {
		t.Fatal("ValidateRefreshTokenExpiry() = false for future expiry")
	}

	past := time.Now().UTC().Add(-1 * time.Hour)
	if mgr.ValidateRefreshTokenExpiry(past) {
		t.Fatal("ValidateRefreshTokenExpiry() = true for past expiry")
	}
}
