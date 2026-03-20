package auth

import (
	"strings"
	"testing"
)

func TestPasswordManagerHashAndVerify(t *testing.T) {
	mgr := NewPasswordManager("pepper")
	password := "correct horse battery staple"

	hash, err := mgr.Hash(password)
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	if hash == password {
		t.Fatal("Hash() returned plaintext password")
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("Hash() = %q, want argon2id prefix", hash)
	}

	ok, err := mgr.Verify(hash, password)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !ok {
		t.Fatal("Verify() = false, want true")
	}
}

func TestPasswordManagerVerifyRejectsWrongPassword(t *testing.T) {
	mgr := NewPasswordManager("pepper")
	hash, err := mgr.Hash("correct-password")
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	ok, err := mgr.Verify(hash, "wrong-password")
	if err != nil {
		t.Fatalf("Verify() wrong password error = %v", err)
	}
	if ok {
		t.Fatal("Verify() = true for wrong password")
	}
}

func TestPasswordManagerVerifyRejectsWrongPepper(t *testing.T) {
	hash, err := NewPasswordManager("pepper-a").Hash("correct-password")
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	ok, err := NewPasswordManager("pepper-b").Verify(hash, "correct-password")
	if err != nil {
		t.Fatalf("Verify() wrong pepper error = %v", err)
	}
	if ok {
		t.Fatal("Verify() = true for wrong pepper")
	}
}

func TestPasswordManagerVerifyRejectsMalformedHash(t *testing.T) {
	mgr := NewPasswordManager("pepper")
	ok, err := mgr.Verify("not-a-valid-hash", "password")
	if err == nil {
		t.Fatal("Verify() error = nil for malformed hash")
	}
	if ok {
		t.Fatal("Verify() = true for malformed hash")
	}
}

func TestPasswordManagerVerifyRejectsEmptyHash(t *testing.T) {
	mgr := NewPasswordManager("pepper")
	ok, err := mgr.Verify("", "password")
	if err == nil {
		t.Fatal("Verify() error = nil for empty hash")
	}
	if ok {
		t.Fatal("Verify() = true for empty hash")
	}
}

func TestPasswordManagerHashProducesUniqueSalsaForSamePassword(t *testing.T) {
	mgr := NewPasswordManager("pepper")
	password := "same-password"

	hash1, _ := mgr.Hash(password)
	hash2, _ := mgr.Hash(password)

	if hash1 == hash2 {
		t.Fatal("Two hashes of the same password are identical (no salt)")
	}

	ok1, _ := mgr.Verify(hash1, password)
	ok2, _ := mgr.Verify(hash2, password)
	if !ok1 || !ok2 {
		t.Fatal("Both hashes failed to verify the same password")
	}
}

func TestPasswordManagerHashParams(t *testing.T) {
	mgr := NewPasswordManager("pepper")
	hash, err := mgr.Hash("test-password")
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	parts := strings.Split(hash, "$")
	if len(parts) != 6 {
		t.Fatalf("hash has %d parts, want 6", len(parts))
	}
	if parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		t.Fatalf("hash header = %q, want proper argon2id header", strings.Join(parts[:3], "$"))
	}
}
