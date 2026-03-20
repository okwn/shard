package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
)

const (
	ServiceTokenPrefix = "shd_st_"
	RefreshTokenBytes  = 48
	ServiceTokenBytes  = 40
)

var (
	ErrInvalidToken       = errors.New("invalid token")
	ErrExpiredToken       = errors.New("token has expired")
	ErrInvalidIssuer      = errors.New("token issuer mismatch")
	ErrInvalidSigningKey  = errors.New("token signed with wrong key")
	ErrServiceTokenRevoked = errors.New("service token has been revoked")
	ErrServiceTokenExpired = errors.New("service token has expired")
)

type ServiceClaims struct {
	TokenID         string
	OrganizationID  string
	Role            string
	Hash            []byte
}

type AccessClaims struct {
	Email string `json:"email"`
	jwt.RegisteredClaims
}

type TokenManager struct {
	issuer     string
	accessTTL  time.Duration
	refreshTTL time.Duration
	signingKey []byte
}

func NewTokenManager(issuer string, accessTTL, refreshTTL time.Duration, signingKey []byte) (*TokenManager, error) {
	if len(signingKey) < 32 {
		return nil, fmt.Errorf("signing key must be at least 32 bytes, got %d", len(signingKey))
	}
	if issuer == "" {
		return nil, fmt.Errorf("issuer cannot be empty")
	}
	return &TokenManager{
		issuer:     issuer,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		signingKey: signingKey,
	}, nil
}

func (m *TokenManager) IssueAccessToken(userID, email string) (string, time.Time, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(m.accessTTL)

	if expiresAt.Sub(now) > 24*time.Hour {
		expiresAt = now.Add(24 * time.Hour)
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, AccessClaims{
		Email: email,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    m.issuer,
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	})

	signed, err := token.SignedString(m.signingKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access token: %w", err)
	}
	return signed, expiresAt, nil
}

func (m *TokenManager) ValidateAccessToken(raw string) (*AccessClaims, error) {
	if raw == "" {
		return nil, ErrInvalidToken
	}

	token, err := jwt.ParseWithClaims(raw, &AccessClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return m.signingKey, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Name}))

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrExpiredToken
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	claims, ok := token.Claims.(*AccessClaims)
	if !ok || !token.Valid {
		return nil, ErrInvalidToken
	}

	if claims.Issuer != m.issuer {
		return nil, ErrInvalidIssuer
	}

	return claims, nil
}

func (m *TokenManager) ParseAccessToken(raw string) (*AccessClaims, error) {
	return m.ValidateAccessToken(raw)
}

func (m *TokenManager) ValidateServiceToken(ctx context.Context, raw string, queries *sqlc.Queries) (*ServiceClaims, error) {
	prefix, hash, ok := ParseServiceToken(raw)
	if !ok {
		return nil, ErrInvalidToken
	}

	tokens, err := queries.GetAPITokensByPrefix(ctx, prefix)
	if err != nil {
		return nil, fmt.Errorf("token lookup: %w", err)
	}

	for _, token := range tokens {
		tokenHash, err := decodeHex(token.TokenHashHex)
		if err != nil {
			continue
		}
		if subtleConstantTimeCompare(hash, tokenHash) != 1 {
			continue
		}

		if token.ExpiresAt != nil {
			expiresAt, err := time.Parse(time.RFC3339, *token.ExpiresAt)
			if err != nil {
				continue
			}
			if time.Now().UTC().After(expiresAt) {
				return nil, ErrServiceTokenExpired
			}
		}

		return &ServiceClaims{
			TokenID:        token.ID,
			OrganizationID: token.OrganizationID,
			Role:           token.Role,
			Hash:           hash,
		}, nil
	}

	return nil, ErrInvalidToken
}

func decodeHex(s string) ([]byte, error) {
	return hex.DecodeString(s)
}

func subtleConstantTimeCompare(a, b []byte) int {
	return subtle.ConstantTimeCompare(a, b)
}

func (m *TokenManager) NewRefreshToken() (raw string, hash []byte, familyID string, expiresAt time.Time, err error) {
	raw, err = randomToken(RefreshTokenBytes)
	if err != nil {
		return "", nil, "", time.Time{}, err
	}
	familyID, err = randomUUID()
	if err != nil {
		return "", nil, "", time.Time{}, err
	}
	return raw, hashToken(raw), familyID, time.Now().UTC().Add(m.refreshTTL), nil
}

func (m *TokenManager) RotateRefreshToken(familyID string) (raw string, hash []byte, expiresAt time.Time, err error) {
	raw, err = randomToken(RefreshTokenBytes)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	return raw, hashToken(raw), time.Now().UTC().Add(m.refreshTTL), nil
}

func (m *TokenManager) ValidateRefreshTokenExpiry(expiresAt time.Time) bool {
	return time.Now().UTC().Before(expiresAt)
}

func NewServiceToken() (raw string, hash []byte, prefix string, err error) {
	rawBytes := make([]byte, ServiceTokenBytes)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", nil, "", fmt.Errorf("read random bytes: %w", err)
	}

	encoded := base64.RawURLEncoding.EncodeToString(rawBytes)
	raw = ServiceTokenPrefix + encoded
	prefix = raw
	if len(prefix) > 18 {
		prefix = prefix[:18]
	}
	return raw, hashToken(raw), prefix, nil
}

func ParseServiceToken(raw string) (prefix string, hash []byte, ok bool) {
	if !strings.HasPrefix(raw, ServiceTokenPrefix) {
		return "", nil, false
	}
	return raw[:min(len(raw), 18)], hashToken(raw), true
}

func HashOpaqueToken(token string) []byte {
	return hashToken(token)
}

func randomToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func randomUUID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		buf[0:4],
		buf[4:6],
		buf[6:8],
		buf[8:10],
		buf[10:16],
	), nil
}
