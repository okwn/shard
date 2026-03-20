package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Env                 string
	HTTPAddr            string
	FrontendOrigin      string
	DatabaseURL         string
	RedisAddr           string
	RedisPassword       string
	RedisDB             int
	JWTIssuer           string
	AccessTokenTTL      time.Duration
	RefreshTokenTTL     time.Duration
	PasswordPepper      string
	EncryptionKey       []byte
	JWTSigningKey       []byte
	RefreshCookieName   string
	CookieSecure        bool
	AutoMigrate         bool
	LogLevel            string
	LoginRateLimit      int64
	SensitiveRateLimit  int64
	RequestTimeout      time.Duration
}

func Load() (Config, error) {
	encryptionKey, err := loadBase64Key("SHARD_ENCRYPTION_KEY_B64", 32)
	if err != nil {
		return Config{}, err
	}

	jwtKey, err := loadBase64Key("SHARD_JWT_SIGNING_KEY_B64", 32)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Env:                getenv("SHARD_ENV", "development"),
		HTTPAddr:           getenv("SHARD_HTTP_ADDR", ":8080"),
		FrontendOrigin:     getenv("SHARD_FRONTEND_ORIGIN", "http://localhost:5173"),
		DatabaseURL:        os.Getenv("SHARD_DATABASE_URL"),
		RedisAddr:          getenv("SHARD_REDIS_ADDR", "localhost:6379"),
		RedisPassword:      os.Getenv("SHARD_REDIS_PASSWORD"),
		RedisDB:            getenvInt("SHARD_REDIS_DB", 0),
		JWTIssuer:          getenv("SHARD_JWT_ISSUER", "shard-mvp"),
		AccessTokenTTL:     getenvDuration("SHARD_ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL:    getenvDuration("SHARD_REFRESH_TOKEN_TTL", 7*24*time.Hour),
		PasswordPepper:     os.Getenv("SHARD_PASSWORD_PEPPER"),
		EncryptionKey:       encryptionKey,
		JWTSigningKey:     jwtKey,
		RefreshCookieName: getenv("SHARD_REFRESH_COOKIE_NAME", "shard_refresh_token"),
		CookieSecure:      getenvBool("SHARD_COOKIE_SECURE", false),
		AutoMigrate:       getenvBool("SHARD_AUTO_MIGRATE", true),
		LogLevel:          strings.ToUpper(getenv("SHARD_LOG_LEVEL", "INFO")),
		LoginRateLimit:    getenvInt64("SHARD_LOGIN_RATE_LIMIT", 10),
		SensitiveRateLimit: getenvInt64("SHARD_SENSITIVE_RATE_LIMIT", 30),
		RequestTimeout:    getenvDuration("SHARD_REQUEST_TIMEOUT", 15*time.Second),
	}

	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("SHARD_DATABASE_URL is required")
	}

	if cfg.Env != "development" && os.Getenv("SHARD_COOKIE_SECURE") == "" {
		cfg.CookieSecure = true
	}

	return cfg, nil
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func getenvBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getenvInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getenvInt64(key string, fallback int64) int64 {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func getenvDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func loadBase64Key(key string, minBytes int) ([]byte, error) {
	value := os.Getenv(key)
	if value == "" {
		return nil, fmt.Errorf("%s is required", key)
	}

	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s must be valid base64: %w", key, err)
	}
	if len(decoded) < minBytes {
		return nil, fmt.Errorf("%s must decode to at least %d bytes", key, minBytes)
	}
	return decoded, nil
}
