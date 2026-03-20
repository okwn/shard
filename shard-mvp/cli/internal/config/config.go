package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mitchellh/go-homedir"
	"github.com/spf13/viper"
)

const appName = "shard"

type Config struct {
	APIURL    string
	Format    string
	Color     string
	ActiveOrg string
}

type Credentials struct {
	Email        string
	RefreshToken string
	AccessToken  string
	OrgID        string
	OrgName      string
	OrgRole      string
}

func DefaultConfigDir() (string, error) {
	home, err := homedir.Dir()
	if err != nil {
		return "", fmt.Errorf("get home directory: %w", err)
	}
	return filepath.Join(home, ".config", appName), nil
}

func DefaultConfigPath() string {
	cfgDir, _ := DefaultConfigDir()
	return filepath.Join(cfgDir, "config.yaml")
}

func DefaultCredentialsPath() string {
	cfgDir, _ := DefaultConfigDir()
	return filepath.Join(cfgDir, "credentials.json")
}

func LoadConfig(v *viper.Viper) (*Config, error) {
	cfgDir, err := DefaultConfigDir()
	if err != nil {
		return nil, err
	}

	v.AddConfigPath(cfgDir)
	v.SetConfigName("config")
	v.SetConfigType("yaml")

	// Defaults
	v.SetDefault("api_url", "http://localhost:8080")
	v.SetDefault("format", "table")
	v.SetDefault("color", "auto")

	// Environment variables
	v.SetEnvPrefix("SHARD")
	v.SetEnvKeyReplacer(strings.NewReplacer("_", " "))

	// Flags override env vars, env vars override config file
	if err := v.ReadInConfig(); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	return &Config{
		APIURL:    v.GetString("api_url"),
		Format:    v.GetString("format"),
		Color:     v.GetString("color"),
		ActiveOrg: v.GetString("active_org"),
	}, nil
}

func LoadCredentials(path string) (*Credentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read credentials file: %w", err)
	}

	// In a real implementation, this would be encrypted
	var creds Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("decode credentials: %w", err)
	}

	return &creds, nil
}

func StoreCredentials(path string, creds *Credentials) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	data, err := json.Marshal(creds)
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}

	// In a real implementation, encrypt with OS keychain
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}

	return nil
}
