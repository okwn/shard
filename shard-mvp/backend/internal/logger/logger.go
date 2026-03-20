package logger

import (
	"log/slog"
	"os"
	"strings"
)

func New(level string) *slog.Logger {
	var configuredLevel slog.Level
	switch strings.ToUpper(level) {
	case "DEBUG":
		configuredLevel = slog.LevelDebug
	case "WARN":
		configuredLevel = slog.LevelWarn
	case "ERROR":
		configuredLevel = slog.LevelError
	default:
		configuredLevel = slog.LevelInfo
	}

	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: configuredLevel})
	return slog.New(handler)
}
