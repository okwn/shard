// Package client provides the HTTP transport layer for the SHARD SDK.
//
// This package is internal to the SDK. Consumers should use the top-level
// [github.com/shardhq/shard-sdk-go] package for all API operations.
//
// The client handles:
//   - Bearer token authentication
//   - JSON serialization/deserialization
//   - Retry with exponential backoff for 5xx errors
//   - Structured error parsing
//   - Request timeout management
package client
