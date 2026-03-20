// Package protocol defines the SHARD envelope format and cryptographic method IDs.
//
// The SHARD protocol uses a binary envelope format that encodes algorithm ID,
// key version, nonce, and ciphertext in a self-describing format. This package
// provides the canonical Go types for working with the protocol at a low level.
//
// # Envelope Format (V1)
//
//	Offset  Size  Field          Type     Description
//	  0      8   Magic          [8]byte  "SHARDENV" (0x5348415244454E56)
//	  8      1   Version        uint8    Always 1
//	  9      2   Algorithm ID   uint16   0x0001=AES-GCM, 0x0002=XChaCha20, 0x0003=KeyWrap
//	 11      4   Key Version    uint32   Caller-supplied; opaque to protocol
//	 15      2   Nonce Length   uint16   Nonce size in bytes (method-dependent)
//	 17      N   Nonce          [N]byte  Method-specific nonce
//	17+N     M   Ciphertext     [M]byte  AEAD output: encrypted data || auth tag
//
// Note: The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.
//
// # Method IDs
//
//   - MethodAES256GCM   (0x0001) — AES-256-GCM with 12-byte nonce, 16-byte tag
//   - MethodXChaCha20    (0x0002) — XChaCha20-Poly1305 with 24-byte nonce, 16-byte tag
//   - MethodAES256KeyWrap (0x0003) — AES-256-KeyWrap, deterministic, no nonce
//
// Most applications do not need to use this package directly. Use the
// [github.com/shardhq/shard-sdk-go/crypto] package for encrypt/decrypt helpers,
// or the [github.com/shardhq/shard-sdk-go/secrets] package for secret management.
package protocol

import (
	"github.com/shardhq/shard-sdk-go/protocol/internal/crypto"
)

// MethodID identifies a cryptographic method in the SHARD protocol.
type MethodID uint16

func (m MethodID) String() string {
	switch m {
	case MethodAES256GCM:
		return "AES-256-GCM"
	case MethodXChaCha20:
		return "XChaCha20-Poly1305"
	case MethodAES256KeyWrap:
		return "AES-256-KeyWrap"
	default:
		return crypto.StringifyMethodID(uint16(m))
	}
}

// MethodID values.
const (
	MethodAES256GCM    MethodID = 0x0001
	MethodXChaCha20    MethodID = 0x0002
	MethodAES256KeyWrap MethodID = 0x0003
)

// Version is the current SHARD protocol version.
const Version = 1
