# XChaCha20-Poly1305 Method Specification

## Algorithm ID

`0x0002`

## Overview

XChaCha20-Poly1305 is an alternative authenticated encryption method that does not require hardware AES support. It provides equivalent 256-bit security without side-channel risks associated with table-based AES implementations. Preferred for platforms without AES-NI.

XChaCha20-Poly1305 is the IETF variant of ChaCha20-Poly1305 with an extended 24-byte nonce (XNonce), enabling random nonces without the nonce collision concerns of the 12-byte ChaCha20-Poly1305 nonce.

## Parameters

| Parameter       | Value  |
|-----------------|--------|
| Key size        | 32 B   |
| Nonce size      | 24 B   |
| Tag size        | 16 B   |
| Max plaintext   | ~256 GB|
| Mode            | ChaCha20 stream cipher + Poly1305 MAC |

## RFC Compliance

Implements RFC 8439 (ChaCha20/Poly1305 for IETF protocols). Uses the IETF nonce construction and the IETF AEAD algorithm variant.

## Go Implementation

Uses `crypto/chacha20poly1305.NewX` which implements the IETF XChaCha20-Poly1305 construction.

## AAD Requirements

Same as AES-256-GCM: AAD is authenticated but not encrypted. Unique AAD per operation is required for security.

## Security Considerations

- XChaCha20 is a stream cipher: NEVER reuse a nonce with the same key
- 24-byte nonces provide better collision resistance than 12-byte nonces
- Poly1305 is a Wegman-Carter MAC: tags are unforgeable under chosen-plaintext attack if the key is secret
- No timing side-channels (pure Go implementation, no lookup tables)
