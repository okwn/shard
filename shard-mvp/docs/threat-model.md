# SHARD MVP Threat Model

## Document Information

- **Version**: 1.0
- **Date**: 2024
- **Methodology**: STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
- **Scope**: SHARD MVP Backend API, Crypto Service, and Token Management

## System Overview

### Assets (What we're protecting)

1. **Secret Values** - Encrypted plaintext secrets stored in `secret_versions` table
2. **User Credentials** - Password hashes (Argon2id), authentication tokens
3. **Encryption Key** - 256-bit master key (`SHARD_ENCRYPTION_KEY_B64`)
4. **Access Tokens** - JWTs for API authentication
5. **Refresh Tokens** - Opaque rotating tokens for session maintenance
6. **Service Tokens** - Long-lived API tokens for machine-to-machine auth
7. **Audit Logs** - Immutable records of all security-relevant actions

### Actors

| Actor | Description | Trust Level |
|-------|-------------|-------------|
| Registered User | Human with account credentials | Medium |
| Organization Owner | User with owner role in org | High |
| Service Token | Machine credential with scoped permissions | Medium |
| Anonymous | Unauthenticated request | None |

## Threat Analysis by Component

### 1. Authentication & Sessions

#### Spoofing (Identity)
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Credential theft | Phishing, keylogging | Medium | High | Argon2id, rate limiting |
| Token theft | Man-in-middle, XSS | Low | High | TLS, httpOnly cookies |
| Session hijacking | Cookie theft | Low | High | Secure, httpOnly flags |

#### Tampering
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Token forgery | Craft JWT without knowing secret | Low | Critical | HMAC-SHA256 signing |
| Refresh token replay | Reuse old refresh token | Medium | High | Rotation, family revocation on replay |

#### Repudiation
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Deny action | "I didn't access that secret" | Low | Medium | Audit logging with IP/UA |
| Token theft claim | "My token was stolen" | Low | Low | Audit trail |

#### Information Disclosure
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Brute force credentials | Try many passwords | Medium | High | Argon2id (3s per hash), rate limiting |
| Token enumeration | Guess refresh tokens | Low | High | Cryptographically random (32 bytes) |

#### Denial of Service
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Login DOS | Exhaust rate limit | Medium | Low | Per-IP/IP-email rate limits |
| Resource exhaustion | Many concurrent sessions | Low | Medium | Connection pooling, timeouts |

#### Elevation of Privilege
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Privilege escalation | Regular user becomes admin | Low | Critical | RBAC enforcement, owner-only role assignment |
| Service token scope bypass | Use token beyond scope | Low | High | Scope validation before action |

---

### 2. Secret Storage & Encryption

#### Spoofing
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Secret identity spoof | Access secret as different user | Low | High | RBAC + AAD binding |

#### Tampering
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Ciphertext modification | Change encrypted secret | Low | Critical | AES-GCM authentication tag |
| Version rollback | Access older secret version | Low | Medium | Version immutability, audit logging |
| AAD tampering | Modify associated data | Low | Critical | GCM authentication rejects |

#### Repudiation
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Deny secret creation | "I didn't create that" | Low | Medium | Immutable audit log |
| Deny secret reveal | "I never accessed it" | Low | Medium | Reveal audit event |

#### Information Disclosure
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Database breach | Read raw database | Medium | Critical | Encryption at rest (AES-256-GCM) |
| Key exposure | Master key in logs/code | Low | Critical | Key from env, never logged |
| Side channel | Timing attacks on decryption | Low | High | Constant-time AES-GCM |
| Memory scraping | Read process memory | Low | Critical | OS-level protection, short-lived plaintext |

#### Denial of Service
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Secret flooding | Create many secrets | Low | Medium | Rate limiting, storage quotas |
| Decryption amplification | Many decrypt requests | Medium | Medium | Rate limiting on reveal |

#### Elevation of Privilege
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Secret cross-environment | Access prod secret from dev | Low | Critical | Environment RBAC, project scoping |
| Key version downgrade | Use older (weaker) key | Low | High | key_version stored but not enforced in MVP |

---

### 3. Token Management

#### Spoofing
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Token forgery | Generate valid token without auth | Low | Critical | Cryptographically random, SHA-256 hashed |
| Service token impersonation | Use someone else's token | Low | High | Token hash verification |

#### Tampering
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Refresh token replay | Use already-rotated token | Medium | High | ReplacedByID check, family revocation |
| Token family fork | Parallel use of old+new | Medium | High | Family-based rotation |

#### Repudiation
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Deny token use | "Token wasn't mine" | Low | Medium | Token hash stored, audit logging |

#### Information Disclosure
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Token disclosure | Token in logs/URLs | Low | High | httpOnly cookies, no URL tokens |
| Token prefix enumeration | Predict valid prefixes | Low | Medium | Random 32-byte token |

#### Denial of Service
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------| Mitigations |
| Token flooding | Create many tokens | Low | Low | Rate limiting, owner-only creation |
| Family exhaustion | Use all tokens in family | Low | Low | Large family ID space |

#### Elevation of Privilege
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Role escalation | Developer token gains admin | Low | Critical | Role stored in token, validated on use |
| Scope bypass | Org token accesses specific project | Low | High | Scope check before action |

---

### 4. Access Control (RBAC)

#### Spoofing
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Role impersonation | Claim higher role | Low | Critical | Role in JWT, verified on every request |

#### Tampering
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Role modification | Change own role to owner | Low | Critical | Server-side RBAC, owner-only role assignment |
| Membership tampering | Add self as org member | Low | Critical | Invitation/approval workflow |

#### Repudiation
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Deny membership | "I wasn't added" | Low | Low | Invitation audit trail |

#### Information Disclosure
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Member enumeration | List all org members | Low | Low | Authenticated endpoint, RBAC |
| Scope disclosure | Learn token's effective permissions | Low | Low | Scope explicit in token |

#### Denial of Service
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Member flooding | Add many members | Low | Low | Rate limiting, admin-only |

#### Elevation of Privilege
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Owner takeover | Transfer ownership | Low | Critical | Owner-only action |
| Cross-org access | Access other org's resources | Low | Critical | Org ID in JWT, validated |

---

### 5. Audit Logging

#### Spoofing
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Fake audit entry | Insert false log | Low | High | Append-only table, no UPDATE/DELETE |

#### Tampering
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Log modification | Change past event | Low | High | Immutable, no delete API |
| Log deletion | Remove evidence | Low | Critical | No delete endpoint |

#### Repudiation
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------| Mitigations |
| Audit failure | Log write fails silently | Low | Medium | Transactional audit, fail on error |

#### Information Disclosure
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Audit exposure | Read audit without permission | Low | Medium | Owner/admin only |
| Secret value in audit | Log plaintext secrets | Low | Critical | Code review, metadata-only |

#### Denial of Service
| Threat | Attack | Likelihood | Impact | Mitigations |
|--------|--------|------------|--------|-------------|
| Audit flooding | Generate many events | Medium | Medium | Rate limiting on sensitive operations |

---

## Security Controls Summary

### Implemented Controls

| Control | Category | Strength |
|---------|---------|----------|
| Argon2id password hashing | Confidentiality | Strong |
| AES-256-GCM encryption | Confidentiality | Strong |
| SHA-256 token hashing | Integrity | Strong |
| HMAC-SHA256 JWT signing | Integrity | Strong |
| GCM authentication tag | Integrity | Strong |
| Rate limiting (Redis) | Availability | Moderate |
| RBAC enforcement | Authorization | Strong |
| Refresh token rotation | Session | Strong |
| Family-based token revocation | Session | Strong |
| Audit logging | Accountability | Moderate |
| httpOnly refresh cookies | Session | Moderate |
| Constant-time comparison | Crypto | Strong |
| AAD binding | Integrity | Strong |

### Gaps and Future Improvements

| Gap | Risk | Priority |
|-----|------|----------|
| No MFA | Account compromise = full access | High |
| No KMS integration | Key exposure = total breach | High |
| No secret value change detection | False confidence in rotation | Medium |
| Service token long-lived | Token theft = persistent access | Medium |
| No IP allowlisting | Compromised IP can use tokens | Low |
| No break-glass mechanism | No emergency access | Low |

---

## Attack Scenarios

### Scenario 1: Credential Stuffing
1. Attacker obtains email/password list from breach
2. Attempts bulk login with different passwords
3. **Mitigated by**: Rate limiting (10/min per email+IP), Argon2id (slow)

### Scenario 2: Refresh Token Replay
1. User logs in, gets refresh token T1
2. User rotates, gets T2, T1 has ReplacedByID = T2.id
3. Attacker steals T1 and tries to use it
4. System detects ReplacedByID != nil, revokes entire family
5. **Result**: Attack blocked, family invalidated

### Scenario 3: Database Backup Exposure
1. Attacker gains access to database backup
2. Tries to read secret values directly from backup
3. **Mitigated by**: AES-256-GCM encryption, key not in DB

### Scenario 4: Service Token Theft
1. Attacker obtains service token from logs/code
2. Uses token to access secrets within scope
3. **Mitigated by**: Service token scoping, short prefix exposure, revocation capability

### Scenario 5: Malicious Admin
1. Admin with developer role tries to delete secrets
2. RBAC blocks action (developer cannot delete)
3. **Mitigated by**: Role-based action restrictions

---

## Testing Recommendations

1. **Cryptographic Tests**: Run AES-GCM, KeyWrap, XChaCha20-Poly1305 KAT vectors
2. **Token Rotation Tests**: Verify family revocation on replay
3. **RBAC Tests**: Verify each role can/cannot perform expected actions
4. **Rate Limit Tests**: Verify limits are enforced
5. **Audit Tests**: Verify all sensitive actions are logged
6. **Encryption Tests**: Verify ciphertext not exposed in logs/errors

---

## Review Checklist

- [ ] All high-severity threats have mitigations
- [ ] Mitigations are implemented correctly
- [ ] No secret values in logs or audit metadata
- [ ] Rate limiting covers sensitive endpoints
- [ ] Token rotation works correctly
- [ ] RBAC enforced on all endpoints
- [ ] Audit log is append-only
- [ ] Encryption uses correct algorithms and key sizes
