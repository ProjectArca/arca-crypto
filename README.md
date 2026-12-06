# arca-crypto (`0.2026.12`)

Library kriptografi PQC-first untuk Arca:
- **TLS 1.3 Hybrid PQC:** X25519 + ML-KEM-768 (FIPS 203)
- **Digital Signatures:** Ed25519 & ML-DSA-65 (FIPS 204) via `interface Signer`
- **CSPRNG:** Wrapper langsung ke OS (`arc4random_buf` / `getrandom` / `BCryptGenRandom`)
- Dirancang untuk linkage Zero-Cost C FFI ke **AWS-LC / BoringSSL**
