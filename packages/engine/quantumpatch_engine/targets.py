"""Which post-quantum (or stronger classical) algorithm replaces each weak one.

Plain data with no heavy imports, so tools can use it without loading the LLM stack.
The LLM prompts embed this same text.
"""

CRYPTO_TARGET_MATRIX = """
Cryptography Target Matrix (LOCKED):
1. Asymmetric Key Exchange (RSA, DH, ECDH - Shor-broken):
   - Quantum-Resistant Target: NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024) or Hybrid X25519MLKEM768
   - Fix Tier: tier_2_review (NEVER auto-apply)
2. Signatures & JWTs (ECDSA, DSA, RSA, JWT RS256/ES256, X.509):
   - Quantum-Resistant Target: NIST FIPS 204 (ML-DSA-65 / ML-DSA-87) or FIPS 205 (SLH-DSA)
   - Fix Tier: tier_2_review (NEVER auto-apply)
3. Symmetric & TLS Config (DES, 3DES, RC4, AES-128, TLS 1.0-1.2):
   - Quantum-Resistant Target: AES-256-GCM; TLS 1.3 + X25519MLKEM768
   - Fix Tier: tier_1_auto (safe to auto-fix and syntax/re-scan verify)
4. Hashes & Passwords (MD5, SHA-1, SHA-224, weak KDF/PRNG):
   - Quantum-Resistant Target: SHA-256 / SHA-384 (or Argon2id / bcrypt for passwords)
   - Fix Tier: tier_1_auto (safe to auto-fix and syntax/re-scan verify)
""".strip()
