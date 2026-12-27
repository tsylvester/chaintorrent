# Primary Source Capture: Matrix SSSS and Signal SVR2 (`R-NO-CENTRAL-SERVER` Exclusions)

- **Evidence ID (proposed):** `E-MATRIX-SSSS-SIGNAL-SVR2`
- **Canonical Citations:**
  1. The Matrix.org Foundation, *Matrix Client-Server API Specification — Secret Storage* (`m.secret_storage.v1.aes-hmac-sha2`), living specification.
  2. Signal Technology Foundation, *Technology Preview: Secure Value Recovery* (blog) and `signalapp/SecureValueRecovery2` (SVR2 open-source repository).
- **Exact URLs:**
  - https://spec.matrix.org/latest/client-server-api/#secret-storage
  - https://signal.org/blog/secure-value-recovery/
  - https://github.com/signalapp/SecureValueRecovery2
- **Accessed:** 2026-12-26 (via `search_web`)
- **Evidence Level:** `reviewed` (architectural mechanism, KDF, storage/enclave assumptions, and trust dependencies verified)

## Verified Claims from Sources

### 1. Matrix Client-Server API — Secret Storage (SSSS)
- **Mechanism:** Clients encrypt private keys (such as cross-signing keys and Megolm key-backup decryption keys) client-side using `m.secret_storage.v1.aes-hmac-sha2` (AES + HMAC-SHA-2) and upload both key metadata (`m.secret_storage.key.<key_id>`, `m.secret_storage.default_key`) and encrypted secret payloads to the user's **homeserver `account_data`**.
- **Passphrase Derivation:** When unlocking via a user passphrase, the v1 specification defines `m.pbkdf2` (PBKDF2-HMAC-SHA-512 with configurable `iterations`, e.g., 500,000, `salt`, and `bits`, typically 256) and validates decryption via a MAC check.
- **Architectural Dependency:** Requires a writable, always-available homeserver holding `account_data` so fresh devices can discover existing secret-storage metadata and fetch encrypted blobs.

### 2. Signal Secure Value Recovery 2 (SVR2)
- **Mechanism:** Protects user profile/contact/account backup material with a low-entropy user PIN without exposing plaintext PINs to Signal servers by running an interactive OPRF/key-derivation protocol against a server-side **Intel SGX** secure enclave cluster (later evolved in SVR3 to heterogeneous multi-cloud TEEs: Intel SGX, AMD SEV-SNP, AWS Nitro).
- **Rate-Limiting Model:** Because low-entropy PINs (e.g., 4+ digits) would fall instantaneously to offline GPU brute-forcing if ciphertext were leaked, the remote SGX enclave tracks attempt counters and permanently destroys or locks out key recovery material once the attempt threshold is exceeded.
- **Architectural Dependency:** Requires an online, centrally operated server fleet running proprietary hardware TEEs (Intel SGX / cloud enclaves) for both availability and brute-force resistance.

## Relevance to `root-custody-recovery-ux` (`Q-PRIMARY-BUNDLE-KDF-AND-CRATE-POSTURE`)

- **Matrix SSSS Exclusion (`R-NO-CENTRAL-SERVER`, `R-SECRET-HYGIENE-PQ`):** Directly violates `R-NO-CENTRAL-SERVER` (`PCN-PROTOCOL-NOT-PLATFORM`) because ChainTorrent has zero mandatory user homeserver. Substituting a public blockchain (`Base` or `Chain_PQ`) to host password-encrypted `holder_seed` blobs would violate `R-SECRET-HYGIENE-PQ` by creating a permanent public HNDL brute-force target. In addition, v1's `m.pbkdf2` lacks memory-hardness.
- **Signal SVR2 Exclusion (`R-NO-CENTRAL-SERVER`):** Violates `R-NO-CENTRAL-SERVER` on two independent axes: mandatory central custodian/enclave server cluster AND proprietary TEE hardware dependency (`PCN-PROTOCOL-NOT-PLATFORM`, `PCN-KEY-CUSTODY`).
- **Adoptable Non-Server UX Pattern (Area Deduction):** Matrix SSSS's *explicit fresh-device prompt* (detecting existing identity metadata rather than silently creating a new identity) can be replicated without a homeserver by binding public `(principal_id, handshake_commitment, pq_anchor_commitment)` in local bundle AAD and verifying against the 2-of-3 quorum ledger view (`XA-06`, handed to Step 5).
