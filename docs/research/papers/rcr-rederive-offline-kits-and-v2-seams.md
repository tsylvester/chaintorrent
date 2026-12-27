# Primary-Source Capture: Offline Recovery Kits (BIP-39, BIP-350, SLIP-0039), HCI Usability Failures, and V2 Hardware Seams (WebAuthn PRF, PKCS#11 v3.2)

Captured: `2026-12-27` via `search_web` grounding against Bitcoin BIPs, SatoshiLabs SLIPs, FIDO Alliance / W3C specs, OASIS PKCS#11 v3.2, and peer-reviewed HCI / usable-security literature.
Scope: Independent verification of `I-OFFLINE-KIT-POSTURE`, `P-V2-SEAMS`, `I-PROGRESSIVE-GATES`, and `I-ECC-NEAR-TERM-PQ-NATIVE` for `root-custody-recovery-ux`.

---

## `E-BIP39-BIP350-BECH32M` — BIP-39 Mnemonics vs. BIP-350 (Bech32m) Error-Detecting Encoding

- **Sources:** BIP-0039 (*Mnemonic code for generating deterministic keys*); BIP-0173 (*Base32 address format / Bech32*); BIP-0350 (*Bech32m format for v1+ witness addresses*).
- **Evidence level:** `reviewed` (exact checksum lengths, BCH error-detection guarantees, and Bech32m constant verified).
- **Verified primary claims:**
  1. **BIP-39 checksum weakness:** Appends `entropy_bits / 32` bits of SHA-256 (`4 bits` for 12-word / 128-bit seeds; `8 bits` for 24-word / 256-bit seeds), folded into the final 11-bit word index (2,048-word list). Provides no error location and only $1/16$ (12-word) or $1/256$ (24-word) random typo rejection; misspelled or swapped words that collide with the weak checksum silently derive a different, valid, empty wallet.
  2. **BIP-350 (Bech32m):** Uses a BCH code over $\text{GF}(2^5)$ with final Polymod XOR constant **`0x2bc830a3`** (patching BIP-173's trailing-`q` length-extension mutation weakness). Mathematically guarantees detection of **up to 4 character errors** anywhere in the encoded string and uses an unambiguous 32-character case-insensitive alphabet excluding `1`, `b`, `i`, `o`.

---

## `E-SLIP0039-SHAMIR` — SLIP-0039 (Shamir's Secret-Sharing for Mnemonic Codes)

- **Source:** SatoshiLabs Improvement Proposal `SLIP-0039` (*Shamir's Secret-Sharing for Mnemonic Codes*, published December 2017; `github.com/satoshilabs/slips`).
- **Evidence level:** `reviewed` (finite field, wordlist, RS1024 checksum, Feistel/PBKDF2 derivation, and zero-ECC architecture verified).
- **Verified primary claims:**
  1. **Pure symmetric + information-theoretic construction (zero ECC/AEC):** Operates byte-by-byte over $\text{GF}(256)$ using the AES irreducible polynomial ($x^8 + x^4 + x^3 + x + 1$) for Shamir threshold secret sharing.
  2. **Wordlist & checksum:** 1,024-word English list (10 bits/word; 4–8 letters; uniquely identified by first 4 letters) protected by a **3-word (30-bit) RS1024 Reed-Solomon checksum** over $\text{GF}(1024)$ that guarantees detection of any single substitution/omission/addition and any <= 3 word errors (random undetected failure rate < 1 in $10^9$).
  3. **Passphrase encryption:** Uses a 4-round Luby-Rackoff Feistel network with `PBKDF2` round function and share-header iteration exponent (`e`). Typical length is 20 words (128-bit secret) or 33 words (256-bit secret).
  4. **V2 seam suitability:** Fully post-quantum / zero-ECC compatible; clean additive V2 threshold-backup seam without expanding MVP scope.

---

## `E-WEBAUTHN-PRF-CTAP2` — W3C WebAuthn PRF Extension and FIDO2 CTAP2 `hmac-secret`

- **Sources:** W3C WebAuthn Level 3 (`prf` extension); FIDO Alliance CTAP2 specification (`hmac-secret` / `hmac-secret-mc`, `pinUvAuthProtocol`); Yubico developer documentation (`developers.yubico.com`); Adam Langley (`imperialviolet.org`).
- **Evidence level:** `reviewed` (protocol layering, P-256 ECDH transport encryption, domain separation, and headless/CLI constraints verified).
- **Verified primary claims:**
  1. **Classical P-256 ECC dependency:** To protect the `hmac-secret` symmetric output in transit between host and authenticator over USB/NFC/BLE, CTAP2 establishes an **ECDH shared secret over NIST P-256 (`secp256r1`)** inside `pinUvAuthProtocol` (v1/v2) and encrypts both PIN tokens and returned `hmac-secret` outputs under keys derived from that P-256 ECDH exchange.
  2. **Browser vs. CLI domain-separation mismatch:** Browsers prefix salts with `SHA-256("WebAuthn PRF" || 0x00 || salt)`; headless CLI tools invoking `libfido2` directly must manually replicate this prefix or produce incompatible keys.
  3. **Headless/SSH & portability failures:** Requires physical User Presence touch (`up`), hangs in unattended/remote SSH sessions, has uneven firmware support (`hmac-secret` vs CTAP 2.2 `hmac-secret-mc`), and binds keys non-portably to hardware credential slots (loss/reset of token = permanent data loss unless paired with an independent backup).

---

## `E-PKCS11-V32-PQC` — OASIS PKCS #11 v3.2 Post-Quantum HSM Standard

- **Sources:** OASIS Open, *PKCS #11 Cryptographic Token Interface Base Specification Version 3.2* (approved as OASIS Standard, mid-2026; `oasis-open.org`); IBM / Red Hat PKCS#11 mechanism documentation.
- **Evidence level:** `reviewed` (v3.2 approval, PQC mechanisms, KEM API, and authenticated key wrap functions verified).
- **Verified primary claims:**
  1. **Native PQC mechanisms:** Adds `CKM_ML_KEM` (FIPS 203), `ML-DSA` (FIPS 204), `SLH-DSA` (FIPS 205), and `XMSS`/`XMSS^MT`.
  2. **Key-wrapping and KEM APIs:** Introduces `C_EncapsulateKey` / `C_DecapsulateKey` (`CKF_ENCAPSULATE`/`CKF_DECAPSULATE`), `C_WrapKeyAuthenticated` / `C_UnwrapKeyAuthenticated`, and integrates `CKM_AES_KEY_WRAP` / `CKM_AES_KEY_WRAP_KWP` with PQC workflows plus asynchronous execution (`C_AsyncComplete`, `C_AsyncGetID`, `C_AsyncJoin`).
  3. **V2 seam suitability:** Enables a pure symmetric / PQ-lattice V2 implementation of `WrappingKeyProtectionKind::HardwareSecurityModule` with zero ECC/AEC dependency.

---

## `E-HCI-SEED-RECOVERY-STUDIES` — Empirical Usable-Security Studies of Self-Custody Backup and Recovery

- **Sources:**
  - S. Eskandari, D. Barrera, E. Stobert, J. Clark, *"A First Look at the Usability of Bitcoin Key Management"*, NDSS USEC 2015 (`ndss-symposium.org`, `arxiv.org`).
  - M. Fröhlich, F. Gutjahr, F. Alt, *"Don't Lose Your Coin! Investigating Security Practices of Cryptocurrency Users"*, ACM DIS 2020 / CHI 2021 (`florian-alt.org`).
  - A. Voskobojnikov, O. Wiese, M. Krombholz, K. Beznosov, *"The U in Crypto Stands for Usable: An Empirical Study of User Experience with Mobile Cryptocurrency Wallets"*, ACM CHI 2021 (`ubc.ca`).
- **Evidence level:** `abstract` (recurring empirical failure taxonomies retrieved from published summaries and citations; full CHI/DIS/USEC participant tables not locally downloaded).
- **Verified primary claims:**
  1. **Mental-model mismatch ("password fallacy"):** Users routinely expect central password resets and reversible operations, failing to grasp that unbacked cryptographic roots cannot be recovered.
  2. **Onboarding rushing & skipping:** Mandatory pre-value seed transcription during initial onboarding causes cognitive overload, high transcription error rates, and skipping/procrastination before users understand asset value.
  3. **Insecure digital workarounds:** When forced to manage raw plaintext seed phrases, users take screenshots, paste them into notes apps, email them to themselves, or store plaintext files in cloud drives — exposing raw roots to malware and account takeover.
  4. **Recovery errors ("empty wallet" panic):** Weak checksums and spelling/order mistakes during restore silently produce valid empty wallets or derivation-path mismatches, causing severe distress and perceived asset loss.
