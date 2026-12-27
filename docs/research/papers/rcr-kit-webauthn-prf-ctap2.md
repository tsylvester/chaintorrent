# Primary Source Capture: W3C WebAuthn Level 3 PRF Extension & FIDO2 CTAP 2.1/2.2 `hmac-secret`

- **Capture ID:** `E-KIT-WEBAUTHN-PRF-CTAP2`
- **Question:** `Q-OFFLINE-KIT-AND-COMPARABLES` (`root-custody-recovery-ux`, Step 4)
- **Captured Date:** 2026-12-26 (verified via web search against W3C WebAuthn Level 3, FIDO Alliance CTAP 2.1/2.2/2.3 docs, Apple developer docs, and 2025–2026 platform support reports)
- **Evidence Level:** `reviewed` (W3C WebAuthn §10.1.4 interface, CTAP 2.1/2.2 `hmac-secret` & `pinUvAuthProtocol` ECDH P-256 mechanics, and 2025–2026 OS/browser/hybrid support status verified against primary standards and vendor documentation)

---

## 1. Source Identities
1. **W3C Web Authentication: An API for accessing Public Key Credentials — Level 3**
   - **Section Examined:** Section 10.1.4, *Pseudo-random function extension (`prf`)*
   - **Canonical URLs:**
     - https://w3c.github.io/webauthn/#prf-extension
     - https://www.w3.org/TR/webauthn-3/#prf-extension
2. **FIDO Alliance Client to Authenticator Protocol (CTAP)**
   - **CTAP 2.1:** Proposed Standard, published **2021-06-15** (`hmac-secret` extension, `pinUvAuthProtocol` 1 and 2)
   - **CTAP 2.2:** Published **2025-07-14** (adds `hmac-secret-mc` for make-credential evaluation)
   - **CTAP 2.3 / FIDO Post-Quantum Work (2025–2026):** Draft specifications and Allowed Cryptography Lists integrating NIST FIPS 203 (`ML-KEM`) and FIPS 204 (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
   - **Canonical URL:** https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html
3. **Platform & Browser Implementation Sources (2025–2026):**
   - Apple Developer Documentation (`ASAuthorizationPublicKeyCredentialPRFRegistrationOutput`, macOS 15 / iOS 18 / Safari 18+)
   - Microsoft Windows 11 24H2 / 25H2 Windows Hello PRF updates
   - Mozilla Firefox 135–139+ WebAuthn PRF support releases
   - Yubico CTAP2 `hmac-secret` / WebAuthn PRF developer documentation

---

## 2. Sourced Technical Facts

### 2.1 WebAuthn Level 3 `prf` Extension (§10.1.4)
- Client registration (`navigator.credentials.create()`) and authentication (`navigator.credentials.get()`) extension allowing a Relying Party (RP) to evaluate a credential-scoped pseudo-random function.
- Accepts arbitrary-length `BufferSource` salt inputs (`first`, optional `second`) and deterministically returns **32-byte** `BufferSource` symmetric key outputs suitable for client-side E2EE vault key wrapping.
- Backed on FIDO2 authenticators by CTAP2 `hmac-secret` (CTAP 2.1) and `hmac-secret-mc` (CTAP 2.2).

### 2.2 Cryptographic Dependencies in CTAP 2.1 / 2.2 (ECC Audit)
- **Pin/UV Auth Protocol (`pinUvAuthProtocol` 1 and 2):**
  - Before invoking `hmac-secret`, the client/platform and authenticator establish a transient `sharedSecret` via **ephemeral Elliptic-Curve Diffie-Hellman (ECDH) over NIST P-256**.
  - Protocol 2 derives separate HMAC and AES keys from the P-256 ECDH `sharedSecret` via `HKDF-SHA-256`, encrypts the input salt(s) into `saltEnc`, authenticates them with `saltAuth = authenticate(sharedSecret, saltEnc)`, and encrypts the returned 32-byte `HMAC-SHA-256` PRF output(s) back over the same P-256-derived session key.
- **Credential Signatures:** WebAuthn passkeys and CTAP 2.1/2.2 authenticators predominantly rely on **ES256 (ECDSA over NIST P-256)** (or Ed25519 / RS256).
- **Post-Quantum FIDO Status (2025–2026):** FIDO Alliance draft specs (`CTAP 2.3` / WebAuthn Level 3 PQ updates) have begun specifying `ML-DSA-44/65/87` and studying `ML-KEM` for CTAP secure channels, but microcontroller memory and transport message-size constraints mean PQ-native CTAP2 hardware security keys are not yet ubiquitously deployed across consumer OSes and tokens.

### 2.3 Cross-OS, Hybrid Transport, and Headless Surface Status (2025–2026)
1. **macOS / iOS:** Native platform PRF supported since macOS 15 / iOS 18 (Safari 18+, Chrome, Firefox via iCloud Keychain / Touch ID). Credentials synced via iCloud Keychain are ecosystem-bound to Apple devices.
2. **Windows:** Windows Hello historically lacked native `hmac-secret` PRF passthrough; Microsoft rolled out Windows 11 24H2/25H2 OS updates enabling native Windows Hello PRF across Chrome, Edge, and Firefox. Older Windows 10/11 builds still require an external FIDO2 roaming key.
3. **Linux:** **No universal built-in OS platform passkey provider with native PRF.** Chrome and Firefox (135–139+) support WebAuthn PRF on Linux **only when paired with an external roaming FIDO2 hardware key** (e.g., YubiKey 5 / Bio series) over USB/NFC.
4. **Hybrid Transport (`caBLE` / QR Cross-Device Flows):** Passing deterministic PRF outputs across cross-device QR/Bluetooth hybrid handoffs remains fragmented and intermittent; secondary mobile passkey providers may strip or fail to forward `hmac-secret` over hybrid relays, and third-party passkey managers intercepting WebAuthn calls without PRF support cause unwrap failures.
5. **Headless CLI / SSH Incompatibility:** WebAuthn is a browser/webview Relying Party API requiring an origin and user-agent host; headless `apps/cli` over SSH, containers, or remote devboxes has no WebAuthn browser host and lacks direct USB/HID FIDO2 passthrough by default.

---

## 3. Area Deductions (Separated from Source Claims)
1. **MVP Disqualification (`R-CROSS-OS-SURFACE-A11Y`):** Even with 2025–2026 macOS 15 and Windows 11 24H2/25H2 improvements, WebAuthn PRF fails ChainTorrent's hard cross-OS and cross-surface parity requirements due to (a) Linux's lack of a native platform authenticator, (b) non-portability of iCloud Keychain / Windows Hello passkeys across OS migrations and intermittent hybrid-QR PRF support, and (c) complete incompatibility with headless `apps/cli` / SSH sessions.
2. **ECC/PQ Constraint on V2 `HardwareSecurityModule` Seam (`P-V2-SEAMS`, `I-ECC-NEAR-TERM-PQ-NATIVE`):**
   - Although `hmac-secret` yields a 32-byte symmetric key, CTAP 2.1/2.2 transports both salts and PRF outputs under a **NIST P-256 ECDH** session key (`pinUvAuthProtocol`) and uses P-256/Ed25519 credentials.
   - Consequently, if Step 2 enforces a strict **zero-ECC** boundary across all recovery mechanisms and V2 seams, FIDO2 CTAP 2.1/2.2 `hmac-secret` / WebAuthn PRF cannot be admitted as a PQ-clean V2 wrapping mechanism until CTAP 2.3+ (`ML-KEM` channel + `ML-DSA-87`) or a pure-symmetric/PQ-lattice HSM wrapping profile is available.
   - If Step 2 instead allows local-bus P-256 as an optional non-primary convenience factor, any V2 `HardwareSecurityModule` wrapping seam must still be strictly **secondary/additive** alongside the pure-symmetric primary recovery bundle (never a sole recovery path, protecting against token loss, Linux/SSH environments, and ECC deprecation).
