# `IW-05` Fresh-Profile `root` Custody Recovery UX — Comparative Research & Decision Options

> [!IMPORTANT]
> **Purpose & Scope:** This report resolves the pre-authoring owner decision gate for **`IW-05` / `R-09` (Fresh-Profile `root` Custody Recovery UX)** ahead of downstream recovery UX workflows and Milestone `#16a` (`adapter-custody-keyring`). Every evaluation is grounded in ChainTorrent's committed `custody-port` API, MVP application requirements, and current external standards.

---

## 1. Executive Summary

ChainTorrent's `ICustodyPort` contract already defines the cryptographic and state-machine half of fresh-profile `root` recovery via `CustodyOperationKind::RecoverRootFromHolderSeed` (accepting a materialized `holder_seed: SecretWrapper` and `CustodyRecoveryMode::{PreserveBindings, ExplicitRotation}` over `expected_principal`, `expected_handshake_commitment`, and `expected_pq_anchor_commitment`). What remains open is the **user-facing ceremony** that backs up `holder_seed` and materializes it safely on a fresh `root` profile without:
1. Silently creating a different principal (`IW-05`);
2. Violating `PCN-PROTOCOL-NOT-PLATFORM` (zero mandatory central custodian or HSM server);
3. Breaking cross-OS parity across Windows, macOS, and Linux or cross-surface parity across `apps/cli`, `apps/desktop` (Tauri), and `shells/vscode-extension` (`IC-10`, `ST-05`, `XA-02`); or
4. Adding premature onboarding friction (`SI-19`, `SI-20`, `PCN-CACHE-ONLY-MODE`).

### Recommendation at a Glance

**Adopt Option B (Portable Argon2id + AES-256-GCM Encrypted Recovery Bundle + Optional Printable/Checksummed Offline Recovery Kit, with Progressive Backup Prompting & Pre-Flight On-Chain Commitment Verification):**
- **Zero `custody-port` API churn:** Runs strictly *above* `ICustodyPort::invoke` (`RecoverRootFromHolderSeed`), keeping Milestone `#16a` (`adapter-custody-keyring`) unblocked and clean.
- **Zero central server dependency:** Fully satisfies `PCN-PROTOCOL-NOT-PLATFORM` and `PCN-KEY-CUSTODY`.
- **Full cross-OS & cross-surface parity:** Works identically on Windows, macOS, Linux, headless CLI, Tauri desktop, and VS Code extension with full screen-reader/keyboard accessibility (`IC-10`).
- **Right-sized onboarding (`SI-19` / `SI-20`):** `PCN-CACHE-ONLY-MODE` creates no identity and shows zero recovery UX; default-mode onboarding offers a fast, non-blocking recovery-kit setup during first run and gates high-value transitions (publishing, paid acquisitions, holding non-free entitlements) with an explicit backup-confirmation check.
- **Hard guard against silent new-principal creation:** Fresh profiles present an explicit two-branch ceremony (*"Create new identity"* vs. *"Restore existing identity"*) and verify derived `(principal_id, handshake_commitment, pq_anchor_commitment)` against both the recovery bundle's authenticated metadata and the 2-of-3 quorum ledger view before calling `RecoverRootFromHolderSeed`.

### Comparative Matrix

| Comparable | Zero Central Server (`PCN-PROTOCOL-NOT-PLATFORM`) | Cross-OS Parity (Win/macOS/Linux) | CLI / Tauri / VS Code Parity & `IC-10` | Onboarding Friction (`SI-19`) | Silent New-Principal Prevention | Compromise Resilience |
| --- | --- | --- | --- | --- | --- | --- |
| **Matrix / Element SSSS** (Security Key + Passphrase + Server Blob) | **No** (requires homeserver account data) | High | Medium (web/desktop focus) | Medium | High (server advertises existing SSSS key) | High (client-side AEAD/HMAC + Argon2id/PBKDF2) |
| **1Password Emergency Kit / Proton Recovery Kit** (Printable PDF + QR + Key) | **Yes** (if offline-only) | **High** | High (PDF/HTML + text fallback for CLI) | Medium (defensive friction at setup) | High (carries account/principal ID metadata) | Medium (plaintext key on paper/PDF unless paired with passphrase) |
| **BIP-39 Mnemonic** (12/24 words) | **Yes** | **High** | **High** (pure text, screen-reader friendly) | High (transcription & verification burden) | Low (raw seed alone lacks principal metadata; typo in optional passphrase silently derives a new wallet) | Low-Medium (single physical point of failure unless paired with passphrase) |
| **SLIP-39 Shamir Backup** (M-of-N 20-word shares) | **Yes** | **High** | Medium (tedious multi-share CLI/UI entry) | **Very High** (40–100 words; severe abandonment risk) | Medium (embedded Wallet ID prevents mixing sets, not wrong-identity init) | **Very High** (no single point of failure; RS1024 checksum) |
| **OS Passkeys / WebAuthn PRF & Platform Recovery Keys** | **Partial / Ecosystem-locked** (iCloud / Google / MS sync) | **Low** (Linux lacks native platform passkey; hybrid QR drops PRF) | **Low** (unusable in headless CLI / SSH) | Low (where supported) | Medium (credential-bound) | High (hardware-backed, but irrevocable loss if passkey deleted) |
| **Encrypted Local Recovery Bundle** (Argon2id + AES-256-GCM JSON / KeePassXC / Bitwarden / ETH Keystore V3) | **Yes** | **High** | **High** (native Rust file/stdin/clipboard across all surfaces) | **Low-Medium** (save file + passphrase) | **High** (cleartext AAD header carries `principal_id` & commitments) | **High** (memory-hard Argon2id + AEAD; useless without passphrase) |
| **Server-Assisted HSM/TEE PIN** (Signal SVR2) | **No** (hard violation: requires enclave cluster) | High | High | Very Low (4-digit PIN) | High (server tracks account) | High (enclave rate-limiting), but central availability & trust dependency |

---

## 2. ChainTorrent Architectural & Requirement Baseline

Any `IW-05` recovery UX must conform to the following already-committed constraints in ChainTorrent:

1. **Committed `ICustodyPort` Contract (`packages/custody-port`):**
   - `CustodyOperationKind::RecoverRootFromHolderSeed` is a `Root`-only, `Compensable` (`MayFollowProvisionalEffect`) operation defined in [packages/custody-port/src/declaration/mod.rs](file:///i:/Coding/ChainTorrent/packages/custody-port/src/declaration/mod.rs) and [packages/custody-port/src/port/mod.rs](file:///i:/Coding/ChainTorrent/packages/custody-port/src/port/mod.rs).
   - `RecoverRootFromHolderSeedRequest` accepts:
     - `recovery_mode: CustodyRecoveryMode` (`PreserveBindings` or `ExplicitRotation`);
     - `holder_seed: SecretWrapper` (`SecretCustodyClass::CustodyProtected`, `SecretMaterialKind::HolderSeed`);
     - `publisher_derivation_seed: Option<SecretWrapper>`;
     - `expected_principal: PrincipalId`, `signing_scheme: SignatureSchemeId`, `expected_handshake_commitment: HandshakeKeyCommitment`, `expected_pq_anchor_commitment: PqKeyCommitment`;
     - `target_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>` and `chain_recovered_envelopes: Vec<RecoveredEntitlementEnvelope>` (bounded by `MAX_CUSTODY_RECOVERY_ENVELOPES = 256`).
   - **Post-quantum rotation guard:** `CustodyRecoveryMode::ExplicitRotation` enforces `SignatureSchemeId::MlDsa87` (`has_pq_rotation_and_migration_authority()`) and `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` (`LC-01`, `IW-05`).
   - **Role & secret confinement (`IW-04`, `IW-05`, `CR-07`):** `holder_seed`, `RootIdentitySigningKey`, `RootPqAnchorKey`, `PublisherDerivationSeed`, and `ErasedRzIssuanceSecret` are confined strictly to `DeviceRole::Root`. `DeviceRole::Reader` never receives `holder_seed` (pairing uses `Q17g` commit-then-reveal `ML-KEM-1024` / `MLKEM1024-P384` wrapping only `envelope_secrets`). `MemoryOnly` secrets (`DecryptedCredential`, `PieceGroupKey`, un-erased `C12-MP` `R_Z`, `Q17g` `dk_pair` / coin `m`) are strictly forbidden in custody and recovery exports.
   - **Wrapping & presence declarations (`IW-02`):** `WrappingKeyProtectionKind` currently admits `OsNativeKeystore` and `HardwareSecurityModule`; `CustodyUserPresenceMode` admits `InteractiveDaemonConfirmation` and `KeystoreAndDaemonPrompt`.
2. **Protocol & Product Principles ([docs/planning/concept.md](file:///i:/Coding/ChainTorrent/docs/planning/concept.md), [docs/research/MVP Application Requirements.md](file:///i:/Coding/ChainTorrent/docs/research/MVP%20Application%20Requirements.md)):**
   - **`PCN-PROTOCOL-NOT-PLATFORM`:** Zero mandatory centralized platform or custodial server; recovery must work without ChainTorrent-operated servers.
   - **`PCN-KEY-CUSTODY`:** Key custody is the holder's responsibility, like a physical possession; forced recovery/seizure is a non-goal, while holder-controlled rotation and recovery are supported.
   - **`PCN-CACHE-ONLY-MODE` & `SI-20`:** Cache-only mode creates **no** chain identity, registers no request, and triggers zero custody/recovery ceremony.
   - **`SI-11` & `SI-19`:** Default installation creates or imports a protocol identity and initializes custody/recovery without unexplained manual steps or secret exposure; user interaction is limited to unavoidable OS/firewall consent, redirect/request/prefetch consent, custody user presence, and recovery confirmation.
   - **`CR-07` / `ST-04` / `AS-20`:** Zero raw secrets in logs, diagnostics, telemetry spans, or ordinary `ST-04` settings exports (settings exports carry only custody references, never `holder_seed`).
   - **`ST-05` & `XA-02`:** Key export, recovery, and binding changes require interactive local-presence confirmation through a daemon-owned surface that no background IPC message or npm lifecycle script can satisfy.
   - **`IC-10`:** Desktop (Tauri) and VS Code webview surfaces must meet platform accessibility baselines on Windows, macOS, and Linux.

---

## 3. Detailed Industry Comparable Breakdown

### 3.1 Matrix / Element Secret Storage and Sharing (SSSS)
- **Specs & Docs:** [Matrix Client-Server API Specification — Secret Storage](https://spec.matrix.org/latest/client-server-api/#secret-storage)
- **Mechanism:** Clients encrypt cross-signing private keys (`m.cross_signing.master`, `self_signing`, `user_signing`) and Megolm key-backup keys client-side (`m.secret_storage.v1.aes-hmac-sha2`) and store the ciphertext in homeserver account data. The SSSS key is protected by either a high-entropy **Security Key** (Base58/grouped alphanumeric string, e.g., `EsTZ 4us6 ...`) or a user-chosen **Security Phrase** stretched via a KDF (PBKDF2 in v1 spec; Argon2id in modern Element implementations).
- **UX Strengths:** Dual-path unlock (passphrase *or* generated Security Key); fresh-device login automatically detects existing SSSS metadata on the homeserver and prompts *"Verify with Security Key/Phrase"* rather than silently generating a new cross-signing identity.
- **ChainTorrent Fit & Gaps:**
  - **Gap:** SSSS relies on a writable, always-available homeserver to store the encrypted secret blob. ChainTorrent has **no** mandatory user homeserver (`PCN-PROTOCOL-NOT-PLATFORM`), and storing encrypted `holder_seed` blobs on a public blockchain would expose them permanently to offline quantum/classical brute-force attacks (violating `S23` HNDL discipline).
  - **Adoptable Pattern:** The *dual-factor mental model* (human-memorable passphrase unlocking a portable encrypted blob, backed by an emergency high-entropy Security Key) and the *explicit fresh-device verification prompt* before creating a new identity.

### 3.2 1Password Emergency Kit & Proton Recovery Kit
- **Docs:** [1Password — Get to know your Emergency Kit](https://support.1password.com/emergency-kit/), [Proton — Set account recovery methods](https://proton.me/support/set-account-recovery-methods)
- **Mechanism:** At account creation, the client generates a printable/saveable PDF containing account/principal metadata, a high-contrast monospace **Secret Key** (1Password: 34-char) or 12-word **Recovery Phrase** (Proton), a scannable **QR setup code** (1Password) to eliminate transcription errors, and an explicit analog write-in box for the master password.
- **UX Strengths:**
  - **Defensive friction at the right time:** Plain-language instructions tell users *what* the document is, *why* nobody can reset it for them, and *where* not to store it (avoiding `Downloads` or the same cloud account that requires the key).
  - **Zero-typo transfer:** Monospace typography + QR code eliminates `0`/`O` and `1`/`l`/`I` transcription errors.
- **ChainTorrent Fit & Gaps:**
  - **Gap (1Password-style unencrypted PDF):** If a user saves an unencrypted Recovery Kit PDF containing raw `holder_seed` to `Downloads` or cloud-synced `Documents`, any malware or cloud compromise immediately steals `holder_seed`. Also, CLI/headless SSH users cannot easily render/print PDFs unless a plain-text/UTF-8 terminal fallback exists.
  - **Adoptable Pattern:** Printable/saveable **Recovery Kit** (HTML/PDF in desktop/VS Code, structured plain-text in CLI) that embeds public identity metadata (`principal_id`, `pq_key_commitment` fingerprint, creation date, network) alongside either a QR/checksummed key or instructions pointing to the encrypted recovery bundle + analog write-in box for the passphrase.

### 3.3 BIP-39 & SLIP-39 (Shamir Backup)
- **Specs:** [BIP-0039 — Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki), [SLIP-0039 — Shamir's Secret-Sharing for Mnemonic Codes](https://github.com/satoshilabs/slips/blob/master/slip-0039.md)
- **Mechanism:**
  - **BIP-39:** Encodes 128–256 bits of entropy + a 4–8 bit SHA-256 checksum into 12 or 24 words from a 2,048-word dictionary, optionally combined with a user passphrase via PBKDF2-HMAC-SHA512.
  - **SLIP-39:** Splits a master secret into $M$-of-$N$ 20-word (or 33-word) shares over a distinct 1,024-word list using Shamir's Secret Sharing with a Reed-Solomon `RS1024` checksum (detecting up to 3 word errors per share) and embedded metadata (Wallet ID, iteration exponent, group/member index, threshold).
- **UX Pitfalls & ChainTorrent Fit:**
  - **BIP-39 silent-principal trap:** BIP-39 passphrases have *no* checksum—a single typo in a BIP-39 passphrase silently derives a completely valid, empty new wallet. In ChainTorrent, this directly risks the `IW-05` failure mode unless checked against an expected on-chain `principal_id` / `pq_key_commitment`.
  - **BIP-39 single-point physical exposure:** Writing 24 words on paper creates a bearer secret; forcing 24-word handwriting during `npx chaintorrent` onboarding severely hurts developer conversion (`SI-19`).
  - **SLIP-39 transcription fatigue & abandonment:** Writing and verifying 3-of-5 shares means hand-transcribing **100 words** plus share-index metadata. Ecosystem support is fragmented and overkill for an individual JS developer installing npm packages.
  - **Adoptable Pattern:** Strong checksummed encoding (e.g., BIP-39 24-word or Bech32m/Base32-with-checksum encoding of 256-bit `holder_seed`) for *optional* paper/cold-storage kits, paired with mandatory **on-chain commitment check** on restore. SLIP-39 is best deferred as an optional V2 high-value publisher feature.

### 3.4 OS Passkeys / WebAuthn PRF Extension & Platform Recovery Keys
- **Specs & Docs:** [W3C WebAuthn Level 3 — PRF Extension (§10.1.4)](https://w3c.github.io/webauthn/#prf-extension), [Apple — Set up a recovery key for your Apple Account](https://support.apple.com/en-us/109345), [Microsoft — Finding your BitLocker recovery key](https://support.microsoft.com/en-us/windows/finding-your-bitlocker-recovery-key-in-windows-6b71ad27-0b89-ea08-f143-056f5ab347d6)
- **Mechanism:** WebAuthn `prf` derives a deterministic 32-byte symmetric key from a hardware/platform passkey + salt, allowing E2EE vault unlocking without a master password. Platform ecosystems (Apple iCloud Keychain 28-char Recovery Key, Google Password Manager PIN, Windows BitLocker 48-digit key) back up platform-synced credentials to vendor clouds.
- **Cross-OS Portability Gaps (Critical for ChainTorrent):**
  1. **Linux gap:** Linux has no universal native platform passkey store equivalent to iCloud Keychain or Windows Hello; WebAuthn PRF on Linux requires a browser + external FIDO2 USB key (e.g., YubiKey).
  2. **Windows/macOS/Linux migration failure:** A developer moving from macOS (iCloud Keychain) to Linux or Windows cannot use iCloud Keychain's platform passkey or Apple's 28-char Recovery Key. Worse, cross-device hybrid QR passkey flows frequently **drop** the `prf` extension output.
  3. **Headless CLI / SSH incompatibility:** `apps/cli` (`npx chaintorrent` on remote/headless Linux or CI/devboxes) has no browser WebAuthn host.
  4. **Vendor & third-party passkey manager bottleneck:** If a user's passkey is intercepted by a manager that lacks PRF support, decryption fails completely with no fallback; deleting the passkey causes irrevocable key loss.
- **ChainTorrent Fit:** **Unsuitable as the primary `IW-05` recovery mechanism.** Hardware security keys (`WrappingKeyProtectionKind::HardwareSecurityModule` / FIDO2 `hmac-secret`) can be offered later as an *optional* wrapping factor, never as the sole cross-OS recovery path.

### 3.5 Encrypted Local Recovery Bundles vs. Server-Assisted HSM/TEE-PIN (Signal SVR2)
- **Specs & Docs:**
  - [RFC 9106 — Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106)
  - [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
  - [Ethereum Web3 Secret Storage Definition (Keystore V3)](https://ethereum.org/en/developers/docs/data-structures-and-encoding/web3-secret-storage/)
  - [Bitwarden — Encrypted Exports (Password-Protected JSON)](https://bitwarden.com/help/encrypted-export/)
  - [KeePassXC User Guide (KDBX 4 / Argon2id)](https://keepassxc.org/docs/KeePassXC_UserGuide)
  - [Signal — Technology Preview: Secure Value Recovery](https://signal.org/blog/secure-value-recovery/) & [signalapp/SecureValueRecovery2](https://github.com/signalapp/SecureValueRecovery2)
- **Encrypted Local Recovery Bundles (Argon2id + AEAD JSON):**
  - **Mechanism:** Wraps `holder_seed` (and optional `publisher_derivation_seed`) inside a portable, additive-versioned JSON file using **Argon2id** (`RFC 9106`, OWASP-compliant memory-hard parameters, e.g., $m \ge 64\text{ MiB}$, $t \ge 3$, $p = 1$ or tuned to ~300–500 ms on target desktop) to derive a 256-bit wrapping key, then encrypts the secret payload with **AES-256-GCM** (already available in ChainTorrent via `at-rest-cipher-port` / `adapter-at-rest-cipher-aes-gcm`) binding all cleartext header metadata (`bundle_version`, `principal_id`, `signing_scheme`, `handshake_commitment`, `pq_anchor_commitment`, `kdf_params`) as **AAD**.
  - **Improvements over legacy Ethereum Keystore V3:** Replaces `AES-128-CTR` + `Keccak-256` MAC + `scrypt`/`PBKDF2` with NIST Category-5 `AES-256-GCM` + `Argon2id` (`RFC 9106`), and authenticates `principal_id` + `pq_anchor_commitment` in AAD so tampered metadata or wrong-identity imports fail closed before custody writes.
  - **Developer UX:** Familiar to developers (like SSH keys, `.kdbx`, Bitwarden password-protected JSON, or `cast wallet` keystores), trivially stored in a developer's existing password manager (1Password, Bitwarden, KeePassXC), encrypted USB drive, or offline backup—without ChainTorrent operating any cloud server.
- **Server-Assisted HSM/TEE-PIN Recovery (Signal SVR2):**
  - **Mechanism:** Uses a 4+ digit PIN rate-limited by a remote cluster of Intel SGX / hardware enclaves to prevent offline brute-force while keeping the server blind to the PIN.
  - **ChainTorrent Fit:** **Disqualified for MVP.** Violates `PCN-PROTOCOL-NOT-PLATFORM` (mandates operating a centralized enclave cluster), conflicts with ChainTorrent's explicit constraint against proprietary TEE dependencies ([docs/planning/concept.md](file:///i:/Coding/ChainTorrent/docs/planning/concept.md)), and creates a central availability/censorship choke point.

---

## 4. ChainTorrent-Specific UX Failure Modes & Mitigations

| Failure Mode | Why It Happens in ChainTorrent | Required Mitigation |
| --- | --- | --- |
| **1. Silent New-Principal Creation (`IW-05`)** | A user installs ChainTorrent on a fresh machine or wiped OS profile, clicks through onboarding, and unknowingly generates a brand-new `holder_seed` and on-chain identity instead of restoring their existing principal—orphaning paid/free entitlements and publisher authority. | **Two-branch fresh-profile gate + Pre-flight commitment check:** First run in default mode explicitly asks *"New to ChainTorrent (Create identity)"* vs. *"Restore existing identity"*. During restore, the client derives `(principal_id, handshake_commitment, pq_anchor_commitment)` from the recovered `holder_seed`, verifies exact match against the bundle's AAD metadata **and** queries the 2-of-3 `chain-port` quorum view for existing on-chain bindings before invoking `RecoverRootFromHolderSeed`. Any mismatch fails closed with a clear choice: abort, retry, or explicitly confirm `CustodyRecoveryMode::ExplicitRotation` (which requires `ML-DSA-87` `RotationGuardedMlDsa87`). |
| **2. Lost Backup / Skipped Onboarding Backup** | Developers skip backup prompts during `npx chaintorrent` (`SI-19`) and later lose their laptop, losing `holder_seed` permanently (`PCN-KEY-CUSTODY`). | **Progressive backup prompting + verifiable status:** Cache-only mode (`SI-20`) creates no identity and never prompts. Default mode creates the identity silently, shows a non-blocking *"Identity not yet backed up"* badge in CLI/Tauri/VS Code, and triggers a **blocking** backup ceremony (with round-trip verification) before any high-stakes action: explicit publishing (`PC-01`), maintainer claim (`PC-03`), paid entitlement acquisition (`RO-02`), or pairing a `Reader` device (`IW-05`). |
| **3. Stale or Revoked Device Attempting Recovery** | A previously revoked `Reader` or old `Root` device tries to resume or re-pair, or a user tries to restore a `Root` backup onto a `Reader`-configured profile. | `custody-port` already enforces `DeviceRole::Root` confinement (`RootOnlyOperationRefusedOnReader`). On restore, the UX explicitly labels the machine as a **`Root` device**, warns that `holder_seed` will be stored in this machine's OS keystore (`OsNativeKeystore`), and offers to revoke stale/lost device signers via `LC-13` signed intents immediately after `RecoverRootFromHolderSeed` completes. |
| **4. Compromised Passphrase or Unencrypted Kit Leak** | User picks a weak passphrase for an encrypted bundle or leaves an unencrypted Recovery Kit PDF in `~/Downloads` or cloud sync. | Enforce minimum passphrase entropy (e.g., $\ge 12$ chars / zxcvbn-style strength meter or generated 6-word diceware passphrase) + memory-hard `Argon2id` (`RFC 9106`). Never write an unencrypted Recovery Kit file by default; if the user explicitly prints/saves an offline kit, display an `XA-02` local-presence warning, exclude it from `ST-04` settings exports and `RO-03`/`AS-20` diagnostics, and zeroize in-memory buffers (`CR-07`). |
| **5. Cross-OS Transfer (e.g., macOS → Linux / Windows)** | OS keystores (`macos-keychain`, `windows-dpapi`, `linux-secret-service`) are non-portable across operating systems. | Recovery artifacts are 100% OS-agnostic: canonical UTF-8 JSON (Argon2id + AES-256-GCM) and/or standard checksummed text/QR phrase. On the destination OS, `RecoverRootFromHolderSeed` re-wraps `holder_seed` into the destination's native `credential-store-port` adapter and restores entitlement envelopes from chain history (`chain_recovered_envelopes`, `IW-05`, `CD-04`). |
| **6. Headless CLI, VS Code & Accessibility (`IC-10`, `ST-05`, `XA-02`)** | QR codes or graphical PDFs fail for screen-reader users or SSH/headless CLI sessions; conversely, raw CLI prompts are intimidating in VS Code. | Every recovery ceremony shares one Rust workflow library behind `apps/daemon` + `apps/cli` + `apps/desktop` + `shells/vscode-extension`: keyboard-navigable, ARIA-labeled forms with high-contrast monospace text in Tauri/VS Code (`IC-10`), interactive hidden-echo TTY prompts + file-path flags (never `--passphrase` CLI args that leak to `ps`/shell history, `CR-07`) in CLI, and `XA-02` daemon-owned local-presence confirmation for export/restore. |

---

## 5. Owner Decision Options

### Option A — Checksummed Offline Recovery Phrase + Printable Recovery Kit (Zero-Passphrase Self-Sovereign Baseline)

- **UX Flow:**
  - **Backup:** Displays a 24-word checksummed mnemonic (BIP-39-style 256-bit entropy + 8-bit checksum) or grouped Bech32m Recovery Key, plus an optional printable HTML/PDF Recovery Kit carrying `principal_id`, `pq_anchor_commitment` short fingerprint, and a QR code. User confirms 3 randomly selected words to mark backup verified.
  - **Restore:** Fresh profile presents *"Create new identity"* vs. *"Restore existing identity"*. User enters the 24 words (or scans QR / pastes Recovery Key) + optional known `principal_id` (or lets the client derive `principal_id` and look up existing on-chain bindings via 2-of-3 quorum `chain-port` to display *"Found existing identity `0x...` with N entitlements — confirm restore?"*). Calls `RecoverRootFromHolderSeed`.
- **Security Trade-offs:**
  - *Pros:* Zero risk of forgotten passphrase; immune to offline KDF parameter obsolescence; simplest cryptographic implementation (no Argon2id crate needed).
  - *Cons:* **Bearer secret**—anyone who photographs the screen, finds the printout, or reads a saved PDF steals `holder_seed` immediately. High transcription friction for developers who prefer saving an encrypted file in 1Password/Bitwarden/KeePassXC.
- **Compatibility with `custody-port` & Milestone `#16a` (`adapter-custody-keyring`):**
  - 100% compatible with existing `ICustodyPort::invoke` (`RecoverRootFromHolderSeed`). Zero changes to `custody-port` or Milestone `#16a` (`adapter-custody-keyring`).
  - Downstream impact: Adds a small pure-Rust encoding/verification helper in `apps/{cli,desktop}` and `shells/vscode-extension` (or a thin recovery-ceremony module in `concrete-identity-stage` / `apps/daemon`).

---

### Option B — Portable Encrypted Recovery Bundle (`Argon2id` + `AES-256-GCM` JSON) + Optional Printable Offline Recovery Kit, with Progressive Triggering *(Recommended)*

- **UX Flow:**
  - **Onboarding (`SI-19` / `SI-20`):**
    - *Cache-only mode:* No identity created; zero recovery UX.
    - *Default mode (fresh profile):* Explicit first-screen choice: **"Create new local identity"** vs. **"Restore existing identity"**. If creating new, onboarding completes immediately without blocking on a 24-word quiz; status surfaces show *"Recovery backup recommended"*.
    - *Progressive enforcement:* Before the first high-value action (explicit publish `PC-01`, maintainer claim `PC-03`, paid acquisition `RO-02`, or `Reader` pairing `IW-05`), or whenever the user clicks *"Back up identity"*, the daemon-owned `XA-02` presence surface runs the backup ceremony.
  - **Backup (Primary Path — Portable Encrypted Bundle):**
    1. User chooses a strong passphrase (or accepts a locally generated 6-word passphrase) via hidden-echo TTY / Tauri / VS Code prompt.
    2. Client writes an additive-versioned `.ctrecovery.json` bundle:
       - **Cleartext metadata (authenticated as AEAD AAD):** `bundle_version: "v1"`, `principal_id`, `principal_id_form`, `signing_scheme`, `handshake_commitment`, `pq_anchor_commitment`, `kdf: "argon2id"` (`RFC 9106` params + 32-byte salt), `cipher: "aes-256-gcm"` (12-byte nonce), `created_at_utc`.
       - **Ciphertext:** `holder_seed` + optional `publisher_derivation_seed`.
    3. Client runs a fast **setup-time verification**: re-opens the saved bundle in memory with the user's passphrase, confirms derived commitments match, and zeroizes transient buffers (`CR-07`).
  - **Backup (Optional Secondary Path — Printable Offline Recovery Kit):**
    - User can optionally generate a printable HTML/PDF (or CLI plain-text) **Emergency Kit** containing `principal_id`, `pq_anchor_commitment` fingerprint, a checksummed 24-word/Bech32m Recovery Key (or instructions referencing the `.ctrecovery.json` file + analog write-in box for the passphrase), and QR code.
  - **Restore (Fresh `Root` Profile):**
    1. User selects **"Restore existing identity"** and provides `.ctrecovery.json` (or enters the optional Offline Recovery Key).
    2. Client validates the bundle schema/AAD, prompts for passphrase (via `XA-02` local-presence surface), decrypts `holder_seed` into `SecretWrapper`, and derives `(principal_id, handshake_commitment, pq_anchor_commitment)`.
    3. **Pre-flight commitment check:** Verifies derived values match the bundle's AAD metadata **and** queries 2-of-3 `chain-port` quorum for the on-chain account state and archive entitlement envelopes (`chain_recovered_envelopes`).
       - *Match found:* Displays *"Verified on-chain identity `<principal_id>` (N entitlements found)"* and invokes `RecoverRootFromHolderSeed` with `CustodyRecoveryMode::PreserveBindings`.
       - *No on-chain binding yet (pre-binding backup):* Explicitly warns *"No on-chain binding found yet for `<principal_id>`"* and requires explicit confirmation so a typo/wrong network never silently forks identity.
       - *Explicit rotation requested:* Enforces `CustodyRecoveryMode::ExplicitRotation` with `ML-DSA-87` `RotationGuardedMlDsa87` check (`LC-01`, `IW-05`).
- **Security Trade-offs:**
  - *Pros:* Defense-in-depth (stolen `.ctrecovery.json` without passphrase is protected by memory-hard `Argon2id` + `AES-256-GCM`; fits naturally into developer password managers like 1Password/Bitwarden/KeePassXC); AAD metadata eliminates silent new-principal creation; 100% OS-agnostic and server-free; low onboarding friction (`SI-19`).
  - *Cons:* Requires adding one audited, zero-advisory lockfile-pinned `argon2` crate (`NF-M13`) and a small coverage-guided fuzz target for `.ctrecovery.json` intake (`XA-01`, `fuzz.md`). Users who forget their passphrase *and* skipped the optional offline kit cannot decrypt the bundle (mitigated by setup-time verification and the optional printable kit with write-in passphrase box).
- **Compatibility with `custody-port` & Milestone `#16a` (`adapter-custody-keyring`):**
  - **Zero changes to `custody-port` or Milestone `#16a` (`adapter-custody-keyring`).** `adapter-custody-keyring` remains strictly focused on OS-keystore-wrapped custody blobs and `ICustodyPort::invoke` (`RecoverRootFromHolderSeed`).
  - **Downstream impact:** One small, additive-versioned recovery-bundle codec module (with `fuzz/` target) wired in `apps/daemon` / `concrete-identity-stage`, exposed identically through `apps/cli` (`chaintorrent identity backup|restore`), `apps/desktop` (Tauri), and `shells/vscode-extension`. Explicitly separated from `ST-04` settings exports (`settings-catalogue` continues exporting zero secrets).

---

### Option C — Passkey / WebAuthn PRF-Wrapped Local Bundle + SLIP-39 Shamir Threshold Backup

- **UX Flow:**
  - **Backup:** Wraps `holder_seed` using a platform/roaming WebAuthn PRF passkey (e.g., Touch ID / Windows Hello / YubiKey) for daily convenience, plus requires generating a 2-of-3 SLIP-39 Shamir Backup (3 × 20-word shares = 60 words) for disaster recovery when the passkey is lost or when moving to Linux/headless CLI.
  - **Restore:** Attempts WebAuthn PRF unwrap if on a compatible browser/OS/YubiKey; otherwise falls back to entering 2 of 3 SLIP-39 20-word shares with `RS1024` checksum validation before calling `RecoverRootFromHolderSeed`.
- **Security Trade-offs:**
  - *Pros:* Hardware-backed passwordless unlock where supported; no single physical point of failure (2-of-3 geographic share distribution); strong `RS1024` error detection.
  - *Cons:* **Severe cross-OS & CLI parity gaps** (Linux lacks native platform passkeys; headless CLI/SSH has no WebAuthn host; hybrid QR passkey flows drop PRF). **Severe UX friction** (60-word transcription burden causes high user abandonment and conflicts with `SI-19`). Adds significant third-party FIDO2/CTAP2 + SLIP-39 dependency surface (`NF-M13`, `R-04`).
- **Compatibility with `custody-port` & Milestone `#16a` (`adapter-custody-keyring`):**
  - Compatible with `RecoverRootFromHolderSeed`, but would require adding FIDO2/WebAuthn host bridges across Tauri, VS Code, and CLI plus a SLIP-39 codec, significantly expanding MVP scope and platform-matrix risk (`R-04`).

---

## 6. Reasoned Recommendation

**Select Option B as the MVP default for `IW-05`**, while preserving a clean additive seam for optional V2 enhancements (SLIP-39 threshold shares and FIDO2 `hmac-secret` hardware-key wrapping under `WrappingKeyProtectionKind::HardwareSecurityModule`):

1. **Best alignment with ChainTorrent's target persona:** Individual JavaScript developers (`npx chaintorrent` / VS Code) already use password managers and local encrypted key files; a portable `.ctrecovery.json` bundle (Argon2id + AES-256-GCM) with progressive prompting meets `SI-19` without forcing a 24- or 60-word paper quiz during first install.
2. **Strict protocol compliance:** Zero central server (`PCN-PROTOCOL-NOT-PLATFORM`), zero secrets in logs or `ST-04` settings exports (`CR-07`, `AS-20`), `XA-02` local-presence confirmation (`ST-05`), and full `ML-DSA-87` `ExplicitRotation` support (`LC-01`, `IW-05`).
3. **Zero rework on `custody-port` or Milestone `#16a`:** `adapter-custody-keyring` implements `RecoverRootFromHolderSeed` as already refined and committed; the Option B recovery-bundle codec and ceremony live cleanly in the downstream identity-workflow and app/shell layers, with a dedicated coverage-guided fuzz target for untrusted `.ctrecovery.json` intake.

---

## 7. References

- **Local ChainTorrent Sources:**
  - [packages/custody-port/src/declaration/mod.rs](file:///i:/Coding/ChainTorrent/packages/custody-port/src/declaration/mod.rs) — `CustodyOperationKind::RecoverRootFromHolderSeed`, `CustodyRecoveryMode`, `DeviceRole`, `WrappingKeyProtectionKind`, `CustodyUserPresenceMode`
  - [packages/custody-port/src/port/mod.rs](file:///i:/Coding/ChainTorrent/packages/custody-port/src/port/mod.rs) — `ICustodyPort`, `RecoverRootFromHolderSeedRequest`, `RecoverRootFromHolderSeedResponse`
  - [docs/planning/technical-requirements/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md](file:///i:/Coding/ChainTorrent/docs/planning/technical-requirements/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md) — Milestone `#16a` boundary and `IW-05` open gate
  - [docs/research/MVP Application Requirements.md](file:///i:/Coding/ChainTorrent/docs/research/MVP%20Application%20Requirements.md) — `IW-02`, `IW-04`, `IW-05`, `SI-11`, `SI-19`, `SI-20`, `CR-07`, `ST-04`, `ST-05`, `IC-10`, `XA-02`, `AS-20`
  - [docs/planning/concept.md](file:///i:/Coding/ChainTorrent/docs/planning/concept.md) — `PCN-KEY-CUSTODY`, `PCN-PROTOCOL-NOT-PLATFORM`, `PCN-CACHE-ONLY-MODE`
- **External Standards & Comparables:**
  - Matrix Client-Server API Specification (Secret Storage / SSSS): https://spec.matrix.org/latest/client-server-api/#secret-storage
  - 1Password Emergency Kit Documentation: https://support.1password.com/emergency-kit/
  - Proton Account Recovery Methods & Recovery Kit: https://proton.me/support/set-account-recovery-methods
  - BIP-0039 (Mnemonic code for generating deterministic keys): https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
  - SLIP-0039 (Shamir's Secret-Sharing for Mnemonic Codes): https://github.com/satoshilabs/slips/blob/master/slip-0039.md
  - W3C WebAuthn Level 3 — PRF Extension: https://w3c.github.io/webauthn/#prf-extension
  - RFC 9106 (Argon2 Memory-Hard Function): https://www.rfc-editor.org/rfc/rfc9106
  - OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
  - Ethereum Web3 Secret Storage Definition (Keystore V3): https://ethereum.org/en/developers/docs/data-structures-and-encoding/web3-secret-storage/
  - Bitwarden Password-Protected Encrypted JSON Exports: https://bitwarden.com/help/encrypted-export/
  - KeePassXC User Guide (KDBX 4 / Argon2id): https://keepassxc.org/docs/KeePassXC_UserGuide
  - Signal Secure Value Recovery (SVR / SVR2): https://signal.org/blog/secure-value-recovery/ and https://github.com/signalapp/SecureValueRecovery2
  - Apple Account Recovery Key: https://support.apple.com/en-us/109345
  - Microsoft BitLocker Recovery Key: https://support.microsoft.com/en-us/windows/finding-your-bitlocker-recovery-key-in-windows-6b71ad27-0b89-ea08-f143-056f5ab347d6
