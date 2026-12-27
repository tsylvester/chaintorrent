# Primary-Source Capture: Committed `custody-port`, `ipc-port`, and Milestone `#16a` (`adapter-custody-keyring`) Zero-Churn Compatibility Audit (`R-PORT-COMPAT`)

- **Research area / question:** `root-custody-recovery-ux` / `Q-CROSS-SURFACE-UX-PRESENCE-AND-HYGIENE` (Step 7)
- **Capture date:** 2026-12-27
- **Evidence level:** **reviewed** (verified directly from committed repository planning and contract captures under `docs/`).
- **Sources Examined:**
  - `docs/planning/technical-requirements/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md` (Milestone `#16a` boundary and `IW-05` open gate)
  - `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` (`custody-port`, `ipc-port`, `identity-stage-port`, `credential-store-port`)
  - `docs/planning/technical-requirements/host-ipc-cas-package-host-and-upstream-ingest-adapters.md` (`adapter-ipc-unix-socket`, `adapter-ipc-named-pipe`, `adapter-credential-store-*`)
  - `docs/planning/technical-requirements.md` (`# APIs` daemon IPC surface, `# Settings service and catalogue`, `# Proposed File Tree`)
  - `docs/research/MVP Application Requirements.md` (`IW-02`, `IW-04`, `IW-05`, `IC-10`, `ST-04`, `ST-05`, `CR-07`, `XA-01`, `XA-02`, `XA-04`, `XA-09`, `AS-20`)
  - `docs/research/papers/rcr-fsm-custody-and-identity-stage-contracts.md` (verified capture of committed `packages/custody-port/src/{declaration,port,reconcile}/mod.rs` and `packages/identity-stage-port/`)

---

## 1. Committed Contracts Checked

1. **`ICustodyPort` (`custody-port`) Operations & Types:**
   - `CustodyOperationKind::RecoverRootFromHolderSeed` (`7_u8`): `DeviceRole::Root`-only, `Compensable` (`MayFollowProvisionalEffect`), taking `RecoverRootFromHolderSeedRequest` (`recovery_mode: CustodyRecoveryMode::{PreserveBindings, ExplicitRotation}`, `holder_seed: SecretWrapper`, `publisher_derivation_seed: Option<SecretWrapper>`, `expected_principal`, `signing_scheme`, `expected_handshake_commitment`, `expected_pq_anchor_commitment`, `target_envelope_algebras`, `chain_recovered_envelopes` capped at `MAX_CUSTODY_RECOVERY_ENVELOPES = 256`).
   - `CustodyOperationKind::PersistEntitlementEnvelope` (`4_u8`): `Compensable` (`PreEffectOnly`), shared `Root`/`Reader`, persists individual recovered entitlement envelopes.
   - `CustodyOperationKind::ReadCustodiedMaterial` (`9_u8`): `ReadOnlyNoIrreversibleEffect`, enforces `DeviceRole::Root` confinement on `CustodyRecordKind::{HolderSeed (1), PublisherDerivationSeed (4)}` and returns `SecretWrapper`.
   - `CustodyUserPresenceMode`: already admits `InteractiveDaemonConfirmation` and `KeystoreAndDaemonPrompt` (`IW-02`).
   - `WrappingKeyProtectionKind`: already admits `OsNativeKeystore` and `HardwareSecurityModule` (`IW-02`).
   - `CustodyError::into_unconsumed_inputs`: returns `holder_seed` and `publisher_derivation_seed` by move on `ValueRefusal`/`PreEffectFailure` without copying raw bytes.
2. **Milestone `#16a` (`adapter-custody-keyring`):**
   - Explicitly scoped to implementing committed `ICustodyPort` (`RecoverRootFromHolderSeed`, `ReadCustodiedMaterial`, `PersistEntitlementEnvelope`, `PurgeRevokedDeviceCustody`, etc.) over `credential-store-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `entropy-port`, `kdf-port`, `signature-port`, and `chain-port`, with zero user-facing recovery UX ceremony or bundle codec inside Milestone `#16a`.
3. **`ipc-port` & `adapter-ipc-{unix-socket,named-pipe}`:**
   - Already declares `IIpcPort` with pre-parse frame size ceilings, OS peer-credential / token-file control-principal auth, `entropy-port/call` single-use presence nonces, presence TTL, and daemon-owned `XA-02` confirmation (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
   - `docs/planning/technical-requirements.md` `# APIs` already lists `identity.create`, `identity.import`, `identity.export`, `identity.rotatePqCommitment`, and `device.pair` under **Control principal + interactive `XA-02` local presence**, distinct from secret-free `settings.export` (`ST-04`).

---

## 2. Zero-Churn Verdict & Flagged Edge Cases

- **Verdict:** **ZERO `custody-port` API churn and ZERO Milestone `#16a` (`adapter-custody-keyring`) API churn are required** to deliver the full cross-OS, cross-surface, `IC-10`-accessible, `XA-02`-gated recovery UX ceremony (`R-PORT-COMPAT` satisfied cleanly).
- **Four Downstream Edge Cases Explicitly Flagged (Zero Port Signature Change Needed):**
  1. **Edge Case 1 — Backup Export via `ReadCustodiedMaterial` (`9_u8`):** Exporting `holder_seed` (and optional `publisher_derivation_seed`) to build a recovery bundle uses the already-committed `ReadCustodiedMaterial` operation on `DeviceRole::Root`. **Conformance check for Milestone `#16a`:** `adapter-custody-keyring/adapter` MUST enforce `DeviceRole::Root` confinement and `CustodyUserPresenceMode` policy on `ReadCustodiedMaterial` for `HolderSeed`/`PublisherDerivationSeed`, returning `SecretWrapper` solely to the daemon's recovery workflow (never to `settings.export` `ST-04` or untrusted IPC callers).
  2. **Edge Case 2 — Identities Holding `> 256` Entitlements (`MAX_CUSTODY_RECOVERY_ENVELOPES = 256`):** `RecoverRootFromHolderSeedRequest::chain_recovered_envelopes` caps each call at `256` envelopes. The shared Rust recovery workflow (`apps/daemon` / `concrete-identity-stage`) handles `> 256` recovered envelopes without changing `custody-port` by passing the first `<= 256` envelopes to `RecoverRootFromHolderSeed` and persisting subsequent chunks via already-committed `PersistEntitlementEnvelope` (`4_u8`), reporting deterministic batch progress over `ipc-port` (`aria-live="polite"` in UI / stderr progress in CLI) without exceeding `ipc-port` call deadlines.
  3. **Edge Case 3 — `ipc-port` Presence-Challenge Lifecycle vs. Long-Running Ceremony Steps (`Argon2id` + 2-of-3 Quorum + User Passphrase Entry):** `adapter-ipc-{unix-socket,named-pipe}` enforces a bounded `presence TTL` on `XA-02` nonces. Because entering a strong passphrase (or fetching 2-of-3 quorum archive envelopes) can take tens of seconds, the ceremony MUST issue the `XA-02` presence confirmation immediately before the privileged custody read (`ReadCustodiedMaterial` on backup) or privileged custody write (`RecoverRootFromHolderSeed` on restore) — NOT before slow user file-selection or network archive sync — so valid human ceremonies never spuriously expire their `XA-02` nonce TTL.
  4. **Edge Case 4 — Secret Transport Across `ipc-port` for Headless CLI vs. Desktop GUI:** On desktop (`apps/desktop` Tauri and `shells/vscode-extension`), `apps/daemon` owns BOTH the `XA-02` OS-presence prompt AND the native Rust passphrase dialog, so **zero secrets cross `ipc-port` or enter TypeScript/JS webview memory**. On headless/SSH (`apps/cli` with no GUI display), `apps/cli` reads the passphrase via hidden-echo `/dev/tty` (or `--passphrase-fd`) into `Zeroizing<Vec<u8>>` and transmits it only over the authenticated local-only `ipc-port` channel (`SecretWrapper`-framed, never logged in `tracing` spans/events, `CR-07`), while `apps/daemon` still enforces `XA-02` OS re-authentication (Polkit `pkttyagent` / PAM / OS keychain unlock) before executing `ReadCustodiedMaterial` or `RecoverRootFromHolderSeed`.
