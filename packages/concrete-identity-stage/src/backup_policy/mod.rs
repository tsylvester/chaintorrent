//! Deterministic four-state `BackupStatus` (`NotApplicableCacheOnly`, `Unbacked`, `StaleNeedsRebackup`, `Verified`), four-tier progressive gate evaluator (`Tier0CacheOnlySilence` `SI-20` silence; `Tier1NonBlockingReminder` installs and async First Finder; `Tier2BlockingVerified` `PC-01`+publisher seed, `PC-03`, `RO-02`, `LC-05` paid resale, `IW-05` `Reader` pairing, `IW-06`/`LC-01` rotation; `Tier3ExplicitRemovalConfirm` `SI-18` explicit removal), explicit two-branch fresh-profile onboarding gate, and mandatory four-phase zero-plaintext setup round-trip verification producing principal-bound `BackupVerificationReceipt` `v1` for `ST-04` `Configuration` + `RecoveryConfirmation` consent persistence.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::error`], [`crate::recovery_bundle`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::compatibility_suite`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`pairing_stage_port::port`], [`pairing_stage_port::acceptance`], [`pairing_stage_port::call`], [`wallet_port::declaration`], [`wallet_port::error`], [`wallet_port::port`], [`wallet_port::acceptance`], [`wallet_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//!
//! This in-process backup-policy folder sits above [`crate::settings`], [`crate::error`], and [`crate::recovery_bundle`] inside `concrete-identity-stage` with zero sibling-concrete, peer-stage, OS-filesystem, `settings-catalogue`, `tracing`, or `telemetry-capture` dependencies, measures and reports zero durations, and exposes zero third-party vendor types (keeping `serde_json`, `subtle`, and `zeroize` strictly private).
//! Rationale: `concrete-identity-stage` does not depend on `settings-catalogue` or `storage-port`, so `backup_policy` produces and validates the secret-free, principal-bound `BackupVerificationReceipt` (`v1`) canonical JSON and `RecoveryConfirmationPersistencePayload` (`consent_item_name = "recovery_confirmation"`, `shown_at_install = false`) for `apps/daemon` composition roots to persist atomically into `ST-04` `Configuration` and `consent_trace`.
//! Rationale: `backup_policy` does not carry a direct `kdf-port` edge in the workspace dependency graph, so `verify_backup_round_trip` receives an injected `&'a dyn IRecoveryBundleUnsealer` collaborator (implemented by outer callers such as `concrete` or `apps/daemon` over `unseal_recovery_bundle` from [`crate::recovery_bundle`]) while invoking `parse_and_admit_recovery_bundle_json`, `verify_bundle_provenance_pre_kdf`, `call_hashing`, and `call_custody` (`ReadCustodiedMaterial` on `DeviceRole::Root`) directly.
//! Every secret seed, freshly re-entered passphrase, or recovery key stays confined inside zeroize-on-drop `SecretWrapper` ([`boundary_wrappers::secret_wrapper`]) and is scrubbed immediately after constant-time comparison (`CR-07`), while `XA-02` interactive local presence crosses the boundary exclusively as a move-only `SingleUseWrapper` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. }` from [`boundary_wrappers::single_use_wrapper`]) committed once on verified receipt emission.
//! Inner port failures preserve full error fidelity without losing opaque member sources: `HashingError` ([`hashing_port::error`]), `SignatureError` ([`signature_port::error`]), and `CustodyError` ([`custody_port::error`]) box unchanged into `IdentityLifecycleError::{Hashing, Signature, Custody}`, while policy, gate, receipt, and round-trip refusals surface through `BackupPolicyRefusal` and `BackupVerificationPhase` in [`crate::error`].
//!
//! Requirements:
//! - `IW-05`
//! - `CR-07`
//! - `SI-11`
//! - `SI-14`
//! - `SI-15`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `ST-04`
//! - `XA-02`
//! - `PC-01`
//! - `PC-03`
//! - `RO-02`
//! - `LC-01`
//! - `LC-05`
//!
//! Architectural surface — bounds, domain tags, and consent constants:
//! - Secret-free `BackupVerificationReceipt` (`v1`) JSON admission ceilings (`ST-04`):
//!   - `MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES: usize = 4_096` (`4 KiB` pre-parse byte ceiling enclosing the flat secret-free `v1` receipt JSON with headroom while blocking oversized untrusted input).
//!   - `MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH: usize = 2` (container nesting ceiling enclosing the flat top-level JSON object).
//!   - `MAX_BACKUP_VERIFICATION_RECEIPT_JSON_KEY_COUNT: usize = 16` (visited key ceiling enclosing all `8` receipt fields).
//! - Domain separation and `ST-04`/`SI-19` consent constants:
//!   - `BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG: &[u8] = b"CT-BACKUP-RECEIPT-FINGERPRINT-V1"` (non-empty `hashing-port` `DomainSeparated` tag isolating canonical `.ctrecovery.json` bundle fingerprints stored inside `BackupVerificationReceipt`).
//!   - `RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME: &str = "recovery_confirmation"` (canonical `ConsentItemIdentifier::RecoveryConfirmation` spelling for `consent_trace` persistence) and `RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL: bool = false` (enforcing `SI-11` and `SI-19` non-blocking first-run installation).
//!   - Reuses `BYTES64_IDENTIFIER_BYTES` (`64`) and `EVM_PRINCIPAL_ID_BYTES` (`20`) from [`protocol_products::deployment_identity`], `HOLDER_SEED_BYTES` (`32`) and `PUBLISHER_DERIVATION_SEED_BYTES` (`32`) from [`crate::recovery_bundle`], and `BYTES64_DIGEST_BYTE_LENGTH` (`64`) from [`hashing_port::declaration`].
//!
//! Architectural surface — closed identifiers, status/gate records, receipt codec, and round-trip verification:
//! - Closed boundary-admitted identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero shared prefix/suffix), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str`, and fallible `try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal>` (delegated by `TryFrom<&str>`):
//!   - `BackupStalenessReason` (`PqAnchorRotated` at `1_u8` `"pq_anchor_rotated"`, `PublisherSeedAdded` at `2_u8` `"publisher_seed_added"`).
//!   - `BackupStatusKind` (`NotApplicableCacheOnly` at `1_u8` `"not_applicable_cache_only"`, `Unbacked` at `2_u8` `"unbacked"`, `StaleNeedsRebackup` at `3_u8` `"stale_needs_rebackup"`, `Verified` at `4_u8` `"verified"`).
//!   - `BackupProfileMode` (`CacheOnly` at `1_u8` `"cache_only"`, `FullNetworked` at `2_u8` `"full_networked"`, modeling `SI-20` `PCN-CACHE-ONLY-MODE` isolation vs `FullNetworked` custody).
//!   - `ProgressiveGateTier` (`Tier0CacheOnlySilence` at `1_u8` `"tier_0_cache_only_silence"`, `Tier1NonBlockingReminder` at `2_u8` `"tier_1_non_blocking_reminder"`, `Tier2BlockingVerified` at `3_u8` `"tier_2_blocking_verified"`, `Tier3ExplicitRemovalConfirm` at `4_u8` `"tier_3_explicit_removal_confirm"`).
//!   - `ProgressiveGateAction` (`CacheOnlyOperation` at `1_u8`, `CreateDefaultLocalIdentity` at `2_u8`, `FreePackageInstall` at `3_u8`, `FreeGrantBatchAndPrefetch` at `4_u8`, `FirstFinderAsyncEscrowBootstrap` at `5_u8`, `ProfileModeSwitch` at `6_u8`, `VoluntarySeedingOrMaintenance` at `7_u8`, `ExplicitPublish` at `8_u8`, `MaintainerEscrowClaim` at `9_u8`, `PaidAcquisition` at `10_u8`, `PaidSecondaryResale` at `11_u8`, `ReaderDevicePairing` at `12_u8`, `AuthorityOrPqAnchorRotation` at `13_u8`, `ExplicitIdentityRemoval` at `14_u8`; canonical snake-case spellings matching variant names):
//!     Exposes `const fn tier(self) -> ProgressiveGateTier` and `const fn requires_publisher_derivation_seed_in_backup(self) -> bool` (`true` solely on `ExplicitPublish` per `PC-01`).
//!     Cross-port alignment: `ReaderDevicePairing` gates `Q17g` pairing ([`pairing_stage_port::declaration`]); `PaidAcquisition`, `PaidSecondaryResale`, and `AuthorityOrPqAnchorRotation` align with signing-only external wallets and authority rotation ([`wallet_port::declaration`]); and `ExplicitPublish` and `MaintainerEscrowClaim` align with explicit publisher and escrow identity bindings ([`identity_port::declaration`]).
//!   - `FreshProfileOnboardingChoice` (`CreateNewLocalIdentity` at `1_u8` `"create_new_local_identity"`, `RestoreExistingIdentity` at `2_u8` `"restore_existing_identity"`).
//!   - `BackupVerificationReceiptVersion` (`V1` at `1_u8` `"v1"`).
//!   - `BackupVerificationReceiptField` (`ReceiptVersion`, `PrincipalIdForm`, `PrincipalId`, `PqAnchorCommitment`, `BundleFingerprint`, `KdfProfile`, `IncludesPublisherDerivationSeed`, `VerifiedAtUtcSecs`; wire codes `1_u8..=8_u8`, exact snake-case JSON key spellings).
//! - Deterministic four-state status, lifecycle event, onboarding decision, and gate decision sums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`):
//!   - `BackupStatus` (`NotApplicableCacheOnly`, `Unbacked`, `StaleNeedsRebackup(BackupStalenessReason)`, `Verified`), exposing `const fn kind(self) -> BackupStatusKind`, `const fn is_verified(self) -> bool`, `const fn is_cache_only(self) -> bool`, and `const fn staleness_reason(self) -> Option<BackupStalenessReason>`.
//!   - `BackupLifecycleEvent` (`InstallOrReinstallPreserve`, `SwitchToCacheOnly`, `SwitchToFullNetworked`, `PqAnchorRotated`, `PublisherSeedAdded`, `RestoreCompleted { recovery_mode: CustodyRecoveryMode }` over [`custody_port::declaration`], `ExplicitIdentityRemoved`).
//!   - `FreshProfileOnboardingDecision` (`CacheOnlySilent`, `ProceedCreateNewLocalIdentity { show_backup_prompt_at_install: bool }`, `ProceedRestoreExistingIdentity`).
//!   - `ProgressiveGateDecision` (`AllowSilentCacheOnly`, `AllowNonBlocking { show_non_blocking_reminder: bool }`, `AllowVerified`, `AllowExplicitRemovalConfirmed { backup_status: BackupStatus, entitlement_count: u32, backup_escape_hatch_offered: bool }`).
//! - Principal-bound, secret-free `BackupVerificationReceipt` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; private validated fields; zero production `Default`; zero raw secrets or passphrases):
//!   - Fields: `receipt_version: BackupVerificationReceiptVersion`, `principal_id_form: PrincipalIdFormDescriptor` ([`protocol_products::deployment_identity`]), `principal_id_bytes: Vec<u8>` (`20` B non-zero on `EvmBytes20`, `64` B non-zero on `ProtocolBytes64`), `pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES]` (non-zero), `bundle_fingerprint: [u8; BYTES64_IDENTIFIER_BYTES]` (non-zero), `kdf_profile: RecoveryBundleKdfProfile` ([`crate::recovery_bundle`]), `includes_publisher_derivation_seed: bool`, and `verified_at_utc_secs: u64` (`> 0`).
//!   - Operations: `BackupVerificationReceipt::try_new(params: BackupVerificationReceiptConstructorParams) -> BackupVerificationReceiptReturn` (`Result<BackupVerificationReceipt, BackupPolicyRefusal>`), `to_canonical_json_bytes(&self) -> BackupReceiptJsonReturn` (`Result<Vec<u8>, BackupPolicyRefusal>`), `parse_and_admit_json(raw_json: &[u8]) -> BackupVerificationReceiptReturn`, `verify_principal_binding(&self, expected_form: PrincipalIdFormDescriptor, expected_principal_bytes: &[u8]) -> BackupPrincipalBindingCheckReturn` (`Result<(), BackupPolicyRefusal>`), and read-only accessors for every field.
//! - Secret-free `ST-04` + `RecoveryConfirmation` persistence payload:
//!   - `RecoveryConfirmationPersistencePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `{ pub receipt: BackupVerificationReceipt, pub receipt_canonical_json_bytes: Vec<u8>, pub consent_item_name: &'static str, pub shown_at_install: bool, pub xa02_presence_verified: bool }`).
//! - Collaborator trait, parameter/output structs, return aliases, and primary entrypoints:
//!   - `IRecoveryBundleUnsealer` (`Send + Sync`, `dyn`-compatible trait declaring fixed 3-arity `fn unseal(&self, params: RecoveryBundleUnsealerParams, payload: RecoveryBundleUnsealerPayload<'_>) -> RecoveryBundleUnsealReturn` over [`crate::recovery_bundle`], with `RecoveryBundleUnsealerParams { pub execution_key: ExecutionStageIdempotencyKey }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and form-descriptor-only `Debug` `RecoveryBundleUnsealerPayload<'a> { pub bundle: &'a AdmittedRecoveryBundle, pub unlock_secret: &'a RecoveryUnlockSecret }`).
//!   - `RoundTripVerificationDeps<'a>` (`{ pub hashing: &'a HashingCallDeps, pub signature: &'a SignatureCallDeps, pub custody: &'a CustodyCallDeps, pub unsealer: &'a dyn IRecoveryBundleUnsealer }`, holding strictly the collaborators invoked across the four verification phases).
//!   - `RoundTripVerificationParams<'a>` (`!Clone`, `!Copy`, form-descriptor-only `Debug`, carrying `pub profile_mode: BackupProfileMode`, `pub device_role: DeviceRole`, `pub custody_identifier: CustodyIdentifier`, `pub custody_plan_params: CustodyStagePlanParams`, `pub hashing_identifier: HashingIdentifier`, `pub execution_key: ExecutionStageIdempotencyKey`, `pub active_principal_form: PrincipalIdFormDescriptor`, `pub active_principal_bytes: &'a [u8]`, `pub active_pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES]`, `pub has_active_publisher_derivation_seed: bool`, `pub re_read_bundle_json_bytes: &'a [u8]`, `pub freshly_entered_unlock_secret: RecoveryUnlockSecret`, `pub presence_confirmation_nonce: SingleUseWrapper`, and `pub verified_at_utc_secs: u64`).
//!   - `RoundTripVerificationOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `{ pub status: BackupStatus, pub persistence_payload: RecoveryConfirmationPersistencePayload, pub presence_commit_receipt: SingleUseCommitReceipt, pub provenance_status: RecoveryBundleProvenanceStatus }`).
//!   - Direct two-arm return and `Send`-future aliases:
//!     - `DeriveBackupStatusParams<'a>` -> `pub fn derive_backup_status(params: DeriveBackupStatusParams<'_>) -> BackupStatus`
//!     - `pub fn transition_backup_status(current: BackupStatus, event: BackupLifecycleEvent) -> BackupStatus`
//!     - `FreshProfileOnboardingGateParams` -> `pub fn admit_fresh_profile_onboarding_gate(params: FreshProfileOnboardingGateParams) -> FreshProfileOnboardingReturn` (`Result<FreshProfileOnboardingDecision, BackupPolicyRefusal>`)
//!     - `EvaluateProgressiveGateParams` -> `pub fn evaluate_progressive_gate(params: EvaluateProgressiveGateParams) -> ProgressiveGateReturn` (`Result<ProgressiveGateDecision, BackupPolicyRefusal>`)
//!     - `RoundTripVerificationReturn = Result<RoundTripVerificationOutput, IdentityLifecycleError>` and `RoundTripVerificationFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = RoundTripVerificationReturn> + Send + 'a>>` -> `pub fn verify_backup_round_trip<'a>(deps: RoundTripVerificationDeps<'a>, params: RoundTripVerificationParams<'a>) -> RoundTripVerificationFuture<'a>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `BackupVerificationReceiptConstructorParams`, `BackupVerificationReceipt`, `RecoveryConfirmationPersistencePayload`, `RecoveryBundleUnsealerParams`, `RecoveryBundleUnsealerPayload` (taking handed `&'a AdmittedRecoveryBundle` and `&'a RecoveryUnlockSecret` ahead of `overrides`), `DeriveBackupStatusParams`, `FreshProfileOnboardingGateParams`, `EvaluateProgressiveGateParams`, `RoundTripVerificationParams`, and `RoundTripVerificationOutput`, plus an owned `StubRecoveryBundleUnsealer` implementing `IRecoveryBundleUnsealer` for deterministic test wiring (mocking zero imported symbols).
//!
//! Branches (canonical `Ord`, `ALL`, `name`, `wire_code`, and `try_from_name` across all closed backup-policy identifiers):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `BackupStalenessReason`, `BackupStatusKind`, `BackupProfileMode`, `ProgressiveGateTier`, `ProgressiveGateAction`, `FreshProfileOnboardingChoice`, `BackupVerificationReceiptVersion`, and `BackupVerificationReceiptField` is inspected across adjacent pairs and `BTreeSet` insertion, and `BackupStatus` values are compared across variants.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and nonzero `u8` `wire_code` order (`0_u8` reserved) and orders `BackupStatus` deterministically by variant then `BackupStalenessReason`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-POLICY-IDENTIFIER-SPELLING-AND-ADMIT`: Condition: any closed identifier variant is queried via `name(self)` / `wire_code(self)`, or boundary text `name` is admitted via `try_from_name(name)` / `TryFrom<&str>`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` and nonzero `u8` wire code; known spellings return `Ok(variant)`; unrecognized spellings fail closed with `BackupPolicyRefusal::ReceiptStaleOrMissing`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns canonical spelling/code, `Ok(variant)`, or `Err(BackupPolicyRefusal::ReceiptStaleOrMissing)`.
//!
//! Branches (`BackupStatus` and `ProgressiveGateAction` projections):
//! - `BRANCH-BACKUP-STATUS-PROJECTIONS`: Condition: `kind(self)`, `is_verified(self)`, `is_cache_only(self)`, or `staleness_reason(self)` is queried on any of the four `BackupStatus` variants.
//!   Decision: exhaustive `match` projects each variant onto its `BackupStatusKind`, boolean verified/cache-only flags, and `Option<BackupStalenessReason>` (`Some(reason)` solely on `StaleNeedsRebackup(reason)`).
//!   Dependency: none.
//!   Outcome: returns the exact projected status metadata.
//! - `BRANCH-GATE-ACTION-TIER-AND-PUBLISHER-SEED-PROJECTIONS`: Condition: `tier(self)` or `requires_publisher_derivation_seed_in_backup(self)` is queried on any of the `14` `ProgressiveGateAction` variants.
//!   Decision: exhaustive `match` maps `CacheOnlyOperation` to `Tier0CacheOnlySilence`, the `6` onboarding/install/First-Finder/mode-switch/maintenance actions to `Tier1NonBlockingReminder`, the `6` high-value/pairing/rotation actions (`ExplicitPublish`, `MaintainerEscrowClaim`, `PaidAcquisition`, `PaidSecondaryResale`, `ReaderDevicePairing`, `AuthorityOrPqAnchorRotation`) to `Tier2BlockingVerified`, and `ExplicitIdentityRemoval` to `Tier3ExplicitRemovalConfirm`; marks `requires_publisher_derivation_seed_in_backup` `true` solely on `ExplicitPublish` (`PC-01`).
//!   Dependency: none.
//!   Outcome: returns the exact `ProgressiveGateTier` and publisher-seed requirement flag.
//!
//! Branches (`BackupVerificationReceipt::try_new`, `to_canonical_json_bytes`, `parse_and_admit_json`, `verify_principal_binding`, and accessors):
//! - `BRANCH-RECEIPT-TRY-NEW-INVALID-PRINCIPAL-OR-WIDTH`: Condition: `params.principal_id_bytes.len()` disagrees with `params.principal_id_form` (`!= 20` on `EvmBytes20` or `!= 64` on `ProtocolBytes64`) or `params.principal_id_bytes` is all-zero.
//!   Decision: enforces principal-width and non-zero invariants ahead of receipt sealing (`ST-04`, `IW-05`).
//!   Dependency: `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(BackupPolicyRefusal::ReceiptPrincipalMismatch)`.
//! - `BRANCH-RECEIPT-TRY-NEW-ZERO-COMMITMENT-FINGERPRINT-OR-TIMESTAMP`: Condition: principal bytes are valid, and `params.pq_anchor_commitment == [0_u8; 64]`, `params.bundle_fingerprint == [0_u8; 64]`, or `params.verified_at_utc_secs == 0`.
//!   Decision: refuses zero-initialized commitments, bundle fingerprints, or timestamps fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::ReceiptPersistence })`.
//! - `BRANCH-RECEIPT-TRY-NEW-VALID-AND-ACCESSORS`: Condition: `receipt_version == V1`, principal width/non-zero checks pass, `pq_anchor_commitment` and `bundle_fingerprint` are non-zero, and `verified_at_utc_secs > 0`.
//!   Decision: seals all secret-free metadata into private `BackupVerificationReceipt` fields and exposes exact read-only accessors.
//!   Dependency: none.
//!   Outcome: returns `Ok(BackupVerificationReceipt)` and exact accessor values.
//! - `BRANCH-RECEIPT-CANONICAL-JSON-ROUNDTRIP-AND-REFUSALS`: Condition: `to_canonical_json_bytes(&self)` serializes a validated receipt, or `parse_and_admit_json(raw_json)` admits untrusted `ST-04` receipt bytes.
//!   Decision: `to_canonical_json_bytes` emits deterministic snake-case JSON `<= MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES` (`4_096`); `parse_and_admit_json` enforces `<= 4_096` B, valid UTF-8, nesting depth `<= 2`, key count `<= 16`, duplicate-key and unknown-field refusal, `receipt_version == "v1"`, hex decoding, and delegates to `BackupVerificationReceipt::try_new` (mapping malformed/oversized/unknown-version receipts to `BackupPolicyRefusal::ReceiptStaleOrMissing` and invalid principals to `BackupPolicyRefusal::ReceiptPrincipalMismatch`).
//!   Dependency: `serde_json`, `PrincipalIdFormDescriptor::try_from_name` ([`protocol_products::deployment_identity`]), `RecoveryBundleKdfProfile::try_from_name` ([`crate::recovery_bundle`]), and `BackupVerificationReceipt::try_new`.
//!   Outcome: returns `Ok(Vec<u8>)`, `Ok(BackupVerificationReceipt)`, or the exact `BackupPolicyRefusal`.
//! - `BRANCH-RECEIPT-VERIFY-PRINCIPAL-BINDING`: Condition: `verify_principal_binding(&self, expected_form, expected_principal_bytes)` compares the receipt's bound principal against the active local `Root` principal.
//!   Decision: checks `self.principal_id_form == expected_form` and constant-time equality (`subtle::ConstantTimeEq`) over `self.principal_id_bytes` and `expected_principal_bytes`, resisting cross-machine `ST-04` import spoofing (`ST-04`, `IW-05`).
//!   Dependency: `subtle::ConstantTimeEq`.
//!   Outcome: returns `Ok(())` on exact match or `Err(BackupPolicyRefusal::ReceiptPrincipalMismatch)` on any form or byte discrepancy.
//!
//! Branches (`derive_backup_status`):
//! - `BRANCH-DERIVE-STATUS-CACHE-ONLY`: Condition: `params.profile_mode == BackupProfileMode::CacheOnly`.
//!   Decision: isolates `PCN-CACHE-ONLY-MODE` with zero recovery UX regardless of any persisted receipt (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `BackupStatus::NotApplicableCacheOnly`.
//! - `BRANCH-DERIVE-STATUS-UNBACKED-MISSING-OR-PRINCIPAL-MISMATCH`: Condition: `params.profile_mode == BackupProfileMode::FullNetworked` and either `params.persisted_receipt` is `None`, active principal/anchor metadata is absent, or `receipt.verify_principal_binding(active_form, active_bytes)` fails.
//!   Decision: treats missing receipts and cross-machine principal-mismatched `ST-04` receipts as `Unbacked` so imported configuration files never spoof `Verified` status (`ST-04`, `IW-05`).
//!   Dependency: `BackupVerificationReceipt::verify_principal_binding`.
//!   Outcome: returns `BackupStatus::Unbacked`.
//! - `BRANCH-DERIVE-STATUS-STALE-PQ-ANCHOR-ROTATED`: Condition: `FullNetworked` receipt matches active principal, and constant-time comparison (`subtle::ConstantTimeEq`) finds `receipt.pq_anchor_commitment() != active_pq_anchor_commitment`.
//!   Decision: marks the backup stale due to `ML-DSA-87` PQ-anchor rotation (`IW-06`, `LC-01`, `IW-05`).
//!   Dependency: `subtle::ConstantTimeEq`.
//!   Outcome: returns `BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)`.
//! - `BRANCH-DERIVE-STATUS-STALE-PUBLISHER-SEED-ADDED`: Condition: `FullNetworked` receipt matches active principal and PQ anchor, and `params.has_active_publisher_derivation_seed && !receipt.includes_publisher_derivation_seed()`.
//!   Decision: marks the backup stale because an explicit publisher derivation seed was added after the last verified backup (`PC-01`, `IW-05`).
//!   Dependency: none.
//!   Outcome: returns `BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PublisherSeedAdded)`.
//! - `BRANCH-DERIVE-STATUS-VERIFIED`: Condition: `FullNetworked` receipt matches active principal, matches active PQ anchor in constant time, and covers `publisher_derivation_seed` whenever active.
//!   Decision: confirms deterministic `Verified` backup posture.
//!   Dependency: `BackupVerificationReceipt::verify_principal_binding` and `subtle::ConstantTimeEq`.
//!   Outcome: returns `BackupStatus::Verified`.
//!
//! Branches (`transition_backup_status`):
//! - `BRANCH-TRANSITION-PRESERVE-INSTALL-REINSTALL-UNINSTALL`: Condition: `event` is `BackupLifecycleEvent::InstallOrReinstallPreserve`.
//!   Decision: preserves `current` unchanged across `SI-14` idempotent reinstall, `SI-15` interrupted resume, and `SI-18` default state-preserving uninstall.
//!   Dependency: none.
//!   Outcome: returns `current`.
//! - `BRANCH-TRANSITION-MODE-SWITCH`: Condition: `event` is `SwitchToCacheOnly` or `SwitchToFullNetworked`.
//!   Decision: `SwitchToCacheOnly` transitions to `NotApplicableCacheOnly` (`SI-20`); `SwitchToFullNetworked` moves `NotApplicableCacheOnly` to `Unbacked` pending receipt re-evaluation via `derive_backup_status` while preserving already-derived `FullNetworked` states.
//!   Dependency: none.
//!   Outcome: returns the mode-consistent `BackupStatus`.
//! - `BRANCH-TRANSITION-ROTATION-AND-PUBLISHER-SEED`: Condition: `event` is `PqAnchorRotated` or `PublisherSeedAdded`.
//!   Decision: leaves `NotApplicableCacheOnly` and `Unbacked` unchanged; transitions `Verified` (and `StaleNeedsRebackup(_)` on `PqAnchorRotated`) to `StaleNeedsRebackup(PqAnchorRotated)` or `StaleNeedsRebackup(PublisherSeedAdded)` (`IW-06`, `LC-01`, `PC-01`).
//!   Dependency: none.
//!   Outcome: returns the updated `BackupStatus`.
//! - `BRANCH-TRANSITION-RESTORE-COMPLETED`: Condition: `event` is `RestoreCompleted { recovery_mode }` (from [`custody_port::declaration`]).
//!   Decision: leaves `NotApplicableCacheOnly` unchanged; in `FullNetworked`, maps `CustodyRecoveryMode::PreserveBindings` to `BackupStatus::Verified` and `CustodyRecoveryMode::ExplicitRotation` to `BackupStatus::StaleNeedsRebackup(BackupStalenessReason::PqAnchorRotated)` (`IW-05`).
//!   Dependency: `CustodyRecoveryMode` from [`custody_port::declaration`].
//!   Outcome: returns `Verified`, `StaleNeedsRebackup(PqAnchorRotated)`, or `NotApplicableCacheOnly`.
//! - `BRANCH-TRANSITION-EXPLICIT-IDENTITY-REMOVED`: Condition: `event` is `BackupLifecycleEvent::ExplicitIdentityRemoved`.
//!   Decision: clears `Verified` and `StaleNeedsRebackup(_)` back to `Unbacked` on `FullNetworked` removal while keeping `NotApplicableCacheOnly` unchanged (`SI-18`).
//!   Dependency: none.
//!   Outcome: returns `BackupStatus::Unbacked` (or `BackupStatus::NotApplicableCacheOnly`).
//!
//! Branches (`admit_fresh_profile_onboarding_gate`):
//! - `BRANCH-ONBOARDING-CACHE-ONLY-SILENT`: Condition: `params.profile_mode == BackupProfileMode::CacheOnly`.
//!   Decision: creates zero identity/custody and displays zero recovery or onboarding branch UX (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Ok(FreshProfileOnboardingDecision::CacheOnlySilent)`.
//! - `BRANCH-ONBOARDING-REFUSE-UNSELECTED-BRANCH`: Condition: `params.profile_mode == BackupProfileMode::FullNetworked` and `params.explicit_choice` is `None`.
//!   Decision: refuses silent auto-creation or error-path fallback to Create on fresh `Root` profiles (`SI-11`, `SI-19`, `IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(BackupPolicyRefusal::ReceiptStaleOrMissing)`.
//! - `BRANCH-ONBOARDING-EXPLICIT-CREATE-OR-RESTORE`: Condition: `params.profile_mode == BackupProfileMode::FullNetworked` and `params.explicit_choice` is `Some(FreshProfileOnboardingChoice::CreateNewLocalIdentity)` or `Some(FreshProfileOnboardingChoice::RestoreExistingIdentity)`.
//!   Decision: admits the chosen branch directly with `show_backup_prompt_at_install: RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL` (`false`) so first-run free installs never block on backup (`SI-11`, `SI-19`, `IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Ok(FreshProfileOnboardingDecision::ProceedCreateNewLocalIdentity { show_backup_prompt_at_install: false })` or `Ok(FreshProfileOnboardingDecision::ProceedRestoreExistingIdentity)`.
//!
//! Branches (`evaluate_progressive_gate`):
//! - `BRANCH-GATE-TIER0-CACHE-ONLY`: Condition: `params.backup_status == BackupStatus::NotApplicableCacheOnly` (or `params.action == ProgressiveGateAction::CacheOnlyOperation`).
//!   Decision: admits `CacheOnlyOperation` and `ProfileModeSwitch` silently under `SI-20` with zero recovery UX, admits `Tier1NonBlockingReminder` free/maintenance operations silently without reminders, and refuses `Tier2BlockingVerified` and `Tier3ExplicitRemovalConfirm` mutations under `CacheOnly` fail-closed (`Tier2GateBlocked { gate_name }` or `Tier3RemovalConfirmationRequired`).
//!   Dependency: `ProgressiveGateAction::tier` and `ProgressiveGateAction::name`.
//!   Outcome: returns `Ok(ProgressiveGateDecision::AllowSilentCacheOnly)` or the exact `BackupPolicyRefusal`.
//! - `BRANCH-GATE-TIER1-NON-BLOCKING`: Condition: `params.backup_status != BackupStatus::NotApplicableCacheOnly` and `params.action.tier() == ProgressiveGateTier::Tier1NonBlockingReminder` (covering default identity creation, free `npm install`, free grant batch/prefetch, async First Finder escrow bootstrap, mode switch, and voluntary seeding/maintenance).
//!   Decision: never blocks Tier 1 actions (`SI-11`, `SI-19`); sets `show_non_blocking_reminder = !params.backup_status.is_verified()`.
//!   Dependency: `ProgressiveGateAction::tier` and `BackupStatus::is_verified`.
//!   Outcome: returns `Ok(ProgressiveGateDecision::AllowNonBlocking { show_non_blocking_reminder })`.
//! - `BRANCH-GATE-TIER2-BLOCKED`: Condition: `params.action.tier() == ProgressiveGateTier::Tier2BlockingVerified` (`ExplicitPublish`, `MaintainerEscrowClaim`, `PaidAcquisition`, `PaidSecondaryResale`, `ReaderDevicePairing`, or `AuthorityOrPqAnchorRotation`), and either `params.backup_status != BackupStatus::Verified` or (`params.action.requires_publisher_derivation_seed_in_backup()` and `!params.receipt_includes_publisher_derivation_seed`).
//!   Decision: blocks high-value, `Reader`-pairing, rotation, and `PC-01` publishing operations until `BackupStatus::Verified` (and publisher-seed coverage on `PC-01`) is earned via round-trip verification (`IW-05`, `PC-01`, `PC-03`, `RO-02`, `LC-05`, `LC-01`).
//!   Dependency: `ProgressiveGateAction::{tier, name, requires_publisher_derivation_seed_in_backup}`.
//!   Outcome: returns `Err(BackupPolicyRefusal::Tier2GateBlocked { gate_name: params.action.name() })`.
//! - `BRANCH-GATE-TIER2-VERIFIED-ALLOWED`: Condition: `params.action.tier() == ProgressiveGateTier::Tier2BlockingVerified`, `params.backup_status == BackupStatus::Verified`, and either `!params.action.requires_publisher_derivation_seed_in_backup()` or `params.receipt_includes_publisher_derivation_seed`.
//!   Decision: admits the Tier 2 operation.
//!   Dependency: `ProgressiveGateAction::{tier, requires_publisher_derivation_seed_in_backup}`.
//!   Outcome: returns `Ok(ProgressiveGateDecision::AllowVerified)`.
//! - `BRANCH-GATE-TIER3-EXPLICIT-REMOVAL-REFUSED`: Condition: `params.action == ProgressiveGateAction::ExplicitIdentityRemoval` and any of `params.xa02_presence_confirmed`, `params.removal_explicitly_confirmed`, or `params.backup_escape_hatch_offered` is `false`.
//!   Decision: refuses destructive `SI-18` explicit identity removal unless `XA-02` presence, explicit confirmation, and the one-click backup escape hatch were all satisfied (`SI-18`, `XA-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(BackupPolicyRefusal::Tier3RemovalConfirmationRequired)`.
//! - `BRANCH-GATE-TIER3-EXPLICIT-REMOVAL-CONFIRMED`: Condition: `params.action == ProgressiveGateAction::ExplicitIdentityRemoval`, `params.backup_status != BackupStatus::NotApplicableCacheOnly`, and `params.xa02_presence_confirmed && params.removal_explicitly_confirmed && params.backup_escape_hatch_offered`.
//!   Decision: admits explicit identity removal recording `backup_status`, `entitlement_count`, and escape-hatch confirmation (`SI-18`, `XA-02`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ProgressiveGateDecision::AllowExplicitRemovalConfirmed { backup_status: params.backup_status, entitlement_count: params.entitlement_count, backup_escape_hatch_offered: true })`.
//!
//! Branches (`verify_backup_round_trip`):
//! - `BRANCH-ROUNDTRIP-PRECHECK-ROLE-MODE-OR-PRESENCE-REFUSED`: Condition: `params.profile_mode == BackupProfileMode::CacheOnly`, `params.device_role != DeviceRole::Root` (from [`custody_port::declaration`]), or `params.presence_confirmation_nonce.form_descriptor()` is not `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. }` (from [`boundary_wrappers::single_use_wrapper`]).
//!   Decision: enforces `DeviceRole::Root` confinement, `SI-20` isolation, and `XA-02` presence-nonce form validation ahead of bundle parsing or KDF execution, dropping and scrubbing `params.freshly_entered_unlock_secret` (`IW-05`, `CR-07`, `XA-02`).
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Err(IdentityLifecycleError::BackupPolicy(BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::BundleParseAndAdmit }))`.
//! - `BRANCH-ROUNDTRIP-BUNDLE-PARSE-PRINCIPAL-OR-PROVENANCE-FAILED`: Condition: pre-checks pass, and `parse_and_admit_recovery_bundle_json(params.re_read_bundle_json_bytes)` fails, the admitted bundle's `(principal_id_form, principal_id)` disagrees with `(params.active_principal_form, params.active_principal_bytes)` (`ReceiptPrincipalMismatch`), its `pq_anchor_commitment` disagrees with `params.active_pq_anchor_commitment`, `verify_bundle_provenance_pre_kdf` fails when `pq_provenance` is present, or `call_hashing` (`DigestBytes64`, `DomainSeparated` with `BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG`) fails.
//!   Decision: fails closed in `BackupVerificationPhase::BundleParseAndAdmit` ahead of KDF work, surfacing inner `HashingError` or `SignatureError` unchanged while mapping parse/anchor/provenance refusals to `BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::BundleParseAndAdmit }` and principal mismatches to `BackupPolicyRefusal::ReceiptPrincipalMismatch`.
//!   Dependency: `parse_and_admit_recovery_bundle_json` and `verify_bundle_provenance_pre_kdf` from [`crate::recovery_bundle`], `call_hashing` from [`hashing_port::call`], and `subtle::ConstantTimeEq`.
//!   Outcome: resolves to `Err(IdentityLifecycleError::BackupPolicy(..))`, `Err(IdentityLifecycleError::Hashing(..))`, or `Err(IdentityLifecycleError::Signature(..))`.
//! - `BRANCH-ROUNDTRIP-KDF-OR-COMMITMENT-FAILED`: Condition: `BundleParseAndAdmit` succeeds, and `deps.unsealer.unseal(RecoveryBundleUnsealerParams { execution_key: params.execution_key }, RecoveryBundleUnsealerPayload { bundle: &admitted_bundle, unlock_secret: &params.freshly_entered_unlock_secret })` returns `Err(IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::KeyCommitmentMismatch | RecoveryBundleRefusal::Argon2idDerivationFailed | RecoveryBundleRefusal::Argon2idBoundsRefused | RecoveryBundleRefusal::PassphrasePolicyRefused))` (or another inner port error such as `IdentityLifecycleError::Kdf`).
//!   Decision: drops and scrubs `params.freshly_entered_unlock_secret` immediately, maps KDF and `CMT-4` commitment refusals to `BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::KdfAndKeyCommitment }`, and propagates non-`RecoveryBundle` inner port errors unchanged (`IW-05`, `CR-07`).
//!   Dependency: `IRecoveryBundleUnsealer::unseal`.
//!   Outcome: resolves to `Err(IdentityLifecycleError::BackupPolicy(BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::KdfAndKeyCommitment }))` or the intact inner `IdentityLifecycleError`.
//! - `BRANCH-ROUNDTRIP-AEAD-OR-CUSTODY-SEED-VERIFY-FAILED`: Condition: `deps.unsealer.unseal` fails with `AeadAuthenticationFailed` / `InvalidAadOrCiphertextFraming`, or succeeds and `call_custody` (`ReadCustodiedMaterial` for `CustodyReadQuery::HolderSeed` and optional `CustodyReadQuery::PublisherDerivationSeed` on `DeviceRole::Root`) returns `Err(custody_err)`, returns an unexpected `CustodiedMaterialView` arm, or constant-time comparison (`subtle::ConstantTimeEq`) between decrypted seeds and custodied `Root` seeds fails (or publisher-seed presence disagrees with `params.has_active_publisher_derivation_seed`).
//!   Decision: immediately drops and zeroizes both decrypted `RecoveryBundleSecretMaterial` and custodied `CustodiedMaterialView` wrappers (`CR-07`), surfaces `CustodyError` unchanged inside `IdentityLifecycleError::Custody`, and maps AEAD or seed-comparison mismatches to `BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::AeadDecryptAndVerify }` (`IW-05`).
//!   Dependency: `call_custody` from [`custody_port::call`], `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], and `subtle::ConstantTimeEq`.
//!   Outcome: resolves to `Err(IdentityLifecycleError::Custody(..))` or `Err(IdentityLifecycleError::BackupPolicy(BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::AeadDecryptAndVerify }))`.
//! - `BRANCH-ROUNDTRIP-RECEIPT-PERSISTENCE-OR-COMMIT-FAILED`: Condition: seed verification succeeds, and `BackupVerificationReceipt::try_new`, `to_canonical_json_bytes`, or `params.presence_confirmation_nonce.commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })` fails.
//!   Decision: refuses incomplete receipt assembly or presence-nonce consumption in `BackupVerificationPhase::ReceiptPersistence` without claiming `BackupStatus::Verified` (`ST-04`, `XA-02`).
//!   Dependency: `BackupVerificationReceipt::{try_new, to_canonical_json_bytes}` and `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Err(IdentityLifecycleError::BackupPolicy(BackupPolicyRefusal::RoundTripVerificationFailed { phase: BackupVerificationPhase::ReceiptPersistence }))`.
//! - `BRANCH-ROUNDTRIP-VERIFIED-SUCCESS`: Condition: all four phases succeed — independent bundle admission, optional `ML-DSA-87` provenance verification, `hashing-port` fingerprint, fresh-passphrase KDF + `CMT-4` + `AES-256-GCM` decryption, constant-time `Root` custody seed match with immediate zeroization, secret-free `BackupVerificationReceipt` `v1` JSON serialization, and `XA-02` presence-nonce commit.
//!   Decision: emits `BackupStatus::Verified` paired with `RecoveryConfirmationPersistencePayload` (`consent_item_name: RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME`, `shown_at_install: false`, `xa02_presence_verified: true`), `SingleUseCommitReceipt`, and `RecoveryBundleProvenanceStatus` (`IW-05`, `CR-07`, `ST-04`, `SI-19`, `XA-02`).
//!   Dependency: `parse_and_admit_recovery_bundle_json`, `verify_bundle_provenance_pre_kdf`, `call_hashing`, `IRecoveryBundleUnsealer::unseal`, `call_custody`, `subtle::ConstantTimeEq`, `BackupVerificationReceipt::{try_new, to_canonical_json_bytes}`, and `SingleUseWrapper::commit`.
//!   Outcome: resolves to `Ok(RoundTripVerificationOutput)`.

mod identifiers;
mod identifiers_receipt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_round_trip;
mod policy;
mod receipt;
mod round_trip;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_policy;
#[cfg(test)]
mod test_round_trip;
#[cfg(test)]
mod test_round_trip_success;

pub use self::identifiers::{
    BackupProfileMode, BackupStalenessReason, BackupStatusKind, BackupVerificationReceiptField,
    BackupVerificationReceiptVersion, FreshProfileOnboardingChoice, ProgressiveGateAction,
    ProgressiveGateTier,
};
pub use self::interface::{
    BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG, BackupLifecycleEvent, BackupPrincipalBindingCheckReturn,
    BackupReceiptJsonReturn, BackupStatus, BackupVerificationReceipt,
    BackupVerificationReceiptConstructorParams, BackupVerificationReceiptReturn,
    DeriveBackupStatusParams, EvaluateProgressiveGateParams, FreshProfileOnboardingDecision,
    FreshProfileOnboardingGateParams, FreshProfileOnboardingReturn, IRecoveryBundleUnsealer,
    MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES, MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH,
    MAX_BACKUP_VERIFICATION_RECEIPT_JSON_KEY_COUNT, ProgressiveGateDecision, ProgressiveGateReturn,
    RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME, RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL,
    RecoveryBundleUnsealerParams, RecoveryBundleUnsealerPayload,
    RecoveryConfirmationPersistencePayload, RoundTripVerificationDeps, RoundTripVerificationFuture,
    RoundTripVerificationOutput, RoundTripVerificationParams, RoundTripVerificationReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BackupVerificationReceiptConstructorParamsOverrides, BackupVerificationReceiptOverrides,
    DeriveBackupStatusParamsOverrides, EvaluateProgressiveGateParamsOverrides,
    FreshProfileOnboardingGateParamsOverrides, RecoveryBundleUnsealerParamsOverrides,
    RecoveryBundleUnsealerPayloadOverrides, RecoveryConfirmationPersistencePayloadOverrides,
    RoundTripVerificationOutputOverrides, RoundTripVerificationParamsOverrides,
    StubRecoveryBundleUnsealer, build_backup_verification_receipt,
    build_backup_verification_receipt_constructor_params, build_derive_backup_status_params,
    build_evaluate_progressive_gate_params, build_fresh_profile_onboarding_gate_params,
    build_recovery_bundle_unsealer_params, build_recovery_bundle_unsealer_payload,
    build_recovery_confirmation_persistence_payload, build_round_trip_verification_output,
    build_round_trip_verification_params,
};
pub use self::policy::{
    admit_fresh_profile_onboarding_gate, derive_backup_status, evaluate_progressive_gate,
    transition_backup_status,
};
pub use self::round_trip::verify_backup_round_trip;
