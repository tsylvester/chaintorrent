//! Uniquely owned thread-safe secret-free `IdentityLifecycleError` confining all inner port errors unchanged (including `clock-port` and `chain-port/quorum_view`) plus recovery-bundle, offline-kit, progressive-gate, restore-FSM, and stage-lifecycle refusals, projecting into `IdentityStageError` with by-move `IdentityStageUnconsumedInputs` recovery.
//!
//! Cross-references:
//! - Intra-package: [`crate::declaration`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`identity_stage_port::acceptance`]
//! - Process & custody inner ports: [`entropy_port::declaration`], [`entropy_port::error`], [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`kdf_port::declaration`], [`kdf_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`envelope_port::declaration`], [`envelope_port::error`]
//! - Ledger inner port: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::quorum_view`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`wallet_port::declaration`], [`wallet_port::error`], [`identity_port::declaration`], [`identity_port::error`]
//! - Settlement inner port: [`submission_port::declaration`], [`submission_port::error`]
//!
//! This concrete-member error folder sits directly above [`crate::declaration`] inside the in-process `concrete-identity-stage` package with zero sibling-concrete, peer-stage, or OS/outside-service dependencies, measures and reports zero durations, and exposes zero third-party vendor cryptographic or JSON error types.
//! `IdentityLifecycleError` is uniquely owned (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`), keeps `std::mem::size_of::<IdentityLifecycleError>() < 128` bytes by boxing multi-field inner port errors and `IdentityStageCompositionRefusal`, confines every inner family error unchanged so `std::error::Error::source` and reference downcasting recover both inner family errors and their opaque member sources intact, and projects deterministically into `IdentityStageError` from [`identity_stage_port::error`] with by-move `IdentityStageUnconsumedInputs` recovery on `ValueRefusal` and `PreEffectFailure` (`IW-01`–`IW-07`, `EC-04`, `LC-13`, `CR-07`, `XA-04`, `X33`).
//! Secret material, passphrases, and single-use payload bytes never enter any error variant, `Debug` output, or `Display` message; inner ports that return single-use or secret wrappers by move (`IdempotencyStoreError::split_unconsumed_single_use_inputs`, `AtRestCipherError::split_unconsumed_input`, `SignatureError::take_unconsumed_signing_material`, `SubmissionError::into_recovery_split`, and `into_parts` on `HashingError`, `KdfError`, `ChainFormsError`, `EnvelopeError`, `CustodyError`, `PairingStageError`, and `WalletError`) extract wrappers before projecting into `IdentityStageError` while retaining the inner error unchanged inside `IdentityLifecycleError` (while `ChainError` and `IdentityError` expose consuming `into_unconsumed_single_use_inputs`).
//!
//! Requirements:
//! - `IW-01`
//! - `IW-02`
//! - `IW-03`
//! - `IW-04`
//! - `IW-05`
//! - `IW-06`
//! - `IW-07`
//! - `EC-04`
//! - `LC-13`
//! - `CR-07`
//! - `XA-04`
//! - `X33`
//!
//! Architectural surface — closed identifiers and domain-local refusal enums (zero shared prefix or suffix across variants, zero production `Default`, zero secret bytes):
//! - Parameterless closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `IdentityLifecycleErrorKind` (`ALL: [Self; 24]`): `Entropy`, `Clock`, `IdempotencyStore`, `AtRestCipher`, `Hashing`, `Kdf`, `Signature`, `ChainForms`, `Envelope`, `Chain`, `QuorumView`, `Custody`, `PairingStage`, `Wallet`, `Identity`, `Submission`, `DeclarationPolicy`, `StageDeclaration`, `CompositionRefusal`, `RecoveryBundle`, `OfflineKit`, `BackupPolicy`, `RestoreFsm`, `LifecycleStage` (canonical snake-case spellings matching each variant name), classifying `IdentityLifecycleError` without matching payloads or formatting `Debug`.
//!   - `BackupVerificationPhase` (`ALL: [Self; 4]`): `BundleParseAndAdmit` (`"bundle_parse_and_admit"`), `KdfAndKeyCommitment` (`"kdf_and_key_commitment"`), `AeadDecryptAndVerify` (`"aead_decrypt_and_verify"`), and `ReceiptPersistence` (`"receipt_persistence"`), typing mandatory zero-plaintext setup round-trip verification failures (`IW-05`, `CR-07`).
//!   - `RestoreFsmState` (`ALL: [Self; 10]`): `ProfileEntry` (`"profile_entry"`), `CacheAndHealthGate` (`"cache_and_health_gate"`), `CrashResumeAndRoleGate` (`"crash_resume_and_role_gate"`), `FreshProfileBranch` (`"fresh_profile_branch"`), `LocalContinuityAndPreBinding` (`"local_continuity_and_pre_binding"`), `QuorumPreflight` (`"quorum_preflight"`), `BindingOrRotation` (`"binding_or_rotation"`), `RootSeedRecovery` (`"root_seed_recovery"`), `OverflowBackfill` (`"overflow_backfill"`), and `ActiveSignerAudit` (`"active_signer_audit"`), typing fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore-FSM transition diagnostics (`IW-05`, `LC-13`, `X33`).
//! - Domain-local secret-free refusal enums (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, zero vendor error types):
//!   - `RecoveryBundleRefusal` (`IW-05`, `CR-07`, `X33`): `BytesExceedMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidUtf8`, `JsonDepthExceedsMaximum { max_depth: usize }`, `DuplicateJsonKey { key: String }`, `UnknownJsonField { field_name: String }`, `MalformedSyntax`, `UnsupportedBundleVersion { version_text: String }`, `UnsupportedKdfProfile { profile_text: String }`, `Argon2idBoundsRefused`, `Argon2idDerivationFailed`, `PassphrasePolicyRefused`, `InvalidAadOrCiphertextFraming`, `KeyCommitmentMismatch`, `AeadAuthenticationFailed`, and `ProvenanceSignatureInvalid`.
//!   - `OfflineKitRefusal` (`IW-05`, `CR-07`): `PlaintextHolderSeedForbidden`, `QrCapacityExceeded { actual_bytes: usize, max_bytes: usize }`, `InvalidBech32mEncoding`, `Bech32mLineLengthExceeded { actual_chars: usize, max_chars: usize }`, `IncompleteBech32mSequence { expected_chunks: u16, observed_chunks: u16 }`, and `CompanionSheetRenderFailed`.
//!   - `BackupPolicyRefusal` (`IW-05`, `CR-07`): `Tier2GateBlocked { gate_name: &'static str }`, `Tier3RemovalConfirmationRequired`, `RoundTripVerificationFailed { phase: BackupVerificationPhase }`, `ReceiptPrincipalMismatch`, and `ReceiptStaleOrMissing`.
//!   - `RestoreFsmRefusal` (`IW-05`, `LC-13`, `CR-07`, `X33`): `CacheOnlyModeForbidden`, `HealthyProfilePreserved`, `ReaderRoleForbidden`, `FreshProfileBranchUnselected`, `LocalContinuityFailed`, `QuorumPreflightHalted`, `PreBindingGateRefused { chain_forms: SuiteChainFormsIdentifier }` (over [`protocol_products::compatibility_suite`]), `ExplicitRotationRequiresOnChainFirst`, `OverflowBackfillInterrupted { chunk_index: u16, total_chunks: u16 }`, `LastControlBranchProtected`, and `InvalidStateTransition { from_state: RestoreFsmState, to_state: RestoreFsmState }`.
//!   - `LifecycleStageRefusal` (`IW-01`–`IW-07`, `EC-04`, `LC-13`, `X33`): `EnvelopeKeyOverlapsWalletKey`, `PqRotationRequiresExistingAnchor`, `RevocationViewStale { observed_age_seconds: u32, max_age_seconds: u32 }`, `CustodyUpgradeVerificationFailed { previous_version: u32, target_version: u32 }`, `AuthorityRotationBindingDrift`, and `MissingInFlightCheckpoint`.
//!
//! Architectural surface — `IdentityLifecycleError`, projection parameters, and test-support builders:
//! - `IdentityLifecycleProjectionParams` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, zero production `Default`): `{ pub operation: IdentityStageOperationKind, pub unconsumed_inputs: IdentityStageUnconsumedInputs }` over [`identity_stage_port::declaration`].
//! - Uniquely owned thread-safe concrete member error `IdentityLifecycleError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `PartialEq`, `Eq`, `Debug`, `Display`, `std::error::Error`, zero `Arc`/`Rc`, `std::mem::size_of::<Self>() < 128` bytes):
//!   - Inner-port variants (each confining its family error unchanged inside unique `Box` ownership so `std::error::Error::source` exposes the exact inner error):
//!     - Process and custody: `Entropy(Box<EntropyError>)` ([`entropy_port::error`]), `Clock(Box<ClockError>)` ([`clock_port::error`]), `IdempotencyStore(Box<IdempotencyStoreError>)` ([`idempotency_store_port::error`]), and `AtRestCipher(Box<AtRestCipherError>)` ([`at_rest_cipher_port::error`]).
//!     - Cryptographic: `Hashing(Box<HashingError>)` ([`hashing_port::error`]), `Kdf(Box<KdfError>)` ([`kdf_port::error`]), `Signature(Box<SignatureError>)` ([`signature_port::error`]), `ChainForms(Box<ChainFormsError>)` ([`chain_forms_port::error`]), and `Envelope(Box<EnvelopeError>)` ([`envelope_port::error`]).
//!     - Ledger: `Chain(Box<ChainError>)` ([`chain_port::error`]) and `QuorumView(Box<QuorumViewError>)` ([`chain_port::quorum_view`]).
//!     - Custody, pairing, wallet, identity, and settlement: `Custody(Box<CustodyError>)` ([`custody_port::error`]), `PairingStage(Box<PairingStageError>)` ([`pairing_stage_port::error`]), `Wallet(Box<WalletError>)` ([`wallet_port::error`]), `Identity(Box<IdentityError>)` ([`identity_port::error`]), and `Submission(Box<SubmissionError>)` ([`submission_port::error`]).
//!   - Declaration and acceptance variants: `DeclarationPolicy(AccountLifecycleDeclarationError)` ([`crate::declaration`]), `StageDeclaration(IdentityStageDeclarationError)` ([`identity_stage_port::declaration`]), and `CompositionRefusal(Box<IdentityStageCompositionRefusal>)` ([`identity_stage_port::acceptance`]).
//!   - Concrete-local refusal variants: `RecoveryBundle(RecoveryBundleRefusal)`, `OfflineKit(OfflineKitRefusal)`, `BackupPolicy(BackupPolicyRefusal)`, `RestoreFsm(RestoreFsmRefusal)`, and `LifecycleStage(LifecycleStageRefusal)`.
//!   - Total `From<T>` implementations for all `24` carried error and refusal types (boxing large inner errors automatically).
//!   - Methods on `IdentityLifecycleError`:
//!     - `pub const fn kind(&self) -> IdentityLifecycleErrorKind`
//!     - `pub fn disposition(&self) -> IdentityStageDisposition`
//!     - `pub fn failed_capability(&self, operation: IdentityStageOperationKind) -> IdentityStageFailedCapability`
//!     - `pub fn safe_recovery_action(&self, operation: IdentityStageOperationKind) -> IdentityStageRecoveryAction`
//!     - `pub fn into_identity_stage_error(self, params: IdentityLifecycleProjectionParams) -> IdentityStageError`
//!   - Unconditional outer `PartialEq` and `Eq`: delegates directly to `PartialEq` on all `22` unconditionally-`PartialEq` variants; on `ChainForms(Box<ChainFormsError>)` and `Custody(Box<CustodyError>)` (whose upstream `PartialEq` implementations are test-configuration-gated), compares full `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and compares non-secret outer metadata (`disposition`, `context`/`member_identifier`/`operation_kind`/`failed_capability`/`recovery_action`, `refusal_detail`, and member-source presence) under `#[cfg(not(any(test, feature = "test-support")))]` so production code never compares raw secret or single-use payload bytes while maintaining unconditional `PartialEq + Eq`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `IdentityLifecycleProjectionParamsOverrides` (`#[derive(Default)]`) and `build_identity_lifecycle_projection_params(overrides: IdentityLifecycleProjectionParamsOverrides) -> IdentityLifecycleProjectionParams`, composing upstream builders from [`identity_stage_port::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!   - `build_identity_lifecycle_error() -> IdentityLifecycleError` returning a default `ValueRefusal` `RecoveryBundle(RecoveryBundleRefusal::MalformedSyntax)` fixture (omitting enum builders on closed sums while reusing upstream inner-port error builders in tests).
//!
//! Branches (canonical `Ord` and `ALL` ordering across `IdentityLifecycleErrorKind`, `BackupVerificationPhase`, and `RestoreFsmState`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `IdentityLifecycleErrorKind`, `BackupVerificationPhase`, and `RestoreFsmState` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` declaration order with zero hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (`name` across `IdentityLifecycleErrorKind`, `BackupVerificationPhase`, and `RestoreFsmState`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of `IdentityLifecycleErrorKind`, `BackupVerificationPhase`, or `RestoreFsmState` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`IdentityLifecycleError::kind`):
//! - `BRANCH-ERROR-KIND-PROJECTION`: Condition: any of the `24` closed variants of `IdentityLifecycleError` is inspected via `kind(&self)`.
//!   Decision: exhaustive `match` projects each variant 1-to-1 to its `IdentityLifecycleErrorKind` discriminant without reading payload fields.
//!   Dependency: none.
//!   Outcome: returns the matching `IdentityLifecycleErrorKind`.
//!
//! Branches (`IdentityLifecycleError::disposition`):
//! - `BRANCH-DISPOSITION-INNER-PORT-DIRECT`: Condition: `self` is any of the `15` direct inner-port variants (`Entropy`, `Clock`, `IdempotencyStore`, `AtRestCipher`, `Hashing`, `Kdf`, `Signature`, `ChainForms`, `Envelope`, `Chain`, `Custody`, `PairingStage`, `Wallet`, `Identity`, or `Submission`).
//!   Decision: exhaustive `match` maps the inner port's four-arm disposition 1-to-1 (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) onto `IdentityStageDisposition`.
//!   Dependency: `disposition()` on each inner family error from [`entropy_port::error`], [`clock_port::error`], [`idempotency_store_port::error`], [`at_rest_cipher_port::error`], [`hashing_port::error`], [`kdf_port::error`], [`signature_port::error`], [`chain_forms_port::error`], [`envelope_port::error`], [`chain_port::error`], [`custody_port::error`], [`pairing_stage_port::error`], [`wallet_port::error`], [`identity_port::error`], and [`submission_port::error`].
//!   Outcome: returns the matching `IdentityStageDisposition`.
//! - `BRANCH-DISPOSITION-QUORUM-VIEW`: Condition: `self` is `IdentityLifecycleError::QuorumView(err)`.
//!   Decision: exhaustive `match` on `QuorumViewError` maps `Chain(chain_err)` via `chain_err.disposition()`, `Clock(clock_err)` via `clock_err.disposition()`, `BackwardClockRegression(_)` to `PreEffectFailure`, and `Validation(_) | LedgerViews(_) | ChainInvariant(_) | ClockDeclaration(_) | IdempotencyPrimitives(_) | LicenseWindowClampedExpired(_)` to `ValueRefusal`.
//!   Dependency: `ChainError::disposition` from [`chain_port::error`] and `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns the exact `IdentityStageDisposition`.
//! - `BRANCH-DISPOSITION-DECLARATION-AND-POLICY`: Condition: `self` is `DeclarationPolicy(_)`, `StageDeclaration(_)`, `CompositionRefusal(_)`, or `BackupPolicy(_)`.
//!   Decision: classifies pre-effect declaration, acceptance, and progressive-gate policy refusals as `IdentityStageDisposition::ValueRefusal` with zero irreversible effect performed.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-RECOVERY-BUNDLE`: Condition: `self` is `RecoveryBundle(refusal)`.
//!   Decision: exhaustive `match` maps `Argon2idDerivationFailed` to `IdentityStageDisposition::PreEffectFailure` and all `14` parse, bounds, passphrase, AAD/framing, commitment, AEAD, and provenance refusals to `IdentityStageDisposition::ValueRefusal` (`IW-05`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `IdentityStageDisposition::PreEffectFailure` or `IdentityStageDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-OFFLINE-KIT`: Condition: `self` is `OfflineKit(refusal)`.
//!   Decision: exhaustive `match` maps `CompanionSheetRenderFailed` to `IdentityStageDisposition::PreEffectFailure` and all `5` plaintext-seed, QR-capacity, and Bech32m framing refusals to `IdentityStageDisposition::ValueRefusal` (`IW-05`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `IdentityStageDisposition::PreEffectFailure` or `IdentityStageDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-RESTORE-FSM`: Condition: `self` is `RestoreFsm(refusal)`.
//!   Decision: exhaustive `match` maps `QuorumPreflightHalted` to `IdentityStageDisposition::PreEffectFailure` (hard-halt ahead of custody writes), `OverflowBackfillInterrupted { .. }` to `IdentityStageDisposition::AmbiguousInFlightFailure` (in-flight checkpointed `PersistEntitlementEnvelope` backfill requiring key-only resume), and the remaining `9` fail-closed pre-write FSM refusals to `IdentityStageDisposition::ValueRefusal` (`IW-05`, `LC-13`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `PreEffectFailure`, `AmbiguousInFlightFailure`, or `ValueRefusal`.
//! - `BRANCH-DISPOSITION-LIFECYCLE-STAGE`: Condition: `self` is `LifecycleStage(refusal)`.
//!   Decision: exhaustive `match` maps `CustodyUpgradeVerificationFailed { .. }` to `IdentityStageDisposition::SettledPostEffectFailure` (post-write verification failure on `Compensable` `UpgradeCustodyInPlace` requiring rollback compensation; `IW-02`, `IW-04`) and the remaining `5` pre-effect operational refusals to `IdentityStageDisposition::ValueRefusal`.
//!   Dependency: none.
//!   Outcome: returns `SettledPostEffectFailure` or `ValueRefusal`.
//!
//! Branches (`IdentityLifecycleError::failed_capability`):
//! - `BRANCH-FAILED-CAPABILITY-EXPLICIT-SUBSYSTEM`: Condition: `self` is `IdempotencyStore(_)`, `Wallet(_)`, `PairingStage(_)`, `RecoveryBundle(_)`, `OfflineKit(_)`, `BackupPolicy(_)`, `RestoreFsm(_)`, or any `LifecycleStage(refusal)` variant.
//!   Decision: exhaustive `match` maps `IdempotencyStore` and `LifecycleStage(MissingInFlightCheckpoint)` to `IdempotencyCustody`, `Wallet` to `ExternalWalletSigning`, `PairingStage` to `Q17gReaderPairing`, `RecoveryBundle | OfflineKit | BackupPolicy | RestoreFsm` to `IdentityRecovery`, `LifecycleStage(CustodyUpgradeVerificationFailed { .. })` to `CustodyInPlaceUpgrade`, `LifecycleStage(RevocationViewStale { .. })` to `RevokedDeviceLocalPurge`, `LifecycleStage(AuthorityRotationBindingDrift)` to `AuthorityRotation`, `LifecycleStage(PqRotationRequiresExistingAnchor)` to `PqKeyCommitmentRotation`, and `LifecycleStage(EnvelopeKeyOverlapsWalletKey)` to `EnvelopeKeyRegistration` (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the specific concrete-independent `IdentityStageFailedCapability`.
//! - `BRANCH-FAILED-CAPABILITY-FROM-OPERATION`: Condition: `self` is any of the remaining `16` variants (`Entropy`, `Clock`, `AtRestCipher`, `Hashing`, `Kdf`, `Signature`, `ChainForms`, `Envelope`, `Chain`, `QuorumView`, `Custody`, `Identity`, `Submission`, `DeclarationPolicy`, `StageDeclaration`, or `CompositionRefusal`).
//!   Decision: delegates capability attribution directly to `IdentityStageFailedCapability::from_operation_kind(operation)` from [`identity_stage_port::error`].
//!   Dependency: `IdentityStageFailedCapability::from_operation_kind`.
//!   Outcome: returns the deterministic `IdentityStageFailedCapability` for `operation`.
//!
//! Branches (`IdentityLifecycleError::safe_recovery_action`):
//! - `BRANCH-RECOVERY-ACTION-AMBIGUOUS-IN-FLIGHT`: Condition: `self.disposition() == IdentityStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: returns `IdentityStageRecoveryAction::ReconcileInFlightStage` so unsettled in-flight mutations reconcile by `ExecutionStageIdempotencyKey` with zero insecure bypasses (`XA-04`).
//!   Dependency: `IdentityLifecycleError::disposition`.
//!   Outcome: returns `IdentityStageRecoveryAction::ReconcileInFlightStage`.
//! - `BRANCH-RECOVERY-ACTION-SETTLED-POST-EFFECT`: Condition: `self.disposition() == IdentityStageDisposition::SettledPostEffectFailure`.
//!   Decision: maps `LifecycleStage(CustodyUpgradeVerificationFailed { .. })` or `operation == IdentityStageOperationKind::UpgradeCustodyInPlace` to `VerifyCustodyAndRollback`, `operation == IdentityStageOperationKind::PurgeRevokedDeviceLocalState` to `CompleteRevokedDevicePurge`, `operation == IdentityStageOperationKind::RotateAuthority` to `VerifyPrincipalAndAuthorityBindings`, and all other settled post-effect failures to `InspectSettledOutcomeAndReplan` (`IW-02`, `IW-04`, `IW-06`, `EC-04`, `XA-04`).
//!   Dependency: `IdentityLifecycleError::disposition`.
//!   Outcome: returns the exact settled `IdentityStageRecoveryAction` matching `IdentityStageSettledRecoveryAction::into_recovery_action`.
//! - `BRANCH-RECOVERY-ACTION-PRE-EFFECT-LOCAL`: Condition: `self.disposition()` is `ValueRefusal` or `PreEffectFailure` and `self` is `DeclarationPolicy`, `StageDeclaration`, `CompositionRefusal`, `RecoveryBundle`, `OfflineKit`, `BackupPolicy`, `RestoreFsm`, or `LifecycleStage`.
//!   Decision: exhaustive `match` maps `RestoreFsm(ReaderRoleForbidden)` to `ReauthenticateOnRootDevice`, `LifecycleStage(RevocationViewStale { .. })` to `CompleteRevokedDevicePurge`, `LifecycleStage(AuthorityRotationBindingDrift)` to `VerifyPrincipalAndAuthorityBindings`, `RecoveryBundle(Argon2idDerivationFailed) | OfflineKit(CompanionSheetRenderFailed) | RestoreFsm(QuorumPreflightHalted)` to `RetryAfterResolvingDependency`, and all other pre-effect local refusals to `FixPlanOrReceiptForm` (`IW-04`, `IW-05`, `IW-06`, `EC-04`, `XA-04`).
//!   Dependency: `IdentityLifecycleError::disposition`.
//!   Outcome: returns the exact pre-effect `IdentityStageRecoveryAction` matching `IdentityStagePreEffectRecoveryAction::into_recovery_action`.
//! - `BRANCH-RECOVERY-ACTION-PRE-EFFECT-INNER-PORT`: Condition: `self.disposition()` is `ValueRefusal` or `PreEffectFailure` and `self` is any of the `16` inner-port or `QuorumView` variants.
//!   Decision: on `ValueRefusal`, maps `PurgeRevokedDeviceLocalState` to `CompleteRevokedDevicePurge`, `RotateAuthority` to `VerifyPrincipalAndAuthorityBindings`, `UpgradeCustodyInPlace` to `VerifyCustodyAndRollback`, and all other operations to `FixPlanOrReceiptForm`; on `PreEffectFailure`, maps `UpgradeCustodyInPlace` to `VerifyCustodyAndRollback` and all other operations to `RetryAfterResolvingDependency` (`XA-04`).
//!   Dependency: `IdentityLifecycleError::disposition`.
//!   Outcome: returns the exact pre-effect `IdentityStageRecoveryAction` matching `IdentityStagePreEffectRecoveryAction::into_recovery_action`.
//!
//! Branches (`IdentityLifecycleError::into_identity_stage_error`):
//! - `BRANCH-PROJECT-PRE-EFFECT-WITH-UNCONSUMED-INPUTS`: Condition: `self.disposition().into_narrowing()` is `IdentityStageDispositionNarrowing::BeforeCustody(pre_effect_disposition)`.
//!   Decision: computes `failed_capability = self.failed_capability(params.operation)` and the matching narrowed `IdentityStagePreEffectRecoveryAction`, boxes `self` unchanged as uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>`, and constructs `IdentityStageError` via `IdentityStageError::from_pre_effect_member_source` carrying `params.unconsumed_inputs` intact by move (`IW-04`, `IW-05`, `XA-04`).
//!   Dependency: `IdentityLifecycleError::disposition`, `IdentityStageDisposition::into_narrowing`, `IdentityLifecycleError::failed_capability`, and `IdentityStageError::from_pre_effect_member_source` from [`identity_stage_port::error`].
//!   Outcome: returns `IdentityStageError` whose `downcast_member_source_ref::<IdentityLifecycleError>()` recovers `&self` and whose `into_unconsumed_inputs()` returns `params.unconsumed_inputs` intact.
//! - `BRANCH-PROJECT-SETTLED-POST-EFFECT`: Condition: `self.disposition().into_narrowing()` is `IdentityStageDispositionNarrowing::SettledOrInFlight(IdentityStagePostEffectDisposition::SettledPostEffect)`.
//!   Decision: computes `failed_capability = self.failed_capability(params.operation)` and the matching narrowed `IdentityStageSettledRecoveryAction`, drops `params.unconsumed_inputs` (scrubbing any unextracted wrappers in place), boxes `self` unchanged, and constructs `IdentityStageError` via `IdentityStageError::from_post_effect_member_source` under `IdentityStagePostEffectMemberOutcome::SettledPostEffect { recovery_action }`.
//!   Dependency: `IdentityLifecycleError::disposition`, `IdentityStageDisposition::into_narrowing`, `IdentityLifecycleError::failed_capability`, and `IdentityStageError::from_post_effect_member_source` from [`identity_stage_port::error`].
//!   Outcome: returns `IdentityStageError` holding `SettledPostEffectFailure`, opaque `IdentityLifecycleError` source, and `IdentityStageUnconsumedInputs::None`.
//! - `BRANCH-PROJECT-AMBIGUOUS-IN-FLIGHT`: Condition: `self.disposition().into_narrowing()` is `IdentityStageDispositionNarrowing::SettledOrInFlight(IdentityStagePostEffectDisposition::AmbiguousInFlight)`.
//!   Decision: computes `failed_capability = self.failed_capability(params.operation)`, drops `params.unconsumed_inputs`, boxes `self` unchanged, and constructs `IdentityStageError` via `IdentityStageError::from_post_effect_member_source` under `IdentityStagePostEffectMemberOutcome::AmbiguousInFlight` (fixing `IdentityStageRecoveryAction::ReconcileInFlightStage`).
//!   Dependency: `IdentityLifecycleError::disposition`, `IdentityStageDisposition::into_narrowing`, `IdentityLifecycleError::failed_capability`, and `IdentityStageError::from_post_effect_member_source` from [`identity_stage_port::error`].
//!   Outcome: returns `IdentityStageError` holding `AmbiguousInFlightFailure`, `ReconcileInFlightStage`, opaque `IdentityLifecycleError` source, and `IdentityStageUnconsumedInputs::None`.
//!
//! Branches (`From<...>` conversions into `IdentityLifecycleError`):
//! - `BRANCH-FROM-INNER-PORT-AND-LOCAL-REFUSALS`: Condition: any of the `16` inner-port / `QuorumView` error types, `AccountLifecycleDeclarationError`, `IdentityStageDeclarationError`, `IdentityStageCompositionRefusal`, or the `5` concrete-local refusal enums is converted into `IdentityLifecycleError` via `From::from`.
//!   Decision: moves the error unchanged into its corresponding `IdentityLifecycleError` variant, boxing all `16` inner-port / `QuorumView` errors and `IdentityStageCompositionRefusal` to keep `std::mem::size_of::<IdentityLifecycleError>() < 128` bytes.
//!   Dependency: `Box::new` on boxed variants.
//!   Outcome: returns the owning `IdentityLifecycleError` preserving full inner error fidelity.
//!
//! Branches (`IdentityLifecycleError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-EQ-MATCH-AND-FEATURE-PARITY`: Condition: two `IdentityLifecycleError` values share the same variant and equal payloads (comparing directly via `PartialEq` on all `22` unconditionally-`PartialEq` variants, and on `ChainForms` and `Custody` comparing via test-configuration `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` or non-secret outer metadata equality under `#[cfg(not(any(test, feature = "test-support")))]`).
//!   Decision: evaluates variant-local equality without reading raw secret or single-use payload bytes in non-test builds.
//!   Dependency: inner error `PartialEq` and outer metadata accessors on `ChainFormsError` ([`chain_forms_port::error`]) and `CustodyError` ([`custody_port::error`]).
//!   Outcome: returns `true`.
//! - `BRANCH-EQ-VARIANT-OR-PAYLOAD-MISMATCH`: Condition: two `IdentityLifecycleError` values occupy distinct variants or hold unequal inner errors or refusal payloads.
//!   Decision: detects the variant or payload discrepancy.
//!   Dependency: inner error `PartialEq` and outer metadata accessors.
//!   Outcome: returns `false`.
//!
//! Branches (`Display`, `Debug`, and `std::error::Error::source` across `IdentityLifecycleError` and all five domain-local refusal enums):
//! - `BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: `IdentityLifecycleError`, `RecoveryBundleRefusal`, `OfflineKitRefusal`, `BackupPolicyRefusal`, `RestoreFsmRefusal`, or `LifecycleStageRefusal` is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: exhaustive `match` formats closed identifier `name()` spellings, numeric bounds, non-secret key/version labels, or inner error `Display`/`Debug`, emitting zero raw secret bytes, zero passphrases, zero vendor error types, and zero insecure bypass advice (`CR-07`, `XA-04`).
//!   Dependency: closed identifier `name()` methods, `SuiteChainFormsIdentifier::name` from [`protocol_products::compatibility_suite`], inner error `Display`/`Debug`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-INNER-AND-DECLARATION`: Condition: `std::error::Error::source(&self)` is called on `IdentityLifecycleError` carrying any of the `16` inner-port / `QuorumView` variants, `DeclarationPolicy`, `StageDeclaration`, or `CompositionRefusal`.
//!   Decision: exhaustive `match` borrows the inner error unchanged as `Some(&(dyn std::error::Error + 'static))` so callers recover inner family errors and nested opaque member sources via standard error-chain downcasting.
//!   Dependency: none.
//!   Outcome: returns `Some(inner_error)`.
//! - `BRANCH-ERROR-SOURCE-NONE-ON-LOCAL-REFUSAL`: Condition: `std::error::Error::source(&self)` is called on `IdentityLifecycleError` carrying `RecoveryBundle(_)`, `OfflineKit(_)`, `BackupPolicy(_)`, `RestoreFsm(_)`, or `LifecycleStage(_)`.
//!   Decision: reports no lower-level `std::error::Error` source on self-contained concrete-local refusals so zero vendor error objects cross the error chain.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod identifiers;
mod interface;
mod member_error;
mod member_error_conversions;
mod member_error_eq;
mod member_error_eq_tail;
mod member_error_projection;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_dispositions;
#[cfg(test)]
mod test_member_error;
#[cfg(test)]
mod test_projection;
#[cfg(test)]
mod test_recovery_and_capability;

pub use self::interface::{
    BackupPolicyRefusal, BackupVerificationPhase, IdentityLifecycleError,
    IdentityLifecycleErrorKind, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
    OfflineKitRefusal, RecoveryBundleRefusal, RestoreFsmRefusal, RestoreFsmState,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdentityLifecycleProjectionParamsOverrides, build_identity_lifecycle_error,
    build_identity_lifecycle_projection_params,
};
