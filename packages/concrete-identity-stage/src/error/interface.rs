//! Closed identifiers, domain-local secret-free refusal enums, projection parameters, and uniquely owned [`IdentityLifecycleError`] surface for [`super`].

use at_rest_cipher_port::error::AtRestCipherError;
use chain_forms_port::error::ChainFormsError;
use chain_port::error::ChainError;
use chain_port::quorum_view::QuorumViewError;
use clock_port::error::ClockError;
use custody_port::error::CustodyError;
use entropy_port::error::EntropyError;
use envelope_port::error::EnvelopeError;
use hashing_port::error::HashingError;
use idempotency_store_port::error::IdempotencyStoreError;
use identity_port::error::IdentityError;
use identity_stage_port::acceptance::IdentityStageCompositionRefusal;
use identity_stage_port::declaration::{
    IdentityStageDeclarationError, IdentityStageOperationKind, IdentityStageUnconsumedInputs,
};
use kdf_port::error::KdfError;
use pairing_stage_port::error::PairingStageError;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use signature_port::error::SignatureError;
use submission_port::error::SubmissionError;
use wallet_port::error::WalletError;

use crate::declaration::AccountLifecycleDeclarationError;

/// Closed discriminant classifying every [`IdentityLifecycleError`] variant without matching payloads or formatting `Debug` (`IW-01`–`IW-07`, `EC-04`, `LC-13`, `CR-07`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, CR-07, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-ERROR-IDENTIFIER-SPELLING
/// // Contract: IdentityLifecycleErrorKind::ALL is strictly ascending under derived Ord and maps every variant to its distinct canonical snake-case name().
/// // Arrange: IdentityLifecycleErrorKind::ALL across all 24 closed variants.
/// // Act: check adjacent Ord pairs and inspect name() on Entropy and LifecycleStage.
/// // Assert: ALL has 24 strictly ascending variants and canonical spellings match.
/// use concrete_identity_stage::error::IdentityLifecycleErrorKind;
///
/// // Arrange
/// let all = IdentityLifecycleErrorKind::ALL;
///
/// // Act
/// let ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let first_name = IdentityLifecycleErrorKind::Entropy.name();
/// let last_name = IdentityLifecycleErrorKind::LifecycleStage.name();
///
/// // Assert
/// assert_eq!(all.len(), 24);
/// assert!(ascending);
/// assert_eq!(first_name, "entropy");
/// assert_eq!(last_name, "lifecycle_stage");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityLifecycleErrorKind {
    /// Confined `entropy-port` error (`"entropy"`).
    Entropy,
    /// Confined `clock-port` error (`"clock"`).
    Clock,
    /// Confined `idempotency-store-port` error (`"idempotency_store"`).
    IdempotencyStore,
    /// Confined `at-rest-cipher-port` error (`"at_rest_cipher"`).
    AtRestCipher,
    /// Confined `hashing-port` error (`"hashing"`).
    Hashing,
    /// Confined `kdf-port` error (`"kdf"`).
    Kdf,
    /// Confined `signature-port` error (`"signature"`).
    Signature,
    /// Confined `chain-forms-port` error (`"chain_forms"`).
    ChainForms,
    /// Confined `envelope-port` error (`"envelope"`).
    Envelope,
    /// Confined `chain-port` error (`"chain"`).
    Chain,
    /// Confined `chain-port/quorum_view` error (`"quorum_view"`).
    QuorumView,
    /// Confined `custody-port` error (`"custody"`).
    Custody,
    /// Confined `pairing-stage-port` error (`"pairing_stage"`).
    PairingStage,
    /// Confined `wallet-port` error (`"wallet"`).
    Wallet,
    /// Confined `identity-port` error (`"identity"`).
    Identity,
    /// Confined `submission-port` error (`"submission"`).
    Submission,
    /// Confined intra-package `declaration` policy refusal (`"declaration_policy"`).
    DeclarationPolicy,
    /// Confined `identity-stage-port/declaration` error (`"stage_declaration"`).
    StageDeclaration,
    /// Confined `identity-stage-port/acceptance` composition refusal (`"composition_refusal"`).
    CompositionRefusal,
    /// Concrete-local `.ctrecovery.json` recovery-bundle refusal (`"recovery_bundle"`).
    RecoveryBundle,
    /// Concrete-local offline recovery kit refusal (`"offline_kit"`).
    OfflineKit,
    /// Concrete-local progressive backup-policy refusal (`"backup_policy"`).
    BackupPolicy,
    /// Concrete-local `S0`–`S9` fresh-profile restore-FSM refusal (`"restore_fsm"`).
    RestoreFsm,
    /// Concrete-local identity lifecycle operational refusal (`"lifecycle_stage"`).
    LifecycleStage,
}

/// Closed phase identifier typing mandatory zero-plaintext setup round-trip verification failures (`IW-05`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupVerificationPhase {
    /// Bounded intake parsing and admission of the `.ctrecovery.json` bundle (`"bundle_parse_and_admit"`).
    BundleParseAndAdmit,
    /// `Argon2id` / `KMAC256` derivation and constant-time `CMT-4` key-commitment verification (`"kdf_and_key_commitment"`).
    KdfAndKeyCommitment,
    /// Single-use `AES-256-GCM` decryption and plaintext-free verification (`"aead_decrypt_and_verify"`).
    AeadDecryptAndVerify,
    /// Principal-bound `BackupVerificationReceipt` persistence in `ST-04` configuration (`"receipt_persistence"`).
    ReceiptPersistence,
}

/// Closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore-FSM state identifier (`IW-05`, `LC-13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestoreFsmState {
    /// `S0`: initial profile entry inspection (`"profile_entry"`).
    ProfileEntry,
    /// `S1`: `SI-20` cache-only and healthy-profile preservation gate (`"cache_and_health_gate"`).
    CacheAndHealthGate,
    /// `S2`: crash-resume reconciliation and 3-layer `Reader` role refusal gate (`"crash_resume_and_role_gate"`).
    CrashResumeAndRoleGate,
    /// `S3`: explicit 2-branch fresh-profile restore selection (`"fresh_profile_branch"`).
    FreshProfileBranch,
    /// `S4A`/`S4B`: local continuity and pre-binding verification (`"local_continuity_and_pre_binding"`).
    LocalContinuityAndPreBinding,
    /// `S5`: `2`-of-`3` `XA-06` quorum preflight via `clock-port` `τ_soft` (`"quorum_preflight"`).
    QuorumPreflight,
    /// `S6`: `PreserveBindings` or on-chain-first `ML-DSA-87` `ExplicitRotation` (`"binding_or_rotation"`).
    BindingOrRotation,
    /// `S7`: single-call `RecoverRootFromHolderSeed` root-seed recovery (`"root_seed_recovery"`).
    RootSeedRecovery,
    /// `S8`: checkpointed `> 256` `PersistEntitlementEnvelope` overflow backfill (`"overflow_backfill"`).
    OverflowBackfill,
    /// `S9`: `LC-13` active-signer audit and finalization (`"active_signer_audit"`).
    ActiveSignerAudit,
}

/// Secret-free concrete-local refusal enum for `.ctrecovery.json` recovery-bundle intake, KDF, commitment, AEAD, and provenance checks (`IW-05`, `CR-07`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, CR-07, XA-04, BRANCH-DISPOSITION-RECOVERY-BUNDLE, BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE
/// // Contract: RecoveryBundleRefusal renders secret-free Display text and classifies Argon2idDerivationFailed as PreEffectFailure while parse refusals classify as ValueRefusal.
/// // Arrange: BytesExceedMaximum and Argon2idDerivationFailed refusals converted into IdentityLifecycleError.
/// // Act: inspect disposition() and format Display text.
/// // Assert: dispositions match ValueRefusal and PreEffectFailure and Display text carries non-secret diagnostic bounds.
/// use concrete_identity_stage::error::{IdentityLifecycleError, RecoveryBundleRefusal};
/// use identity_stage_port::error::IdentityStageDisposition;
///
/// // Arrange
/// let bounds_err = IdentityLifecycleError::from(RecoveryBundleRefusal::BytesExceedMaximum {
///     actual_bytes: 40_000,
///     max_bytes: 32_768,
/// });
/// let kdf_err = IdentityLifecycleError::from(RecoveryBundleRefusal::Argon2idDerivationFailed);
///
/// // Act
/// let bounds_disp = bounds_err.disposition();
/// let kdf_disp = kdf_err.disposition();
/// let bounds_text = bounds_err.to_string();
///
/// // Assert
/// assert_eq!(bounds_disp, IdentityStageDisposition::ValueRefusal);
/// assert_eq!(kdf_disp, IdentityStageDisposition::PreEffectFailure);
/// assert!(bounds_text.contains("40000"));
/// assert!(bounds_text.contains("32768"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryBundleRefusal {
    /// Raw bundle input exceeded the bounded intake ceiling (`<= 32_768` bytes).
    BytesExceedMaximum {
        /// Observed raw input byte count.
        actual_bytes: usize,
        /// Inclusive maximum admitted byte count.
        max_bytes: usize,
    },
    /// Raw bundle input was not valid UTF-8 text.
    InvalidUtf8,
    /// JSON object/array nesting exceeded the bounded intake depth ceiling (`<= 4`).
    JsonDepthExceedsMaximum {
        /// Inclusive maximum admitted JSON nesting depth.
        max_depth: usize,
    },
    /// JSON object contained a duplicate key name.
    DuplicateJsonKey {
        /// Non-secret duplicate JSON key name.
        key: String,
    },
    /// JSON object contained an unrecognized field name.
    UnknownJsonField {
        /// Non-secret unrecognized JSON field name.
        field_name: String,
    },
    /// Recovery bundle failed syntactic or structural JSON parsing.
    MalformedSyntax,
    /// Recovery bundle declared an unsupported schema version label.
    UnsupportedBundleVersion {
        /// Non-secret version string from the bundle header.
        version_text: String,
    },
    /// Recovery bundle declared an unsupported KDF profile label.
    UnsupportedKdfProfile {
        /// Non-secret KDF profile label from the bundle header.
        profile_text: String,
    },
    /// Supplied `Argon2id` parameters violated configured memory, iteration, or lane bounds.
    Argon2idBoundsRefused,
    /// `Argon2id` key derivation failed during pre-effect computation.
    Argon2idDerivationFailed,
    /// Passphrase failed EFF word-count or NIST SP 800-63B-4 policy validation without echoing the passphrase.
    PassphrasePolicyRefused,
    /// Canonical binary AAD or ciphertext framing failed structural validation.
    InvalidAadOrCiphertextFraming,
    /// Constant-time `CMT-4` key commitment failed verification.
    KeyCommitmentMismatch,
    /// Single-use `AES-256-GCM` authentication tag verification failed.
    AeadAuthenticationFailed,
    /// Optional pre-KDF `ML-DSA-87` provenance signature failed verification.
    ProvenanceSignatureInvalid,
}

/// Secret-free concrete-local refusal enum for split-factor offline recovery kit rendering and decoding (`IW-05`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineKitRefusal {
    /// Plaintext `holder_seed` export or PDF rendering was refused by policy.
    PlaintextHolderSeedForbidden,
    /// Encrypted paper QR payload exceeded the bounded QR version capacity.
    QrCapacityExceeded {
        /// Observed encoded payload byte count.
        actual_bytes: usize,
        /// Inclusive maximum admitted QR payload byte count.
        max_bytes: usize,
    },
    /// Chunked BIP-350 Bech32m encoding or checksum validation failed.
    InvalidBech32mEncoding,
    /// Bech32m chunk line exceeded the bounded character length (`<= 65` chars).
    Bech32mLineLengthExceeded {
        /// Observed line character length.
        actual_chars: usize,
        /// Inclusive maximum admitted line character length.
        max_chars: usize,
    },
    /// Chunked Bech32m sequence was missing one or more expected chunks.
    IncompleteBech32mSequence {
        /// Expected total chunk count declared in the sequence header.
        expected_chunks: u16,
        /// Observed distinct chunk count collected before refusal.
        observed_chunks: u16,
    },
    /// Companion recovery sheet rendering failed prior to any irreversible effect.
    CompanionSheetRenderFailed,
}

/// Secret-free concrete-local refusal enum for progressive backup-policy gates and setup round-trip verification (`IW-05`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupPolicyRefusal {
    /// Blocking Tier 2 progressive backup gate prevented the gated operation.
    Tier2GateBlocked {
        /// Static secret-free identifier naming the blocking Tier 2 gate.
        gate_name: &'static str,
    },
    /// Tier 3 `SI-18` explicit removal confirmation was not present.
    Tier3RemovalConfirmationRequired,
    /// Mandatory 4-phase zero-plaintext setup round-trip verification failed in `phase`.
    RoundTripVerificationFailed {
        /// Closed [`BackupVerificationPhase`] where setup verification failed.
        phase: BackupVerificationPhase,
    },
    /// Stored `BackupVerificationReceipt` principal disagreed with the active account principal.
    ReceiptPrincipalMismatch,
    /// Stored `BackupVerificationReceipt` was stale or absent.
    ReceiptStaleOrMissing,
}

/// Secret-free concrete-local refusal enum for fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM transitions (`IW-05`, `LC-13`, `CR-07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreFsmRefusal {
    /// Restore was attempted under `SI-20` cache-only mode.
    CacheOnlyModeForbidden,
    /// Existing healthy profile was preserved rather than overwritten.
    HealthyProfilePreserved,
    /// `DeviceRole::Reader` attempted a root-only fresh-profile restore workflow.
    ReaderRoleForbidden,
    /// Caller did not select an explicit fresh-profile restore branch.
    FreshProfileBranchUnselected,
    /// Local continuity verification (`CT-KEY-COMMIT-V1`, AAD, or `B_freeze`) failed.
    LocalContinuityFailed,
    /// `2`-of-`3` `XA-06` quorum preflight hard-halted ahead of custody writes.
    QuorumPreflightHalted,
    /// `S4B` pre-binding gate refused restore on `chain_forms` (such as `Base` pending unbound account view).
    PreBindingGateRefused {
        /// Closed [`SuiteChainFormsIdentifier`] refused by the pre-binding gate.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// `ExplicitRotation` attempted without completing on-chain-first `ML-DSA-87` rotation.
    ExplicitRotationRequiresOnChainFirst,
    /// Checkpointed `> 256` `PersistEntitlementEnvelope` overflow backfill was interrupted in flight.
    OverflowBackfillInterrupted {
        /// Zero-based chunk index interrupted during backfill.
        chunk_index: u16,
        /// Total number of overflow chunks planned for backfill.
        total_chunks: u16,
    },
    /// Last active control branch was protected against removal or overwrite.
    LastControlBranchProtected,
    /// Restore FSM refused an invalid transition from `from_state` to `to_state`.
    InvalidStateTransition {
        /// Current [`RestoreFsmState`] before the refused transition.
        from_state: RestoreFsmState,
        /// Target [`RestoreFsmState`] that was not admitted from `from_state`.
        to_state: RestoreFsmState,
    },
}

/// Secret-free concrete-local refusal enum for identity lifecycle operational invariants (`IW-01`–`IW-07`, `EC-04`, `LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleStageRefusal {
    /// Recipient envelope key overlapped an external wallet key.
    EnvelopeKeyOverlapsWalletKey,
    /// `ML-DSA-87` `pq_key_commitment` rotation required an existing active anchor.
    PqRotationRequiresExistingAnchor,
    /// `EC-04` revocation state view exceeded the configured freshness ceiling.
    RevocationViewStale {
        /// Observed revocation state-view age in seconds.
        observed_age_seconds: u32,
        /// Configured inclusive maximum revocation-view age in seconds.
        max_age_seconds: u32,
    },
    /// Post-write verification failed on `Compensable` `UpgradeCustodyInPlace` (`IW-02`, `IW-04`).
    CustodyUpgradeVerificationFailed {
        /// Previous custody adapter schema version retained for rollback.
        previous_version: u32,
        /// Target custody adapter schema version that failed verification.
        target_version: u32,
    },
    /// `IW-06` explicit-publisher authority rotation detected parameter-set, suite, or deployment binding drift.
    AuthorityRotationBindingDrift,
    /// Key-only resume encountered a missing in-flight idempotency checkpoint.
    MissingInFlightCheckpoint,
}

/// Move-only projection parameters pairing the active [`IdentityStageOperationKind`] with any unconsumed single-use inputs (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`).
pub struct IdentityLifecycleProjectionParams {
    /// Active `identity-stage-port` operation kind for capability and recovery-action attribution.
    pub operation: IdentityStageOperationKind,
    /// Unconsumed move-only single-use inputs preserved on pre-effect refusal and dropped/scrubbed on post-effect failure.
    pub unconsumed_inputs: IdentityStageUnconsumedInputs,
}

/// Uniquely owned thread-safe secret-free concrete member error confining all 16 inner port errors unchanged plus declaration, acceptance, and concrete-local refusals (`!Clone`, `!Copy`, `Send + Sync + 'static`, `size_of::<Self>() < 128`, `IW-01`–`IW-07`, `EC-04`, `LC-13`, `CR-07`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, XA-04, BRANCH-FROM-INNER-PORT-AND-LOCAL-REFUSALS, BRANCH-ERROR-KIND-PROJECTION, BRANCH-DISPOSITION-LIFECYCLE-STAGE, BRANCH-FAILED-CAPABILITY-EXPLICIT-SUBSYSTEM, BRANCH-RECOVERY-ACTION-SETTLED-POST-EFFECT, BRANCH-PROJECT-SETTLED-POST-EFFECT, BRANCH-ERROR-SOURCE-NONE-ON-LOCAL-REFUSAL
/// // Contract: IdentityLifecycleError stays under 128 bytes, classifies CustodyUpgradeVerificationFailed as SettledPostEffectFailure on CustodyInPlaceUpgrade with VerifyCustodyAndRollback, projects into IdentityStageError preserving opaque downcasting, and returns None from Error::source on local refusals.
/// // Arrange: LifecycleStageRefusal::CustodyUpgradeVerificationFailed converted via From into IdentityLifecycleError.
/// // Act: inspect size_of, kind, disposition, failed_capability, safe_recovery_action, source, and project via into_identity_stage_error.
/// // Assert: size_of < 128, metadata matches SettledPostEffectFailure / CustodyInPlaceUpgrade / VerifyCustodyAndRollback, source is None, and projected IdentityStageError downcasts back to IdentityLifecycleError with empty unconsumed inputs.
/// use std::error::Error;
/// use concrete_identity_stage::error::{
///     IdentityLifecycleError, IdentityLifecycleErrorKind, IdentityLifecycleProjectionParams,
///     LifecycleStageRefusal,
/// };
/// use identity_stage_port::declaration::{
///     IdentityStageOperationKind, IdentityStageUnconsumedInputs,
/// };
/// use identity_stage_port::error::{
///     IdentityStageDisposition, IdentityStageFailedCapability, IdentityStageRecoveryAction,
/// };
///
/// // Arrange
/// let refusal = LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
///     previous_version: 1,
///     target_version: 2,
/// };
/// let error = IdentityLifecycleError::from(refusal.clone());
/// let expected = IdentityLifecycleError::from(refusal);
///
/// // Act
/// let byte_size = std::mem::size_of::<IdentityLifecycleError>();
/// let kind = error.kind();
/// let disposition = error.disposition();
/// let capability = error.failed_capability(IdentityStageOperationKind::UpgradeCustodyInPlace);
/// let recovery = error.safe_recovery_action(IdentityStageOperationKind::UpgradeCustodyInPlace);
/// let has_source = error.source().is_some();
/// let projected = error.into_identity_stage_error(IdentityLifecycleProjectionParams {
///     operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
///     unconsumed_inputs: IdentityStageUnconsumedInputs::None,
/// });
///
/// // Assert
/// assert!(byte_size < 128);
/// assert_eq!(kind, IdentityLifecycleErrorKind::LifecycleStage);
/// assert_eq!(disposition, IdentityStageDisposition::SettledPostEffectFailure);
/// assert_eq!(capability, IdentityStageFailedCapability::CustodyInPlaceUpgrade);
/// assert_eq!(recovery, IdentityStageRecoveryAction::VerifyCustodyAndRollback);
/// assert!(!has_source);
/// assert_eq!(
///     projected.downcast_member_source_ref::<IdentityLifecycleError>(),
///     Some(&expected)
/// );
/// assert!(projected.into_unconsumed_inputs().is_empty());
/// ```
#[derive(Debug)]
pub enum IdentityLifecycleError {
    /// Confined `entropy-port` error ([`entropy_port::error`]).
    Entropy(Box<EntropyError>),
    /// Confined `clock-port` error ([`clock_port::error`]).
    Clock(Box<ClockError>),
    /// Confined `idempotency-store-port` error ([`idempotency_store_port::error`]).
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Confined `at-rest-cipher-port` error ([`at_rest_cipher_port::error`]).
    AtRestCipher(Box<AtRestCipherError>),
    /// Confined `hashing-port` error ([`hashing_port::error`]).
    Hashing(Box<HashingError>),
    /// Confined `kdf-port` error ([`kdf_port::error`]).
    Kdf(Box<KdfError>),
    /// Confined `signature-port` error ([`signature_port::error`]).
    Signature(Box<SignatureError>),
    /// Confined `chain-forms-port` error ([`chain_forms_port::error`]).
    ChainForms(Box<ChainFormsError>),
    /// Confined `envelope-port` error ([`envelope_port::error`]).
    Envelope(Box<EnvelopeError>),
    /// Confined `chain-port` error ([`chain_port::error`]).
    Chain(Box<ChainError>),
    /// Confined `chain-port/quorum_view` error ([`chain_port::quorum_view`]).
    QuorumView(Box<QuorumViewError>),
    /// Confined `custody-port` error ([`custody_port::error`]).
    Custody(Box<CustodyError>),
    /// Confined `pairing-stage-port` error ([`pairing_stage_port::error`]).
    PairingStage(Box<PairingStageError>),
    /// Confined `wallet-port` error ([`wallet_port::error`]).
    Wallet(Box<WalletError>),
    /// Confined `identity-port` error ([`identity_port::error`]).
    Identity(Box<IdentityError>),
    /// Confined `submission-port` error ([`submission_port::error`]).
    Submission(Box<SubmissionError>),
    /// Confined intra-package `declaration` policy refusal ([`crate::declaration`]).
    DeclarationPolicy(AccountLifecycleDeclarationError),
    /// Confined `identity-stage-port/declaration` error ([`identity_stage_port::declaration`]).
    StageDeclaration(IdentityStageDeclarationError),
    /// Confined `identity-stage-port/acceptance` composition refusal ([`identity_stage_port::acceptance`]).
    CompositionRefusal(Box<IdentityStageCompositionRefusal>),
    /// Concrete-local `.ctrecovery.json` recovery-bundle refusal.
    RecoveryBundle(RecoveryBundleRefusal),
    /// Concrete-local offline recovery kit refusal.
    OfflineKit(OfflineKitRefusal),
    /// Concrete-local progressive backup-policy refusal.
    BackupPolicy(BackupPolicyRefusal),
    /// Concrete-local `S0`–`S9` fresh-profile restore-FSM refusal.
    RestoreFsm(RestoreFsmRefusal),
    /// Concrete-local identity lifecycle operational refusal.
    LifecycleStage(LifecycleStageRefusal),
}
