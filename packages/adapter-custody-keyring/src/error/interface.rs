//! Public closed error-classification identifiers, boundary refusal, member cause sum, outcome/parameter/split structs, and uniquely owned pointer-sized [`KeyringCustodyError`] for [`super`].

use at_rest_cipher_port::error::AtRestCipherError;
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_port::error::ChainError;
use credential_store_port::error::CredentialStoreError;
use custody_port::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyOperationKind, CustodyRecordKind,
    CustodyRecoveryMode, CustodyUserPresenceMode, DeviceRole,
};
use custody_port::error::{
    CustodyDispositionNarrowing, CustodyFailedCapability, CustodyRecoveryAction,
    CustodyUnconsumedInputs, PostCustodyDisposition, PreCustodyDisposition,
};
use entropy_port::error::EntropyError;
use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use kdf_port::error::KdfError;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use signature_port::error::SignatureError;

/// Closed domain tag typing unknown-spelling and unknown-wire-code refusals across [`super`]'s eight error identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringCustodyErrorDomain {
    /// [`KeyringCustodyErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// [`KeyringCustodyFailureCategory`] (`"failure_category"`, wire code `2_u8`).
    FailureCategory,
    /// [`KeyringCustodyInnerPortFamily`] (`"inner_port_family"`, wire code `3_u8`).
    InnerPortFamily,
    /// [`KeyringBlobFramingReason`] (`"blob_framing"`, wire code `4_u8`).
    BlobFraming,
    /// [`KeyringUpgradeVerificationReason`] (`"upgrade_verification"`, wire code `5_u8`).
    UpgradeVerification,
    /// [`KeyringBackupExportPresenceReason`] (`"backup_export_presence"`, wire code `6_u8`).
    BackupExportPresence,
    /// [`KeyringRecoveryVerificationReason`] (`"recovery_verification"`, wire code `7_u8`).
    RecoveryVerification,
    /// [`KeyringDeadlineTarget`] (`"deadline_target"`, wire code `8_u8`).
    DeadlineTarget,
}

/// Closed copyable classification of [`KeyringCustodyCause`] arms for secret-free diagnostics without cloning error payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringCustodyFailureCategory {
    /// Preserved [`CustodyDeclarationError`] invariant refusal (`"declaration_invariant"`, wire code `1_u8`).
    DeclarationInvariant,
    /// Untrusted on-disk custody-blob framing or authenticated-data refusal (`"blob_framing_integrity"`, wire code `2_u8`, `IW-02`, `CR-07`).
    BlobFramingIntegrity,
    /// `IW-02` / `IW-04` re-derived public-key or held-envelope transient decryption verification failure (`"upgrade_verification"`, wire code `3_u8`).
    UpgradeVerification,
    /// `E-UX-05` `DeviceRole::Root` and `XA-02` local-presence enforcement failure on `ReadCustodiedMaterial` (`9_u8`) (`"backup_export_presence"`, wire code `4_u8`, `IW-05`, `XA-04`).
    BackupExportPresence,
    /// `IW-05` `RecoverRootFromHolderSeed` binding, rotation-guard, ceiling, or populated-profile refusal (`"recovery_verification"`, wire code `5_u8`).
    RecoveryVerification,
    /// Configured operational call-deadline ceiling expiration (`"call_deadline_expired"`, wire code `6_u8`).
    CallDeadlineExpired,
    /// Preserved failure raised by one of the eight declared inner family ports (`"inner_port_failure"`, wire code `7_u8`).
    InnerPortFailure,
}

/// Closed identifier naming which declared inner family port raised a preserved inner family error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringCustodyInnerPortFamily {
    /// `credential-store-port` (`"credential_store"`, wire code `1_u8`).
    CredentialStore,
    /// `filesystem-port` (`"filesystem"`, wire code `2_u8`).
    Filesystem,
    /// `idempotency-store-port` (`"idempotency_store"`, wire code `3_u8`).
    IdempotencyStore,
    /// `at-rest-cipher-port` (`"at_rest_cipher"`, wire code `4_u8`).
    AtRestCipher,
    /// `entropy-port` (`"entropy"`, wire code `5_u8`).
    Entropy,
    /// `kdf-port` (`"kdf"`, wire code `6_u8`).
    Kdf,
    /// `signature-port` (`"signature"`, wire code `7_u8`).
    Signature,
    /// `chain-port` (`"chain"`, wire code `8_u8`).
    Chain,
}

/// Closed classification of untrusted on-disk custody-blob framing and authenticated-data rejections without echoing raw blob bytes (`IW-02`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringBlobFramingReason {
    /// Custody blob frame ended before the declared header or payload boundary (`"truncated_frame"`, wire code `1_u8`).
    TruncatedFrame,
    /// Custody blob payload exceeded the admitted framing ceiling (`"oversized_payload"`, wire code `2_u8`).
    OversizedPayload,
    /// Custody blob header version disagreed with the admitted readable blob version set (`"version_header_mismatch"`, wire code `3_u8`).
    VersionHeaderMismatch,
    /// Ciphertext length disagreed with the declared authenticated-encryption framing (`"ciphertext_length_invalid"`, wire code `4_u8`).
    CiphertextLengthInvalid,
    /// Associated authenticated data conflicted with the expected principal, role, or record scope (`"authenticated_data_conflict"`, wire code `5_u8`).
    AuthenticatedDataConflict,
    /// Decrypted or outer custody payload encoding was structurally malformed (`"corrupt_payload_encoding"`, wire code `6_u8`).
    CorruptPayloadEncoding,
}

/// Closed classification of `IW-02` and `IW-04` re-derived public-key and held-envelope transient decryption verification failures before retiring old blobs and wrapping keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringUpgradeVerificationReason {
    /// Re-derived principal or public-key commitment disagreed with the pre-upgrade identity binding (`"rederived_identity_mismatch"`, wire code `1_u8`).
    RederivedIdentityMismatch,
    /// Transient decryption of a held entitlement envelope failed under the staged wrapping key (`"held_envelope_decryption_failed"`, wire code `2_u8`).
    HeldEnvelopeDecryptionFailed,
    /// Finalization was attempted on a staged blob that had not completed verification (`"staged_blob_unverified"`, wire code `3_u8`).
    StagedBlobUnverified,
    /// Held-envelope upgrade verification exceeded the declared credential-suite ceiling (`"suite_ceiling_exceeded"`, wire code `4_u8`).
    SuiteCeilingExceeded,
    /// Held-envelope upgrade verification exceeded the declared envelope-count ceiling (`"envelope_ceiling_exceeded"`, wire code `5_u8`).
    EnvelopeCeilingExceeded,
}

/// Closed classification of `E-UX-05` `DeviceRole::Root` and `XA-02` local-presence enforcement failures on `ReadCustodiedMaterial` (`9_u8`) for backup export without suggesting presence bypasses (`IW-05`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringBackupExportPresenceReason {
    /// Backup export was attempted from a non-`DeviceRole::Root` custody profile (`"root_role_required"`, wire code `1_u8`).
    RootRoleRequired,
    /// Required `XA-02` local user-presence approval was not presented (`"approval_missing"`, wire code `2_u8`).
    ApprovalMissing,
    /// Local user-presence approval was explicitly denied by the operator (`"approval_denied"`, wire code `3_u8`).
    ApprovalDenied,
    /// Local user-presence challenge nonce expired before approval was verified (`"nonce_expired"`, wire code `4_u8`).
    NonceExpired,
    /// Local user-presence prompt reached its configured deadline ceiling without approval (`"prompt_timed_out"`, wire code `5_u8`).
    PromptTimedOut,
}

/// Closed classification of `IW-05` `RecoverRootFromHolderSeed` binding, rotation-guard, ceiling, and populated-profile refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringRecoveryVerificationReason {
    /// Recovered principal disagreed with the expected principal identity (`"principal_mismatch"`, wire code `1_u8`).
    PrincipalMismatch,
    /// Recovered handshake key commitment disagreed with the expected handshake commitment (`"handshake_commitment_mismatch"`, wire code `2_u8`).
    HandshakeCommitmentMismatch,
    /// Recovered post-quantum anchor commitment disagreed with the expected PQ anchor commitment (`"pq_anchor_commitment_mismatch"`, wire code `3_u8`).
    PqAnchorCommitmentMismatch,
    /// `CustodyRecoveryMode::ExplicitRotation` was requested without `SignatureSchemeId::MlDsa87` (`"explicit_rotation_requires_ml_dsa_87"`, wire code `4_u8`).
    ExplicitRotationRequiresMlDsa87,
    /// Recovery encountered more entitlement envelopes than the configured recovery ceiling (`"envelope_limit_exceeded"`, wire code `5_u8`).
    EnvelopeLimitExceeded,
    /// Recovery targeted a profile already populated with conflicting custody state (`"populated_profile_conflict"`, wire code `6_u8`).
    PopulatedProfileConflict,
}

/// Closed identifier naming which configured operational call-deadline ceiling expired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringDeadlineTarget {
    /// `credential-store-port` operational call deadline (`"credential_store"`, wire code `1_u8`).
    CredentialStore,
    /// `filesystem-port` operational call deadline (`"filesystem"`, wire code `2_u8`).
    Filesystem,
    /// `idempotency-store-port` operational call deadline (`"idempotency_store"`, wire code `3_u8`).
    IdempotencyStore,
    /// `at-rest-cipher-port` operational call deadline (`"at_rest_cipher"`, wire code `4_u8`).
    AtRestCipher,
    /// `chain-port` read operational call deadline (`"chain_read"`, wire code `5_u8`).
    ChainRead,
    /// Local user-presence prompt operational deadline (`"user_presence_prompt"`, wire code `6_u8`).
    UserPresencePrompt,
}

/// Two-arm boundary admission outcome for [`KeyringCustodyErrorDomain`].
pub type KeyringCustodyErrorDomainAdmissionReturn =
    Result<KeyringCustodyErrorDomain, KeyringCustodyErrorIdentifierRefusal>;

/// Two-arm boundary admission outcome for [`KeyringCustodyFailureCategory`].
pub type KeyringCustodyFailureCategoryAdmissionReturn =
    Result<KeyringCustodyFailureCategory, KeyringCustodyErrorIdentifierRefusal>;

/// Two-arm boundary admission outcome for [`KeyringCustodyInnerPortFamily`].
pub type KeyringCustodyInnerPortFamilyAdmissionReturn =
    Result<KeyringCustodyInnerPortFamily, KeyringCustodyErrorIdentifierRefusal>;

/// Two-arm boundary admission outcome for [`KeyringBlobFramingReason`].
pub type KeyringBlobFramingReasonAdmissionReturn =
    Result<KeyringBlobFramingReason, KeyringCustodyErrorIdentifierRefusal>;

/// Two-arm boundary admission outcome for [`KeyringUpgradeVerificationReason`].
pub type KeyringUpgradeVerificationReasonAdmissionReturn =
    Result<KeyringUpgradeVerificationReason, KeyringCustodyErrorIdentifierRefusal>;

/// Two-arm boundary admission outcome for [`KeyringBackupExportPresenceReason`].
pub type KeyringBackupExportPresenceReasonAdmissionReturn =
    Result<KeyringBackupExportPresenceReason, KeyringCustodyErrorIdentifierRefusal>;

/// Two-arm boundary admission outcome for [`KeyringRecoveryVerificationReason`].
pub type KeyringRecoveryVerificationReasonAdmissionReturn =
    Result<KeyringRecoveryVerificationReason, KeyringCustodyErrorIdentifierRefusal>;

/// Two-arm boundary admission outcome for [`KeyringDeadlineTarget`].
pub type KeyringDeadlineTargetAdmissionReturn =
    Result<KeyringDeadlineTarget, KeyringCustodyErrorIdentifierRefusal>;

/// Secret-free uniquely owned boundary identifier refusal returned when an unknown text spelling or wire code is presented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyringCustodyErrorIdentifierRefusal {
    /// Boundary text spelling matched no declared variant in `domain`.
    UnrecognizedName {
        /// Closed domain tag of the target identifier.
        domain: KeyringCustodyErrorDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code (including reserved `0_u8`) matched no declared variant in `domain`.
    InvalidWireCode {
        /// Closed domain tag of the target identifier.
        domain: KeyringCustodyErrorDomain,
        /// Unrecognized or reserved `u8` wire code.
        wire_code: u8,
    },
}

/// Move-only closed member cause sum preserving local keyring custody causes, [`CustodyDeclarationError`], and all eight declared inner family-port errors unchanged.
#[derive(Debug)]
pub enum KeyringCustodyCause {
    /// Preserved [`CustodyDeclarationError`] from [`custody_port::declaration`] unchanged.
    Declaration(CustodyDeclarationError),
    /// Untrusted on-disk custody-blob framing or authenticated-data rejection (`IW-02`, `CR-07`).
    BlobFraming {
        /// Closed framing rejection reason.
        reason: KeyringBlobFramingReason,
        /// Parsed custody-blob format version when available.
        blob_version: Option<CustodyBlobVersion>,
        /// Target custody record kind when available.
        record_kind: Option<CustodyRecordKind>,
    },
    /// `IW-02` / `IW-04` in-place upgrade re-derivation or held-envelope verification failure.
    UpgradeVerification {
        /// Closed upgrade-verification failure reason.
        reason: KeyringUpgradeVerificationReason,
        /// Pre-upgrade custody-blob format version.
        source_blob_version: CustodyBlobVersion,
        /// Target staged custody-blob format version.
        target_blob_version: CustodyBlobVersion,
        /// Offending held-envelope credential form when applicable.
        credential_form: Option<CredentialForm>,
    },
    /// `E-UX-05` `DeviceRole::Root` and `XA-02` local-presence enforcement failure on `ReadCustodiedMaterial` (`9_u8`) (`IW-05`, `XA-04`).
    BackupExportPresence {
        /// Active device role attempting backup export.
        device_role: DeviceRole,
        /// Configured local user-presence mode.
        user_presence_mode: CustodyUserPresenceMode,
        /// Closed backup-export presence enforcement failure reason.
        reason: KeyringBackupExportPresenceReason,
    },
    /// `IW-05` `RecoverRootFromHolderSeed` binding, rotation-guard, ceiling, or populated-profile refusal.
    RecoveryVerification {
        /// Requested root-recovery mode.
        recovery_mode: CustodyRecoveryMode,
        /// Expected principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Requested root signing scheme.
        signing_scheme: SignatureSchemeId,
        /// Expected post-quantum anchor commitment form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
        /// Closed recovery-verification refusal reason.
        reason: KeyringRecoveryVerificationReason,
    },
    /// Configured operational call-deadline ceiling expiration (zero measured elapsed duration).
    CallDeadlineExpired {
        /// Closed operational deadline target.
        target: KeyringDeadlineTarget,
        /// Configured operational deadline ceiling in milliseconds.
        deadline_millis: u64,
    },
    /// Preserved inner `credential-store-port` error unchanged.
    CredentialStore(Box<CredentialStoreError>),
    /// Preserved inner `filesystem-port` error unchanged.
    Filesystem(Box<FilesystemError>),
    /// Preserved inner `idempotency-store-port` error unchanged.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Preserved inner `at-rest-cipher-port` error unchanged.
    AtRestCipher(Box<AtRestCipherError>),
    /// Preserved inner `entropy-port` error unchanged.
    Entropy(Box<EntropyError>),
    /// Preserved inner `kdf-port` error unchanged.
    Kdf(Box<KdfError>),
    /// Preserved inner `signature-port` error unchanged.
    Signature(Box<SignatureError>),
    /// Preserved inner `chain-port` error unchanged.
    Chain(Box<ChainError>),
}

/// Move-only outcome classification enforcing pre-custody wrapper recovery eligibility by construction via narrowed [`custody_port::error`] dispositions.
#[derive(Debug)]
pub enum KeyringCustodyErrorOutcome {
    /// Pre-custody failure (`ValueRefusal` or `PreEffectFailure`) carrying moved [`CustodyUnconsumedInputs`].
    Recoverable {
        /// Narrowed pre-custody disposition.
        disposition: PreCustodyDisposition,
        /// Unconsumed secret, recipient-envelope, erased-`R_Z` issuance, and single-use wrappers returned by move.
        unconsumed_inputs: CustodyUnconsumedInputs,
    },
    /// Post-custody or unsettled in-flight failure (`SettledPostEffect` or `AmbiguousInFlight`) carrying zero unconsumed wrappers by type.
    SettledOrAmbiguous {
        /// Narrowed post-custody or in-flight disposition.
        disposition: PostCustodyDisposition,
    },
}

/// Move-only typed constructor parameters for [`KeyringCustodyError::new`].
#[derive(Debug)]
pub struct KeyringCustodyErrorParams {
    /// Optional custody operation kind during which the failure occurred.
    pub operation_kind: Option<CustodyOperationKind>,
    /// Closed custody capability that failed.
    pub failed_capability: CustodyFailedCapability,
    /// Closed bypass-free operator or caller recovery action (`XA-04`).
    pub recovery_action: CustodyRecoveryAction,
    /// Optional stage idempotency key associated with the failing custody call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Preserved local or inner family-port failure cause.
    pub cause: KeyringCustodyCause,
    /// Compile-time-valid pre-custody or post-custody outcome classification.
    pub outcome: KeyringCustodyErrorOutcome,
}

/// Move-only consuming recovery split separating an input-free [`KeyringCustodyError`] from its moved [`CustodyUnconsumedInputs`].
#[derive(Debug)]
pub struct KeyringCustodyErrorRecoverySplit {
    /// Preserved [`KeyringCustodyError`] retaining all metadata and cause with empty [`CustodyUnconsumedInputs`].
    pub error_without_inputs: KeyringCustodyError,
    /// Moved unconsumed secret, recipient-envelope, erased-`R_Z` issuance, and single-use wrappers.
    pub unconsumed_inputs: CustodyUnconsumedInputs,
}

pub(super) struct KeyringCustodyErrorInner {
    pub(super) operation_kind: Option<CustodyOperationKind>,
    pub(super) disposition: CustodyDispositionNarrowing,
    pub(super) failed_capability: CustodyFailedCapability,
    pub(super) recovery_action: CustodyRecoveryAction,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) cause: KeyringCustodyCause,
    pub(super) unconsumed_inputs: CustodyUnconsumedInputs,
}

/// Uniquely owned, pointer-sized, thread-safe, move-only member error for `adapter-custody-keyring` (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-KEYRING-ERROR-NEW-RECOVERABLE, BRANCH-KEYRING-ERROR-METADATA-ACCESSORS, BRANCH-KEYRING-ERROR-UNCONSUMED-INPUT-INSPECTION, BRANCH-KEYRING-ERROR-INTO-CUSTODY-ERROR-RECOVERABLE, BRANCH-KEYRING-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: KeyringCustodyError::new constructs a pointer-sized move-only error carrying BackupExportPresence on ReadCustodiedMaterial and pre-custody SecretWrapper recovery, renders secret-free Debug/Display, and converts infallibly into CustodyError preserving downcast_member_source and moved wrappers.
/// // Arrange: a SecretWrapper inside CustodyUnconsumedInputs and a BackupExportPresence KeyringCustodyErrorParams on ReadCustodiedMaterial.
/// // Act: construct KeyringCustodyError::new, measure size_of::<KeyringCustodyError>(), inspect metadata and secret-free Display/Debug, and convert via into_custody_error().
/// // Assert: size_of equals size_of::<usize>(), member_identifier is Keyring, category is BackupExportPresence, Display/Debug omit raw secret bytes and bypass advice, CustodyError::downcast_member_source recovers the exact cause, and into_unconsumed_inputs returns the intact secret bytes.
/// use adapter_custody_keyring::declaration::KEYRING_CUSTODY_IDENTIFIER;
/// use adapter_custody_keyring::error::{
///     KeyringBackupExportPresenceReason, KeyringCustodyCause, KeyringCustodyError,
///     KeyringCustodyErrorOutcome, KeyringCustodyErrorParams, KeyringCustodyFailureCategory,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
/// };
/// use custody_port::declaration::{
///     CustodyOperationKind, CustodyUserPresenceMode, DeviceRole,
/// };
/// use custody_port::error::{
///     CustodyDisposition, CustodyFailedCapability, CustodyRecoveryAction,
///     CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams,
///     CustodyUnconsumedSlotSet, PreCustodyDisposition,
/// };
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"DOCTEST_HOLDER_SEED_BYTES_000001".to_vec(),
/// })?;
/// let unconsumed_inputs = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
///     slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
///         holder_seed: Some(secret),
///         signing_secret: None,
///         pq_anchor_secret: None,
///         publisher_seed: None,
///     },
/// });
/// let params = KeyringCustodyErrorParams {
///     operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
///     failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
///     recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
///     stage_idempotency_key: None,
///     cause: KeyringCustodyCause::BackupExportPresence {
///         device_role: DeviceRole::Root,
///         user_presence_mode: CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
///         reason: KeyringBackupExportPresenceReason::ApprovalDenied,
///     },
///     outcome: KeyringCustodyErrorOutcome::Recoverable {
///         disposition: PreCustodyDisposition::PreEffectFailure,
///         unconsumed_inputs,
///     },
/// };
///
/// // Act
/// let err = KeyringCustodyError::new(params);
/// let err_size = std::mem::size_of::<KeyringCustodyError>();
/// let member = err.member_identifier();
/// let category = err.category();
/// let secret_forms = err.unconsumed_secret_forms();
/// let rendered = format!("{err}");
/// let debug_rendered = format!("{err:?}");
/// let custody_err = err.into_custody_error();
/// let downcast_category = custody_err
///     .downcast_member_source::<KeyringCustodyError>()
///     .map(KeyringCustodyError::category);
/// let recovered = custody_err.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(err_size, std::mem::size_of::<usize>());
/// assert_eq!(member, KEYRING_CUSTODY_IDENTIFIER);
/// assert_eq!(category, KeyringCustodyFailureCategory::BackupExportPresence);
/// assert_eq!(
///     secret_forms,
///     vec![SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     }]
/// );
/// assert!(rendered.contains("backup_export_presence"));
/// assert!(rendered.contains("approval_denied"));
/// assert!(!rendered.contains("DOCTEST_HOLDER_SEED_BYTES_000001"));
/// assert!(!debug_rendered.contains("DOCTEST_HOLDER_SEED_BYTES_000001"));
/// assert!(!rendered.to_ascii_lowercase().contains("bypass"));
/// assert!(!debug_rendered.to_ascii_lowercase().contains("bypass"));
/// assert_eq!(
///     downcast_category,
///     Some(KeyringCustodyFailureCategory::BackupExportPresence)
/// );
/// assert_eq!(recovered.secrets().len(), 1);
/// assert_eq!(
///     recovered.secrets()[0].expose_secret_bytes(),
///     b"DOCTEST_HOLDER_SEED_BYTES_000001".as_slice()
/// );
/// assert_eq!(
///     CustodyDisposition::PreEffectFailure,
///     PreCustodyDisposition::PreEffectFailure.into_disposition()
/// );
/// Ok::<(), SecretWrapperError>(())
/// ```
pub struct KeyringCustodyError {
    pub(super) inner: Box<KeyringCustodyErrorInner>,
}
