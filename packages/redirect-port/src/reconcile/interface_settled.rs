//! Canonical additive-versioned [`RedirectSettledOutput`] durable outcome-slot value types, decomposition sums, and decode error surface for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, InputFingerprint, OutputSlotCustodyMode,
    SettlementOutcomeKind, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, ServiceDeduplicationIdentity,
};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdView};
use protocol_products::merkle_commitment::{MerkleCommitmentError, MerkleRoot};

use crate::declaration::{
    RedirectDeclarationError, RedirectOutput, RedirectOutputSlotForms, RedirectPassthroughCount,
};

use super::interface_identifiers::RedirectOutcomeSlotVersion;

/// Closed validated scoped-binding decomposition sum making illegal `(RedirectScope, Option<MerkleRoot>)` pairings unrepresentable (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedRedirectBindingParts {
    /// User-level configuration carrying no directory-root commitment.
    User,
    /// Project-level configuration bound to a validated directory [`MerkleRoot`].
    Project {
        /// Validated project directory commitment root.
        directory_root: MerkleRoot,
    },
    /// Workspace-level configuration bound to a validated directory [`MerkleRoot`].
    Workspace {
        /// Validated workspace directory commitment root.
        directory_root: MerkleRoot,
    },
    /// User-level proxy configuration carrying no directory-root commitment.
    ProxyUser,
    /// Directory-scoped proxy configuration bound to a validated directory [`MerkleRoot`].
    ProxyDirectory {
        /// Validated proxy directory commitment root.
        directory_root: MerkleRoot,
    },
    /// User-level custom-registry configuration carrying no directory-root commitment.
    CustomRegistryUser,
    /// Directory-scoped custom-registry configuration bound to a validated directory [`MerkleRoot`].
    CustomRegistryDirectory {
        /// Validated custom-registry directory commitment root.
        directory_root: MerkleRoot,
    },
}

/// Closed validated baseline decomposition sum making illegal `(RedirectBackupBaselineState, Option<MerkleRoot>, Option<RedirectPassthroughCount>)` pairings unrepresentable (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedRedirectBaselineParts {
    /// No host configuration file existed prior to redirect.
    PriorAbsent,
    /// A host configuration file existed prior to redirect with validated `prior_root` and `preserved_passthrough_count`.
    PriorPresent {
        /// Validated pre-mutation host configuration [`MerkleRoot`].
        prior_root: MerkleRoot,
        /// Validated count of preserved passthrough registry rules (`0..=256`).
        preserved_passthrough_count: RedirectPassthroughCount,
    },
}

/// Infallible construction parameters consumed by [`RedirectSettledOutput::from_validated_output`] (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedRedirectSettledOutputParams {
    /// Receipt-validated [`RedirectOutput`] persisted in the durable outcome slot.
    pub output: RedirectOutput,
    /// Decoded authorizing control [`PrincipalIdView`].
    pub principal_view: PrincipalIdView,
    /// Validated scoped-binding decomposition matching `output.backup_snapshot`.
    pub binding_parts: ValidatedRedirectBindingParts,
    /// Validated pre-mutation baseline decomposition matching `output.backup_snapshot`.
    pub baseline_parts: ValidatedRedirectBaselineParts,
    /// Validated applied host configuration [`MerkleRoot`].
    pub applied_config_root: MerkleRoot,
}

/// Closed store-replay candidate admitted by [`RedirectSettledOutput::try_new`] (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectSettledOutputCandidate {
    /// Raw `SettledOutputSlot` canonical byte payload.
    SlotBytes(Vec<u8>),
    /// Boxed durable [`IdempotencyOutcomeRecord`] carrying a single `PublicMultiUse` output slot.
    OutcomeRecord(Box<IdempotencyOutcomeRecord>),
}

/// Boundary admission parameters consumed by [`RedirectSettledOutput::try_new`] (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectSettledOutputConstructorParams {
    /// Expected output slot forms verified against the decoded [`RedirectOutput`].
    pub expected_forms: RedirectOutputSlotForms,
    /// Raw slot bytes or durable `IdempotencyOutcomeRecord` candidate.
    pub candidate: RedirectSettledOutputCandidate,
}

/// Durable outcome-record assembly parameters consumed by [`RedirectSettledOutput::to_outcome_record`] (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectSettledOutcomeRecordParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the settled stage record.
    pub namespace: IdempotencyNamespace,
    /// Stage, inner-call, compensation, or finalizer [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Recorded stage [`InputFingerprint`].
    pub input_fingerprint: InputFingerprint,
    /// Optional external-service deduplication identity recorded with the stage.
    pub deduplication_identity: Option<ServiceDeduplicationIdentity>,
    /// Authoritative [`FencingToken`] under which the output settled.
    pub fencing_token: FencingToken,
    /// Monotonic settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
}

/// Canonical additive-versioned settled-output durable slot value type owning a validated [`RedirectOutput`] and its deterministic `V1` slot byte encoding (`XA-03`, `SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-SETTLED-OUTPUT-FROM-VALIDATED, BRANCH-SETTLED-OUTPUT-TRY-NEW-AND-RECORD-ROUND-TRIP
/// // Contract: RedirectSettledOutput::from_validated_output encodes deterministic V1 slot bytes within 203..=380 bytes and round-trips through to_outcome_record and try_new(OutcomeRecord).
/// // Arrange: a receipt-validated user-scoped BackupAndApply RedirectOutput, matching expected_forms, and durable outcome-record metadata.
/// // Act: construct RedirectSettledOutput via from_validated_output, assemble IdempotencyOutcomeRecord via to_outcome_record, and decode back via RedirectSettledOutput::try_new.
/// // Assert: slot_bytes length lies within MIN_REDIRECT_SETTLED_SLOT_BYTES..=MAX_REDIRECT_SETTLED_SLOT_BYTES, the outcome record matches V1 expected_outcome_record_form, and decoded output equals the original.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
///     PrincipalIdView,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
///     MerkleRootProductConstructorParams, MerkleRootView,
/// };
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
///     RedirectBackupSnapshotForm, RedirectIdentifier, RedirectLoopbackPort,
///     RedirectLoopbackPortConstructorParams, RedirectOperationKind, RedirectOutput,
///     RedirectOutputSlotForms, RedirectOutputSlotFormsParams, RedirectPresentRootForm,
///     RedirectPriorConfigBaseline, RedirectScopeForm, RedirectScopedBinding,
///     RedirectScopedBindingForm, RedirectSnapshotLifecycleState,
/// };
/// use redirect_port::reconcile::{
///     MAX_REDIRECT_SETTLED_SLOT_BYTES, MIN_REDIRECT_SETTLED_SLOT_BYTES, RedirectOutcomeSlotVersion,
///     RedirectSettledOutcomeRecordParams, RedirectSettledOutput, RedirectSettledOutputCandidate,
///     RedirectSettledOutputConstructorParams, ValidatedRedirectBaselineParts,
///     ValidatedRedirectBindingParts, ValidatedRedirectSettledOutputParams,
/// };
///
/// // Arrange
/// let root_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let scope_form = RedirectScopeForm {
///     member: RedirectIdentifier::Npm,
///     scoped_binding: RedirectScopedBindingForm::User,
///     backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     applied_config_root_form: root_form,
/// };
/// let expected_forms = RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
///     operation: RedirectOperationKind::BackupAndApply,
///     scope_form,
/// });
/// let principal_view = PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x21_u8; 20] });
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: principal_view,
/// })?;
/// let applied_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let applied_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: root_form.into_merkle_root_form(),
///     view: MerkleRootView::PlaintextPublic { root: applied_root },
/// })?;
/// let absent_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: MerkleRootForm::PlaintextAbsent {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
///     view: MerkleRootView::PlaintextAbsent,
/// })?;
/// let key = ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///     scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let snapshot = RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
///     form: RedirectBackupSnapshotForm {
///         member: scope_form.member,
///         scoped_binding: scope_form.scoped_binding,
///         backup_policy: scope_form.backup_policy,
///         principal_form: scope_form.principal_form,
///         config_root_form: scope_form.applied_config_root_form,
///         lifecycle_state: RedirectSnapshotLifecycleState::ProvisionalApplied,
///     },
///     originating_key: key,
///     authorizing_principal: principal,
///     scoped_binding: RedirectScopedBinding::User,
///     loopback_port: RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams {
///         port: 4_873,
///     })?,
///     prior_baseline: RedirectPriorConfigBaseline::PriorAbsent {
///         absent_root: absent_product,
///     },
///     applied_config_root: applied_product,
/// })?;
/// let output = RedirectOutput {
///     operation: RedirectOperationKind::BackupAndApply,
///     active_scope_form: scope_form,
///     backup_snapshot: snapshot,
/// };
///
/// // Act
/// let settled = RedirectSettledOutput::from_validated_output(ValidatedRedirectSettledOutputParams {
///     output: output.clone(),
///     principal_view,
///     binding_parts: ValidatedRedirectBindingParts::User,
///     baseline_parts: ValidatedRedirectBaselineParts::PriorAbsent,
///     applied_config_root: applied_root,
/// });
/// let record = settled.to_outcome_record(RedirectSettledOutcomeRecordParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "stage.redirect.npm".to_owned(),
///     })?,
///     stage_key: key.into_stage_idempotency_key(),
///     input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
///         digest: KeyedDigest {
///             bytes: [0x77_u8; KEYED_DIGEST_BYTE_LENGTH],
///         },
///     })?,
///     deduplication_identity: None,
///     fencing_token: FencingToken::initial(),
///     settled_at_unix_millis: 1_700_000_001_000,
/// })?;
/// let decoded = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
///     expected_forms,
///     candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(record.clone())),
/// })?;
///
/// // Assert
/// assert_eq!(settled.slot_version(), RedirectOutcomeSlotVersion::V1);
/// assert_eq!(settled.slot_bytes().len(), MIN_REDIRECT_SETTLED_SLOT_BYTES);
/// assert!(settled.slot_bytes().len() <= MAX_REDIRECT_SETTLED_SLOT_BYTES);
/// assert!(record.matches_form(&RedirectOutcomeSlotVersion::V1.expected_outcome_record_form()));
/// assert_eq!(decoded.into_output(), output);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectSettledOutput {
    pub(super) slot_version: RedirectOutcomeSlotVersion,
    pub(super) output: RedirectOutput,
    pub(super) slot_bytes: Vec<u8>,
}

/// Two-arm decode outcome returned by [`RedirectSettledOutput::try_new`].
pub type RedirectSettledOutputReturn =
    Result<RedirectSettledOutput, RedirectSettledSlotDecodeError>;

/// Secret-free slot-decode error returned by [`RedirectSettledOutput::try_new`] (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectSettledSlotDecodeError {
    /// Durable `IdempotencyOutcomeRecord` carried a non-`OutputProducts` settlement arm.
    UnexpectedOutcomeKind {
        /// Actual `SettlementOutcomeKind` carried by the outcome record.
        actual_kind: SettlementOutcomeKind,
    },
    /// Durable `IdempotencyOutcomeRecord` carried a slot count other than `1`.
    UnexpectedSlotCount {
        /// Actual number of output slots present.
        actual_count: usize,
    },
    /// Single `SettledOutputSlot` carried an index other than [`super::REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX`].
    UnexpectedSlotIndex {
        /// Actual slot index present.
        actual_slot_index: u16,
    },
    /// Single `SettledOutputSlot` carried a custody mode other than [`OutputSlotCustodyMode::PublicMultiUse`].
    UnexpectedCustodyMode {
        /// Actual custody mode present.
        actual_custody_mode: OutputSlotCustodyMode,
    },
    /// Slot payload contained zero bytes and lacked a leading version tag.
    EmptySlotPayload,
    /// Leading slot version tag matched no variant in [`RedirectOutcomeSlotVersion::ALL`].
    UnsupportedSlotVersion {
        /// Rejected leading version byte.
        unsupported_tag: u8,
    },
    /// Decoded originating key carried [`boundary_wrappers::idempotency_primitives::IdempotencyScopeKind::SagaRun`], which cannot originate a backup snapshot.
    SagaRunOriginatingKey,
    /// Slot byte payload length disagreed with the exact frame width implied by its header and baseline state.
    TruncatedOrTrailingBytes {
        /// Exact expected frame byte width.
        expected_bytes: usize,
        /// Actual slot byte width presented.
        actual_bytes: usize,
    },
    /// Boxed upstream [`RedirectDeclarationError`] from tag, descriptor, value, or receipt validation.
    Declaration(Box<RedirectDeclarationError>),
    /// Upstream [`IdempotencyPrimitiveError`] from originating-key decoding.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Boxed upstream [`DeploymentIdentityError`] from principal form or value decoding.
    DeploymentIdentity(Box<DeploymentIdentityError>),
    /// Boxed upstream [`MerkleCommitmentError`] from root form or root value decoding.
    MerkleCommitment(Box<MerkleCommitmentError>),
}
