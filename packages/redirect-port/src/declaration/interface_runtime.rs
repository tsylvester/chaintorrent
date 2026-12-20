//! Runtime boundary carriers, backup-snapshot value object, move-only input/payload envelopes, validated views, and typed error surface for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, IdempotencyPrimitiveError,
    InputFingerprint,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperError,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalId, PrincipalIdView,
};
use protocol_products::merkle_commitment::{
    MerkleCommitmentError, MerkleRoot, MerkleRootForm, MerkleRootProduct,
};

use super::interface::{
    RedirectBackupBaselineState, RedirectCrossSlotRelation, RedirectDeclarationDomain,
    RedirectFinalityMode, RedirectOperationKind, RedirectScope, RedirectSnapshotLifecycleState,
};
use super::interface_forms::{
    RedirectBackupSnapshotForm, RedirectConsentSlotForm, RedirectInputSlotForms,
    RedirectLoopbackPort, RedirectPassthroughCount, RedirectScopeForm, RedirectScopedBindingForm,
};

/// Runtime scoped-binding carrier pairing a redirect scope with an optional directory-root [`MerkleRootProduct`] (`SI-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectScopedBinding {
    /// User-level configuration carrying no directory-root commitment.
    User,
    /// Project-level configuration bound to a committed directory root.
    Project {
        /// Secret-free Merkle root commitment of the project directory identity.
        directory_root: MerkleRootProduct,
    },
    /// Workspace-level configuration bound to a committed directory root.
    Workspace {
        /// Secret-free Merkle root commitment of the workspace directory identity.
        directory_root: MerkleRootProduct,
    },
    /// User-level proxy configuration carrying no directory-root commitment.
    ProxyUser,
    /// Directory-scoped proxy configuration bound to a committed directory root.
    ProxyDirectory {
        /// Secret-free Merkle root commitment of the proxy target directory identity.
        directory_root: MerkleRootProduct,
    },
    /// User-level custom-registry configuration carrying no directory-root commitment.
    CustomRegistryUser,
    /// Directory-scoped custom-registry configuration bound to a committed directory root.
    CustomRegistryDirectory {
        /// Secret-free Merkle root commitment of the custom-registry target directory identity.
        directory_root: MerkleRootProduct,
    },
}

/// Two-arm receipt-verification outcome returned by [`RedirectScopedBinding::verify_receipt`].
pub type RedirectScopedBindingReceiptReturn = Result<Option<MerkleRoot>, RedirectDeclarationError>;

/// Move-only consent carrier omitting `Clone` and `Copy` so single-use presence-confirmation nonces stay uniquely owned across pre-effect checks (`SI-07`, `IC-06`).
pub enum RedirectConsentInput {
    /// Unattended saga-governed transition carrying no single-use presence nonce.
    SagaGoverned,
    /// Operator presence-confirmed transition holding a move-only [`SingleUseWrapper`] presence nonce.
    PresenceConfirmed {
        /// Unconsumed move-only presence-confirmation nonce wrapper.
        presence_nonce: SingleUseWrapper,
    },
}

/// Two-arm borrowed receipt-inspection outcome returned by [`RedirectConsentInput::inspect_for_receipt`].
pub type RedirectConsentReceiptReturn<'a> = Result<Option<&'a [u8]>, RedirectDeclarationError>;

/// Runtime pre-mutation host configuration baseline classifying absent vs present prior configuration (`SI-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectPriorConfigBaseline {
    /// No host configuration file existed prior to redirect, witnessed by an absent [`MerkleRootProduct`].
    PriorAbsent {
        /// Zero-sentinel absent Merkle root commitment.
        absent_root: MerkleRootProduct,
    },
    /// A host configuration file existed prior to redirect, witnessed by `prior_root` and bounded passthrough rule count.
    PriorPresent {
        /// Secret-free Merkle root commitment of the pre-mutation host configuration file.
        prior_root: MerkleRootProduct,
        /// Validated count of preserved `@scope:registry` and private-registry passthrough rules (`0..=256`).
        preserved_passthrough_count: RedirectPassthroughCount,
    },
}

/// Two-arm receipt-verification outcome returned by [`RedirectPriorConfigBaseline::verify_receipt`].
pub type RedirectPriorBaselineReceiptReturn = Result<Option<MerkleRoot>, RedirectDeclarationError>;

/// Constructor parameters for [`RedirectBackupSnapshot::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectBackupSnapshotConstructorParams {
    /// Closed backup-snapshot form descriptor validated against all inner boundary products.
    pub form: RedirectBackupSnapshotForm,
    /// Non-`SagaRun` execution idempotency key that originated this snapshot.
    pub originating_key: ExecutionStageIdempotencyKey,
    /// Authorizing control principal product.
    pub authorizing_principal: PrincipalId,
    /// Runtime scoped binding carrying any directory-root commitment.
    pub scoped_binding: RedirectScopedBinding,
    /// Validated unprivileged loopback TCP port (`1_024..=65_535`).
    pub loopback_port: RedirectLoopbackPort,
    /// Pre-mutation host configuration baseline (`PriorAbsent` or `PriorPresent`).
    pub prior_baseline: RedirectPriorConfigBaseline,
    /// Secret-free Merkle root commitment of the applied host configuration state.
    pub applied_config_root: MerkleRootProduct,
}

/// Validated secret-free backup-snapshot value object supporting idempotent restore and finalization (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectBackupSnapshot {
    pub(super) form: RedirectBackupSnapshotForm,
    pub(super) originating_key: ExecutionStageIdempotencyKey,
    pub(super) authorizing_principal: PrincipalId,
    pub(super) scoped_binding: RedirectScopedBinding,
    pub(super) loopback_port: RedirectLoopbackPort,
    pub(super) prior_baseline: RedirectPriorConfigBaseline,
    pub(super) applied_config_root: MerkleRootProduct,
}

/// Two-arm constructor outcome returned by [`RedirectBackupSnapshot::try_new`].
pub type RedirectBackupSnapshotReturn = Result<RedirectBackupSnapshot, RedirectDeclarationError>;

/// Validated decoded view projected by [`RedirectBackupSnapshot::verify_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectBackupSnapshotReceiptView {
    /// Validated backup-snapshot form descriptor.
    pub form: RedirectBackupSnapshotForm,
    /// Originating execution idempotency key.
    pub originating_key: ExecutionStageIdempotencyKey,
    /// Validated authorizing control principal view.
    pub authorizing_principal: PrincipalIdView,
    /// Validated directory-root commitment on directory-scoped bindings, or `None` on user-level bindings.
    pub directory_root: Option<MerkleRoot>,
    /// Validated unprivileged loopback TCP port.
    pub loopback_port: RedirectLoopbackPort,
    /// Pre-mutation baseline existence classification.
    pub prior_baseline_state: RedirectBackupBaselineState,
    /// Validated pre-mutation configuration root (`Some` on `PriorPresent`, `None` on `PriorAbsent`).
    pub prior_config_root: Option<MerkleRoot>,
    /// Validated preserved passthrough count (`Some` on `PriorPresent`, `None` on `PriorAbsent`).
    pub preserved_passthrough_count: Option<RedirectPassthroughCount>,
    /// Validated applied configuration Merkle root.
    pub applied_config_root: MerkleRoot,
}

/// Two-arm receipt-verification outcome returned by [`RedirectBackupSnapshot::verify_receipt`].
pub type RedirectBackupSnapshotReceiptViewReturn =
    Result<RedirectBackupSnapshotReceiptView, RedirectDeclarationError>;

/// Move-only `redirect-port` input carrier omitting `Clone` and `Copy` for pre-effect single-use recovery (`SI-07`, `IC-06`).
#[derive(Debug)]
pub struct RedirectInput {
    /// Target scope, binding, backup policy, principal, and applied-config root form.
    pub scope_form: RedirectScopeForm,
    /// Authorizing control principal product.
    pub authorizing_principal: PrincipalId,
    /// Runtime scoped binding matching `scope_form.scoped_binding`.
    pub scoped_binding: RedirectScopedBinding,
    /// Validated unprivileged loopback TCP port (`1_024..=65_535`).
    pub loopback_port: RedirectLoopbackPort,
    /// Move-only consent carrier (`SagaGoverned` or `PresenceConfirmed`).
    pub consent: RedirectConsentInput,
    /// Optional prior backup snapshot (`None` on `BackupAndApply`; `Some` on `CompensateRestore` and `FinalizeRedirect`).
    pub prior_snapshot: Option<RedirectBackupSnapshot>,
}

/// Receipt-decoding parameters consumed by [`RedirectInput::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectInputReceiptParams {
    /// Requested redirect operation governing consent and prior-snapshot preconditions.
    pub operation: RedirectOperationKind,
    /// Expected input slot forms admitted by the plan fold.
    pub expected_slot_forms: RedirectInputSlotForms,
    /// Expected unprivileged loopback TCP port declared by the stage plan.
    pub expected_loopback_port: RedirectLoopbackPort,
}

/// Borrowed validated view projected by [`RedirectInput::decode_receipt`] without consuming any single-use presence nonce.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RedirectValidatedInputView<'a> {
    /// Validated authorizing control principal view.
    pub authorizing_principal: PrincipalIdView,
    /// Validated directory-root commitment on directory-scoped bindings, or `None` on user-level bindings.
    pub directory_root: Option<MerkleRoot>,
    /// Borrowed presence-confirmation nonce bytes on `PresenceConfirmed`, or `None` on `SagaGoverned`.
    pub presence_nonce_bytes: Option<&'a [u8]>,
    /// Validated prior backup-snapshot receipt view on restore or finalize transitions, or `None` on apply.
    pub prior_snapshot: Option<RedirectBackupSnapshotReceiptView>,
}

/// Two-arm receipt-decoding outcome returned by [`RedirectInput::decode_receipt`].
pub type RedirectInputReceiptReturn<'a> =
    Result<RedirectValidatedInputView<'a>, RedirectDeclarationError>;

/// Keyed-digest and public transcript parameters consumed by [`RedirectInput::compute_input_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RedirectInputFingerprintParams<'a> {
    /// `KMAC256` keying slice bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Public caller transcript context slice.
    pub context: &'a [u8],
}

/// Two-arm composite fingerprint outcome returned by [`RedirectInput::compute_input_fingerprint`].
pub type RedirectInputFingerprintReturn = Result<InputFingerprint, RedirectDeclarationError>;

/// Move-only invocation envelope distinguishing fresh stage inputs from key-resumed retries (`IC-06`).
#[derive(Debug)]
pub enum RedirectInvocationEnvelope {
    /// Fresh invocation carrying a boxed move-only [`RedirectInput`] to bound variant size disparity against [`Self::ResumeByKey`].
    Fresh(Box<RedirectInput>),
    /// Key-resumed retry carrying no fresh single-use presence token.
    ResumeByKey,
}

/// Move-only execution payload pairing a narrowed execution idempotency key with its [`RedirectInvocationEnvelope`] (`IC-06`).
#[derive(Debug)]
pub struct RedirectExecutionPayload {
    /// Non-`SagaRun` execution idempotency key governing replay and lease custody.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Fresh input or key-resumed envelope.
    pub envelope: RedirectInvocationEnvelope,
}

/// Two-arm scope-admission outcome returned by [`RedirectExecutionPayload::validate_scope_for_operation`].
pub type RedirectExecutionScopeCheckReturn =
    Result<ExecutionIdempotencyScopeKind, RedirectDeclarationError>;

/// Secret-free `redirect-port` stage output pairing operation, active scope form, and restorable backup snapshot (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectOutput {
    /// Executed redirect operation.
    pub operation: RedirectOperationKind,
    /// Active stage scope form.
    pub active_scope_form: RedirectScopeForm,
    /// Validated restorable backup snapshot reflecting the completed transition.
    pub backup_snapshot: RedirectBackupSnapshot,
}

/// Validated decoded view projected by [`RedirectOutput::verify_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectValidatedOutputView {
    /// Validated executed redirect operation.
    pub operation: RedirectOperationKind,
    /// Validated active stage scope form.
    pub active_scope_form: RedirectScopeForm,
    /// Validated decoded backup-snapshot receipt view.
    pub backup_snapshot: RedirectBackupSnapshotReceiptView,
}

/// Two-arm receipt-verification outcome returned by [`RedirectOutput::verify_receipt`].
pub type RedirectOutputReceiptReturn =
    Result<RedirectValidatedOutputView, RedirectDeclarationError>;

/// Secret-free uniquely owned typed error returned by [`super`] boundary admissions, constructors, receipt checks, and fingerprinting (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-ERROR-DISPLAY-AND-OPAQUE-SOURCE
/// // Contract: Display renders secret-free diagnostics and Error::source returns Some for wrapped upstream errors and None for local errors.
/// // Arrange: one wrapped SecretWrapperError variant and one local PrivilegedOrZeroLoopbackPort variant.
/// // Act: format both via Display and inspect std::error::Error::source on both.
/// // Assert: Display text names the typed cause and source() returns Some(SecretWrapperError) vs None.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use redirect_port::declaration::RedirectDeclarationError;
///
/// // Arrange
/// let wrapped = RedirectDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
/// let local = RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 };
///
/// // Act
/// let wrapped_text = wrapped.to_string();
/// let local_text = local.to_string();
/// let wrapped_source = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<SecretWrapperError>());
/// let local_source = local.source();
///
/// // Assert
/// assert!(wrapped_text.contains("secret wrapper"));
/// assert!(local_text.contains("80"));
/// assert_eq!(wrapped_source, Some(&SecretWrapperError::EmptyDigestKey));
/// assert!(local_source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectDeclarationError {
    /// Underlying [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`MerkleCommitmentError`] surfaced unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Unrecognized boundary identifier text for `domain`.
    UnknownIdentifierName {
        /// Closed domain that rejected `unrecognized_name`.
        domain: RedirectDeclarationDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Unrecognized or reserved-zero (`0_u8`) boundary identifier tag for `domain`.
    UnknownIdentifierTag {
        /// Closed domain that rejected `tag`.
        domain: RedirectDeclarationDomain,
        /// Unrecognized `u8` tag.
        tag: u8,
    },
    /// Candidate loopback port was `0` or a privileged system port (`1..=1_023`).
    PrivilegedOrZeroLoopbackPort {
        /// Rejected loopback TCP port.
        port: u16,
    },
    /// Preserved passthrough rule count exceeded [`super::MAX_PASSTHROUGH_SCOPE_COUNT`].
    PassthroughCountExceedsMaximum {
        /// Rejected passthrough rule count.
        actual_count: u16,
        /// Maximum admitted passthrough rule count.
        max_count: u16,
    },
    /// Presence-confirmation nonce width fell outside `16..=128` bytes.
    PresenceNonceLengthOutOfBounds {
        /// Rejected declared byte length.
        declared_byte_length: usize,
        /// Inclusive minimum byte length (`16`).
        min_bytes: usize,
        /// Inclusive maximum byte length (`128`).
        max_bytes: usize,
    },
    /// Single-use form descriptor was not `PublicUnscoped { material_kind: PresenceConfirmationNonce, .. }`.
    InvalidPresenceNonceDescriptor {
        /// Rejected single-use form descriptor.
        actual_descriptor: SingleUseFormDescriptor,
    },
    /// Merkle root form was not a present plaintext host-configuration form (`PlaintextPublic` or `PlaintextKeyed`).
    InvalidPresentMerkleRootForm {
        /// Rejected Merkle root form.
        actual_form: MerkleRootForm,
    },
    /// A scope forbidding directory-root binding (`User`) received a directory-root form.
    ScopeDisallowsDirectoryRoot {
        /// Offending scope.
        scope: RedirectScope,
    },
    /// A scope requiring directory-root binding (`Project` or `Workspace`) omitted a directory-root form.
    ScopeRequiresDirectoryRoot {
        /// Offending scope.
        scope: RedirectScope,
    },
    /// Consent slot form is not permitted for the requested redirect operation.
    ConsentFormDisallowedForOperation {
        /// Requested redirect operation.
        operation: RedirectOperationKind,
        /// Disallowed consent slot form.
        consent_form: RedirectConsentSlotForm,
    },
    /// Member declaration claimed `performs_irreversible_effect == false`.
    NonIrreversibleDeclaration,
    /// Member declaration declared a finality mode other than [`RedirectFinalityMode::Compensable`].
    UnsupportedFinalityMode {
        /// Rejected finality mode.
        finality_mode: RedirectFinalityMode,
    },
    /// Member declaration left a required accepted-form set empty.
    EmptyAcceptedSet {
        /// Domain whose accepted set was empty.
        domain: RedirectDeclarationDomain,
    },
    /// Member declaration omitted one of the cohesive redirect operations.
    IncompleteCohesiveOperationSet {
        /// Missing redirect operation.
        missing_operation: RedirectOperationKind,
    },
    /// Member declaration omitted one of the required cross-slot relations.
    IncompleteRequiredRelationSet {
        /// Missing cross-slot relation.
        missing_relation: RedirectCrossSlotRelation,
    },
    /// Member declaration accepted a scope admitting none of its accepted target bindings.
    IncompatibleAcceptedTargetBindings {
        /// Unreachable accepted scope.
        scope: RedirectScope,
    },
    /// Member declaration specified `min_presence_nonce_bytes > max_presence_nonce_bytes`.
    InvertedPresenceNonceBounds {
        /// Declared minimum byte width.
        min_bytes: usize,
        /// Declared maximum byte width.
        max_bytes: usize,
    },
    /// Member declaration suppressed mandatory post-admission refusal capability.
    PostAdmissionRefusalRequired,
    /// Runtime scoped-binding form disagreed with the expected scoped-binding form.
    ScopedBindingFormMismatch {
        /// Expected scoped-binding form.
        expected_form: RedirectScopedBindingForm,
        /// Actual runtime scoped-binding form.
        actual_form: RedirectScopedBindingForm,
    },
    /// Runtime consent-slot form disagreed with the expected consent-slot form.
    ConsentSlotFormMismatch {
        /// Expected consent-slot form.
        expected_form: RedirectConsentSlotForm,
        /// Actual runtime consent-slot form.
        actual_form: RedirectConsentSlotForm,
    },
    /// Runtime backup-snapshot form disagreed with the expected backup-snapshot form.
    BackupSnapshotFormMismatch {
        /// Expected backup-snapshot form.
        expected_form: RedirectBackupSnapshotForm,
        /// Actual runtime backup-snapshot form.
        actual_form: RedirectBackupSnapshotForm,
    },
    /// Runtime scope form disagreed with the expected scope form.
    ScopeFormMismatch {
        /// Expected scope form.
        expected_form: RedirectScopeForm,
        /// Actual runtime scope form.
        actual_form: RedirectScopeForm,
    },
    /// Runtime loopback port disagreed with the stage plan's loopback port.
    LoopbackPortMismatch {
        /// Expected loopback port.
        expected_port: RedirectLoopbackPort,
        /// Actual runtime loopback port.
        actual_port: RedirectLoopbackPort,
    },
    /// `BackupAndApply` input or expectation carried a prior backup snapshot.
    UnexpectedPriorSnapshotForApply,
    /// `CompensateRestore` or `FinalizeRedirect` omitted its required prior backup snapshot.
    MissingPriorSnapshotForTransition {
        /// Transition operation requiring a prior snapshot.
        operation: RedirectOperationKind,
    },
    /// Prior backup snapshot lifecycle state is disallowed for the requested transition.
    InvalidPriorSnapshotLifecycleForOperation {
        /// Requested transition operation.
        operation: RedirectOperationKind,
        /// Disallowed prior snapshot lifecycle state.
        lifecycle_state: RedirectSnapshotLifecycleState,
    },
    /// Checked integer arithmetic overflowed while framing an input-fingerprint transcript.
    TranscriptLengthOverflow,
    /// Execution idempotency key scope kind is disallowed for the requested redirect operation.
    ExecutionScopeDisallowedForOperation {
        /// Requested redirect operation.
        operation: RedirectOperationKind,
        /// Disallowed execution idempotency scope kind.
        scope_kind: ExecutionIdempotencyScopeKind,
    },
    /// Output operation disagreed with expected output slot forms.
    OutputOperationMismatch {
        /// Expected redirect operation.
        expected_operation: RedirectOperationKind,
        /// Actual output redirect operation.
        actual_operation: RedirectOperationKind,
    },
}
