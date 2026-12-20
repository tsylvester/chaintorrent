//! Secret-free uniquely owned thread-safe typed error surface for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{MerkleCommitmentError, MerkleRootForm};

use super::interface::{
    LifecycleDeclarationDomain, LifecycleDeclaredSetField, LifecycleFinalityMode,
    LifecycleOperationKind, LifecycleServiceRegistrationState,
};
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleCommandFormDescriptor,
    LifecycleOutcomeFormDescriptor,
};

/// Secret-free, uniquely owned, thread-safe validation and conformance error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleDeclarationError {
    /// Upstream [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream [`MerkleCommitmentError`] surfaced unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Untrusted or malformed product buffer contained zero bytes.
    EmptyProductEncoding,
    /// Product encoding exceeded its pre-parse outer ceiling.
    EncodedFrameExceedsMaximum {
        /// Actual byte length of the rejected buffer.
        actual_bytes: usize,
        /// Outer ceiling enforced before decoding.
        max_bytes: usize,
    },
    /// Leading encoding-version byte did not name a supported [`super::LifecycleEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized leading version byte.
        wire_code: u8,
    },
    /// Product frame length disagreed with the fixed width declared by its form descriptor.
    InvalidEncodedFrameLength {
        /// Exact byte width required by the accepted form descriptor.
        expected_bytes: usize,
        /// Actual byte length of the rejected frame.
        actual_bytes: usize,
    },
    /// Canonical boolean wire byte was neither `0_u8` nor `1_u8`.
    NonCanonicalBooleanByte {
        /// Rejected boolean wire byte.
        byte: u8,
    },
    /// Trailing bytes beyond `unit_name_len` in the `64`-byte unit-name slot were not all `0_u8`.
    NonCanonicalUnitNamePadding,
    /// Boundary text admission failed to match any closed spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain whose spelling set rejected the input.
        domain: LifecycleDeclarationDomain,
        /// Unrecognized text spelling.
        unrecognized_name: String,
    },
    /// Boundary wire-code admission failed to match any closed code in `domain`.
    UnknownWireCode {
        /// Closed domain whose wire-code set rejected the input.
        domain: LifecycleDeclarationDomain,
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Keyed-digest caller context exceeded [`super::MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual context byte length.
        actual_bytes: usize,
        /// Maximum admitted context byte length.
        max_bytes: usize,
    },
    /// Checked transcript dimension conversion or addition overflowed.
    DigestTranscriptLengthOverflow {
        /// Caller context byte length.
        context_bytes: usize,
        /// Encoded product frame byte length.
        encoding_bytes: usize,
    },
    /// Candidate unit or lock identifier violated length, character-set, or `".."` rules.
    InvalidUnitName {
        /// Byte length of the rejected candidate identifier.
        byte_length: usize,
    },
    /// Lock lease TTL fell outside `MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS`.
    LeaseTtlOutOfBounds {
        /// Out-of-bounds lock lease TTL in milliseconds.
        lease_ttl_millis: u64,
    },
    /// Service operation deadline fell outside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`.
    OperationDeadlineOutOfBounds {
        /// Out-of-bounds operation deadline in milliseconds.
        operation_deadline_millis: u64,
    },
    /// Single-use confirmation nonce was all zeros.
    ZeroConfirmationNonce,
    /// Issue or observation Unix millisecond timestamp was below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroTimestamp,
    /// Command form descriptor disagreed with expected or view-projected descriptor.
    CommandFormMismatch {
        /// Expected command form descriptor.
        expected_form: LifecycleCommandFormDescriptor,
        /// Actual command form descriptor.
        actual_form: LifecycleCommandFormDescriptor,
    },
    /// Authorization form descriptor disagreed with expected or view-projected descriptor.
    AuthorizationFormMismatch {
        /// Expected authorization form descriptor.
        expected_form: LifecycleAuthorizationFormDescriptor,
        /// Actual authorization form descriptor.
        actual_form: LifecycleAuthorizationFormDescriptor,
    },
    /// Outcome form descriptor disagreed with expected or view-projected descriptor.
    OutcomeFormMismatch {
        /// Expected outcome form descriptor.
        expected_form: LifecycleOutcomeFormDescriptor,
        /// Actual outcome form descriptor.
        actual_form: LifecycleOutcomeFormDescriptor,
    },
    /// Daemon binary commitment did not use [`MerkleRootForm::PlaintextPublic`].
    UnsupportedBinaryMerkleRootForm {
        /// Rejected non-`PlaintextPublic` Merkle root form.
        actual_form: MerkleRootForm,
    },
    /// Installed service outcome lacked its required active binary commitment.
    InstalledServiceMissingBinaryCommitment {
        /// Non-`NotInstalled` service registration state missing a commitment.
        registration_state: LifecycleServiceRegistrationState,
    },
    /// `NotInstalled` service outcome unexpectedly carried an active binary commitment.
    NotInstalledServiceCarriesBinaryCommitment,
    /// Durable settled output slot did not carry [`OutputSlotCustodyMode::PublicMultiUse`].
    UnexpectedOutcomeSlotCustodyMode {
        /// Rejected output-slot custody mode.
        actual_mode: OutputSlotCustodyMode,
    },
    /// Authorization slot disagreed with companion command slot on principal, unit name, or fencing floor.
    AuthorizationCommandRelationMismatch,
    /// `Resumable` finality declaration illegally requested `MayFollowOwnEffect` refusal posture.
    ResumableFinalityForbidsPostEffectRefusal,
    /// `Compensable` finality declaration allowed `MayFollowOwnEffect` while forbidding post-admission refusal.
    InconsistentPostAdmissionRefusalDeclaration,
    /// Read-only inspection stage plan illegally declared a finality mode.
    InspectionOperationForbidsFinalityMode {
        /// Inspection operation that rejected a finality mode.
        operation: LifecycleOperationKind,
    },
    /// Read-only inspection stage plan illegally required an authorization slot.
    InspectionOperationForbidsAuthorizationSlot {
        /// Inspection operation that rejected an authorization slot.
        operation: LifecycleOperationKind,
    },
    /// Primary mutating stage plan omitted a mandatory finality mode.
    MutatingOperationRequiresFinalityMode {
        /// Primary mutating operation missing a finality mode.
        operation: LifecycleOperationKind,
    },
    /// Saga finalizer or compensation stage plan did not declare `Resumable` finality.
    SagaCompletionRequiresResumableFinality {
        /// Saga completion operation requiring `Resumable` finality.
        operation: LifecycleOperationKind,
    },
    /// Stage plan declared a cross-slot relation without a required authorization slot.
    SlotRelationWithoutAuthorizationSlot,
    /// Stage plan authorization slot disagreed with stage privilege scope, lock scope, or principal form.
    AuthorizationScopeDisagreesWithStagePlan,
    /// Required member-declaration boundary set was empty.
    EmptyDeclaredSet {
        /// Closed field identifier naming the empty set.
        field: LifecycleDeclaredSetField,
    },
    /// Member admitted `Compensable` finality without both `FinalizeService` and `CompensateService`.
    CompensableMemberMissingSagaOperations,
    /// Member primary finality mode was absent from `accepted_finality_modes`.
    PrimaryFinalityNotAdmitted {
        /// Unadmitted primary finality mode.
        finality_mode: LifecycleFinalityMode,
    },
    /// Member `crash_repeating_operations` contained a read-only inspection operation.
    NonMutatingCrashRepetitionOperation {
        /// Non-mutating inspection operation rejected from crash-repeating set.
        operation: LifecycleOperationKind,
    },
    /// Member `crash_repeating_operations` contained an operation absent from `accepted_operations`.
    UnadmittedCrashRepetitionOperation {
        /// Unadmitted operation rejected from crash-repeating set.
        operation: LifecycleOperationKind,
    },
    /// Member declared command, authorization, or outcome form sets disagreed with declared scopes, codecs, or finality modes.
    InconsistentDeclaredFormSets,
}
