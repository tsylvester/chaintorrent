//! Public failure dispositions, receipt-refusal slot and form descriptors, refusal details, opaque member-source
//! aliases, error origins, and thread-safe [`HashingError`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::merkle_commitment::{
    MerkleCustodyChallengeForm, MerkleOutboardForm, MerkleRootForm, MerkleVerificationSecretForm,
    MerkleVerifiedSliceForm,
};

use crate::declaration::{
    HashingByteInputForm, HashingBytes64DigestForm, HashingCustodyAuditOutcomeForm,
    HashingDigestOutputForm, HashingDigestSourceForm, HashingIdentifier, HashingInputForm,
    HashingInputSlot, HashingOperationKind, HashingOutputForm, HashingSecretInputForm,
    HashingSecretXofOutputForm, HashingSingleUseInputForm, HashingSliceRangeForm,
    HashingVerifiedBytesForm, HashingXofOutputEnvelopeForm, HashingXofOutputForm,
};

/// Closed concrete-independent failure disposition for `hashing-port` concretes and family calls.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// // Contract: HashingDisposition maps all four failure classifications to distinct canonical spellings, nonzero wire codes 1..=4, and single-use recovery eligibility.
/// // Arrange: HashingDisposition::ALL.
/// // Act: project (name, wire_code, admits_single_use_recovery) across HashingDisposition::ALL.
/// // Assert: pre-effect dispositions admit single-use recovery under wire codes 1..=2 and post-custody dispositions forbid it under wire codes 3..=4.
/// use hashing_port::error::HashingDisposition;
///
/// // Arrange
/// let all = HashingDisposition::ALL;
///
/// // Act
/// let projected: Vec<(&'static str, u8, bool)> = all
///     .iter()
///     .map(|d| (d.name(), d.wire_code(), d.admits_single_use_recovery()))
///     .collect();
///
/// // Assert
/// assert_eq!(
///     projected,
///     vec![
///         ("value_refusal", 1_u8, true),
///         ("pre_effect_failure", 2_u8, true),
///         ("settled_post_effect_failure", 3_u8, false),
///         ("ambiguous_in_flight_failure", 4_u8, false),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingDisposition {
    /// Payload or receipt refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight store custody (`"pre_effect_failure"`, wire code `2`).
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`, wire code `3`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4`).
    AmbiguousInFlightFailure,
}

/// Closed pre-effect disposition subset admitting move-only [`SingleUseWrapper`] recovery inside [`HashingError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingRecoverableDisposition {
    /// Payload or receipt refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight store custody (`"pre_effect_failure"`, wire code `2`).
    PreEffectFailure,
}

/// Closed post-custody disposition subset carrying zero unconsumed [`SingleUseWrapper`] inputs outside store custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingPostCustodyDisposition {
    /// Observed failure after an irreversible effect settled (`"settled_post_effect"`, wire code `1`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight"`, wire code `2`).
    AmbiguousInFlight,
}

/// Closed typed receipt-refusal target identifying a named [`HashingInputSlot`] or stage input/output envelope.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-RECEIPT-SLOT-METADATA-AND-DISPLAY, BRANCH-SLOT-FORM-KIND-AND-SECRET-FREE-DISPLAY
/// // Contract: HashingReceiptSlot and HashingSlotForm expose canonical kind/target spellings and secret-free Display formatting.
/// // Arrange: InputSlot(HashingInputSlot::ExpectedRoot) and SecretWrapperDescriptor(VerificationSecret { declared_byte_length: 32 }).
/// // Act: inspect kind_name, target_name, and Display output on both descriptors.
/// // Assert: slot formats as "input_slot:expected_root" and secret wrapper form formats descriptor metadata without secret bytes.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use hashing_port::declaration::HashingInputSlot;
/// use hashing_port::error::{HashingReceiptSlot, HashingSlotForm};
///
/// // Arrange
/// let slot = HashingReceiptSlot::InputSlot(HashingInputSlot::ExpectedRoot);
/// let form = HashingSlotForm::SecretWrapperDescriptor(SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: 32,
/// });
///
/// // Act
/// let slot_text = format!("{slot}");
/// let form_text = format!("{form}");
///
/// // Assert
/// assert_eq!(slot.kind_name(), "input_slot");
/// assert_eq!(slot.target_name(), "expected_root");
/// assert_eq!(slot_text, "input_slot:expected_root");
/// assert_eq!(form.kind_name(), "secret_wrapper_descriptor");
/// assert_eq!(form_text, "secret_wrapper_descriptor(verification_secret:memory_only:32B)");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingReceiptSlot {
    /// Named input slot on a `hashing-port` operation (`"input_slot"`).
    InputSlot(HashingInputSlot),
    /// Stage input envelope for an operation (`"stage_input_envelope"`).
    StageInputEnvelope(HashingOperationKind),
    /// Stage output envelope for an operation (`"stage_output_envelope"`).
    StageOutputEnvelope(HashingOperationKind),
}

/// Closed union of all `21` form descriptors accepted or emitted across `hashing-port` receipt boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingSlotForm {
    /// Stage input envelope form descriptor (`"stage_input"`).
    StageInput(HashingInputForm),
    /// Stage output envelope form descriptor (`"stage_output"`).
    StageOutput(HashingOutputForm),
    /// Bounded public byte-input product form descriptor (`"byte_input"`).
    ByteInput(HashingByteInputForm),
    /// Bounded secret-input product form descriptor (`"secret_input"`).
    SecretInput(HashingSecretInputForm),
    /// Move-only single-use input product form descriptor (`"single_use_input"`).
    SingleUseInput(HashingSingleUseInputForm),
    /// Verified-streaming slice byte-range form descriptor (`"slice_range"`).
    SliceRange(HashingSliceRangeForm),
    /// Primary digest or XOF source slot form descriptor (`"digest_source"`).
    DigestSource(HashingDigestSourceForm),
    /// Verified slice bytes product form descriptor (`"verified_bytes"`).
    VerifiedBytes(HashingVerifiedBytesForm),
    /// Custody-challenge audit outcome form descriptor (`"custody_audit_outcome"`).
    CustodyAuditOutcome(HashingCustodyAuditOutcomeForm),
    /// Public `64`-byte non-scalar digest product form descriptor (`"bytes64_digest"`).
    Bytes64Digest(HashingBytes64DigestForm),
    /// Public extendable-output byte-stream form descriptor (`"xof_output"`).
    XofOutput(HashingXofOutputForm),
    /// Secret-wrapped extendable-output byte-stream form descriptor (`"secret_xof_output"`).
    SecretXofOutput(HashingSecretXofOutputForm),
    /// `DigestBytes64` output envelope form descriptor (`"digest_output"`).
    DigestOutput(HashingDigestOutputForm),
    /// `ExpandXof` output envelope form descriptor (`"xof_envelope"`).
    XofEnvelope(HashingXofOutputEnvelopeForm),
    /// Shared Merkle root commitment product form descriptor (`"merkle_root"`).
    MerkleRoot(MerkleRootForm),
    /// Keyed-disclosure Merkle verification-secret product form descriptor (`"verification_secret"`).
    VerificationSecret(MerkleVerificationSecretForm),
    /// Pre-order Bao Merkle outboard product form descriptor (`"merkle_outboard"`).
    MerkleOutboard(MerkleOutboardForm),
    /// Verified Bao Merkle slice-proof product form descriptor (`"merkle_verified_slice"`).
    MerkleVerifiedSlice(MerkleVerifiedSliceForm),
    /// Streaming Merkle custody-challenge request/audit-packet form descriptor (`"merkle_custody_challenge"`).
    MerkleCustodyChallenge(MerkleCustodyChallengeForm),
    /// Underlying [`SecretFormDescriptor`] metadata (`"secret_wrapper_descriptor"`).
    SecretWrapperDescriptor(SecretFormDescriptor),
    /// Underlying [`SingleUseFormDescriptor`] metadata (`"single_use_wrapper_descriptor"`).
    SingleUseWrapperDescriptor(SingleUseFormDescriptor),
}

/// Uniquely owned thread-safe opaque concrete member error carried inside [`HashingError`].
pub type OpaqueHashingMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Borrowed thread-safe opaque member error reference returned by [`HashingError::member_source`].
pub type BorrowedHashingMemberSource<'a> =
    Option<&'a (dyn std::error::Error + Send + Sync + 'static)>;

/// Borrowed standard-library error source reference returned by [`std::error::Error::source`].
pub type BorrowedStdErrorSource<'a> = Option<&'a (dyn std::error::Error + 'static)>;

/// Closed concrete-independent family-level refusal detail where no live member error source exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashingRefusalDetail {
    /// Received boundary product or envelope form disagreed with the accepted slot form.
    ReceiptFormRefusal {
        /// Typed slot or stage envelope whose receipt form failed validation.
        slot: HashingReceiptSlot,
        /// Expected closed slot form when fixed prior to receipt, or `None` when no form was admissible.
        expected_form: Option<HashingSlotForm>,
        /// Received closed slot form observed at the boundary.
        received_form: HashingSlotForm,
    },
    /// Requested [`HashingIdentifier`] matched no wired member in family call dependencies.
    UnselectedIdentifier {
        /// Unwired member identifier requested by the stage call.
        identifier: HashingIdentifier,
    },
    /// Durable idempotency store replayed a settled failure outcome record with zero stored error text or code.
    ReplayedFailure {
        /// Data-only settled outcome envelope recorded on initial settlement.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Another active lease holder currently owns the stage idempotency key.
    LiveLeaseConflict,
    /// Retry under an existing stage idempotency key presented a mismatched input fingerprint.
    KeyPayloadMismatch,
    /// Settled single-use output under the stage idempotency key was already claimed once and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Closed pre-effect refusal detail subset admitting move-only [`SingleUseWrapper`] recovery on [`HashingErrorOrigin::PreEffectRefusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashingRecoverableRefusalDetail {
    /// Pre-effect receipt form refusal on `slot`.
    ReceiptForm {
        /// Typed slot or stage envelope whose receipt form failed validation.
        slot: HashingReceiptSlot,
        /// Expected closed slot form when fixed prior to receipt, or `None` when no form was admissible.
        expected_form: Option<HashingSlotForm>,
        /// Received closed slot form observed at the boundary.
        received_form: HashingSlotForm,
    },
    /// Requested [`HashingIdentifier`] matched no wired member before stage execution.
    UnselectedIdentifier {
        /// Unwired member identifier requested by the stage call.
        identifier: HashingIdentifier,
    },
    /// Pre-effect store check refused due to a concurrent live lease before taking single-use custody.
    LiveLeaseConflict,
    /// Pre-effect store check refused due to an input fingerprint mismatch before taking single-use custody.
    KeyPayloadMismatch,
}

/// Move-only closed family error cause pairing either a concrete's opaque member error or a [`HashingRefusalDetail`].
#[derive(Debug)]
pub enum HashingErrorCause {
    /// Uniquely owned concrete member error attributed to `member_identifier`.
    MemberSource {
        /// Closed member identifier of the concrete that raised `source`.
        member_identifier: HashingIdentifier,
        /// Uniquely owned thread-safe opaque concrete member error.
        source: OpaqueHashingMemberError,
    },
    /// Family-level refusal detail with zero live member error source.
    RefusalDetail(HashingRefusalDetail),
}

/// Compile-time-valid origin classification preventing post-custody, replayed, or already-claimed failures from carrying unconsumed [`SingleUseWrapper`] inputs.
#[derive(Debug)]
pub enum HashingErrorOrigin {
    /// Pre-effect failure or value refusal raised by `member_identifier` preserving unconsumed [`SingleUseWrapper`] inputs.
    PreEffectMember {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: HashingRecoverableDisposition,
        /// Closed member identifier of the concrete that raised `source`.
        member_identifier: HashingIdentifier,
        /// Uniquely owned thread-safe opaque concrete member error.
        source: OpaqueHashingMemberError,
        /// Unconsumed single-use inputs returned by move for caller recovery.
        unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
    },
    /// Pre-effect family-level refusal preserving unconsumed [`SingleUseWrapper`] inputs.
    PreEffectRefusal {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: HashingRecoverableDisposition,
        /// Pre-effect family-level refusal detail.
        detail: HashingRecoverableRefusalDetail,
        /// Unconsumed single-use inputs returned by move for caller recovery.
        unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
    },
    /// Replayed settled failure outcome carrying data-only [`SettlementOutcomeEnvelope`] and zero [`SingleUseWrapper`] inputs.
    ReplayedSettlement {
        /// Failure disposition recorded for the replayed settlement.
        disposition: HashingDisposition,
        /// Data-only settled outcome envelope from the durable idempotency store.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Claim refusal for an already-claimed single-use output carrying zero [`SingleUseWrapper`] inputs.
    AlreadyClaimedOutput {
        /// Failure disposition of the repeated single-use output claim refusal.
        disposition: HashingDisposition,
    },
    /// Post-custody failure raised by `member_identifier` carrying zero [`SingleUseWrapper`] inputs outside store custody.
    PostCustodyMember {
        /// Post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: HashingPostCustodyDisposition,
        /// Closed member identifier of the concrete that raised `source`.
        member_identifier: HashingIdentifier,
        /// Uniquely owned thread-safe opaque concrete member error.
        source: OpaqueHashingMemberError,
    },
    /// Post-custody family-level refusal carrying zero [`SingleUseWrapper`] inputs outside store custody.
    PostCustodyRefusal {
        /// Post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: HashingPostCustodyDisposition,
        /// Family-level refusal detail.
        detail: HashingRefusalDetail,
    },
}

/// Total constructor parameters for [`HashingError::new`].
#[derive(Debug)]
pub struct HashingErrorConstructorParams {
    /// Compile-time-valid error origin pairing disposition, cause, and admissible single-use recovery custody.
    pub origin: HashingErrorOrigin,
}

/// Move-only thread-safe family error for `hashing-port` pairing concrete-independent [`HashingDisposition`] with
/// opaque member-source recovery and move-only [`SingleUseWrapper`] preservation.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-NEW-PRE-EFFECT-MEMBER, BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-OUTER-EQ-MEMBER-SOURCE-IGNORES-OPAQUE-PAYLOAD, BRANCH-CONSUME-INTO-SINGLE-USE-INPUTS-AND-PARTS
/// // Contract: HashingError::new preserves opaque concrete member errors for typed reference downcasting, compares outer metadata independently of opaque payload, and recovers unconsumed SingleUseWrapper inputs by move.
/// // Arrange: a concrete member error value, a 4-byte secret-backed SingleUseWrapper, and a matching outer HashingError with a different opaque source payload.
/// // Act: construct HashingError via HashingError::new, compare outer equality, downcast the member source by reference, and extract unconsumed single-use inputs by move.
/// // Assert: outer equality holds, downcast_member_source recovers the exact concrete error, and the extracted SingleUseWrapper commits cleanly.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use hashing_port::declaration::HashingIdentifier;
/// use hashing_port::error::{
///     HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
///     HashingRecoverableDisposition,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct SampleConcreteError(u16);
/// impl std::fmt::Display for SampleConcreteError {
///     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         write!(f, "sample concrete refusal {}", self.0)
///     }
/// }
/// impl std::error::Error for SampleConcreteError {}
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 4,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let make_wrapper = || -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: vec![0x10, 0x20, 0x30, 0x40],
///     })?;
///     Ok(SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: single_use_form,
///         material: SingleUseMaterial::Secret(secret),
///     })?)
/// };
///
/// // Act
/// let error = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(SampleConcreteError(404)),
///         unconsumed_single_use_inputs: vec![make_wrapper()?],
///     },
/// });
/// let expected_outer = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(SampleConcreteError(999)),
///         unconsumed_single_use_inputs: vec![make_wrapper()?],
///     },
/// });
///
/// // Assert
/// assert_eq!(error.disposition(), HashingDisposition::ValueRefusal);
/// assert_eq!(error, expected_outer);
/// assert_eq!(
///     error.downcast_member_source::<SampleConcreteError>(),
///     Some(&SampleConcreteError(404))
/// );
/// let mut recovered = error.into_unconsumed_single_use_inputs();
/// assert_eq!(recovered.len(), 1);
/// if let Some(wrapper) = recovered.pop() {
///     let receipt = wrapper
///         .commit(SingleUseCommitParams {
///             mode: SingleUseCommitMode::OutputEmission,
///         })
///         .map_err(|err| err.reason)?;
///     assert_eq!(receipt.form_descriptor, single_use_form);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct HashingError {
    pub(super) disposition: HashingDisposition,
    pub(super) cause: HashingErrorCause,
    pub(super) unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Consuming move-only decomposition of [`HashingError`] returned by [`HashingError::into_parts`].
#[derive(Debug)]
pub struct HashingErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: HashingDisposition,
    /// Uniquely owned member error source or family-level refusal detail.
    pub cause: HashingErrorCause,
    /// Unconsumed move-only single-use input wrappers preserved for caller recovery.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}
