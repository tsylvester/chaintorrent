//! `#[cfg(any(test, feature = "test-support"))]` related four-slot call-sample specifications, move-only call samples, persisted regression records, and reusable producer and consumer contract runner types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use proptest::strategy::BoxedStrategy;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::PayloadCipherIv;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::piece_geometry::{GroupIndex, PieceGeometry, PieceGeometryForm};

use crate::declaration::{
    CipherCounterWindow, CipherDeclarationError, CipherIdentifier, CipherInputSlot,
    CipherIvFormDescriptor, CipherPlanParams, CipherSliceFormDescriptor,
};
use crate::error::{CipherDisposition, CipherError, CipherRefusalKind};

use super::interface::{CipherCallParams, CipherCallPayload, CipherPortHandle};

/// Secret-free deterministic specification materializing fresh move-only four-slot `cipher-port` call samples (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelatedCipherCallSampleSpec {
    /// Selected payload-cipher member identifier.
    pub identifier: CipherIdentifier,
    /// Stage operation, counter layout, IV custody mode, and key custody mode.
    pub plan_params: CipherPlanParams,
    /// Accepted [`PieceGeometryForm`] encoding `piece_geometry`.
    pub piece_geometry_form: PieceGeometryForm,
    /// Manifest piece, piece-group, and addressable-extent geometry.
    pub piece_geometry: PieceGeometry,
    /// Shared non-zero `bytes64` [`DeploymentId`] across IV, key, and slice slots.
    pub deployment_id: DeploymentId,
    /// Deployment [`PayloadCipherIv`] matching `plan_params.counter_layout`.
    pub initialization_vector: PayloadCipherIv,
    /// Shared [`GroupIndex`] across piece-group key and input slice slots.
    pub group_index: GroupIndex,
    /// `16`-byte-aligned starting byte offset within `group_index`.
    pub group_byte_offset: u32,
    /// Starting `16`-byte AES-CTR block counter index in the deployment stream.
    pub starting_block_index: u64,
    /// Whether this slice terminates at the exact end of the deployment stream.
    pub is_final_deployment_slice: bool,
    /// Non-empty slice payload length in bytes (`1..=MAX_CIPHER_SLICE_BYTES`).
    pub slice_byte_length: u32,
    /// Secret-free deterministic seed generating key material and slice payload bytes on materialization.
    pub sample_seed: u64,
    /// Per-invocation [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
}

/// Move-only four-slot [`super::call_cipher`] sample materialized from a [`RelatedCipherCallSampleSpec`] (`CR-01`).
#[derive(Debug, PartialEq, Eq)]
pub struct RelatedCipherCallSample {
    /// Secret-free deterministic specification from which this sample was materialized.
    pub spec: RelatedCipherCallSampleSpec,
    /// Selected member and fold-admitted stage plan parameters.
    pub params: CipherCallParams,
    /// Move-only execution payload carrying `idempotency_key` and four-slot `CipherInvocationEnvelope::Fresh`.
    pub payload: CipherCallPayload,
    /// Validated non-wrapping [`CipherCounterWindow`] governing `payload`'s input slice.
    pub counter_window: CipherCounterWindow,
}

/// Boxed `proptest` strategy emitting secret-free [`RelatedCipherCallSampleSpec`] values (`CR-01`).
pub type RelatedCipherCallSampleSpecStrategy = BoxedStrategy<RelatedCipherCallSampleSpec>;

/// Boxed `proptest` strategy emitting move-only [`RelatedCipherCallSample`] values (`CR-01`).
pub type RelatedCipherCallSampleStrategy = BoxedStrategy<RelatedCipherCallSample>;

/// Secret-free persisted regression fixture replayed ahead of seeded `proptest` samples in [`super::run_cipher_producer_contract`] and [`super::run_cipher_consumer_contract`] (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherContractRegressionCase {
    /// Deterministic call-sample specification replayed by the contract runner.
    pub spec: RelatedCipherCallSampleSpec,
    /// Optional target [`CipherInputSlot`] corrupted during consumer-contract regression replay (`None` replays `spec` uncorrupted).
    pub corrupted_slot: Option<CipherInputSlot>,
    /// Deterministic seed selecting the malformed-product mutation when `corrupted_slot` is `Some`.
    pub corruption_seed: u64,
}

/// Closed check identifier naming every invariant verified by [`super::run_cipher_producer_contract`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherProducerContractCheck {
    /// `Encrypt` under `(MultiUseDeployment, MultiUseInMemory)` emits conforming ciphertext slices.
    MultiUseEncryptOutputConformance,
    /// `Encrypt` under `(MultiUseDeployment, SingleUseMoveOnly)` commits the single-use piece-group key under `OutputEmission`.
    SingleUseKeyEncryptCommit,
    /// `Encrypt` under `(SingleUseAllocation, MultiUseInMemory)` commits the single-use IV and emits a matching reusable `committed_cipher_iv`.
    SingleUseIvEncryptCommitAndSuccessor,
    /// `Encrypt` under `(SingleUseAllocation, SingleUseMoveOnly)` commits both single-use IV and key inputs under `OutputEmission`.
    SingleUseBothEncryptCommit,
    /// `Decrypt` under `(MultiUseDeployment, MultiUseInMemory)` emits conforming plaintext slices.
    MultiUseDecryptOutputConformance,
    /// `Decrypt` under `(MultiUseDeployment, SingleUseMoveOnly)` commits the single-use piece-group key under `OutputEmission`.
    SingleUseKeyDecryptCommit,
    /// `Encrypt` followed by `Decrypt` recovers exact original plaintext bytes across block and final-slice truncation boundaries.
    EncryptDecryptRoundTrip,
    /// Random-access aligned interior and tail sub-slices transform identically from their starting block index alone without preceding stream bytes.
    SeekableSubSliceConsistency,
}

/// Collaborator dependencies for [`super::run_cipher_producer_contract`] (`CR-01`).
#[derive(Clone)]
pub struct CipherProducerContractDeps {
    /// Dynamically dispatchable [`ICipherPort`](crate::port::ICipherPort) handle under producer-contract verification.
    pub member: CipherPortHandle,
}

/// Member identifier and `proptest` case-count parameters for [`super::run_cipher_producer_contract`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherProducerContractParams {
    /// Selected [`CipherIdentifier`] under which `deps.member` is registered and tested.
    pub identifier: CipherIdentifier,
    /// Number of seeded `proptest` samples verified per admitted plan configuration.
    pub proptest_cases: u32,
}

/// Wire-ordered persisted regression replay payload for [`super::run_cipher_producer_contract`] (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherProducerContractPayload {
    /// Persisted regression cases replayed in order ahead of boundary extremes and seeded `proptest` samples.
    pub regression_cases: Vec<CipherContractRegressionCase>,
}

/// Success summary returned by [`super::run_cipher_producer_contract`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherProducerContractSuccessReturn {
    /// Total count of regression, boundary-extreme, and seeded `proptest` cases verified across all checks.
    pub cases_verified: u64,
}

/// Uniquely owned secret-free contract violation returned by [`super::run_cipher_producer_contract`] (`CR-01`).
#[derive(Debug, PartialEq, Eq)]
pub enum CipherProducerContractError {
    /// [`super::call_cipher`] or [`crate::port::ICipherPort::invoke`] refused an accepted valid producer sample.
    UnexpectedCallRefusal {
        /// Failing [`CipherProducerContractCheck`].
        check: CipherProducerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Underlying [`CipherError`] surfaced unchanged.
        error: CipherError,
    },
    /// Emitted `output_slice.form_descriptor()` disagreed with `accepted_forms.emitted_output_slice_form`.
    EmittedFormMismatch {
        /// Failing [`CipherProducerContractCheck`].
        check: CipherProducerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Expected [`CipherSliceFormDescriptor`] computed by [`crate::acceptance::accept_cipher_forms`].
        expected_form: CipherSliceFormDescriptor,
        /// Actual [`CipherSliceFormDescriptor`] carried by `output.output_slice`.
        actual_form: CipherSliceFormDescriptor,
    },
    /// Emitted `output_slice` or `committed_cipher_iv` failed its owning receipt decoder or counter-window check.
    OutputReceiptDecodeFailed {
        /// Failing [`CipherProducerContractCheck`].
        check: CipherProducerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Underlying [`CipherDeclarationError`] from `decode_receipt` or `validate_against_window`.
        error: CipherDeclarationError,
    },
    /// Emitted `output_slice` altered inherited `CounterLayout`, `DeploymentId`, `GroupIndex`, offsets, or slice byte length.
    InheritedMetadataOrLengthViolation {
        /// Failing [`CipherProducerContractCheck`].
        check: CipherProducerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Expected slice payload byte length from input.
        expected_byte_length: usize,
        /// Actual slice payload byte length decoded from `output.output_slice`.
        actual_byte_length: usize,
    },
    /// `committed_cipher_iv` or `SingleUseCommitReceipt` presence/mode/identity disagreed with input single-use custody.
    SingleUseCommitOrCommittedIvViolation {
        /// Failing [`CipherProducerContractCheck`].
        check: CipherProducerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Whether a single-use key commit receipt was required.
        expected_key_commit: bool,
        /// Whether a valid `OutputEmission` key commit receipt was emitted.
        actual_key_commit: bool,
        /// Whether a single-use IV commit receipt and matching `committed_cipher_iv` were required.
        expected_iv_commit: bool,
        /// Whether a valid `OutputEmission` IV commit receipt and matching `committed_cipher_iv` were emitted.
        actual_iv_commit: bool,
    },
    /// Encrypt-then-decrypt round-trip or seekable interior/tail sub-slice output bytes disagreed.
    RoundTripOrSeekableMismatch {
        /// Failing [`CipherProducerContractCheck`].
        check: CipherProducerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Starting `16`-byte block counter index of the failing slice or sub-slice.
        starting_block_index: u64,
        /// Slice payload byte length of the failing slice or sub-slice.
        slice_byte_length: u32,
    },
}

/// Direct two-arm return alias for [`super::run_cipher_producer_contract`] (`CR-01`).
pub type CipherProducerContractReturn =
    Result<CipherProducerContractSuccessReturn, CipherProducerContractError>;

/// Trusted four-slot standalone signature of [`super::run_cipher_producer_contract`] (`CR-01`).
pub type CipherProducerContractFn = fn(
    &CipherProducerContractDeps,
    CipherProducerContractParams,
    CipherProducerContractPayload,
) -> CipherProducerContractReturn;

/// Closed check identifier naming every acceptance, refusal, and pre-effect single-use recovery invariant verified by [`super::run_cipher_consumer_contract`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherConsumerContractCheck {
    /// Accepted form combinations and exact declared bounds (`1`-byte/`1..=15`-byte final slices, `16`-byte aligned group boundaries, `4 MiB` slice ceiling, and `u64::MAX` `2^68`-byte block counter) succeed.
    AcceptedFormsAndExactBounds,
    /// Unregistered or unselected [`CipherIdentifier`] values fail closed with `ValueRefusal` and `UnselectedIdentifier`.
    UnselectedMemberRefusal,
    /// [`crate::port::CipherInvocationEnvelope::ResumeByKey`] fails closed with `ValueRefusal` and `KeyPayloadMismatch`.
    ResumeByKeyEnvelopeRefusal,
    /// Unaccepted `NinetySixIvThirtyTwo` descriptors, operation slice-kind conflicts, and IV/key custody mismatches fail closed with `ValueRefusal`.
    UnacceptedDescriptorAndCustodyRefusal,
    /// Cross-slot `DeploymentId` and `GroupIndex` disagreements fail closed with `ValueRefusal`.
    CrossSlotIdentityAndGroupMismatch,
    /// Out-of-range `GroupIndex`, group-boundary straddle, non-terminal partial block, counter-window disagreement, and checked `64`-bit counter overflow past `u64::MAX` / `2^68` bytes fail closed with `ValueRefusal`.
    OutOfBoundsAlignmentAndCounterOverflow,
    /// Shrinking `arb_malformed_*` product encodings across all four input slots fail closed with `ValueRefusal`.
    MalformedProductValueRefusal,
    /// Every pre-effect refusal recovers unconsumed `SingleUsePieceGroupKeyProduct` and `SingleUseCipherIvProduct` wrappers intact by move under constant-time equality.
    SingleUsePreEffectMoveRecovery,
}

/// Collaborator dependencies for [`super::run_cipher_consumer_contract`] (`CR-01`).
#[derive(Clone)]
pub struct CipherConsumerContractDeps {
    /// Dynamically dispatchable [`ICipherPort`](crate::port::ICipherPort) handle under consumer-contract verification.
    pub member: CipherPortHandle,
}

/// Member identifier and `proptest` case-count parameters for [`super::run_cipher_consumer_contract`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherConsumerContractParams {
    /// Selected [`CipherIdentifier`] under which `deps.member` is registered and tested.
    pub identifier: CipherIdentifier,
    /// Number of seeded `proptest` valid and malformed samples verified per check family.
    pub proptest_cases: u32,
}

/// Wire-ordered persisted regression replay payload for [`super::run_cipher_consumer_contract`] (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherConsumerContractPayload {
    /// Persisted regression cases replayed in order ahead of exact-bound, refusal, and `proptest` samples.
    pub regression_cases: Vec<CipherContractRegressionCase>,
}

/// Success summary returned by [`super::run_cipher_consumer_contract`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherConsumerContractSuccessReturn {
    /// Total count of regression, exact-bound, boundary-refusal, and seeded `proptest` cases verified across all checks.
    pub cases_verified: u64,
}

/// Uniquely owned secret-free contract violation returned by [`super::run_cipher_consumer_contract`] (`CR-01`).
#[derive(Debug, PartialEq, Eq)]
pub enum CipherConsumerContractError {
    /// An accepted form or exact-bound valid sample was refused by [`super::call_cipher`] or [`crate::port::ICipherPort::invoke`].
    AcceptedSampleRefused {
        /// Failing [`CipherConsumerContractCheck`].
        check: CipherConsumerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Underlying [`CipherError`] surfaced unchanged.
        error: CipherError,
    },
    /// An unaccepted, mismatched, out-of-bounds, or malformed input was erroneously accepted.
    InvalidSampleAccepted {
        /// Failing [`CipherConsumerContractCheck`].
        check: CipherConsumerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Emitted [`CipherSliceFormDescriptor`] from the erroneously accepted call.
        emitted_form: CipherSliceFormDescriptor,
    },
    /// A refused input returned a [`CipherDisposition`] other than [`CipherDisposition::ValueRefusal`].
    UnexpectedDisposition {
        /// Failing [`CipherConsumerContractCheck`].
        check: CipherConsumerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Expected failure disposition ([`CipherDisposition::ValueRefusal`]).
        expected_disposition: CipherDisposition,
        /// Actual [`CipherDisposition`] returned.
        actual_disposition: CipherDisposition,
    },
    /// A refusal returned an unexpected family [`CipherRefusalKind`] or mismatched member identifier.
    UnexpectedRefusalKind {
        /// Failing [`CipherConsumerContractCheck`].
        check: CipherConsumerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Expected [`CipherRefusalKind`].
        expected_refusal_kind: CipherRefusalKind,
        /// Actual [`CipherRefusalKind`] projected from [`CipherError::refusal_kind`].
        actual_refusal_kind: Option<CipherRefusalKind>,
    },
    /// Unconsumed single-use piece-group key or initialization-vector recovery disagreed with submitted single-use inputs.
    SingleUseRecoveryMismatch {
        /// Failing [`CipherConsumerContractCheck`].
        check: CipherConsumerContractCheck,
        /// Minimized or replayed failing [`CipherContractRegressionCase`].
        minimized_regression: Box<CipherContractRegressionCase>,
        /// Expected recovered [`PieceGroupKeyFormDescriptor`].
        expected_key_form: Option<PieceGroupKeyFormDescriptor>,
        /// Actual recovered [`PieceGroupKeyFormDescriptor`].
        actual_key_form: Option<PieceGroupKeyFormDescriptor>,
        /// Expected recovered [`CipherIvFormDescriptor`].
        expected_iv_form: Option<CipherIvFormDescriptor>,
        /// Actual recovered [`CipherIvFormDescriptor`].
        actual_iv_form: Option<CipherIvFormDescriptor>,
    },
}

/// Direct two-arm return alias for [`super::run_cipher_consumer_contract`] (`CR-01`).
pub type CipherConsumerContractReturn =
    Result<CipherConsumerContractSuccessReturn, CipherConsumerContractError>;

/// Trusted four-slot standalone signature of [`super::run_cipher_consumer_contract`] (`CR-01`).
pub type CipherConsumerContractFn = fn(
    &CipherConsumerContractDeps,
    CipherConsumerContractParams,
    CipherConsumerContractPayload,
) -> CipherConsumerContractReturn;
