//! Reusable `test-support` call-case, reference port double, valid-sample source, strategy alias, persisted regression, and producer/consumer contract runner types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use proptest::strategy::BoxedStrategy;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementsError,
};

use crate::acceptance::DeliveryProofAcceptedForms;
use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofMemberDeclaration,
    DeliveryProofStagePlanParams,
};
use crate::error::{DeliveryProofDisposition, DeliveryProofError};
use crate::port::DeliveryProofInvocationEnvelope;

use super::interface::{DeliveryProofCallDeps, DeliveryProofCallParams, DeliveryProofCallPayload};

/// Grouped family-call input record pairing [`DeliveryProofCallParams`] and [`DeliveryProofCallPayload`] (`CD-01`, `CD-02`, `CR-09`).
pub struct DeliveryProofCallCase {
    /// Target member identifier and pre-execution stage plan parameters.
    pub params: DeliveryProofCallParams,
    /// Per-call idempotency context and move-only operation invocation envelope.
    pub payload: DeliveryProofCallPayload,
}

/// Closed fault-injection mode governing [`DeliveryProofReferencePort`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofReferenceFaultMode {
    /// Canonical receipt-validating execution committing single-use inputs under `OutputEmission` (`"canonical"`).
    Canonical,
    /// Pre-custody concrete member failure preserving unconsumed single-use inputs (`"pre_effect_member_failure"`).
    PreEffectMemberFailure,
    /// Payload or verification concrete member refusal preserving unconsumed single-use inputs (`"value_refusal_member_failure"`).
    ValueRefusalMemberFailure,
    /// Post-dispatch fault emitting a `DeliveryProofProduct` whose descriptor disagrees with `accepted_forms` (`"mismatched_emitted_proof_form"`).
    MismatchedEmittedProofForm,
    /// Post-dispatch fault reporting `used_author_envelope_secret_key` contradicting `accepted_forms` (`"mismatched_author_secret_usage"`).
    MismatchedAuthorSecretUsage,
}

/// Typed constructor parameters for [`DeliveryProofReferencePort::new`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofReferencePortConstructorParams {
    /// Static member declaration enforced by this reference port instance.
    pub declaration: DeliveryProofMemberDeclaration,
    /// Active fault-injection mode (`Canonical` by default).
    pub fault_mode: DeliveryProofReferenceFaultMode,
}

/// Concrete-free in-memory reference port double implementing [`crate::port::IDeliveryProofPort`] without adding mock variants to [`DeliveryProofIdentifier`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryProofReferencePort {
    pub(super) declaration: DeliveryProofMemberDeclaration,
    pub(super) fault_mode: DeliveryProofReferenceFaultMode,
}

/// Fixed member and stage parameters supplied to [`IDeliveryProofValidSampleSource::build_valid_envelope`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildValidEnvelopeParams {
    /// Target [`DeliveryProofIdentifier`] member.
    pub identifier: DeliveryProofIdentifier,
    /// Admitted [`DeliveryProofStagePlanParams`] governing the stage sample.
    pub plan_params: DeliveryProofStagePlanParams,
}

/// Deterministic seed payload supplied to [`IDeliveryProofValidSampleSource::build_valid_envelope`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildValidEnvelopePayload {
    /// Deterministic sample seed selecting boundary extremes and interior values.
    pub sample_seed: u64,
}

/// Pluggable valid-sample source supplying cross-slot-coherent [`DeliveryProofInvocationEnvelope`] fixtures into the shared contract runners (`CD-01`, `CD-02`, `CR-09`).
pub trait IDeliveryProofValidSampleSource: Send + Sync {
    /// Deterministically constructs a valid [`DeliveryProofInvocationEnvelope`] matching `params` and `payload`.
    fn build_valid_envelope(
        &self,
        params: BuildValidEnvelopeParams,
        payload: BuildValidEnvelopePayload,
    ) -> DeliveryProofInvocationEnvelope;
}

/// Owned dynamic-dispatch handle to an [`IDeliveryProofValidSampleSource`] implementation.
pub type DeliveryProofValidSampleSourceBox = Box<dyn IDeliveryProofValidSampleSource>;

/// Concrete-free default [`IDeliveryProofValidSampleSource`] composing `ParameterSetDigest`-aligned [`protocol_products`] fixtures (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolProductsValidSampleSource;

/// Seeded `proptest` strategy alias emitting [`DeliveryProofCallCase`] fixtures (`CD-01`, `CD-02`, `CR-09`).
pub type DeliveryProofCallCaseStrategy = BoxedStrategy<DeliveryProofCallCase>;

/// Secret-free persisted regression fixture replayed ahead of seeded cases by producer and consumer contract runners (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofContractRegressionCase {
    /// Target [`DeliveryProofIdentifier`] member under test.
    pub identifier: DeliveryProofIdentifier,
    /// Stage plan parameters reproduced by this regression fixture.
    pub plan_params: DeliveryProofStagePlanParams,
    /// Deterministic sample seed reproduced by this regression fixture.
    pub sample_seed: u64,
    /// Optional corrupted [`DeliveryProofInputSlot`] on negative consumer-contract regression fixtures.
    pub corrupted_slot: Option<DeliveryProofInputSlot>,
}

/// Closed producer-contract check identifier (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofProducerContractCheck {
    /// Chronological replay of caller-supplied and persisted regression fixtures (`"persisted_regression_replay"`).
    PersistedRegressionReplay,
    /// `ProveMint` emitted output form, `OutputEmission` commit receipts, and relational proof conformance (`"prove_mint_emitted_form_and_receipt"`).
    ProveMintEmittedFormAndReceipt,
    /// `ProveTransfer` emitted output form, `OutputEmission` commit receipts, author-secret usage, and relational proof conformance (`"prove_transfer_emitted_form_and_receipt"`).
    ProveTransferEmittedFormAndReceipt,
    /// `Verify` output form and unpacked [`crate::port::VerifiedDeliveryBinding`] conformance (`"verify_emitted_binding"`).
    VerifyEmittedBinding,
}

/// Closed consumer-contract check identifier (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofConsumerContractCheck {
    /// Chronological replay of caller-supplied and persisted regression fixtures (`"persisted_regression_replay"`).
    PersistedRegressionReplay,
    /// Multi-sample accepted stage and form combinations succeed (`"accepted_forms_succeed"`).
    AcceptedFormsSucceed,
    /// Unaccepted closed form-descriptor variants are refused (`"unaccepted_descriptor_variants_refused"`).
    UnacceptedDescriptorVariantsRefused,
    /// Exact wrapper byte bounds succeed and `0` / `max_encoded_bytes + 1` fail (`"wrapper_bounds_enforced"`).
    WrapperBoundsEnforced,
    /// Malformed encodings and cross-slot value mismatches fail with `ValueRefusal` and single-use recovery (`"malformed_encoding_and_cross_slot_value_refusal"`).
    MalformedEncodingAndCrossSlotValueRefusal,
}

/// Collaborator dependencies supplied to [`super::run_delivery_proof_producer_contract`] (`CD-01`, `CD-02`, `CR-09`).
pub struct DeliveryProofProducerContractDeps {
    /// Family-call collaborator registry holding the target member under test.
    pub call_deps: DeliveryProofCallDeps,
    /// Valid-sample fixture source generating cross-slot-coherent inputs for the target member.
    pub sample_source: DeliveryProofValidSampleSourceBox,
}

/// Fixed execution parameters supplied to [`super::run_delivery_proof_producer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofProducerContractParams {
    /// Target [`DeliveryProofIdentifier`] member under test.
    pub identifier: DeliveryProofIdentifier,
    /// Number of seeded valid samples verified per admitted stage combination (`>= 1`).
    pub cases_per_admitted_stage: u32,
    /// Deterministic PRNG seed governing `proptest` sample generation.
    pub deterministic_seed: u64,
}

/// Chronological persisted regression sequence supplied to [`super::run_delivery_proof_producer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryProofProducerContractPayload {
    /// Persisted regression cases replayed in chronological sequence ahead of new seeded cases.
    pub persisted_regressions: Vec<DeliveryProofContractRegressionCase>,
}

/// Tally record returned on success by [`super::run_delivery_proof_producer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofProducerContractSuccessReturn {
    /// Verified target [`DeliveryProofIdentifier`] member.
    pub identifier: DeliveryProofIdentifier,
    /// Number of persisted regression cases replayed cleanly.
    pub replayed_regressions: usize,
    /// Number of admitted stage combinations verified.
    pub verified_stages: usize,
    /// Total emitted outputs and bindings verified across seeded runs.
    pub verified_outputs: usize,
}

/// Uniquely owned thread-safe secret-free failure surface for [`super::run_delivery_proof_producer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryProofProducerContractError {
    /// Requested `identifier` is absent from `deps.call_deps.members` or carries a mismatched declaration identifier.
    UnregisteredTargetMember {
        /// Unregistered or mismatched target [`DeliveryProofIdentifier`].
        identifier: DeliveryProofIdentifier,
    },
    /// `params.cases_per_admitted_stage` was `0`.
    ZeroCasesPerAdmittedStage,
    /// Target member refused a valid stage sample during `check`.
    ProducerCallRefused {
        /// Violated [`DeliveryProofProducerContractCheck`].
        check: DeliveryProofProducerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
        /// Observed [`DeliveryProofDisposition`] returned by `call_delivery_proof`.
        disposition: DeliveryProofDisposition,
    },
    /// Emitted [`crate::port::DeliveryProofOperationOutput`] violated the stage's expected output form or commit-receipt posture.
    EmittedOutputFormViolation {
        /// Violated [`DeliveryProofProducerContractCheck`].
        check: DeliveryProofProducerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
    },
    /// Emitted proof or reference statement failed [`protocol_products::delivery_statements`] receipt-decoder conformance.
    DeliveryStatements {
        /// Violated [`DeliveryProofProducerContractCheck`].
        check: DeliveryProofProducerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
        /// Underlying [`DeliveryStatementsError`] surfaced via `std::error::Error::source`.
        source: DeliveryStatementsError,
    },
    /// Returned [`crate::port::VerifiedDeliveryBinding`] disagreed with [`crate::port::VerifiedDeliveryBinding::from_statement_view`].
    VerifiedBindingMismatch {
        /// Violated [`DeliveryProofProducerContractCheck`].
        check: DeliveryProofProducerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
    },
}

/// Two-arm return alias for [`super::run_delivery_proof_producer_contract`].
pub type DeliveryProofProducerContractReturn =
    Result<DeliveryProofProducerContractSuccessReturn, DeliveryProofProducerContractError>;

/// Standalone four-slot function-pointer signature for [`super::run_delivery_proof_producer_contract`].
pub type DeliveryProofProducerContractFn = fn(
    &DeliveryProofProducerContractDeps,
    DeliveryProofProducerContractParams,
    DeliveryProofProducerContractPayload,
) -> DeliveryProofProducerContractReturn;

/// Collaborator dependencies supplied to [`super::run_delivery_proof_consumer_contract`] (`CD-01`, `CD-02`, `CR-09`).
pub struct DeliveryProofConsumerContractDeps {
    /// Family-call collaborator registry holding the target member under test.
    pub call_deps: DeliveryProofCallDeps,
    /// Valid-sample fixture source generating cross-slot-coherent inputs for the target member.
    pub sample_source: DeliveryProofValidSampleSourceBox,
}

/// Fixed execution parameters supplied to [`super::run_delivery_proof_consumer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofConsumerContractParams {
    /// Target [`DeliveryProofIdentifier`] member under test.
    pub identifier: DeliveryProofIdentifier,
    /// Number of seeded samples verified per consumer check (`>= 1`).
    pub cases_per_check: u32,
    /// Deterministic PRNG seed governing `proptest` sample generation.
    pub deterministic_seed: u64,
}

/// Chronological persisted regression sequence supplied to [`super::run_delivery_proof_consumer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryProofConsumerContractPayload {
    /// Persisted regression cases replayed in chronological sequence ahead of new seeded cases.
    pub persisted_regressions: Vec<DeliveryProofContractRegressionCase>,
}

/// Tally record returned on success by [`super::run_delivery_proof_consumer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofConsumerContractSuccessReturn {
    /// Verified target [`DeliveryProofIdentifier`] member.
    pub identifier: DeliveryProofIdentifier,
    /// Number of persisted regression cases replayed cleanly.
    pub replayed_regressions: usize,
    /// Number of accepted-form samples verified.
    pub accepted_cases_verified: usize,
    /// Number of unaccepted closed form-descriptor variants refused.
    pub unaccepted_variants_refused: usize,
    /// Number of in-bounds and out-of-bounds wrapper byte-length cases verified.
    pub boundary_cases_verified: usize,
    /// Number of malformed encodings and cross-slot mismatches refused with single-use recovery.
    pub malformed_cases_refused: usize,
}

/// Uniquely owned thread-safe secret-free failure surface for [`super::run_delivery_proof_consumer_contract`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryProofConsumerContractError {
    /// Requested `identifier` is absent from `deps.call_deps.members` or carries a mismatched declaration identifier.
    UnregisteredTargetMember {
        /// Unregistered or mismatched target [`DeliveryProofIdentifier`].
        identifier: DeliveryProofIdentifier,
    },
    /// `params.cases_per_check` was `0`.
    ZeroCasesPerCheck,
    /// An accepted valid input or in-bounds wrapper extreme failed instead of succeeding.
    AcceptedInputRefused {
        /// Violated [`DeliveryProofConsumerContractCheck`].
        check: DeliveryProofConsumerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
        /// Observed [`DeliveryProofDisposition`] returned by `call_delivery_proof`.
        disposition: DeliveryProofDisposition,
    },
    /// An unaccepted closed form-descriptor variant succeeded instead of failing.
    UnacceptedDescriptorAccepted {
        /// Violated [`DeliveryProofConsumerContractCheck`].
        check: DeliveryProofConsumerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
        /// [`DeliveryProofInputSlot`] carrying the unaccepted descriptor.
        slot: DeliveryProofInputSlot,
    },
    /// A `0`-byte or `max_encoded_bytes + 1` out-of-bounds wrapper descriptor succeeded instead of failing.
    OutOfBoundsWrapperAccepted {
        /// Violated [`DeliveryProofConsumerContractCheck`].
        check: DeliveryProofConsumerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
        /// [`DeliveryProofInputSlot`] carrying the out-of-bounds wrapper descriptor.
        slot: DeliveryProofInputSlot,
    },
    /// A malformed wire encoding or cross-slot value mismatch succeeded instead of failing.
    MalformedOrMismatchedInputAccepted {
        /// Violated [`DeliveryProofConsumerContractCheck`].
        check: DeliveryProofConsumerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
        /// [`DeliveryProofInputSlot`] carrying the malformed or mismatched input.
        slot: DeliveryProofInputSlot,
    },
    /// A negative case failed with a disposition other than [`DeliveryProofDisposition::ValueRefusal`].
    UnexpectedRefusalDisposition {
        /// Violated [`DeliveryProofConsumerContractCheck`].
        check: DeliveryProofConsumerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
        /// Non-`ValueRefusal` [`DeliveryProofDisposition`] observed on the negative case.
        actual_disposition: DeliveryProofDisposition,
    },
    /// A negative `ProveMint` or `ProveTransfer` refusal failed to return unconsumed single-use `witness` and `wrap_coins` wrappers intact by move.
    MissingSingleUseInputRecovery {
        /// Violated [`DeliveryProofConsumerContractCheck`].
        check: DeliveryProofConsumerContractCheck,
        /// Reduced [`DeliveryProofContractRegressionCase`] reproducing the failure.
        minimized_regression: Box<DeliveryProofContractRegressionCase>,
    },
}

/// Two-arm return alias for [`super::run_delivery_proof_consumer_contract`].
pub type DeliveryProofConsumerContractReturn =
    Result<DeliveryProofConsumerContractSuccessReturn, DeliveryProofConsumerContractError>;

/// Standalone four-slot function-pointer signature for [`super::run_delivery_proof_consumer_contract`].
pub type DeliveryProofConsumerContractFn = fn(
    &DeliveryProofConsumerContractDeps,
    DeliveryProofConsumerContractParams,
    DeliveryProofConsumerContractPayload,
) -> DeliveryProofConsumerContractReturn;

pub(super) type InternalSendFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy)]
pub(super) struct MismatchedProofFormTarget {
    pub(super) proof_form: DeliveryProofFormDescriptor,
    pub(super) purpose: DeliveryPurpose,
}

pub(super) struct CommittedProveReceipts {
    pub(super) witness_commit_receipt: SingleUseCommitReceipt,
    pub(super) wrap_coins_commit_receipt: SingleUseCommitReceipt,
}

type BoxedReferenceError = Box<DeliveryProofError>;
pub(super) type ReferenceAcceptedReturn = Result<DeliveryProofAcceptedForms, BoxedReferenceError>;
pub(super) type CommitProvePairReturn = Result<CommittedProveReceipts, BoxedReferenceError>;
pub(super) type InternalProducerCheckUnitReturn = Result<(), DeliveryProofProducerContractError>;
pub(super) type InternalConsumerCheckUnitReturn = Result<(), DeliveryProofConsumerContractError>;
pub(super) type InternalConsumerCheckCountReturn =
    Result<usize, DeliveryProofConsumerContractError>;
