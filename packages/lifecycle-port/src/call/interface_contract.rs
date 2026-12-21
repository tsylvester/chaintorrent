//! `test-support` contract-runner constants, closed check identifiers, persisted regression fixtures, typed contract errors, and runner signature types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor, LifecycleDeclarationError,
    LifecycleIdentifier, LifecycleOutcomeFormDescriptor, LifecycleStagePlanParams,
};
use crate::error::{LifecycleDisposition, LifecycleRefusalKind};

use super::interface::LifecycleCallDeps;

/// Upper bound on per-form `proptest` sample generation for producer and consumer contract runners.
pub const MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM: u32 = 256_u32;

/// Bounded deterministic default per-form sample count keeping contract suites fast.
pub const DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM: u32 = 8_u32;

/// Closed identifier naming every precondition, producer-contract, and consumer-contract check executed by the reusable contract runners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleContractCheck {
    /// Member lookup and declaration-identifier consistency check (`"registered_member_lookup"`).
    RegisteredMemberLookup,
    /// Per-form sample count bounds check (`"cases_per_form_bounds"`).
    CasesPerFormBounds,
    /// Accepted stage call succeeds through `call_lifecycle` (`"producer_accepted_call_succeeds"`).
    ProducerAcceptedCallSucceeds,
    /// Emitted outcome passes `decode_receipt` and `inherited_output_fields` provenance (`"producer_outcome_form_and_inheritance"`).
    ProducerOutcomeFormAndInheritance,
    /// Irreversible emitted outcome round-trips through `SettledOutputSlot` (`"producer_settled_slot_round_trip"`).
    ProducerSettledSlotRoundTrip,
    /// Accepted single-slot, relational, and declared-bound inputs succeed (`"consumer_accepted_forms_and_bounds_succeed"`).
    ConsumerAcceptedFormsAndBoundsSucceed,
    /// Unaccepted closed descriptors and unaccepted single-use wrapper forms fail with `(ValueRefusal, ReceiptFormRefusal)` across both `call_lifecycle` and direct `port.invoke` (`"consumer_unaccepted_descriptor_refused"`).
    ConsumerUnacceptedDescriptorRefused,
    /// Just-out-of-bounds wire fixtures fail with `ValueRefusal` (`"consumer_out_of_bounds_payload_refused"`).
    ConsumerOutOfBoundsPayloadRefused,
    /// Shrinking malformed command and authorization encodings fail with `ValueRefusal` (`"consumer_malformed_encoding_refused"`).
    ConsumerMalformedEncodingRefused,
    /// Cross-slot relational mismatches fail with `ValueRefusal` (`"consumer_relational_mismatch_refused"`).
    ConsumerRelationalMismatchRefused,
    /// Out-of-scope execution keys and `ResumeByKey` on read-only inspections fail with `ValueRefusal` (`"consumer_execution_scope_or_resume_refused"`).
    ConsumerExecutionScopeOrResumeRefused,
    /// Every pre-custody `Fresh` refusal carrying a single-use authorization returns it unconsumed (`"consumer_single_use_recovery_preserved"`).
    ConsumerSingleUseRecoveryPreserved,
}

/// Reproducible byte-for-byte regression fixture captured before move-only payload dispatch and replayed ahead of seeded `proptest` samples.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleContractRegressionCase {
    /// Contract check associated with this regression fixture.
    pub check: LifecycleContractCheck,
    /// Stage plan parameters under which the call is executed.
    pub plan_params: LifecycleStagePlanParams,
    /// Narrowed non-`SagaRun` idempotency key carried by the call.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Closed command form descriptor paired with `raw_command_bytes`.
    pub command_form: LifecycleCommandFormDescriptor,
    /// Raw encoded command wire frame re-wrapped on replay.
    pub raw_command_bytes: Vec<u8>,
    /// Authorization slot descriptor paired with optional `raw_authorization_bytes`.
    pub authorization_slot: LifecycleAuthorizationSlotForm,
    /// Optional raw encoded single-use authorization wire frame rebuilt into move-only custody on every replay.
    pub raw_authorization_bytes: Option<Vec<u8>>,
    /// Optional explicit single-use wrapper form descriptor preserving memory-only, mismatched-wrapper, and sentinel cases on replay.
    pub authorization_single_use_form: Option<SingleUseFormDescriptor>,
    /// When `true`, replays `LifecycleInvocationEnvelope::ResumeByKey`; when `false`, replays `LifecycleInvocationEnvelope::Fresh`.
    pub resume_by_key: bool,
}

/// Secret-free typed contract error returned by [`super::run_lifecycle_producer_contract`] and [`super::run_lifecycle_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleContractError {
    /// Requested lifecycle member identifier was absent from `deps.members` or miskeyed against `declaration.identifier()`.
    UnregisteredContractMember {
        /// Unregistered or miskeyed lifecycle member identifier.
        identifier: LifecycleIdentifier,
    },
    /// Requested `cases_per_form` lay outside `1..=MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`.
    CasesPerFormOutOfBounds {
        /// Out-of-bounds sample count supplied by the caller.
        cases_per_form: u32,
        /// Inclusive upper bound admitted by the contract runner.
        max_cases_per_form: u32,
    },
    /// Persisted regression fixture failed structural or single-use wrapper reconstruction ahead of any port call.
    InvalidRegressionCase {
        /// Check label carried by the first invalid regression fixture in payload order.
        check: LifecycleContractCheck,
        /// Underlying declaration error when wrapper construction refused the fixture, or `None` on field-shape conflicts.
        declaration_error: Option<LifecycleDeclarationError>,
    },
    /// Verified case counter overflowed `usize::checked_add`.
    CaseCountOverflow,
    /// Call resolved with an unexpected outcome or failure disposition/refusal kind.
    UnexpectedCallDisposition {
        /// Selected OS lifecycle member identifier under verification.
        member: LifecycleIdentifier,
        /// Violated contract check.
        check: LifecycleContractCheck,
        /// Observed failure disposition, or `None` when a required refusal unexpectedly returned `Ok`.
        actual_disposition: Option<LifecycleDisposition>,
        /// Observed closed refusal kind when the error carried a `RefusalDetail`, or `None` otherwise.
        actual_refusal_kind: Option<LifecycleRefusalKind>,
        /// Optional reproducible minimal failing regression fixture.
        minimal_case: Option<LifecycleContractRegressionCase>,
    },
    /// Emitted lifecycle outcome failed receipt decoding, inherited-field provenance, or `SettledOutputSlot` round-trip conformance.
    OutcomeConformanceFailure {
        /// Selected OS lifecycle member identifier under verification.
        member: LifecycleIdentifier,
        /// Violated producer outcome check.
        check: LifecycleContractCheck,
        /// Expected computed outcome form descriptor.
        expected_outcome_form: LifecycleOutcomeFormDescriptor,
        /// Actual emitted outcome form descriptor.
        actual_outcome_form: LifecycleOutcomeFormDescriptor,
        /// Underlying declaration error from receipt decoding or slot round-trip, if any.
        declaration_error: Option<LifecycleDeclarationError>,
        /// Optional reproducible minimal failing regression fixture.
        minimal_case: Option<LifecycleContractRegressionCase>,
    },
    /// Pre-custody `Fresh` refusal dropped or mutated a supplied single-use authorization instead of returning it unconsumed.
    MissingSingleUseAuthorizationRecovery {
        /// Selected OS lifecycle member identifier under verification.
        member: LifecycleIdentifier,
        /// Violated single-use recovery check.
        check: LifecycleContractCheck,
        /// Disposition of the refusal that failed to preserve single-use recovery.
        disposition: LifecycleDisposition,
        /// Optional reproducible minimal failing regression fixture.
        minimal_case: Option<LifecycleContractRegressionCase>,
    },
}

/// Parameters governing [`super::run_lifecycle_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleProducerContractParams {
    /// Selected registered OS lifecycle member under producer-contract verification.
    pub identifier: LifecycleIdentifier,
    /// Number of ChaCha-seeded `proptest` samples executed per accepted form (`1..=MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: u32,
}

/// Seed and persisted regression fixtures supplied to [`super::run_lifecycle_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleProducerContractPayload {
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
    /// Persisted regression cases replayed ahead of seeded `proptest` samples.
    pub regression_cases: Vec<LifecycleContractRegressionCase>,
}

/// Verification summary returned by [`super::run_lifecycle_producer_contract`] on success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleProducerContractSuccessReturn {
    /// Verified OS lifecycle member identifier.
    pub member: LifecycleIdentifier,
    /// Total verified producer-contract calls across regression replay, boundary fixtures, and seeded samples.
    pub cases_verified: usize,
}

/// Direct two-arm return alias for [`super::run_lifecycle_producer_contract`].
pub type LifecycleProducerContractReturn =
    Result<LifecycleProducerContractSuccessReturn, LifecycleContractError>;

/// Heap-allocated sendable future returned by [`super::run_lifecycle_producer_contract`].
pub type LifecycleProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = LifecycleProducerContractReturn> + Send + 'a>>;

/// Function-pointer alias matching [`super::run_lifecycle_producer_contract`].
pub type LifecycleProducerContractFn = for<'a> fn(
    &'a LifecycleCallDeps,
    LifecycleProducerContractParams,
    LifecycleProducerContractPayload,
) -> LifecycleProducerContractFuture<'a>;

/// Parameters governing [`super::run_lifecycle_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleConsumerContractParams {
    /// Selected registered OS lifecycle member under consumer-contract verification.
    pub identifier: LifecycleIdentifier,
    /// Number of ChaCha-seeded `proptest` samples executed per accepted/malformed form (`1..=MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: u32,
}

/// Seed and persisted regression fixtures supplied to [`super::run_lifecycle_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleConsumerContractPayload {
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
    /// Persisted regression cases replayed ahead of seeded `proptest` runs.
    pub regression_cases: Vec<LifecycleContractRegressionCase>,
}

/// Verification summary returned by [`super::run_lifecycle_consumer_contract`] on success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleConsumerContractSuccessReturn {
    /// Verified OS lifecycle member identifier.
    pub member: LifecycleIdentifier,
    /// Total accepted-form and declared-bound calls verified.
    pub accepted_cases_verified: usize,
    /// Total refusal, out-of-bounds, malformed-encoding, relational-mismatch, scope/resume, and recovery calls verified.
    pub refusal_cases_verified: usize,
}

/// Direct two-arm return alias for [`super::run_lifecycle_consumer_contract`].
pub type LifecycleConsumerContractReturn =
    Result<LifecycleConsumerContractSuccessReturn, LifecycleContractError>;

/// Heap-allocated sendable future returned by [`super::run_lifecycle_consumer_contract`].
pub type LifecycleConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = LifecycleConsumerContractReturn> + Send + 'a>>;

/// Function-pointer alias matching [`super::run_lifecycle_consumer_contract`].
pub type LifecycleConsumerContractFn = for<'a> fn(
    &'a LifecycleCallDeps,
    LifecycleConsumerContractParams,
    LifecycleConsumerContractPayload,
) -> LifecycleConsumerContractFuture<'a>;
