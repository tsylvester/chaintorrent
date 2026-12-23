//! Production collaborator map, four-slot input structs, direct return and `Send` future aliases, and `test-support` contract-runner types and aliases for [`super`].

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{CompensationStepSummary, ProtocolEscalationAnchor};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

#[cfg(any(test, feature = "test-support"))]
use crate::acceptance::OperatorEscalationCompositionRefusal;
#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{
    EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationDeclarationError,
    OperatorEscalationInputSlot, OperatorEscalationMemberDeclaration,
    OperatorEscalationReceiptFormDescriptor,
};
use crate::declaration::{OperatorEscalationIdentifier, OperatorEscalationPlanParams};
#[cfg(any(test, feature = "test-support"))]
use crate::error::OperatorEscalationDisposition;
use crate::error::OperatorEscalationError;
use crate::port::{
    IOperatorEscalationPort, OperatorEscalationInvocationEnvelope, OperatorEscalationOutput,
};

/// Dynamic-dispatch port handle hiding concrete and adapter types behind [`IOperatorEscalationPort`].
pub type OperatorEscalationPortHandle = Arc<dyn IOperatorEscalationPort>;

/// Deterministic `BTreeMap` keying constructed [`OperatorEscalationPortHandle`] members by closed [`OperatorEscalationIdentifier`].
pub type OperatorEscalationMemberMap =
    BTreeMap<OperatorEscalationIdentifier, OperatorEscalationPortHandle>;

/// Collaborator dependencies slot for [`super::call_operator_escalation`], holding exclusively the constructed [`IOperatorEscalationPort`] member bindings.
#[derive(Clone)]
pub struct OperatorEscalationCallDeps {
    /// Constructed [`IOperatorEscalationPort`] member handles keyed deterministically by [`OperatorEscalationIdentifier`].
    pub members: OperatorEscalationMemberMap,
}

/// Admitted stage member selection and plan parameters consumed by [`super::call_operator_escalation`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05@v2, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationCallParams orders deterministically by identifier, expected_incident_kind, and expected_protocol_profile matching BTreeSet iteration order.
/// // Arrange: three OperatorEscalationCallParams instances spanning CompensationFailure/ChainPq, UnresolvableLease/BaseEvm, and UnresolvableLease/HostOnly inserted out of order into a BTreeSet.
/// // Act: collect BTreeSet elements into a Vec and compare adjacent elements via Ord.
/// // Assert: BTreeSet iteration orders (UnresolvableLease, HostOnly) < (UnresolvableLease, BaseEvm) < (CompensationFailure, ChainPq).
/// use std::collections::BTreeSet;
/// use operator_escalation_port::call::OperatorEscalationCallParams;
/// use operator_escalation_port::declaration::{
///     EscalationProtocolProfile, OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
///     OperatorEscalationPlanParams,
/// };
///
/// // Arrange
/// let chain_pq_comp = OperatorEscalationCallParams {
///     identifier: OperatorEscalationIdentifier::Ipc,
///     plan_params: OperatorEscalationPlanParams {
///         expected_incident_kind: OperatorEscalationIncidentKind::CompensationFailure,
///         expected_protocol_profile: EscalationProtocolProfile::ChainPq,
///     },
/// };
/// let base_evm_lease = OperatorEscalationCallParams {
///     identifier: OperatorEscalationIdentifier::Ipc,
///     plan_params: OperatorEscalationPlanParams {
///         expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///         expected_protocol_profile: EscalationProtocolProfile::BaseEvm,
///     },
/// };
/// let host_lease = OperatorEscalationCallParams {
///     identifier: OperatorEscalationIdentifier::Ipc,
///     plan_params: OperatorEscalationPlanParams {
///         expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///         expected_protocol_profile: EscalationProtocolProfile::HostOnly,
///     },
/// };
///
/// // Act
/// let ordered: Vec<OperatorEscalationCallParams> =
///     BTreeSet::from([chain_pq_comp, base_evm_lease, host_lease])
///         .into_iter()
///         .collect();
///
/// // Assert
/// assert_eq!(ordered, vec![host_lease, base_evm_lease, chain_pq_comp]);
/// assert!(ordered[0] < ordered[1]);
/// assert!(ordered[1] < ordered[2]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationCallParams {
    /// Admitted stage member selection ([`OperatorEscalationIdentifier`]).
    pub identifier: OperatorEscalationIdentifier,
    /// Stage control parameters fixing expected incident kind and protocol profile.
    pub plan_params: OperatorEscalationPlanParams,
}

/// Per-invocation execution context and envelope consumed by [`super::call_operator_escalation`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationCallPayload {
    /// Run- or stage-scoped [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh incident alert or key-only resumption envelope reused from [`crate::port`].
    pub envelope: OperatorEscalationInvocationEnvelope,
}

/// Direct two-arm family outcome returned by [`super::call_operator_escalation`] with zero per-function return wrapper.
pub type OperatorEscalationCallReturn = Result<OperatorEscalationOutput, OperatorEscalationError>;

/// Heap-allocated `Send` future returned by [`super::call_operator_escalation`].
pub type OperatorEscalationCallFuture<'a> =
    Pin<Box<dyn Future<Output = OperatorEscalationCallReturn> + Send + 'a>>;

/// Four-slot standalone family-call function-pointer signature implemented by [`super::call_operator_escalation`].
pub type OperatorEscalationCallFn = for<'a> fn(
    &'a OperatorEscalationCallDeps,
    OperatorEscalationCallParams,
    OperatorEscalationCallPayload,
) -> OperatorEscalationCallFuture<'a>;

/// Minimum permitted `sample_count_per_form` for `test-support` producer and consumer contract test runners (`1_u32`).
#[cfg(any(test, feature = "test-support"))]
pub const MIN_CONTRACT_SAMPLES_PER_FORM: u32 = 1_u32;

/// Maximum permitted `sample_count_per_form` for `test-support` producer and consumer contract test runners (`256_u32`).
#[cfg(any(test, feature = "test-support"))]
pub const MAX_CONTRACT_SAMPLES_PER_FORM: u32 = 256_u32;

/// Default `sample_count_per_form` emitted by [`super::build_operator_escalation_contract_runner_params`] (`16_u32`).
#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_CONTRACT_SAMPLES_PER_FORM: u32 = 16_u32;

/// Closed envelope-coverage selector for [`super::run_operator_escalation_producer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05@v2
/// // Contract: ProducerContractEnvelopeCoverage::ALL orders SingleFreshPass before WithResumeReplay and maps each variant to its canonical snake-case spelling.
/// // Arrange: ProducerContractEnvelopeCoverage::ALL.
/// // Act: project canonical spellings via name() and compare adjacent elements under Ord.
/// // Assert: spellings equal ["single_fresh_pass", "with_resume_replay"] and ALL[0] < ALL[1].
/// use operator_escalation_port::call::ProducerContractEnvelopeCoverage;
///
/// // Arrange
/// let all = ProducerContractEnvelopeCoverage::ALL;
///
/// // Act
/// let spellings = all.map(ProducerContractEnvelopeCoverage::name);
///
/// // Assert
/// assert_eq!(spellings, ["single_fresh_pass", "with_resume_replay"]);
/// assert!(all[0] < all[1]);
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProducerContractEnvelopeCoverage {
    /// Verifies `Fresh` alert invocation alone (`"single_fresh_pass"`).
    SingleFreshPass,
    /// Verifies `Fresh` alert invocation followed by `ResumeByKey` deduplicated replay (`"with_resume_replay"`).
    WithResumeReplay,
}

/// Closed refusal-case classifier reported by [`OperatorEscalationContractError::UnexpectedCallAcceptance`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05@v2
/// // Contract: ContractCaseKind::ALL exposes all ten refusal-case variants in strictly ascending Ord order with canonical snake-case spellings.
/// // Arrange: ContractCaseKind::ALL.
/// // Act: project spellings via name() and compare adjacent variants under Ord.
/// // Assert: first and last spellings equal "unaccepted_member_form" and "malformed_alert_encoding", and ALL is strictly ascending.
/// use operator_escalation_port::call::ContractCaseKind;
///
/// // Arrange
/// let all = ContractCaseKind::ALL;
///
/// // Act
/// let spellings = all.map(ContractCaseKind::name);
///
/// // Assert
/// assert_eq!(spellings[0], "unaccepted_member_form");
/// assert_eq!(spellings[9], "malformed_alert_encoding");
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContractCaseKind {
    /// Alert form not accepted by the member declaration (`"unaccepted_member_form"`).
    UnacceptedMemberForm,
    /// Alert form disagreeing with `plan_params.expected_alert_form()` (`"plan_disagreeing_slot_form"`).
    PlanDisagreeingSlotForm,
    /// Custodied secret descriptor byte length outside `MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH` (`"out_of_bounds_secret_length"`).
    OutOfBoundsSecretLength,
    /// Custodied secret descriptor carrying `SecretCustodyClass::MemoryOnly` (`"memory_only_secret_custody"`).
    MemoryOnlySecretCustody,
    /// Custodied single-use descriptor byte length outside `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH` (`"out_of_bounds_single_use_length"`).
    OutOfBoundsSingleUseLength,
    /// Custodied single-use descriptor carrying `SecretCustodyClass::MemoryOnly` (`"memory_only_single_use_custody"`).
    MemoryOnlySingleUseCustody,
    /// Escalation attempt count outside `MIN_ESCALATION_ATTEMPT_COUNT..=MAX_ESCALATION_ATTEMPT_COUNT` (`"out_of_bounds_attempt_count"`).
    OutOfBoundsAttemptCount,
    /// Compensation step count outside `MIN_COMPENSATION_TRAIL_STEPS..=MAX_COMPENSATION_TRAIL_STEPS` (`"out_of_bounds_compensation_trail"`).
    OutOfBoundsCompensationTrail,
    /// Alert encoding exceeding `MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES` (`"oversized_alert_encoding"`).
    OversizedAlertEncoding,
    /// Malformed canonical alert encoding (`"malformed_alert_encoding"`).
    MalformedAlertEncoding,
}

/// Member declaration, per-form sample count, and deterministic seed parameters for [`super::run_operator_escalation_producer_contract`] and [`super::run_operator_escalation_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationContractRunnerParams {
    /// Validated `Resumable` member declaration under verification.
    pub declaration: OperatorEscalationMemberDeclaration,
    /// Number of deterministic seeded samples verified per form (`MIN_CONTRACT_SAMPLES_PER_FORM..=MAX_CONTRACT_SAMPLES_PER_FORM`).
    pub sample_count_per_form: u32,
    /// Deterministic `u64` seed driving `proptest` sample generation.
    pub deterministic_seed: u64,
}

/// Envelope-coverage payload for [`super::run_operator_escalation_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationProducerContractPayload {
    /// Whether producer verification exercises `Fresh` alone or `Fresh` plus `ResumeByKey` deduplicated replay.
    pub envelope_coverage: ProducerContractEnvelopeCoverage,
}

/// Stateless unit payload for [`super::run_operator_escalation_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationConsumerContractPayload;

/// Summary of verified forms and invocations returned by [`super::run_operator_escalation_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationProducerContractSuccessReturn {
    /// Verified member identifier.
    pub identifier: OperatorEscalationIdentifier,
    /// Ordered set of accepted alert form descriptors verified.
    pub verified_alert_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>,
    /// Total number of `Fresh` escalation invocations verified.
    pub fresh_invocations_verified: u32,
    /// Total number of `ResumeByKey` replay invocations verified.
    pub resume_invocations_verified: u32,
}

/// Summary of verified accepted forms, refused forms, boundary cases, and malformed encodings returned by [`super::run_operator_escalation_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationConsumerContractSuccessReturn {
    /// Verified member identifier.
    pub identifier: OperatorEscalationIdentifier,
    /// Ordered set of accepted alert form descriptors verified.
    pub verified_accepted_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>,
    /// Ordered set of unaccepted alert form descriptors verified to fail closed.
    pub verified_refused_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>,
    /// Total number of seeded accepted-form invocations verified.
    pub accepted_samples_verified: u32,
    /// Total number of plan-disagreeing, at-bound, out-of-bounds, `MemoryOnly`, and oversized boundary cases verified.
    pub boundary_cases_verified: u32,
    /// Total number of seeded malformed-encoding cases verified to fail closed with `ValueRefusal`.
    pub malformed_cases_verified: u32,
}

/// Uniquely owned thread-safe (`Send + Sync + 'static`, zero `Arc` or `Rc`) failure reported by [`super::run_operator_escalation_producer_contract`] or [`super::run_operator_escalation_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum OperatorEscalationContractError {
    /// `sample_count_per_form` fell outside `MIN_CONTRACT_SAMPLES_PER_FORM..=MAX_CONTRACT_SAMPLES_PER_FORM`.
    SampleCountOutOfBounds {
        /// Supplied sample count per form.
        actual_samples: u32,
        /// Minimum admitted sample count (`1`).
        min_samples: u32,
        /// Maximum admitted sample count (`256`).
        max_samples: u32,
    },
    /// Target `identifier` had no handle registered in `deps.members`.
    MissingMemberHandle {
        /// Missing member identifier.
        identifier: OperatorEscalationIdentifier,
    },
    /// Upstream product construction or decoding failed unexpectedly on a test-runner fixture.
    Declaration(OperatorEscalationDeclarationError),
    /// Pre-run slot-form acceptance failed unexpectedly on an accepted member form.
    Acceptance(OperatorEscalationCompositionRefusal),
    /// Seeded `proptest` strategy failed to produce the requested sample count for `alert_form`.
    GeneratorExhausted {
        /// Alert form whose seeded generator exhausted.
        alert_form: OperatorEscalationAlertFormDescriptor,
    },
    /// `call_operator_escalation` returned `Err(error)` on a valid accepted-form invocation.
    UnexpectedCallFailure {
        /// Alert form under verification.
        alert_form: OperatorEscalationAlertFormDescriptor,
        /// Surfaced family error.
        error: OperatorEscalationError,
    },
    /// Emitted `OperatorEscalationReceiptProduct::form_descriptor` disagreed with `accept_operator_escalation`'s `emitted_receipt_form`.
    MismatchedReceiptForm {
        /// Computed expected receipt form descriptor.
        expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
        /// Actual receipt form descriptor carried on `acknowledgement_receipt`.
        actual_receipt_form: OperatorEscalationReceiptFormDescriptor,
    },
    /// Emitted `OperatorEscalationReceiptProduct` failed `decode_receipt` under `expected_receipt_form`.
    ReceiptDecode {
        /// Computed expected receipt form descriptor.
        expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
        /// Underlying receipt-decoder error.
        source: OperatorEscalationDeclarationError,
    },
    /// Decoded `OperatorEscalationReceiptView::record_disposition` disagreed with `NewlyRecorded` on `Fresh` or `DeduplicatedReplay` on `ResumeByKey`.
    UnexpectedResumeDisposition {
        /// Expected `EscalationRecordDisposition`.
        expected_disposition: EscalationRecordDisposition,
        /// Actual decoded `EscalationRecordDisposition`.
        actual_disposition: EscalationRecordDisposition,
    },
    /// `call_operator_escalation` unexpectedly returned `Ok` on a refusal case classified by `case_kind`.
    UnexpectedCallAcceptance {
        /// Alert form under verification.
        alert_form: OperatorEscalationAlertFormDescriptor,
        /// Closed classification of the refusal case that unexpectedly succeeded.
        case_kind: ContractCaseKind,
    },
    /// `call_operator_escalation` returned `Err`, but its `OperatorEscalationDisposition` disagreed with `expected_disposition`.
    UnexpectedErrorDisposition {
        /// Alert form under verification.
        alert_form: OperatorEscalationAlertFormDescriptor,
        /// Expected failure disposition (`ValueRefusal`).
        expected_disposition: OperatorEscalationDisposition,
        /// Actual failure disposition returned by `call_operator_escalation`.
        actual_disposition: OperatorEscalationDisposition,
    },
    /// `call_operator_escalation` returned `ValueRefusal`, but its `OperatorEscalationRefusalDetail` disagreed with `ReceiptFormRefusal { expected_slot, received_form }`.
    UnexpectedRefusalDetail {
        /// Expected refused input slot (`IncidentAlert`).
        expected_slot: OperatorEscalationInputSlot,
        /// Expected refused alert form descriptor.
        expected_received_form: OperatorEscalationAlertFormDescriptor,
        /// Actual `OperatorEscalationError` returned by `call_operator_escalation`.
        actual_error: OperatorEscalationError,
    },
}

/// Two-arm return type for [`super::run_operator_escalation_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type OperatorEscalationProducerContractReturn =
    Result<OperatorEscalationProducerContractSuccessReturn, OperatorEscalationContractError>;

/// Heap-allocated `Send` future returned by [`super::run_operator_escalation_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type OperatorEscalationProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = OperatorEscalationProducerContractReturn> + Send + 'a>>;

/// Four-slot standalone function-pointer signature implemented by [`super::run_operator_escalation_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type OperatorEscalationProducerContractFn =
    for<'a> fn(
        &'a OperatorEscalationCallDeps,
        OperatorEscalationContractRunnerParams,
        OperatorEscalationProducerContractPayload,
    ) -> OperatorEscalationProducerContractFuture<'a>;

/// Two-arm return type for [`super::run_operator_escalation_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type OperatorEscalationConsumerContractReturn =
    Result<OperatorEscalationConsumerContractSuccessReturn, OperatorEscalationContractError>;

/// Heap-allocated `Send` future returned by [`super::run_operator_escalation_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type OperatorEscalationConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = OperatorEscalationConsumerContractReturn> + Send + 'a>>;

/// Four-slot standalone function-pointer signature implemented by [`super::run_operator_escalation_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type OperatorEscalationConsumerContractFn =
    for<'a> fn(
        &'a OperatorEscalationCallDeps,
        OperatorEscalationContractRunnerParams,
        OperatorEscalationConsumerContractPayload,
    ) -> OperatorEscalationConsumerContractFuture<'a>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub(super) struct KeyedAlertSample {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) alert_product: OperatorEscalationAlertProduct,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalKeyedSamplesReturn =
    Result<Vec<KeyedAlertSample>, Box<OperatorEscalationContractError>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalMalformedSamplesReturn =
    Result<Vec<OperatorEscalationAlertProduct>, Box<OperatorEscalationContractError>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalStageKeyAllocReturn =
    Result<StageIdempotencyKey, Box<OperatorEscalationContractError>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalAlertProductBuildReturn =
    Result<OperatorEscalationAlertProduct, Box<OperatorEscalationContractError>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalProtocolAnchorBuildReturn =
    Result<ProtocolEscalationAnchor, Box<OperatorEscalationContractError>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalCompensationStepsBuildReturn =
    Result<Vec<CompensationStepSummary>, Box<OperatorEscalationContractError>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalContractCheckReturn = Result<(), Box<OperatorEscalationContractError>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalU32CountReturn = Result<u32, Box<OperatorEscalationContractError>>;
