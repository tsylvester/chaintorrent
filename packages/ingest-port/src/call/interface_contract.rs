//! Reusable `test-support` producer- and consumer-contract check identifiers, seed corpus, regression fixture, runner signature types, and contract error enums for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, StageIdempotencyKey};

use crate::acceptance::IngestCompositionRefusal;
use crate::declaration::{
    AttestationVerificationQueryView, EscrowProvenanceInputView, IngestAttestationSchemePolicy,
    IngestDeclarationError, IngestMemberDeclaration, IngestOperationKind, IngestOutputSlot,
    IngestStagePlanParams, TarballFetchRequestView,
};
use crate::error::{IngestDisposition, IngestError};
use crate::port::{
    IIngestPort, IngestInput, IngestInputFormDescriptor, IngestOutputFormDescriptor,
    IngestPortValidationError,
};

/// Closed producer-contract check identifier verified by [`super::run_ingest_producer_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-CHECK-IDENTIFIER-SPELLING-AND-DEPS-DEBUG
/// // Contract: IngestProducerContractCheck::ALL is strictly ascending and each variant exposes a distinct canonical snake-case name.
/// // Arrange: IngestProducerContractCheck::ALL.
/// // Act: inspect adjacent ordering, collect into BTreeSet, and map .name().
/// // Assert: BTreeSet order matches ALL identically and names match canonical spellings.
/// use std::collections::BTreeSet;
/// use ingest_port::call::IngestProducerContractCheck;
///
/// // Arrange
/// let all = IngestProducerContractCheck::ALL;
///
/// // Act
/// let sorted: Vec<_> = all.into_iter().rev().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(IngestProducerContractCheck::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(sorted, all);
/// assert_eq!(
///     names,
///     [
///         "pre_run_composition_admission",
///         "member_invocation_success",
///         "emitted_form_alignment",
///         "output_receipt_conformance",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestProducerContractCheck {
    /// Declaration and stage-plan pre-run composition admission (`"pre_run_composition_admission"`).
    PreRunCompositionAdmission,
    /// Member invocation succeeds on every accepted form and declared bound (`"member_invocation_success"`).
    MemberInvocationSuccess,
    /// Emitted output form descriptor matches the computed expected output form (`"emitted_form_alignment"`).
    EmittedFormAlignment,
    /// Emitted product wrapper passes `decode_receipt` and input-to-output provenance checks (`"output_receipt_conformance"`).
    OutputReceiptConformance,
}

/// Closed consumer-contract check identifier verified by [`super::run_ingest_consumer_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-CHECK-IDENTIFIER-SPELLING-AND-DEPS-DEBUG
/// // Contract: IngestConsumerContractCheck::ALL is strictly ascending and each variant exposes a distinct canonical snake-case name.
/// // Arrange: IngestConsumerContractCheck::ALL.
/// // Act: inspect adjacent ordering, collect into BTreeSet, and map .name().
/// // Assert: BTreeSet order matches ALL identically and names match canonical spellings.
/// use std::collections::BTreeSet;
/// use ingest_port::call::IngestConsumerContractCheck;
///
/// // Arrange
/// let all = IngestConsumerContractCheck::ALL;
///
/// // Act
/// let sorted: Vec<_> = all.into_iter().rev().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(IngestConsumerContractCheck::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(sorted, all);
/// assert_eq!(
///     names,
///     [
///         "regression_fixture_replay",
///         "accepted_forms_and_declared_bounds",
///         "unaccepted_descriptor_variant",
///         "outside_declared_bound",
///         "malformed_encoding_value_disposition",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestConsumerContractCheck {
    /// Persisted malformed-input regression fixtures replay first with `ValueRefusal` (`"regression_fixture_replay"`).
    RegressionFixtureReplay,
    /// Every accepted form variant and declared boundary succeeds (`"accepted_forms_and_declared_bounds"`).
    AcceptedFormsAndDeclaredBounds,
    /// Unaccepted closed form descriptors and disallowed idempotency scopes are refused (`"unaccepted_descriptor_variant"`).
    UnacceptedDescriptorVariant,
    /// Descriptor parameters just outside declared bounds are refused (`"outside_declared_bound"`).
    OutsideDeclaredBound,
    /// Shrinking malformed encodings under accepted form descriptors fail closed with `ValueRefusal` (`"malformed_encoding_value_disposition"`).
    MalformedEncodingValueDisposition,
}

/// Validated seed corpus re-encoded across every accepted form variant and declared bound by the contract runners (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestContractSeedCorpus {
    /// Validated upstream tarball fetch request fixture views (`FF-01`).
    pub tarball_requests: Vec<TarballFetchRequestView>,
    /// Validated release-attestation verification query views keyed by [`IngestAttestationSchemePolicy`] (`FF-01`, `PC-02`, `LC08`, `S30`).
    pub attestation_queries:
        BTreeMap<IngestAttestationSchemePolicy, Vec<AttestationVerificationQueryView>>,
    /// Validated First Finder escrow provenance binding input views keyed by [`IngestAttestationSchemePolicy`] (`PC-02`).
    pub escrow_inputs: BTreeMap<IngestAttestationSchemePolicy, Vec<EscrowProvenanceInputView>>,
    /// Admitted `StageExecution`-scoped idempotency key exercised across boundary and interior runs.
    pub stage_execution_key: StageIdempotencyKey,
    /// Admitted `InnerFamilyCall`-scoped idempotency key exercised across boundary and interior runs.
    pub inner_call_key: StageIdempotencyKey,
}

/// Persisted malformed-encoding consumer regression fixture replayed ahead of seeded `proptest` generation (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestConsumerRegressionCase {
    /// Target ingest operation kind exercised by `malformed_input`.
    pub operation_kind: IngestOperationKind,
    /// Active upstream attestation signature-scheme policy under which `malformed_input` is presented.
    pub scheme_policy: IngestAttestationSchemePolicy,
    /// Malformed [`IngestInput`] expected to fail closed with [`IngestDisposition::ValueRefusal`].
    pub malformed_input: IngestInput,
    /// Execution-scoped idempotency key bound to the replayed regression call.
    pub stage_idempotency_key: StageIdempotencyKey,
}

/// Collaborator container handing an [`IIngestPort`] implementation to [`super::run_ingest_producer_contract`].
#[derive(Clone)]
pub struct IngestProducerContractDeps {
    /// Member port implementation verified against producer contract obligations.
    pub member: Arc<dyn IIngestPort>,
}

/// Parameters governing [`super::run_ingest_producer_contract`] execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestProducerContractParams {
    /// Validated member declaration whose admitted policies and bounds are verified.
    pub declaration: IngestMemberDeclaration,
    /// Number of seeded interior samples generated per `(operation_kind, scheme_policy)` pair.
    pub cases_per_form: u32,
    /// Deterministic `32`-byte ChaCha `proptest` seed for reproducible interior sampling.
    pub proptest_seed: [u8; 32],
}

/// Payload carrying [`IngestContractSeedCorpus`] into [`super::run_ingest_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestProducerContractPayload {
    /// Validated seed corpus covering every `(IngestOperationKind::ALL, declaration.admitted_scheme_policies())` pair.
    pub corpus: IngestContractSeedCorpus,
}

/// Summary returned on success by [`super::run_ingest_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestProducerContractSuccess {
    /// Total number of producer boundary and interior cases verified.
    pub cases_verified: usize,
    /// Complete set of verified [`IngestProducerContractCheck`] obligations.
    pub verified_checks: BTreeSet<IngestProducerContractCheck>,
}

/// Uniquely owned thread-safe error returned when [`super::run_ingest_producer_contract`] detects a corpus, declaration, invocation, form, decode, or provenance violation (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub enum IngestProducerContractError {
    /// Seed corpus omitted coverage for an `(operation_kind, scheme_policy)` pair required by `declaration`.
    EmptyCorpusCoverage {
        /// Omitted ingest operation kind.
        missing_operation: IngestOperationKind,
        /// Omitted admitted attestation scheme policy.
        missing_policy: IngestAttestationSchemePolicy,
    },
    /// Member declaration or derived plan failed [`crate::acceptance::admit_ingest_composition`].
    DeclarationComposition(IngestCompositionRefusal),
    /// Seed corpus view failed canonical product encoding via `try_new`.
    CorpusEncoding(IngestDeclarationError),
    /// Member port returned `Err(IngestError)` on a valid accepted-form producer case.
    MemberReturnedFailure {
        /// Producer contract check active when the member failed.
        check: IngestProducerContractCheck,
        /// Ingest operation kind active when the member failed.
        operation_kind: IngestOperationKind,
        /// Underlying member [`IngestError`] preserved unchanged.
        error: Box<IngestError>,
    },
    /// Member emitted an [`crate::port::IngestOutput`] whose form descriptor disagreed with `expected_form`.
    EmittedFormMismatch {
        /// Deterministic expected output form descriptor computed from stage plan parameters.
        expected_form: IngestOutputFormDescriptor,
        /// Actual output form descriptor carried by the emitted product.
        actual_form: IngestOutputFormDescriptor,
        /// Underlying [`IngestPortValidationError`] returned by `verify_for_port_params`.
        validation_error: IngestPortValidationError,
    },
    /// Emitted product wrapper failed `decode_receipt` under `expected_form`.
    OutputDecodeFailed {
        /// Expected output form descriptor supplied to `decode_receipt`.
        expected_form: IngestOutputFormDescriptor,
        /// Underlying [`IngestDeclarationError`] returned by `decode_receipt`.
        error: IngestDeclarationError,
    },
    /// Decoded output view violated input-to-output provenance alignment invariants.
    OutputRelationViolated {
        /// Ingest operation kind whose provenance relation failed.
        operation_kind: IngestOperationKind,
        /// Expected output slot whose decoded view disagreed with the input view.
        expected_output_slot: IngestOutputSlot,
    },
}

/// Direct two-arm return alias for [`super::run_ingest_producer_contract`].
pub type IngestProducerContractReturn =
    Result<IngestProducerContractSuccess, IngestProducerContractError>;

/// Heap-allocated, lifetime-bound, `Send` boxed future returned by [`super::run_ingest_producer_contract`].
pub type IngestProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IngestProducerContractReturn> + Send + 'a>>;

/// Three-slot producer-contract function-pointer type implemented by [`super::run_ingest_producer_contract`].
pub type RunIngestProducerContractFn = for<'a> fn(
    &'a IngestProducerContractDeps,
    IngestProducerContractParams,
    IngestProducerContractPayload,
) -> IngestProducerContractFuture<'a>;

/// Collaborator container handing an [`IIngestPort`] implementation to [`super::run_ingest_consumer_contract`].
#[derive(Clone)]
pub struct IngestConsumerContractDeps {
    /// Member port implementation verified against consumer contract obligations.
    pub member: Arc<dyn IIngestPort>,
}

/// Parameters governing [`super::run_ingest_consumer_contract`] execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestConsumerContractParams {
    /// Validated member declaration whose admitted policies and bounds are verified.
    pub declaration: IngestMemberDeclaration,
    /// Number of shrinking malformed samples generated per `(operation_kind, scheme_policy)` pair.
    pub malformed_cases_per_form: u32,
    /// Deterministic `32`-byte ChaCha `proptest` seed for reproducible malformed sampling.
    pub proptest_seed: [u8; 32],
}

/// Payload carrying [`IngestContractSeedCorpus`] and persisted regression cases into [`super::run_ingest_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestConsumerContractPayload {
    /// Validated seed corpus covering every `(IngestOperationKind::ALL, declaration.admitted_scheme_policies())` pair.
    pub corpus: IngestContractSeedCorpus,
    /// Persisted consumer regression cases replayed ahead of new seeded `proptest` malformed samples.
    pub persisted_regressions: Vec<IngestConsumerRegressionCase>,
}

/// Summary returned on success by [`super::run_ingest_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestConsumerContractSuccess {
    /// Total number of accepted-form and declared-bound cases verified.
    pub accepted_cases_verified: usize,
    /// Total number of refusal cases verified across regressions, unaccepted descriptors, disallowed scopes, out-of-bounds plans, and malformed samples.
    pub refusal_cases_verified: usize,
    /// Complete set of verified [`IngestConsumerContractCheck`] obligations.
    pub verified_checks: BTreeSet<IngestConsumerContractCheck>,
}

/// Uniquely owned thread-safe error returned when [`super::run_ingest_consumer_contract`] detects a consumer-obligation violation (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub enum IngestConsumerContractError {
    /// Seed corpus omitted coverage for an `(operation_kind, scheme_policy)` pair required by `declaration`.
    EmptyCorpusCoverage {
        /// Omitted ingest operation kind.
        missing_operation: IngestOperationKind,
        /// Omitted admitted attestation scheme policy.
        missing_policy: IngestAttestationSchemePolicy,
    },
    /// Seed corpus view failed canonical product encoding via `try_new`.
    CorpusEncoding(IngestDeclarationError),
    /// Member port rejected a valid accepted-form or declared-bound case.
    AcceptedCaseRejected {
        /// Consumer contract check active when the accepted case failed.
        check: IngestConsumerContractCheck,
        /// Ingest operation kind active when the accepted case failed.
        operation_kind: IngestOperationKind,
        /// Underlying member [`IngestError`] preserved unchanged.
        error: Box<IngestError>,
    },
    /// Member port erroneously admitted an unaccepted closed form-descriptor variant.
    UnacceptedDescriptorAdmitted {
        /// Ingest operation kind under which the unaccepted descriptor was admitted.
        operation_kind: IngestOperationKind,
        /// Presented unaccepted input form descriptor.
        presented_form: IngestInputFormDescriptor,
    },
    /// Member port erroneously admitted a disallowed `SagaRun`, `SagaCompensation`, or `SagaFinalizer` execution scope.
    DisallowedScopeAdmitted {
        /// Disallowed [`IdempotencyScopeKind`] erroneously admitted by the member.
        scope_kind: IdempotencyScopeKind,
    },
    /// Member port erroneously admitted a descriptor parameter outside `declaration`'s declared bounds.
    OutOfBoundsPlanAdmitted {
        /// Ingest operation kind under which the out-of-bounds plan was admitted.
        operation_kind: IngestOperationKind,
    },
    /// Member port erroneously admitted a malformed canonical encoding wrapped under an accepted form descriptor.
    MalformedInputAdmitted {
        /// Consumer contract check active when the malformed input was admitted.
        check: IngestConsumerContractCheck,
        /// Ingest operation kind under which the malformed input was admitted.
        operation_kind: IngestOperationKind,
        /// Accepted input form descriptor wrapping the malformed canonical bytes.
        accepted_form: IngestInputFormDescriptor,
    },
    /// Member port rejected a malformed canonical encoding with a disposition other than [`IngestDisposition::ValueRefusal`].
    WrongMalformedDisposition {
        /// Consumer contract check active when the misclassified refusal occurred.
        check: IngestConsumerContractCheck,
        /// Ingest operation kind under which the misclassified refusal occurred.
        operation_kind: IngestOperationKind,
        /// Actual non-`ValueRefusal` [`IngestDisposition`] returned by the member.
        actual_disposition: IngestDisposition,
        /// Underlying member [`IngestError`] preserved unchanged.
        error: Box<IngestError>,
    },
}

/// Direct two-arm return alias for [`super::run_ingest_consumer_contract`].
pub type IngestConsumerContractReturn =
    Result<IngestConsumerContractSuccess, IngestConsumerContractError>;

/// Heap-allocated, lifetime-bound, `Send` boxed future returned by [`super::run_ingest_consumer_contract`].
pub type IngestConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IngestConsumerContractReturn> + Send + 'a>>;

/// Three-slot consumer-contract function-pointer type implemented by [`super::run_ingest_consumer_contract`].
pub type RunIngestConsumerContractFn = for<'a> fn(
    &'a IngestConsumerContractDeps,
    IngestConsumerContractParams,
    IngestConsumerContractPayload,
) -> IngestConsumerContractFuture<'a>;

pub(super) struct MissingCorpusCoverage {
    pub(super) missing_operation: IngestOperationKind,
    pub(super) missing_policy: IngestAttestationSchemePolicy,
}

pub(super) type CorpusCoverageCheckReturn = Result<(), MissingCorpusCoverage>;

pub(super) struct ContractPlanCase {
    pub(super) plan_params: IngestStagePlanParams,
    pub(super) execution_key: StageIdempotencyKey,
}

pub(super) type ContractPlanCasesReturn = Result<Vec<ContractPlanCase>, IngestDeclarationError>;

pub(super) enum CorpusSeedView<'a> {
    Tarball(&'a TarballFetchRequestView),
    Attestation(&'a AttestationVerificationQueryView),
    Escrow(&'a EscrowProvenanceInputView),
}

pub(super) struct EncodedCorpusSample<'a> {
    pub(super) input: IngestInput,
    pub(super) seed_view: CorpusSeedView<'a>,
}

pub(super) type EncodedCorpusSampleReturn<'a> =
    Result<EncodedCorpusSample<'a>, IngestDeclarationError>;
