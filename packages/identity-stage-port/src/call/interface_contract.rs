//! `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract runner types, sample-budget constants, closed check/defect enums, baselines, return/future/function-pointer aliases, and [`IdentityStageContractError`] for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::compatibility_suite::CompatibilityStatementProduct;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment,
};

use crate::acceptance::IdentityStageCompositionRefusal;
use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot, IdentityStageMemberDeclaration,
    IdentityStageOperationKind, IdentityStagePayload, IdentityStagePlanParameters,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageRefusalDetail, IdentityStageUnconsumedInputForm,
};

use super::interface::IdentityStageCallDeps;

/// Minimum seeded malformed-encoding sample budget per slot accepted by `run_identity_stage_consumer_contract`.
pub const MIN_CONTRACT_SAMPLES_PER_SLOT: u16 = 1;

/// Maximum seeded malformed-encoding sample budget per slot accepted by `run_identity_stage_consumer_contract`.
pub const MAX_CONTRACT_SAMPLES_PER_SLOT: u16 = 64;

/// Closed identifier naming each conformance check enforced across producer-contract and consumer-contract runners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageContractCheck {
    /// Every operation declared in `declaration.accepted_operations()` is covered by fresh cases (`"accepted_operation_coverage"`).
    AcceptedOperationCoverage,
    /// Producer fresh input forms and plan parameters pass `admit_identity_stage_composition` (`"producer_acceptance_admission"`).
    ProducerAcceptanceAdmission,
    /// Producer output matches the computed `IdentityStageOutputFormBundle` and operation invariants (`"producer_output_form_conformance"`).
    ProducerOutputFormConformance,
    /// Every emitted protocol product in producer output passes its owning `decode_receipt` check (`"producer_output_receipt_decoding"`).
    ProducerOutputReceiptDecoding,
    /// Producer output `Debug` rendering leaks zero raw secret input bytes (`"producer_secret_free_diagnostics"`).
    ProducerSecretFreeDiagnostics,
    /// Every accepted fresh and resume consumer case succeeds with valid receipt conformance (`"consumer_accepted_case_execution"`).
    ConsumerAcceptedCaseExecution,
    /// Every closed descriptor variant outside `declaration`'s accepted sets is refused (`"consumer_unaccepted_variant_refusal"`).
    ConsumerUnacceptedVariantRefusal,
    /// Acceptance and pre-dispatch call checks hold at declared bounds and refuse just outside them (`"consumer_declared_bound_enforcement"`).
    ConsumerDeclaredBoundEnforcement,
    /// Seeded malformed encodings under valid descriptors yield `ValueRefusal` with intact single-use move recovery and secret-free diagnostics (`"consumer_malformed_encoding_and_single_use_recovery"`).
    ConsumerMalformedEncodingAndSingleUseRecovery,
}

/// Closed identifier naming each concrete output conformance defect reported by producer and consumer contract runners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageConformanceDefect {
    /// Emitted output operation disagreed with the planned [`IdentityStageOperationKind`] (`"output_operation_mismatch"`).
    OutputOperationMismatch,
    /// Emitted [`crate::declaration::IdentityStageOutputFormBundle`] disagreed with the computed acceptance bundle (`"output_form_bundle_mismatch"`).
    OutputFormBundleMismatch,
    /// Emitted [`PrincipalId`] failed `PrincipalId::decode_receipt` (`"principal_receipt_decode_failed"`).
    PrincipalReceiptDecodeFailed,
    /// Emitted [`HandshakeKeyCommitment`] failed `HandshakeKeyCommitment::decode_receipt` (`"handshake_commitment_receipt_decode_failed"`).
    HandshakeCommitmentReceiptDecodeFailed,
    /// Emitted [`PqKeyCommitment`] failed `PqKeyCommitment::decode_receipt` (`"pq_key_commitment_receipt_decode_failed"`).
    PqKeyCommitmentReceiptDecodeFailed,
    /// Emitted [`DidDocumentAnchor`] failed `DidDocumentAnchor::decode_receipt` (`"did_anchor_receipt_decode_failed"`).
    DidAnchorReceiptDecodeFailed,
    /// Emitted [`EnvelopePublicKeyProduct`] failed `EnvelopePublicKeyProduct::decode_receipt` (`"envelope_public_key_receipt_decode_failed"`).
    EnvelopePublicKeyReceiptDecodeFailed,
    /// Emitted pairwise [`protocol_products::envelope_and_pop_forms::EnvelopeProduct`] failed `EnvelopeProduct::decode_receipt` (`"pairwise_sync_envelope_receipt_decode_failed"`).
    PairwiseSyncEnvelopeReceiptDecodeFailed,
    /// Emitted preserved authority binding (`ParameterSetDigest`, `CompatibilitySuiteId`, or `DeploymentId`) failed `decode_receipt` or mutated (`"preserved_authority_binding_receipt_decode_failed"`).
    PreservedAuthorityBindingReceiptDecodeFailed,
    /// Device mutation output violated role/permission parity or granted `ControlBranch` to `Reader` (`"device_mutation_invariant_mismatch"`).
    DeviceMutationInvariantMismatch,
    /// Custody upgrade or revoked-device purge output violated advancing-version or mandatory-target invariants (`"custody_upgrade_or_purge_invariant_mismatch"`).
    CustodyUpgradeOrPurgeInvariantMismatch,
    /// Diagnostic `Debug` rendering leaked raw bytes from a carried secret input (`"diagnostic_secret_leak"`).
    DiagnosticSecretLeak,
}

/// Shared collaborator handle passed to both producer-contract and consumer-contract runners.
#[derive(Clone, Copy)]
pub struct IdentityStageContractDeps<'a> {
    /// Wired family call collaborator map under test.
    pub call_deps: &'a IdentityStageCallDeps,
    /// Static member declaration whose accepted sets and finality rules govern the contract.
    pub declaration: &'a IdentityStageMemberDeclaration,
}

/// Move-only invocation case pairing validated stage plan parameters with a move-only [`IdentityStagePayload`].
pub struct IdentityStageContractCase {
    /// Validated stage plan parameters for this contract invocation.
    pub plan_params: IdentityStagePlanParameters,
    /// Move-only stage payload (`Fresh` or `ResumeByKey`) for this contract invocation.
    pub payload: IdentityStagePayload,
}

/// Parameters selecting the member under test for `run_identity_stage_producer_contract`.
///
/// # Examples
///
/// ```
/// // Covers: IW-01@v3, IW-03@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE
/// // Contract: run_identity_stage_producer_contract fails closed with EmptyFreshCases when fresh_cases is empty.
/// // Arrange: default declaration, empty IdentityStageCallDeps, IdentityStageContractDeps, and empty fresh_cases.
/// // Act: invoke run_identity_stage_producer_contract and poll the returned Send future to completion.
/// // Assert: returns Err(IdentityStageContractError::EmptyFreshCases).
/// use std::task::{Context, Poll, Waker};
/// use identity_stage_port::call::{
///     IdentityStageCallDepsOverrides, IdentityStageContractDepsOverrides,
///     IdentityStageContractError, IdentityStageProducerContractParamsOverrides,
///     IdentityStageProducerContractPayloadOverrides, build_identity_stage_call_deps,
///     build_identity_stage_contract_deps, build_identity_stage_producer_contract_params,
///     build_identity_stage_producer_contract_payload, run_identity_stage_producer_contract,
/// };
/// use identity_stage_port::declaration::{
///     IdentityStageMemberDeclarationConstructorParamsOverrides,
///     build_identity_stage_member_declaration,
/// };
///
/// // Arrange
/// let call_deps = build_identity_stage_call_deps(IdentityStageCallDepsOverrides::default());
/// let declaration = build_identity_stage_member_declaration(
///     IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
/// );
/// let deps = build_identity_stage_contract_deps(
///     &call_deps, &declaration, IdentityStageContractDepsOverrides::default(),
/// );
/// let params = build_identity_stage_producer_contract_params(
///     IdentityStageProducerContractParamsOverrides::default(),
/// );
/// let payload = build_identity_stage_producer_contract_payload(
///     IdentityStageProducerContractPayloadOverrides {
///         fresh_cases: Some(Vec::new()),
///         resume_cases: Some(Vec::new()),
///     },
/// );
///
/// // Act
/// let mut fut = run_identity_stage_producer_contract(&deps, params, payload);
/// let Poll::Ready(result) = fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
///     return Err("unexpected pending future".into());
/// };
///
/// // Assert
/// assert_eq!(result, Err(IdentityStageContractError::EmptyFreshCases));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageProducerContractParams {
    /// Closed [`IdentityStageIdentifier`] matching `deps.declaration.identifier()`.
    pub identifier: IdentityStageIdentifier,
}

/// Move-only case sets executed by `run_identity_stage_producer_contract`.
pub struct IdentityStageProducerContractPayload {
    /// Non-empty `Fresh` cases covering every operation in `deps.declaration.accepted_operations()`.
    pub fresh_cases: Vec<IdentityStageContractCase>,
    /// Key-only `ResumeByKey` cases verified alongside fresh execution.
    pub resume_cases: Vec<IdentityStageContractCase>,
}

/// Summary returned on success by `run_identity_stage_producer_contract`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityStageProducerContractSuccessReturn {
    /// Total count of verified fresh cases.
    pub fresh_cases_verified: usize,
    /// Total count of verified key-only resume cases.
    pub resume_cases_verified: usize,
    /// Deterministically ordered set of verified [`IdentityStageOperationKind`] values.
    pub verified_operations: BTreeSet<IdentityStageOperationKind>,
}

/// Direct two-arm return alias for `run_identity_stage_producer_contract`.
pub type IdentityStageProducerContractReturn =
    Result<IdentityStageProducerContractSuccessReturn, IdentityStageContractError>;

/// Heap-allocated `Send` future returned by `run_identity_stage_producer_contract`.
pub type IdentityStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IdentityStageProducerContractReturn> + Send + 'a>>;

/// Exact function-pointer signature alias for `run_identity_stage_producer_contract`.
pub type IdentityStageProducerContractFn = for<'a> fn(
    &'a IdentityStageContractDeps<'a>,
    IdentityStageProducerContractParams,
    IdentityStageProducerContractPayload,
) -> IdentityStageProducerContractFuture<'a>;

/// Cloneable non-single-use baseline template for `BindIdentity` malformed-encoding probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityStageBindBaseline {
    /// Accepted `BindIdentity` stage plan parameters.
    pub plan_params: IdentityStagePlanParameters,
    /// Narrowed execution-stage idempotency key for probe calls.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Accepted account [`PrincipalId`].
    pub principal: PrincipalId,
    /// Accepted [`HandshakeKeyCommitment`].
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Accepted [`PqKeyCommitment`].
    pub pq_key_commitment: PqKeyCommitment,
    /// Accepted [`DidDocumentAnchor`].
    pub did_document_anchor: DidDocumentAnchor,
}

/// Cloneable non-single-use baseline template for `RegisterEnvelopeKeys` malformed-encoding probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityStageRegisterEnvelopeBaseline {
    /// Accepted `RegisterEnvelopeKeys` stage plan parameters.
    pub plan_params: IdentityStagePlanParameters,
    /// Narrowed execution-stage idempotency key for probe calls.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Accepted account [`PrincipalId`].
    pub principal: PrincipalId,
    /// Accepted recipient [`EnvelopePublicKeyProduct`].
    pub envelope_public_key: EnvelopePublicKeyProduct,
    /// Accepted registration [`PopStatementProduct`].
    pub pop_statement: PopStatementProduct,
    /// Accepted [`CompatibilityStatementProduct`].
    pub compatibility_statement: CompatibilityStatementProduct,
}

/// Cloneable non-single-use baseline template for `CoordinateQ17gPairing` malformed-encoding probes with custom secret-free `Debug`.
#[derive(Clone)]
pub struct IdentityStagePairingBaseline {
    /// Accepted `CoordinateQ17gPairing` stage plan parameters.
    pub plan_params: IdentityStagePlanParameters,
    /// Narrowed execution-stage idempotency key for probe calls.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Accepted account [`PrincipalId`].
    pub principal: PrincipalId,
    /// Accepted pairwise [`EnvelopePublicKeyProduct`].
    pub pairwise_public_key: EnvelopePublicKeyProduct,
    /// Accepted pairwise [`PopStatementProduct`].
    pub pairwise_pop: PopStatementProduct,
    /// Accepted custody-protected recipient [`EnvelopeSecretKeyProduct`].
    pub recipient_envelope_secret: EnvelopeSecretKeyProduct,
}

/// Cloneable non-single-use baseline template for `RotateAuthority` malformed-encoding probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityStageRotateAuthorityBaseline {
    /// Accepted `RotateAuthority` stage plan parameters.
    pub plan_params: IdentityStagePlanParameters,
    /// Narrowed execution-stage idempotency key for probe calls.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Accepted current authority [`PrincipalId`].
    pub current_authority: PrincipalId,
    /// Accepted distinct successor authority [`PrincipalId`].
    pub successor_authority: PrincipalId,
    /// Accepted successor [`PqKeyCommitment`].
    pub successor_pq_key_commitment: PqKeyCommitment,
    /// Accepted preserved [`ParameterSetDigest`].
    pub preserved_parameter_set: ParameterSetDigest,
    /// Accepted preserved [`CompatibilitySuiteId`].
    pub preserved_suite: CompatibilitySuiteId,
    /// Accepted preserved [`DeploymentId`].
    pub preserved_deployment: DeploymentId,
}

/// Optional per-operation cloneable baselines supplied to `run_identity_stage_consumer_contract` for seeded malformed-encoding probes.
#[derive(Clone)]
pub struct IdentityStageConsumerBaselines {
    /// Baseline required whenever `BindIdentity` is in `declaration.accepted_operations()`.
    pub bind_identity: Option<IdentityStageBindBaseline>,
    /// Baseline required whenever `RegisterEnvelopeKeys` is in `declaration.accepted_operations()`.
    pub register_envelope_keys: Option<IdentityStageRegisterEnvelopeBaseline>,
    /// Baseline required whenever `CoordinateQ17gPairing` is in `declaration.accepted_operations()`.
    pub coordinate_q17g_pairing: Option<IdentityStagePairingBaseline>,
    /// Baseline required whenever `RotateAuthority` is in `declaration.accepted_operations()`.
    pub rotate_authority: Option<IdentityStageRotateAuthorityBaseline>,
}

/// Parameters configuring member selection, PRNG seed, and per-slot malformed sample budget for `run_identity_stage_consumer_contract`.
///
/// # Examples
///
/// ```
/// // Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-COVERAGE
/// // Contract: run_identity_stage_consumer_contract refuses malformed_samples_per_slot == 0 with InvalidSampleCount.
/// // Arrange: default declaration, empty IdentityStageCallDeps, and params with malformed_samples_per_slot = 0.
/// // Act: invoke run_identity_stage_consumer_contract and poll the returned Send future to completion.
/// // Assert: returns Err(InvalidSampleCount { actual_samples: 0, min_samples: 1, max_samples: 64 }).
/// use std::task::{Context, Poll, Waker};
/// use identity_stage_port::call::{
///     IdentityStageCallDepsOverrides, IdentityStageConsumerContractParamsOverrides,
///     IdentityStageConsumerContractPayloadOverrides, IdentityStageContractDepsOverrides,
///     IdentityStageContractError, MAX_CONTRACT_SAMPLES_PER_SLOT, MIN_CONTRACT_SAMPLES_PER_SLOT,
///     build_identity_stage_call_deps, build_identity_stage_consumer_contract_params,
///     build_identity_stage_consumer_contract_payload, build_identity_stage_contract_deps,
///     run_identity_stage_consumer_contract,
/// };
/// use identity_stage_port::declaration::{
///     IdentityStageMemberDeclarationConstructorParamsOverrides,
///     build_identity_stage_member_declaration,
/// };
///
/// // Arrange
/// let call_deps = build_identity_stage_call_deps(IdentityStageCallDepsOverrides::default());
/// let declaration = build_identity_stage_member_declaration(
///     IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
/// );
/// let deps = build_identity_stage_contract_deps(
///     &call_deps, &declaration, IdentityStageContractDepsOverrides::default(),
/// );
/// let params = build_identity_stage_consumer_contract_params(
///     IdentityStageConsumerContractParamsOverrides {
///         malformed_samples_per_slot: Some(0),
///         ..IdentityStageConsumerContractParamsOverrides::default()
///     },
/// );
/// let payload = build_identity_stage_consumer_contract_payload(
///     IdentityStageConsumerContractPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_identity_stage_consumer_contract(&deps, params, payload);
/// let Poll::Ready(result) = fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
///     return Err("unexpected pending future".into());
/// };
///
/// // Assert
/// assert_eq!(
///     result,
///     Err(IdentityStageContractError::InvalidSampleCount {
///         actual_samples: 0,
///         min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
///         max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageConsumerContractParams {
    /// Closed [`IdentityStageIdentifier`] matching `deps.declaration.identifier()`.
    pub identifier: IdentityStageIdentifier,
    /// Deterministic PRNG seed for `proptest` malformed-encoding sample generation.
    pub seed: u64,
    /// Seeded malformed-encoding sample count per slot (`MIN_CONTRACT_SAMPLES_PER_SLOT..=MAX_CONTRACT_SAMPLES_PER_SLOT`).
    pub malformed_samples_per_slot: u16,
}

/// Move-only accepted cases and cloneable baselines passed to `run_identity_stage_consumer_contract`.
pub struct IdentityStageConsumerContractPayload {
    /// Non-empty accepted `Fresh` cases covering every operation in `deps.declaration.accepted_operations()`.
    pub accepted_cases: Vec<IdentityStageContractCase>,
    /// Accepted key-only `ResumeByKey` cases executed alongside fresh cases.
    pub accepted_resume_cases: Vec<IdentityStageContractCase>,
    /// Cloneable non-single-use baselines for seeded malformed-encoding and single-use recovery probes.
    pub baselines: IdentityStageConsumerBaselines,
}

/// Summary returned on success by `run_identity_stage_consumer_contract`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityStageConsumerContractSuccessReturn {
    /// Total count of verified accepted fresh cases.
    pub accepted_cases_verified: usize,
    /// Total count of verified accepted key-only resume cases.
    pub resume_cases_verified: usize,
    /// Total count of unaccepted closed descriptor variants confirmed refused.
    pub unaccepted_variants_refused: usize,
    /// Total count of at-bound admittance and outside-bound refusal checks verified.
    pub bound_checks_verified: usize,
    /// Total count of seeded malformed-encoding samples confirmed refused with `ValueRefusal`.
    pub malformed_samples_refused: usize,
    /// Total count of single-use inputs verified intact by move under constant-time equality.
    pub single_use_recoveries_verified: usize,
}

/// Direct two-arm return alias for `run_identity_stage_consumer_contract`.
pub type IdentityStageConsumerContractReturn =
    Result<IdentityStageConsumerContractSuccessReturn, IdentityStageContractError>;

/// Heap-allocated `Send` future returned by `run_identity_stage_consumer_contract`.
pub type IdentityStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IdentityStageConsumerContractReturn> + Send + 'a>>;

/// Exact function-pointer signature alias for `run_identity_stage_consumer_contract`.
pub type IdentityStageConsumerContractFn = for<'a> fn(
    &'a IdentityStageContractDeps<'a>,
    IdentityStageConsumerContractParams,
    IdentityStageConsumerContractPayload,
) -> IdentityStageConsumerContractFuture<'a>;

/// Uniquely owned secret-free error returned by producer-contract and consumer-contract runners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStageContractError {
    /// Fresh-case list was empty, making the contract run vacuous.
    EmptyFreshCases,
    /// Case at `case_index` carried `ResumeByKey` in a fresh slot or `Fresh(_)` in a resume slot.
    UnexpectedEnvelopeKind {
        /// Zero-based index of the offending case.
        case_index: usize,
        /// `true` when `ResumeByKey` was expected; `false` when `Fresh(_)` was expected.
        expected_resume: bool,
    },
    /// Requested `malformed_samples_per_slot` lay outside `[MIN_CONTRACT_SAMPLES_PER_SLOT, MAX_CONTRACT_SAMPLES_PER_SLOT]`.
    InvalidSampleCount {
        /// Actual requested per-slot sample count.
        actual_samples: u16,
        /// Inclusive minimum permitted per-slot sample count.
        min_samples: u16,
        /// Inclusive maximum permitted per-slot sample count.
        max_samples: u16,
    },
    /// Lowest uncovered [`IdentityStageOperationKind`] from `declaration.accepted_operations()` was omitted by fresh cases.
    MissingAcceptedOperationCoverage {
        /// Earliest missing [`IdentityStageOperationKind`] in ascending `Ord` order.
        missing_operation: IdentityStageOperationKind,
    },
    /// Required cloneable baseline for an accepted operation was absent from `payload.baselines`.
    MissingConsumerBaseline {
        /// Accepted [`IdentityStageOperationKind`] missing its baseline template.
        operation: IdentityStageOperationKind,
    },
    /// Selected contract identifier disagreed with `declaration.identifier()` or was absent from `call_deps.members`.
    UnselectedContractIdentifier {
        /// Unselected or mismatched [`IdentityStageIdentifier`].
        identifier: IdentityStageIdentifier,
    },
    /// Producer fresh case failed `admit_identity_stage_composition` ahead of member invocation.
    ProducerInputRejectedByAcceptance {
        /// Zero-based index of the rejected fresh case.
        case_index: usize,
        /// Upstream [`IdentityStageCompositionRefusal`] surfaced intact as `Error::source`.
        refusal: IdentityStageCompositionRefusal,
    },
    /// Consumer baseline failed `admit_identity_stage_composition` ahead of probe execution.
    ConsumerBaselineRejectedByAcceptance {
        /// Operation whose baseline template was rejected.
        operation: IdentityStageOperationKind,
        /// Upstream [`IdentityStageCompositionRefusal`] surfaced intact as `Error::source`.
        refusal: IdentityStageCompositionRefusal,
    },
    /// Producer fresh case failed `call_identity_stage` without an output-mismatch source.
    ProducerCallFailed {
        /// Zero-based index of the failed fresh case.
        case_index: usize,
        /// Closed failure [`IdentityStageDisposition`].
        disposition: IdentityStageDisposition,
        /// Optional cloned secret-free [`IdentityStageRefusalDetail`].
        refusal_detail: Option<IdentityStageRefusalDetail>,
        /// Whether the failed `IdentityStageError` carried an opaque member source.
        has_member_source: bool,
    },
    /// Key-only `ResumeByKey` case failed `call_identity_stage` without an output-mismatch source.
    ResumeCallFailed {
        /// Zero-based index of the failed resume case.
        case_index: usize,
        /// Closed failure [`IdentityStageDisposition`].
        disposition: IdentityStageDisposition,
        /// Optional cloned secret-free [`IdentityStageRefusalDetail`].
        refusal_detail: Option<IdentityStageRefusalDetail>,
        /// Whether the failed `IdentityStageError` carried an opaque member source.
        has_member_source: bool,
    },
    /// Emitted output failed form-bundle conformance, product receipt decoding, operation invariants, or secret-free diagnostic inspection.
    OutputConformanceViolation {
        /// Zero-based index of the violating case.
        case_index: usize,
        /// Closed [`IdentityStageContractCheck`] that failed.
        check: IdentityStageContractCheck,
        /// Closed [`IdentityStageConformanceDefect`] classifying the violation.
        defect: IdentityStageConformanceDefect,
    },
    /// Consumer accepted fresh case failed `call_identity_stage` without an output-mismatch source.
    ConsumerAcceptedCaseFailed {
        /// Zero-based index of the failed accepted fresh case.
        case_index: usize,
        /// Closed failure [`IdentityStageDisposition`].
        disposition: IdentityStageDisposition,
        /// Optional cloned secret-free [`IdentityStageRefusalDetail`].
        refusal_detail: Option<IdentityStageRefusalDetail>,
        /// Whether the failed `IdentityStageError` carried an opaque member source.
        has_member_source: bool,
    },
    /// Unaccepted closed descriptor variant was admitted by `admit_identity_stage_composition`.
    UnacceptedVariantAdmitted {
        /// Closed [`IdentityStageContractCheck`] (`ConsumerUnacceptedVariantRefusal`).
        check: IdentityStageContractCheck,
        /// Offending [`IdentityStageInputSlot`].
        slot: IdentityStageInputSlot,
    },
    /// Valid at-bound input was erroneously refused at a declared boundary.
    DeclaredBoundAdmittanceViolation {
        /// Closed [`IdentityStageContractCheck`] (`ConsumerDeclaredBoundEnforcement`).
        check: IdentityStageContractCheck,
        /// Offending [`IdentityStageInputSlot`].
        slot: IdentityStageInputSlot,
    },
    /// Out-of-bound input one step outside a declared boundary was erroneously admitted.
    DeclaredBoundRefusalViolation {
        /// Closed [`IdentityStageContractCheck`] (`ConsumerDeclaredBoundEnforcement`).
        check: IdentityStageContractCheck,
        /// Offending [`IdentityStageInputSlot`].
        slot: IdentityStageInputSlot,
    },
    /// Seeded malformed-encoding sample under a valid descriptor succeeded instead of failing with `ValueRefusal`.
    MalformedEncodingAccepted {
        /// Offending [`IdentityStageInputSlot`].
        slot: IdentityStageInputSlot,
        /// Zero-based sample index within `0..malformed_samples_per_slot`.
        sample_index: u16,
    },
    /// Seeded malformed-encoding sample returned a failure disposition other than `ValueRefusal`.
    MalformedEncodingWrongDisposition {
        /// Offending [`IdentityStageInputSlot`].
        slot: IdentityStageInputSlot,
        /// Zero-based sample index within `0..malformed_samples_per_slot`.
        sample_index: u16,
        /// Actual non-`ValueRefusal` [`IdentityStageDisposition`] observed.
        actual_disposition: IdentityStageDisposition,
    },
    /// Pre-effect `ValueRefusal` dropped, altered, or misclassified carried single-use inputs on move recovery.
    SingleUseMoveRecoveryViolation {
        /// Offending [`IdentityStageInputSlot`].
        slot: IdentityStageInputSlot,
        /// Expected [`IdentityStageUnconsumedInputForm`].
        expected_form: IdentityStageUnconsumedInputForm,
        /// Actual [`IdentityStageUnconsumedInputForm`] observed (or matching form when constant-time byte equality failed).
        actual_form: IdentityStageUnconsumedInputForm,
    },
    /// Mismatched `(plan_params.operation_kind(), fresh.operation_kind())` probe was not refused with `ValueRefusal`.
    OperationMismatchAccepted {
        /// Planned [`IdentityStageOperationKind`] whose mismatch was not refused.
        expected_operation: IdentityStageOperationKind,
    },
    /// Diagnostic `Debug` or `Display` output during consumer-contract probes leaked raw secret or single-use bytes.
    DiagnosticSecretLeakDetected {
        /// Closed [`IdentityStageContractCheck`] (`ConsumerMalformedEncodingAndSingleUseRecovery`).
        check: IdentityStageContractCheck,
    },
}
