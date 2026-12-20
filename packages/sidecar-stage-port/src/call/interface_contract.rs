//! `test-support` closed contract-check and refusal-category identifiers, relational call-case and regression records, reusable producer/consumer contract runner types, and `proptest` strategy aliases for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use proptest::prelude::BoxedStrategy;

use crate::acceptance::SidecarStageCompositionRefusal;
use crate::declaration::{
    SidecarStageIdentifier, SidecarStageMemberDeclaration, SidecarStageOperationKind,
    SidecarStageOutputForm, SidecarValidationPhase,
};
use crate::error::{
    PreEffectSidecarRefusalDetail, SidecarStageDisposition, SidecarStageError,
    SidecarUnconsumedItemDescriptor,
};

use super::interface::{SidecarStageCallDeps, SidecarStageCallParams, SidecarStageCallPayload};

/// Closed producer contract check identifier (`1_u8..=6_u8`, reserving `0_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarProducerContractCheck {
    /// Registered member declaration lookup and identifier alignment (`"registered_declaration_valid"`, `1_u8`).
    RegisteredDeclarationValid,
    /// `WrapPieceGroupKey` emitted wrapped-key and sidecar-entry receipt decode (`"wrap_output_receipt_decode"`, `2_u8`).
    WrapOutputReceiptDecode,
    /// `UnwrapPieceGroupKey` emitted piece-group-key receipt decode (`"unwrap_output_key_receipt"`, `3_u8`).
    UnwrapOutputKeyReceipt,
    /// `BuildHeaderSidecar` emitted bundle, `sidecar_root`, `sidecar_outboard`, and optional `Keyed` entry decode (`"build_bundle_and_outboard"`, `4_u8`).
    BuildBundleAndOutboard,
    /// `ValidateManifestAndSidecar` emitted gate receipt decode and complete 4-phase confirmation (`"validate_gate_and_phases"`, `5_u8`).
    ValidateGateAndPhases,
    /// `SecretCustodyClass::MemoryOnly` persistence refusal and secret-free diagnostic formatting (`"emitted_secret_custody"`, `6_u8`).
    EmittedSecretCustody,
}

/// Closed consumer refusal category identifier (`1_u8..=7_u8`, reserving `0_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarConsumerRefusalCategory {
    /// Unaccepted closed form descriptor or slot-form mismatch (`"unaccepted_form_descriptor"`, `1_u8`).
    UnacceptedFormDescriptor,
    /// Input just outside a declared bound (`"boundary_just_outside"`, `2_u8`).
    BoundaryJustOutside,
    /// Pre-decapsulation Phase 1 hash-card or `IC-09` release-set refusal (`"pre_decapsulation_hash_card_or_release"`, `3_u8`).
    PreDecapsulationHashCardOrRelease,
    /// Pre-decapsulation Phase 2 geometry or counter-bound refusal (`"pre_decapsulation_geometry_or_counter_bounds"`, `4_u8`).
    PreDecapsulationGeometryOrCounterBounds,
    /// Pre-decapsulation Phase 3 live parameter-set, `sidecar_root`, or locator refusal (`"pre_decapsulation_live_set_or_sidecar_root"`, `5_u8`).
    PreDecapsulationLiveSetOrSidecarRoot,
    /// Pre-decapsulation Phase 4 entry or capsule well-formedness refusal (`"pre_decapsulation_entry_or_capsule"`, `6_u8`).
    PreDecapsulationEntryOrCapsule,
    /// Malformed canonical product encoding refusal (`"malformed_canonical_encoding"`, `7_u8`).
    MalformedCanonicalEncoding,
}

/// Closed consumer contract check identifier (`1_u8..=7_u8`, reserving `0_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarConsumerContractCheck {
    /// Accepted form combinations succeed (`"accepted_forms_succeed"`, `1_u8`).
    AcceptedFormsSucceed,
    /// Unaccepted closed form descriptors are refused with `ValueRefusal` (`"unaccepted_descriptor_refused"`, `2_u8`).
    UnacceptedDescriptorRefused,
    /// Exact declared bounds are admitted (`"exact_declared_bounds_admitted"`, `3_u8`).
    ExactDeclaredBoundsAdmitted,
    /// Inputs just outside declared bounds are rejected with `ValueRefusal` (`"outside_declared_bounds_rejected"`, `4_u8`).
    OutsideDeclaredBoundsRejected,
    /// Strict four-phase pre-decapsulation fail-closed order (`"pre_decapsulation_phase_order"`, `5_u8`).
    PreDecapsulationPhaseOrder,
    /// Malformed canonical encodings fail with `ValueRefusal` (`"malformed_encoding_value_refusal"`, `6_u8`).
    MalformedEncodingValueRefusal,
    /// Unconsumed move-only single-use wrappers are recovered in caller slot-submission order (`"pre_effect_single_use_recovery"`, `7_u8`).
    PreEffectSingleUseRecovery,
}

/// Move-only relational valid call case pairing [`SidecarStageCallParams`], [`SidecarStageCallPayload`], and expected [`SidecarStageOutputForm`].
pub struct SidecarStageCallCase {
    /// Dispatch parameters targeting a member and operation.
    pub params: SidecarStageCallParams,
    /// Move-only call payload aligned to `params`.
    pub payload: SidecarStageCallPayload,
    /// Expected [`SidecarStageOutputForm`] computed from `params` and input slot forms.
    pub expected_output_form: SidecarStageOutputForm,
}

/// Move-only relational negative call case asserting `ValueRefusal`, optional [`SidecarValidationPhase`], and ordered unconsumed single-use recovery.
pub struct SidecarNegativeCallCase {
    /// Closed consumer refusal category under test.
    pub category: SidecarConsumerRefusalCategory,
    /// Expected pre-decapsulation [`SidecarValidationPhase`] for phase-scoped refusals, or `None`.
    pub expected_phase: Option<SidecarValidationPhase>,
    /// Dispatch parameters targeting a member and operation.
    pub params: SidecarStageCallParams,
    /// Move-only negative call payload expected to be refused with `ValueRefusal`.
    pub payload: SidecarStageCallPayload,
    /// Expected unconsumed single-use descriptors in deterministic caller slot-submission order.
    pub expected_unconsumed_descriptors: Vec<SidecarUnconsumedItemDescriptor>,
}

/// Secret-free persisted regression record carrying zero raw secret bytes and zero stored error strings or codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarContractRegressionRecord {
    /// Target `sidecar-stage-port` member identifier.
    pub target_member: SidecarStageIdentifier,
    /// Operation kind executed when the regression was captured.
    pub operation_kind: SidecarStageOperationKind,
    /// Deterministic `32`-byte seed used to materialize or replay the case.
    pub case_seed: [u8; 32],
    /// Zero-based index of the failing explicit or seeded case.
    pub case_index: u32,
    /// Optional closed consumer refusal category for negative cases.
    pub refusal_category: Option<SidecarConsumerRefusalCategory>,
    /// Optional pre-decapsulation validation phase for phase-scoped negative cases.
    pub validation_phase: Option<SidecarValidationPhase>,
}

/// Borrowed parameter record for [`super::arb_malformed_or_refused_sidecar_call_case_for_category`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MalformedSidecarCallCaseStrategyParams<'a> {
    /// Borrowed member declaration governing accepted forms and bounds.
    pub declaration: &'a SidecarStageMemberDeclaration,
    /// Target closed consumer refusal category to synthesize.
    pub category: SidecarConsumerRefusalCategory,
}

/// Collaborator slot for [`super::run_sidecar_stage_producer_contract`].
#[derive(Clone, Debug)]
pub struct SidecarStageProducerContractDeps {
    /// Registered `sidecar-stage-port` family call collaborators.
    pub call_deps: SidecarStageCallDeps,
}

/// Parameter slot for [`super::run_sidecar_stage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageProducerContractParams {
    /// Target registered member identifier under producer contract verification.
    pub target_member: SidecarStageIdentifier,
    /// Non-zero count of seeded cases executed per accepted operation kind.
    pub cases_per_operation: u32,
    /// Deterministic `32`-byte RNG seed for reproducible case generation and shrinking.
    pub deterministic_seed: [u8; 32],
}

/// Move-only payload slot for [`super::run_sidecar_stage_producer_contract`].
pub struct SidecarStageProducerContractPayload {
    /// Caller-supplied and persisted regression cases replayed in sequence ahead of seeded generation.
    pub explicit_cases: Vec<SidecarStageCallCase>,
}

/// Summary report returned on success by [`super::run_sidecar_stage_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageProducerContractReport {
    /// Target member verified by the producer contract runner.
    pub target_member: SidecarStageIdentifier,
    /// Ordered set of verified [`SidecarStageOperationKind`] operations.
    pub verified_operations: BTreeSet<SidecarStageOperationKind>,
    /// Total count of explicit and generated cases executed (checked `u32`).
    pub executed_case_count: u32,
}

/// Move-only thread-safe secret-free failure returned by [`super::run_sidecar_stage_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum SidecarStageProducerContractError {
    /// Target member was absent from `call_deps.members` or had a mismatched declaration identifier.
    TargetMemberNotRegistered {
        /// Requested target member identifier.
        target_member: SidecarStageIdentifier,
    },
    /// `params.cases_per_operation` was zero.
    ZeroCasesPerOperation,
    /// Checked `u32` case-count accumulation overflowed.
    CaseCountOverflow,
    /// Synchronous `proptest` case materialization failed for an accepted operation kind.
    CaseGenerationFailed {
        /// Producer check active when generation failed.
        check: SidecarProducerContractCheck,
        /// Operation kind whose case generation failed.
        operation_kind: SidecarStageOperationKind,
    },
    /// `accept_sidecar_stage_forms` rejected an explicit or generated case against the member declaration.
    AcceptanceRejectedGeneratedCase {
        /// Producer check active when acceptance rejected the case.
        check: SidecarProducerContractCheck,
        /// Intact composition refusal from `accept_sidecar_stage_forms`.
        refusal: SidecarStageCompositionRefusal,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// `call_sidecar_stage` returned `Err(SidecarStageError)` on a valid producer case.
    CallFailed {
        /// Producer check active when the call failed.
        check: SidecarProducerContractCheck,
        /// Intact `SidecarStageError` surfaced by `call_sidecar_stage`.
        error: Box<SidecarStageError>,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// Emitted [`SidecarStageOutputForm`] disagreed with `expected_output_form`.
    EmittedFormMismatch {
        /// Producer check active when the mismatch was detected.
        check: SidecarProducerContractCheck,
        /// Expected output form descriptor.
        expected_form: SidecarStageOutputForm,
        /// Actual output form descriptor emitted by the member.
        actual_form: SidecarStageOutputForm,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// An owning product receipt decoder rejected an emitted output product.
    OutputReceiptDecodeFailed {
        /// Producer check active when receipt decoding failed.
        check: SidecarProducerContractCheck,
        /// Intact pre-effect refusal detail carrying the owning product's error.
        detail: Box<PreEffectSidecarRefusalDetail>,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// Emitted product violated `SecretCustodyClass::MemoryOnly` persistence refusal, secret-free diagnostics, or 4-phase gate completion.
    CustodyOrDiagnosticViolation {
        /// Producer check active when the violation was detected.
        check: SidecarProducerContractCheck,
        /// Operation kind emitting the non-conforming product.
        operation_kind: SidecarStageOperationKind,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
}

/// Direct two-arm return alias for [`super::run_sidecar_stage_producer_contract`].
pub type SidecarStageProducerContractReturn =
    Result<SidecarStageProducerContractReport, SidecarStageProducerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_sidecar_stage_producer_contract`].
pub type SidecarStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SidecarStageProducerContractReturn> + Send + 'a>>;

/// Named function-pointer alias matching [`super::run_sidecar_stage_producer_contract`] and `mock_run_sidecar_stage_producer_contract`.
pub type RunSidecarStageProducerContractFn = for<'a> fn(
    &'a SidecarStageProducerContractDeps,
    SidecarStageProducerContractParams,
    SidecarStageProducerContractPayload,
) -> SidecarStageProducerContractFuture<'a>;

/// Collaborator slot for [`super::run_sidecar_stage_consumer_contract`].
#[derive(Clone, Debug)]
pub struct SidecarStageConsumerContractDeps {
    /// Registered `sidecar-stage-port` family call collaborators.
    pub call_deps: SidecarStageCallDeps,
}

/// Parameter slot for [`super::run_sidecar_stage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageConsumerContractParams {
    /// Target registered member identifier under consumer contract verification.
    pub target_member: SidecarStageIdentifier,
    /// Non-zero count of seeded cases executed per refusal category.
    pub cases_per_category: u32,
    /// Deterministic `32`-byte RNG seed for reproducible case generation and shrinking.
    pub deterministic_seed: [u8; 32],
}

/// Move-only payload slot for [`super::run_sidecar_stage_consumer_contract`].
pub struct SidecarStageConsumerContractPayload {
    /// Explicit accepted and boundary valid cases replayed ahead of generated valid/boundary cases.
    pub explicit_valid_cases: Vec<SidecarStageCallCase>,
    /// Explicit negative cases replayed ahead of persisted regressions and seeded category cases.
    pub explicit_negative_cases: Vec<SidecarNegativeCallCase>,
}

/// Summary report returned on success by [`super::run_sidecar_stage_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageConsumerContractReport {
    /// Target member verified by the consumer contract runner.
    pub target_member: SidecarStageIdentifier,
    /// Ordered set of verified [`SidecarConsumerContractCheck`] invariants.
    pub verified_checks: BTreeSet<SidecarConsumerContractCheck>,
    /// Ordered set of verified [`SidecarConsumerRefusalCategory`] categories.
    pub verified_categories: BTreeSet<SidecarConsumerRefusalCategory>,
    /// Total count of valid, boundary, regression, and negative cases executed (checked `u32`).
    pub executed_case_count: u32,
}

/// Move-only thread-safe secret-free failure returned by [`super::run_sidecar_stage_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum SidecarStageConsumerContractError {
    /// Target member was absent from `call_deps.members` or had a mismatched declaration identifier.
    TargetMemberNotRegistered {
        /// Requested target member identifier.
        target_member: SidecarStageIdentifier,
    },
    /// `params.cases_per_category` was zero.
    ZeroCasesPerCategory,
    /// Checked `u32` case-count accumulation overflowed.
    CaseCountOverflow,
    /// Synchronous `proptest` case materialization failed for a valid or negative check.
    CaseGenerationFailed {
        /// Consumer check active when generation failed.
        check: SidecarConsumerContractCheck,
        /// Optional negative refusal category whose generation failed.
        category: Option<SidecarConsumerRefusalCategory>,
    },
    /// An accepted or exact-declared-bound valid case was refused by `call_sidecar_stage`.
    AcceptedOrBoundaryCaseRefused {
        /// Consumer check active when the valid case failed.
        check: SidecarConsumerContractCheck,
        /// Intact `SidecarStageError` surfaced by `call_sidecar_stage`.
        error: Box<SidecarStageError>,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// A negative case unexpectedly succeeded instead of failing closed with `ValueRefusal`.
    NegativeCaseSucceeded {
        /// Consumer check active when the negative case succeeded.
        check: SidecarConsumerContractCheck,
        /// Refusal category that unexpectedly succeeded.
        category: SidecarConsumerRefusalCategory,
        /// Output form emitted by the unexpected success.
        emitted_form: SidecarStageOutputForm,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// A negative case failed with a [`SidecarStageDisposition`] other than `ValueRefusal`.
    UnexpectedFailureDisposition {
        /// Consumer check active when the wrong disposition was observed.
        check: SidecarConsumerContractCheck,
        /// Refusal category under test.
        category: SidecarConsumerRefusalCategory,
        /// Actual failure disposition returned by the member.
        actual_disposition: SidecarStageDisposition,
        /// Intact `SidecarStageError` carrying the unexpected disposition.
        error: Box<SidecarStageError>,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// A phase-scoped pre-decapsulation refusal reported a [`SidecarValidationPhase`] other than `expected_phase`.
    ValidationPhaseOrderMismatch {
        /// Consumer check active when the phase mismatch occurred.
        check: SidecarConsumerContractCheck,
        /// Expected pre-decapsulation validation phase.
        expected_phase: SidecarValidationPhase,
        /// Actual validation phase projected from `error.validation_phase()`.
        actual_phase: Option<SidecarValidationPhase>,
        /// Intact `SidecarStageError` reporting the wrong phase.
        error: Box<SidecarStageError>,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
    /// Unconsumed single-use descriptors or recovered keys disagreed with `expected_unconsumed_descriptors`.
    SingleUseRecoveryMismatch {
        /// Consumer check active when recovery verification failed.
        check: SidecarConsumerContractCheck,
        /// Expected unconsumed single-use item descriptors in caller slot-submission order.
        expected_descriptors: Vec<SidecarUnconsumedItemDescriptor>,
        /// Actual unconsumed single-use item descriptors observed on the error.
        actual_descriptors: Vec<SidecarUnconsumedItemDescriptor>,
        /// Secret-free regression record identifying the failing case.
        regression: Box<SidecarContractRegressionRecord>,
    },
}

/// Direct two-arm return alias for [`super::run_sidecar_stage_consumer_contract`].
pub type SidecarStageConsumerContractReturn =
    Result<SidecarStageConsumerContractReport, SidecarStageConsumerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_sidecar_stage_consumer_contract`].
pub type SidecarStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SidecarStageConsumerContractReturn> + Send + 'a>>;

/// Named function-pointer alias matching [`super::run_sidecar_stage_consumer_contract`] and `mock_run_sidecar_stage_consumer_contract`.
pub type RunSidecarStageConsumerContractFn = for<'a> fn(
    &'a SidecarStageConsumerContractDeps,
    SidecarStageConsumerContractParams,
    SidecarStageConsumerContractPayload,
) -> SidecarStageConsumerContractFuture<'a>;

/// Named `proptest` strategy alias emitting [`SidecarStageCallParams`].
pub type SidecarStageCallParamsStrategy = BoxedStrategy<SidecarStageCallParams>;

/// Named `proptest` strategy alias emitting valid relational [`SidecarStageCallCase`] tuples.
pub type SidecarStageCallCaseStrategy = BoxedStrategy<SidecarStageCallCase>;

/// Named `proptest` strategy alias emitting negative [`SidecarNegativeCallCase`] tuples.
pub type SidecarNegativeCallCaseStrategy = BoxedStrategy<SidecarNegativeCallCase>;
