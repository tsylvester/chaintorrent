//! `test-support` producer and consumer contract-runner types, closed section identifier, secret-free violation error, and future/return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::pin::Pin;

use crate::acceptance::ClaimStageCompositionRefusal;
use crate::declaration::{
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
};
use crate::error::{
    ClaimStageDisposition, ClaimStageFailedCapability, ClaimStageRefusalDetail,
    ClaimStageUnconsumedInputForm,
};

use super::interface::{ClaimStageCallParams, ClaimStageCallPayload};

/// Inclusive upper bound on cases in a single producer or consumer contract-runner section (`256_usize`).
pub const MAX_CONTRACT_CASES: usize = 256_usize;

/// Closed identifier naming each bounded section of the reusable `claim-stage-port` producer and consumer contract suites.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageContractSection {
    /// Producer contract-runner cases (`"producer"`, wire code `1_u8`).
    Producer,
    /// Accepted consumer contract-runner cases (`"accepted_consumer"`, wire code `2_u8`).
    AcceptedConsumer,
    /// Unaccepted form-descriptor and outside-bound refusal cases (`"form_and_bound_refusal"`, wire code `3_u8`).
    FormAndBoundRefusal,
    /// Malformed-value refusal cases under accepted form descriptors (`"malformed_value_refusal"`, wire code `4_u8`).
    MalformedValueRefusal,
}

/// Single move-only producer contract case executed through [`super::call_claim_stage`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct ClaimStageProducerContractCase {
    /// Secret-free diagnostic label identifying this producer contract case.
    pub label: String,
    /// Admitted call parameters for the case.
    pub call_params: ClaimStageCallParams,
    /// Move-only execution payload (`Fresh` or `ResumeByKey`).
    pub payload: ClaimStageCallPayload,
}

impl Debug for ClaimStageProducerContractCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStageProducerContractCase")
            .field("label", &self.label)
            .field("call_params", &self.call_params)
            .field(
                "execution_scope",
                &self.payload.idempotency_key().execution_scope_kind().name(),
            )
            .field("is_fresh", &self.payload.envelope().is_fresh())
            .field("payload_operation", &self.payload.operation())
            .field("payload_input_slot_forms", &self.payload.input_slot_forms())
            .finish()
    }
}

/// Bounded (`1..=MAX_CONTRACT_CASES`) move-only input parameters for [`super::run_claim_stage_producer_contract`].
pub struct ClaimStageProducerContractParams {
    /// Non-empty bounded producer contract cases executed in submission order.
    pub cases: Vec<ClaimStageProducerContractCase>,
}

impl Debug for ClaimStageProducerContractParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStageProducerContractParams")
            .field("case_count", &self.cases.len())
            .field("cases", &self.cases)
            .finish()
    }
}

/// Aggregated secret-free report returned by [`super::run_claim_stage_producer_contract`] when every case conforms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageProducerContractReport {
    /// Total executed producer contract cases.
    pub executed_case_count: usize,
    /// Count of `Fresh` cases emitting exact computed output forms.
    pub fresh_output_count: usize,
    /// Count of `ResumeByKey` cases emitting declared output forms.
    pub resume_output_count: usize,
    /// Count of `ResumeByKey` cases returning settled or in-flight refusals with `ClaimStageUnconsumedInputs::None`.
    pub resume_settled_or_in_flight_refusal_count: usize,
    /// Set of verified [`ClaimStageOperation`] values covered across the completed suite.
    pub verified_operations: BTreeSet<ClaimStageOperation>,
}

/// Single move-only accepted consumer contract case executed through [`super::call_claim_stage`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct ClaimStageConsumerAcceptedCase {
    /// Secret-free diagnostic label identifying this accepted consumer case.
    pub label: String,
    /// Admitted call parameters for the case.
    pub call_params: ClaimStageCallParams,
    /// Move-only execution payload expected to succeed with conforming output forms.
    pub payload: ClaimStageCallPayload,
}

impl Debug for ClaimStageConsumerAcceptedCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStageConsumerAcceptedCase")
            .field("label", &self.label)
            .field("call_params", &self.call_params)
            .field(
                "execution_scope",
                &self.payload.idempotency_key().execution_scope_kind().name(),
            )
            .field("is_fresh", &self.payload.envelope().is_fresh())
            .field("payload_operation", &self.payload.operation())
            .field("payload_input_slot_forms", &self.payload.input_slot_forms())
            .finish()
    }
}

/// Single move-only refusal consumer contract case executed through [`super::call_claim_stage`] proving `ValueRefusal` and intact by-move single-use recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct ClaimStageConsumerRefusalCase {
    /// Secret-free diagnostic label identifying this consumer refusal case.
    pub label: String,
    /// Call parameters for the refusal case.
    pub call_params: ClaimStageCallParams,
    /// Move-only execution payload whose single-use inputs must be recovered intact on refusal.
    pub payload: ClaimStageCallPayload,
    /// Optional exact family-level [`ClaimStageRefusalDetail`] asserted when present.
    pub expected_refusal_detail: Option<ClaimStageRefusalDetail>,
}

impl Debug for ClaimStageConsumerRefusalCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStageConsumerRefusalCase")
            .field("label", &self.label)
            .field("call_params", &self.call_params)
            .field(
                "execution_scope",
                &self.payload.idempotency_key().execution_scope_kind().name(),
            )
            .field("is_fresh", &self.payload.envelope().is_fresh())
            .field("payload_operation", &self.payload.operation())
            .field("payload_input_slot_forms", &self.payload.input_slot_forms())
            .field("expected_refusal_detail", &self.expected_refusal_detail)
            .finish()
    }
}

/// Bounded (`1..=MAX_CONTRACT_CASES` per section) move-only input parameters for [`super::run_claim_stage_consumer_contract`].
pub struct ClaimStageConsumerContractParams {
    /// Non-empty bounded accepted consumer cases expected to succeed with conforming output forms.
    pub accepted_cases: Vec<ClaimStageConsumerAcceptedCase>,
    /// Non-empty bounded unaccepted form-descriptor and outside-bound refusal cases expected to return `ValueRefusal`.
    pub unaccepted_form_and_bound_refusal_cases: Vec<ClaimStageConsumerRefusalCase>,
    /// Non-empty bounded malformed-value refusal cases expected to return `ValueRefusal`.
    pub malformed_value_refusal_cases: Vec<ClaimStageConsumerRefusalCase>,
}

impl Debug for ClaimStageConsumerContractParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStageConsumerContractParams")
            .field("accepted_case_count", &self.accepted_cases.len())
            .field("accepted_cases", &self.accepted_cases)
            .field(
                "unaccepted_form_and_bound_refusal_count",
                &self.unaccepted_form_and_bound_refusal_cases.len(),
            )
            .field(
                "unaccepted_form_and_bound_refusal_cases",
                &self.unaccepted_form_and_bound_refusal_cases,
            )
            .field(
                "malformed_value_refusal_count",
                &self.malformed_value_refusal_cases.len(),
            )
            .field(
                "malformed_value_refusal_cases",
                &self.malformed_value_refusal_cases,
            )
            .finish()
    }
}

/// Aggregated secret-free report returned by [`super::run_claim_stage_consumer_contract`] when every accepted and refusal case conforms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageConsumerContractReport {
    /// Count of conforming accepted consumer cases.
    pub accepted_case_count: usize,
    /// Count of conforming unaccepted form-descriptor and outside-bound refusal cases.
    pub unaccepted_form_and_bound_refusal_count: usize,
    /// Count of conforming malformed-value refusal cases.
    pub malformed_value_refusal_count: usize,
    /// Total count of recovered single-use wrappers verified across all refusal cases.
    pub recovered_single_use_wrapper_count: usize,
    /// Set of verified [`ClaimStageOperation`] values covered across the completed suite.
    pub verified_operations: BTreeSet<ClaimStageOperation>,
}

/// Secret-free, concrete-independent contract violation returned by [`super::run_claim_stage_producer_contract`] and [`super::run_claim_stage_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStageContractViolation {
    /// A contract-runner section contained zero cases.
    EmptyCaseList {
        /// Earliest empty contract section.
        section: ClaimStageContractSection,
    },
    /// A contract-runner section exceeded [`MAX_CONTRACT_CASES`].
    CaseCountExceedsBound {
        /// Earliest oversized contract section.
        section: ClaimStageContractSection,
        /// Observed case count exceeding `max_count`.
        actual_count: usize,
        /// Inclusive case-count cap (`MAX_CONTRACT_CASES`).
        max_count: usize,
    },
    /// A `Fresh` producer or accepted consumer case failed receipt acceptance precheck.
    FreshAcceptancePrecheckFailed {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Composition refusal returned by `deps.admit_composition`.
        refusal: ClaimStageCompositionRefusal,
    },
    /// A producer or accepted consumer case returned an unexpected [`crate::error::ClaimStageError`].
    UnexpectedError {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Observed error disposition.
        disposition: ClaimStageDisposition,
        /// Observed failed capability.
        failed_capability: ClaimStageFailedCapability,
        /// Optional observed family-level refusal detail (`None` for opaque member sources).
        refusal_detail: Option<ClaimStageRefusalDetail>,
    },
    /// Emitted [`crate::port::ClaimStageOutput`] targeted a different [`ClaimStageOperation`] than expected.
    OutputOperationMismatch {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Expected claim-stage operation.
        expected_operation: ClaimStageOperation,
        /// Actual emitted output operation.
        actual_operation: ClaimStageOperation,
    },
    /// Emitted `Fresh` [`crate::port::ClaimStageOutput`] slot forms disagreed with computed expected output forms.
    OutputSlotFormsMismatch {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Expected computed output slot forms.
        expected_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
        /// Actual emitted output slot forms.
        actual_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
    },
    /// Emitted `ResumeByKey` [`crate::port::ClaimStageOutput`] slot forms were not declared by `member_declaration.emitted_output_forms()`.
    UndeclaredResumeOutput {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Emitted claim-stage operation.
        operation: ClaimStageOperation,
        /// Actual emitted output slot forms containing an undeclared entry.
        actual_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
    },
    /// A `ResumeByKey` refusal returned non-empty unconsumed single-use inputs.
    ResumeReturnedUnconsumedInputs {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Observed refusal disposition.
        disposition: ClaimStageDisposition,
        /// Non-empty unconsumed single-use input form summary returned on resume.
        actual_form: ClaimStageUnconsumedInputForm,
    },
    /// A consumer refusal case unexpectedly succeeded with a [`crate::port::ClaimStageOutput`].
    UnexpectedSuccess {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Operation of the unexpected output.
        operation: ClaimStageOperation,
    },
    /// A consumer refusal case returned a disposition other than [`ClaimStageDisposition::ValueRefusal`].
    WrongRefusalDisposition {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Expected refusal disposition (`ValueRefusal`).
        expected_disposition: ClaimStageDisposition,
        /// Actual returned disposition.
        actual_disposition: ClaimStageDisposition,
    },
    /// A consumer refusal case disagreed with `expected_refusal_detail`.
    WrongRefusalDetail {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Expected family-level refusal detail.
        expected_detail: ClaimStageRefusalDetail,
        /// Actual returned family-level refusal detail (`None` for opaque member sources).
        actual_detail: Option<ClaimStageRefusalDetail>,
    },
    /// A consumer refusal case failed to return the exact expected single-use inputs intact.
    UnconsumedInputsMismatch {
        /// Diagnostic label of the failing case.
        case_label: String,
        /// Expected unconsumed single-use input form summary matching the submitted payload.
        expected_form: ClaimStageUnconsumedInputForm,
        /// Actual observed unconsumed single-use input form summary.
        actual_form: ClaimStageUnconsumedInputForm,
    },
}

/// Direct two-arm return alias for [`super::run_claim_stage_producer_contract`].
pub type ClaimStageProducerContractReturn =
    Result<ClaimStageProducerContractReport, ClaimStageContractViolation>;

/// Runtime-agnostic `Send` future returned by [`super::run_claim_stage_producer_contract`].
pub type ClaimStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimStageProducerContractReturn> + Send + 'a>>;

/// Direct two-arm return alias for [`super::run_claim_stage_consumer_contract`].
pub type ClaimStageConsumerContractReturn =
    Result<ClaimStageConsumerContractReport, ClaimStageContractViolation>;

/// Runtime-agnostic `Send` future returned by [`super::run_claim_stage_consumer_contract`].
pub type ClaimStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimStageConsumerContractReturn> + Send + 'a>>;
