//! Reusable `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract runner types, closed section identifier, and secret-free contract error surfaces for [`super`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use crate::acceptance::PublishStageCompositionRefusal;
use crate::declaration::{
    PublishStageIdentifier, PublishStageInputForms, PublishStageOperationKind,
    PublishStageOutputForms, PublishStageOutputSlotRole, PublishStagePlanParams,
};
use crate::error::{
    PublishStageDisposition, PublishStageRefusalDetail, PublishStageSingleUseInput,
    PublishStageSingleUseInputForm,
};
use crate::port::PublishStagePayload;

use super::interface::{CallPublishStageFn, PublishStageCallDeps};

/// Direct two-arm return type for [`super::run_publish_stage_producer_contract`].
pub type PublishStageProducerContractReturn =
    Result<PublishStageProducerContractSuccessReturn, PublishStageProducerContractErrorReturn>;

/// Heap-allocated `Send` future returned by [`super::run_publish_stage_producer_contract`].
pub type PublishStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PublishStageProducerContractReturn> + Send + 'a>>;

/// Function pointer type matching [`super::run_publish_stage_producer_contract`].
pub type RunPublishStageProducerContractFn = for<'a> fn(
    &'a PublishStageProducerContractDeps<'a>,
    PublishStageProducerContractParams,
    PublishStageProducerContractPayload,
) -> PublishStageProducerContractFuture<'a>;

/// Collaborator bundle for [`super::run_publish_stage_producer_contract`] (zero `Clone`/`Copy`/`Default`, metadata-only `Debug`).
pub struct PublishStageProducerContractDeps<'a> {
    /// Borrowed family call dependencies holding the member binding under test.
    pub call_deps: &'a PublishStageCallDeps,
    /// Family call entrypoint invoked for each producer-contract case.
    pub call_publish_stage: CallPublishStageFn,
}

impl fmt::Debug for PublishStageProducerContractDeps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageProducerContractDeps")
            .field("call_deps", self.call_deps)
            .field("call_publish_stage", &"<CallPublishStageFn>")
            .finish()
    }
}

/// Fixed parameters selecting the target member under test for [`super::run_publish_stage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishStageProducerContractParams {
    /// Target [`PublishStageIdentifier`] binding under producer-contract verification.
    pub identifier: PublishStageIdentifier,
}

/// Single move-only accepted producer-contract case pairing plan parameters, declared input forms, and execution payload (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`).
pub struct PublishStageProducerContractCase {
    /// Fold-admitted stage plan parameters for this case.
    pub plan_params: PublishStagePlanParams,
    /// Declared input-slot form descriptors for this case.
    pub input_forms: PublishStageInputForms,
    /// Move-only stage execution payload for this case.
    pub payload: PublishStagePayload,
}

impl fmt::Debug for PublishStageProducerContractCase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageProducerContractCase")
            .field("plan_params", &self.plan_params)
            .field("input_forms", &self.input_forms)
            .field("payload_operation", &self.payload.operation())
            .field(
                "unconsumed_single_use_forms",
                &self.payload.unconsumed_single_use_input_forms(),
            )
            .finish()
    }
}

/// Move-only non-empty ordered case sequence for [`super::run_publish_stage_producer_contract`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`).
pub struct PublishStageProducerContractPayload {
    /// Non-empty ordered producer-contract cases covering accepted input forms and combinations.
    pub cases: Vec<PublishStageProducerContractCase>,
}

impl fmt::Debug for PublishStageProducerContractPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageProducerContractPayload")
            .field("cases", &self.cases)
            .finish()
    }
}

/// Verification summary emitted by [`super::run_publish_stage_producer_contract`] when every case passes acceptance, invocation, operation alignment, and product receipt decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishStageProducerContractSuccessReturn {
    /// Total number of producer-contract cases verified.
    pub verified_case_count: usize,
    /// Computed and receipt-verified [`PublishStageOutputForms`] ordered 1-to-1 with `payload.cases`.
    pub verified_output_forms: Vec<PublishStageOutputForms>,
}

/// Secret-free failure report emitted by [`super::run_publish_stage_producer_contract`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageProducerContractErrorReturn {
    /// Caller supplied an empty `cases` list.
    EmptyCaseList,
    /// Target `identifier` is not registered in `deps.call_deps.members`.
    MemberNotRegistered {
        /// Missing member identifier.
        identifier: PublishStageIdentifier,
    },
    /// Supplied case at `case_index` failed pre-run composition acceptance against the member declaration.
    CaseAdmissionRefused {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Upstream [`PublishStageCompositionRefusal`] exposed via [`std::error::Error::source`].
        refusal: PublishStageCompositionRefusal,
    },
    /// Accepted case at `case_index` returned a runtime [`crate::error::PublishStageError`].
    InvocationFailed {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Operation kind reported on the error.
        operation: PublishStageOperationKind,
        /// Concrete-independent failure disposition.
        disposition: PublishStageDisposition,
        /// Secret-free refusal detail when refusal-backed, or `None` when member-source-backed.
        refusal_detail: Option<PublishStageRefusalDetail>,
        /// Whether the error carried an opaque member source.
        has_member_source: bool,
    },
    /// Member output at `case_index` carried a different [`PublishStageOperationKind`] than `case.plan_params.operation()`.
    OutputOperationMismatch {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Planned operation kind.
        expected_operation: PublishStageOperationKind,
        /// Actual emitted operation kind.
        actual_operation: PublishStageOperationKind,
    },
    /// Emitted product or settlement envelope at `case_index` failed its owning receipt-decoder or version check.
    OutputReceiptConformanceFailed {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Output slot role whose receipt conformance check failed.
        slot: PublishStageOutputSlotRole,
        /// Secret-free diagnostic description of the receipt conformance failure.
        detail: String,
    },
}

/// Direct two-arm return type for [`super::run_publish_stage_consumer_contract`].
pub type PublishStageConsumerContractReturn =
    Result<PublishStageConsumerContractSuccessReturn, PublishStageConsumerContractErrorReturn>;

/// Heap-allocated `Send` future returned by [`super::run_publish_stage_consumer_contract`].
pub type PublishStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PublishStageConsumerContractReturn> + Send + 'a>>;

/// Function pointer type matching [`super::run_publish_stage_consumer_contract`].
pub type RunPublishStageConsumerContractFn = for<'a> fn(
    &'a PublishStageConsumerContractDeps<'a>,
    PublishStageConsumerContractParams,
    PublishStageConsumerContractPayload,
) -> PublishStageConsumerContractFuture<'a>;

/// Closed section identifier classifying the five mandatory consumer-contract obligation suites.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageConsumerContractCaseKind {
    /// Accepted closed form combinations (`"accepted_form"`).
    AcceptedForm,
    /// Unaccepted closed descriptor combinations expected to fail with `ValueRefusal` (`"unaccepted_form"`).
    UnacceptedForm,
    /// Accepted inputs positioned at declared bounds (`"at_declared_bound"`).
    AtDeclaredBound,
    /// Outside-bound parameters expected to fail with `ValueRefusal` (`"outside_declared_bound"`).
    OutsideDeclaredBound,
    /// Malformed encodings under accepted descriptors expected to fail with `ValueRefusal` (`"malformed_encoding"`).
    MalformedEncoding,
}

/// Collaborator bundle for [`super::run_publish_stage_consumer_contract`] (zero `Clone`/`Copy`/`Default`, metadata-only `Debug`).
pub struct PublishStageConsumerContractDeps<'a> {
    /// Borrowed family call dependencies holding the member binding under test.
    pub call_deps: &'a PublishStageCallDeps,
    /// Family call entrypoint invoked for every consumer-contract case.
    pub call_publish_stage: CallPublishStageFn,
}

impl fmt::Debug for PublishStageConsumerContractDeps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageConsumerContractDeps")
            .field("call_deps", self.call_deps)
            .field("call_publish_stage", &"<CallPublishStageFn>")
            .finish()
    }
}

/// Fixed parameters selecting the target member under test for [`super::run_publish_stage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishStageConsumerContractParams {
    /// Target [`PublishStageIdentifier`] binding under consumer-contract verification.
    pub identifier: PublishStageIdentifier,
}

/// Move-only refusal case for [`super::run_publish_stage_consumer_contract`] verifying `ValueRefusal`, single-use form preservation, and optional constant-time single-use content equality (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`).
pub struct PublishStageConsumerRefusalCase {
    /// Stage plan parameters for this refusal case.
    pub plan_params: PublishStagePlanParams,
    /// Declared input-slot form descriptors for this refusal case.
    pub input_forms: PublishStageInputForms,
    /// Move-only execution payload expected to be refused with `ValueRefusal`.
    pub payload: PublishStagePayload,
    /// Optional deterministically rebuilt single-use wrappers for exact constant-time content comparison against recovered inputs.
    pub expected_recovered_single_use_inputs: Option<Vec<PublishStageSingleUseInput>>,
}

impl fmt::Debug for PublishStageConsumerRefusalCase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let expected_forms: Option<Vec<PublishStageSingleUseInputForm>> = self
            .expected_recovered_single_use_inputs
            .as_ref()
            .map(|inputs| {
                inputs
                    .iter()
                    .map(PublishStageSingleUseInput::input_form)
                    .collect()
            });
        f.debug_struct("PublishStageConsumerRefusalCase")
            .field("plan_params", &self.plan_params)
            .field("input_forms", &self.input_forms)
            .field("payload_operation", &self.payload.operation())
            .field(
                "unconsumed_single_use_forms",
                &self.payload.unconsumed_single_use_input_forms(),
            )
            .field("expected_recovered_single_use_forms", &expected_forms)
            .finish()
    }
}

/// Move-only five-section consumer-contract suite where every section must be non-empty (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`).
pub struct PublishStageConsumerContractPayload {
    /// Accepted closed form combinations expected to succeed.
    pub accepted_cases: Vec<PublishStageProducerContractCase>,
    /// Unaccepted closed descriptor combinations expected to refuse with `ValueRefusal`.
    pub unaccepted_form_cases: Vec<PublishStageConsumerRefusalCase>,
    /// At-declared-bound accepted cases expected to succeed.
    pub at_bound_cases: Vec<PublishStageProducerContractCase>,
    /// Outside-declared-bound cases expected to refuse with `ValueRefusal`.
    pub outside_bound_cases: Vec<PublishStageConsumerRefusalCase>,
    /// Malformed encodings under accepted descriptors expected to refuse with `ValueRefusal`.
    pub malformed_encoding_cases: Vec<PublishStageConsumerRefusalCase>,
}

impl fmt::Debug for PublishStageConsumerContractPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageConsumerContractPayload")
            .field("accepted_cases", &self.accepted_cases)
            .field("unaccepted_form_cases", &self.unaccepted_form_cases)
            .field("at_bound_cases", &self.at_bound_cases)
            .field("outside_bound_cases", &self.outside_bound_cases)
            .field("malformed_encoding_cases", &self.malformed_encoding_cases)
            .finish()
    }
}

/// Verification summary emitted by [`super::run_publish_stage_consumer_contract`] across all five mandatory consumer-contract sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishStageConsumerContractSuccessReturn {
    /// Verified case count in [`PublishStageConsumerContractCaseKind::AcceptedForm`].
    pub verified_accepted_count: usize,
    /// Verified refusal count in [`PublishStageConsumerContractCaseKind::UnacceptedForm`].
    pub verified_unaccepted_refusal_count: usize,
    /// Verified case count in [`PublishStageConsumerContractCaseKind::AtDeclaredBound`].
    pub verified_at_bound_count: usize,
    /// Verified refusal count in [`PublishStageConsumerContractCaseKind::OutsideDeclaredBound`].
    pub verified_outside_bound_refusal_count: usize,
    /// Verified refusal count in [`PublishStageConsumerContractCaseKind::MalformedEncoding`].
    pub verified_malformed_refusal_count: usize,
}

/// Secret-free failure report emitted by [`super::run_publish_stage_consumer_contract`] (`Send + Sync + 'static`, zero `Arc`/`Rc`, `Error::source` returning `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageConsumerContractErrorReturn {
    /// One of the five mandatory consumer-contract sections was empty.
    EmptyCaseSection {
        /// Earliest empty section in [`PublishStageConsumerContractCaseKind::ALL`] order.
        section: PublishStageConsumerContractCaseKind,
    },
    /// Target `identifier` is not registered in `deps.call_deps.members`.
    MemberNotRegistered {
        /// Missing member identifier.
        identifier: PublishStageIdentifier,
    },
    /// An `AcceptedForm` or `AtDeclaredBound` case returned a runtime [`crate::error::PublishStageError`].
    AcceptedCaseFailed {
        /// Section containing the failing accepted case.
        section: PublishStageConsumerContractCaseKind,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Operation kind reported on the error.
        operation: PublishStageOperationKind,
        /// Concrete-independent failure disposition.
        disposition: PublishStageDisposition,
        /// Secret-free refusal detail when refusal-backed, or `None` when member-source-backed.
        refusal_detail: Option<PublishStageRefusalDetail>,
        /// Whether the error carried an opaque member source.
        has_member_source: bool,
    },
    /// An `AcceptedForm` or `AtDeclaredBound` case emitted an output for the wrong [`PublishStageOperationKind`].
    AcceptedCaseOutputOperationMismatch {
        /// Section containing the failing accepted case.
        section: PublishStageConsumerContractCaseKind,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Planned operation kind.
        expected_operation: PublishStageOperationKind,
        /// Actual emitted operation kind.
        actual_operation: PublishStageOperationKind,
    },
    /// A refusal-section case (`UnacceptedForm`, `OutsideDeclaredBound`, or `MalformedEncoding`) unexpectedly succeeded.
    ExpectedRefusalSucceeded {
        /// Refusal section containing the failing case.
        section: PublishStageConsumerContractCaseKind,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Operation kind of the unexpected `Ok(PublishStageOutput)`.
        actual_operation: PublishStageOperationKind,
    },
    /// A refusal-section case returned a disposition other than [`PublishStageDisposition::ValueRefusal`].
    UnexpectedRefusalDisposition {
        /// Refusal section containing the failing case.
        section: PublishStageConsumerContractCaseKind,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Unexpected failure disposition observed.
        actual_disposition: PublishStageDisposition,
    },
    /// A refusal-section `ValueRefusal` dropped, duplicated, or reordered unconsumed single-use input forms.
    UnconsumedSingleUseFormsMismatch {
        /// Refusal section containing the failing case.
        section: PublishStageConsumerContractCaseKind,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Expected ordered single-use input forms.
        expected_forms: Vec<PublishStageSingleUseInputForm>,
        /// Actual ordered single-use input forms returned on `PublishStageError`.
        actual_forms: Vec<PublishStageSingleUseInputForm>,
    },
    /// A refusal-section `ValueRefusal` returned an altered single-use wrapper whose constant-time content disagreed with `expected_recovered_single_use_inputs`.
    UnconsumedSingleUseContentMismatch {
        /// Refusal section containing the failing case.
        section: PublishStageConsumerContractCaseKind,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Zero-based index of the mismatched single-use slot.
        slot_index: usize,
        /// Expected form descriptor of the mismatched single-use slot.
        expected_form: PublishStageSingleUseInputForm,
    },
}
