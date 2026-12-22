//! Reusable `test-support` producer-contract and consumer-contract outcome, violation, parameter, case, payload, and signature types for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::acceptance::{InstallStageAcceptancePlanParams, InstallStageCompositionRefusal};
use crate::declaration::{
    InstallOperationKind, InstallStageIdentifier, InstallStageInputSlot, InstallStageOutputSlot,
};
use crate::error::{
    InstallStageDisposition, InstallStageRefusalDetail, UnconsumedInstallStageInputs,
};
use crate::port::InstallStagePortPayload;

use super::interface::InstallStageCallDeps;

/// Secret-free summary report emitted when a producer-contract or consumer-contract suite succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageContractReport {
    /// Total accepted cases executed and verified.
    pub accepted_cases_verified: usize,
    /// Total refusal cases executed and verified.
    pub refusal_cases_verified: usize,
}

/// Closed, uniquely owned, secret-free contract violation returned by reusable producer-contract and consumer-contract runners (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallStageContractViolation {
    /// Contract runner received an empty accepted-case list.
    EmptyAcceptedCases,
    /// Consumer contract runner received an empty refusal-case list.
    EmptyRefusalCases,
    /// Requested member identifier is absent from `deps.members`.
    UnregisteredMember {
        /// Unregistered closed member identifier.
        identifier: InstallStageIdentifier,
    },
    /// Producer contract case carried `ResumeByKey` instead of `Fresh`.
    NonFreshEnvelope {
        /// Zero-based index of the offending producer case.
        case_index: usize,
    },
    /// Producer contract fixture was refused by `deps.admit_composition` ahead of invocation.
    UnadmittedProducerCase {
        /// Zero-based index of the offending producer case.
        case_index: usize,
        /// Composition refusal emitted by `deps.admit_composition`.
        refusal: InstallStageCompositionRefusal,
    },
    /// Accepted invocation failed with an error instead of returning `Ok(InstallStageOutput)`.
    AcceptedInvocationFailed {
        /// Zero-based index of the failed accepted case.
        case_index: usize,
        /// Operation planned for the failed accepted case.
        operation: InstallOperationKind,
        /// Failure disposition reported by the member or family call.
        disposition: InstallStageDisposition,
        /// Optional closed family refusal detail when present.
        refusal_detail: Option<InstallStageRefusalDetail>,
    },
    /// Emitted `InstallStageOutput::present_slots()` diverged from the computed `InstallStageOutputForms` key set.
    OutputSlotSetMismatch {
        /// Zero-based index of the offending producer case.
        case_index: usize,
        /// Expected output slots computed by `deps.admit_composition`.
        expected_slots: BTreeSet<InstallStageOutputSlot>,
        /// Actual output slots emitted on `InstallStageOutput`.
        actual_slots: BTreeSet<InstallStageOutputSlot>,
    },
    /// Present output slot violated its computed form descriptor or port/declaration bounds.
    OutputSlotConformanceBreach {
        /// Zero-based index of the offending producer case.
        case_index: usize,
        /// Lowest offending output slot in canonical ascending [`InstallStageOutputSlot`] order.
        slot: InstallStageOutputSlot,
    },
    /// Consumer refusal case unexpectedly returned `Ok(InstallStageOutput)`.
    RefusalCaseSucceeded {
        /// Zero-based index of the offending refusal case.
        case_index: usize,
        /// Operation planned for the offending refusal case.
        operation: InstallOperationKind,
    },
    /// Consumer refusal case returned an error disposition other than `InstallStageDisposition::ValueRefusal`.
    UnexpectedRefusalDisposition {
        /// Zero-based index of the offending refusal case.
        case_index: usize,
        /// Actual non-`ValueRefusal` disposition observed.
        actual_disposition: InstallStageDisposition,
    },
    /// Consumer refusal case diverged on expected family [`InstallStageRefusalDetail`] or lacked an opaque member source.
    RefusalDetailDivergence {
        /// Zero-based index of the offending refusal case.
        case_index: usize,
        /// Expected optional closed family refusal detail (`None` denotes an opaque member error source).
        expected_detail: Option<InstallStageRefusalDetail>,
        /// Actual optional closed family refusal detail observed on the error.
        actual_detail: Option<InstallStageRefusalDetail>,
    },
    /// Consumer refusal case recovered unconsumed single-use inputs diverging from expected slot or constant-time byte equality.
    UnconsumedInputsRecoveryDivergence {
        /// Zero-based index of the offending refusal case.
        case_index: usize,
        /// Expected unconsumed single-use form-descriptor map (secret-free).
        expected_forms: BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>,
        /// Actual recovered unconsumed single-use form-descriptor map (secret-free).
        actual_forms: BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>,
    },
}

/// Direct two-arm contract runner result alias.
pub type InstallStageContractReturn =
    Result<InstallStageContractReport, InstallStageContractViolation>;

/// Heap-allocated `Send` future returned by reusable producer-contract and consumer-contract runners.
pub type InstallStageContractFuture<'a> =
    Pin<Box<dyn Future<Output = InstallStageContractReturn> + Send + 'a>>;

/// Parameters selecting the registered member verified by [`super::run_install_stage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageProducerContractParams {
    /// Selected closed `install-stage-port` member identifier.
    pub identifier: InstallStageIdentifier,
}

/// Single move-only accepted producer-contract test case carrying its plan parameters and `Fresh` payload.
#[derive(Debug)]
pub struct InstallStageProducerContractCase {
    /// Admitted acceptance plan parameters for this producer case.
    pub acceptance_plan_params: InstallStageAcceptancePlanParams,
    /// Move-only `Fresh` invocation payload exercised through [`super::call_install_stage`].
    pub payload: InstallStagePortPayload,
}

/// Move-only payload supplying accepted producer-contract cases to [`super::run_install_stage_producer_contract`].
#[derive(Debug)]
pub struct InstallStageProducerContractPayload {
    /// Non-empty ordered list of accepted `Fresh` producer cases.
    pub cases: Vec<InstallStageProducerContractCase>,
}

/// Named function-pointer signature alias for [`super::run_install_stage_producer_contract`].
pub type RunInstallStageProducerContractFn = for<'a> fn(
    &'a InstallStageCallDeps<'a>,
    InstallStageProducerContractParams,
    InstallStageProducerContractPayload,
) -> InstallStageContractFuture<'a>;

/// Parameters selecting the registered member verified by [`super::run_install_stage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageConsumerContractParams {
    /// Selected closed `install-stage-port` member identifier for accepted cases.
    pub identifier: InstallStageIdentifier,
}

/// Single move-only accepted consumer-contract test case carrying its plan parameters and payload.
#[derive(Debug)]
pub struct InstallStageConsumerAcceptedCase {
    /// Admitted acceptance plan parameters for this accepted consumer case.
    pub acceptance_plan_params: InstallStageAcceptancePlanParams,
    /// Move-only invocation payload expected to succeed through [`super::call_install_stage`].
    pub payload: InstallStagePortPayload,
}

/// Single move-only consumer-contract refusal case carrying its target identifier, payload, expected refusal detail, and expected recovered single-use inputs.
#[derive(Debug)]
pub struct InstallStageConsumerRefusalCase {
    /// Target member identifier for this refusal case (supporting both registered-member and unregistered-identifier refusal checks).
    pub identifier: InstallStageIdentifier,
    /// Acceptance plan parameters supplied to [`super::call_install_stage`].
    pub acceptance_plan_params: InstallStageAcceptancePlanParams,
    /// Move-only invocation payload expected to fail with `InstallStageDisposition::ValueRefusal`.
    pub payload: InstallStagePortPayload,
    /// Expected family [`InstallStageRefusalDetail`] (`None` asserts an opaque concrete member source is carried).
    pub expected_refusal_detail: Option<InstallStageRefusalDetail>,
    /// Expected unconsumed single-use onboarding inputs verified via constant-time equality.
    pub expected_unconsumed_inputs: UnconsumedInstallStageInputs,
}

/// Move-only payload supplying both accepted cases and refusal cases to [`super::run_install_stage_consumer_contract`].
#[derive(Debug)]
pub struct InstallStageConsumerContractPayload {
    /// Non-empty list of accepted consumer cases (including at-bound values).
    pub accepted_cases: Vec<InstallStageConsumerAcceptedCase>,
    /// Non-empty list of refusal consumer cases (unaccepted descriptors, wrapper mismatches, and out-of-bound runtime payloads).
    pub refusal_cases: Vec<InstallStageConsumerRefusalCase>,
}

/// Named function-pointer signature alias for [`super::run_install_stage_consumer_contract`].
pub type RunInstallStageConsumerContractFn = for<'a> fn(
    &'a InstallStageCallDeps<'a>,
    InstallStageConsumerContractParams,
    InstallStageConsumerContractPayload,
) -> InstallStageContractFuture<'a>;
