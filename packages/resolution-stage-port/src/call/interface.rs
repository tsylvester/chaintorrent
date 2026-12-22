//! Public collaborator dependency container, family-call function-pointer alias, and `test-support` producer/consumer contract runner types for [`super`].

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::future::Future;
#[cfg(any(test, feature = "test-support"))]
use std::pin::Pin;

#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageMemberDeclaration, ResolutionStageOperationKind,
};
use crate::declaration::{
    ResolutionStageCallParams, ResolutionStageIdentifier, ResolutionStagePayload,
};
use crate::port::{IResolutionStagePort, ResolutionStageCallFuture};

/// Injected collaborator dependency container holding uniquely owned `IResolutionStagePort` members keyed deterministically by closed [`ResolutionStageIdentifier`] (`Send + Sync`, zero production `Default`).
pub struct ResolutionStageCallDeps {
    /// Deterministic map from closed member identifier to uniquely owned dynamically dispatchable stage port.
    pub members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>>,
}

/// Production function-pointer type for [`super::call_resolution_stage`] and its `test-support` mock.
pub type CallResolutionStageFn = for<'a> fn(
    &'a ResolutionStageCallDeps,
    ResolutionStageCallParams,
    ResolutionStagePayload,
) -> ResolutionStageCallFuture<'a>;

/// Closed check-category identifier classifying every producer-contract and consumer-contract check in [`super`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageContractCheckKind {
    /// Producer accepted-form admission and `Fresh` output emission check (`"accepted_form_emission"`).
    AcceptedFormEmission,
    /// Producer key-based `ResumeByKey` output emission check (`"resume_by_key_emission"`).
    ResumeByKeyEmission,
    /// Consumer declared lower/upper bound admission and execution check (`"declared_bound_admission"`).
    DeclaredBoundAdmission,
    /// Consumer out-of-bound policy and payload refusal check (`"out_of_bound_refusal"`).
    OutOfBoundRefusal,
    /// Consumer unaccepted-form, `SI-20` cache-only, and cross-slot refusal check (`"unaccepted_form_refusal"`).
    UnacceptedFormRefusal,
    /// Consumer envelope-alignment and non-reconcilable `ResumeByKey` refusal check (`"envelope_alignment_refusal"`).
    EnvelopeAlignmentRefusal,
    /// Consumer `ResumeByKey` monotonic `FencingToken` conflict check (`"lease_conflict_refusal"`).
    LeaseConflictRefusal,
    /// Consumer `ResumeByKey` data-only `ReplayedFailure` surfacing check (`"replayed_failure_surface"`).
    ReplayedFailureSurface,
    /// Consumer accepted-form malformed-payload `ValueRefusal` check (`"malformed_payload_value_refusal"`).
    MalformedPayloadValueRefusal,
}

/// Summary report returned when a producer-contract or consumer-contract test runner succeeds.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionStageContractReport {
    /// Closed family member identifier verified by the contract runner.
    pub member_id: ResolutionStageIdentifier,
    /// Count of composition-admitted accepted input forms verified.
    pub checked_accepted_forms: usize,
    /// Count of refusal cases verified across bounds, forms, envelopes, and malformed inputs.
    pub checked_refusal_cases: usize,
    /// Count of `ResumeByKey` emission and `ReplayedFailure` cases verified.
    pub checked_resume_cases: usize,
    /// Count of pre-effect single-use move-recovery assertions verified.
    pub checked_single_use_recovery_cases: usize,
}

/// Uniquely owned secret-free failure diagnostic returned when a producer-contract or consumer-contract runner detects a contract violation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStageContractFailure {
    /// Closed contract check category that failed.
    pub check_kind: ResolutionStageContractCheckKind,
    /// Operating mode active during the failing contract check.
    pub operating_mode: ResolutionOperatingMode,
    /// Stage operation kind active during the failing contract check.
    pub operation_kind: ResolutionStageOperationKind,
    /// Strictly secret-free explanation of the invariant mismatch.
    pub detail: String,
}

/// Direct two-arm return type for producer-contract and consumer-contract runners in [`super`].
#[cfg(any(test, feature = "test-support"))]
pub type ResolutionStageContractReturn =
    Result<ResolutionStageContractReport, ResolutionStageContractFailure>;

/// Family-named heap-allocated `Send` future returned by producer-contract and consumer-contract runners in [`super`].
#[cfg(any(test, feature = "test-support"))]
pub type ResolutionStageContractFuture<'a> =
    Pin<Box<dyn Future<Output = ResolutionStageContractReturn> + Send + 'a>>;

/// Borrowed parameter object consumed by [`super::run_resolution_stage_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy)]
pub struct ResolutionStageProducerContractParams<'a> {
    /// Closed family member identifier under verification.
    pub member_id: ResolutionStageIdentifier,
    /// Static concrete-independent declaration of the member under verification.
    pub declaration: &'a ResolutionStageMemberDeclaration,
    /// Family-call dependency container wiring the concrete member under verification.
    pub deps: &'a ResolutionStageCallDeps,
}

/// Move-only accepted-form malformed payload case supplied optionally to [`super::run_resolution_stage_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub struct ResolutionStageConsumerMalformedCase {
    /// Pre-dispatch-admitted family call parameters whose `expected_output_form` agrees with acceptance.
    pub params: ResolutionStageCallParams,
    /// Move-only malformed runtime payload expected to fail with `ValueRefusal` and intact single-use recovery.
    pub payload: ResolutionStagePayload,
}

/// Move-only parameter object consumed by [`super::run_resolution_stage_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub struct ResolutionStageConsumerContractParams<'a> {
    /// Closed family member identifier under verification.
    pub member_id: ResolutionStageIdentifier,
    /// Static concrete-independent declaration of the member under verification.
    pub declaration: &'a ResolutionStageMemberDeclaration,
    /// Family-call dependency container wiring the concrete member under verification.
    pub deps: &'a ResolutionStageCallDeps,
    /// Optional accepted-form malformed payload case verified for `ValueRefusal` and single-use recovery.
    pub malformed_payload_case: Option<ResolutionStageConsumerMalformedCase>,
}

/// Production-shaped function-pointer type for [`super::run_resolution_stage_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type RunResolutionStageProducerContractFn =
    for<'a> fn(ResolutionStageProducerContractParams<'a>) -> ResolutionStageContractFuture<'a>;

/// Production-shaped function-pointer type for [`super::run_resolution_stage_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type RunResolutionStageConsumerContractFn =
    for<'a> fn(ResolutionStageConsumerContractParams<'a>) -> ResolutionStageContractFuture<'a>;
