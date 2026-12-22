//! `test-support` contract-runner constants, closed identifiers, collaborator/case/params/payload/report structs, violation error, and runner signature aliases for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use crate::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageCompositionRefusal,
    FirstFinderStageFinalityWiring, FirstFinderStageInputFormBundle,
};
use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderDeclaredSlotKind, FirstFinderStageIdentifier,
    FirstFinderStageMemberDeclaration, FirstFinderStageOutputForm, FirstFinderStagePlanParameters,
};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderStageCauseKind, FirstFinderStageDisposition,
    FirstFinderStageUnconsumedInputsSummary,
};
use crate::port::{
    FirstFinderStageInvocationKind, FirstFinderStageLifecycleAction, FirstFinderStageOutputKind,
    FirstFinderStagePortValidationError,
};

use super::interface::{FirstFinderStageCallDeps, FirstFinderStageCallPayload};

/// Inclusive maximum number of cases admitted per reusable producer or consumer contract runner section (`256`).
pub const MAX_CONTRACT_RUNNER_CASES: usize = 256_usize;

/// Closed identifier naming each bounded contract-runner case section for typed violation reporting without raw section strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageContractSection {
    /// Accepted producer-contract case batch (`"producer_accepted"`).
    ProducerAccepted,
    /// Accepted consumer-contract case batch (`"consumer_accepted"`).
    ConsumerAccepted,
    /// Unaccepted-form consumer-contract case batch (`"consumer_unaccepted"`).
    ConsumerUnaccepted,
    /// Declared-bound and just-outside-bound consumer-contract pair batch (`"consumer_bound_pairs"`).
    ConsumerBoundPairs,
    /// Malformed-value consumer-contract case batch (`"consumer_malformed"`).
    ConsumerMalformed,
}

/// Closed identifier naming every emitted boundary product slot verified by its owning receipt decoder or fencing-token agreement check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageEmittedProductSlot {
    /// Universal plaintext Merkle root on `ForegroundCasServed` (`"foreground_plaintext_root"`).
    ForegroundPlaintextRoot,
    /// Committed `FF-04` deployment identifier on `BootstrapCompleted` (`"bootstrap_deployment_id"`).
    BootstrapDeploymentId,
    /// Public First Finder escrow hash card on `BootstrapCompleted` (`"bootstrap_hash_card"`).
    BootstrapHashCard,
    /// Deployment ciphertext Merkle root on `BootstrapCompleted` (`"bootstrap_ciphertext_root"`).
    BootstrapCiphertextRoot,
    /// Deployment sidecar Merkle root on `BootstrapCompleted` (`"bootstrap_sidecar_root"`).
    BootstrapSidecarRoot,
    /// Deployment ciphertext swarm locator on `BootstrapCompleted` (`"bootstrap_ciphertext_locator"`).
    BootstrapCiphertextLocator,
    /// Deployment sidecar swarm locator on `BootstrapCompleted` (`"bootstrap_sidecar_locator"`).
    BootstrapSidecarLocator,
    /// Self-grant credential envelope on `BootstrapCompleted` (`"bootstrap_self_grant_envelope"`).
    BootstrapSelfGrantEnvelope,
    /// Self-grant genesis interval on `BootstrapCompleted` (`"bootstrap_self_grant_interval"`).
    BootstrapSelfGrantInterval,
    /// Lease fencing token agreement on `BootstrapCheckpointRecorded` (`"checkpoint_fencing_token"`).
    CheckpointFencingToken,
}

/// Shared collaborator handle invoked by reusable producer and consumer contract runners strictly through `call_first_finder_stage`.
#[derive(Clone, Copy)]
pub struct FirstFinderStageContractDeps<'a> {
    /// Borrowed family-call collaborator map passed into `call_first_finder_stage`.
    pub call_deps: &'a FirstFinderStageCallDeps,
}

/// Move-only accepted producer-contract case exercising a `Fresh` or `ResumeByKey` invocation against computed output forms and owning receipt decoders.
pub struct FirstFinderStageProducerContractCase {
    /// Admitted stage plan parameters evaluated by composition acceptance and forwarded into port params.
    pub plan_parameters: FirstFinderStagePlanParameters,
    /// Target First Finder bootstrap phase.
    pub target_phase: FirstFinderBootstrapPhase,
    /// Requested stage lifecycle action (`Execute`, `FinalizeProvisional`, or `CompensateProvisional`).
    pub lifecycle_action: FirstFinderStageLifecycleAction,
    /// Bundle of four validated stage input slot form descriptors matching `payload`.
    pub input_forms: FirstFinderStageInputFormBundle,
    /// Move-only `Fresh` or `ResumeByKey` family-call invocation payload.
    pub payload: FirstFinderStageCallPayload,
}

/// Static declaration, collaborator-set, and finality-wiring parameters for the reusable producer contract runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageProducerContractParams<'a> {
    /// Selected closed `first-finder-stage-port` member identifier under test.
    pub identifier: FirstFinderStageIdentifier,
    /// Borrowed static member declaration under test.
    pub declaration: &'a FirstFinderStageMemberDeclaration,
    /// Wired inner family collaborator selections checked by composition acceptance.
    pub collaborators: FirstFinderStageCollaboratorSet,
    /// Pre-fold saga finality wiring assertions checked by composition acceptance.
    pub finality_wiring: FirstFinderStageFinalityWiring,
}

/// Move-only batch of accepted producer-contract cases bounded by [`MAX_CONTRACT_RUNNER_CASES`].
pub struct FirstFinderStageProducerContractPayload {
    /// Non-empty bounded batch of accepted producer cases (`1..=MAX_CONTRACT_RUNNER_CASES`).
    pub cases: Vec<FirstFinderStageProducerContractCase>,
}

/// Aggregated verification summary returned when every accepted producer-contract case conforms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageProducerContractReport {
    /// Verified closed `first-finder-stage-port` member identifier.
    pub identifier: FirstFinderStageIdentifier,
    /// Total number of accepted cases verified across the batch.
    pub verified_case_count: usize,
    /// Ordered set of distinct emitted output slot forms verified across the batch.
    pub verified_output_forms: BTreeSet<FirstFinderStageOutputForm>,
    /// Ordered set of distinct invocation kinds (`Fresh`, `ResumeByKey`) exercised across the batch.
    pub verified_invocation_kinds: BTreeSet<FirstFinderStageInvocationKind>,
}

/// Optional runtime invocation paired with an unaccepted-form consumer-contract case to verify runtime `ReceiptFormRefusal` and single-use recovery.
pub struct FirstFinderStageUnacceptedInvocation {
    /// Target First Finder bootstrap phase for the runtime refusal check.
    pub target_phase: FirstFinderBootstrapPhase,
    /// Requested stage lifecycle action for the runtime refusal check.
    pub lifecycle_action: FirstFinderStageLifecycleAction,
    /// Move-only invocation payload forwarded to `call_first_finder_stage`.
    pub payload: FirstFinderStageCallPayload,
}

/// Move-only consumer-contract case verifying pre-run composition refusal and optional runtime `ReceiptFormRefusal` of an unaccepted form descriptor.
pub struct FirstFinderStageUnacceptedFormCase {
    /// Stage plan parameters evaluated against the declaration.
    pub plan_parameters: FirstFinderStagePlanParameters,
    /// Stage input slot form bundle carrying the unaccepted or conflicting descriptor.
    pub input_forms: FirstFinderStageInputFormBundle,
    /// Optional replacement collaborator selection set for this refusal case.
    pub collaborators_override: Option<FirstFinderStageCollaboratorSet>,
    /// Optional replacement finality wiring assertions for this refusal case.
    pub finality_wiring_override: Option<FirstFinderStageFinalityWiring>,
    /// Optional runtime invocation exercising the member's runtime `ReceiptFormRefusal` and move recovery.
    pub runtime_invocation: Option<FirstFinderStageUnacceptedInvocation>,
}

/// Pair of at-bound and just-outside-bound composition descriptors verifying exact declared-bound acceptance and just-outside-bound refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstFinderStageBoundCheckCase {
    /// Stage plan parameters positioned at the inclusive declared bound.
    pub at_bound_plan_parameters: FirstFinderStagePlanParameters,
    /// Input slot form bundle positioned at the inclusive declared bound.
    pub at_bound_input_forms: FirstFinderStageInputFormBundle,
    /// Stage plan parameters positioned just outside the effective declared bound.
    pub out_of_bound_plan_parameters: FirstFinderStagePlanParameters,
    /// Input slot form bundle positioned just outside the effective declared bound.
    pub out_of_bound_input_forms: FirstFinderStageInputFormBundle,
}

/// Move-only consumer-contract case verifying malformed-value `ValueRefusal` and single-use move recovery under accepted form descriptors.
pub struct FirstFinderStageMalformedInputCase {
    /// Admitted stage plan parameters accepted by composition admission.
    pub plan_parameters: FirstFinderStagePlanParameters,
    /// Target First Finder bootstrap phase.
    pub target_phase: FirstFinderBootstrapPhase,
    /// Requested stage lifecycle action.
    pub lifecycle_action: FirstFinderStageLifecycleAction,
    /// Accepted stage input slot form bundle.
    pub input_forms: FirstFinderStageInputFormBundle,
    /// Move-only invocation payload carrying malformed encodings or invalid values under accepted forms.
    pub payload: FirstFinderStageCallPayload,
}

/// Static declaration, collaborator-set, and finality-wiring parameters for the reusable consumer contract runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageConsumerContractParams<'a> {
    /// Selected closed `first-finder-stage-port` member identifier under test.
    pub identifier: FirstFinderStageIdentifier,
    /// Borrowed static member declaration under test.
    pub declaration: &'a FirstFinderStageMemberDeclaration,
    /// Wired inner family collaborator selections checked by composition acceptance.
    pub collaborators: FirstFinderStageCollaboratorSet,
    /// Pre-fold saga finality wiring assertions checked by composition acceptance.
    pub finality_wiring: FirstFinderStageFinalityWiring,
}

/// Move-only four-section batch of consumer-contract cases, each bounded to `1..=MAX_CONTRACT_RUNNER_CASES`.
pub struct FirstFinderStageConsumerContractPayload {
    /// Non-empty bounded batch of accepted cases verifying conformant output emission.
    pub accepted_cases: Vec<FirstFinderStageProducerContractCase>,
    /// Non-empty bounded batch of unaccepted-form cases verifying pre-run and optional runtime refusal.
    pub unaccepted_form_cases: Vec<FirstFinderStageUnacceptedFormCase>,
    /// Non-empty bounded batch of at-bound and just-outside-bound descriptor pairs.
    pub boundary_bound_cases: Vec<FirstFinderStageBoundCheckCase>,
    /// Non-empty bounded batch of malformed-value cases verifying `ValueRefusal` and single-use recovery.
    pub malformed_value_cases: Vec<FirstFinderStageMalformedInputCase>,
}

/// Aggregated verification summary returned when all four consumer-contract categories pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageConsumerContractReport {
    /// Verified closed `first-finder-stage-port` member identifier.
    pub identifier: FirstFinderStageIdentifier,
    /// Number of accepted cases verified with conformant output.
    pub verified_accepted_count: usize,
    /// Number of unaccepted-form cases refused by pre-run composition acceptance.
    pub verified_unaccepted_count: usize,
    /// Number of unaccepted-form cases also verified at runtime with `ReceiptFormRefusal`.
    pub verified_runtime_unaccepted_count: usize,
    /// Number of declared-bound / just-outside-bound pairs verified.
    pub verified_bound_pair_count: usize,
    /// Number of malformed-value cases refused at runtime with `ValueRefusal`.
    pub verified_malformed_count: usize,
    /// Total number of `Fresh(DurableBootstrap)` refusals whose moved single-use recovery summary matched identically.
    pub verified_single_use_recovery_count: usize,
}

/// Uniquely owned secret-free violation error returned when a producer or consumer contract runner detects a contract defect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageContractViolation {
    /// A required contract-runner case batch was empty.
    EmptyCaseBatch {
        /// Contract-runner section whose batch was empty.
        section: FirstFinderStageContractSection,
    },
    /// A contract-runner case batch exceeded [`MAX_CONTRACT_RUNNER_CASES`].
    CaseBatchExceedsMaximum {
        /// Contract-runner section whose batch exceeded the ceiling.
        section: FirstFinderStageContractSection,
        /// Observed batch length.
        actual_count: usize,
        /// Inclusive maximum admitted batch length (`MAX_CONTRACT_RUNNER_CASES`).
        max_count: usize,
    },
    /// Case parameters failed `FirstFinderStagePortParams::try_new`.
    InvalidPortParams {
        /// Contract-runner section holding the invalid case.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Boxed port-parameter validation error preserved for `Error::source`.
        error: Box<FirstFinderStagePortValidationError>,
    },
    /// An accepted or malformed-value case under accepted forms was refused by `admit_first_finder_stage_composition`.
    AcceptedCaseRefused {
        /// Contract-runner section holding the refused case.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the refused case within `section`.
        case_index: usize,
        /// Boxed composition refusal preserved for `Error::source`.
        refusal: Box<FirstFinderStageCompositionRefusal>,
    },
    /// A `Fresh` case payload's actual slot form descriptor disagreed with `case.input_forms`.
    PayloadFormBundleMismatch {
        /// Contract-runner section holding the mismatched case.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the mismatched case within `section`.
        case_index: usize,
        /// Declared input slot kind where payload and bundle disagreed.
        slot_kind: FirstFinderDeclaredSlotKind,
    },
    /// `call_first_finder_stage` returned `Err(error)` on an accepted case.
    AcceptedInvocationFailed {
        /// Contract-runner section holding the failed invocation.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Concrete-independent failure disposition observed on the returned error.
        disposition: FirstFinderStageDisposition,
        /// Bootstrap phase reported on the returned error.
        phase: FirstFinderBootstrapPhase,
        /// Failed capability reported on the returned error.
        failed_capability: FirstFinderFailedCapability,
        /// Cause kind (`MemberSource` vs `RefusalDetail`) reported on the returned error.
        cause_kind: FirstFinderStageCauseKind,
    },
    /// Emitted `FirstFinderStageOutput::output_form()` disagreed with the computed form in `FirstFinderStageAcceptedOutputForms`.
    EmittedOutputFormDisagreement {
        /// Contract-runner section holding the disagreeing output.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Boxed expected output slot form computed by acceptance.
        expected_form: Box<FirstFinderStageOutputForm>,
        /// Boxed actual output slot form emitted by the stage member.
        actual_form: Box<FirstFinderStageOutputForm>,
    },
    /// An emitted boundary product failed its owning receipt decoder or checkpoint fencing-token agreement check.
    EmittedProductConformanceFailed {
        /// Contract-runner section holding the non-conformant emitted product.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Emitted product slot whose conformance check failed.
        product_slot: FirstFinderStageEmittedProductSlot,
    },
    /// An unaccepted-form case was erroneously admitted by `admit_first_finder_stage_composition`.
    UnacceptedFormAdmitted {
        /// Zero-based index of the erroneously admitted unaccepted-form case.
        case_index: usize,
    },
    /// An unaccepted-form case's runtime invocation erroneously resolved to `Ok(output)`.
    UnacceptedRuntimeSucceeded {
        /// Zero-based index of the unaccepted-form case whose runtime call succeeded.
        case_index: usize,
        /// Closed output kind erroneously emitted by the member.
        output_kind: FirstFinderStageOutputKind,
    },
    /// An unaccepted-form case's runtime invocation failed with a disposition other than `ValueRefusal`.
    UnacceptedRuntimeWrongDisposition {
        /// Zero-based index of the unaccepted-form case.
        case_index: usize,
        /// Observed non-`ValueRefusal` failure disposition.
        actual_disposition: FirstFinderStageDisposition,
    },
    /// An unaccepted-form case's runtime invocation returned `ValueRefusal` without `FirstFinderStageRefusalDetail::ReceiptFormRefusal`.
    UnacceptedRuntimeNotReceiptFormRefusal {
        /// Zero-based index of the unaccepted-form case.
        case_index: usize,
        /// Observed cause kind on the returned error.
        actual_cause_kind: FirstFinderStageCauseKind,
    },
    /// A declared-bound case's at-bound descriptor pair was erroneously refused by `admit_first_finder_stage_composition`.
    AtBoundFormRefused {
        /// Zero-based index of the boundary-bound check case.
        case_index: usize,
        /// Boxed composition refusal preserved for `Error::source`.
        refusal: Box<FirstFinderStageCompositionRefusal>,
    },
    /// A declared-bound case's just-outside-bound descriptor pair was erroneously admitted by `admit_first_finder_stage_composition`.
    OutOfBoundFormAdmitted {
        /// Zero-based index of the boundary-bound check case.
        case_index: usize,
    },
    /// A malformed-value case under accepted forms erroneously resolved to `Ok(output)`.
    MalformedInputSucceeded {
        /// Zero-based index of the malformed-value case that succeeded.
        case_index: usize,
        /// Closed output kind erroneously emitted by the member.
        output_kind: FirstFinderStageOutputKind,
    },
    /// A malformed-value case failed with a disposition other than `ValueRefusal`.
    MalformedInputWrongDisposition {
        /// Zero-based index of the malformed-value case.
        case_index: usize,
        /// Observed non-`ValueRefusal` failure disposition.
        actual_disposition: FirstFinderStageDisposition,
    },
    /// A `Fresh(DurableBootstrap)` refusal omitted `FirstFinderStageUnconsumedInputs`.
    MissingSingleUseRecovery {
        /// Contract-runner section holding the refusal missing single-use recovery.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
    },
    /// A `Fresh(DurableBootstrap)` refusal returned `FirstFinderStageUnconsumedInputs` whose summary disagreed with the submitted single-use slots.
    SingleUseRecoverySummaryMismatch {
        /// Contract-runner section holding the mismatched single-use recovery.
        section: FirstFinderStageContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Boxed expected secret-free single-use summary projected before invocation.
        expected_summary: Box<FirstFinderStageUnconsumedInputsSummary>,
        /// Boxed actual secret-free single-use summary recovered from the returned error.
        actual_summary: Box<FirstFinderStageUnconsumedInputsSummary>,
    },
}

/// Direct two-arm return alias for the reusable producer contract runner.
pub type FirstFinderStageProducerContractReturn =
    Result<FirstFinderStageProducerContractReport, FirstFinderStageContractViolation>;

/// Heap-allocated sendable future returned by the reusable producer contract runner.
pub type FirstFinderStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = FirstFinderStageProducerContractReturn> + Send + 'a>>;

/// Named function-pointer signature alias for the reusable producer contract runner.
pub type FirstFinderStageProducerContractFn =
    for<'a> fn(
        &'a FirstFinderStageContractDeps<'a>,
        FirstFinderStageProducerContractParams<'a>,
        FirstFinderStageProducerContractPayload,
    ) -> FirstFinderStageProducerContractFuture<'a>;

/// Direct two-arm return alias for the reusable consumer contract runner.
pub type FirstFinderStageConsumerContractReturn =
    Result<FirstFinderStageConsumerContractReport, FirstFinderStageContractViolation>;

/// Heap-allocated sendable future returned by the reusable consumer contract runner.
pub type FirstFinderStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = FirstFinderStageConsumerContractReturn> + Send + 'a>>;

/// Named function-pointer signature alias for the reusable consumer contract runner.
pub type FirstFinderStageConsumerContractFn =
    for<'a> fn(
        &'a FirstFinderStageContractDeps<'a>,
        FirstFinderStageConsumerContractParams<'a>,
        FirstFinderStageConsumerContractPayload,
    ) -> FirstFinderStageConsumerContractFuture<'a>;
