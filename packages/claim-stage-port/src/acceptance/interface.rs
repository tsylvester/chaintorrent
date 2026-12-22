//! Public finality-ordering context, acceptance plan parameters, input/output form bundles, signature aliases, and refusal error re-export for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
    ClaimStageInnerCapability, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageMemberDeclaration, ClaimStageOperation, ClaimStageOutputFormDescriptor,
    ClaimStageOutputInheritance, ClaimStageOutputSlot, ClaimStagePlanParameters,
};

pub use super::interface_error::ClaimStageCompositionRefusal;

/// DAG finality-ordering predicates and plan saga wiring flags evaluated without runtime payload values (`IC-05`, `PC-05`, `CD-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageFinalityOrderingContext {
    /// Whether any refusal-capable DAG stage sits downstream of or concurrent with this claim stage.
    pub has_downstream_or_concurrent_refusal_capable_stage: bool,
    /// Whether any non-compensable irreversible DAG stage sits upstream of or concurrent with this claim stage.
    pub has_non_compensable_upstream_or_concurrent_irreversible_stage: bool,
    /// Whether the admitted plan wires an idempotent finalizer for this claim stage.
    pub finalizer_wired_in_plan: bool,
    /// Whether the admitted plan wires an idempotent compensation for this claim stage.
    pub compensation_wired_in_plan: bool,
}

/// Stage plan parameters, release compatibility set, wired collaborator set, DAG finality-ordering context, and successor sidecar count admitted by [`super::admit_claim_stage_composition`] (`IC-05`, `PC-05`, `CD-06`, `LC-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageAcceptancePlanParams {
    /// Validated stage plan parameters from [`crate::declaration`].
    pub plan_parameters: ClaimStagePlanParameters,
    /// Active release compatibility-set form descriptor governing classical vs post-quantum statement admission.
    pub release_form: ReleaseCompatibilitySetFormDescriptor,
    /// Exact collaborator capability set wired by the plan (`declaration.collaborators == B::SET`, `IC-05`).
    pub wired_inner_capabilities: BTreeSet<ClaimStageInnerCapability>,
    /// DAG finality-ordering predicates and saga finalizer/compensation wiring flags.
    pub finality_ordering: ClaimStageFinalityOrderingContext,
    /// Declared per-live-set sidecar root count (`Some(live_parameter_set_count)` on `PublishSuccessor`, `None` otherwise).
    pub declared_sidecar_count: Option<u16>,
}

/// Ordered bundle of closed input form descriptors keyed by [`ClaimStageInputSlot`] (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageInputForms {
    /// Declared or received input form descriptors in canonical ascending [`ClaimStageInputSlot`] order.
    pub slots: BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>,
}

/// Computed closed output form descriptors, single-use consumption set, custody modes, and active inheritances returned by [`super::admit_claim_stage_composition`] (`IC-05`, `PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageOutputForms {
    /// Admitted family member identifier.
    pub member_id: ClaimStageIdentifier,
    /// Admitted claim-stage lifecycle operation.
    pub operation: ClaimStageOperation,
    /// Admitted settlement `CAIP-2` chain namespace.
    pub caip2_namespace: Caip2ChainNamespace,
    /// Admitted release compatibility-set form descriptor.
    pub release_form: ReleaseCompatibilitySetFormDescriptor,
    /// Admitted irreversible-stage finality mode.
    pub finality_mode: ClaimStageFinalityMode,
    /// Admitted crash-repetition recovery policy.
    pub crash_repetition_policy: ClaimStageCrashRepetitionPolicy,
    /// Admitted non-`SagaRun` durable execution idempotency scope.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Admitted additive settlement outcome-record schema version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Single-use input slots consumed by this stage execution so the DAG fold enforces single-consumer discipline.
    pub consumed_single_use_input_slots: BTreeSet<ClaimStageInputSlot>,
    /// Computed emitted output form descriptors in canonical ascending [`ClaimStageOutputSlot`] order.
    pub output_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
    /// Durable custody modes mapped onto each emitted output slot (`EncryptedSingleUseClaimOnce` for `HandoverAcceptance`, `PublicMultiUse` otherwise).
    pub output_custody_modes: BTreeMap<ClaimStageOutputSlot, OutputSlotCustodyMode>,
    /// Active output-form property inheritances filtered to present input and emitted output slots.
    pub output_inheritances: BTreeSet<ClaimStageOutputInheritance>,
}

/// Direct two-arm return alias for [`super::admit_claim_stage_composition`].
pub type ClaimStageAcceptanceReturn = Result<ClaimStageOutputForms, ClaimStageCompositionRefusal>;

/// Named pure function-pointer signature matching [`super::admit_claim_stage_composition`].
pub type AdmitClaimStageCompositionFn = fn(
    &ClaimStageMemberDeclaration,
    &ClaimStageAcceptancePlanParams,
    &ClaimStageInputForms,
) -> ClaimStageAcceptanceReturn;
