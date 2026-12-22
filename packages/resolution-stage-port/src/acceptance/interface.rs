//! Public acceptance parameter object, direct return and function-pointer aliases, and concrete-independent composition refusal enum for [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::declaration::{
    ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation, ResolutionInnerFamilySlot,
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageIdentifier,
    ResolutionStageInputForm, ResolutionStageInputSlot, ResolutionStageMemberDeclaration,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePlanParameters,
};

/// Borrowed pre-run DAG fold and on-receipt acceptance request carrying the static member declaration, validated stage plan parameters, and candidate or received input form descriptor with zero runtime payload reads (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolutionStageAcceptanceParams<'a> {
    /// Static concrete-independent `resolution-stage-port` member declaration.
    pub declaration: &'a ResolutionStageMemberDeclaration,
    /// Validated stage plan parameters governing operating mode, operation, policies, and finality.
    pub plan_parameters: &'a ResolutionStagePlanParameters,
    /// Candidate or received bounded input form descriptor for the target operation slot.
    pub input_form: ResolutionStageInputForm,
}

/// Direct two-arm acceptance return carrying the computed inherited [`ResolutionStageOutputForm`] or a distinct [`ResolutionStageCompositionRefusal`].
pub type ResolutionStageAcceptanceReturn =
    Result<ResolutionStageOutputForm, ResolutionStageCompositionRefusal>;

/// Internal two-arm check return shared by private acceptance validation helpers in [`super`].
pub(super) type AcceptanceCheckReturn = Result<(), ResolutionStageCompositionRefusal>;

/// Function-pointer type for [`super::admit_resolution_stage_composition`] and its `test-support` mock.
pub type AdmitResolutionStageCompositionFn =
    fn(ResolutionStageAcceptanceParams<'_>) -> ResolutionStageAcceptanceReturn;

/// Distinct, uniquely owned, concrete-independent, secret-free pre-run composition refusal emitted by [`super::admit_resolution_stage_composition`] (`IC-05`, `PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionStageCompositionRefusal {
    /// Selected member declaration does not declare support for the planned [`ResolutionOperatingMode`].
    UnsupportedOperatingMode {
        /// Member identifier whose declaration lacks the planned mode.
        member_id: ResolutionStageIdentifier,
        /// Planned operating mode absent from `supported_operating_modes`.
        operating_mode: ResolutionOperatingMode,
    },
    /// Selected member declaration does not declare support for the planned [`ResolutionStageOperationKind`].
    UnsupportedOperationKind {
        /// Member identifier whose declaration lacks the planned operation.
        member_id: ResolutionStageIdentifier,
        /// Planned stage operation absent from `supported_operations`.
        operation_kind: ResolutionStageOperationKind,
    },
    /// Candidate or received [`ResolutionStageInputForm`] belongs to a different operation than planned.
    InputFormOperationMismatch {
        /// Planned operation kind from `plan_parameters`.
        expected_operation: ResolutionStageOperationKind,
        /// Owning operation kind projected from `input_form`.
        actual_operation: ResolutionStageOperationKind,
        /// Input slot carrying the mismatched form descriptor.
        input_slot: ResolutionStageInputSlot,
    },
    /// Candidate or received [`ResolutionStageInputForm`] requires a different [`ResolutionOperatingMode`] than planned.
    InputFormOperatingModeMismatch {
        /// Planned operating mode from `plan_parameters`.
        expected_mode: ResolutionOperatingMode,
        /// Required operating mode projected from `input_form`.
        required_mode: ResolutionOperatingMode,
        /// Input slot carrying the mode-mismatched form descriptor.
        input_slot: ResolutionStageInputSlot,
    },
    /// Selected member declaration does not admit `input_form` in `accepted_input_forms`.
    UnacceptedInputForm {
        /// Member identifier whose declaration rejected `input_form`.
        member_id: ResolutionStageIdentifier,
        /// Input slot of the unaccepted form descriptor.
        input_slot: ResolutionStageInputSlot,
        /// Unaccepted input form descriptor.
        input_form: ResolutionStageInputForm,
    },
    /// Selected member declaration omits a [`ResolutionInnerFamilySlot`] required for `(operating_mode, operation_kind)`.
    MissingRequiredInnerFamilySlot {
        /// Member identifier whose declaration omits `missing_slot`.
        member_id: ResolutionStageIdentifier,
        /// Active planned operating mode.
        operating_mode: ResolutionOperatingMode,
        /// Active planned stage operation kind.
        operation_kind: ResolutionStageOperationKind,
        /// Lowest-ordered required inner family slot missing from `inner_family_slots`.
        missing_slot: ResolutionInnerFamilySlot,
    },
    /// Selected member declaration omits a [`ResolutionCrossSlotRelation`] required for `(operating_mode, operation_kind)`.
    MissingRequiredCrossSlotRelation {
        /// Member identifier whose declaration omits `missing_relation`.
        member_id: ResolutionStageIdentifier,
        /// Active planned operating mode.
        operating_mode: ResolutionOperatingMode,
        /// Active planned stage operation kind.
        operation_kind: ResolutionStageOperationKind,
        /// Lowest-ordered required cross-slot relation missing from `required_cross_slot_relations`.
        missing_relation: ResolutionCrossSlotRelation,
    },
    /// Planned write-path operation requires an explicit `SI-20` consent flag that is currently disabled.
    ConsentRequiredForOperation {
        /// Active planned operating mode.
        operating_mode: ResolutionOperatingMode,
        /// Operation kind refused due to missing explicit user consent.
        operation_kind: ResolutionStageOperationKind,
    },
    /// Candidate or received input form descriptor violates a mandatory cross-slot descriptor relation.
    CrossSlotRelationViolation {
        /// Mandatory cross-slot relation violated by the input descriptor.
        relation: ResolutionCrossSlotRelation,
        /// Input slot carrying the violating descriptor.
        input_slot: ResolutionStageInputSlot,
    },
    /// Plan's admitted [`ReleaseCompatibilitySetFormDescriptor`] does not admit `statement_form`.
    ReleaseSetStatementFormIncompatible {
        /// Admitted release compatibility set form descriptor from `plan_parameters`.
        release_set_form: ReleaseCompatibilitySetFormDescriptor,
        /// Candidate or projected compatibility statement form descriptor refused by `release_set_form`.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Plan's `CAIP-2` chain namespace disagrees with the candidate slot's [`PrincipalIdFormDescriptor`].
    ChainNamespacePrincipalMismatch {
        /// Expected `CAIP-2` chain namespace from `plan_parameters.grant_batch_policy()`.
        expected_namespace: Caip2ChainNamespace,
        /// Principal form descriptor disagreeing with `expected_namespace`.
        principal_form: PrincipalIdFormDescriptor,
        /// Input slot carrying the mismatched principal form.
        input_slot: ResolutionStageInputSlot,
    },
    /// Plan's grant-batch policy `CAIP-2` namespace disagrees with the grant-batch slot's `CAIP-2` namespace.
    GrantBatchNamespaceMismatch {
        /// `CAIP-2` namespace configured on `plan_parameters.grant_batch_policy()`.
        policy_namespace: Caip2ChainNamespace,
        /// `CAIP-2` namespace declared on `EnqueueGrantRequestBatch`.
        input_namespace: Caip2ChainNamespace,
    },
    /// Selected member declaration does not declare support for the planned [`ResolutionStageFinalityMode`].
    UnsupportedFinalityMode {
        /// Member identifier whose declaration lacks `finality_mode`.
        member_id: ResolutionStageIdentifier,
        /// Planned finality mode absent from `supported_finality_modes`.
        finality_mode: ResolutionStageFinalityMode,
    },
    /// Lease-fenced input slot's declared finality mode disagrees with `plan_parameters.finality_mode()`.
    InputFormFinalityModeMismatch {
        /// Finality mode configured on `plan_parameters`.
        plan_finality_mode: ResolutionStageFinalityMode,
        /// Finality mode declared on the input form descriptor.
        slot_finality_mode: ResolutionStageFinalityMode,
        /// Input slot carrying the mismatched finality mode.
        input_slot: ResolutionStageInputSlot,
    },
    /// Planned irreversible operation requires `declaration.performs_irreversible_side_effect()` to be `true`.
    IrreversibleEffectDeclarationMismatch {
        /// Member identifier whose declaration denies performing irreversible side effects.
        member_id: ResolutionStageIdentifier,
        /// Irreversible operation kind planned against the read-only declaration.
        operation_kind: ResolutionStageOperationKind,
    },
    /// Lease-fenced write-path operation requires `ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse`.
    IncompatibleCrashRepetitionPolicy {
        /// Member identifier whose declaration specifies an incompatible crash-repetition policy.
        member_id: ResolutionStageIdentifier,
        /// Operation kind requiring lease-fenced reconciliation on lease lapse.
        operation_kind: ResolutionStageOperationKind,
        /// Incompatible crash-repetition policy declared by `member_id`.
        actual_policy: ResolutionCrashRepetitionPolicy,
    },
    /// Irreversible operation whose member can refuse after its own side effect requires `Compensable` finality.
    CompensableFinalityRequiredAfterEffect {
        /// Member identifier capable of raising a post-effect refusal.
        member_id: ResolutionStageIdentifier,
        /// Irreversible operation kind planned without `Compensable` finality.
        operation_kind: ResolutionStageOperationKind,
        /// Non-compensable finality mode configured on `plan_parameters`.
        actual_finality_mode: ResolutionStageFinalityMode,
    },
    /// Computed deterministic [`ResolutionStageOutputForm`] is absent from `declaration.emitted_output_forms()`.
    UndeclaredEmittedOutputForm {
        /// Member identifier whose declaration omits `output_form`.
        member_id: ResolutionStageIdentifier,
        /// Computed output form descriptor absent from `emitted_output_forms`.
        output_form: ResolutionStageOutputForm,
    },
}
