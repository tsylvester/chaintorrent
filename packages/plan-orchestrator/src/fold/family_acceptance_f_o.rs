//! Pre-run family acceptance helpers for upstream families `Filesystem` through `OperatorEscalation` for [`super`].

use filesystem_port::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
    accept_filesystem_stage,
};
use filesystem_port::declaration::FilesystemStagePlanParams;
use firewall_port::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, admit_firewall_composition,
};
use firewall_port::declaration::FirewallStagePlanParams;
use first_finder_stage_port::acceptance::{
    FirstFinderStageAcceptanceParams, FirstFinderStageCollaboratorSet,
    FirstFinderStageFinalityWiring, FirstFinderStageInputFormBundle,
    admit_first_finder_stage_composition,
};
use first_finder_stage_port::declaration::FirstFinderStagePlanParameters;
use hashing_port::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use hashing_port::declaration::HashingStagePlanParams;
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, accept_idempotency_store_forms,
};
use idempotency_store_port::declaration::IdempotencyStorePlanParams;
use identity_port::acceptance::{
    IdentityAcceptanceDeps, IdentityAcceptanceParams, IdentityAcceptancePayload,
    admit_identity_composition,
};
use identity_port::declaration::IdentityPlanParams;
use identity_stage_port::acceptance::{
    IdentityStageAcceptanceParams, admit_identity_stage_composition,
};
use identity_stage_port::declaration::{IdentityStageInputFormBundle, IdentityStagePlanParameters};
use ingest_port::acceptance::{
    IngestAcceptanceDeps, IngestAcceptanceParams, IngestAcceptancePayload, admit_ingest_composition,
};
use ingest_port::declaration::IngestStagePlanParams;
use install_stage_port::acceptance::{
    InstallStageAcceptancePlanParams, InstallStageInputForms, admit_install_stage_composition,
};
use ipc_port::acceptance::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, accept_ipc_forms,
};
use ipc_port::declaration::IpcPlanParameters;
use kdf_port::acceptance::{
    KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, KdfSuitePosture, accept_kdf,
};
use kdf_port::declaration::KdfPlanParams;
use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, KemSuiteExpectations,
    accept_kem_forms,
};
use kem_port::declaration::KemStagePlanParams;
use lifecycle_port::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    accept_lifecycle,
};
use lifecycle_port::declaration::LifecycleStagePlanParams;
use operator_escalation_port::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, accept_operator_escalation,
};
use operator_escalation_port::declaration::{
    OperatorEscalationFinalityMode, OperatorEscalationPlanParams,
};
use protocol_products::swarm_locators::PeerIpReachability;

use crate::declaration_graph::{MemberDeclarationRef, StaticMemberDeclaration};
use crate::error::{CompositionRefusal, OrchestratorFamilyIdentifier, StageId};

use super::family_acceptance::{lift_acceptance_err, missing_decl};
use super::interface_stage_output::FoldedStageOutputForms;

pub(super) fn eval_filesystem(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &FilesystemStagePlanParams,
    payload: &AcceptFilesystemStagePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Filesystem(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_filesystem_stage(
        &AcceptFilesystemStageDeps,
        AcceptFilesystemStageParams {
            declaration: decl,
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Filesystem(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_firewall(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &FirewallStagePlanParams,
    check_mode: FirewallAcceptanceMode,
    required_reachability: Option<PeerIpReachability>,
    payload: &FirewallAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Firewall(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_firewall_composition(
        &FirewallAcceptanceDeps,
        FirewallAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
            check_mode,
            required_reachability,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Firewall(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_first_finder_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_parameters: &FirstFinderStagePlanParameters,
    input_forms: &FirstFinderStageInputFormBundle,
    collaborators: &FirstFinderStageCollaboratorSet,
    finality_wiring: FirstFinderStageFinalityWiring,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::FirstFinderStage(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams {
        declaration: decl,
        plan_parameters: *plan_parameters,
        input_forms: *input_forms,
        collaborators: collaborators.clone(),
        finality_wiring,
    })
    .map(|out| FoldedStageOutputForms::FirstFinderStage(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_hashing(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    stage_params: &HashingStagePlanParams,
    payload: &HashingAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Hashing(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_hashing_forms(
        &HashingAcceptanceDeps,
        HashingAcceptanceParams {
            member_declaration: (**decl).clone(),
            stage_params: stage_params.clone(),
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Hashing(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_idempotency_store(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &IdempotencyStorePlanParams,
    payload: &IdempotencyStoreAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::IdempotencyStore(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
        },
        payload.clone(),
    )
    .map(|out| FoldedStageOutputForms::IdempotencyStore(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_identity(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &IdentityPlanParams,
    payload: &IdentityAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Identity(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_identity_composition(
        &IdentityAcceptanceDeps {},
        IdentityAcceptanceParams {
            declaration: decl,
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Identity(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_identity_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &IdentityStagePlanParameters,
    input_forms: &IdentityStageInputFormBundle,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::IdentityStage(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_identity_stage_composition(IdentityStageAcceptanceParams {
        declaration: decl,
        plan_params,
        input_forms: *input_forms,
    })
    .map(|out| FoldedStageOutputForms::IdentityStage(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_ingest(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &IngestStagePlanParams,
    payload: &IngestAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Ingest(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_ingest_composition(
        &IngestAcceptanceDeps {},
        IngestAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        payload.clone(),
    )
    .map(|out| FoldedStageOutputForms::Ingest(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_install_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &InstallStageAcceptancePlanParams,
    input_forms: &InstallStageInputForms,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::InstallStage(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_install_stage_composition(decl, plan_params.clone(), input_forms.clone())
        .map(|out| FoldedStageOutputForms::InstallStage(Box::new(out)))
        .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_ipc(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_parameters: &IpcPlanParameters,
    payload: &IpcAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Ipc(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_ipc_forms(
        &IpcAcceptanceDeps,
        IpcAcceptanceParams {
            selected_member: decl.member_id(),
            declaration: (**decl).clone(),
            plan_params: plan_parameters.clone(),
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Ipc(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_kdf(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &KdfPlanParams,
    suite_posture: Option<KdfSuitePosture>,
    payload: &KdfAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Kdf(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_kdf(
        &KdfAcceptanceDeps,
        KdfAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
            suite_posture,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Kdf(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_kem(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &KemStagePlanParams,
    suite_expectations: Option<KemSuiteExpectations>,
    payload: &KemAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Kem(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_kem_forms(
        &KemAcceptanceDeps {},
        KemAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
            suite_expectations,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Kem(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_lifecycle(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &LifecycleStagePlanParams,
    payload: &LifecycleAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Lifecycle(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_lifecycle(
        &LifecycleAcceptanceDeps,
        LifecycleAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Lifecycle(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_operator_escalation(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: OperatorEscalationPlanParams,
    stage_expected_finality: OperatorEscalationFinalityMode,
    finality_order_context: EscalationFinalityOrderContext,
    repetition_policy: EscalationStageRepetitionPolicy,
    payload: &OperatorEscalationAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::OperatorEscalation(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    accept_operator_escalation(
        &OperatorEscalationAcceptanceDeps,
        OperatorEscalationAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params,
            stage_expected_finality,
            finality_order_context,
            repetition_policy,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::OperatorEscalation(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}
