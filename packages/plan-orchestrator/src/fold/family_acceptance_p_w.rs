//! Pre-run family acceptance helpers for upstream families `PackageHost` through `Wallet` for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::acceptance::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    accept_package_host,
};
use package_host_port::declaration::{PackageHostInputFormBundle, PackageHostInputSlot};
use pairing_stage_port::acceptance::{
    PairingStageAcceptanceDeps, PairingStageAcceptanceParams, PairingStageAcceptancePayload,
    admit_pairing_stage_composition,
};
use pairing_stage_port::declaration::{PairingInnerCollaborator, PairingStagePlanParams};
use payment_port::acceptance::{
    PaymentAcceptanceDeps, PaymentAcceptanceParams, PaymentAcceptancePayload,
    PaymentStageFinalityWiring, admit_payment_composition,
};
use payment_port::declaration::{CheckedPaymentAmount, PaymentPlanParams};
use platform_paths_port::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use platform_paths_port::declaration::PlatformPathsPlanParameters;
use proof_port::acceptance::{
    DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload,
    accept_delivery_proof_forms,
};
use proof_port::declaration::DeliveryProofStagePlanParams;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use publish_stage_port::acceptance::admit_publish_stage_composition;
use publish_stage_port::declaration::{PublishStageInputForms, PublishStagePlanParams};
use publisher_proof_port::acceptance::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    admit_publisher_proof_composition,
};
use publisher_proof_port::declaration::PublisherProofPlanParams;
use redirect_port::acceptance::{
    RedirectAcceptanceDeps, RedirectAcceptanceParams, accept_redirect,
};
use redirect_port::declaration::{RedirectInputSlotForms, RedirectStagePlanParams};
use resolution_stage_port::acceptance::{
    ResolutionStageAcceptanceParams, admit_resolution_stage_composition,
};
use resolution_stage_port::declaration::{ResolutionStageInputForm, ResolutionStagePlanParameters};
use seed_host_port::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload, accept_seed_host,
};
use seed_host_port::declaration::SeedHostPlanParams;
use sidecar_stage_port::acceptance::{
    SidecarStageAcceptanceDeps, SidecarStageAcceptanceParams, SidecarStageAcceptancePayload,
    accept_sidecar_stage_forms,
};
use sidecar_stage_port::declaration::SidecarStageInputForm;
use signature_port::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    accept_signature_forms,
};
use signature_port::declaration::{SignatureCollaboratorSet, SignatureStagePlanParams};
use storage_port::acceptance::{
    StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload, StorageInputForms,
    accept_storage_forms,
};
use storage_port::declaration::StoragePlanParams;
use submission_port::acceptance::{SubmissionInputFormDescriptors, admit_submission_composition};
use submission_port::declaration::SubmissionPlanParameters;
use transport_port::acceptance::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload, accept_transport_composition,
};
use transport_port::declaration::{TransportHolderScope, TransportStagePlanParams};
use wallet_port::acceptance::{
    AcceptWalletFormsDeps, AcceptWalletFormsParams, AcceptWalletFormsPayload, accept_wallet_forms,
};
use wallet_port::declaration::WalletStagePlanParams;

use crate::declaration_graph::{MemberDeclarationRef, StaticMemberDeclaration};
use crate::error::{CompositionRefusal, OrchestratorFamilyIdentifier, StageId};

use super::family_acceptance::{lift_acceptance_err, missing_decl};
use super::interface_stage_output::FoldedStageOutputForms;

pub(super) fn eval_package_host(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    params: &PackageHostAcceptanceParams,
    input_forms: &PackageHostInputFormBundle,
    offered_single_use_forms: &BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>,
    stage_idempotency_key: Option<StageIdempotencyKey>,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::PackageHost(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_package_host(
        &PackageHostAcceptanceDeps,
        params.clone(),
        PackageHostAcceptancePayload {
            declaration: decl,
            input_forms: *input_forms,
            offered_single_use_forms: offered_single_use_forms.clone(),
            stage_idempotency_key,
        },
    )
    .map(|out| FoldedStageOutputForms::PackageHost(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_pairing_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &PairingStagePlanParams,
    release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    wired_collaborators: &BTreeSet<PairingInnerCollaborator>,
    device_signer_scheme: SignatureSchemeId,
    replay_keying_mode: ReplayKeyingModeIdentifier,
    session_kdf: SuiteKdfIdentifier,
    required_credential_forms: &BTreeSet<CredentialForm>,
    payload: &PairingStageAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::PairingStage(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_pairing_stage_composition(
        &PairingStageAcceptanceDeps,
        PairingStageAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
            release_compatibility_form,
            wired_collaborators: wired_collaborators.clone(),
            device_signer_scheme,
            replay_keying_mode,
            session_kdf,
            required_credential_forms: required_credential_forms.clone(),
        },
        payload.clone(),
    )
    .map(|out| FoldedStageOutputForms::PairingStage(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_payment(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &PaymentPlanParams,
    min_payment_amount: CheckedPaymentAmount,
    max_payment_amount: CheckedPaymentAmount,
    finality_wiring: PaymentStageFinalityWiring,
    payload: &PaymentAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Payment(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_payment_composition(
        &PaymentAcceptanceDeps {},
        PaymentAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
            min_payment_amount,
            max_payment_amount,
            finality_wiring,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Payment(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_platform_paths(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_parameters: &PlatformPathsPlanParameters,
    payload: &PlatformPathsAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::PlatformPaths(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    accept_platform_paths(
        &PlatformPathsAcceptanceDeps {},
        PlatformPathsAcceptanceParams {
            declaration: (**decl).clone(),
            plan_parameters: *plan_parameters,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::PlatformPaths(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_proof(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &DeliveryProofStagePlanParams,
    payload: &DeliveryProofAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Proof(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_delivery_proof_forms(
        &DeliveryProofAcceptanceDeps,
        DeliveryProofAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Proof(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_publish_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::PublishStage(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_publish_stage_composition(decl, plan_params, input_forms)
        .map(|out| FoldedStageOutputForms::PublishStage(Box::new(out)))
        .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_publisher_proof(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &PublisherProofPlanParams,
    payload: &PublisherProofAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::PublisherProof(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_publisher_proof_composition(
        &PublisherProofAcceptanceDeps {},
        PublisherProofAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::PublisherProof(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_redirect(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &RedirectStagePlanParams,
    execution_scope: Option<ExecutionIdempotencyScopeKind>,
    input_forms: &RedirectInputSlotForms,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Redirect(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_redirect(
        &RedirectAcceptanceDeps,
        RedirectAcceptanceParams {
            declaration: decl,
            plan_params: *plan_params,
            execution_scope,
        },
        *input_forms,
    )
    .map(|out| FoldedStageOutputForms::Redirect(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_resolution_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_parameters: &ResolutionStagePlanParameters,
    input_form: &ResolutionStageInputForm,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::ResolutionStage(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
        declaration: decl,
        plan_parameters,
        input_form: *input_form,
    })
    .map(|out| FoldedStageOutputForms::ResolutionStage(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_seed_host(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &SeedHostPlanParams,
    payload: &SeedHostAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::SeedHost(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_seed_host(
        &SeedHostAcceptanceDeps,
        SeedHostAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::SeedHost(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_sidecar_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    params: &SidecarStageAcceptanceParams,
    input_form: &SidecarStageInputForm,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::SidecarStage(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_sidecar_stage_forms(
        &SidecarStageAcceptanceDeps,
        params.clone(),
        SidecarStageAcceptancePayload {
            declaration: decl,
            input_form: *input_form,
        },
    )
    .map(|out| FoldedStageOutputForms::SidecarStage(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_signature(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &SignatureStagePlanParams,
    collaborator_set: SignatureCollaboratorSet,
    payload: &SignatureAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Signature(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_signature_forms(
        &SignatureAcceptanceDeps {},
        SignatureAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
            collaborator_set,
        },
        payload.clone(),
    )
    .map(|out| FoldedStageOutputForms::Signature(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_storage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    params: &StoragePlanParams,
    input_forms: &StorageInputForms,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Storage(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_storage_forms(
        &StorageAcceptanceDeps,
        StorageAcceptanceParams {
            plan_params: *params,
        },
        StorageAcceptancePayload {
            declaration: decl,
            input_forms: *input_forms,
        },
    )
    .map(|out| FoldedStageOutputForms::Storage(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_submission(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &SubmissionPlanParameters,
    input_forms: &SubmissionInputFormDescriptors,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Submission(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_submission_composition(decl, plan_params, *input_forms)
        .map(|out| FoldedStageOutputForms::Submission(Box::new(out)))
        .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_transport(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    holder_scope: Option<&TransportHolderScope>,
    stage_plan_params: &TransportStagePlanParams,
    execution_scope: IdempotencyScopeKind,
    payload: &AcceptTransportCompositionPayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Transport(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_transport_composition(
        &AcceptTransportCompositionDeps {},
        AcceptTransportCompositionParams {
            declaration: (**decl).clone(),
            holder_scope: holder_scope.cloned(),
            stage_plan_params: *stage_plan_params,
            execution_scope,
        },
        payload.clone(),
    )
    .map(|out| FoldedStageOutputForms::Transport(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_wallet(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &WalletStagePlanParams,
    execution_scope: IdempotencyScopeKind,
    payload: &AcceptWalletFormsPayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Wallet(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_wallet_forms(
        &AcceptWalletFormsDeps,
        AcceptWalletFormsParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
            execution_scope,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Wallet(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}
