//! Pre-run family acceptance helpers for upstream families `ArtifactVerifier` through `Envelope` for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use artifact_verifier_port::declaration::ArtifactVerifierPlanParams;
use at_rest_cipher_port::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    accept_at_rest_cipher_forms,
};
use at_rest_cipher_port::declaration::AtRestCipherPlanParams;
use cas_port::acceptance::{
    CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, accept_cas_forms,
};
use cas_port::declaration::CasStagePlanParams;
use chain_forms_port::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    accept_chain_forms,
};
use chain_forms_port::declaration::ChainFormsPlanParams;
use chain_port::acceptance::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, accept_chain,
};
use chain_port::declaration::ChainStagePlanParams;
use cipher_port::acceptance::{
    AcceptCipherFormsDeps, AcceptCipherFormsParams, AcceptCipherFormsPayload,
    CipherSuiteExpectations, accept_cipher_forms,
};
use cipher_port::declaration::CipherPlanParams;
use claim_stage_port::acceptance::{
    ClaimStageAcceptancePlanParams, ClaimStageInputForms, admit_claim_stage_composition,
};
use claim_verifier_port::acceptance::{
    ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
    admit_claim_verifier_composition,
};
use claim_verifier_port::declaration::ClaimVerifierPlanParams;
use clock_port::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use clock_port::declaration::ClockStagePlanParams;
use consumption_stage_port::acceptance::{
    ConsumptionStageInputForms, admit_consumption_stage_composition,
};
use consumption_stage_port::declaration::ConsumptionStagePlanParams;
use credential_store_port::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use credential_store_port::declaration::CredentialStoreStagePlanParams;
use custody_port::acceptance::{
    CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload, accept_custody,
};
use custody_port::declaration::CustodyStagePlanParams;
use delivery_stage_port::acceptance::{
    DeliveryStageInputForms, DeliveryStagePlanParams, admit_delivery_stage_composition,
};
use discovery_port::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, SeederMapChainServiceForms, accept_discovery,
};
use discovery_port::declaration::DiscoveryStagePlanParams;
use entropy_port::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use entropy_port::declaration::EntropyPlanParams;
use envelope_port::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use envelope_port::declaration::EnvelopeStagePlanParams;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration_graph::{MemberDeclarationRef, StaticMemberDeclaration};
use crate::error::{CompositionRefusal, OrchestratorFamilyIdentifier, StageId};

use super::family_acceptance::{lift_acceptance_err, missing_decl};
use super::interface_stage_output::FoldedStageOutputForms;

pub(super) fn eval_artifact_verifier(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &ArtifactVerifierPlanParams,
    payload: &ArtifactVerifierAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::ArtifactVerifier(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_artifact_verifier_composition(
        &ArtifactVerifierAcceptanceDeps {},
        ArtifactVerifierAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::ArtifactVerifier(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_at_rest_cipher(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &AtRestCipherPlanParams,
    payload: &AtRestCipherAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::AtRestCipher(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_at_rest_cipher_forms(
        &AtRestCipherAcceptanceDeps,
        AtRestCipherAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::AtRestCipher(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_cas(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &CasStagePlanParams,
    payload: &CasAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Cas(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_cas_forms(
        &CasAcceptanceDeps {},
        CasAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Cas(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_chain(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &ChainStagePlanParams,
    payload: &ChainAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::ChainServiceRead(collected) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_chain(
        &ChainAcceptanceDeps,
        ChainAcceptanceParams {
            declaration: collected.member_declaration().clone(),
            plan_params: plan_params.clone(),
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Chain(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_chain_forms(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &ChainFormsPlanParams,
    payload: &ChainFormsAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::ChainForms(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_chain_forms(
        &ChainFormsAcceptanceDeps,
        ChainFormsAcceptanceParams {
            declaration: **decl,
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::ChainForms(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_cipher(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &CipherPlanParams,
    suite_expectations: Option<CipherSuiteExpectations>,
    payload: &AcceptCipherFormsPayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Cipher(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_cipher_forms(
        &AcceptCipherFormsDeps {},
        AcceptCipherFormsParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
            suite_expectations,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Cipher(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_claim_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &ClaimStageAcceptancePlanParams,
    input_forms: &ClaimStageInputForms,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::ClaimStage(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    admit_claim_stage_composition(decl, plan_params, input_forms)
        .map(|out| FoldedStageOutputForms::ClaimStage(Box::new(out)))
        .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_claim_verifier(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &ClaimVerifierPlanParams,
    bound_signature_schemes: &BTreeSet<SignatureSchemeId>,
    payload: &ClaimVerifierAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::ClaimVerifier(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_claim_verifier_composition(
        &ClaimVerifierAcceptanceDeps {},
        ClaimVerifierAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
            bound_signature_schemes: bound_signature_schemes.clone(),
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::ClaimVerifier(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_clock(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &ClockStagePlanParams,
    payload: &AcceptClockFormsPayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Clock(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_clock_forms(
        &AcceptClockFormsDeps {},
        AcceptClockFormsParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Clock(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_consumption_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &ConsumptionStagePlanParams,
    input_forms: &ConsumptionStageInputForms,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::ConsumptionStage(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_consumption_stage_composition(decl, plan_params, input_forms)
        .map(|out| FoldedStageOutputForms::ConsumptionStage(Box::new(out)))
        .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_credential_store(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &CredentialStoreStagePlanParams,
    payload: &CredentialStoreAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::CredentialStore(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    accept_credential_store(
        &CredentialStoreAcceptanceDeps {},
        CredentialStoreAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: plan_params.clone(),
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::CredentialStore(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_custody(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &CustodyStagePlanParams,
    payload: &CustodyAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Custody(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_custody(
        &CustodyAcceptanceDeps,
        CustodyAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        payload.clone(),
    )
    .map(|out| FoldedStageOutputForms::Custody(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_delivery_stage(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &DeliveryStagePlanParams,
    input_forms: &DeliveryStageInputForms,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::DeliveryStage(decl)) = decl_ref
    else {
        return Err(missing_decl(stage_id, family));
    };
    admit_delivery_stage_composition(decl, plan_params.clone(), input_forms.clone())
        .map(|out| FoldedStageOutputForms::DeliveryStage(Box::new(out)))
        .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_discovery(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    stage_plan_params: &DiscoveryStagePlanParams,
    seeder_map_chain_service: Option<&SeederMapChainServiceForms>,
    payload: &AcceptDiscoveryPayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Discovery(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::SingleMember((**decl).clone()),
            stage_plan_params: stage_plan_params.clone(),
            seeder_map_chain_service: seeder_map_chain_service.cloned(),
        },
        payload.clone(),
    )
    .map(|out| FoldedStageOutputForms::Discovery(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_entropy(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &EntropyPlanParams,
    payload: &EntropyAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Entropy(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_entropy(
        &EntropyAcceptanceDeps,
        EntropyAcceptanceParams {
            declaration: **decl,
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Entropy(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}

pub(super) fn eval_envelope(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    decl_ref: MemberDeclarationRef<'_>,
    plan_params: &EnvelopeStagePlanParams,
    payload: &EnvelopeAcceptancePayload,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let MemberDeclarationRef::Static(StaticMemberDeclaration::Envelope(decl)) = decl_ref else {
        return Err(missing_decl(stage_id, family));
    };
    accept_envelope(
        &EnvelopeAcceptanceDeps,
        EnvelopeAcceptanceParams {
            declaration: (**decl).clone(),
            plan_params: *plan_params,
        },
        *payload,
    )
    .map(|out| FoldedStageOutputForms::Envelope(Box::new(out)))
    .map_err(|err| lift_acceptance_err(stage_id, family, err))
}
