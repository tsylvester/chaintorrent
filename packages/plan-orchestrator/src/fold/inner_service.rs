//! Pre-fold inner service-adapter form expectation checks against collected read-only `chain-port` service declarations for [`super`].

use discovery_port::declaration::DiscoveryInnerServiceExpectation;

use crate::declaration_graph::{
    DeclarationCollectionEnvelope, MemberDeclarationRef, StaticMemberDeclaration,
};
use crate::error::{
    CompositionRefusal, OrchestratorFamilyIdentifier, StageId,
    ValidatedFoldCompositionRefusalDetail, ValidatedFoldCompositionRefusalParams,
};
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::StageFoldSpec;
use super::interface_stage_input::StageAcceptanceInput;

fn inner_mismatch(stage_id: &StageId, family: OrchestratorFamilyIdentifier) -> CompositionRefusal {
    CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
        detail: ValidatedFoldCompositionRefusalDetail::InnerServiceExpectationMismatch {
            stage_id: stage_id.clone(),
            family,
            inner_family: OrchestratorFamilyIdentifier::Chain,
        },
    })
}

pub(super) fn verify_inner_service_expectations(
    stage_id: &StageId,
    selection: AdmittedMemberSelection,
    decl_ref: MemberDeclarationRef<'_>,
    stage_spec: &StageFoldSpec,
    envelope: &DeclarationCollectionEnvelope,
) -> Result<(), CompositionRefusal> {
    let family = selection.family();

    // (a) DiscoveryDeclaration with SeederMapChainLocators
    if let MemberDeclarationRef::Static(StaticMemberDeclaration::Discovery(disc_decl)) = decl_ref
        && let DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) =
            disc_decl.inner_service_expectation()
    {
        let inner_chains: Vec<_> = envelope
            .acyclic_graph()
            .inner_selections_by_member()
            .get(&selection)
            .into_iter()
            .flatten()
            .filter_map(|m| {
                if let AdmittedMemberSelection::Chain(cid) = *m {
                    Some(cid)
                } else {
                    None
                }
            })
            .collect();
        if inner_chains.is_empty() {
            return Err(inner_mismatch(stage_id, family));
        }
        let mut matched_any = false;
        for chain_id in inner_chains {
            let Some(collected) = envelope.chain_service_declaration(chain_id) else {
                return Err(inner_mismatch(stage_id, family));
            };
            let collected_deploy_form = collected
                .member_declaration()
                .deployment_id_allocation_form();
            if expectation.deployment_id_form() != collected_deploy_form {
                return Err(inner_mismatch(stage_id, family));
            }
            if let StageAcceptanceInput::Discovery {
                seeder_map_chain_service: Some(chain_forms),
                ..
            } = &stage_spec.acceptance_input
                && chain_forms.deployment_id_form != collected_deploy_form
            {
                return Err(inner_mismatch(stage_id, family));
            }
            matched_any = true;
        }
        if !matched_any {
            return Err(inner_mismatch(stage_id, family));
        }
    }

    // (b) Explicit StageInnerChainExpectation
    if let Some(exp) = &stage_spec.inner_chain_expectation {
        let Some(collected) = envelope.chain_service_declaration(exp.target_chain()) else {
            return Err(inner_mismatch(stage_id, family));
        };
        let caps = collected.service_capabilities();
        let member_decl = collected.member_declaration();
        for &vf in exp.expected_verifier_forms() {
            if !caps.admits_verifier_form(vf) {
                return Err(inner_mismatch(stage_id, family));
            }
        }
        for &ct in exp.expected_content_terms_forms() {
            if !caps.admits_content_terms_form(ct) {
                return Err(inner_mismatch(stage_id, family));
            }
        }
        for &pa in exp.expected_payment_asset_forms() {
            if !caps.admits_payment_asset_form(pa) {
                return Err(inner_mismatch(stage_id, family));
            }
        }
        if let Some(hc_policy) = exp.expected_hash_card_policy()
            && !caps.admits_hash_card_form(hc_policy.hash_card_form, hc_policy.is_priced)
        {
            return Err(inner_mismatch(stage_id, family));
        }
        if let Some(tls_form) = exp.expected_tls_profile_form()
            && caps.tls_profile_form() != tls_form
        {
            return Err(inner_mismatch(stage_id, family));
        }
        if let Some(min_quorum) = exp.minimum_quorum_endpoints()
            && caps.quorum_endpoint_count() < min_quorum
        {
            return Err(inner_mismatch(stage_id, family));
        }
        if let Some(deploy_form) = exp.expected_deployment_id_form()
            && member_decl.deployment_id_allocation_form() != deploy_form
        {
            return Err(inner_mismatch(stage_id, family));
        }
    }

    Ok(())
}
