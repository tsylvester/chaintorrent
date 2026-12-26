//! Exhaustive `46`-family pre-run acceptance dispatch preserving each upstream `*CompositionRefusal` unchanged for typed downcasting for [`super`].

use crate::declaration_graph::MemberDeclarationRef;
use crate::error::{
    CompositionRefusal, FamilyAcceptanceRefusalParams, OrchestratorFamilyIdentifier, StageId,
    ValidatedFoldCompositionRefusalDetail, ValidatedFoldCompositionRefusalParams,
};

use super::family_acceptance_a_e as a_e;
use super::family_acceptance_f_o as f_o;
use super::family_acceptance_p_w as p_w;
use super::interface_stage_input::StageAcceptanceInput;
use super::interface_stage_output::FoldedStageOutputForms;

pub(super) fn lift_acceptance_err<E: std::error::Error + Send + Sync + 'static>(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    err: E,
) -> CompositionRefusal {
    CompositionRefusal::from_family_acceptance(FamilyAcceptanceRefusalParams {
        stage_id: stage_id.clone(),
        family,
        acceptance_source: Box::new(err),
    })
}

pub(super) fn missing_decl(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
) -> CompositionRefusal {
    CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
        detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
            stage_id: stage_id.clone(),
            family,
        },
    })
}

pub(super) fn evaluate_stage_acceptance(
    stage_id: &StageId,
    decl_ref: MemberDeclarationRef<'_>,
    acceptance_input: &StageAcceptanceInput,
) -> Result<FoldedStageOutputForms, CompositionRefusal> {
    let family = acceptance_input.family();
    match acceptance_input {
        StageAcceptanceInput::ArtifactVerifier {
            plan_params,
            payload,
        } => a_e::eval_artifact_verifier(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::AtRestCipher {
            plan_params,
            payload,
        } => a_e::eval_at_rest_cipher(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Cas {
            plan_params,
            payload,
        } => a_e::eval_cas(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Chain {
            plan_params,
            payload,
        } => a_e::eval_chain(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::ChainForms {
            plan_params,
            payload,
        } => a_e::eval_chain_forms(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Cipher {
            plan_params,
            suite_expectations,
            payload,
        } => a_e::eval_cipher(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *suite_expectations,
            payload,
        ),
        StageAcceptanceInput::ClaimStage {
            plan_params,
            input_forms,
        } => a_e::eval_claim_stage(stage_id, family, decl_ref, plan_params, input_forms),
        StageAcceptanceInput::ClaimVerifier {
            plan_params,
            bound_signature_schemes,
            payload,
        } => a_e::eval_claim_verifier(
            stage_id,
            family,
            decl_ref,
            plan_params,
            bound_signature_schemes,
            payload,
        ),
        StageAcceptanceInput::Clock {
            plan_params,
            payload,
        } => a_e::eval_clock(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::ConsumptionStage {
            plan_params,
            input_forms,
        } => a_e::eval_consumption_stage(stage_id, family, decl_ref, plan_params, input_forms),
        StageAcceptanceInput::CredentialStore {
            plan_params,
            payload,
        } => a_e::eval_credential_store(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Custody {
            plan_params,
            payload,
        } => a_e::eval_custody(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::DeliveryStage {
            plan_params,
            input_forms,
        } => a_e::eval_delivery_stage(stage_id, family, decl_ref, plan_params, input_forms),
        StageAcceptanceInput::Discovery {
            stage_plan_params,
            seeder_map_chain_service,
            payload,
        } => a_e::eval_discovery(
            stage_id,
            family,
            decl_ref,
            stage_plan_params,
            seeder_map_chain_service.as_deref(),
            payload,
        ),
        StageAcceptanceInput::Entropy {
            plan_params,
            payload,
        } => a_e::eval_entropy(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Envelope {
            plan_params,
            payload,
        } => a_e::eval_envelope(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Filesystem {
            plan_params,
            payload,
        } => f_o::eval_filesystem(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Firewall {
            plan_params,
            check_mode,
            required_reachability,
            payload,
        } => f_o::eval_firewall(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *check_mode,
            *required_reachability,
            payload,
        ),
        StageAcceptanceInput::FirstFinderStage {
            plan_parameters,
            input_forms,
            collaborators,
            finality_wiring,
        } => f_o::eval_first_finder_stage(
            stage_id,
            family,
            decl_ref,
            plan_parameters,
            input_forms,
            collaborators,
            *finality_wiring,
        ),
        StageAcceptanceInput::Hashing {
            stage_params,
            payload,
        } => f_o::eval_hashing(stage_id, family, decl_ref, stage_params, payload),
        StageAcceptanceInput::IdempotencyStore {
            plan_params,
            payload,
        } => f_o::eval_idempotency_store(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Identity {
            plan_params,
            payload,
        } => f_o::eval_identity(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::IdentityStage {
            plan_params,
            input_forms,
        } => f_o::eval_identity_stage(stage_id, family, decl_ref, plan_params, input_forms),
        StageAcceptanceInput::Ingest {
            plan_params,
            payload,
        } => f_o::eval_ingest(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::InstallStage {
            plan_params,
            input_forms,
        } => f_o::eval_install_stage(stage_id, family, decl_ref, plan_params, input_forms),
        StageAcceptanceInput::Ipc {
            plan_parameters,
            payload,
        } => f_o::eval_ipc(stage_id, family, decl_ref, plan_parameters, payload),
        StageAcceptanceInput::Kdf {
            plan_params,
            suite_posture,
            payload,
        } => f_o::eval_kdf(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *suite_posture,
            payload,
        ),
        StageAcceptanceInput::Kem {
            plan_params,
            suite_expectations,
            payload,
        } => f_o::eval_kem(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *suite_expectations,
            payload,
        ),
        StageAcceptanceInput::Lifecycle {
            plan_params,
            payload,
        } => f_o::eval_lifecycle(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::OperatorEscalation {
            plan_params,
            stage_expected_finality,
            finality_order_context,
            repetition_policy,
            payload,
        } => f_o::eval_operator_escalation(
            stage_id,
            family,
            decl_ref,
            *plan_params,
            *stage_expected_finality,
            *finality_order_context,
            *repetition_policy,
            payload,
        ),
        StageAcceptanceInput::PackageHost {
            params,
            input_forms,
            offered_single_use_forms,
            stage_idempotency_key,
        } => p_w::eval_package_host(
            stage_id,
            family,
            decl_ref,
            params,
            input_forms,
            offered_single_use_forms,
            stage_idempotency_key.as_ref().map(|boxed| **boxed),
        ),
        StageAcceptanceInput::PairingStage {
            plan_params,
            release_compatibility_form,
            wired_collaborators,
            device_signer_scheme,
            replay_keying_mode,
            session_kdf,
            required_credential_forms,
            payload,
        } => p_w::eval_pairing_stage(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *release_compatibility_form,
            wired_collaborators,
            *device_signer_scheme,
            *replay_keying_mode,
            *session_kdf,
            required_credential_forms,
            payload,
        ),
        StageAcceptanceInput::Payment {
            plan_params,
            min_payment_amount,
            max_payment_amount,
            finality_wiring,
            payload,
        } => p_w::eval_payment(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *min_payment_amount,
            *max_payment_amount,
            *finality_wiring,
            payload,
        ),
        StageAcceptanceInput::PlatformPaths {
            plan_parameters,
            payload,
        } => p_w::eval_platform_paths(stage_id, family, decl_ref, plan_parameters, payload),
        StageAcceptanceInput::Proof {
            plan_params,
            payload,
        } => p_w::eval_proof(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::PublishStage {
            plan_params,
            input_forms,
        } => p_w::eval_publish_stage(stage_id, family, decl_ref, plan_params, input_forms),
        StageAcceptanceInput::PublisherProof {
            plan_params,
            payload,
        } => p_w::eval_publisher_proof(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::Redirect {
            plan_params,
            execution_scope,
            input_forms,
        } => p_w::eval_redirect(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *execution_scope,
            input_forms,
        ),
        StageAcceptanceInput::ResolutionStage {
            plan_parameters,
            input_form,
        } => p_w::eval_resolution_stage(stage_id, family, decl_ref, plan_parameters, input_form),
        StageAcceptanceInput::SeedHost {
            plan_params,
            payload,
        } => p_w::eval_seed_host(stage_id, family, decl_ref, plan_params, payload),
        StageAcceptanceInput::SidecarStage { params, input_form } => {
            p_w::eval_sidecar_stage(stage_id, family, decl_ref, params, input_form)
        }
        StageAcceptanceInput::Signature {
            plan_params,
            collaborator_set,
            payload,
        } => p_w::eval_signature(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *collaborator_set,
            payload,
        ),
        StageAcceptanceInput::Storage {
            params,
            input_forms,
        } => p_w::eval_storage(stage_id, family, decl_ref, params, input_forms),
        StageAcceptanceInput::Submission {
            plan_params,
            input_forms,
        } => p_w::eval_submission(stage_id, family, decl_ref, plan_params, input_forms),
        StageAcceptanceInput::Transport {
            holder_scope,
            stage_plan_params,
            execution_scope,
            payload,
        } => p_w::eval_transport(
            stage_id,
            family,
            decl_ref,
            holder_scope.as_deref(),
            stage_plan_params,
            *execution_scope,
            payload,
        ),
        StageAcceptanceInput::Wallet {
            plan_params,
            execution_scope,
            payload,
        } => p_w::eval_wallet(
            stage_id,
            family,
            decl_ref,
            plan_params,
            *execution_scope,
            payload,
        ),
    }
}
