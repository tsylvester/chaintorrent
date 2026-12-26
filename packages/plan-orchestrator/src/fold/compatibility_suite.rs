//! Immutable [`protocol_products::compatibility_suite`] alignment verification across suite-participating families (`IC-05`, `IC-09`) for [`super`].

use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::ledger_views::ChainIdentifier;
use consumption_stage_port::acceptance::ConsumptionStageInputForms;
use envelope_port::declaration::EnvelopeChannelRole;
use kdf_port::declaration::KdfIdentifier;
use kem_port::declaration::KemCollaboratorProfile;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use resolution_stage_port::declaration::ResolutionStageInputForm;

use crate::declaration_graph::{MemberDeclarationRef, StaticMemberDeclaration};
use crate::error::{
    CompositionRefusal, OrchestratorFamilyIdentifier, StageId,
    ValidatedFoldCompositionRefusalDetail, ValidatedFoldCompositionRefusalParams,
};
use crate::plan_intake::AdmittedPlanCompatibilityBinding;

use super::interface_stage_input::StageAcceptanceInput;
use super::interface_stage_output::FoldedStageOutputForms;

fn suite_mismatch(stage_id: &StageId, family: OrchestratorFamilyIdentifier) -> CompositionRefusal {
    CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
        detail: ValidatedFoldCompositionRefusalDetail::CompatibilitySuiteMismatch {
            stage_id: stage_id.clone(),
            family,
        },
    })
}

const fn chain_forms_to_suite(id: ChainFormsIdentifier) -> SuiteChainFormsIdentifier {
    match id {
        ChainFormsIdentifier::Evm => SuiteChainFormsIdentifier::Evm,
        ChainFormsIdentifier::Pq => SuiteChainFormsIdentifier::ChainPq,
    }
}

const fn caip2_to_suite(ns: Caip2ChainNamespace) -> SuiteChainFormsIdentifier {
    match ns {
        Caip2ChainNamespace::Eip155 => SuiteChainFormsIdentifier::Evm,
        Caip2ChainNamespace::ChainPq => SuiteChainFormsIdentifier::ChainPq,
    }
}

const fn kdf_member_to_suite(id: KdfIdentifier) -> SuiteKdfIdentifier {
    match id {
        KdfIdentifier::Kmac256 => SuiteKdfIdentifier::Kmac256,
        KdfIdentifier::Blake3Keyed => SuiteKdfIdentifier::Blake3Keyed,
    }
}

pub(super) fn verify_compatibility_suite_alignment(
    stage_id: &StageId,
    family: OrchestratorFamilyIdentifier,
    suite: AdmittedPlanCompatibilityBinding,
    decl_ref: MemberDeclarationRef<'_>,
    acceptance_input: &StageAcceptanceInput,
    accepted_output: &FoldedStageOutputForms,
) -> Result<(), CompositionRefusal> {
    let release_form = suite.release_binding.release_set_form();
    let statement_form = suite.release_binding.statement_form();

    match accepted_output {
        FoldedStageOutputForms::Kem(_) => {
            if let MemberDeclarationRef::Static(StaticMemberDeclaration::Kem(decl)) = decl_ref {
                let id = decl.identifier();
                if id.kem_construction() != suite.kem
                    || id.compatibility_statement_form() != statement_form
                    || !id.admits_suite_kdf(suite.kdf)
                    || !suite
                        .chain_forms
                        .admits_capability_choice(id.capability_choice())
                {
                    return Err(suite_mismatch(stage_id, family));
                }
                let collab_ok = match id.collaborator_profile() {
                    KemCollaboratorProfile::LatticeXofOnly => {
                        suite.release_binding.hash_to_scalar().is_none()
                            && suite.release_binding.target_group_encoding().is_none()
                    }
                    KemCollaboratorProfile::DualCombiner {
                        hash_to_scalar,
                        target_group_encoding,
                    }
                    | KemCollaboratorProfile::ClassicalPairing {
                        hash_to_scalar,
                        target_group_encoding,
                    } => {
                        suite.release_binding.hash_to_scalar() == Some(hash_to_scalar)
                            && suite.release_binding.target_group_encoding()
                                == Some(target_group_encoding)
                    }
                };
                if !collab_ok {
                    return Err(suite_mismatch(stage_id, family));
                }
            }
        }
        FoldedStageOutputForms::Envelope(_) => {
            if let MemberDeclarationRef::Static(StaticMemberDeclaration::Envelope(decl)) = decl_ref
                && decl.channel_role() == EnvelopeChannelRole::RecipientDelivery
                && (!suite
                    .envelope
                    .admits_envelope_algebra(decl.envelope_algebra())
                    || !decl.admitted_chain_forms().contains(&suite.chain_forms))
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::Proof(_) => {
            if let MemberDeclarationRef::Static(StaticMemberDeclaration::Proof(decl)) = decl_ref {
                let id = decl.identifier();
                if id.proof_construction() != suite.proof
                    || id.compatibility_statement_form() != statement_form
                    || id.kem_construction() != suite.kem
                    || id.envelope_construction() != suite.envelope
                    || !decl.admits_chain_forms(suite.chain_forms)
                    || id.hash_to_scalar() != suite.release_binding.hash_to_scalar()
                    || id.target_group_encoding() != suite.release_binding.target_group_encoding()
                {
                    return Err(suite_mismatch(stage_id, family));
                }
            }
        }
        FoldedStageOutputForms::ChainForms(_) => {
            if let MemberDeclarationRef::Static(StaticMemberDeclaration::ChainForms(decl)) =
                decl_ref
                && chain_forms_to_suite(decl.identifier) != suite.chain_forms
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::Chain(_) => {
            if let MemberDeclarationRef::ChainServiceRead(collected) = decl_ref {
                let chain_id = collected.chain_identifier();
                if chain_forms_to_suite(chain_id.chain_forms_identifier()) != suite.chain_forms {
                    return Err(suite_mismatch(stage_id, family));
                }
                if chain_id == ChainIdentifier::Base
                    && release_form == ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
                {
                    return Err(suite_mismatch(stage_id, family));
                }
            }
        }
        FoldedStageOutputForms::Cipher(_) => {
            if let MemberDeclarationRef::Static(StaticMemberDeclaration::Cipher(decl)) = decl_ref
                && decl.suite_payload_cipher() != suite.payload_cipher
            {
                return Err(suite_mismatch(stage_id, family));
            }
            if let StageAcceptanceInput::Cipher { payload, .. } = acceptance_input
                && payload.piece_geometry_form.wire_encoding()
                    != suite.canonical_codec.to_piece_geometry_wire_encoding()
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::Kdf(_) => {
            if let MemberDeclarationRef::Static(StaticMemberDeclaration::Kdf(decl)) = decl_ref {
                let member_kdf = kdf_member_to_suite(decl.member());
                if member_kdf != suite.kdf
                    || (statement_form.uses_lattice_algebra()
                        && !member_kdf.is_option_h1_post_quantum_capable())
                {
                    return Err(suite_mismatch(stage_id, family));
                }
            }
        }
        FoldedStageOutputForms::SidecarStage(out) => {
            if out.resolved_suite_kem != suite.kem
                || out.resolved_suite_kdf != suite.kdf
                || out.resolved_payload_cipher != suite.payload_cipher
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::DeliveryStage(out) => {
            if out.release_form != release_form
                || out.compatibility_statement_form != statement_form
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::FirstFinderStage(out) => {
            if out.compatibility_statement_form() != statement_form {
                return Err(suite_mismatch(stage_id, family));
            }
            if let StageAcceptanceInput::FirstFinderStage {
                plan_parameters, ..
            } = acceptance_input
                && plan_parameters.chain_forms() != suite.chain_forms
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::ClaimStage(out) => {
            if out.release_form != release_form
                || caip2_to_suite(out.caip2_namespace) != suite.chain_forms
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::PublishStage(_) => {
            if let StageAcceptanceInput::PublishStage { plan_params, .. } = acceptance_input
                && (plan_params.compatibility_statement_form() != statement_form
                    || caip2_to_suite(plan_params.chain_namespace()) != suite.chain_forms
                    || plan_params.key_hierarchy_form().kdf_suite() != suite.kdf)
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::ConsumptionStage(_) => {
            if let StageAcceptanceInput::ConsumptionStage { input_forms, .. } = acceptance_input
                && let ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(unwrap) =
                    input_forms.as_ref()
                && (unwrap.release_set_form != release_form
                    || unwrap.compatibility_statement_form != statement_form)
            {
                return Err(suite_mismatch(stage_id, family));
            }
        }
        FoldedStageOutputForms::ResolutionStage(_) => {
            if let StageAcceptanceInput::ResolutionStage {
                plan_parameters,
                input_form,
            } = acceptance_input
            {
                if let Some(admitted) = plan_parameters.admitted_release_set_form()
                    && admitted != release_form
                {
                    return Err(suite_mismatch(stage_id, family));
                }
                if let ResolutionStageInputForm::ResolvePackageHedged {
                    statement_form: hedged_stmt,
                    principal_form,
                    ..
                } = *input_form.as_ref()
                    && (hedged_stmt != statement_form
                        || principal_form != suite.chain_forms.principal_form())
                {
                    return Err(suite_mismatch(stage_id, family));
                }
            }
        }
        // Remaining 32 non-suite-participating families
        FoldedStageOutputForms::ArtifactVerifier(_)
        | FoldedStageOutputForms::AtRestCipher(_)
        | FoldedStageOutputForms::Cas(_)
        | FoldedStageOutputForms::ClaimVerifier(_)
        | FoldedStageOutputForms::Clock(_)
        | FoldedStageOutputForms::CredentialStore(_)
        | FoldedStageOutputForms::Custody(_)
        | FoldedStageOutputForms::Discovery(_)
        | FoldedStageOutputForms::Entropy(_)
        | FoldedStageOutputForms::Filesystem(_)
        | FoldedStageOutputForms::Firewall(_)
        | FoldedStageOutputForms::Hashing(_)
        | FoldedStageOutputForms::IdempotencyStore(_)
        | FoldedStageOutputForms::Identity(_)
        | FoldedStageOutputForms::IdentityStage(_)
        | FoldedStageOutputForms::Ingest(_)
        | FoldedStageOutputForms::InstallStage(_)
        | FoldedStageOutputForms::Ipc(_)
        | FoldedStageOutputForms::Lifecycle(_)
        | FoldedStageOutputForms::OperatorEscalation(_)
        | FoldedStageOutputForms::PackageHost(_)
        | FoldedStageOutputForms::PairingStage(_)
        | FoldedStageOutputForms::Payment(_)
        | FoldedStageOutputForms::PlatformPaths(_)
        | FoldedStageOutputForms::PublisherProof(_)
        | FoldedStageOutputForms::Redirect(_)
        | FoldedStageOutputForms::SeedHost(_)
        | FoldedStageOutputForms::Signature(_)
        | FoldedStageOutputForms::Storage(_)
        | FoldedStageOutputForms::Submission(_)
        | FoldedStageOutputForms::Transport(_)
        | FoldedStageOutputForms::Wallet(_) => {}
    }

    Ok(())
}
