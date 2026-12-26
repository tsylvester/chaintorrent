//! Deterministic `46`-family `test-support` stage acceptance input and folded output-form fixture helpers for [`super`].

#![allow(clippy::expect_used)]

use discovery_port::declaration::DiscoveryIdentifier;

use crate::declaration_graph::{
    MemberDeclarationRef, build_collected_chain_service_declaration_for_chain,
    build_static_member_declaration_for_selection,
};
use crate::error::{StageIdConstructorParamsOverrides, build_stage_id};
use crate::plan_intake::AdmittedMemberSelection;

use super::family_acceptance::evaluate_stage_acceptance;
use super::interface_stage_input::StageAcceptanceInput;
use super::interface_stage_output::FoldedStageOutputForms;
use super::mock_fixtures_input_a_k as a_k;
use super::mock_fixtures_input_l_w as l_w;

/// Builds a valid deterministic [`StageAcceptanceInput`] matching `selection` across all `46` upstream families.
#[must_use]
pub fn build_stage_acceptance_input_for_selection(
    selection: AdmittedMemberSelection,
) -> StageAcceptanceInput {
    match selection {
        AdmittedMemberSelection::ArtifactVerifier(id) => a_k::build_artifact_verifier(id),
        AdmittedMemberSelection::AtRestCipher(_) => a_k::build_at_rest_cipher(),
        AdmittedMemberSelection::Cas(_) => a_k::build_cas(),
        AdmittedMemberSelection::Chain(chain_id) => a_k::build_chain(chain_id),
        AdmittedMemberSelection::ChainForms(id) => a_k::build_chain_forms(id),
        AdmittedMemberSelection::Cipher(_) => a_k::build_cipher(),
        AdmittedMemberSelection::ClaimStage(_) => a_k::build_claim_stage(),
        AdmittedMemberSelection::ClaimVerifier(_) => a_k::build_claim_verifier(),
        AdmittedMemberSelection::Clock(_) => a_k::build_clock(),
        AdmittedMemberSelection::ConsumptionStage(_) => a_k::build_consumption_stage(),
        AdmittedMemberSelection::CredentialStore(_) => a_k::build_credential_store(),
        AdmittedMemberSelection::Custody(_) => a_k::build_custody(),
        AdmittedMemberSelection::DeliveryStage(_) => a_k::build_delivery_stage(),
        AdmittedMemberSelection::Discovery(id) => a_k::build_discovery(id),
        AdmittedMemberSelection::Entropy(_) => a_k::build_entropy(),
        AdmittedMemberSelection::Envelope(_) => a_k::build_envelope(),
        AdmittedMemberSelection::Filesystem(_) => a_k::build_filesystem(),
        AdmittedMemberSelection::Firewall(_) => a_k::build_firewall(),
        AdmittedMemberSelection::FirstFinderStage(_) => a_k::build_first_finder_stage(),
        AdmittedMemberSelection::Hashing(_) => a_k::build_hashing(),
        AdmittedMemberSelection::IdempotencyStore(_) => a_k::build_idempotency_store(),
        AdmittedMemberSelection::Identity(_) => a_k::build_identity(),
        AdmittedMemberSelection::IdentityStage(_) => a_k::build_identity_stage(),
        AdmittedMemberSelection::Ingest(_) => a_k::build_ingest(),
        AdmittedMemberSelection::InstallStage(_) => a_k::build_install_stage(),
        AdmittedMemberSelection::Ipc(_) => a_k::build_ipc(),
        AdmittedMemberSelection::Kdf(_) => a_k::build_kdf(),
        AdmittedMemberSelection::Kem(_) => a_k::build_kem(),
        AdmittedMemberSelection::Lifecycle(_) => l_w::build_lifecycle(),
        AdmittedMemberSelection::OperatorEscalation(_) => l_w::build_operator_escalation(),
        AdmittedMemberSelection::PackageHost(_) => l_w::build_package_host(),
        AdmittedMemberSelection::PairingStage(_) => l_w::build_pairing_stage(),
        AdmittedMemberSelection::Payment(_) => l_w::build_payment(),
        AdmittedMemberSelection::PlatformPaths(id) => l_w::build_platform_paths(id),
        AdmittedMemberSelection::Proof(_) => l_w::build_proof(),
        AdmittedMemberSelection::PublishStage(_) => l_w::build_publish_stage(),
        AdmittedMemberSelection::PublisherProof(_) => l_w::build_publisher_proof(),
        AdmittedMemberSelection::Redirect(_) => l_w::build_redirect(),
        AdmittedMemberSelection::ResolutionStage(_) => l_w::build_resolution_stage(),
        AdmittedMemberSelection::SeedHost(_) => l_w::build_seed_host(),
        AdmittedMemberSelection::SidecarStage(_) => l_w::build_sidecar_stage(),
        AdmittedMemberSelection::Signature(_) => l_w::build_signature(),
        AdmittedMemberSelection::Storage(_) => l_w::build_storage(),
        AdmittedMemberSelection::Submission(_) => l_w::build_submission(),
        AdmittedMemberSelection::Transport(_) => l_w::build_transport(),
        AdmittedMemberSelection::Wallet(_) => l_w::build_wallet(),
    }
}

/// Builds a valid deterministic [`FoldedStageOutputForms`] matching `selection` across all `46` upstream families.
#[must_use]
pub fn build_folded_stage_output_forms_for_selection(
    selection: AdmittedMemberSelection,
) -> FoldedStageOutputForms {
    if selection == AdmittedMemberSelection::Discovery(DiscoveryIdentifier::SeederMap) {
        return FoldedStageOutputForms::Discovery(Box::new(
            discovery_port::acceptance::build_discovery_accepted_forms(Default::default()),
        ));
    }
    if matches!(selection, AdmittedMemberSelection::Envelope(_)) {
        return FoldedStageOutputForms::Envelope(Box::new(
            envelope_port::declaration::EnvelopeOutputForms::RecipientGenerateKeys(
                envelope_port::declaration::build_recipient_generate_keys_output_forms(
                    Default::default(),
                ),
            ),
        ));
    }
    let effective_selection = if matches!(selection, AdmittedMemberSelection::Firewall(_)) {
        AdmittedMemberSelection::Firewall(firewall_port::declaration::FirewallIdentifier::Linux)
    } else if matches!(selection, AdmittedMemberSelection::Kem(_)) {
        AdmittedMemberSelection::Kem(kem_port::declaration::KemIdentifier::C12MpCat5)
    } else if matches!(selection, AdmittedMemberSelection::Lifecycle(_)) {
        AdmittedMemberSelection::Lifecycle(
            lifecycle_port::declaration::LifecycleIdentifier::Systemd,
        )
    } else if matches!(selection, AdmittedMemberSelection::Payment(_)) {
        AdmittedMemberSelection::Payment(payment_port::declaration::PaymentIdentifier::Native)
    } else if matches!(selection, AdmittedMemberSelection::Proof(_)) {
        AdmittedMemberSelection::Proof(
            proof_port::declaration::DeliveryProofIdentifier::Lnp22VeCat5,
        )
    } else if matches!(selection, AdmittedMemberSelection::PublisherProof(_)) {
        AdmittedMemberSelection::PublisherProof(
            publisher_proof_port::declaration::PublisherProofIdentifier::ALL[0],
        )
    } else if matches!(selection, AdmittedMemberSelection::Signature(_)) {
        AdmittedMemberSelection::Signature(
            signature_port::declaration::SignatureIdentifier::MlDsa87,
        )
    } else if matches!(selection, AdmittedMemberSelection::Wallet(_)) {
        AdmittedMemberSelection::Wallet(wallet_port::declaration::WalletIdentifier::Eip1193)
    } else {
        selection
    };
    let stage_id = build_stage_id(StageIdConstructorParamsOverrides::default());
    let acceptance_input = build_stage_acceptance_input_for_selection(effective_selection);
    if let AdmittedMemberSelection::Chain(chain_id) = effective_selection {
        let collected = build_collected_chain_service_declaration_for_chain(chain_id);
        return evaluate_stage_acceptance(
            &stage_id,
            MemberDeclarationRef::ChainServiceRead(&collected),
            &acceptance_input,
        )
        .expect("default Chain fixture passes upstream accept_chain");
    }
    let static_decl = build_static_member_declaration_for_selection(effective_selection)
        .expect("non-Chain selection has a static declaration");
    evaluate_stage_acceptance(
        &stage_id,
        MemberDeclarationRef::Static(&static_decl),
        &acceptance_input,
    )
    .expect("default static family fixture passes upstream acceptance")
}
