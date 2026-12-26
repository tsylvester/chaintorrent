//! Deterministic `test-support` [`StageAcceptanceInput`] fixture helpers for families `ArtifactVerifier` through `Kem` for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use artifact_verifier_port::acceptance::{
    ArtifactVerifierAcceptancePayloadOverrides, build_artifact_verifier_acceptance_payload,
};
use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierIdentifier,
    ArtifactVerifierInputFormsOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleFormDescriptor, build_artifact_verifier_input_forms,
    build_artifact_verifier_plan_params,
};
use at_rest_cipher_port::acceptance::build_at_rest_cipher_acceptance_payload;
use at_rest_cipher_port::declaration::build_at_rest_cipher_plan_params;
use cas_port::acceptance::build_cas_acceptance_payload;
use cas_port::declaration::build_cas_stage_plan_params;
use chain_forms_port::acceptance::{
    ChainFormsAcceptancePayloadOverrides, ChainFormsSingleUseInspection,
    build_chain_forms_acceptance_payload,
};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationInputForms, ChainFormsPlanConstructorParams,
    ChainFormsPlanParams, ChainIdentityInputForms, ChainWordLayout, ContentTermsFormExpectation,
    EvmIdentityInputForms, HashCardFormExpectation, PaymentAssetFormExpectation,
    PqIdentityInputForms,
};
use chain_port::acceptance::{ChainAcceptancePayloadOverrides, build_chain_acceptance_payload};
use chain_port::declaration::{
    ChainInputForms, ChainStagePlanParamsOverrides, ReadServiceDeclarationInputForms,
    build_chain_stage_plan_params,
};
use chain_port::ledger_views::ChainIdentifier;
use cipher_port::acceptance::build_accept_cipher_forms_payload;
use cipher_port::declaration::build_cipher_plan_params;
use claim_stage_port::acceptance::{
    build_claim_stage_acceptance_plan_params, build_claim_stage_input_forms,
};
use claim_verifier_port::acceptance::build_claim_verifier_acceptance_payload;
use claim_verifier_port::declaration::build_claim_verifier_plan_params;
use clock_port::acceptance::build_accept_clock_forms_payload;
use clock_port::declaration::build_clock_stage_plan_params;
use consumption_stage_port::acceptance::{
    ConsumptionStageInputForms, build_unwrap_and_decrypt_group_input_forms,
};
use consumption_stage_port::declaration::build_consumption_stage_plan_params;
use credential_store_port::acceptance::build_credential_store_acceptance_payload;
use credential_store_port::declaration::build_credential_store_stage_plan_params;
use custody_port::acceptance::build_custody_acceptance_payload;
use custody_port::declaration::build_custody_stage_plan_params;
use delivery_stage_port::acceptance::{
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};
use discovery_port::acceptance::{
    build_accept_discovery_payload, build_seeder_map_chain_service_forms,
};
use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryStagePlanParamsOverrides, build_discovery_stage_plan_params,
};
use entropy_port::acceptance::build_entropy_acceptance_payload;
use entropy_port::declaration::build_entropy_plan_params;
use envelope_port::acceptance::{
    build_envelope_acceptance_params, build_envelope_acceptance_payload,
};
use filesystem_port::acceptance::build_accept_filesystem_stage_payload;
use filesystem_port::declaration::build_filesystem_stage_plan_params;
use firewall_port::acceptance::{FirewallAcceptanceMode, build_firewall_acceptance_payload};
use firewall_port::declaration::build_firewall_stage_plan_params;
use first_finder_stage_port::acceptance::{
    FirstFinderStageCollaboratorSet, build_first_finder_stage_finality_wiring,
    build_first_finder_stage_input_form_bundle,
};
use first_finder_stage_port::declaration::build_first_finder_stage_plan_parameters;
use hashing_port::acceptance::build_hashing_acceptance_payload;
use hashing_port::declaration::build_hashing_stage_plan_params;
use idempotency_store_port::acceptance::build_idempotency_store_acceptance_payload;
use idempotency_store_port::declaration::build_idempotency_store_plan_params;
use identity_port::acceptance::build_identity_acceptance_payload;
use identity_port::declaration::build_identity_plan_params;
use identity_stage_port::acceptance::build_identity_stage_acceptance_params;
use identity_stage_port::declaration::build_identity_stage_plan_parameters;
use ingest_port::acceptance::build_ingest_acceptance_payload;
use ingest_port::declaration::build_ingest_stage_plan_params;
use install_stage_port::acceptance::{
    build_install_stage_acceptance_plan_params, build_install_stage_input_forms,
};
use ipc_port::acceptance::build_ipc_acceptance_payload;
use ipc_port::declaration::build_ipc_plan_parameters;
use kdf_port::acceptance::build_kdf_acceptance_payload;
use kdf_port::declaration::build_kdf_plan_params;
use kem_port::acceptance::build_kem_acceptance_payload;
use kem_port::declaration::build_kem_stage_plan_params;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface_stage_input::StageAcceptanceInput;

pub(super) fn build_artifact_verifier(id: ArtifactVerifierIdentifier) -> StageAcceptanceInput {
    let (target_os, bundle_form, provenance_form) = match id {
        ArtifactVerifierIdentifier::Sigstore => (
            ArtifactTargetOs::Linux,
            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
        ),
        ArtifactVerifierIdentifier::Authenticode => (
            ArtifactTargetOs::Windows,
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
        ),
        ArtifactVerifierIdentifier::AppleNotarization => (
            ArtifactTargetOs::Macos,
            SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
        ),
    };
    StageAcceptanceInput::ArtifactVerifier {
        plan_params: Box::new(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                target_os: Some(target_os),
                ..Default::default()
            },
        )),
        payload: Box::new(build_artifact_verifier_acceptance_payload(
            ArtifactVerifierAcceptancePayloadOverrides {
                input_forms: Some(build_artifact_verifier_input_forms(
                    ArtifactVerifierInputFormsOverrides {
                        bundle_form: Some(bundle_form),
                        provenance_form: Some(provenance_form),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    }
}

pub(super) fn build_at_rest_cipher() -> StageAcceptanceInput {
    StageAcceptanceInput::AtRestCipher {
        plan_params: Box::new(build_at_rest_cipher_plan_params(Default::default())),
        payload: Box::new(build_at_rest_cipher_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_cas() -> StageAcceptanceInput {
    StageAcceptanceInput::Cas {
        plan_params: Box::new(build_cas_stage_plan_params(Default::default())),
        payload: Box::new(build_cas_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_chain(chain_id: ChainIdentifier) -> StageAcceptanceInput {
    StageAcceptanceInput::Chain {
        plan_params: Box::new(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(chain_id),
                operation: Some(chain_port::declaration::ChainOperation::ReadServiceDeclaration),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        payload: Box::new(build_chain_acceptance_payload(
            ChainAcceptancePayloadOverrides {
                input_forms: Some(ChainInputForms::ReadServiceDeclaration(
                    ReadServiceDeclarationInputForms {
                        chain_identifier: chain_id,
                        expected_chain_forms: chain_id.chain_forms_identifier(),
                        tls_profile_form: protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    },
                )),
                ..ChainAcceptancePayloadOverrides::default()
            },
        )),
    }
}

pub(super) fn build_chain_forms(id: ChainFormsIdentifier) -> StageAcceptanceInput {
    let release_compatibility_form = match id {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let plan_params = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier: id,
        release_compatibility_form,
        expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
        expected_hash_card_form: HashCardFormExpectation::Unconstrained,
        expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
        expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
    });
    let input_forms = match id {
        ChainFormsIdentifier::Evm => ChainFormsOperationInputForms::DerivePrincipal(
            ChainIdentityInputForms::EvmBytes20(EvmIdentityInputForms {
                word_layout: ChainWordLayout::EvmWords256,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            }),
        ),
        ChainFormsIdentifier::Pq => ChainFormsOperationInputForms::DerivePrincipal(
            ChainIdentityInputForms::PqBytes64Native(PqIdentityInputForms {
                word_layout: ChainWordLayout::PqWords512,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            }),
        ),
    };
    StageAcceptanceInput::ChainForms {
        plan_params: Box::new(plan_params),
        payload: Box::new(build_chain_forms_acceptance_payload(
            ChainFormsAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                single_use_inspection: Some(ChainFormsSingleUseInspection::FoldDeclarationOnly),
            },
        )),
    }
}

pub(super) fn build_cipher() -> StageAcceptanceInput {
    StageAcceptanceInput::Cipher {
        plan_params: Box::new(build_cipher_plan_params(Default::default())),
        suite_expectations: None,
        payload: Box::new(build_accept_cipher_forms_payload(Default::default())),
    }
}

pub(super) fn build_claim_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::ClaimStage {
        plan_params: Box::new(build_claim_stage_acceptance_plan_params(Default::default())),
        input_forms: Box::new(build_claim_stage_input_forms(Default::default())),
    }
}

pub(super) fn build_claim_verifier() -> StageAcceptanceInput {
    StageAcceptanceInput::ClaimVerifier {
        plan_params: Box::new(build_claim_verifier_plan_params(Default::default())),
        bound_signature_schemes: Box::new(BTreeSet::from([
            SignatureSchemeId::Ed25519,
            SignatureSchemeId::MlDsa87,
        ])),
        payload: Box::new(build_claim_verifier_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_clock() -> StageAcceptanceInput {
    StageAcceptanceInput::Clock {
        plan_params: Box::new(build_clock_stage_plan_params(Default::default())),
        payload: Box::new(build_accept_clock_forms_payload(Default::default())),
    }
}

pub(super) fn build_consumption_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::ConsumptionStage {
        plan_params: Box::new(build_consumption_stage_plan_params(Default::default())),
        input_forms: Box::new(ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
            build_unwrap_and_decrypt_group_input_forms(Default::default()),
        )),
    }
}

pub(super) fn build_credential_store() -> StageAcceptanceInput {
    StageAcceptanceInput::CredentialStore {
        plan_params: Box::new(build_credential_store_stage_plan_params(Default::default())),
        payload: Box::new(build_credential_store_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_custody() -> StageAcceptanceInput {
    StageAcceptanceInput::Custody {
        plan_params: Box::new(build_custody_stage_plan_params(Default::default())),
        payload: Box::new(build_custody_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_delivery_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::DeliveryStage {
        plan_params: Box::new(build_delivery_stage_plan_params(Default::default())),
        input_forms: Box::new(build_delivery_stage_input_forms(Default::default())),
    }
}

pub(super) fn build_discovery(id: DiscoveryIdentifier) -> StageAcceptanceInput {
    let payload = if id == DiscoveryIdentifier::SeederMap {
        build_accept_discovery_payload(Default::default())
    } else {
        let decl = discovery_port::declaration::build_discovery_declaration(
            discovery_port::declaration::DiscoveryDeclarationOverrides {
                identifier: Some(id),
                ..Default::default()
            },
        );
        let query_form = decl
            .accepted_query_forms()
            .iter()
            .copied()
            .next()
            .expect("DiscoveryDeclaration accepts at least one locator query form");
        build_accept_discovery_payload(
            discovery_port::acceptance::AcceptDiscoveryPayloadOverrides {
                query_form: Some(query_form),
                ..Default::default()
            },
        )
    };
    StageAcceptanceInput::Discovery {
        stage_plan_params: Box::new(build_discovery_stage_plan_params(
            DiscoveryStagePlanParamsOverrides {
                configured_sources: Some(BTreeSet::from([id])),
                ..DiscoveryStagePlanParamsOverrides::default()
            },
        )),
        seeder_map_chain_service: if id == DiscoveryIdentifier::SeederMap {
            Some(Box::new(build_seeder_map_chain_service_forms(
                Default::default(),
            )))
        } else {
            None
        },
        payload: Box::new(payload),
    }
}

pub(super) fn build_entropy() -> StageAcceptanceInput {
    StageAcceptanceInput::Entropy {
        plan_params: Box::new(build_entropy_plan_params(Default::default())),
        payload: Box::new(build_entropy_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_envelope() -> StageAcceptanceInput {
    let acc_params = build_envelope_acceptance_params(Default::default());
    StageAcceptanceInput::Envelope {
        plan_params: Box::new(acc_params.plan_params),
        payload: Box::new(build_envelope_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_filesystem() -> StageAcceptanceInput {
    StageAcceptanceInput::Filesystem {
        plan_params: Box::new(build_filesystem_stage_plan_params(Default::default())),
        payload: Box::new(build_accept_filesystem_stage_payload(Default::default())),
    }
}

pub(super) fn build_firewall() -> StageAcceptanceInput {
    StageAcceptanceInput::Firewall {
        plan_params: Box::new(build_firewall_stage_plan_params(Default::default())),
        check_mode: FirewallAcceptanceMode::ReceiptCheck,
        required_reachability: None,
        payload: Box::new(build_firewall_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_first_finder_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::FirstFinderStage {
        plan_parameters: Box::new(build_first_finder_stage_plan_parameters(Default::default())),
        input_forms: Box::new(build_first_finder_stage_input_form_bundle(
            Default::default(),
        )),
        collaborators: Box::new(FirstFinderStageCollaboratorSet::canonical_bootstrap()),
        finality_wiring: build_first_finder_stage_finality_wiring(Default::default()),
    }
}

pub(super) fn build_hashing() -> StageAcceptanceInput {
    StageAcceptanceInput::Hashing {
        stage_params: Box::new(build_hashing_stage_plan_params(Default::default())),
        payload: Box::new(build_hashing_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_idempotency_store() -> StageAcceptanceInput {
    StageAcceptanceInput::IdempotencyStore {
        plan_params: Box::new(build_idempotency_store_plan_params(Default::default())),
        payload: Box::new(build_idempotency_store_acceptance_payload(
            Default::default(),
        )),
    }
}

pub(super) fn build_identity() -> StageAcceptanceInput {
    StageAcceptanceInput::Identity {
        plan_params: Box::new(build_identity_plan_params(Default::default())),
        payload: Box::new(build_identity_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_identity_stage() -> StageAcceptanceInput {
    let decl = identity_stage_port::declaration::build_identity_stage_member_declaration(
        Default::default(),
    );
    let plan_params = build_identity_stage_plan_parameters(Default::default());
    let input_forms =
        build_identity_stage_acceptance_params(&decl, &plan_params, Default::default()).input_forms;
    StageAcceptanceInput::IdentityStage {
        plan_params: Box::new(plan_params),
        input_forms: Box::new(input_forms),
    }
}

pub(super) fn build_ingest() -> StageAcceptanceInput {
    StageAcceptanceInput::Ingest {
        plan_params: Box::new(build_ingest_stage_plan_params(Default::default())),
        payload: Box::new(build_ingest_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_install_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::InstallStage {
        plan_params: Box::new(build_install_stage_acceptance_plan_params(
            Default::default(),
        )),
        input_forms: Box::new(build_install_stage_input_forms(Default::default())),
    }
}

pub(super) fn build_ipc() -> StageAcceptanceInput {
    StageAcceptanceInput::Ipc {
        plan_parameters: Box::new(build_ipc_plan_parameters(Default::default())),
        payload: Box::new(build_ipc_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_kdf() -> StageAcceptanceInput {
    StageAcceptanceInput::Kdf {
        plan_params: Box::new(build_kdf_plan_params(Default::default())),
        suite_posture: None,
        payload: Box::new(build_kdf_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_kem() -> StageAcceptanceInput {
    StageAcceptanceInput::Kem {
        plan_params: Box::new(build_kem_stage_plan_params(Default::default())),
        suite_expectations: None,
        payload: Box::new(build_kem_acceptance_payload(Default::default())),
    }
}
