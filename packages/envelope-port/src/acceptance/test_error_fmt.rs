//! Unit tests for exhaustive `EnvelopeCompositionRefusal` `Display` and `Error::source` diagnostics.

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputSlot,
    EnvelopeOperation, PairwiseHpkeKemId,
};

use super::EnvelopeCompositionRefusal;

/// Covers: IC-05, LC-08, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every closed EnvelopeCompositionRefusal variant formats a non-empty secret-free diagnostic rendering every closed identifier and form descriptor via its canonical snake-case name() spelling (never Debug PascalCase text) and returns None from std::error::Error::source.
/// Arrange: 21-entry table instantiating all 20 closed EnvelopeCompositionRefusal variants (including both Some and None declared_kem_id on PairwiseKemCodePointDisagreement) paired with required canonical name() tokens.
/// Act: format each variant through std::fmt::Display and query std::error::Error::source.
/// Assert: every formatted message contains all required canonical snake-case spellings and bounds, omits PascalCase Debug variant names, and returns None from source().
#[test]
fn envelope_composition_refusal_formats_all_variants_via_canonical_names_with_no_error_source() {
    // Arrange
    let cases: [(&str, &str, EnvelopeCompositionRefusal, &[&str]); 21] = [
        (
            "channel_role_mismatch",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::ChannelRoleMismatch {
                member: EnvelopeIdentifier::MlweCat5,
                declared_role: EnvelopeChannelRole::RecipientDelivery,
                attempted_role: EnvelopeChannelRole::PairwiseDevicePairing,
            },
            &["mlwe_cat5", "recipient_delivery", "pairwise_device_pairing"],
        ),
        (
            "stage_bundle_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                plan_role: EnvelopeChannelRole::PairwiseDevicePairing,
                plan_operation: EnvelopeOperation::Wrap,
                input_role: EnvelopeChannelRole::RecipientDelivery,
                input_operation: EnvelopeOperation::Unwrap,
            },
            &[
                "ml_kem_1024",
                "pairwise_device_pairing",
                "wrap",
                "recipient_delivery",
                "unwrap",
            ],
        ),
        (
            "disallowed_chain_forms",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::DisallowedChainForms {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                operation: EnvelopeOperation::GenerateKeys,
                attempted_chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            &["elgamal_bls12_381_arkworks", "generate_keys", "pq"],
        ),
        (
            "classical_signer_on_pq_chain",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                attempted_signer_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            &[
                "mlwe_cat5",
                "verify_pop",
                "chain_forms_matches_principal_and_handshake",
                "pq",
                "handshake_key_commitment_launch_stage",
            ],
        ),
        (
            "pairwise_kem_code_point_disagreement_some",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::GenerateKeys,
                declared_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                attempted_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
            },
            &[
                "envelope member `ml_kem_1024`",
                "generate_keys",
                "declares pairwise HPKE KEM `ml_kem_1024`, refusing `ml_kem_1024_p384`",
            ],
        ),
        (
            "pairwise_kem_code_point_disagreement_none",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                declared_kem_id: None,
                attempted_kem_id: PairwiseHpkeKemId::PureMlKem1024,
            },
            &["mlwe_cat5", "generate_keys", "none", "ml_kem_1024"],
        ),
        (
            "incompatible_credential_algebra",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                member_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                attempted_credential_form: CredentialForm::C12MpCat3Asset,
            },
            &[
                "mlwe_cat5",
                "wrap",
                "credential_matches_envelope_algebra",
                "module_lwe_cat5",
                "c12_mp_cat3_asset",
            ],
        ),
        (
            "disallowed_wrap_commit_mode",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::DualMlweElgamalBls12_381,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                wrap_coins_scope: SingleUseScope::EntitlementScope,
                attempted_commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
            &[
                "dual_mlwe_elgamal_bls12_381",
                "wrap",
                "wrap_coins_matches_envelope_and_commit_mode",
                "entitlement_scope",
                "holder_assisted_grant_emission",
            ],
        ),
        (
            "disallowed_seed_material_kind",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::DisallowedSeedMaterialKind {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                slot: EnvelopeInputSlot::KeyGenerationSeed,
                attempted_material_kind: SecretMaterialKind::HolderSeed,
            },
            &[
                "mlwe_cat5",
                "generate_keys",
                "key_generation_seed",
                "holder_seed",
            ],
        ),
        (
            "seed_byte_length_out_of_bounds",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::SeedByteLengthOutOfBounds {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                slot: EnvelopeInputSlot::KeyGenerationSeed,
                min_bytes: 32,
                max_bytes: 64,
                attempted_bytes: 31,
            },
            &[
                "mlwe_cat5",
                "generate_keys",
                "key_generation_seed",
                "32",
                "64",
                "31",
            ],
        ),
        (
            "principal_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::PrincipalFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                slot: EnvelopeInputSlot::RecipientPrincipal,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            &[
                "mlwe_cat5",
                "generate_keys",
                "recipient_principal",
                "chain_forms_matches_principal_and_handshake",
                "evm",
                "principal_id_evm_bytes20",
                "principal_id_protocol_bytes64",
            ],
        ),
        (
            "signer_key_commitment_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::SignerKeyCommitmentFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::SignerKeyCommitment,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            },
            &[
                "mlwe_cat5",
                "verify_pop",
                "signer_key_commitment",
                "chain_forms_matches_principal_and_handshake",
                "handshake_key_commitment_pq_or_hybrid",
                "handshake_key_commitment_any_scheme_signer",
            ],
        ),
        (
            "secret_key_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::SecretKeyFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::RecipientSecretKey,
                relation: EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra,
                expected_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
            },
            &[
                "mlwe_cat5",
                "unwrap",
                "recipient_secret_key",
                "secret_key_matches_member_algebra",
                "envelope_secret_key_module_lwe_cat5_recipient",
                "envelope_secret_key_module_lwe_cat3_recipient",
            ],
        ),
        (
            "public_key_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::PublicKeyFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::RecipientPublicKey,
                relation: EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            },
            &[
                "mlwe_cat5",
                "wrap",
                "recipient_public_key",
                "public_key_matches_member_algebra",
                "envelope_public_key_module_lwe_cat5_recipient",
                "envelope_public_key_elgamal_bls12_381_recipient",
            ],
        ),
        (
            "pop_statement_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::PopStatementFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::PopStatement,
                relation: EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments,
                expected_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                actual_form: PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            },
            &[
                "mlwe_cat5",
                "verify_pop",
                "pop_statement",
                "pop_matches_public_key_and_commitments",
                "pop_statement_mlwe_cat5_t1_short_key_pop",
                "pop_statement_mlwe_cat3_t1_short_key_pop",
            ],
        ),
        (
            "non_initial_pairwise_pq_anchor",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::RootPqAnchor,
                relation: EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
            &[
                "ml_kem_1024",
                "wrap",
                "root_pq_anchor",
                "pairwise_anchors_require_initial_ml_dsa_87",
                "pq_key_commitment_rotation_guarded_ml_dsa_87",
            ],
        ),
        (
            "credential_payload_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::CredentialPayloadFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::CredentialPayload,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                actual_form: CredentialProductFormDescriptor::C12MpCat3Asset,
            },
            &[
                "mlwe_cat5",
                "wrap",
                "credential_payload",
                "credential_matches_envelope_algebra",
                "credential_c12_mp_cat5_asset",
                "credential_c12_mp_cat3_asset",
            ],
        ),
        (
            "disallowed_pairwise_secrets_material_kind",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::DisallowedPairwiseSecretsMaterialKind {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                relation:
                    EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
                expected_material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                attempted_material_kind: SecretMaterialKind::HolderSeed,
            },
            &[
                "ml_kem_1024",
                "wrap",
                "pairwise_secrets_payload",
                "pairwise_secrets_require_recipient_envelope_material",
                "recipient_envelope_secret",
                "holder_seed",
            ],
        ),
        (
            "pairwise_secrets_byte_length_out_of_bounds",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::PairwiseSecretsByteLengthOutOfBounds {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                relation:
                    EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
                min_bytes: 16,
                max_bytes: 262_128,
                attempted_bytes: 15,
            },
            &[
                "ml_kem_1024",
                "wrap",
                "pairwise_secrets_payload",
                "pairwise_secrets_require_recipient_envelope_material",
                "16",
                "262128",
                "15",
            ],
        ),
        (
            "wrap_coins_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::WrapCoinsFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::WrapCoins,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                expected_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                actual_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
            &[
                "mlwe_cat5",
                "wrap",
                "wrap_coins",
                "wrap_coins_matches_envelope_and_commit_mode",
                "wrap_coins_c12_mp_cat5_asset_mlwe",
                "wrap_coins_c12_mp_cat3_asset_mlwe",
            ],
        ),
        (
            "wrapped_envelope_form_disagreement",
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE",
            EnvelopeCompositionRefusal::WrappedEnvelopeFormDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::WrappedEnvelope,
                relation: EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm,
                expected_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
            },
            &[
                "ml_kem_1024",
                "unwrap",
                "wrapped_envelope",
                "unwrap_output_inherits_envelope_form",
                "envelope_ml_kem_1024_pairwise_secret_sync",
                "envelope_ml_kem_1024_p384_pairwise_secret_sync",
            ],
        ),
    ];

    // Act
    let rendered: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, refusal, required_tokens)| {
            (
                case_name,
                branch_tag,
                refusal.to_string(),
                refusal.source().is_none(),
                required_tokens,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, text, source_is_none, required_tokens) in rendered {
        assert!(
            source_is_none,
            "{case_name} ({branch_tag}): source() must be None"
        );
        assert!(
            !text.is_empty(),
            "{case_name} ({branch_tag}): Display text must be non-empty"
        );
        for token in required_tokens {
            assert!(
                text.contains(token),
                "{case_name} ({branch_tag}): missing canonical token `{token}` in `{text}`"
            );
        }
        for forbidden_debug_token in [
            "MlweCat5",
            "RecipientDelivery",
            "PairwiseDevicePairing",
            "GenerateKeys",
            "HolderSeed",
        ] {
            assert!(
                !text.contains(forbidden_debug_token),
                "{case_name} ({branch_tag}): Debug token `{forbidden_debug_token}` leaked in `{text}`"
            );
        }
    }
} // envelope_composition_refusal_formats_all_variants_via_canonical_names_with_no_error_source
