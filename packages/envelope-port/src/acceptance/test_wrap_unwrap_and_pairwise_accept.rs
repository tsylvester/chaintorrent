//! Unit tests for recipient `Wrap`/`Unwrap` and all four `Q17g` pairwise `accept_envelope` output-projection branches across lattice, dual, pairing, and `ML-KEM-1024` members.

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeInputForms, EnvelopeMemberDeclarationConstructorParamsOverrides,
    EnvelopeOutputForms, EnvelopeStagePlanParams, PairwiseGenerateKeysOutputForms,
    PairwiseGenerateKeysPlanParamsOverrides, PairwiseHpkeKemId,
    PairwiseSyncedSecretsFormDescriptor, PairwiseUnwrapInputFormsOverrides,
    PairwiseUnwrapOutputForms, PairwiseUnwrapPlanParamsOverrides,
    PairwiseVerifyPopInputFormsOverrides, PairwiseVerifyPopOutputForms,
    PairwiseVerifyPopPlanParamsOverrides, PairwiseWrapInputFormsOverrides, PairwiseWrapOutputForms,
    PairwiseWrapPlanParamsOverrides, RecipientUnwrapInputFormsOverrides,
    RecipientUnwrapOutputForms, RecipientUnwrapPlanParamsOverrides,
    RecipientWrapInputFormsOverrides, RecipientWrapOutputForms, RecipientWrapPlanParamsOverrides,
    VerifiedPopFormDescriptor, build_envelope_member_declaration,
    build_pairwise_generate_keys_input_forms, build_pairwise_generate_keys_plan_params,
    build_pairwise_unwrap_input_forms, build_pairwise_unwrap_plan_params,
    build_pairwise_verify_pop_input_forms, build_pairwise_verify_pop_plan_params,
    build_pairwise_wrap_input_forms, build_pairwise_wrap_plan_params,
    build_recipient_unwrap_input_forms, build_recipient_unwrap_plan_params,
    build_recipient_wrap_input_forms, build_recipient_wrap_plan_params,
};

use super::{
    EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides, accept_envelope,
    build_envelope_acceptance_deps, build_envelope_acceptance_params,
    build_envelope_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-RECIPIENT-WRAP, BRANCH-ACCEPT-RECIPIENT-UNWRAP
/// Contract: accept_envelope projects category- and curve-aligned EnvelopeProductFormDescriptor and inherited AssetScope/EntitlementScope on RecipientWrap, and projects inherited CredentialProductFormDescriptor on RecipientUnwrap across lattice, dual, and pairing members.
/// Arrange: six-case table covering MlweCat3 wrap/unwrap, DualMlweElgamalBls12_381 wrap/unwrap, ElgamalBls12_381Halo2curves entitlement wrap, and ElgamalBn254Halo2curves asset unwrap.
/// Act: evaluate accept_envelope on all six recipient wrap and unwrap stages.
/// Assert: every case returns Ok matching its independent RecipientWrapOutputForms or RecipientUnwrapOutputForms literal.
#[test]
fn accept_envelope_projects_recipient_wrap_and_unwrap_output_forms() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let cases = [
        (
            "mlwe_cat3_wrap_holder_assisted_grant_asset_scope",
            "BRANCH-ACCEPT-RECIPIENT-WRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlweCat3),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::C12MpCat3Asset),
                        commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientWrap(
                    build_recipient_wrap_input_forms(RecipientWrapInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                        ),
                        credential_payload_form: Some(
                            CredentialProductFormDescriptor::C12MpCat3Asset,
                        ),
                        wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientWrap(RecipientWrapOutputForms {
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
                wrap_coins_commit_scope: SingleUseScope::AssetScope,
            }),
        ),
        (
            "dual_mlwe_bls12_381_wrap_entitlement_scope",
            "BRANCH-ACCEPT-RECIPIENT-WRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                        commit_mode: Some(SingleUseCommitMode::OutputEmission),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientWrap(
                    build_recipient_wrap_input_forms(RecipientWrapInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                        ),
                        credential_payload_form: Some(
                            CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                        ),
                        wrap_coins_form: Some(WrapCoinsFormDescriptor::AlternativeDDualEntitlement),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientWrap(RecipientWrapOutputForms {
                envelope_form: EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
                wrap_coins_commit_scope: SingleUseScope::EntitlementScope,
            }),
        ),
        (
            "elgamal_bls12_381_halo2curves_wrap_entitlement_scope",
            "BRANCH-ACCEPT-RECIPIENT-WRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Halo2curves),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                        commit_mode: Some(SingleUseCommitMode::OutputEmission),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientWrap(
                    build_recipient_wrap_input_forms(RecipientWrapInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                        ),
                        credential_payload_form: Some(
                            CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                        ),
                        wrap_coins_form: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientWrap(RecipientWrapOutputForms {
                envelope_form: EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                wrap_coins_commit_scope: SingleUseScope::EntitlementScope,
            }),
        ),
        (
            "mlwe_cat3_unwrap_projects_cat3_asset_credential_form",
            "BRANCH-ACCEPT-RECIPIENT-UNWRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlweCat3),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::C12MpCat3Asset),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientUnwrap(
                    build_recipient_unwrap_input_forms(RecipientUnwrapInputFormsOverrides {
                        recipient_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
                        ),
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                        ),
                        wrapped_envelope_form: Some(
                            EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientUnwrap(RecipientUnwrapOutputForms {
                credential_form: CredentialProductFormDescriptor::C12MpCat3Asset,
            }),
        ),
        (
            "dual_mlwe_bls12_381_unwrap_projects_alternative_d_entitlement_form",
            "BRANCH-ACCEPT-RECIPIENT-UNWRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientUnwrap(
                    build_recipient_unwrap_input_forms(RecipientUnwrapInputFormsOverrides {
                        recipient_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
                        ),
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                        ),
                        wrapped_envelope_form: Some(
                            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientUnwrap(RecipientUnwrapOutputForms {
                credential_form: CredentialProductFormDescriptor::AlternativeDDualEntitlement,
            }),
        ),
        (
            "elgamal_bn254_halo2curves_unwrap_projects_bn254_asset_form",
            "BRANCH-ACCEPT-RECIPIENT-UNWRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBn254Halo2curves),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientUnwrap(
                    build_recipient_unwrap_input_forms(RecipientUnwrapInputFormsOverrides {
                        recipient_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
                        ),
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                        ),
                        wrapped_envelope_form: Some(
                            EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::RecipientUnwrap(RecipientUnwrapOutputForms {
                credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
            }),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected)| {
            (
                case_name,
                branch_tag,
                accept_envelope(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected) in results {
        assert_eq!(outcome, Ok(expected), "{case_name} ({branch_tag})");
    }
} // accept_envelope_projects_recipient_wrap_and_unwrap_output_forms

/// Covers: IC-05, BRANCH-ACCEPT-PAIRWISE-GENERATE-KEYS, BRANCH-ACCEPT-PAIRWISE-VERIFY-POP, BRANCH-ACCEPT-PAIRWISE-WRAP, BRANCH-ACCEPT-PAIRWISE-UNWRAP
/// Contract: accept_envelope projects Q17g pairwise ephemeral public/MemoryOnly-secret key forms omitting RegistrationPop, PairwiseDeviceBinding verified-PoP forms, pairwise secret-sync envelope forms with Unscoped wrap-coins scope, and finite RecipientEnvelopeSecretBundle synced-secrets forms across MlKem1024 (0x0042) and MlKem1024P384 (0x0051).
/// Arrange: eight-case table covering all four Q17g pairwise operations across MlKem1024 (PureMlKem1024) and MlKem1024P384 (HybridMlKem1024P384).
/// Act: evaluate accept_envelope on all eight Q17g pairwise stages.
/// Assert: every case returns Ok matching its independent Pairwise*OutputForms literal.
#[test]
fn accept_envelope_projects_all_four_pairwise_operations_across_pure_and_hybrid_ml_kem_1024() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let cases = [
        (
            "ml_kem_1024_pairwise_generate_keys",
            "BRANCH-ACCEPT-PAIRWISE-GENERATE-KEYS",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseGenerateKeys(
                    build_pairwise_generate_keys_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                    build_pairwise_generate_keys_input_forms(Default::default()),
                )),
            }),
            EnvelopeOutputForms::PairwiseGenerateKeys(PairwiseGenerateKeysOutputForms {
                public_key_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                secret_key_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            }),
        ),
        (
            "ml_kem_1024_p384_pairwise_generate_keys",
            "BRANCH-ACCEPT-PAIRWISE-GENERATE-KEYS",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024P384),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseGenerateKeys(
                    build_pairwise_generate_keys_plan_params(
                        PairwiseGenerateKeysPlanParamsOverrides {
                            hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                        },
                    ),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                    build_pairwise_generate_keys_input_forms(Default::default()),
                )),
            }),
            EnvelopeOutputForms::PairwiseGenerateKeys(PairwiseGenerateKeysOutputForms {
                public_key_form: EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                secret_key_form: EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            }),
        ),
        (
            "ml_kem_1024_pairwise_verify_pop",
            "BRANCH-ACCEPT-PAIRWISE-VERIFY-POP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseVerifyPop(
                    build_pairwise_verify_pop_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseVerifyPop(
                    build_pairwise_verify_pop_input_forms(Default::default()),
                )),
            }),
            EnvelopeOutputForms::PairwiseVerifyPop(PairwiseVerifyPopOutputForms {
                verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                    hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                    reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                },
            }),
        ),
        (
            "ml_kem_1024_p384_pairwise_verify_pop",
            "BRANCH-ACCEPT-PAIRWISE-VERIFY-POP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024P384),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseVerifyPop(
                    build_pairwise_verify_pop_plan_params(PairwiseVerifyPopPlanParamsOverrides {
                        hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseVerifyPop(
                    build_pairwise_verify_pop_input_forms(PairwiseVerifyPopInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        pop_statement_form: Some(
                            PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::PairwiseVerifyPop(PairwiseVerifyPopOutputForms {
                verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                    hpke_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
                    reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                },
            }),
        ),
        (
            "ml_kem_1024_pairwise_wrap",
            "BRANCH-ACCEPT-PAIRWISE-WRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
                    build_pairwise_wrap_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeOutputForms::PairwiseWrap(PairwiseWrapOutputForms {
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                wrap_coins_commit_scope: SingleUseScope::Unscoped,
            }),
        ),
        (
            "ml_kem_1024_p384_pairwise_wrap",
            "BRANCH-ACCEPT-PAIRWISE-WRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024P384),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
                    build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides {
                        hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                        ..Default::default()
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        wrap_coins_form: Some(
                            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::PairwiseWrap(PairwiseWrapOutputForms {
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
                wrap_coins_commit_scope: SingleUseScope::Unscoped,
            }),
        ),
        (
            "ml_kem_1024_pairwise_unwrap",
            "BRANCH-ACCEPT-PAIRWISE-UNWRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseUnwrap(
                    build_pairwise_unwrap_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseUnwrap(
                    build_pairwise_unwrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeOutputForms::PairwiseUnwrap(PairwiseUnwrapOutputForms {
                synced_secrets_form:
                    PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle,
            }),
        ),
        (
            "ml_kem_1024_p384_pairwise_unwrap",
            "BRANCH-ACCEPT-PAIRWISE-UNWRAP",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024P384),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseUnwrap(
                    build_pairwise_unwrap_plan_params(PairwiseUnwrapPlanParamsOverrides {
                        hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseUnwrap(
                    build_pairwise_unwrap_input_forms(PairwiseUnwrapInputFormsOverrides {
                        recipient_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        wrapped_envelope_form: Some(
                            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeOutputForms::PairwiseUnwrap(PairwiseUnwrapOutputForms {
                synced_secrets_form:
                    PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle,
            }),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected)| {
            (
                case_name,
                branch_tag,
                accept_envelope(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected) in results {
        assert_eq!(outcome, Ok(expected), "{case_name} ({branch_tag})");
    }
} // accept_envelope_projects_all_four_pairwise_operations_across_pure_and_hybrid_ml_kem_1024
