//! Unit tests for `envelope-port/acceptance` pairwise `HPKE` KEM code-point, credential-algebra compatibility, and single-use wrap commit-mode stage plan-parameter refusals.

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputForms,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation, EnvelopeOutputForms,
    EnvelopeStagePlanParams, PairwiseGenerateKeysPlanParamsOverrides, PairwiseHpkeKemId,
    PairwiseUnwrapPlanParamsOverrides, PairwiseVerifyPopPlanParamsOverrides,
    PairwiseWrapPlanParamsOverrides, RecipientUnwrapPlanParamsOverrides,
    RecipientWrapInputFormsOverrides, RecipientWrapOutputForms, RecipientWrapPlanParamsOverrides,
    build_envelope_member_declaration, build_pairwise_generate_keys_input_forms,
    build_pairwise_generate_keys_plan_params, build_pairwise_unwrap_input_forms,
    build_pairwise_unwrap_plan_params, build_pairwise_verify_pop_input_forms,
    build_pairwise_verify_pop_plan_params, build_pairwise_wrap_input_forms,
    build_pairwise_wrap_plan_params, build_recipient_unwrap_input_forms,
    build_recipient_unwrap_plan_params, build_recipient_wrap_input_forms,
    build_recipient_wrap_plan_params,
};

use super::{
    EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides,
    EnvelopeCompositionRefusal, accept_envelope, build_envelope_acceptance_deps,
    build_envelope_acceptance_params, build_envelope_acceptance_payload,
};

/// Covers: IC-05, BRANCH-REFUSE-PAIRWISE-KEM-CODE-POINT-DISAGREEMENT
/// Contract: accept_envelope refuses Q17g HPKE KEM code-point disagreement between PureMlKem1024 (0x0042) and HybridMlKem1024P384 (0x0051) across all four pairwise operations.
/// Arrange: four-case table pairing MlKem1024 with HybridMlKem1024P384 on GenerateKeys/Wrap and MlKem1024P384 with PureMlKem1024 on VerifyPop/Unwrap.
/// Act: evaluate accept_envelope across all four mismatched pairwise HPKE KEM code-point cases.
/// Assert: every case returns Err(EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement) carrying the exact member, operation, declared_kem_id, and attempted_kem_id.
#[test]
fn accept_envelope_refuses_pairwise_kem_code_point_disagreement_across_all_pairwise_operations() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let cases = [
        (
            "ml_kem_1024_generate_keys_with_hybrid_0x0051",
            "BRANCH-REFUSE-PAIRWISE-KEM-CODE-POINT-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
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
            EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::GenerateKeys,
                declared_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                attempted_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
            },
        ),
        (
            "ml_kem_1024_p384_verify_pop_with_pure_0x0042",
            "BRANCH-REFUSE-PAIRWISE-KEM-CODE-POINT-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024P384),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseVerifyPop(
                    build_pairwise_verify_pop_plan_params(PairwiseVerifyPopPlanParamsOverrides {
                        hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseVerifyPop(
                    build_pairwise_verify_pop_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
                member: EnvelopeIdentifier::MlKem1024P384,
                operation: EnvelopeOperation::VerifyPop,
                declared_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                attempted_kem_id: PairwiseHpkeKemId::PureMlKem1024,
            },
        ),
        (
            "ml_kem_1024_wrap_with_hybrid_0x0051",
            "BRANCH-REFUSE-PAIRWISE-KEM-CODE-POINT-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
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
                    build_pairwise_wrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                declared_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                attempted_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
            },
        ),
        (
            "ml_kem_1024_p384_unwrap_with_pure_0x0042",
            "BRANCH-REFUSE-PAIRWISE-KEM-CODE-POINT-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024P384),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseUnwrap(
                    build_pairwise_unwrap_plan_params(PairwiseUnwrapPlanParamsOverrides {
                        hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseUnwrap(
                    build_pairwise_unwrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
                member: EnvelopeIdentifier::MlKem1024P384,
                operation: EnvelopeOperation::Unwrap,
                declared_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                attempted_kem_id: PairwiseHpkeKemId::PureMlKem1024,
            },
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
        assert_eq!(outcome, Err(expected), "{case_name} ({branch_tag})");
    }
} // accept_envelope_refuses_pairwise_kem_code_point_disagreement_across_all_pairwise_operations

/// Covers: IC-05, BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA
/// Contract: accept_envelope refuses cross-category lattice pairs, cross-curve pairing pairs, and single-algebra vs Alternative D credential-form mismatches across RecipientWrap and RecipientUnwrap ahead of slot inspection.
/// Arrange: six-case table covering (MlweCat5, C12MpCat3Asset), (MlweCat3, C12MpCat5Asset), (ElgamalBls12_381Arkworks, BonehBoyenBn254Asset), (ElgamalBn254Arkworks, BonehBoyenBls12_381Entitlement), (MlweCat5, AlternativeDDualEntitlement), and (DualMlweElgamalBls12_381, C12MpCat5Asset).
/// Act: evaluate accept_envelope across all six incompatible credential-algebra cases.
/// Assert: every case returns Err(EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra) with CredentialMatchesEnvelopeAlgebra, the member's exact EnvelopeAlgebraIdentifier, and attempted_credential_form.
#[test]
fn accept_envelope_refuses_incompatible_credential_algebra_across_wrap_and_unwrap() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let wrap_payload = build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
        input_forms: Some(EnvelopeInputForms::RecipientWrap(
            build_recipient_wrap_input_forms(Default::default()),
        )),
    });
    let unwrap_payload = build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
        input_forms: Some(EnvelopeInputForms::RecipientUnwrap(
            build_recipient_unwrap_input_forms(Default::default()),
        )),
    });
    let cases = [
        (
            "cat5_member_refuses_cat3_credential_on_wrap",
            "BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::C12MpCat3Asset),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            wrap_payload,
            EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                member_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                attempted_credential_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "cat3_member_refuses_cat5_credential_on_unwrap",
            "BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlweCat3),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::C12MpCat5Asset),
                    }),
                )),
            }),
            unwrap_payload,
            EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
                member: EnvelopeIdentifier::MlweCat3,
                operation: EnvelopeOperation::Unwrap,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                member_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
                attempted_credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "bls12_381_member_refuses_bn254_credential_on_wrap",
            "BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                        ..Default::default()
                    }),
                )),
            }),
            wrap_payload,
            EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                member_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                attempted_credential_form: CredentialForm::BonehBoyenBn254Asset,
            },
        ),
        (
            "bn254_member_refuses_bls12_381_credential_on_unwrap",
            "BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBn254Arkworks),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                    }),
                )),
            }),
            unwrap_payload,
            EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
                member: EnvelopeIdentifier::ElgamalBn254Arkworks,
                operation: EnvelopeOperation::Unwrap,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                member_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
                attempted_credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            },
        ),
        (
            "cat5_member_refuses_alternative_d_credential_on_wrap",
            "BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            wrap_payload,
            EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                member_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                attempted_credential_form: CredentialForm::AlternativeDDualEntitlement,
            },
        ),
        (
            "alternative_d_member_refuses_single_algebra_cat5_credential_on_unwrap",
            "BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::C12MpCat5Asset),
                    }),
                )),
            }),
            unwrap_payload,
            EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
                member: EnvelopeIdentifier::DualMlweElgamalBls12_381,
                operation: EnvelopeOperation::Unwrap,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                member_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
                attempted_credential_form: CredentialForm::C12MpCat5Asset,
            },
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
        assert_eq!(outcome, Err(expected), "{case_name} ({branch_tag})");
    }
} // accept_envelope_refuses_incompatible_credential_algebra_across_wrap_and_unwrap

/// Covers: IC-05, BRANCH-REFUSE-DISALLOWED-WRAP-COMMIT-MODE, BRANCH-ACCEPT-RECIPIENT-WRAP
/// Contract: accept_envelope refuses DurableStoreCustody across recipient and pairwise wrap and refuses HolderAssistedGrantEmission on EntitlementScope (including DualMlweElgamalBls12_381 and ElGamal entitlement credentials) and Unscoped pairwise wrap, while admitting HolderAssistedGrantEmission on AssetScope ElGamal credentials.
/// Arrange: five disallowed commit-mode wrap cases (DurableStoreCustody on MlweCat5 and MlKem1024; HolderAssistedGrantEmission on DualMlweElgamalBls12_381, ElgamalBls12_381Arkworks BonehBoyenBls12_381Entitlement, and MlKem1024) plus an AssetScope ElgamalBls12_381Arkworks BonehBoyenBls12_381Asset HolderAssistedGrantEmission control.
/// Act: evaluate accept_envelope on all five disallowed commit-mode cases and the AssetScope holder-grant control.
/// Assert: all five disallowed cases return Err(EnvelopeCompositionRefusal::DisallowedWrapCommitMode) with WrapCoinsMatchesEnvelopeAndCommitMode and exact wrap_coins_scope, while the AssetScope control returns Ok(RecipientWrap) with AssetScope.
#[test]
fn accept_envelope_enforces_member_and_scope_wrap_commit_mode_rules() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let recipient_default_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientWrap(
                build_recipient_wrap_input_forms(Default::default()),
            )),
        });
    let pairwise_default_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                build_pairwise_wrap_input_forms(Default::default()),
            )),
        });
    let cases = [
        (
            "mlwe_cat5_refuses_durable_store_custody",
            "BRANCH-REFUSE-DISALLOWED-WRAP-COMMIT-MODE",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            recipient_default_payload,
            EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                wrap_coins_scope: SingleUseScope::AssetScope,
                attempted_commit_mode: SingleUseCommitMode::DurableStoreCustody,
            },
        ),
        (
            "pairwise_ml_kem_1024_refuses_durable_store_custody",
            "BRANCH-REFUSE-DISALLOWED-WRAP-COMMIT-MODE",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
                    build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides {
                        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                        ..Default::default()
                    }),
                )),
            }),
            pairwise_default_payload,
            EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                wrap_coins_scope: SingleUseScope::Unscoped,
                attempted_commit_mode: SingleUseCommitMode::DurableStoreCustody,
            },
        ),
        (
            "dual_mlwe_bls12_381_refuses_holder_assisted_grant",
            "BRANCH-REFUSE-DISALLOWED-WRAP-COMMIT-MODE",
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
                        commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
                    }),
                )),
            }),
            recipient_default_payload,
            EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::DualMlweElgamalBls12_381,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                wrap_coins_scope: SingleUseScope::EntitlementScope,
                attempted_commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        ),
        (
            "elgamal_bls12_381_entitlement_refuses_holder_assisted_grant",
            "BRANCH-REFUSE-DISALLOWED-WRAP-COMMIT-MODE",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                        commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
                    }),
                )),
            }),
            recipient_default_payload,
            EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                wrap_coins_scope: SingleUseScope::EntitlementScope,
                attempted_commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        ),
        (
            "pairwise_ml_kem_1024_refuses_holder_assisted_grant",
            "BRANCH-REFUSE-DISALLOWED-WRAP-COMMIT-MODE",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
                    build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides {
                        commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
                        ..Default::default()
                    }),
                )),
            }),
            pairwise_default_payload,
            EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                wrap_coins_scope: SingleUseScope::Unscoped,
                attempted_commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        ),
    ];
    let asset_grant_params = build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
        declaration: Some(build_envelope_member_declaration(
            EnvelopeMemberDeclarationConstructorParamsOverrides {
                identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
                ..Default::default()
            },
        )),
        plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
            build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            }),
        )),
    });
    let asset_grant_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientWrap(
                build_recipient_wrap_input_forms(RecipientWrapInputFormsOverrides {
                    recipient_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    credential_payload_form: Some(
                        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    wrap_coins_form: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
                    ..Default::default()
                }),
            )),
        });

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
    let asset_grant_outcome = accept_envelope(&deps, asset_grant_params, asset_grant_payload);

    // Assert
    for (case_name, branch_tag, outcome, expected) in results {
        assert_eq!(outcome, Err(expected), "{case_name} ({branch_tag})");
    }
    assert_eq!(
        asset_grant_outcome,
        Ok(EnvelopeOutputForms::RecipientWrap(
            RecipientWrapOutputForms {
                envelope_form: EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                wrap_coins_commit_scope: SingleUseScope::AssetScope,
            }
        ))
    );
} // accept_envelope_enforces_member_and_scope_wrap_commit_mode_rules
