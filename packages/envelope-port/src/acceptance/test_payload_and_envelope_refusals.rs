//! Unit tests for `envelope-port/acceptance` credential-payload, `Q17g` pairwise secrets material/checked-byte-bound, single-use wrap-coins, and wrapped-envelope input-slot refusals.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeInputSlot,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation,
    EnvelopeStagePlanParams, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseUnwrapInputFormsOverrides,
    PairwiseWrapInputFormsOverrides, RecipientUnwrapInputFormsOverrides,
    RecipientUnwrapPlanParamsOverrides, RecipientWrapInputFormsOverrides,
    build_envelope_member_declaration, build_pairwise_unwrap_input_forms,
    build_pairwise_unwrap_plan_params, build_pairwise_wrap_input_forms,
    build_pairwise_wrap_plan_params, build_recipient_unwrap_input_forms,
    build_recipient_unwrap_plan_params, build_recipient_wrap_input_forms,
    build_recipient_wrap_plan_params,
};

use super::{
    EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides,
    EnvelopeCompositionRefusal, accept_envelope, build_envelope_acceptance_deps,
    build_envelope_acceptance_params, build_envelope_acceptance_payload,
};

/// Covers: IC-05, BRANCH-REFUSE-CREDENTIAL-PAYLOAD-FORM-DISAGREEMENT, BRANCH-REFUSE-DISALLOWED-PAIRWISE-SECRETS-MATERIAL-KIND, BRANCH-REFUSE-PAIRWISE-SECRETS-BYTE-LENGTH-OUT-OF-BOUNDS, BRANCH-REFUSE-WRAP-COINS-FORM-DISAGREEMENT, BRANCH-REFUSE-WRAPPED-ENVELOPE-FORM-DISAGREEMENT
/// Contract: accept_envelope refuses credential-payload, pairwise-secrets material/checked-byte-bound, single-use wrap-coins, and wrapped-envelope slot disagreements in EnvelopeInputForms field order while admitting 262,128-byte (262,144-byte tag-inclusive) pairwise secrets.
/// Arrange: nine-case refusal table covering CredentialPayloadFormDisagreement, DisallowedPairwiseSecretsMaterialKind (HolderSeed), PairwiseSecretsByteLengthOutOfBounds (15B, 262,129B, and usize::MAX overflow), WrapCoinsFormDisagreement (recipient and pairwise), and WrappedEnvelopeFormDisagreement (ElGamal asset-vs-entitlement and pairwise), plus a 262,128-byte pairwise wrap boundary control.
/// Act: evaluate accept_envelope across all nine refusal cases and the 262,128-byte boundary control.
/// Assert: every refusal case returns its exact EnvelopeCompositionRefusal variant and the 262,128-byte pairwise wrap control returns Ok.
#[test]
fn accept_envelope_enforces_payload_pairwise_secrets_wrap_coins_and_wrapped_envelope_slots() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let pairwise_wrap_params =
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
        });
    let cases = [
        (
            "recipient_wrap_checks_credential_payload_ahead_of_wrap_coins",
            "BRANCH-REFUSE-CREDENTIAL-PAYLOAD-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientWrap(
                    build_recipient_wrap_input_forms(RecipientWrapInputFormsOverrides {
                        credential_payload_form: Some(
                            CredentialProductFormDescriptor::C12MpCat3Asset,
                        ),
                        wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::CredentialPayloadFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::CredentialPayload,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                actual_form: CredentialProductFormDescriptor::C12MpCat3Asset,
            },
        ),
        (
            "pairwise_wrap_refuses_holder_seed_on_pairwise_secrets_slot",
            "BRANCH-REFUSE-DISALLOWED-PAIRWISE-SECRETS-MATERIAL-KIND",
            pairwise_wrap_params.clone(),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        pairwise_secrets_form: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                        }),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::DisallowedPairwiseSecretsMaterialKind {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                relation:
                    EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
                expected_material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                attempted_material_kind: SecretMaterialKind::HolderSeed,
            },
        ),
        (
            "pairwise_wrap_refuses_under_minimum_15_byte_pairwise_secrets",
            "BRANCH-REFUSE-PAIRWISE-SECRETS-BYTE-LENGTH-OUT-OF-BOUNDS",
            pairwise_wrap_params.clone(),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        pairwise_secrets_form: Some(
                            SecretFormDescriptor::RecipientEnvelopeSecret {
                                declared_byte_length: 15,
                            },
                        ),
                        ..Default::default()
                    }),
                )),
            }),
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
        ),
        (
            "pairwise_wrap_refuses_over_maximum_262129_byte_pairwise_secrets",
            "BRANCH-REFUSE-PAIRWISE-SECRETS-BYTE-LENGTH-OUT-OF-BOUNDS",
            pairwise_wrap_params.clone(),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        pairwise_secrets_form: Some(
                            SecretFormDescriptor::RecipientEnvelopeSecret {
                                declared_byte_length: 262_129,
                            },
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::PairwiseSecretsByteLengthOutOfBounds {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                relation:
                    EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
                min_bytes: 16,
                max_bytes: 262_128,
                attempted_bytes: 262_129,
            },
        ),
        (
            "pairwise_wrap_refuses_checked_add_overflow_usize_max_pairwise_secrets",
            "BRANCH-REFUSE-PAIRWISE-SECRETS-BYTE-LENGTH-OUT-OF-BOUNDS",
            pairwise_wrap_params.clone(),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        pairwise_secrets_form: Some(
                            SecretFormDescriptor::RecipientEnvelopeSecret {
                                declared_byte_length: usize::MAX,
                            },
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::PairwiseSecretsByteLengthOutOfBounds {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                relation:
                    EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
                min_bytes: 16,
                max_bytes: 262_128,
                attempted_bytes: usize::MAX,
            },
        ),
        (
            "recipient_wrap_refuses_wrap_coins_form_disagreement",
            "BRANCH-REFUSE-WRAP-COINS-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientWrap(
                    build_recipient_wrap_input_forms(RecipientWrapInputFormsOverrides {
                        wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::WrapCoinsFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::WrapCoins,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                expected_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                actual_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
        ),
        (
            "pairwise_wrap_refuses_wrap_coins_form_disagreement",
            "BRANCH-REFUSE-WRAP-COINS-FORM-DISAGREEMENT",
            pairwise_wrap_params.clone(),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        wrap_coins_form: Some(
                            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::WrapCoinsFormDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::WrapCoins,
                relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
                expected_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
            },
        ),
        (
            "recipient_unwrap_refuses_asset_vs_entitlement_wrapped_envelope_disagreement",
            "BRANCH-REFUSE-WRAPPED-ENVELOPE-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides {
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    }),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientUnwrap(
                    build_recipient_unwrap_input_forms(RecipientUnwrapInputFormsOverrides {
                        recipient_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                        ),
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                        ),
                        wrapped_envelope_form: Some(
                            EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::WrappedEnvelopeFormDisagreement {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::WrappedEnvelope,
                relation: EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm,
                expected_form: EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                actual_form: EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            },
        ),
        (
            "pairwise_unwrap_refuses_hybrid_wrapped_envelope_on_pure_ml_kem_1024",
            "BRANCH-REFUSE-WRAPPED-ENVELOPE-FORM-DISAGREEMENT",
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
                    build_pairwise_unwrap_input_forms(PairwiseUnwrapInputFormsOverrides {
                        wrapped_envelope_form: Some(
                            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::WrappedEnvelopeFormDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::WrappedEnvelope,
                relation: EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm,
                expected_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
            },
        ),
    ];
    let max_pairwise_wrap_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                    pairwise_secrets_form: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                        declared_byte_length: MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                    }),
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
    let max_pairwise_wrap = accept_envelope(&deps, pairwise_wrap_params, max_pairwise_wrap_payload);

    // Assert
    for (case_name, branch_tag, outcome, expected) in results {
        assert_eq!(outcome, Err(expected), "{case_name} ({branch_tag})");
    }
    assert!(max_pairwise_wrap.is_ok());
} // accept_envelope_enforces_payload_pairwise_secrets_wrap_coins_and_wrapped_envelope_slots
