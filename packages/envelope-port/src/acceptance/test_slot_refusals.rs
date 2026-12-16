//! Unit tests for `envelope-port/acceptance` key-generation seed material-kind, seed byte-length, secret-key, public-key, and PoP statement input-slot refusals.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeInputSlot,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation,
    EnvelopeStagePlanParams, MAX_KEY_GENERATION_SEED_BYTES, MIN_KEY_GENERATION_SEED_BYTES,
    PairwiseGenerateKeysInputFormsOverrides, PairwiseUnwrapInputFormsOverrides,
    PairwiseVerifyPopInputFormsOverrides, PairwiseWrapInputFormsOverrides,
    RecipientGenerateKeysInputFormsOverrides, RecipientUnwrapInputFormsOverrides,
    RecipientVerifyPopInputFormsOverrides, build_envelope_member_declaration,
    build_pairwise_generate_keys_input_forms, build_pairwise_generate_keys_plan_params,
    build_pairwise_unwrap_input_forms, build_pairwise_unwrap_plan_params,
    build_pairwise_verify_pop_input_forms, build_pairwise_verify_pop_plan_params,
    build_pairwise_wrap_input_forms, build_pairwise_wrap_plan_params,
    build_recipient_generate_keys_input_forms, build_recipient_unwrap_input_forms,
    build_recipient_unwrap_plan_params, build_recipient_verify_pop_input_forms,
    build_recipient_verify_pop_plan_params,
};

use super::{
    EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides,
    EnvelopeCompositionRefusal, accept_envelope, build_envelope_acceptance_deps,
    build_envelope_acceptance_params, build_envelope_acceptance_payload,
};

/// Covers: IC-05, LC-08, BRANCH-REFUSE-DISALLOWED-SEED-MATERIAL-KIND, BRANCH-REFUSE-SEED-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_envelope refuses non-seed classifications (including HolderSeed) and declared byte widths outside 32..=64 on KeyGenerationSeed across RecipientGenerateKeys and PairwiseGenerateKeys, while admitting 32-byte and 64-byte DerivedKeyMaterial and EntropyDraw seeds.
/// Arrange: HolderSeed and 31-byte/65-byte seed descriptors on MlweCat5 RecipientGenerateKeys and MlKem1024 PairwiseGenerateKeys, alongside 64-byte EntropyDraw and DerivedKeyMaterial boundary controls.
/// Act: evaluate accept_envelope across the disallowed material-kind cases, out-of-bounds width cases, and 64-byte boundary controls.
/// Assert: disallowed material kinds return Err(DisallowedSeedMaterialKind), 31-byte and 65-byte seeds return Err(SeedByteLengthOutOfBounds), and 64-byte controls return Ok.
#[test]
fn accept_envelope_enforces_seed_material_kind_and_byte_length_bounds() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let recipient_params = build_envelope_acceptance_params(Default::default());
    let pairwise_params = build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
        declaration: Some(build_envelope_member_declaration(
            EnvelopeMemberDeclarationConstructorParamsOverrides {
                identifier: Some(EnvelopeIdentifier::MlKem1024),
                ..Default::default()
            },
        )),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseGenerateKeys(
            build_pairwise_generate_keys_plan_params(Default::default()),
        )),
    });
    let holder_seed_recipient_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
                build_recipient_generate_keys_input_forms(
                    RecipientGenerateKeysInputFormsOverrides {
                        key_generation_seed_form: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                        }),
                        ..Default::default()
                    },
                ),
            )),
        });
    let holder_seed_pairwise_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                build_pairwise_generate_keys_input_forms(PairwiseGenerateKeysInputFormsOverrides {
                    key_generation_seed_form: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                    }),
                    ..Default::default()
                }),
            )),
        });
    let under_min_recipient_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
                build_recipient_generate_keys_input_forms(
                    RecipientGenerateKeysInputFormsOverrides {
                        key_generation_seed_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 31,
                        }),
                        ..Default::default()
                    },
                ),
            )),
        });
    let over_max_pairwise_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                build_pairwise_generate_keys_input_forms(PairwiseGenerateKeysInputFormsOverrides {
                    key_generation_seed_form: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 65,
                    }),
                    ..Default::default()
                }),
            )),
        });
    let max_boundary_recipient_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
                build_recipient_generate_keys_input_forms(
                    RecipientGenerateKeysInputFormsOverrides {
                        key_generation_seed_form: Some(SecretFormDescriptor::EntropyDraw {
                            declared_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
                        }),
                        ..Default::default()
                    },
                ),
            )),
        });
    let max_boundary_pairwise_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                build_pairwise_generate_keys_input_forms(PairwiseGenerateKeysInputFormsOverrides {
                    key_generation_seed_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
                    }),
                    ..Default::default()
                }),
            )),
        });

    // Act
    let holder_seed_recipient = accept_envelope(
        &deps,
        recipient_params.clone(),
        holder_seed_recipient_payload,
    );
    let holder_seed_pairwise =
        accept_envelope(&deps, pairwise_params.clone(), holder_seed_pairwise_payload);
    let under_min_recipient =
        accept_envelope(&deps, recipient_params.clone(), under_min_recipient_payload);
    let over_max_pairwise =
        accept_envelope(&deps, pairwise_params.clone(), over_max_pairwise_payload);
    let max_recipient_ok = accept_envelope(&deps, recipient_params, max_boundary_recipient_payload);
    let max_pairwise_ok = accept_envelope(&deps, pairwise_params, max_boundary_pairwise_payload);

    // Assert
    assert_eq!(
        holder_seed_recipient,
        Err(EnvelopeCompositionRefusal::DisallowedSeedMaterialKind {
            member: EnvelopeIdentifier::MlweCat5,
            operation: EnvelopeOperation::GenerateKeys,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            attempted_material_kind: SecretMaterialKind::HolderSeed,
        })
    );
    assert_eq!(
        holder_seed_pairwise,
        Err(EnvelopeCompositionRefusal::DisallowedSeedMaterialKind {
            member: EnvelopeIdentifier::MlKem1024,
            operation: EnvelopeOperation::GenerateKeys,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            attempted_material_kind: SecretMaterialKind::HolderSeed,
        })
    );
    assert_eq!(
        under_min_recipient,
        Err(EnvelopeCompositionRefusal::SeedByteLengthOutOfBounds {
            member: EnvelopeIdentifier::MlweCat5,
            operation: EnvelopeOperation::GenerateKeys,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            min_bytes: 32,
            max_bytes: 64,
            attempted_bytes: 31,
        })
    );
    assert_eq!(
        over_max_pairwise,
        Err(EnvelopeCompositionRefusal::SeedByteLengthOutOfBounds {
            member: EnvelopeIdentifier::MlKem1024,
            operation: EnvelopeOperation::GenerateKeys,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            min_bytes: 32,
            max_bytes: 64,
            attempted_bytes: 65,
        })
    );
    assert!(max_recipient_ok.is_ok());
    assert!(max_pairwise_ok.is_ok());
} // accept_envelope_enforces_seed_material_kind_and_byte_length_bounds

/// Covers: IC-05, LC-08, BRANCH-REFUSE-SECRET-KEY-FORM-DISAGREEMENT, BRANCH-REFUSE-PUBLIC-KEY-FORM-DISAGREEMENT, BRANCH-REFUSE-POP-STATEMENT-FORM-DISAGREEMENT
/// Contract: accept_envelope enforces RecipientSecretKey ahead of RecipientPublicKey on Unwrap and RecipientPublicKey ahead of PopStatement on VerifyPop, refusing wrong-algebra or wrong-role key and PoP descriptors across recipient and pairwise operations.
/// Arrange: seven-case table covering secret-key disagreement on RecipientUnwrap (with public key also mismatched to prove slot precedence) and PairwiseUnwrap, public-key disagreement across RecipientVerifyPop, PairwiseWrap, and RecipientUnwrap, and PoP statement disagreement across RecipientVerifyPop and PairwiseVerifyPop.
/// Act: evaluate accept_envelope across all seven key and PoP slot-disagreement cases.
/// Assert: every case returns the exact SecretKeyFormDisagreement, PublicKeyFormDisagreement, or PopStatementFormDisagreement refusal in EnvelopeInputForms field order.
#[test]
fn accept_envelope_refuses_secret_key_public_key_and_pop_statement_form_disagreements_in_slot_order()
 {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let cases = [
        (
            "recipient_unwrap_checks_secret_key_ahead_of_public_key",
            "BRANCH-REFUSE-SECRET-KEY-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(Default::default()),
                )),
                ..Default::default()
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
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::SecretKeyFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::RecipientSecretKey,
                relation: EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra,
                expected_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
            },
        ),
        (
            "pairwise_unwrap_refuses_recipient_custody_secret_key_form",
            "BRANCH-REFUSE-SECRET-KEY-FORM-DISAGREEMENT",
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
                        recipient_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::SecretKeyFormDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::RecipientSecretKey,
                relation: EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra,
                expected_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            },
        ),
        (
            "recipient_verify_pop_checks_public_key_ahead_of_pop_statement",
            "BRANCH-REFUSE-PUBLIC-KEY-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                    build_recipient_verify_pop_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                    build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                        ),
                        pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::PublicKeyFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::RecipientPublicKey,
                relation: EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            },
        ),
        (
            "pairwise_wrap_refuses_mismatched_public_key_form",
            "BRANCH-REFUSE-PUBLIC-KEY-FORM-DISAGREEMENT",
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
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::PublicKeyFormDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::RecipientPublicKey,
                relation: EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
                expected_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            },
        ),
        (
            "recipient_unwrap_refuses_mismatched_public_key_when_secret_key_matches",
            "BRANCH-REFUSE-PUBLIC-KEY-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientUnwrap(
                    build_recipient_unwrap_input_forms(RecipientUnwrapInputFormsOverrides {
                        recipient_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::PublicKeyFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::RecipientPublicKey,
                relation: EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            },
        ),
        (
            "recipient_verify_pop_refuses_mismatched_pop_statement_form",
            "BRANCH-REFUSE-POP-STATEMENT-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                    build_recipient_verify_pop_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                    build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                        pop_statement_form: Some(PopStatementFormDescriptor::MlweCat3T1ShortKeyPop),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::PopStatementFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::PopStatement,
                relation: EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments,
                expected_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                actual_form: PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            },
        ),
        (
            "pairwise_verify_pop_refuses_mismatched_pop_statement_form",
            "BRANCH-REFUSE-POP-STATEMENT-FORM-DISAGREEMENT",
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
                    build_pairwise_verify_pop_input_forms(PairwiseVerifyPopInputFormsOverrides {
                        pop_statement_form: Some(
                            PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::PopStatementFormDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::PopStatement,
                relation: EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments,
                expected_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                actual_form: PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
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
} // accept_envelope_refuses_secret_key_public_key_and_pop_statement_form_disagreements_in_slot_order
