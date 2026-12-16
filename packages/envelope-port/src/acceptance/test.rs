//! Unit tests for `envelope-port/acceptance` builders, function mock, channel-role alignment, and stage-bundle alignment.

use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputForms,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation, EnvelopeOutputForms,
    EnvelopeStagePlanParams, RecipientGenerateKeysOutputForms, build_envelope_member_declaration,
    build_pairwise_generate_keys_input_forms, build_pairwise_generate_keys_plan_params,
    build_pairwise_unwrap_input_forms, build_pairwise_unwrap_plan_params,
    build_pairwise_verify_pop_input_forms, build_pairwise_verify_pop_plan_params,
    build_pairwise_wrap_input_forms, build_pairwise_wrap_plan_params,
    build_recipient_unwrap_input_forms, build_recipient_unwrap_plan_params,
    build_recipient_verify_pop_input_forms, build_recipient_verify_pop_plan_params,
    build_recipient_wrap_input_forms, build_recipient_wrap_plan_params,
};

use super::{
    EnvelopeAcceptanceFn, EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides,
    EnvelopeCompositionRefusal, accept_envelope, build_envelope_acceptance_deps,
    build_envelope_acceptance_params, build_envelope_acceptance_payload, mock_accept_envelope,
};

/// Covers: IC-05, LC-08, BRANCH-ACCEPT-RECIPIENT-GENERATE-KEYS
/// Contract: default test-support builders construct aligned MlweCat5 RecipientGenerateKeys inputs accepted by accept_envelope, and mock_accept_envelope satisfies EnvelopeAcceptanceFn returning the matching MlweCat5 output forms.
/// Arrange: default built EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, and EnvelopeAcceptancePayload plus mock_accept_envelope typed as EnvelopeAcceptanceFn.
/// Act: invoke accept_envelope and mock_accept_envelope on default built fixtures.
/// Assert: both calls return Ok(EnvelopeOutputForms::RecipientGenerateKeys) carrying ModuleLweCat5Recipient public/secret key forms and MlweCat5T1ShortKeyPop.
#[test]
fn default_builders_and_mock_accept_envelope_align_on_mlwe_cat5_recipient_generate_keys() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let params = build_envelope_acceptance_params(Default::default());
    let payload = build_envelope_acceptance_payload(Default::default());
    let mock_fn: EnvelopeAcceptanceFn = mock_accept_envelope;

    // Act
    let real_outcome = accept_envelope(&deps, params.clone(), payload);
    let mock_outcome = mock_fn(&deps, params, payload);

    // Assert
    let expected = Ok(EnvelopeOutputForms::RecipientGenerateKeys(
        RecipientGenerateKeysOutputForms {
            public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        },
    ));
    assert_eq!(real_outcome, expected);
    assert_eq!(mock_outcome, expected);
} // default_builders_and_mock_accept_envelope_align_on_mlwe_cat5_recipient_generate_keys

/// Covers: IC-05, LC-08, BRANCH-REFUSE-CHANNEL-ROLE-MISMATCH
/// Contract: accept_envelope refuses cross-role stage composition when plan_params.channel_role() diverges from declaration.channel_role() in either direction, while admitting role-aligned pairwise stages.
/// Arrange: MlweCat5 paired with PairwiseGenerateKeys plan/input forms, MlKem1024 paired with RecipientWrap plan/input forms, and role-aligned MlKem1024 paired with PairwiseGenerateKeys plan/input forms.
/// Act: evaluate accept_envelope on both cross-role pairs and the role-aligned control.
/// Assert: both cross-role pairs return Err(EnvelopeCompositionRefusal::ChannelRoleMismatch) naming the member, declared_role, and attempted_role, while the role-aligned control returns Ok.
#[test]
fn accept_envelope_refuses_channel_role_mismatch_in_both_directions() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let recipient_on_pairwise_params =
        build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
            plan_params: Some(EnvelopeStagePlanParams::PairwiseGenerateKeys(
                build_pairwise_generate_keys_plan_params(Default::default()),
            )),
            ..Default::default()
        });
    let pairwise_gen_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                build_pairwise_generate_keys_input_forms(Default::default()),
            )),
        });
    let pairwise_on_recipient_params =
        build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
            declaration: Some(build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlKem1024),
                    ..Default::default()
                },
            )),
            plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                build_recipient_wrap_plan_params(Default::default()),
            )),
        });
    let recipient_wrap_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientWrap(
                build_recipient_wrap_input_forms(Default::default()),
            )),
        });
    let aligned_pairwise_params =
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
        });

    // Act
    let recipient_refusal =
        accept_envelope(&deps, recipient_on_pairwise_params, pairwise_gen_payload);
    let pairwise_refusal =
        accept_envelope(&deps, pairwise_on_recipient_params, recipient_wrap_payload);
    let aligned_pairwise = accept_envelope(&deps, aligned_pairwise_params, pairwise_gen_payload);

    // Assert
    assert_eq!(
        recipient_refusal,
        Err(EnvelopeCompositionRefusal::ChannelRoleMismatch {
            member: EnvelopeIdentifier::MlweCat5,
            declared_role: EnvelopeChannelRole::RecipientDelivery,
            attempted_role: EnvelopeChannelRole::PairwiseDevicePairing,
        })
    );
    assert_eq!(
        pairwise_refusal,
        Err(EnvelopeCompositionRefusal::ChannelRoleMismatch {
            member: EnvelopeIdentifier::MlKem1024,
            declared_role: EnvelopeChannelRole::PairwiseDevicePairing,
            attempted_role: EnvelopeChannelRole::RecipientDelivery,
        })
    );
    assert!(aligned_pairwise.is_ok());
} // accept_envelope_refuses_channel_role_mismatch_in_both_directions

/// Covers: IC-05, LC-08, BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT
/// Contract: when declaration and plan_params agree on channel_role, accept_envelope refuses any (EnvelopeChannelRole, EnvelopeOperation) mismatch between plan_params and payload.input_forms ahead of slot inspection.
/// Arrange: table of eight role-aligned (declaration, plan_params) stages across all eight EnvelopeStagePlanParams variants paired with mismatched EnvelopeInputForms variants.
/// Act: evaluate accept_envelope on every mismatched stage bundle row.
/// Assert: every row returns Err(EnvelopeCompositionRefusal::StageBundleDisagreement) carrying the exact member, plan_role, plan_operation, input_role, and input_operation.
#[test]
fn accept_envelope_refuses_stage_bundle_disagreement_across_all_eight_plan_variants() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let cases = [
        (
            "recipient_generate_keys_with_pairwise_generate_keys_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
            build_envelope_acceptance_params(Default::default()),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                    build_pairwise_generate_keys_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                plan_role: EnvelopeChannelRole::RecipientDelivery,
                plan_operation: EnvelopeOperation::GenerateKeys,
                input_role: EnvelopeChannelRole::PairwiseDevicePairing,
                input_operation: EnvelopeOperation::GenerateKeys,
            },
        ),
        (
            "recipient_verify_pop_with_recipient_generate_keys_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                    build_recipient_verify_pop_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(Default::default()),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                plan_role: EnvelopeChannelRole::RecipientDelivery,
                plan_operation: EnvelopeOperation::VerifyPop,
                input_role: EnvelopeChannelRole::RecipientDelivery,
                input_operation: EnvelopeOperation::GenerateKeys,
            },
        ),
        (
            "recipient_wrap_with_recipient_unwrap_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
                    build_recipient_wrap_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientUnwrap(
                    build_recipient_unwrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                plan_role: EnvelopeChannelRole::RecipientDelivery,
                plan_operation: EnvelopeOperation::Wrap,
                input_role: EnvelopeChannelRole::RecipientDelivery,
                input_operation: EnvelopeOperation::Unwrap,
            },
        ),
        (
            "recipient_unwrap_with_recipient_wrap_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
                    build_recipient_unwrap_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientWrap(
                    build_recipient_wrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                plan_role: EnvelopeChannelRole::RecipientDelivery,
                plan_operation: EnvelopeOperation::Unwrap,
                input_role: EnvelopeChannelRole::RecipientDelivery,
                input_operation: EnvelopeOperation::Wrap,
            },
        ),
        (
            "pairwise_generate_keys_with_pairwise_verify_pop_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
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
                input_forms: Some(EnvelopeInputForms::PairwiseVerifyPop(
                    build_pairwise_verify_pop_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                plan_role: EnvelopeChannelRole::PairwiseDevicePairing,
                plan_operation: EnvelopeOperation::GenerateKeys,
                input_role: EnvelopeChannelRole::PairwiseDevicePairing,
                input_operation: EnvelopeOperation::VerifyPop,
            },
        ),
        (
            "pairwise_verify_pop_with_recipient_verify_pop_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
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
                input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                    build_recipient_verify_pop_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                plan_role: EnvelopeChannelRole::PairwiseDevicePairing,
                plan_operation: EnvelopeOperation::VerifyPop,
                input_role: EnvelopeChannelRole::RecipientDelivery,
                input_operation: EnvelopeOperation::VerifyPop,
            },
        ),
        (
            "pairwise_wrap_with_pairwise_unwrap_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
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
                input_forms: Some(EnvelopeInputForms::PairwiseUnwrap(
                    build_pairwise_unwrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                plan_role: EnvelopeChannelRole::PairwiseDevicePairing,
                plan_operation: EnvelopeOperation::Wrap,
                input_role: EnvelopeChannelRole::PairwiseDevicePairing,
                input_operation: EnvelopeOperation::Unwrap,
            },
        ),
        (
            "pairwise_unwrap_with_pairwise_wrap_inputs",
            "BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT",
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
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::StageBundleDisagreement {
                member: EnvelopeIdentifier::MlKem1024,
                plan_role: EnvelopeChannelRole::PairwiseDevicePairing,
                plan_operation: EnvelopeOperation::Unwrap,
                input_role: EnvelopeChannelRole::PairwiseDevicePairing,
                input_operation: EnvelopeOperation::Wrap,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, branch_tag, params, payload, expected_refusal)| {
                (
                    case_name,
                    branch_tag,
                    accept_envelope(&deps, params, payload),
                    expected_refusal,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected_refusal) in results {
        assert_eq!(outcome, Err(expected_refusal), "{case_name} ({branch_tag})");
    }
} // accept_envelope_refuses_stage_bundle_disagreement_across_all_eight_plan_variants
