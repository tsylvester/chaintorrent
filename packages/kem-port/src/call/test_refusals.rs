//! Unit tests for [`super::call_kem`] unselected-member refusals, pre-dispatch stage/CD-08 grant-scope refusals, and single-use input move recovery.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretView, PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
    build_parameter_set_product, build_single_use_credential_product,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::declaration::{
    KemIdentifier, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use crate::error::{KemError, KemUnconsumedInput};
use crate::port::{
    KemEntitlementIdentityBindingOverrides, KemIdentityBinding, KemIssueInputOverrides,
    KemPortInput, KemReissueInputOverrides, build_kem_entitlement_identity_binding,
    build_kem_issue_input, build_kem_reissue_input,
};

use super::test::poll_ready;
use super::{
    DeterministicTestKemMember, KemCallDepsOverrides, KemCallParamsOverrides,
    KemCallPayloadOverrides, KemInvocationEnvelope, KemPortMember, build_kem_call_deps,
    build_kem_call_params, build_kem_call_payload, call_kem,
};

/// Covers: CR-08@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_kem refuses an unwired KemIdentifier before member invocation as PreEffectFailure UnselectedIdentifier while returning single-use inputs intact by move.
/// Arrange: wire KemCallDeps with only C12MpCat5, build a SagaCompensation StageIdempotencyKey ([0xAB; 32], [0xCD; 64], 1_700_000_055_000), and request DualC12Bls12_381 Issue carrying a secret-canary IssuanceSecretProduct alongside a Setup request carrying zero single-use inputs.
/// Act: invoke call_kem for both unselected-identifier calls and extract unconsumed single-use inputs.
/// Assert: Issue resolves to whole-error KemError::from_unselected_identifier recovering the exact IssuanceSecretProduct, and Setup resolves to KemError::from_unselected_identifier with None recovery.
#[test]
fn call_kem_refuses_unselected_identifier_with_pre_effect_failure_and_single_use_recovery() {
    // Arrange
    let only_cat5: KemPortMember =
        Arc::new(DeterministicTestKemMember::new(KemIdentifier::C12MpCat5));
    let deps = build_kem_call_deps(KemCallDepsOverrides {
        members: Some(BTreeMap::from([(KemIdentifier::C12MpCat5, only_cat5)])),
    });
    let canary_text = "UNSELECTED_ALPHA_CANARY_32BYTES!";
    let expected_secret_eq =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            view: Some(IssuanceSecretView::BonehBoyenBn254Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        parameter_set_digest: None,
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(canary_text.as_bytes().to_vec()),
                            },
                        )),
                    },
                ),
            )),
        });
    let expected_secret_extract =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            view: Some(IssuanceSecretView::BonehBoyenBn254Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        parameter_set_digest: None,
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(canary_text.as_bytes().to_vec()),
                            },
                        )),
                    },
                ),
            )),
        });
    let custom_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_055_000),
    });
    let issue_params = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::DualC12Bls12_381),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Entitlement),
            delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
        })),
    });
    let issue_payload = build_kem_call_payload(KemCallPayloadOverrides {
        idempotency_key: Some(custom_key),
        envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
            build_kem_issue_input(KemIssueInputOverrides {
                issuance_secret: Some(build_issuance_secret_product(
                    IssuanceSecretProductConstructorParamsOverrides {
                        form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
                        view: Some(IssuanceSecretView::BonehBoyenBn254Asset(
                            build_boneh_boyen_issuance_secret_material_view(
                                BonehBoyenIssuanceSecretMaterialViewOverrides {
                                    parameter_set_digest: None,
                                    master_scalar_alpha: Some(build_secret_wrapper(
                                        SecretWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                SecretFormDescriptor::IssuanceSecret {
                                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                                },
                                            ),
                                            secret_bytes: Some(canary_text.as_bytes().to_vec()),
                                        },
                                    )),
                                },
                            ),
                        )),
                    },
                )),
                ..KemIssueInputOverrides::default()
            }),
        ))),
    });
    let setup_params = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
        plan_params: None,
    });

    // Act
    let issue_err = poll_ready(call_kem(&deps, issue_params, issue_payload))
        .expect_err("unselected DualC12Bls12_381 Issue must be refused");
    let setup_err = poll_ready(call_kem(
        &deps,
        setup_params,
        build_kem_call_payload(KemCallPayloadOverrides::default()),
    ))
    .expect_err("unselected Bb1Bn254Arkworks Setup must be refused");

    // Assert
    assert_eq!(
        issue_err,
        KemError::from_unselected_identifier(
            KemIdentifier::DualC12Bls12_381,
            Some(KemUnconsumedInput::IssuanceSecret(expected_secret_eq)),
        )
    );
    assert_eq!(
        issue_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::IssuanceSecret(expected_secret_extract))
    );
    assert_eq!(
        setup_err,
        KemError::from_unselected_identifier(KemIdentifier::Bb1Bn254Arkworks, None)
    );
    assert_eq!(setup_err.into_unconsumed_single_use(), None);
} // call_kem_refuses_unselected_identifier_with_pre_effect_failure_and_single_use_recovery

/// Covers: CD-08@v3, CR-08@v3, BRANCH-CALL-STAGE-OR-GRANT-SCOPE-REFUSAL@v3
/// Contract: call_kem refuses CD-08@v3 Entitlement-scope Grant, unsupported member scopes, invalid operation-purpose pairs, and operation-envelope disagreements as ValueRefusal ReceiptFormRefusal { expected_slot: None } with single-use move recovery.
/// Arrange: build KemCallDeps across all seven members, an Entitlement-scoped DualC12Bls12_381 Grant Reissue payload, an unsupported C12MpCat5 Entitlement Issue payload, and a Setup-planned payload carrying an Issue envelope.
/// Act: invoke call_kem on all three pre-dispatch stage/grant refusal cases and extract recovered single-use wrappers.
/// Assert: each call returns whole-error ValueRefusal ReceiptFormRefusal with expected_slot == None and preserves the incoming single-use wrapper intact by move.
#[test]
fn call_kem_refuses_stage_and_cd08_entitlement_grant_with_none_expected_slot_and_recovery() {
    // Arrange
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let expected_dual_cred_eq =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::AlternativeDDualEntitlement),
            view: None,
        });
    let expected_dual_cred_extract =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::AlternativeDDualEntitlement),
            view: None,
        });
    let expected_cat5_secret_eq =
        build_kem_issue_input(KemIssueInputOverrides::default()).issuance_secret;
    let expected_cat5_secret_extract =
        build_kem_issue_input(KemIssueInputOverrides::default()).issuance_secret;
    let expected_disagree_secret_eq =
        build_kem_issue_input(KemIssueInputOverrides::default()).issuance_secret;
    let expected_disagree_secret_extract =
        build_kem_issue_input(KemIssueInputOverrides::default()).issuance_secret;

    // Act
    let grant_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::DualC12Bls12_381),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Reissue),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Reissue(
                build_kem_reissue_input(KemReissueInputOverrides {
                    parameter_set: Some(build_parameter_set_product(
                        ParameterSetProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                            ),
                            view: None,
                        },
                    )),
                    source_credential: Some(build_single_use_credential_product(
                        SingleUseCredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                            ),
                            view: None,
                        },
                    )),
                    identity_binding: Some(KemIdentityBinding::EntitlementToken(
                        build_kem_entitlement_identity_binding(
                            KemEntitlementIdentityBindingOverrides::default(),
                        ),
                    )),
                }),
            ))),
        }),
    ))
    .expect_err("CD-08 Entitlement Grant Reissue must be refused");

    let scope_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::C12MpCat5),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Issue),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
                build_kem_issue_input(KemIssueInputOverrides::default()),
            ))),
        }),
    ))
    .expect_err("unsupported C12MpCat5 Entitlement Issue must be refused");

    let disagree_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides::default()),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
                build_kem_issue_input(KemIssueInputOverrides::default()),
            ))),
        }),
    ))
    .expect_err("operation-envelope disagreement must be refused");

    // Assert
    assert_eq!(
        grant_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Reissue,
            None,
            Some(KemUnconsumedInput::Credential(expected_dual_cred_eq)),
        )
    );
    assert_eq!(
        grant_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::Credential(expected_dual_cred_extract))
    );
    assert_eq!(
        scope_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Issue,
            None,
            Some(KemUnconsumedInput::IssuanceSecret(expected_cat5_secret_eq)),
        )
    );
    assert_eq!(
        scope_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::IssuanceSecret(
            expected_cat5_secret_extract
        ))
    );
    assert_eq!(
        disagree_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Setup,
            None,
            Some(KemUnconsumedInput::IssuanceSecret(
                expected_disagree_secret_eq
            )),
        )
    );
    assert_eq!(
        disagree_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::IssuanceSecret(
            expected_disagree_secret_extract
        ))
    );
} // call_kem_refuses_stage_and_cd08_entitlement_grant_with_none_expected_slot_and_recovery
