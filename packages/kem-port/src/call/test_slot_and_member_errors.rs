//! Unit tests for [`super::call_kem`] pre-dispatch slot-form refusals, opaque member error propagation, and single-use move recovery.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProductConstructorParamsOverrides, build_capsule_product,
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
    KemIdentifier, KemInputSlot, KemOperation, KemStagePlanParamsOverrides,
    build_kem_stage_plan_params,
};
use crate::error::{KemDisposition, KemError, KemUnconsumedInput, SampleKemMemberError};
use crate::port::{
    KemDecapsulateInputOverrides, KemEntitlementIdentityBindingOverrides, KemIdentityBinding,
    KemIssueInputOverrides, KemPortInput, KemReissueInputOverrides, build_kem_decapsulate_input,
    build_kem_entitlement_identity_binding, build_kem_issue_input, build_kem_reissue_input,
};

use super::test::poll_ready;
use super::{
    DeterministicTestKemMember, KemCallDepsOverrides, KemCallParamsOverrides,
    KemCallPayloadOverrides, KemInvocationEnvelope, KemPortMember, TestKemFaultMode,
    build_kem_call_deps, build_kem_call_params, build_kem_call_payload, call_kem,
};

/// Covers: CD-08@v3, CR-08@v3, BRANCH-CALL-SLOT-FORM-REFUSAL@v3
/// Contract: call_kem refuses mismatched individual input slot descriptors before member invocation with ReceiptFormRefusal { expected_slot: Some(slot) } and single-use move recovery.
/// Arrange: build KemCallDeps and construct slot-mismatched Issue (IssuanceSecret), Reissue (SourceCredential and IdentityBinding), and Decapsulate (Capsule) payloads against C12MpCat5 Asset plans.
/// Act: invoke call_kem across all four mismatched slot payloads and extract recovered single-use inputs.
/// Assert: each refusal equals whole-error KemError::from_receipt_form_refusal with Some(slot) and returns any single-use input intact by move.
#[test]
fn call_kem_refuses_mismatched_input_slot_forms_with_offending_slot_and_recovery() {
    // Arrange
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let expected_foreign_secret_eq =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            view: None,
        });
    let expected_foreign_secret_extract =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            view: None,
        });
    let expected_foreign_cred_eq =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        });
    let expected_foreign_cred_extract =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        });
    let expected_binding_cred_eq =
        build_kem_reissue_input(KemReissueInputOverrides::default()).source_credential;
    let expected_binding_cred_extract =
        build_kem_reissue_input(KemReissueInputOverrides::default()).source_credential;

    // Act
    let secret_slot_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::C12MpCat5),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Issue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
                build_kem_issue_input(KemIssueInputOverrides {
                    issuance_secret: Some(build_issuance_secret_product(
                        IssuanceSecretProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
                            ),
                            view: None,
                        },
                    )),
                    ..KemIssueInputOverrides::default()
                }),
            ))),
        }),
    ))
    .expect_err("mismatched IssuanceSecret slot must be refused");

    let cred_slot_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::C12MpCat5),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Reissue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Resale)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Reissue(
                build_kem_reissue_input(KemReissueInputOverrides {
                    source_credential: Some(build_single_use_credential_product(
                        SingleUseCredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            view: None,
                        },
                    )),
                    ..KemReissueInputOverrides::default()
                }),
            ))),
        }),
    ))
    .expect_err("mismatched SourceCredential slot must be refused");

    let binding_slot_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::C12MpCat5),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Reissue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Resale)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Reissue(
                build_kem_reissue_input(KemReissueInputOverrides {
                    identity_binding: Some(KemIdentityBinding::EntitlementToken(
                        build_kem_entitlement_identity_binding(
                            KemEntitlementIdentityBindingOverrides::default(),
                        ),
                    )),
                    ..KemReissueInputOverrides::default()
                }),
            ))),
        }),
    ))
    .expect_err("mismatched IdentityBinding slot must be refused");

    let capsule_slot_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::C12MpCat5),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Decapsulate),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Decapsulate(
                build_kem_decapsulate_input(KemDecapsulateInputOverrides {
                    capsule: Some(build_capsule_product(
                        CapsuleProductConstructorParamsOverrides {
                            form_descriptor: Some(CapsuleFormDescriptor::BonehBoyenBn254Asset),
                            view: None,
                        },
                    )),
                    ..KemDecapsulateInputOverrides::default()
                }),
            ))),
        }),
    ))
    .expect_err("mismatched Capsule slot must be refused");

    // Assert
    assert_eq!(
        secret_slot_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Issue,
            Some(KemInputSlot::IssuanceSecret),
            Some(KemUnconsumedInput::IssuanceSecret(
                expected_foreign_secret_eq
            )),
        )
    );
    assert_eq!(
        secret_slot_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::IssuanceSecret(
            expected_foreign_secret_extract
        ))
    );
    assert_eq!(
        cred_slot_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Reissue,
            Some(KemInputSlot::SourceCredential),
            Some(KemUnconsumedInput::Credential(expected_foreign_cred_eq)),
        )
    );
    assert_eq!(
        cred_slot_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::Credential(
            expected_foreign_cred_extract
        ))
    );
    assert_eq!(
        binding_slot_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Reissue,
            Some(KemInputSlot::IdentityBinding),
            Some(KemUnconsumedInput::Credential(expected_binding_cred_eq)),
        )
    );
    assert_eq!(
        binding_slot_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::Credential(
            expected_binding_cred_extract
        ))
    );
    assert_eq!(
        capsule_slot_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Decapsulate,
            Some(KemInputSlot::Capsule),
            None,
        )
    );
    assert_eq!(capsule_slot_err.into_unconsumed_single_use(), None);
} // call_kem_refuses_mismatched_input_slot_forms_with_offending_slot_and_recovery

/// Covers: CR-08@v3, BRANCH-CALL-PROPAGATE-MEMBER-ERROR@v3
/// Contract: call_kem surfaces member-originated KemError outcomes unchanged preserving KemDisposition, reference-downcast opaque member sources, and move-recovered KemUnconsumedInput.
/// Arrange: wire Bb1Bn254Arkworks with DeterministicTestKemMember::with_fault_mode(ReturnMemberValueRefusal) and build an accepted Bb1Bn254Arkworks Asset Issue Mint payload carrying a 32-byte secret canary IssuanceSecretProduct and matching ParameterSetProduct.
/// Act: invoke call_kem and inspect disposition, downcast_member_source_ref, Error::source, and into_unconsumed_single_use.
/// Assert: outer error equals KemError::from_value_refusal_member(SampleKemMemberError::AlgebraicInvariantRefused, Some(expected_secret)), both downcast paths recover &SampleKemMemberError::AlgebraicInvariantRefused, and the IssuanceSecretProduct is recovered intact.
#[test]
fn call_kem_propagates_member_errors_unchanged_preserving_opaque_source_and_recovery() {
    // Arrange
    let failing_member: KemPortMember = Arc::new(DeterministicTestKemMember::with_fault_mode(
        KemIdentifier::Bb1Bn254Arkworks,
        TestKemFaultMode::ReturnMemberValueRefusal,
    ));
    let deps = build_kem_call_deps(KemCallDepsOverrides {
        members: Some(BTreeMap::from([(
            KemIdentifier::Bb1Bn254Arkworks,
            failing_member,
        )])),
    });
    let canary_text = "MEMBER_ERR_SECRET_CANARY_32BYTE!";
    let expected_secret_for_eq =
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
    let expected_secret_for_extract =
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
    let params = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
        })),
    });
    let payload = build_kem_call_payload(KemCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
            build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(build_parameter_set_product(
                    ParameterSetProductConstructorParamsOverrides {
                        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
                        view: None,
                    },
                )),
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

    // Act
    let err = poll_ready(call_kem(&deps, params, payload))
        .expect_err("fault-injected member must return ValueRefusal");
    let downcast_ref = err.downcast_member_source_ref::<SampleKemMemberError>();
    let std_source_ref = err
        .source()
        .and_then(|src| src.downcast_ref::<SampleKemMemberError>());

    // Assert
    assert_eq!(err.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(
        downcast_ref,
        Some(&SampleKemMemberError::AlgebraicInvariantRefused)
    );
    assert_eq!(
        std_source_ref,
        Some(&SampleKemMemberError::AlgebraicInvariantRefused)
    );
    assert_eq!(
        err,
        KemError::from_value_refusal_member(
            SampleKemMemberError::AlgebraicInvariantRefused,
            Some(KemUnconsumedInput::IssuanceSecret(expected_secret_for_eq)),
        )
    );
    assert_eq!(
        err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::IssuanceSecret(
            expected_secret_for_extract
        ))
    );
} // call_kem_propagates_member_errors_unchanged_preserving_opaque_source_and_recovery
