//! Unit tests for [`super`] covering `CD-08` entitlement-scope grant refusal with single-use credential recovery and pre-output member refusals with opaque member-source downcasting and single-use issuance-secret recovery.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::credential_forms::{
    C12MpIssuanceSecretMaterialViewOverrides, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretView, MIN_C12_MP_TRAPDOOR_T0_BYTES, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ReissueWitnessFormDescriptor,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_c12_mp_issuance_secret_material_view, build_issuance_secret_product,
    build_parameter_set_product, build_single_use_credential_product,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::declaration::{KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params};
use crate::error::{
    KemDisposition, KemError, KemErrorCauseKind, KemSingleUseProductKind, KemUnconsumedInput,
    SampleKemMemberError,
};

use super::test::{TestScopeValidatingKemPort, poll_ready};
use super::{
    IKemPort, KemEntitlementIdentityBindingOverrides, KemIdentityBinding, KemIssueInputOverrides,
    KemIssueParamsOverrides, KemIssuePayloadOverrides, KemReissueInputOverrides,
    KemReissueParamsOverrides, KemReissuePayloadOverrides, build_kem_entitlement_identity_binding,
    build_kem_issue_input, build_kem_issue_params, build_kem_issue_payload,
    build_kem_reissue_input, build_kem_reissue_params, build_kem_reissue_payload,
};

/// Covers: CD-08, CR-08
/// Contract: `IKemPort::reissue` refuses holder-assisted `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` before single-use commit, returning the move-only `SingleUseCredentialProduct` unconsumed inside `KemError`, while admitting `DeliveryPurpose::Grant` under `IdentityScope::Asset` with `SingleUseCommitMode::HolderAssistedGrantEmission`.
/// Arrange: `&dyn IKemPort` over `TestScopeValidatingKemPort`, an entitlement-scoped `BonehBoyenBls12_381Entitlement` `SingleUseCredentialProduct` with `KemIdentityBinding::EntitlementToken` under `Entitlement` `Grant` params, and an asset-scoped `C12MpCat5Asset` `SingleUseCredentialProduct` with `KemIdentityBinding::AssetDeployment` under `Asset` `Grant` params.
/// Act: invoke `port.reissue` on the entitlement-scoped grant payload and on the asset-scoped grant payload.
/// Assert: entitlement grant returns whole `KemError::from_receipt_form_refusal(KemOperation::Reissue, None, ...)` whose extracted single-use credential equals the original entitlement credential in constant time, and asset grant succeeds with `SingleUseCommitMode::HolderAssistedGrantEmission`, `SingleUseScope::AssetScope`, and `ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer`.
#[test]
fn reissue_refuses_entitlement_scope_holder_grant_and_recovers_unconsumed_credential() {
    // Arrange
    let concrete = TestScopeValidatingKemPort {
        refuse_issue_with_member_error: None,
    };
    let port: &dyn IKemPort = &concrete;
    let entitlement_grant_params = build_kem_reissue_params(KemReissueParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Reissue),
            identity_scope: Some(IdentityScope::Entitlement),
            delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
        })),
    });
    let entitlement_credential_for_call =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement),
            view: None,
        });
    let expected_entitlement_credential =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement),
            view: None,
        });
    let entitlement_payload = build_kem_reissue_payload(KemReissuePayloadOverrides {
        input: Some(build_kem_reissue_input(KemReissueInputOverrides {
            parameter_set: Some(build_parameter_set_product(
                ParameterSetProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
                    ),
                    view: None,
                },
            )),
            source_credential: Some(entitlement_credential_for_call),
            identity_binding: Some(KemIdentityBinding::EntitlementToken(
                build_kem_entitlement_identity_binding(
                    KemEntitlementIdentityBindingOverrides::default(),
                ),
            )),
        })),
        ..KemReissuePayloadOverrides::default()
    });
    let asset_grant_params = build_kem_reissue_params(KemReissueParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Reissue),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
        })),
    });
    let asset_grant_payload = build_kem_reissue_payload(KemReissuePayloadOverrides::default());

    // Act
    let entitlement_result =
        poll_ready(port.reissue(entitlement_grant_params, entitlement_payload));
    let asset_result = poll_ready(port.reissue(asset_grant_params, asset_grant_payload));

    // Assert
    let expected_outer_error = KemError::from_receipt_form_refusal(
        KemOperation::Reissue,
        None,
        Some(KemUnconsumedInput::Credential(
            build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                    ),
                    view: None,
                },
            ),
        )),
    );
    let refusal = entitlement_result.expect_err("entitlement grant must fail closed per CD-08");
    assert_eq!(refusal, expected_outer_error);
    let recovered_credential = refusal
        .into_unconsumed_single_use()
        .expect("pre-effect receipt refusal must preserve single-use credential")
        .try_into_credential()
        .expect("recovered single-use wrapper must be Credential");
    assert_eq!(recovered_credential, expected_entitlement_credential);

    let asset_output = asset_result.expect("asset-scoped grant must succeed per CD-08");
    assert_eq!(
        asset_output.source_credential_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        asset_output
            .source_credential_commit_receipt
            .form_descriptor
            .scope(),
        SingleUseScope::AssetScope
    );
    assert_eq!(
        asset_output.reissue_witness.form_descriptor(),
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer
    );
} // reissue_refuses_entitlement_scope_holder_grant_and_recovers_unconsumed_credential

/// Covers: CR-08
/// Contract: when an `IKemPort::issue` member raises a pre-output `ValueRefusal`, `KemError` preserves the concrete member error behind opaque thread-safe downcasting and returns the incoming move-only `IssuanceSecretProduct` unconsumed by move.
/// Arrange: `&dyn IKemPort` configured to refuse `issue` with `SampleKemMemberError::InnerCollaboratorFailure` and a `KemIssuePayload` carrying a distinct non-default `C12MpCat5Asset` `IssuanceSecretProduct`.
/// Act: invoke `port.issue`, assert whole outer `KemError` equality and reference downcast, and extract the unconsumed `IssuanceSecretProduct` by move.
/// Assert: outer error equals `KemError::from_value_refusal_member(SampleKemMemberError::InnerCollaboratorFailure, Some(KemUnconsumedInput::IssuanceSecret(...)))` with `KemDisposition::ValueRefusal` and `KemErrorCauseKind::MemberSource`, `downcast_member_source_ref` yields `Some(&SampleKemMemberError::InnerCollaboratorFailure)`, and the unconsumed `KemSingleUseProductKind::IssuanceSecret` extracts an `IssuanceSecretProduct` equal to the distinct arranged secret in constant time.
#[test]
fn issue_member_value_refusal_preserves_opaque_member_source_and_unconsumed_issuance_secret() {
    // Arrange
    let concrete = TestScopeValidatingKemPort {
        refuse_issue_with_member_error: Some(SampleKemMemberError::InnerCollaboratorFailure),
    };
    let port: &dyn IKemPort = &concrete;
    let custom_trapdoor_for_call = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
        }),
        secret_bytes: Some(vec![0xE7_u8; MIN_C12_MP_TRAPDOOR_T0_BYTES]),
    });
    let custom_issuance_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: Some(IssuanceSecretView::C12MpCat5Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        parameter_set_digest: None,
                        trapdoor_t0: Some(custom_trapdoor_for_call),
                    },
                ),
            )),
        });
    let expected_issuance_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: Some(IssuanceSecretView::C12MpCat5Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        parameter_set_digest: None,
                        trapdoor_t0: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                                }),
                                secret_bytes: Some(vec![0xE7_u8; MIN_C12_MP_TRAPDOOR_T0_BYTES]),
                            },
                        )),
                    },
                ),
            )),
        });
    let expected_outer_error = KemError::from_value_refusal_member(
        SampleKemMemberError::InnerCollaboratorFailure,
        Some(KemUnconsumedInput::IssuanceSecret(
            build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                view: Some(IssuanceSecretView::C12MpCat5Asset(
                    build_c12_mp_issuance_secret_material_view(
                        C12MpIssuanceSecretMaterialViewOverrides {
                            parameter_set_digest: None,
                            trapdoor_t0: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                        declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                                    }),
                                    secret_bytes: Some(vec![0xE7_u8; MIN_C12_MP_TRAPDOOR_T0_BYTES]),
                                },
                            )),
                        },
                    ),
                )),
            }),
        )),
    );
    let payload = build_kem_issue_payload(KemIssuePayloadOverrides {
        input: Some(build_kem_issue_input(KemIssueInputOverrides {
            issuance_secret: Some(custom_issuance_secret),
            ..KemIssueInputOverrides::default()
        })),
        ..KemIssuePayloadOverrides::default()
    });

    // Act
    let refusal = poll_ready(port.issue(
        build_kem_issue_params(KemIssueParamsOverrides::default()),
        payload,
    ))
    .expect_err("configured member refusal must return Err(KemError)");

    // Assert
    assert_eq!(refusal, expected_outer_error);
    assert_eq!(refusal.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(refusal.cause_kind(), KemErrorCauseKind::MemberSource);
    assert_eq!(
        refusal.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
    let unconsumed = refusal
        .into_unconsumed_single_use()
        .expect("pre-output member refusal must preserve single-use issuance secret");
    assert_eq!(unconsumed.kind(), KemSingleUseProductKind::IssuanceSecret);
    let recovered = unconsumed
        .try_into_issuance_secret()
        .expect("unconsumed input must extract IssuanceSecretProduct");
    assert_eq!(recovered, expected_issuance_secret);
} // issue_member_value_refusal_preserves_opaque_member_source_and_unconsumed_issuance_secret
