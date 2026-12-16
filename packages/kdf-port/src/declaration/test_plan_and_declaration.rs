//! Unit tests for `KdfPlanParams` validation, profile output compatibility, and customization-label resolution.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;

use super::{
    BoundedStreamWidthConstructorParamsOverrides, CustomDomainLabelConstructorParamsOverrides,
    DUAL_KEM_COMBINER_CUSTOMIZATION, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES,
    KDF_OUTPUT_512_BYTES, KdfCustomizationPolicy, KdfDeclarationError, KdfDomainProfile,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputKind, KdfOutputWidthDescriptor,
    KdfPlanParams, KdfPlanParamsConstructorParamsOverrides, PUBLISHER_ROOT_CUSTOMIZATION,
    build_bounded_stream_width, build_custom_domain_label, build_kdf_plan_params,
    build_kdf_plan_params_constructor_params,
};

/// Covers: CR-05, CR-11, BRANCH-PLAN-PARAMS-MODE-PROFILE-MISMATCH, BRANCH-PLAN-PARAMS-CUSTOMIZATION-POLICY-MISMATCH, BRANCH-PLAN-PARAMS-INVALID-OUTPUT-FORM, BRANCH-PLAN-PARAMS-WIDTH-FORM-LENGTH-MISMATCH, BRANCH-PLAN-PARAMS-PROFILE-OUTPUT-INCOMPATIBLE, BRANCH-PLAN-PARAMS-VALID
/// Contract: KdfPlanParams::try_new validates mode-profile alignment, customization policy, target output form, output width match, and profile-specific output compatibility, and constructs KdfPlanParams on valid inputs.
/// Arrange: KdfPlanParamsConstructorParams built via build_kdf_plan_params_constructor_params across each mismatch branch and valid protocol-default and custom-label plans.
/// Act: invoke KdfPlanParams::try_new on each parameter bundle and query plan accessors on valid outputs.
/// Assert: each invalid bundle returns its exact KdfDeclarationError variant and valid plans return exact mode, profile, policy, customization label/bytes, width, and target form.
#[test]
fn plan_params_enforce_mode_policy_width_and_profile_output_alignment() {
    // Arrange
    let custom_label = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some("app.stage-derivation.v1".to_owned()),
    });
    let mode_mismatch =
        build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
            operation_mode: Some(KdfOperationMode::DualPrfCombine),
            domain_profile: Some(KdfDomainProfile::PublisherRoot),
            ..Default::default()
        });
    let fixed_with_custom =
        build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
            customization_policy: Some(KdfCustomizationPolicy::Custom(custom_label.clone())),
            ..Default::default()
        });
    let custom_with_default =
        build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
            domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
            customization_policy: Some(KdfCustomizationPolicy::ProtocolDefault),
            ..Default::default()
        });
    let invalid_output_form =
        build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
            target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                },
            }),
            ..Default::default()
        });
    let width_form_mismatch =
        build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
            output_width: Some(KdfOutputWidthDescriptor::Bits256),
            ..Default::default()
        });
    let incompatible_cases = [
        (
            "fixed 64-byte profile given 32-byte aligned width/form",
            build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::PublisherRoot),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                        declared_byte_length: KDF_OUTPUT_256_BYTES,
                    },
                }),
                ..Default::default()
            }),
            KdfDomainProfile::PublisherRoot,
            KdfOutputKind::MultiUseSecret,
            KDF_OUTPUT_256_BYTES,
        ),
        (
            "PublisherPieceGroupKey targeting generic MultiUseSecret instead of PieceGroupKey",
            build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: KDF_OUTPUT_256_BYTES,
                    },
                }),
                ..Default::default()
            }),
            KdfDomainProfile::PublisherPieceGroupKey,
            KdfOutputKind::MultiUseSecret,
            KDF_OUTPUT_256_BYTES,
        ),
        (
            "KemEncapsulatedKey targeting AlternativeDDualEntitlement encapsulated key",
            build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
                output_width: Some(KdfOutputWidthDescriptor::Bits512),
                target_output_form: Some(KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form:
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                }),
                ..Default::default()
            }),
            KdfDomainProfile::KemEncapsulatedKey,
            KdfOutputKind::MultiUseEncapsulatedKey,
            KDF_OUTPUT_512_BYTES,
        ),
        (
            "AlternativeDDualKem targeting C12MpCat5Asset single-KEM encapsulated key",
            build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
                operation_mode: Some(KdfOperationMode::DualPrfCombine),
                domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                output_width: Some(KdfOutputWidthDescriptor::Bits512),
                target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                }),
                ..Default::default()
            }),
            KdfDomainProfile::AlternativeDDualKem,
            KdfOutputKind::SingleUseEncapsulatedKey,
            KDF_OUTPUT_512_BYTES,
        ),
        (
            "AlternativeDDualKem targeting 48-byte Bits384 width outside {32, 64}",
            build_kdf_plan_params_constructor_params(KdfPlanParamsConstructorParamsOverrides {
                operation_mode: Some(KdfOperationMode::DualPrfCombine),
                domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                output_width: Some(KdfOutputWidthDescriptor::Bits384),
                target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: KDF_OUTPUT_384_BYTES,
                    },
                }),
                ..Default::default()
            }),
            KdfDomainProfile::AlternativeDDualKem,
            KdfOutputKind::MultiUseSecret,
            KDF_OUTPUT_384_BYTES,
        ),
    ];
    let custom_stream_width =
        build_bounded_stream_width(BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(96),
        });
    let custom_target = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 96,
        },
    };

    // Act
    let mode_mismatch_res = KdfPlanParams::try_new(mode_mismatch);
    let fixed_with_custom_res = KdfPlanParams::try_new(fixed_with_custom);
    let custom_with_default_res = KdfPlanParams::try_new(custom_with_default);
    let invalid_output_form_res = KdfPlanParams::try_new(invalid_output_form);
    let width_form_mismatch_res = KdfPlanParams::try_new(width_form_mismatch);
    let default_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default());
    let dual_kem_32_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        customization_policy: Some(KdfCustomizationPolicy::ProtocolDefault),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
    });
    let custom_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::CustomDualPrfLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(custom_label.clone())),
        output_width: Some(KdfOutputWidthDescriptor::BoundedStream(custom_stream_width)),
        target_output_form: Some(custom_target),
    });

    // Assert
    assert_eq!(
        mode_mismatch_res,
        Err(KdfDeclarationError::OperationModeProfileMismatch {
            operation_mode: KdfOperationMode::DualPrfCombine,
            domain_profile: KdfDomainProfile::PublisherRoot,
        })
    );
    assert_eq!(
        fixed_with_custom_res,
        Err(KdfDeclarationError::CustomizationPolicyProfileMismatch {
            domain_profile: KdfDomainProfile::PublisherRoot,
        })
    );
    assert_eq!(
        custom_with_default_res,
        Err(KdfDeclarationError::CustomizationPolicyProfileMismatch {
            domain_profile: KdfDomainProfile::CustomDerivationLabel,
        })
    );
    assert_eq!(
        invalid_output_form_res,
        Err(KdfDeclarationError::DecryptedCredentialOutputForbidden)
    );
    assert_eq!(
        width_form_mismatch_res,
        Err(KdfDeclarationError::OutputWidthFormLengthMismatch {
            declared_width_bytes: KDF_OUTPUT_256_BYTES,
            output_form_bytes: KDF_OUTPUT_512_BYTES,
        })
    );
    for (case_name, params, expected_profile, expected_kind, expected_bytes) in incompatible_cases {
        assert_eq!(
            KdfPlanParams::try_new(params),
            Err(KdfDeclarationError::ProfileOutputFormIncompatible {
                domain_profile: expected_profile,
                output_kind: expected_kind,
                output_bytes: expected_bytes,
            }),
            "{case_name}"
        );
    }

    assert_eq!(
        default_plan.operation_mode(),
        KdfOperationMode::DomainSeparatedDerivation
    );
    assert_eq!(
        default_plan.domain_profile(),
        KdfDomainProfile::PublisherRoot
    );
    assert_eq!(
        default_plan.customization_policy(),
        &KdfCustomizationPolicy::ProtocolDefault
    );
    assert_eq!(
        default_plan.effective_customization_label(),
        PUBLISHER_ROOT_CUSTOMIZATION
    );
    assert_eq!(
        default_plan.effective_customization_bytes(),
        PUBLISHER_ROOT_CUSTOMIZATION.as_bytes()
    );
    assert_eq!(
        default_plan.output_width(),
        KdfOutputWidthDescriptor::Bits512
    );
    assert_eq!(
        dual_kem_32_plan.effective_customization_label(),
        DUAL_KEM_COMBINER_CUSTOMIZATION
    );
    assert_eq!(
        custom_plan.effective_customization_label(),
        custom_label.as_str()
    );
    assert_eq!(
        custom_plan.effective_customization_bytes(),
        custom_label.as_bytes()
    );
    assert_eq!(custom_plan.target_output_form(), custom_target);
} // plan_params_enforce_mode_policy_width_and_profile_output_alignment
