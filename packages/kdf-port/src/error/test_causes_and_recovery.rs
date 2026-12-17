//! Unit tests for `KdfErrorCause` opaque-source downcasting and family-refusal projections, and `KdfUnconsumedKeyInput` metadata, form-descriptor-only formatting, and constant-time equality.

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES, C12_MP_ENCAPSULATED_KEY_BYTES,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyViewOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides, build_encapsulated_key_view,
    build_single_use_encapsulated_key_product,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfIdentifier, KdfKeyInputFormDescriptor,
};

use super::{
    KdfCauseKind, KdfErrorCause, KdfErrorInvariantError, KdfRefusalDetail, KdfUnconsumedKeyInput,
    SyntheticKdfMemberError, SyntheticKdfMemberErrorOverrides, build_synthetic_kdf_member_error,
};

/// Covers: CR-05@v2, BRANCH-CAUSE-OPAQUE-MEMBER-SOURCE-AND-DOWNCAST-HIT
/// Contract: KdfErrorCause::OpaqueMemberSource classifies kind as OpaqueMemberSource, returns None for refusal_detail, borrows Some opaque_source, and recovers &E via downcast_member_source when E matches the boxed concrete error type.
/// Arrange: a SyntheticKdfMemberError for Blake3Keyed with detail_code 2_048 boxed inside KdfErrorCause::OpaqueMemberSource.
/// Act: evaluate kind(), refusal_detail(), opaque_source(), and downcast_member_source::<SyntheticKdfMemberError>().
/// Assert: kind equals OpaqueMemberSource, refusal_detail is None, opaque_source formats the synthetic failure, and downcast_member_source equals Some(&expected_member_error).
#[test]
fn error_cause_opaque_member_source_projects_metadata_and_downcasts_matching_type() {
    // Arrange
    let expected_member_error =
        build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            detail_code: Some(2_048_u16),
        });
    let cause = KdfErrorCause::OpaqueMemberSource(Box::new(expected_member_error.clone()));

    // Act
    let kind = cause.kind();
    let refusal = cause.refusal_detail();
    let source_text = cause.opaque_source().map(ToString::to_string);
    let downcast = cause.downcast_member_source::<SyntheticKdfMemberError>();

    // Assert
    assert_eq!(kind, KdfCauseKind::OpaqueMemberSource);
    assert_eq!(refusal, None);
    assert_eq!(source_text, Some(expected_member_error.to_string()));
    assert_eq!(downcast, Some(&expected_member_error));
} // error_cause_opaque_member_source_projects_metadata_and_downcasts_matching_type

/// Covers: CR-05@v2, BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-MISS
/// Contract: KdfErrorCause::downcast_member_source returns None without panicking or altering the boxed source when queried with a mismatched error type E.
/// Arrange: a SyntheticKdfMemberError boxed inside KdfErrorCause::OpaqueMemberSource.
/// Act: invoke downcast_member_source::<KdfErrorInvariantError>() followed by downcast_member_source::<SyntheticKdfMemberError>().
/// Assert: the mismatched KdfErrorInvariantError downcast returns None and the boxed SyntheticKdfMemberError remains intact and recoverable.
#[test]
fn error_cause_opaque_member_source_returns_none_on_mismatched_downcast_type() {
    // Arrange
    let expected = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        detail_code: Some(515_u16),
        ..SyntheticKdfMemberErrorOverrides::default()
    });
    let cause = KdfErrorCause::OpaqueMemberSource(Box::new(expected.clone()));

    // Act
    let mismatched = cause.downcast_member_source::<KdfErrorInvariantError>();
    let intact = cause.downcast_member_source::<SyntheticKdfMemberError>();

    // Assert
    assert_eq!(mismatched, None);
    assert_eq!(intact, Some(&expected));
} // error_cause_opaque_member_source_returns_none_on_mismatched_downcast_type

/// Covers: CR-05@v2, BRANCH-CAUSE-FAMILY-REFUSAL-PROJECTIONS
/// Contract: KdfErrorCause::FamilyRefusal classifies kind as FamilyRefusal, borrows Some(&KdfRefusalDetail), and returns None for opaque_source and downcast_member_source.
/// Arrange: KdfErrorCause::FamilyRefusal wrapping KdfRefusalDetail::UnselectedIdentifier { identifier: KdfIdentifier::Blake3Keyed }.
/// Act: evaluate kind(), refusal_detail(), opaque_source(), and downcast_member_source::<SyntheticKdfMemberError>().
/// Assert: kind equals FamilyRefusal, refusal_detail equals Some(&expected_detail), opaque_source is None, and downcast_member_source is None.
#[test]
fn error_cause_family_refusal_projects_refusal_detail_and_no_opaque_source() {
    // Arrange
    let expected_detail = KdfRefusalDetail::UnselectedIdentifier {
        identifier: KdfIdentifier::Blake3Keyed,
    };
    let cause = KdfErrorCause::FamilyRefusal(expected_detail.clone());

    // Act
    let kind = cause.kind();
    let detail = cause.refusal_detail();
    let opaque_is_none = cause.opaque_source().is_none();
    let downcast = cause.downcast_member_source::<SyntheticKdfMemberError>();

    // Assert
    assert_eq!(kind, KdfCauseKind::FamilyRefusal);
    assert_eq!(detail, Some(&expected_detail));
    assert!(opaque_is_none);
    assert_eq!(downcast, None);
} // error_cause_family_refusal_projects_refusal_detail_and_no_opaque_source

/// Covers: CR-07@v2, BRANCH-UNCONSUMED-KEY-SECRET-MATERIAL-PROJECTIONS
/// Contract: KdfUnconsumedKeyInput::SecretMaterial projects key_input_form, secret_material_kind, secret_custody_class, single_use_payload_kind, single_use_scope, and identity_scope directly from SingleUseWrapper::form_descriptor without exposing bytes.
/// Arrange: AssetScoped CustodyProtected PublisherDerivationSeed, EntitlementScoped MemoryOnly DecryptedCredential, and Unscoped WrappingKey SingleUseWrapper instances.
/// Act: wrap each in KdfUnconsumedKeyInput::SecretMaterial and evaluate all eight borrow-only projection accessors.
/// Assert: each wrapper projects SingleUseSecret form descriptor, exact material/custody/payload/scope classifications, None for credential_form and capability_choice, and Some(Asset), Some(Entitlement), or None for identity_scope.
#[test]
fn unconsumed_key_input_secret_material_projects_wrapper_metadata_without_exposing_bytes() {
    // Arrange
    let asset_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: KDF_OUTPUT_512_BYTES,
        },
    };
    let entitlement_form = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };
    let unscoped_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };

    let asset_input = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_form),
            material: None,
        },
    ));
    let entitlement_input = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(entitlement_form),
            material: None,
        },
    ));
    let unscoped_input = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(unscoped_form),
            material: None,
        },
    ));

    // Act
    let actual = [&asset_input, &entitlement_input, &unscoped_input].map(|input| {
        (
            input.key_input_form(),
            input.secret_material_kind(),
            input.secret_custody_class(),
            input.single_use_payload_kind(),
            input.single_use_scope(),
            input.credential_form(),
            input.capability_choice(),
            input.identity_scope(),
        )
    });

    // Assert
    let expected = [
        (
            KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: asset_form,
            },
            Some(SecretMaterialKind::PublisherDerivationSeed),
            Some(SecretCustodyClass::CustodyProtected),
            SingleUsePayloadKind::Secret,
            SingleUseScope::AssetScope,
            None,
            None,
            Some(IdentityScope::Asset),
        ),
        (
            KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: entitlement_form,
            },
            Some(SecretMaterialKind::DecryptedCredential),
            Some(SecretCustodyClass::MemoryOnly),
            SingleUsePayloadKind::Secret,
            SingleUseScope::EntitlementScope,
            None,
            None,
            Some(IdentityScope::Entitlement),
        ),
        (
            KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: unscoped_form,
            },
            Some(SecretMaterialKind::WrappingKey),
            Some(SecretCustodyClass::CustodyProtected),
            SingleUsePayloadKind::Secret,
            SingleUseScope::Unscoped,
            None,
            None,
            None,
        ),
    ];
    assert_eq!(actual, expected);
} // unconsumed_key_input_secret_material_projects_wrapper_metadata_without_exposing_bytes

/// Covers: CR-05@v2, CR-07@v2, BRANCH-UNCONSUMED-KEY-ENCAPSULATED-PROJECTIONS
/// Contract: KdfUnconsumedKeyInput::EncapsulatedKey projects SingleUseEncapsulatedKey form descriptor, MemoryOnly DerivedKeyMaterial classifications, and credential/capability/scope metadata without reading secret bytes.
/// Arrange: SingleUseEncapsulatedKeyProduct instances for C12MpCat5Asset and AlternativeDDualEntitlement.
/// Act: wrap each in KdfUnconsumedKeyInput::EncapsulatedKey and evaluate all eight borrow-only projection accessors.
/// Assert: both report DerivedKeyMaterial, MemoryOnly, SingleUsePayloadKind::Secret, and their exact EncapsulatedKeyFormDescriptor, SingleUseScope, CredentialForm, AlgebraicCapabilityChoice, and IdentityScope.
#[test]
fn unconsumed_key_input_encapsulated_key_projects_product_metadata_without_exposing_bytes() {
    // Arrange
    let cat5_input =
        KdfUnconsumedKeyInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: None,
            },
        ));
    let dual_input =
        KdfUnconsumedKeyInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        ));

    // Act
    let actual = [&cat5_input, &dual_input].map(|input| {
        (
            input.key_input_form(),
            input.secret_material_kind(),
            input.secret_custody_class(),
            input.single_use_payload_kind(),
            input.single_use_scope(),
            input.credential_form(),
            input.capability_choice(),
            input.identity_scope(),
        )
    });

    // Assert
    let expected = [
        (
            KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            },
            Some(SecretMaterialKind::DerivedKeyMaterial),
            Some(SecretCustodyClass::MemoryOnly),
            SingleUsePayloadKind::Secret,
            SingleUseScope::AssetScope,
            Some(CredentialForm::C12MpCat5Asset),
            Some(AlgebraicCapabilityChoice::ModuleLweCat5),
            Some(IdentityScope::Asset),
        ),
        (
            KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
            },
            Some(SecretMaterialKind::DerivedKeyMaterial),
            Some(SecretCustodyClass::MemoryOnly),
            SingleUsePayloadKind::Secret,
            SingleUseScope::EntitlementScope,
            Some(CredentialForm::AlternativeDDualEntitlement),
            Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381),
            Some(IdentityScope::Entitlement),
        ),
    ];
    assert_eq!(actual, expected);
} // unconsumed_key_input_encapsulated_key_projects_product_metadata_without_exposing_bytes

/// Covers: CR-07@v2, BRANCH-UNCONSUMED-KEY-DEBUG-AND-DISPLAY-FORM-ONLY
/// Contract: Debug and Display on KdfUnconsumedKeyInput delegate solely to SingleUseWrapper and SingleUseEncapsulatedKeyProduct form-descriptor-only formatting without emitting raw secret bytes.
/// Arrange: a SecretMaterial wrapper carrying ASCII secret "RAW_SECRET_KEY_MATERIAL_32_BYTES" and an EncapsulatedKey product carrying "RAW_ENCAPSULATED_SECRET_64_BYTESRAW_ENCAPSULATED_SECRET_64_BYTES".
/// Act: format both KdfUnconsumedKeyInput values via std::fmt::Debug and std::fmt::Display.
/// Assert: formatted outputs contain the expected form descriptor names and omit all raw secret substrings.
#[test]
fn unconsumed_key_input_debug_and_display_render_form_descriptors_without_secret_bytes() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(b"RAW_SECRET_KEY_MATERIAL_32_BYTES".to_vec()),
    });
    let secret_input = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: secret.form_descriptor(),
            }),
            material: Some(SingleUseMaterial::Secret(secret)),
        },
    ));

    let encaps_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
        }),
        secret_bytes: Some(
            b"RAW_ENCAPSULATED_SECRET_64_BYTESRAW_ENCAPSULATED_SECRET_64_BYTES".to_vec(),
        ),
    });
    let encaps_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        parameter_set_digest: None,
        key_material: Some(encaps_secret),
    });
    let encaps_input =
        KdfUnconsumedKeyInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(encaps_view),
            },
        ));

    // Act
    let secret_debug = format!("{secret_input:?}");
    let secret_display = format!("{secret_input}");
    let encaps_debug = format!("{encaps_input:?}");
    let encaps_display = format!("{encaps_input}");

    // Assert
    assert!(secret_debug.contains("WrappingKey"));
    assert!(secret_display.contains("wrapping_key"));
    assert!(encaps_debug.contains("C12MpCat5Asset"));
    assert!(encaps_display.contains("encapsulated_key_c12_mp_cat5_asset"));
    assert!(!secret_debug.contains("RAW_SECRET"));
    assert!(!secret_display.contains("RAW_SECRET"));
    assert!(!encaps_debug.contains("RAW_ENCAPSULATED"));
    assert!(!encaps_display.contains("RAW_ENCAPSULATED"));
} // unconsumed_key_input_debug_and_display_render_form_descriptors_without_secret_bytes

/// Covers: CR-07@v2, BRANCH-UNCONSUMED-KEY-TEST-CT-EQ
/// Contract: under test-support, KdfUnconsumedKeyInput::ct_eq and PartialEq::eq return true iff variant, form descriptor, and secret payload bytes match.
/// Arrange: matching and payload-differing SecretMaterial inputs, matching and payload-differing EncapsulatedKey inputs, and cross-variant comparisons.
/// Act: evaluate ConstantTimeEq::ct_eq and PartialEq::eq across all pairs.
/// Assert: matching variant+form+payload pairs return Choice(1) / true, while differing payloads, differing forms, and cross-variant pairs return Choice(0) / false.
#[test]
fn unconsumed_key_input_constant_time_equality_discriminates_variant_form_and_payload() {
    // Arrange
    let base_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let unscoped_wrapping_form = SingleUseFormDescriptor::Unscoped {
        secret_form: base_secret_form,
    };
    let asset_wrapping_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: base_secret_form,
    };
    let secret_a1 = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(unscoped_wrapping_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(base_secret_form),
                    secret_bytes: Some(vec![0x5A_u8; KDF_OUTPUT_256_BYTES]),
                },
            ))),
        },
    ));
    let secret_a2 = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(unscoped_wrapping_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(base_secret_form),
                    secret_bytes: Some(vec![0x5A_u8; KDF_OUTPUT_256_BYTES]),
                },
            ))),
        },
    ));
    let secret_diff_form = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_wrapping_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(base_secret_form),
                    secret_bytes: Some(vec![0x5A_u8; KDF_OUTPUT_256_BYTES]),
                },
            ))),
        },
    ));
    let secret_b = KdfUnconsumedKeyInput::SecretMaterial(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(unscoped_wrapping_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(base_secret_form),
                    secret_bytes: Some(vec![0x99_u8; KDF_OUTPUT_256_BYTES]),
                },
            ))),
        },
    ));

    let encaps_a1 =
        KdfUnconsumedKeyInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        ));
    let encaps_a2 =
        KdfUnconsumedKeyInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        ));
    let encaps_diff_form =
        KdfUnconsumedKeyInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: None,
            },
        ));
    let altered_encaps_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x3C_u8; ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES]),
    });
    let altered_encaps_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
        parameter_set_digest: None,
        key_material: Some(altered_encaps_key),
    });
    let encaps_b =
        KdfUnconsumedKeyInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: Some(altered_encaps_view),
            },
        ));

    // Act
    let secret_eq = (
        bool::from(secret_a1.ct_eq(&secret_a2)),
        secret_a1 == secret_a2,
    );
    let secret_form_neq = (
        bool::from(secret_a1.ct_eq(&secret_diff_form)),
        secret_a1 == secret_diff_form,
    );
    let secret_payload_neq = (
        bool::from(secret_a1.ct_eq(&secret_b)),
        secret_a1 == secret_b,
    );
    let encaps_eq = (
        bool::from(encaps_a1.ct_eq(&encaps_a2)),
        encaps_a1 == encaps_a2,
    );
    let encaps_form_neq = (
        bool::from(encaps_a1.ct_eq(&encaps_diff_form)),
        encaps_a1 == encaps_diff_form,
    );
    let encaps_payload_neq = (
        bool::from(encaps_a1.ct_eq(&encaps_b)),
        encaps_a1 == encaps_b,
    );
    let cross_neq = (
        bool::from(secret_a1.ct_eq(&encaps_a1)),
        secret_a1 == encaps_a1,
        bool::from(encaps_a1.ct_eq(&secret_a1)),
    );

    // Assert
    assert_eq!(secret_eq, (true, true));
    assert_eq!(secret_form_neq, (false, false));
    assert_eq!(secret_payload_neq, (false, false));
    assert_eq!(encaps_eq, (true, true));
    assert_eq!(encaps_form_neq, (false, false));
    assert_eq!(encaps_payload_neq, (false, false));
    assert_eq!(cross_neq, (false, false, false));
} // unconsumed_key_input_constant_time_equality_discriminates_variant_form_and_payload
