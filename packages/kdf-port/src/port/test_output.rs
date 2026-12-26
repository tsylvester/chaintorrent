//! Unit tests for `KdfOutput` projections, form-descriptor-only diagnostics, and `test-support` constant-time equality.

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
    C12_MP_ENCAPSULATED_KEY_BYTES, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyProductConstructorParamsOverrides, PieceGroupKeyFormDescriptor,
    PieceGroupKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_piece_group_key_product, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use protocol_products::piece_geometry::CounterLayout;
use subtle::ConstantTimeEq;

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfOutputFormDescriptor, KdfOutputKind,
};

use super::KdfOutput;

/// Covers: CR-05@v2, CR-11, BRANCH-OUTPUT-SECRET-WRAPPER-PROJECTIONS
/// Contract: MultiUseSecret and SingleUseSecret KdfOutput variants project form_descriptor, kind, is_single_use, declared_output_byte_length, custody/material classifications, single_use_scope, identity_scope, and counter_layout (None) without reading secret bytes.
/// Arrange: a 64-byte PublisherDerivationSeed MultiUseSecret KdfOutput and an AssetScoped 32-byte DerivedKeyMaterial SingleUseSecret KdfOutput.
/// Act: evaluate every borrow projection on both secret-wrapper KdfOutput variants.
/// Assert: MultiUseSecret reports non-single-use CustodyProtected metadata with None scopes, and SingleUseSecret reports single-use MemoryOnly metadata with Some(AssetScope) and Some(IdentityScope::Asset).
#[test]
fn output_secret_wrapper_variants_project_descriptor_custody_and_scope_metadata() {
    // Arrange
    let multi_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_512_BYTES,
    };
    let multi_output = KdfOutput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(multi_form),
            secret_bytes: None,
        },
    ));
    let single_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: single_secret_form,
    };
    let single_output = KdfOutput::SingleUseSecret(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: None,
        },
    ));

    // Act
    let multi_descriptor = multi_output.form_descriptor();
    let multi_kind = multi_output.kind();
    let multi_is_su = multi_output.is_single_use();
    let multi_len = multi_output.declared_output_byte_length();
    let multi_material = multi_output.secret_material_kind();
    let multi_custody = multi_output.secret_custody_class();
    let multi_su_scope = multi_output.single_use_scope();
    let multi_capability = multi_output.capability_choice();
    let multi_id_scope = multi_output.identity_scope();
    let multi_layout = multi_output.counter_layout();

    let single_descriptor = single_output.form_descriptor();
    let single_kind = single_output.kind();
    let single_is_su = single_output.is_single_use();
    let single_len = single_output.declared_output_byte_length();
    let single_material = single_output.secret_material_kind();
    let single_custody = single_output.secret_custody_class();
    let single_su_scope = single_output.single_use_scope();
    let single_capability = single_output.capability_choice();
    let single_id_scope = single_output.identity_scope();
    let single_layout = single_output.counter_layout();

    // Assert
    assert_eq!(
        multi_descriptor,
        KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: multi_form,
        }
    );
    assert_eq!(multi_kind, KdfOutputKind::MultiUseSecret);
    assert!(!multi_is_su);
    assert_eq!(multi_len, KDF_OUTPUT_512_BYTES);
    assert_eq!(
        multi_material,
        Some(SecretMaterialKind::PublisherDerivationSeed)
    );
    assert_eq!(multi_custody, Some(SecretCustodyClass::CustodyProtected));
    assert_eq!(multi_su_scope, None);
    assert_eq!(multi_capability, None);
    assert_eq!(multi_id_scope, None);
    assert_eq!(multi_layout, None);

    assert_eq!(
        single_descriptor,
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form }
    );
    assert_eq!(single_kind, KdfOutputKind::SingleUseSecret);
    assert!(single_is_su);
    assert_eq!(single_len, KDF_OUTPUT_256_BYTES);
    assert_eq!(
        single_material,
        Some(SecretMaterialKind::DerivedKeyMaterial)
    );
    assert_eq!(single_custody, Some(SecretCustodyClass::MemoryOnly));
    assert_eq!(single_su_scope, Some(SingleUseScope::AssetScope));
    assert_eq!(single_capability, None);
    assert_eq!(single_id_scope, Some(IdentityScope::Asset));
    assert_eq!(single_layout, None);
} // output_secret_wrapper_variants_project_descriptor_custody_and_scope_metadata

/// Covers: CR-05@v2, CR-11, BRANCH-OUTPUT-PIECE-GROUP-AND-ENCAPSULATED-KEY-PROJECTIONS
/// Contract: MultiUsePieceGroupKey, SingleUsePieceGroupKey, MultiUseEncapsulatedKey, and SingleUseEncapsulatedKey KdfOutput variants project memory-only custody, PieceGroupKey vs DerivedKeyMaterial material kinds, scopes, capabilities, and counter layouts without touching secret bytes.
/// Arrange: one KdfOutput for each of the four piece-group and encapsulated-key product variants.
/// Act: evaluate every borrow projection on all four product-backed KdfOutput variants.
/// Assert: piece-group keys report PieceGroupKey, MemoryOnly, None or Some(Unscoped), and Some(CounterLayout), while encapsulated keys report DerivedKeyMaterial, MemoryOnly, capability_choice, identity_scope, and None counter_layout.
#[test]
fn output_piece_group_and_encapsulated_key_variants_project_product_metadata() {
    // Arrange
    let multi_pgk = KdfOutput::MultiUsePieceGroupKey(build_piece_group_key_product(
        PieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: None,
        },
    ));
    let single_pgk = KdfOutput::SingleUsePieceGroupKey(build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            view: None,
        },
    ));
    let multi_encap = KdfOutput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        },
    ));
    let single_encap =
        KdfOutput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        ));

    // Act
    let multi_pgk_summary = (
        multi_pgk.form_descriptor(),
        multi_pgk.kind(),
        multi_pgk.is_single_use(),
        multi_pgk.declared_output_byte_length(),
        multi_pgk.secret_material_kind(),
        multi_pgk.secret_custody_class(),
        multi_pgk.single_use_scope(),
        multi_pgk.capability_choice(),
        multi_pgk.identity_scope(),
        multi_pgk.counter_layout(),
    );
    let single_pgk_summary = (
        single_pgk.form_descriptor(),
        single_pgk.kind(),
        single_pgk.is_single_use(),
        single_pgk.declared_output_byte_length(),
        single_pgk.secret_material_kind(),
        single_pgk.secret_custody_class(),
        single_pgk.single_use_scope(),
        single_pgk.capability_choice(),
        single_pgk.identity_scope(),
        single_pgk.counter_layout(),
    );
    let multi_encap_summary = (
        multi_encap.form_descriptor(),
        multi_encap.kind(),
        multi_encap.is_single_use(),
        multi_encap.declared_output_byte_length(),
        multi_encap.secret_material_kind(),
        multi_encap.secret_custody_class(),
        multi_encap.single_use_scope(),
        multi_encap.capability_choice(),
        multi_encap.identity_scope(),
        multi_encap.counter_layout(),
    );
    let single_encap_summary = (
        single_encap.form_descriptor(),
        single_encap.kind(),
        single_encap.is_single_use(),
        single_encap.declared_output_byte_length(),
        single_encap.secret_material_kind(),
        single_encap.secret_custody_class(),
        single_encap.single_use_scope(),
        single_encap.capability_choice(),
        single_encap.identity_scope(),
        single_encap.counter_layout(),
    );

    // Assert
    assert_eq!(
        multi_pgk_summary,
        (
            KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            },
            KdfOutputKind::MultiUsePieceGroupKey,
            false,
            AES_256_PIECE_GROUP_KEY_BYTES,
            Some(SecretMaterialKind::PieceGroupKey),
            Some(SecretCustodyClass::MemoryOnly),
            None,
            None,
            None,
            Some(CounterLayout::SixtyFourIvSixtyFour),
        )
    );
    assert_eq!(
        single_pgk_summary,
        (
            KdfOutputFormDescriptor::SingleUsePieceGroupKey {
                piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            },
            KdfOutputKind::SingleUsePieceGroupKey,
            true,
            AES_256_PIECE_GROUP_KEY_BYTES,
            Some(SecretMaterialKind::PieceGroupKey),
            Some(SecretCustodyClass::MemoryOnly),
            Some(SingleUseScope::Unscoped),
            None,
            None,
            Some(CounterLayout::NinetySixIvThirtyTwo),
        )
    );
    assert_eq!(
        multi_encap_summary,
        (
            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            },
            KdfOutputKind::MultiUseEncapsulatedKey,
            false,
            BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
            Some(SecretMaterialKind::DerivedKeyMaterial),
            Some(SecretCustodyClass::MemoryOnly),
            None,
            Some(AlgebraicCapabilityChoice::Bls12_381),
            Some(IdentityScope::Asset),
            None,
        )
    );
    assert_eq!(
        single_encap_summary,
        (
            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
            },
            KdfOutputKind::SingleUseEncapsulatedKey,
            true,
            C12_MP_ENCAPSULATED_KEY_BYTES,
            Some(SecretMaterialKind::DerivedKeyMaterial),
            Some(SecretCustodyClass::MemoryOnly),
            Some(SingleUseScope::EntitlementScope),
            Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381),
            Some(IdentityScope::Entitlement),
            None,
        )
    );
} // output_piece_group_and_encapsulated_key_variants_project_product_metadata

/// Covers: CR-05@v2, CR-11, BRANCH-OUTPUT-DEBUG-DISPLAY-AND-TEST-CT-EQ
/// Contract: Debug and Display on KdfOutput delegate exclusively to form-descriptor-only formatting without reading secret bytes, and test-support ct_eq / PartialEq compare matching variants in constant time and reject cross-variant pairs.
/// Arrange: matching and differing KdfOutput instances across all six variants carrying sentinel secret strings on secret wrappers.
/// Act: format all six variants via Debug and Display, and compare matching, payload-divergent, and cross-variant pairs via ConstantTimeEq::ct_eq and PartialEq::eq.
/// Assert: formatted outputs include variant and form-descriptor metadata while omitting sentinel secret bytes, identical variants return Choice(1)/true, and divergent payloads or distinct variants return Choice(0)/false.
#[test]
fn output_debug_display_and_test_constant_time_equality() {
    // Arrange
    let secret_a = KdfOutput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            }),
            secret_bytes: Some(b"OUTPUT_MULTI_SECRET_SENTINEL_32B".to_vec()),
        },
    ));
    let secret_b = KdfOutput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            }),
            secret_bytes: Some(b"OUTPUT_MULTI_SECRET_SENTINEL_32B".to_vec()),
        },
    ));
    let secret_diff = KdfOutput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            }),
            secret_bytes: Some(b"OUTPUT_DIFFERENT____SENTINEL_32B".to_vec()),
        },
    ));
    let single_inner_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let single_a = KdfOutput::SingleUseSecret(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: single_inner_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_inner_form),
                    secret_bytes: Some(b"OUTPUT_SINGLE_SECRET_SENTINEL_32".to_vec()),
                },
            ))),
        },
    ));
    let single_b = KdfOutput::SingleUseSecret(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: single_inner_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_inner_form),
                    secret_bytes: Some(b"OUTPUT_SINGLE_SECRET_SENTINEL_32".to_vec()),
                },
            ))),
        },
    ));
    let pgk_a = KdfOutput::MultiUsePieceGroupKey(build_piece_group_key_product(
        PieceGroupKeyProductConstructorParamsOverrides::default(),
    ));
    let pgk_b = KdfOutput::MultiUsePieceGroupKey(build_piece_group_key_product(
        PieceGroupKeyProductConstructorParamsOverrides::default(),
    ));
    let su_pgk_a = KdfOutput::SingleUsePieceGroupKey(build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    ));
    let su_pgk_b = KdfOutput::SingleUsePieceGroupKey(build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    ));
    let encap_a = KdfOutput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides::default(),
    ));
    let encap_b = KdfOutput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides::default(),
    ));
    let su_encap_a =
        KdfOutput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
        ));
    let su_encap_b =
        KdfOutput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
        ));

    // Act
    let texts = [
        &secret_a,
        &single_a,
        &pgk_a,
        &su_pgk_a,
        &encap_a,
        &su_encap_a,
    ]
    .map(|out| (format!("{out:?}"), format!("{out}")));

    // Assert
    let expected_markers = [
        ("MultiUseSecret", "derived_key_material"),
        ("SingleUseSecret", "derived_key_material"),
        ("MultiUsePieceGroupKey", "piece_group_key_"),
        ("SingleUsePieceGroupKey", "piece_group_key_"),
        ("MultiUseEncapsulatedKey", "encapsulated_key_"),
        ("SingleUseEncapsulatedKey", "encapsulated_key_"),
    ];
    for ((debug_text, display_text), (expected_debug_arm, expected_display_form)) in
        texts.iter().zip(&expected_markers)
    {
        assert!(debug_text.contains(expected_debug_arm));
        assert!(display_text.contains(expected_display_form));
        assert!(!debug_text.contains("OUTPUT_MULTI_SECRET_SENTINEL"));
        assert!(!debug_text.contains("OUTPUT_SINGLE_SECRET_SENTINEL"));
        assert!(!display_text.contains("OUTPUT_MULTI_SECRET_SENTINEL"));
        assert!(!display_text.contains("OUTPUT_SINGLE_SECRET_SENTINEL"));
    }
    assert!(bool::from(secret_a.ct_eq(&secret_b)));
    assert_eq!(secret_a, secret_b);
    assert!(!bool::from(secret_a.ct_eq(&secret_diff)));
    assert_ne!(secret_a, secret_diff);
    assert!(bool::from(single_a.ct_eq(&single_b)));
    assert_eq!(single_a, single_b);
    assert!(bool::from(pgk_a.ct_eq(&pgk_b)));
    assert_eq!(pgk_a, pgk_b);
    assert!(bool::from(su_pgk_a.ct_eq(&su_pgk_b)));
    assert_eq!(su_pgk_a, su_pgk_b);
    assert!(bool::from(encap_a.ct_eq(&encap_b)));
    assert_eq!(encap_a, encap_b);
    assert!(bool::from(su_encap_a.ct_eq(&su_encap_b)));
    assert_eq!(su_encap_a, su_encap_b);
    assert!(!bool::from(secret_a.ct_eq(&single_a)));
    assert!(!bool::from(pgk_a.ct_eq(&su_pgk_a)));
    assert_ne!(pgk_a, su_pgk_a);
    assert!(!bool::from(encap_a.ct_eq(&su_encap_a)));
    assert_ne!(encap_a, su_encap_a);
    assert_ne!(pgk_a, encap_a);
} // output_debug_display_and_test_constant_time_equality
