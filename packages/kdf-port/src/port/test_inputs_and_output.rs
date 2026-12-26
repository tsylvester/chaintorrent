//! Unit tests for `KdfKeyInput` projections, move-only recovery, form-descriptor-only diagnostics, and `test-support` constant-time equality.

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, C12_MP_ENCAPSULATED_KEY_BYTES,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_single_use_encapsulated_key_product,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfKeyInputFormDescriptor, KdfKeyInputKind,
};
use crate::error::KdfUnconsumedKeyInput;

use super::KdfKeyInput;

/// Covers: CR-05@v2, CR-11, BRANCH-KEY-INPUT-MULTI-USE-PROJECTIONS-AND-DROP-RECOVERY
/// Contract: MultiUseSecret and MultiUseEncapsulatedKey KdfKeyInput variants report non-single-use descriptor, custody, and capability metadata on borrow and return None from into_unconsumed_key_input.
/// Arrange: a 64-byte PublisherDerivationSeed MultiUseSecret and a BonehBoyenBls12_381Asset MultiUseEncapsulatedKey.
/// Act: evaluate every borrow projection on both multi-use variants and invoke into_unconsumed_key_input.
/// Assert: multi-use metadata matches both forms (is_single_use == false, single_use_payload_kind == None, single_use_scope == None) and into_unconsumed_key_input returns None on both.
#[test]
fn key_input_multi_use_variants_project_metadata_and_drop_to_none_on_recovery() {
    // Arrange
    let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_512_BYTES,
    };
    let multi_secret = KdfKeyInput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: None,
        },
    ));
    let multi_encap = KdfKeyInput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        },
    ));

    // Act
    let multi_secret_form = multi_secret.form_descriptor();
    let multi_secret_kind = multi_secret.kind();
    let multi_secret_single_use = multi_secret.is_single_use();
    let multi_secret_len = multi_secret.declared_key_byte_length();
    let multi_secret_material = multi_secret.secret_material_kind();
    let multi_secret_custody = multi_secret.secret_custody_class();
    let multi_secret_payload_kind = multi_secret.single_use_payload_kind();
    let multi_secret_su_scope = multi_secret.single_use_scope();
    let multi_secret_cred_form = multi_secret.credential_form();
    let multi_secret_capability = multi_secret.capability_choice();
    let multi_secret_id_scope = multi_secret.identity_scope();
    let multi_secret_recovered = multi_secret.into_unconsumed_key_input();

    let multi_encap_form = multi_encap.form_descriptor();
    let multi_encap_kind = multi_encap.kind();
    let multi_encap_single_use = multi_encap.is_single_use();
    let multi_encap_len = multi_encap.declared_key_byte_length();
    let multi_encap_material = multi_encap.secret_material_kind();
    let multi_encap_custody = multi_encap.secret_custody_class();
    let multi_encap_payload_kind = multi_encap.single_use_payload_kind();
    let multi_encap_su_scope = multi_encap.single_use_scope();
    let multi_encap_cred_form = multi_encap.credential_form();
    let multi_encap_capability = multi_encap.capability_choice();
    let multi_encap_id_scope = multi_encap.identity_scope();
    let multi_encap_recovered = multi_encap.into_unconsumed_key_input();

    // Assert
    assert_eq!(
        multi_secret_form,
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form }
    );
    assert_eq!(multi_secret_kind, KdfKeyInputKind::MultiUseSecret);
    assert!(!multi_secret_single_use);
    assert_eq!(multi_secret_len, KDF_OUTPUT_512_BYTES);
    assert_eq!(
        multi_secret_material,
        Some(SecretMaterialKind::PublisherDerivationSeed)
    );
    assert_eq!(
        multi_secret_custody,
        Some(SecretCustodyClass::CustodyProtected)
    );
    assert_eq!(multi_secret_payload_kind, None);
    assert_eq!(multi_secret_su_scope, None);
    assert_eq!(multi_secret_cred_form, None);
    assert_eq!(multi_secret_capability, None);
    assert_eq!(multi_secret_id_scope, None);
    assert_eq!(multi_secret_recovered, None);

    assert_eq!(
        multi_encap_form,
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        }
    );
    assert_eq!(multi_encap_kind, KdfKeyInputKind::MultiUseEncapsulatedKey);
    assert!(!multi_encap_single_use);
    assert_eq!(multi_encap_len, BLS12_381_GT_ENCAPSULATED_KEY_BYTES);
    assert_eq!(
        multi_encap_material,
        Some(SecretMaterialKind::DerivedKeyMaterial)
    );
    assert_eq!(multi_encap_custody, Some(SecretCustodyClass::MemoryOnly));
    assert_eq!(multi_encap_payload_kind, None);
    assert_eq!(multi_encap_su_scope, None);
    assert_eq!(
        multi_encap_cred_form,
        Some(CredentialForm::BonehBoyenBls12_381Asset)
    );
    assert_eq!(
        multi_encap_capability,
        Some(AlgebraicCapabilityChoice::Bls12_381)
    );
    assert_eq!(multi_encap_id_scope, Some(IdentityScope::Asset));
    assert_eq!(multi_encap_recovered, None);
} // key_input_multi_use_variants_project_metadata_and_drop_to_none_on_recovery

/// Covers: CR-05@v2, CR-11, BRANCH-KEY-INPUT-SINGLE-USE-PROJECTIONS-AND-MOVE-RECOVERY
/// Contract: SingleUseSecret and SingleUseEncapsulatedKey KdfKeyInput variants report single-use custody, scope, and capability metadata on borrow and move intact into Some(KdfUnconsumedKeyInput) on into_unconsumed_key_input.
/// Arrange: an AssetScoped 32-byte WrappingKey SingleUseSecret and an AlternativeDDualEntitlement SingleUseEncapsulatedKey, alongside expected KdfUnconsumedKeyInput counterparts.
/// Act: evaluate borrow projections on both single-use variants and consume each via into_unconsumed_key_input.
/// Assert: borrow projections match declared descriptors and scopes, and into_unconsumed_key_input returns Some(SecretMaterial) and Some(EncapsulatedKey) equal to expected wrappers under constant-time equality.
#[test]
fn key_input_single_use_variants_project_metadata_and_recover_by_move() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let single_secret = KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: None,
        },
    ));
    let single_encap =
        KdfKeyInput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        ));
    let expected_secret_recovered = Some(KdfUnconsumedKeyInput::SecretMaterial(
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: None,
        }),
    ));
    let expected_encap_recovered = Some(KdfUnconsumedKeyInput::EncapsulatedKey(
        build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        ),
    ));

    // Act
    let single_secret_form = single_secret.form_descriptor();
    let single_secret_kind = single_secret.kind();
    let single_secret_is_su = single_secret.is_single_use();
    let single_secret_len = single_secret.declared_key_byte_length();
    let single_secret_material = single_secret.secret_material_kind();
    let single_secret_custody = single_secret.secret_custody_class();
    let single_secret_payload_kind = single_secret.single_use_payload_kind();
    let single_secret_su_scope = single_secret.single_use_scope();
    let single_secret_cred_form = single_secret.credential_form();
    let single_secret_capability = single_secret.capability_choice();
    let single_secret_id_scope = single_secret.identity_scope();
    let single_secret_recovered = single_secret.into_unconsumed_key_input();

    let single_encap_form = single_encap.form_descriptor();
    let single_encap_kind = single_encap.kind();
    let single_encap_is_su = single_encap.is_single_use();
    let single_encap_len = single_encap.declared_key_byte_length();
    let single_encap_material = single_encap.secret_material_kind();
    let single_encap_custody = single_encap.secret_custody_class();
    let single_encap_payload_kind = single_encap.single_use_payload_kind();
    let single_encap_su_scope = single_encap.single_use_scope();
    let single_encap_cred_form = single_encap.credential_form();
    let single_encap_capability = single_encap.capability_choice();
    let single_encap_id_scope = single_encap.identity_scope();
    let single_encap_recovered = single_encap.into_unconsumed_key_input();

    // Assert
    assert_eq!(
        single_secret_form,
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form }
    );
    assert_eq!(single_secret_kind, KdfKeyInputKind::SingleUseSecret);
    assert!(single_secret_is_su);
    assert_eq!(single_secret_len, KDF_OUTPUT_256_BYTES);
    assert_eq!(
        single_secret_material,
        Some(SecretMaterialKind::WrappingKey)
    );
    assert_eq!(
        single_secret_custody,
        Some(SecretCustodyClass::CustodyProtected)
    );
    assert_eq!(
        single_secret_payload_kind,
        Some(SingleUsePayloadKind::Secret)
    );
    assert_eq!(single_secret_su_scope, Some(SingleUseScope::AssetScope));
    assert_eq!(single_secret_cred_form, None);
    assert_eq!(single_secret_capability, None);
    assert_eq!(single_secret_id_scope, Some(IdentityScope::Asset));
    assert_eq!(single_secret_recovered, expected_secret_recovered);

    assert_eq!(
        single_encap_form,
        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }
    );
    assert_eq!(single_encap_kind, KdfKeyInputKind::SingleUseEncapsulatedKey);
    assert!(single_encap_is_su);
    assert_eq!(single_encap_len, C12_MP_ENCAPSULATED_KEY_BYTES);
    assert_eq!(
        single_encap_material,
        Some(SecretMaterialKind::DerivedKeyMaterial)
    );
    assert_eq!(single_encap_custody, Some(SecretCustodyClass::MemoryOnly));
    assert_eq!(
        single_encap_payload_kind,
        Some(SingleUsePayloadKind::Secret)
    );
    assert_eq!(
        single_encap_su_scope,
        Some(SingleUseScope::EntitlementScope)
    );
    assert_eq!(
        single_encap_cred_form,
        Some(CredentialForm::AlternativeDDualEntitlement)
    );
    assert_eq!(
        single_encap_capability,
        Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
    );
    assert_eq!(single_encap_id_scope, Some(IdentityScope::Entitlement));
    assert_eq!(single_encap_recovered, expected_encap_recovered);
} // key_input_single_use_variants_project_metadata_and_recover_by_move

/// Covers: CR-05@v2, CR-11, BRANCH-KEY-INPUT-DEBUG-DISPLAY-AND-TEST-CT-EQ
/// Contract: Debug and Display on KdfKeyInput delegate exclusively to form-descriptor-only formatting without reading secret bytes, and test-support ct_eq / PartialEq compare matching arms in constant time and reject cross-arm pairs.
/// Arrange: matching and differing KdfKeyInput instances across all four variants carrying sentinel secret strings.
/// Act: format all four variants via Debug and Display, and compare matching, payload-divergent, and cross-arm pairs via ConstantTimeEq::ct_eq and PartialEq::eq.
/// Assert: formatted outputs include variant and form-descriptor metadata while omitting sentinel secret bytes, identical arms return Choice(1)/true, and divergent payloads or distinct arms return Choice(0)/false.
#[test]
fn key_input_debug_display_and_test_constant_time_equality() {
    // Arrange
    let secret_a = KdfKeyInput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            }),
            secret_bytes: Some(b"KEY_INPUT_MULTI_SENTINEL_32BYTES".to_vec()),
        },
    ));
    let secret_b = KdfKeyInput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            }),
            secret_bytes: Some(b"KEY_INPUT_MULTI_SENTINEL_32BYTES".to_vec()),
        },
    ));
    let secret_diff = KdfKeyInput::MultiUseSecret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            }),
            secret_bytes: Some(b"KEY_INPUT_DIFF__SENTINEL_32BYTES".to_vec()),
        },
    ));
    let su_inner = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(b"KEY_INPUT_SINGLE_SENTINEL_32BYTE".to_vec()),
    });
    let single_a = KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: su_inner.form_descriptor(),
            }),
            material: Some(SingleUseMaterial::Secret(su_inner)),
        },
    ));
    let single_b = KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: KDF_OUTPUT_256_BYTES,
                    }),
                    secret_bytes: Some(b"KEY_INPUT_SINGLE_SENTINEL_32BYTE".to_vec()),
                },
            ))),
        },
    ));
    let encap_a = KdfKeyInput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides::default(),
    ));
    let encap_b = KdfKeyInput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides::default(),
    ));
    let su_encap_a =
        KdfKeyInput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
        ));
    let su_encap_b =
        KdfKeyInput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
        ));

    // Act
    let texts = [&secret_a, &single_a, &encap_a, &su_encap_a]
        .map(|item| (format!("{item:?}"), format!("{item}")));

    // Assert
    let expected_markers = [
        ("MultiUseSecret", "holder_seed"),
        ("SingleUseSecret", "wrapping_key"),
        ("MultiUseEncapsulatedKey", "encapsulated_key_"),
        ("SingleUseEncapsulatedKey", "encapsulated_key_"),
    ];
    for ((debug_text, display_text), (expected_debug_arm, expected_display_form)) in
        texts.iter().zip(&expected_markers)
    {
        assert!(debug_text.contains(expected_debug_arm));
        assert!(display_text.contains(expected_display_form));
        assert!(!debug_text.contains("KEY_INPUT_MULTI_SENTINEL"));
        assert!(!debug_text.contains("KEY_INPUT_SINGLE_SENTINEL"));
        assert!(!display_text.contains("KEY_INPUT_MULTI_SENTINEL"));
        assert!(!display_text.contains("KEY_INPUT_SINGLE_SENTINEL"));
    }
    assert!(bool::from(secret_a.ct_eq(&secret_b)));
    assert_eq!(secret_a, secret_b);
    assert!(!bool::from(secret_a.ct_eq(&secret_diff)));
    assert_ne!(secret_a, secret_diff);
    assert!(bool::from(single_a.ct_eq(&single_b)));
    assert_eq!(single_a, single_b);
    assert!(bool::from(encap_a.ct_eq(&encap_b)));
    assert_eq!(encap_a, encap_b);
    assert!(bool::from(su_encap_a.ct_eq(&su_encap_b)));
    assert_eq!(su_encap_a, su_encap_b);
    assert!(!bool::from(secret_a.ct_eq(&single_a)));
    assert_ne!(secret_a, encap_a);
    assert_ne!(encap_a, su_encap_a);
} // key_input_debug_display_and_test_constant_time_equality
