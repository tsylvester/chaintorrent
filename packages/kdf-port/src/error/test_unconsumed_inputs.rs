//! Unit tests for `KdfUnconsumedInputs` slot occupancy inspection, form-descriptor-only formatting, and `test-support` constant-time equality.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product,
};
use subtle::ConstantTimeEq;

use crate::declaration::{KDF_OUTPUT_256_BYTES, KdfInputSlot, KdfKeyInputFormDescriptor};

use super::{
    KdfUnconsumedInputs, KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput,
    build_kdf_unconsumed_inputs,
};

/// Covers: CR-07@v2, BRANCH-UNCONSUMED-INPUTS-COUNT-AND-SLOT-INSPECTION
/// Contract: KdfUnconsumedInputs::empty, is_empty, count, primary_key_form, secondary_key_form, and slot report exact occupancy across all four (primary_key, secondary_key) presence combinations and always return None for DerivationContext.
/// Arrange: four KdfUnconsumedInputs instances covering (None, None), (Some, None), (None, Some), and (Some, Some).
/// Act: evaluate is_empty(), count(), primary_key_form(), secondary_key_form(), and slot() across PrimaryKey, SecondaryKey, and DerivationContext.
/// Assert: counts equal 0, 1, 1, and 2, slot forms match occupied wrappers, and slot(DerivationContext) is always None.
#[test]
fn unconsumed_inputs_reports_occupancy_count_forms_and_slot_borrows() {
    // Arrange
    let empty = KdfUnconsumedInputs::empty();
    let primary_only = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());
    let secondary_only = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(None),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        ))),
    });
    let both = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: None,
        secondary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                    view: None,
                },
            ),
        ))),
    });

    // Act
    let summaries = [&empty, &primary_only, &secondary_only, &both].map(|inputs| {
        (
            inputs.is_empty(),
            inputs.count(),
            inputs.primary_key_form().is_some(),
            inputs.secondary_key_form(),
            inputs.slot(KdfInputSlot::PrimaryKey).is_some(),
            inputs.slot(KdfInputSlot::SecondaryKey).is_some(),
            inputs.slot(KdfInputSlot::DerivationContext).is_some(),
        )
    });

    // Assert
    let expected = [
        (true, 0_usize, false, None, false, false, false),
        (false, 1_usize, true, None, true, false, false),
        (
            false,
            1_usize,
            false,
            Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            }),
            false,
            true,
            false,
        ),
        (
            false,
            2_usize,
            true,
            Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
            }),
            true,
            true,
            false,
        ),
    ];
    assert_eq!(summaries, expected);
} // unconsumed_inputs_reports_occupancy_count_forms_and_slot_borrows

/// Covers: CR-07@v2, BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-FORM-ONLY
/// Contract: Debug and Display on KdfUnconsumedInputs render primary_key and secondary_key slot occupancy and form descriptors alone without emitting raw secret bytes.
/// Arrange: KdfUnconsumedInputs carrying sentinel secret payloads in both primary_key ("PRIMARY_SENTINEL_SECRET_32_BYTES") and secondary_key ("SECOND__SENTINEL_SECRET_32_BYTES").
/// Act: format KdfUnconsumedInputs and KdfUnconsumedInputs::empty() via Debug and Display.
/// Assert: formatted outputs include slot form descriptors and omit both sentinel secret strings.
#[test]
fn unconsumed_inputs_debug_and_display_render_slot_forms_without_secret_bytes() {
    // Arrange
    let primary_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(b"PRIMARY_SENTINEL_SECRET_32_BYTES".to_vec()),
    });
    let secondary_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(b"SECOND__SENTINEL_SECRET_32_BYTES".to_vec()),
    });
    let inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: primary_secret.form_descriptor(),
                }),
                material: Some(SingleUseMaterial::Secret(primary_secret)),
            }),
        ))),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: secondary_secret.form_descriptor(),
                }),
                material: Some(SingleUseMaterial::Secret(secondary_secret)),
            }),
        ))),
    });
    let empty = KdfUnconsumedInputs::empty();

    // Act
    let debug_text = format!("{inputs:?}");
    let display_text = format!("{inputs}");
    let empty_debug = format!("{empty:?}");
    let empty_display = format!("{empty}");

    // Assert
    assert!(debug_text.contains("HolderSeed"));
    assert!(debug_text.contains("WrappingKey"));
    assert!(display_text.contains("holder_seed"));
    assert!(display_text.contains("wrapping_key"));
    assert!(empty_debug.contains("None"));
    assert!(empty_display.contains("none"));
    assert!(!debug_text.contains("PRIMARY_SENTINEL"));
    assert!(!debug_text.contains("SECOND__SENTINEL"));
    assert!(!display_text.contains("PRIMARY_SENTINEL"));
    assert!(!display_text.contains("SECOND__SENTINEL"));
} // unconsumed_inputs_debug_and_display_render_slot_forms_without_secret_bytes

/// Covers: CR-07@v2, BRANCH-UNCONSUMED-INPUTS-TEST-CT-EQ
/// Contract: under test-support, KdfUnconsumedInputs::ct_eq and PartialEq::eq compare primary_key and secondary_key pairwise and return true iff both slots match in presence, form descriptor, and secret bytes.
/// Arrange: two identical dual-slot KdfUnconsumedInputs records alongside records differing in primary_key presence, secondary_key presence, or secondary_key secret payload bytes.
/// Act: compare pairs via ConstantTimeEq::ct_eq and PartialEq::eq.
/// Assert: identical dual-slot records match while any slot-presence or secret-content divergence returns Choice(0) / false.
#[test]
fn unconsumed_inputs_constant_time_equality_compares_both_slots_pairwise() {
    // Arrange
    let dual_a = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: None,
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        ))),
    });
    let dual_b = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: None,
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        ))),
    });
    let primary_only = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());
    let secondary_only = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(None),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        ))),
    });
    let empty = KdfUnconsumedInputs::empty();
    let altered_secondary_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(vec![0xE1_u8; KDF_OUTPUT_256_BYTES]),
    });
    let altered_dual = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: None,
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Secret(altered_secondary_secret)),
            }),
        ))),
    });

    // Act
    let dual_match = (bool::from(dual_a.ct_eq(&dual_b)), dual_a == dual_b);
    let primary_presence_diff = (
        bool::from(dual_a.ct_eq(&secondary_only)),
        dual_a == secondary_only,
    );
    let secondary_presence_diff = (
        bool::from(dual_a.ct_eq(&primary_only)),
        dual_a == primary_only,
    );
    let empty_vs_primary = (
        bool::from(empty.ct_eq(&primary_only)),
        empty == primary_only,
    );
    let payload_diff = (
        bool::from(dual_a.ct_eq(&altered_dual)),
        dual_a == altered_dual,
    );

    // Assert
    assert_eq!(dual_match, (true, true));
    assert_eq!(primary_presence_diff, (false, false));
    assert_eq!(secondary_presence_diff, (false, false));
    assert_eq!(empty_vs_primary, (false, false));
    assert_eq!(payload_diff, (false, false));
} // unconsumed_inputs_constant_time_equality_compares_both_slots_pairwise
