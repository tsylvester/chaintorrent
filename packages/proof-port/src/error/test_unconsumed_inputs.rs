//! Unit tests for [`super::DeliveryProofUnconsumedInputs`] empty/populated descriptor projections, form-descriptor-only formatting, and `test-support` constant-time equality.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides, build_reissue_witness_product,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use subtle::ConstantTimeEq;

use super::{
    DeliveryProofUnconsumedInputDescriptors, DeliveryProofUnconsumedInputDescriptorsOverrides,
    DeliveryProofUnconsumedInputs, DeliveryProofUnconsumedInputsOverrides,
    build_delivery_proof_unconsumed_input_descriptors, build_delivery_proof_unconsumed_inputs,
};

/// Covers: CR-09, BRANCH-UNCONSUMED-INPUTS-EMPTY
/// Contract: DeliveryProofUnconsumedInputs::none reports empty single-use slots and projects all descriptor fields to None.
/// Arrange: DeliveryProofUnconsumedInputs::none().
/// Act: evaluate is_empty(), has_unconsumed_inputs(), and descriptors() by shared reference.
/// Assert: is_empty() is true, has_unconsumed_inputs() is false, and all four descriptor fields equal None.
#[test]
fn unconsumed_inputs_none_reports_empty_and_all_none_descriptors() {
    // Arrange
    let empty_bundle = DeliveryProofUnconsumedInputs::none();

    // Act
    let is_empty = empty_bundle.is_empty();
    let has_inputs = empty_bundle.has_unconsumed_inputs();
    let descriptors = empty_bundle.descriptors();

    // Assert
    assert!(is_empty);
    assert!(!has_inputs);
    assert_eq!(
        descriptors,
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: None,
            credential_form: None,
            wrap_coins_form: None,
            single_use_wrapper_form: None,
        }
    );
} // unconsumed_inputs_none_reports_empty_and_all_none_descriptors

/// Covers: CR-09, BRANCH-UNCONSUMED-INPUTS-POPULATED-DESCRIPTORS
/// Contract: populated DeliveryProofUnconsumedInputs borrows each populated wrapper in place to project its closed form descriptor without consuming any wrapper.
/// Arrange: one fully populated bundle and one partially populated bundle holding only a BonehBoyenBls12_381AssetMint witness.
/// Act: evaluate is_empty(), has_unconsumed_inputs(), and descriptors() twice on each bundle.
/// Assert: both bundles report non-empty, repeated descriptors() calls yield identical form descriptors, and unpopulated slots remain None.
#[test]
fn populated_unconsumed_inputs_project_slot_form_descriptors_without_consuming_wrappers() {
    // Arrange
    let full_bundle =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let witness_only_bundle =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                    ),
                    view: None,
                },
            ))),
            credential: Some(None),
            wrap_coins: Some(None),
            single_use_wrapper: Some(None),
        });
    let expected_full = build_delivery_proof_unconsumed_input_descriptors(
        DeliveryProofUnconsumedInputDescriptorsOverrides::default(),
    );

    // Act
    let full_first = full_bundle.descriptors();
    let full_second = full_bundle.descriptors();
    let partial_descriptors = witness_only_bundle.descriptors();

    // Assert
    assert!(!full_bundle.is_empty());
    assert!(full_bundle.has_unconsumed_inputs());
    assert_eq!(full_first, expected_full);
    assert_eq!(full_second, expected_full);
    assert!(!witness_only_bundle.is_empty());
    assert!(witness_only_bundle.has_unconsumed_inputs());
    assert_eq!(
        partial_descriptors,
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: Some(ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint),
            credential_form: None,
            wrap_coins_form: None,
            single_use_wrapper_form: None,
        }
    );
} // populated_unconsumed_inputs_project_slot_form_descriptors_without_consuming_wrappers

/// Covers: CR-09, BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY
/// Contract: Debug and Display on DeliveryProofUnconsumedInputs render closed form-descriptor metadata alone and never expose wrapped secret bytes.
/// Arrange: a populated bundle carrying a 32-byte SingleUseWrapper with secret bytes "UNCONSUMED_SECRET_CANARY_MARKER!" and an empty bundle.
/// Act: format both bundles with std::fmt::Debug and std::fmt::Display.
/// Assert: populated output contains all four slot form descriptors and omits the ASCII/hex secret canary; empty output reports absent slots.
#[test]
fn unconsumed_inputs_debug_and_display_emit_form_descriptors_without_secret_bytes() {
    // Arrange
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let canary_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(single_use_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"UNCONSUMED_SECRET_CANARY_MARKER!".to_vec()),
            },
        ))),
    });
    let populated =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            single_use_wrapper: Some(Some(canary_wrapper)),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });
    let empty = DeliveryProofUnconsumedInputs::none();

    // Act
    let populated_debug = format!("{populated:?}");
    let populated_display = format!("{populated}");
    let empty_debug = format!("{empty:?}");
    let empty_display = format!("{empty}");

    // Assert
    assert!(populated_debug.contains("C12MpCat5AssetMint"));
    assert!(populated_debug.contains("C12MpCat5Asset"));
    assert!(populated_debug.contains("C12MpCat5AssetMlwe"));
    assert!(populated_debug.contains("ProtocolWitness"));
    assert!(populated_display.contains("reissue_witness_c12_mp_cat5_asset_mint"));
    assert!(populated_display.contains("credential_c12_mp_cat5_asset"));
    assert!(populated_display.contains("wrap_coins_c12_mp_cat5_asset_mlwe"));
    assert!(populated_display.contains("asset_scope:protocol_witness:memory_only:32B"));
    assert!(!populated_debug.contains("UNCONSUMED_SECRET_CANARY_MARKER"));
    assert!(!populated_display.contains("UNCONSUMED_SECRET_CANARY_MARKER"));
    assert!(!populated_debug.to_ascii_lowercase().contains("554e434f"));
    assert!(!populated_display.to_ascii_lowercase().contains("554e434f"));
    assert!(empty_debug.contains("None"));
    assert!(empty_display.contains("none"));
} // unconsumed_inputs_debug_and_display_emit_form_descriptors_without_secret_bytes

/// Covers: CR-09, BRANCH-UNCONSUMED-INPUTS-CT-EQ-TEST-ONLY
/// Contract: ConstantTimeEq and PartialEq on DeliveryProofUnconsumedInputs compare presence parity, form descriptors, and wrapped secret content across all four slots.
/// Arrange: matching populated and empty bundles alongside bundles differing in slot presence, credential form, wrap-coins form, or single-use secret bytes.
/// Act: evaluate ct_eq and PartialEq across matching and differing bundle pairs.
/// Assert: matching populated and empty pairs yield Choice(1) and true; every presence, descriptor, or secret-byte mismatch yields Choice(0) and false.
#[test]
fn unconsumed_inputs_ct_eq_matches_identical_bundles_and_rejects_presence_form_or_secret_differences()
 {
    // Arrange
    use protocol_products::credential_forms::{
        SingleUseCredentialProductConstructorParamsOverrides, build_single_use_credential_product,
    };
    use protocol_products::envelope_and_pop_forms::{
        WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
    };

    let baseline =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let identical =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let empty_left = DeliveryProofUnconsumedInputs::none();
    let empty_right = DeliveryProofUnconsumedInputs::none();
    let missing_witness =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(None),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });
    let different_credential_form =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    view: None,
                },
            ))),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });
    let different_wrap_coins_form =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            wrap_coins: Some(Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
                    view: None,
                },
            ))),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 32,
    };
    let different_secret_bytes =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            single_use_wrapper: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x99_u8; 32]),
                        },
                    ))),
                },
            ))),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });

    // Act
    let match_populated = bool::from(baseline.ct_eq(&identical));
    let match_empty = bool::from(empty_left.ct_eq(&empty_right));
    let mismatch_presence = bool::from(baseline.ct_eq(&missing_witness));
    let mismatch_credential = bool::from(baseline.ct_eq(&different_credential_form));
    let mismatch_wrap_coins = bool::from(baseline.ct_eq(&different_wrap_coins_form));
    let mismatch_secret = bool::from(baseline.ct_eq(&different_secret_bytes));

    // Assert
    assert!(match_populated);
    assert_eq!(baseline, identical);
    assert!(match_empty);
    assert_eq!(empty_left, empty_right);
    assert!(!mismatch_presence);
    assert_ne!(baseline, missing_witness);
    assert!(!mismatch_credential);
    assert_ne!(baseline, different_credential_form);
    assert!(!mismatch_wrap_coins);
    assert_ne!(baseline, different_wrap_coins_form);
    assert!(!mismatch_secret);
    assert_ne!(baseline, different_secret_bytes);
} // unconsumed_inputs_ct_eq_matches_identical_bundles_and_rejects_presence_form_or_secret_differences
