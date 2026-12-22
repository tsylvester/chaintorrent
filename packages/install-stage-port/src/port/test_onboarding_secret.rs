//! Unit tests proving `OnboardingSecretInput` form-descriptor projection, by-move single-use recovery, secret-free `Debug`, and test-configuration constant-time equality for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    InstallStageInputSlot, OnboardingSecretFormDescriptorOverrides,
    build_onboarding_secret_form_descriptor,
};

use super::mock::{OnboardingSecretInputOverrides, build_onboarding_secret_input};

const SENTINEL_SECRET_ALPHA: &[u8] =
    b"PORT_ONBOARDING_SECRET_SENTINEL_ALPHA_00000000000000000000000001";
const SENTINEL_SECRET_BRAVO: &[u8] =
    b"PORT_ONBOARDING_SECRET_SENTINEL_BRAVO_00000000000000000000000002";
const SENTINEL_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::IdentitySigningKey {
    declared_byte_length: SENTINEL_SECRET_ALPHA.len(),
};
const SENTINEL_SINGLE_USE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: SENTINEL_SECRET_FORM,
};
const ALTERNATE_SINGLE_USE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: SecretFormDescriptor::PostQuantumAnchorKey {
        declared_byte_length: SENTINEL_SECRET_ALPHA.len(),
    },
};

/// Covers: SI-11, IC-04, BRANCH-ONBOARDING-SECRET-FORM-DESCRIPTOR
/// Contract: `OnboardingSecretInput::secret_form_descriptor` returns the exact `SingleUseFormDescriptor` of `secret_material` without borrowing or copying raw secret bytes.
/// Arrange: an `OnboardingSecretInput` whose `secret_material` carries `ALTERNATE_SINGLE_USE_FORM` distinct from the default `form` descriptor.
/// Act: call `secret_form_descriptor(&self)`.
/// Assert: the returned descriptor equals `ALTERNATE_SINGLE_USE_FORM`.
#[test]
fn onboarding_secret_input_projects_single_use_form_descriptor() {
    // Arrange
    let secret_input = build_onboarding_secret_input(OnboardingSecretInputOverrides {
        secret_material: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ALTERNATE_SINGLE_USE_FORM),
                material: None,
            },
        )),
        ..Default::default()
    });

    // Act
    let descriptor = secret_input.secret_form_descriptor();

    // Assert
    assert_eq!(descriptor, ALTERNATE_SINGLE_USE_FORM);
} // onboarding_secret_input_projects_single_use_form_descriptor

/// Covers: SI-11, IC-04, BRANCH-ONBOARDING-SECRET-INTO-UNCONSUMED
/// Contract: `OnboardingSecretInput::into_unconsumed_input_entry` moves `secret_material` intact into `UnconsumedInstallStageInputEntry` keyed by `InstallStageInputSlot::OnboardingSecret`.
/// Arrange: an `OnboardingSecretInput` holding `SENTINEL_SECRET_ALPHA` and an independently built matching expected `SingleUseWrapper`.
/// Act: consume the input via `into_unconsumed_input_entry(self)`.
/// Assert: `entry.slot == InstallStageInputSlot::OnboardingSecret` and `entry.input == expected_wrapper`.
#[test]
fn onboarding_secret_input_into_unconsumed_moves_wrapper_intact() {
    // Arrange
    let secret_input = build_onboarding_secret_input(OnboardingSecretInputOverrides {
        secret_material: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SENTINEL_SECRET_FORM),
                        secret_bytes: Some(SENTINEL_SECRET_ALPHA.to_vec()),
                    },
                ))),
            },
        )),
        ..Default::default()
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SENTINEL_SECRET_FORM),
                secret_bytes: Some(SENTINEL_SECRET_ALPHA.to_vec()),
            },
        ))),
    });

    // Act
    let entry = secret_input.into_unconsumed_input_entry();

    // Assert
    assert_eq!(entry.slot, InstallStageInputSlot::OnboardingSecret);
    assert_eq!(entry.input, expected_wrapper);
} // onboarding_secret_input_into_unconsumed_moves_wrapper_intact

/// Covers: SI-11, IC-04, BRANCH-ONBOARDING-SECRET-DEBUG-SECRET-FREE
/// Contract: `OnboardingSecretInput`'s `Debug` implementation renders `form`, `secret_material.form_descriptor()`, and anchor metadata while never reading or formatting raw secret bytes.
/// Arrange: an `OnboardingSecretInput` carrying ASCII sentinel secret bytes `SENTINEL_SECRET_ALPHA`.
/// Act: format the value via `format!("{secret_input:?}")`.
/// Assert: the rendered string includes `"OnboardingSecretInput"` and `"IdentitySigningKey"` and excludes the raw sentinel bytes and `"SENTINEL_ALPHA"`.
#[test]
fn onboarding_secret_input_debug_omits_raw_secret_bytes() {
    // Arrange
    let secret_input = build_onboarding_secret_input(OnboardingSecretInputOverrides {
        secret_material: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SENTINEL_SECRET_FORM),
                        secret_bytes: Some(SENTINEL_SECRET_ALPHA.to_vec()),
                    },
                ))),
            },
        )),
        ..Default::default()
    });
    let sentinel_text = std::str::from_utf8(SENTINEL_SECRET_ALPHA).expect("ASCII sentinel");

    // Act
    let rendered = format!("{secret_input:?}");

    // Assert
    assert!(rendered.contains("OnboardingSecretInput"));
    assert!(rendered.contains("IdentitySigningKey"));
    assert!(!rendered.contains(sentinel_text));
    assert!(!rendered.contains("SENTINEL_ALPHA"));
} // onboarding_secret_input_debug_omits_raw_secret_bytes

/// Covers: SI-11, IC-04, BRANCH-ONBOARDING-SECRET-TEST-EQUALITY
/// Contract: under test configuration, `OnboardingSecretInput::eq` returns `true` iff `form`, `identity_anchor_commitment`, `did_document_anchor`, and constant-time `secret_material` all match.
/// Arrange: two identical `OnboardingSecretInput` instances and single-field variations differing in `form`, `secret_material` bytes, `identity_anchor_commitment`, and `did_document_anchor`.
/// Act: compare the identical pair and each single-field difference via `PartialEq::eq`.
/// Assert: identical instances compare equal, while any difference in `form`, secret material, identity anchor, or DID anchor compares unequal.
#[test]
fn onboarding_secret_input_test_equality_checks_metadata_and_secret_bytes() {
    // Arrange
    let baseline = build_onboarding_secret_input(Default::default());
    let identical = build_onboarding_secret_input(Default::default());
    let different_form = build_onboarding_secret_input(OnboardingSecretInputOverrides {
        form: Some(build_onboarding_secret_form_descriptor(
            OnboardingSecretFormDescriptorOverrides {
                single_use_form: Some(ALTERNATE_SINGLE_USE_FORM),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let different_secret = build_onboarding_secret_input(OnboardingSecretInputOverrides {
        secret_material: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SENTINEL_SECRET_FORM),
                        secret_bytes: Some(SENTINEL_SECRET_BRAVO.to_vec()),
                    },
                ))),
            },
        )),
        ..Default::default()
    });
    let cleared_pq_anchor = build_onboarding_secret_input(OnboardingSecretInputOverrides {
        identity_anchor_commitment: Some(None),
        ..Default::default()
    });
    let cleared_did_anchor = build_onboarding_secret_input(OnboardingSecretInputOverrides {
        did_document_anchor: Some(None),
        ..Default::default()
    });

    // Act
    let same_eq = baseline == identical;
    let form_diff_eq = baseline == different_form;
    let secret_diff_eq = baseline == different_secret;
    let pq_diff_eq = baseline == cleared_pq_anchor;
    let did_diff_eq = baseline == cleared_did_anchor;

    // Assert
    assert!(same_eq);
    assert!(!form_diff_eq);
    assert!(!secret_diff_eq);
    assert!(!pq_diff_eq);
    assert!(!did_diff_eq);
} // onboarding_secret_input_test_equality_checks_metadata_and_secret_bytes
