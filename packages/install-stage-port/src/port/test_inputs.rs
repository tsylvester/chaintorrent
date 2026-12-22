//! Unit tests proving `InstallStageInput` slot projection, onboarding-secret inspection, by-move single-use recovery, secret-free `Debug`, and test-configuration constant-time equality for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{InstallStageInputSlot, build_onboarding_secret_form_descriptor};

use super::mock::{
    InstallStageInputOverrides, OnboardingSecretInputOverrides, PlatformContextInputOverrides,
    build_install_stage_input, build_onboarding_secret_input, build_platform_context_input,
    build_repair_request_input, build_uninstall_request_input, build_update_manifest_input,
};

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

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-14, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-04, IC-05, IC-06, IC-07, BRANCH-INPUT-PRESENT-SLOTS
/// Contract: `InstallStageInput::present_slots` returns the exact canonical `BTreeSet<InstallStageInputSlot>` containing mandatory `PlatformContext` plus every populated optional slot.
/// Arrange: a minimal `InstallStageInput` (only `PlatformContext`), six single-cleared cases each clearing one default-populated slot, three single-added cases each populating one default-absent slot, and a full input carrying all ten slots.
/// Act: invoke `present_slots()` on minimal, each single-slot toggle, and the full input.
/// Assert: minimal returns `{PlatformContext}`, each single-cleared case omits solely that slot from the seven default slots, each single-added case adds solely that slot to the seven default slots, and full returns all ten variants of `InstallStageInputSlot::ALL`.
#[test]
fn install_stage_input_present_slots_projects_exact_populated_slots() {
    // Arrange
    let minimal = build_install_stage_input(InstallStageInputOverrides {
        artifact_bundle: Some(None),
        store_root_layout: Some(None),
        consent_record: Some(None),
        redirect_config: Some(None),
        composition_plan: Some(None),
        onboarding_secret: Some(None),
        update_manifest: Some(None),
        repair_request: Some(None),
        uninstall_request: Some(None),
        ..Default::default()
    });
    let default_seven = BTreeSet::from([
        InstallStageInputSlot::PlatformContext,
        InstallStageInputSlot::ArtifactBundle,
        InstallStageInputSlot::StoreRootLayout,
        InstallStageInputSlot::ConsentRecord,
        InstallStageInputSlot::RedirectConfig,
        InstallStageInputSlot::CompositionPlan,
        InstallStageInputSlot::OnboardingSecret,
    ]);
    let slot_toggle_cases = [
        (
            InstallStageInputSlot::ArtifactBundle,
            false,
            build_install_stage_input(InstallStageInputOverrides {
                artifact_bundle: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::StoreRootLayout,
            false,
            build_install_stage_input(InstallStageInputOverrides {
                store_root_layout: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::ConsentRecord,
            false,
            build_install_stage_input(InstallStageInputOverrides {
                consent_record: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::RedirectConfig,
            false,
            build_install_stage_input(InstallStageInputOverrides {
                redirect_config: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::CompositionPlan,
            false,
            build_install_stage_input(InstallStageInputOverrides {
                composition_plan: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::OnboardingSecret,
            false,
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::UpdateManifest,
            true,
            build_install_stage_input(InstallStageInputOverrides {
                update_manifest: Some(Some(build_update_manifest_input(Default::default()))),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::RepairRequest,
            true,
            build_install_stage_input(InstallStageInputOverrides {
                repair_request: Some(Some(build_repair_request_input(Default::default()))),
                ..Default::default()
            }),
        ),
        (
            InstallStageInputSlot::UninstallRequest,
            true,
            build_install_stage_input(InstallStageInputOverrides {
                uninstall_request: Some(Some(build_uninstall_request_input(Default::default()))),
                ..Default::default()
            }),
        ),
    ];
    let all_ten = build_install_stage_input(InstallStageInputOverrides {
        update_manifest: Some(Some(build_update_manifest_input(Default::default()))),
        repair_request: Some(Some(build_repair_request_input(Default::default()))),
        uninstall_request: Some(Some(build_uninstall_request_input(Default::default()))),
        ..Default::default()
    });
    let expected_all: BTreeSet<InstallStageInputSlot> =
        InstallStageInputSlot::ALL.into_iter().collect();

    // Act
    let minimal_slots = minimal.present_slots();
    let toggle_results: Vec<(InstallStageInputSlot, bool, BTreeSet<InstallStageInputSlot>)> =
        slot_toggle_cases
            .iter()
            .map(|(slot, added, input)| (*slot, *added, input.present_slots()))
            .collect();
    let all_slots = all_ten.present_slots();

    // Assert
    assert_eq!(
        minimal_slots,
        BTreeSet::from([InstallStageInputSlot::PlatformContext])
    );
    for (slot, added, slots) in toggle_results {
        let mut expected = default_seven.clone();
        if added {
            let _ = expected.insert(slot);
        } else {
            let _ = expected.remove(&slot);
        }
        assert_eq!(
            slots, expected,
            "single-slot toggle projection failed for {slot:?}"
        );
    }
    assert_eq!(all_slots, expected_all);
} // install_stage_input_present_slots_projects_exact_populated_slots

/// Covers: SI-11, IC-04, BRANCH-INPUT-ONBOARDING-SECRET-PRESENT
/// Contract: when `onboarding_secret` is `Some(secret)`, `has_onboarding_secret` returns `true` and `onboarding_secret_form` returns `Some(secret.form)`.
/// Arrange: an `InstallStageInput` populated with a default `OnboardingSecretInput` and its expected form descriptor.
/// Act: call `has_onboarding_secret()` and `onboarding_secret_form()`.
/// Assert: `has_onboarding_secret()` is `true` and `onboarding_secret_form()` equals `Some(expected_form)`.
#[test]
fn install_stage_input_reports_present_onboarding_secret_form() {
    // Arrange
    let expected_form = build_onboarding_secret_form_descriptor(Default::default());
    let input = build_install_stage_input(Default::default());

    // Act
    let has_secret = input.has_onboarding_secret();
    let projected_form = input.onboarding_secret_form();

    // Assert
    assert!(has_secret);
    assert_eq!(projected_form, Some(expected_form));
} // install_stage_input_reports_present_onboarding_secret_form

/// Covers: SI-11, SI-20, IC-04, BRANCH-INPUT-ONBOARDING-SECRET-ABSENT
/// Contract: when `onboarding_secret` is `None`, `has_onboarding_secret` returns `false` and `onboarding_secret_form` returns `None`.
/// Arrange: a `CacheOnly`-compatible `InstallStageInput` with `onboarding_secret: None`.
/// Act: call `has_onboarding_secret()` and `onboarding_secret_form()`.
/// Assert: `has_onboarding_secret()` is `false` and `onboarding_secret_form()` is `None`.
#[test]
fn install_stage_input_reports_absent_onboarding_secret() {
    // Arrange
    let input = build_install_stage_input(InstallStageInputOverrides {
        onboarding_secret: Some(None),
        ..Default::default()
    });

    // Act
    let has_secret = input.has_onboarding_secret();
    let projected_form = input.onboarding_secret_form();

    // Assert
    assert!(!has_secret);
    assert_eq!(projected_form, None);
} // install_stage_input_reports_absent_onboarding_secret

/// Covers: SI-11, IC-04, BRANCH-INPUT-INTO-UNCONSUMED-PRESENT
/// Contract: `InstallStageInput::into_unconsumed_inputs` moves `onboarding_secret` into `UnconsumedInstallStageInputs` keyed by `OnboardingSecret`.
/// Arrange: an `InstallStageInput` carrying `SENTINEL_SECRET_ALPHA` alongside an independently constructed expected `SingleUseWrapper`.
/// Act: call `into_unconsumed_inputs(self)` and extract entries by move.
/// Assert: `unconsumed` has length `1`, contains `OnboardingSecret`, and yields the exact expected `SingleUseWrapper`.
#[test]
fn install_stage_input_into_unconsumed_recovers_present_onboarding_secret() {
    // Arrange
    let input = build_install_stage_input(InstallStageInputOverrides {
        onboarding_secret: Some(Some(build_onboarding_secret_input(
            OnboardingSecretInputOverrides {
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
            },
        ))),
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
    let recovered = input.into_unconsumed_inputs();
    let len = recovered.len();
    let contains_slot = recovered.contains_slot(InstallStageInputSlot::OnboardingSecret);
    let mut entries = recovered.into_entries();

    // Assert
    assert_eq!(len, 1);
    assert!(contains_slot);
    assert_eq!(
        entries.remove(&InstallStageInputSlot::OnboardingSecret),
        Some(expected_wrapper)
    );
    assert!(entries.is_empty());
} // install_stage_input_into_unconsumed_recovers_present_onboarding_secret

/// Covers: SI-11, SI-20, IC-04, BRANCH-INPUT-INTO-UNCONSUMED-EMPTY
/// Contract: `InstallStageInput::into_unconsumed_inputs` returns empty `UnconsumedInstallStageInputs` when `onboarding_secret` is `None`.
/// Arrange: an `InstallStageInput` with `onboarding_secret: None`.
/// Act: call `into_unconsumed_inputs(self)`.
/// Assert: the returned container satisfies `is_empty() == true` and `len() == 0`.
#[test]
fn install_stage_input_into_unconsumed_returns_empty_when_secret_absent() {
    // Arrange
    let input = build_install_stage_input(InstallStageInputOverrides {
        onboarding_secret: Some(None),
        ..Default::default()
    });

    // Act
    let recovered = input.into_unconsumed_inputs();

    // Assert
    assert!(recovered.is_empty());
    assert_eq!(recovered.len(), 0);
} // install_stage_input_into_unconsumed_returns_empty_when_secret_absent

/// Covers: SI-11, IC-04, BRANCH-INPUT-DEBUG-SECRET-FREE
/// Contract: `InstallStageInput`'s `Debug` implementation delegates all ten slots while never exposing raw onboarding secret bytes.
/// Arrange: an `InstallStageInput` carrying `SENTINEL_SECRET_ALPHA`.
/// Act: format the input via `format!("{input:?}")`.
/// Assert: the formatted string includes `"InstallStageInput"`, `"onboarding_secret"`, and `"IdentitySigningKey"` and excludes the raw sentinel bytes and `"SENTINEL_ALPHA"`.
#[test]
fn install_stage_input_debug_is_secret_free() {
    // Arrange
    let input = build_install_stage_input(InstallStageInputOverrides {
        onboarding_secret: Some(Some(build_onboarding_secret_input(
            OnboardingSecretInputOverrides {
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
            },
        ))),
        ..Default::default()
    });
    let sentinel_text = std::str::from_utf8(SENTINEL_SECRET_ALPHA).expect("ASCII sentinel");

    // Act
    let rendered = format!("{input:?}");

    // Assert
    assert!(rendered.contains("InstallStageInput"));
    assert!(rendered.contains("onboarding_secret"));
    assert!(rendered.contains("IdentitySigningKey"));
    assert!(!rendered.contains(sentinel_text));
    assert!(!rendered.contains("SENTINEL_ALPHA"));
} // install_stage_input_debug_is_secret_free

/// Covers: SI-11, IC-04, BRANCH-INPUT-TEST-EQUALITY
/// Contract: under test configuration, `InstallStageInput::eq` compares all ten slots including constant-time `OnboardingSecretInput` equality.
/// Arrange: two identical default `InstallStageInput` instances and ten single-slot variations differing in each of the ten slots.
/// Act: compare the identical pair and every single-slot variation against baseline via `PartialEq::eq`.
/// Assert: identical inputs compare equal while every single-slot variation compares unequal.
#[test]
fn install_stage_input_test_equality_compares_all_ten_slots() {
    // Arrange
    let baseline = build_install_stage_input(Default::default());
    let identical = build_install_stage_input(Default::default());
    let single_slot_variants = [
        (
            "platform_context",
            build_install_stage_input(InstallStageInputOverrides {
                platform_context: Some(build_platform_context_input(
                    PlatformContextInputOverrides {
                        elevation_available: Some(true),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        ),
        (
            "artifact_bundle",
            build_install_stage_input(InstallStageInputOverrides {
                artifact_bundle: Some(None),
                ..Default::default()
            }),
        ),
        (
            "store_root_layout",
            build_install_stage_input(InstallStageInputOverrides {
                store_root_layout: Some(None),
                ..Default::default()
            }),
        ),
        (
            "consent_record",
            build_install_stage_input(InstallStageInputOverrides {
                consent_record: Some(None),
                ..Default::default()
            }),
        ),
        (
            "redirect_config",
            build_install_stage_input(InstallStageInputOverrides {
                redirect_config: Some(None),
                ..Default::default()
            }),
        ),
        (
            "composition_plan",
            build_install_stage_input(InstallStageInputOverrides {
                composition_plan: Some(None),
                ..Default::default()
            }),
        ),
        (
            "onboarding_secret",
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(Some(build_onboarding_secret_input(
                    OnboardingSecretInputOverrides {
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
                    },
                ))),
                ..Default::default()
            }),
        ),
        (
            "update_manifest",
            build_install_stage_input(InstallStageInputOverrides {
                update_manifest: Some(Some(build_update_manifest_input(Default::default()))),
                ..Default::default()
            }),
        ),
        (
            "repair_request",
            build_install_stage_input(InstallStageInputOverrides {
                repair_request: Some(Some(build_repair_request_input(Default::default()))),
                ..Default::default()
            }),
        ),
        (
            "uninstall_request",
            build_install_stage_input(InstallStageInputOverrides {
                uninstall_request: Some(Some(build_uninstall_request_input(Default::default()))),
                ..Default::default()
            }),
        ),
    ];

    // Act
    let same_eq = baseline == identical;
    let variant_eqs: Vec<(&'static str, bool)> = single_slot_variants
        .iter()
        .map(|(slot_name, variant)| (*slot_name, baseline == *variant))
        .collect();

    // Assert
    assert!(same_eq);
    for (slot_name, is_equal) in variant_eqs {
        assert!(
            !is_equal,
            "expected baseline != variant when differing in {slot_name}"
        );
    }
} // install_stage_input_test_equality_compares_all_ten_slots
