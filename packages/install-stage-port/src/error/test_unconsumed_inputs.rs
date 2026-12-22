//! Unit tests proving `UnconsumedInstallStageInputs` and `UnconsumedInstallStageInputEntry` construction, mutation, inspection, extraction, secret-free diagnostics, and test-configuration constant-time equality for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::InstallStageInputSlot;

use super::interface::{UnconsumedInstallStageInputs, UnconsumedInstallStageInputsParams};
use super::mock::{
    UnconsumedInstallStageInputEntryOverrides, UnconsumedInstallStageInputsParamsOverrides,
    build_unconsumed_install_stage_input_entry, build_unconsumed_install_stage_inputs_params,
};

const SENTINEL_SECRET_BYTES: &[u8] = b"INSTALL_STAGE_TOP_SECRET_ONBOARDING_SENTINEL_42";
const SENTINEL_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::IdentitySigningKey {
    declared_byte_length: SENTINEL_SECRET_BYTES.len(),
};
const SENTINEL_SINGLE_USE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: SENTINEL_SECRET_FORM,
};
const FIRST_SECRET_BYTES: &[u8] = b"FIRST_SECRET_MATERIAL_0000000001";
const SECOND_SECRET_BYTES: &[u8] = b"SECOND_SECRET_MATERIAL_000000002";
const ALPHA_SECRET_BYTES: &[u8] = b"SECRET_BYTES_ALPHA_0000000000001";
const BRAVO_SECRET_BYTES: &[u8] = b"SECRET_BYTES_BRAVO_0000000000002";
const SECRET_32_FORM: SecretFormDescriptor = SecretFormDescriptor::IdentitySigningKey {
    declared_byte_length: 32,
};
const SINGLE_USE_32_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: SECRET_32_FORM,
};
const DEFAULT_PUBLIC_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };

/// Covers: SI-11, IC-04, XA-04, BRANCH-UNCONSUMED-INPUTS-EMPTY
/// Contract: `UnconsumedInstallStageInputs::empty()` creates an empty container with `is_empty() == true`, `len() == 0`, and empty `form_descriptors()`.
/// Arrange: no inputs.
/// Act: construct `UnconsumedInstallStageInputs::empty()` and inspect its metadata and extracted entries.
/// Assert: `is_empty()` is `true`, `len()` is `0`, `contains_slot(OnboardingSecret)` is `false`, `form_descriptors()` is empty, and `into_entries()` is empty.
#[test]
fn unconsumed_inputs_empty_has_zero_len_and_empty_form_descriptors() {
    // Arrange
    let queried_slot = InstallStageInputSlot::OnboardingSecret;

    // Act
    let inputs = UnconsumedInstallStageInputs::empty();
    let is_empty = inputs.is_empty();
    let len = inputs.len();
    let has_secret_slot = inputs.contains_slot(queried_slot);
    let forms = inputs.form_descriptors();
    let entries = inputs.into_entries();

    // Assert
    assert!(is_empty);
    assert_eq!(len, 0);
    assert!(!has_secret_slot);
    assert!(forms.is_empty());
    assert!(entries.is_empty());
} // unconsumed_inputs_empty_has_zero_len_and_empty_form_descriptors

/// Covers: SI-11, IC-04, XA-04, BRANCH-UNCONSUMED-INPUTS-SINGLE
/// Contract: `UnconsumedInstallStageInputs::single(entry)` holds that sole move-only `SingleUseWrapper` under `entry.slot`.
/// Arrange: one `UnconsumedInstallStageInputEntry` carrying `OnboardingSecret` with distinctive secret bytes and an independently built matching wrapper for comparison.
/// Act: call `UnconsumedInstallStageInputs::single(entry)` and extract entries by move.
/// Assert: `is_empty()` is `false`, `len() == 1`, `contains_slot(OnboardingSecret)` is `true`, and the extracted map holds solely the wrapper equal to the independently constructed expected wrapper in constant time.
#[test]
fn unconsumed_inputs_single_retains_sole_wrapper_by_move() {
    // Arrange
    let entry =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SECRET_FORM),
                            secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SENTINEL_SECRET_FORM),
                secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
            },
        ))),
    });

    // Act
    let inputs = UnconsumedInstallStageInputs::single(entry);
    let is_empty = inputs.is_empty();
    let len = inputs.len();
    let contains_secret = inputs.contains_slot(InstallStageInputSlot::OnboardingSecret);
    let mut extracted = inputs.into_entries();

    // Assert
    assert!(!is_empty);
    assert_eq!(len, 1);
    assert!(contains_secret);
    assert_eq!(
        extracted.remove(&InstallStageInputSlot::OnboardingSecret),
        Some(expected_wrapper)
    );
    assert!(extracted.is_empty());
} // unconsumed_inputs_single_retains_sole_wrapper_by_move

/// Covers: SI-11, IC-04, XA-04, BRANCH-UNCONSUMED-INPUTS-FROM-ENTRIES
/// Contract: `UnconsumedInstallStageInputs::from_entries(params)` moves `params.entries` into private custody preserving every slot and wrapper.
/// Arrange: `UnconsumedInstallStageInputsParams` holding two slots (`ArtifactBundle` and `OnboardingSecret`).
/// Act: construct `UnconsumedInstallStageInputs::from_entries(params)` and inspect slots and extracted wrappers.
/// Assert: `len() == 2`, both slots are present in canonical ascending order, and extracted wrappers equal the expected wrappers.
#[test]
fn unconsumed_inputs_from_entries_moves_map_into_private_custody() {
    // Arrange
    let mut raw_entries = BTreeMap::new();
    raw_entries.insert(
        InstallStageInputSlot::OnboardingSecret,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SENTINEL_SECRET_FORM),
                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                },
            ))),
        }),
    );
    raw_entries.insert(
        InstallStageInputSlot::ArtifactBundle,
        build_public_single_use_wrapper(Default::default()),
    );
    let params: UnconsumedInstallStageInputsParams =
        build_unconsumed_install_stage_inputs_params(UnconsumedInstallStageInputsParamsOverrides {
            entries: Some(raw_entries),
        });
    let expected_secret = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SENTINEL_SECRET_FORM),
                secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
            },
        ))),
    });
    let expected_public = build_public_single_use_wrapper(Default::default());

    // Act
    let inputs = UnconsumedInstallStageInputs::from_entries(params);
    let len = inputs.len();
    let mut extracted = inputs.into_entries();
    let extracted_slots: Vec<InstallStageInputSlot> = extracted.keys().copied().collect();

    // Assert
    assert_eq!(len, 2);
    assert_eq!(
        extracted_slots,
        vec![
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlot::OnboardingSecret,
        ]
    );
    assert_eq!(
        extracted.remove(&InstallStageInputSlot::ArtifactBundle),
        Some(expected_public)
    );
    assert_eq!(
        extracted.remove(&InstallStageInputSlot::OnboardingSecret),
        Some(expected_secret)
    );
    assert!(extracted.is_empty());
} // unconsumed_inputs_from_entries_moves_map_into_private_custody

/// Covers: SI-11, IC-04, XA-04, BRANCH-UNCONSUMED-INPUTS-INSERT-AND-REMOVE
/// Contract: `insert(entry)` returns any displaced wrapper at `entry.slot` intact by move, and `remove(slot)` removes and returns the wrapper or `None` when absent.
/// Arrange: an empty `UnconsumedInstallStageInputs`, an initial secret wrapper at `OnboardingSecret`, and a replacement secret wrapper at the same slot.
/// Act: insert the first entry, replace it with the second entry, remove `OnboardingSecret`, and remove an absent slot `RepairRequest`.
/// Assert: initial insert returns `None`, replacement insert returns the first wrapper intact, removal returns the second wrapper intact, absent removal returns `None`, and the container ends empty.
#[test]
fn unconsumed_inputs_insert_and_remove_return_displaced_or_removed_wrappers() {
    // Arrange
    let mut inputs = UnconsumedInstallStageInputs::empty();
    let first_entry =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(FIRST_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let second_entry =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(SECOND_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let expected_first = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SINGLE_USE_32_FORM),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SECRET_32_FORM),
                secret_bytes: Some(FIRST_SECRET_BYTES.to_vec()),
            },
        ))),
    });
    let expected_second = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SINGLE_USE_32_FORM),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SECRET_32_FORM),
                secret_bytes: Some(SECOND_SECRET_BYTES.to_vec()),
            },
        ))),
    });

    // Act
    let displaced_first = inputs.insert(first_entry);
    let displaced_second = inputs.insert(second_entry);
    let removed_existing = inputs.remove(InstallStageInputSlot::OnboardingSecret);
    let removed_missing = inputs.remove(InstallStageInputSlot::RepairRequest);

    // Assert
    assert_eq!(displaced_first, None);
    assert_eq!(displaced_second, Some(expected_first));
    assert_eq!(removed_existing, Some(expected_second));
    assert_eq!(removed_missing, None);
    assert!(inputs.is_empty());
} // unconsumed_inputs_insert_and_remove_return_displaced_or_removed_wrappers

/// Covers: SI-11, IC-04, XA-04, BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-EXTRACT
/// Contract: `is_empty`, `len`, `contains_slot`, `form_descriptors`, and `into_entries` report cardinality, slot presence, canonical `(InstallStageInputSlot, SingleUseFormDescriptor)` projections, and moved entries.
/// Arrange: `UnconsumedInstallStageInputs` populated with `ConsentRecord` (public) and `OnboardingSecret` (secret).
/// Act: query `is_empty`, `len`, `contains_slot`, `form_descriptors`, and consume with `into_entries`.
/// Assert: all inspection outputs match the two inserted slots and their exact `SingleUseFormDescriptor`s, and `into_entries` yields both slots.
#[test]
fn unconsumed_inputs_inspect_and_extract_expose_forms_and_move_entries() {
    // Arrange
    let mut inputs = UnconsumedInstallStageInputs::empty();
    let _ = inputs.insert(build_unconsumed_install_stage_input_entry(
        UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SECRET_FORM),
                            secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        },
    ));
    let _ = inputs.insert(build_unconsumed_install_stage_input_entry(
        UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::ConsentRecord),
            input: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(DEFAULT_PUBLIC_SINGLE_USE_FORM),
                    material: None,
                },
            )),
        },
    ));

    // Act
    let is_empty = inputs.is_empty();
    let len = inputs.len();
    let has_consent = inputs.contains_slot(InstallStageInputSlot::ConsentRecord);
    let has_secret = inputs.contains_slot(InstallStageInputSlot::OnboardingSecret);
    let has_update = inputs.contains_slot(InstallStageInputSlot::UpdateManifest);
    let forms = inputs.form_descriptors();
    let entries = inputs.into_entries();

    // Assert
    assert!(!is_empty);
    assert_eq!(len, 2);
    assert!(has_consent);
    assert!(has_secret);
    assert!(!has_update);
    let expected_forms: BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor> = [
        (
            InstallStageInputSlot::ConsentRecord,
            DEFAULT_PUBLIC_SINGLE_USE_FORM,
        ),
        (
            InstallStageInputSlot::OnboardingSecret,
            SENTINEL_SINGLE_USE_FORM,
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(forms, expected_forms);
    assert_eq!(entries.len(), 2);
    assert!(entries.contains_key(&InstallStageInputSlot::ConsentRecord));
    assert!(entries.contains_key(&InstallStageInputSlot::OnboardingSecret));
} // unconsumed_inputs_inspect_and_extract_expose_forms_and_move_entries

/// Covers: SI-11, IC-04, XA-04, BRANCH-UNCONSUMED-INPUTS-DIAGNOSTICS
/// Contract: `Debug` and `Display` for `UnconsumedInstallStageInputEntry` and `UnconsumedInstallStageInputs` render only `InstallStageInputSlot::name` and `SingleUseFormDescriptor` in canonical ascending order without reading or formatting raw secret bytes.
/// Arrange: an `UnconsumedInstallStageInputEntry` and a two-slot `UnconsumedInstallStageInputs` holding `SENTINEL_SECRET_BYTES` at `OnboardingSecret` plus a public wrapper at `ArtifactBundle`.
/// Act: format both values through `Debug` and `Display`.
/// Assert: outputs include canonical slot names in ascending order and `IdentitySigningKey` form descriptors, while completely omitting the sentinel secret text and its hex encoding.
#[test]
fn unconsumed_inputs_and_entry_diagnostics_are_secret_free_and_ordered() {
    // Arrange
    let entry =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SECRET_FORM),
                            secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let mut map = BTreeMap::new();
    map.insert(
        InstallStageInputSlot::OnboardingSecret,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SENTINEL_SECRET_FORM),
                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                },
            ))),
        }),
    );
    map.insert(
        InstallStageInputSlot::ArtifactBundle,
        build_public_single_use_wrapper(Default::default()),
    );
    let inputs =
        UnconsumedInstallStageInputs::from_entries(build_unconsumed_install_stage_inputs_params(
            UnconsumedInstallStageInputsParamsOverrides { entries: Some(map) },
        ));

    // Act
    let entry_debug = format!("{entry:?}");
    let entry_display = format!("{entry}");
    let inputs_debug = format!("{inputs:?}");
    let inputs_display = format!("{inputs}");

    // Assert
    for rendered in [&entry_debug, &entry_display, &inputs_debug, &inputs_display] {
        assert!(rendered.contains("onboarding_secret"));
        assert!(rendered.contains("IdentitySigningKey"));
        assert!(!rendered.contains("INSTALL_STAGE_TOP_SECRET_ONBOARDING_SENTINEL_42"));
        assert!(!rendered.contains("494e5354414c4c"));
    }
    for rendered in [&inputs_debug, &inputs_display] {
        let artifact_pos = rendered.find("artifact_bundle");
        let secret_pos = rendered.find("onboarding_secret");
        assert!(artifact_pos.is_some());
        assert!(secret_pos.is_some());
        assert!(artifact_pos < secret_pos);
    }
} // unconsumed_inputs_and_entry_diagnostics_are_secret_free_and_ordered

/// Covers: SI-11, IC-04, XA-04, BRANCH-UNCONSUMED-INPUTS-TEST-EQUALITY
/// Contract: under test configuration, `PartialEq` on `UnconsumedInstallStageInputEntry` and `UnconsumedInstallStageInputs` compares slots in canonical order and delegates wrapper equality to `SingleUseWrapper`'s constant-time `PartialEq`.
/// Arrange: equal entries, entries differing only in secret bytes, entries differing in slot, and equal vs non-equal `UnconsumedInstallStageInputs` containers.
/// Act: evaluate `==` and `!=` across equal and mismatched pairs.
/// Assert: identical slots and bytes compare equal while differing secret bytes, differing slots, or differing counts compare unequal.
#[test]
fn unconsumed_inputs_and_entry_test_equality_checks_slots_and_constant_time_bytes() {
    // Arrange
    let entry_a1 =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(ALPHA_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let entry_a2 =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(ALPHA_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let entry_diff_bytes =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(BRAVO_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let entry_diff_slot =
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::ConsentRecord),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(ALPHA_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        });
    let inputs_a1 = UnconsumedInstallStageInputs::single(
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(ALPHA_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        }),
    );
    let inputs_a2 = UnconsumedInstallStageInputs::single(
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(ALPHA_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        }),
    );
    let inputs_diff_bytes = UnconsumedInstallStageInputs::single(
        build_unconsumed_install_stage_input_entry(UnconsumedInstallStageInputEntryOverrides {
            slot: Some(InstallStageInputSlot::OnboardingSecret),
            input: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SINGLE_USE_32_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SECRET_32_FORM),
                            secret_bytes: Some(BRAVO_SECRET_BYTES.to_vec()),
                        },
                    ))),
                },
            )),
        }),
    );
    let inputs_empty = UnconsumedInstallStageInputs::empty();

    // Act
    let entries_match = entry_a1 == entry_a2;
    let entries_diff_bytes = entry_a1 == entry_diff_bytes;
    let entries_diff_slot = entry_a1 == entry_diff_slot;
    let containers_match = inputs_a1 == inputs_a2;
    let containers_diff_bytes = inputs_a1 == inputs_diff_bytes;
    let containers_diff_len = inputs_a1 == inputs_empty;

    // Assert
    assert!(entries_match);
    assert!(!entries_diff_bytes);
    assert!(!entries_diff_slot);
    assert!(containers_match);
    assert!(!containers_diff_bytes);
    assert!(!containers_diff_len);
} // unconsumed_inputs_and_entry_test_equality_checks_slots_and_constant_time_bytes
