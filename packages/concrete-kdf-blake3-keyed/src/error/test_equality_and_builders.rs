//! Unit tests for unconditional outer equality (`PartialEq`/`Eq`) across `Blake3KeyedKdfError`,
//! `Blake3KeyedKdfErrorParts`, and `Blake3KeyedKdfErrorSplit`, and for all `test-support`
//! builders in `mock.rs`.

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::{
    KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, build_kdf_unconsumed_inputs,
};

use super::{
    Blake3KeyedKdfErrorParamsOverrides, Blake3KeyedKdfErrorParts,
    Blake3KeyedKdfErrorPartsOverrides, Blake3KeyedKdfErrorSplitOverrides,
    Blake3KeyedKdfFailureDetail, IntoKdfErrorParams, IntoKdfErrorParamsOverrides,
    build_blake3_keyed_kdf_error, build_blake3_keyed_kdf_error_params,
    build_blake3_keyed_kdf_error_parts, build_blake3_keyed_kdf_error_split,
    build_into_kdf_error_params,
};

/// Covers: CR-05@v2, BRANCH-MEMBER-ERROR-OUTER-EQUALITY
/// Contract: PartialEq/Eq on Blake3KeyedKdfError, Blake3KeyedKdfErrorParts, and Blake3KeyedKdfErrorSplit compare member, domain_profile, detail, and unconsumed_inputs (including secret-content equality under test cfg), returning true iff all match.
/// Arrange: pairs of identical errors/parts/splits and variants differing only in domain_profile, detail, member (on Parts), unconsumed-input occupancy, or secret bytes.
/// Act: compare each pair via == and !=.
/// Assert: identical pairs compare equal and every single-field difference compares unequal across Error, Parts, and Split.
#[test]
fn member_error_parts_and_split_outer_equality_detects_every_field_and_secret_difference() {
    // Arrange
    let key_b = b"EQUALITY_TEST_KEY_MATERIAL_BBB!!";
    let alt_detail = Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden;

    let err_a1 = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides::default());
    let err_a2 = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides::default());
    let err_diff_profile = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(None),
        ..Default::default()
    });
    let err_diff_detail = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        detail: Some(alt_detail),
        ..Default::default()
    });
    let err_diff_occupancy = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        ..Default::default()
    });
    let err_diff_secret = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(key_b.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });

    let parts_a1 = build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides::default());
    let parts_a2 = build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides::default());
    let parts_diff_member = build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        ..Default::default()
    });
    let parts_diff_profile =
        build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides {
            domain_profile: Some(None),
            ..Default::default()
        });
    let parts_diff_detail = build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides {
        detail: Some(alt_detail),
        ..Default::default()
    });
    let parts_diff_occupancy =
        build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides {
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..Default::default()
        });
    let parts_diff_secret = build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides {
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(key_b.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });

    let split_a1 = build_blake3_keyed_kdf_error_split(Blake3KeyedKdfErrorSplitOverrides::default());
    let split_a2 = build_blake3_keyed_kdf_error_split(Blake3KeyedKdfErrorSplitOverrides::default());
    let split_diff_member_err =
        build_blake3_keyed_kdf_error_split(Blake3KeyedKdfErrorSplitOverrides {
            member_error: Some(build_blake3_keyed_kdf_error(
                Blake3KeyedKdfErrorParamsOverrides {
                    domain_profile: Some(None),
                    unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let split_diff_occupancy =
        build_blake3_keyed_kdf_error_split(Blake3KeyedKdfErrorSplitOverrides {
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..Default::default()
        });
    let split_diff_secret = build_blake3_keyed_kdf_error_split(Blake3KeyedKdfErrorSplitOverrides {
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(key_b.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let err_same = err_a1 == err_a2;
    let err_diffs = [
        err_a1 != err_diff_profile,
        err_a1 != err_diff_detail,
        err_a1 != err_diff_occupancy,
        err_a1 != err_diff_secret,
    ];
    let parts_same = parts_a1 == parts_a2;
    let parts_diffs = [
        parts_a1 != parts_diff_member,
        parts_a1 != parts_diff_profile,
        parts_a1 != parts_diff_detail,
        parts_a1 != parts_diff_occupancy,
        parts_a1 != parts_diff_secret,
    ];
    let split_same = split_a1 == split_a2;
    let split_diffs = [
        split_a1 != split_diff_member_err,
        split_a1 != split_diff_occupancy,
        split_a1 != split_diff_secret,
    ];

    // Assert
    assert!(err_same);
    assert_eq!(err_diffs, [true; 4]);
    assert!(parts_same);
    assert_eq!(parts_diffs, [true; 5]);
    assert!(split_same);
    assert_eq!(split_diffs, [true; 3]);
} // member_error_parts_and_split_outer_equality_detects_every_field_and_secret_difference

/// Covers: CR-05@v2, BRANCH-MEMBER-ERROR-CONSTRUCT-AND-ACCESSORS, BRANCH-SPLIT-FOR-OPAQUE-MEMBER-SOURCE, BRANCH-LIFT-INTO-KDF-ERROR-WITH-DOWNCAST-AND-RECOVERY
/// Contract: all test-support builders in mock.rs construct valid defaults and honor explicit field overrides consistently across Params, Error, Parts, Split, and IntoKdfErrorParams.
/// Arrange: default and explicitly overridden override structs for every mock.rs builder.
/// Act: build Params, Error, Parts, Split, and IntoKdfErrorParams with defaults and explicit overrides.
/// Assert: default builders produce Blake3Keyed classical refusal fixtures with populated primary unconsumed input, and explicit overrides replace every targeted field across all five builders.
#[test]
fn test_support_builders_produce_valid_defaults_and_honor_overrides() {
    // Arrange
    let custom_key = b"CUSTOM_BUILDER_OVERRIDE_KEY_32B!";
    let custom_detail = Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden;
    let custom_params_overrides = Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(None),
        detail: Some(custom_detail),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(custom_key.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })),
    };
    let custom_error_overrides = Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::AssetSeed)),
        detail: Some(custom_detail),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    };
    let custom_parts_overrides = Blake3KeyedKdfErrorPartsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        domain_profile: Some(None),
        detail: Some(custom_detail),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    };
    let custom_split_member = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(None),
        detail: Some(custom_detail),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });
    let custom_split_overrides = Blake3KeyedKdfErrorSplitOverrides {
        member_error: Some(custom_split_member),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(custom_key.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })),
    };
    let custom_into_overrides = IntoKdfErrorParamsOverrides {
        disposition: Some(KdfPreEffectDisposition::PreEffectFailure),
    };

    // Act
    let default_params =
        build_blake3_keyed_kdf_error_params(Blake3KeyedKdfErrorParamsOverrides::default());
    let overridden_params = build_blake3_keyed_kdf_error_params(custom_params_overrides);
    let default_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides::default());
    let overridden_error = build_blake3_keyed_kdf_error(custom_error_overrides);
    let default_parts =
        build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides::default());
    let overridden_parts = build_blake3_keyed_kdf_error_parts(custom_parts_overrides);
    let default_split =
        build_blake3_keyed_kdf_error_split(Blake3KeyedKdfErrorSplitOverrides::default());
    let overridden_split = build_blake3_keyed_kdf_error_split(custom_split_overrides);
    let default_into = build_into_kdf_error_params(IntoKdfErrorParamsOverrides::default());
    let overridden_into = build_into_kdf_error_params(custom_into_overrides);

    // Assert
    assert_eq!(
        default_params.domain_profile,
        Some(KdfDomainProfile::PublisherPieceGroupKey)
    );
    assert_eq!(
        default_params.detail,
        Blake3KeyedKdfFailureDetail::OperationModeRefused {
            operation_mode: KdfOperationMode::DualPrfCombine,
        }
    );
    assert_eq!(default_params.unconsumed_inputs.count(), 1_usize);
    assert_eq!(overridden_params.domain_profile, None);
    assert_eq!(overridden_params.detail, custom_detail);
    assert_eq!(
        overridden_params.unconsumed_inputs,
        build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(custom_key.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })
    );
    assert_eq!(default_error.member(), KdfIdentifier::Blake3Keyed);
    assert_eq!(default_error.into_parts(), default_parts);
    assert_eq!(
        overridden_error.domain_profile(),
        Some(KdfDomainProfile::AssetSeed)
    );
    assert_eq!(overridden_error.detail(), custom_detail);
    assert!(overridden_error.unconsumed_inputs().is_empty());
    assert_eq!(
        overridden_parts,
        Blake3KeyedKdfErrorParts {
            member: KdfIdentifier::Kmac256,
            domain_profile: None,
            detail: custom_detail,
            unconsumed_inputs: KdfUnconsumedInputs::empty(),
        }
    );
    assert!(default_split.member_error.unconsumed_inputs().is_empty());
    assert_eq!(default_split.unconsumed_inputs.count(), 1_usize);
    assert_eq!(overridden_split.member_error.domain_profile(), None);
    assert_eq!(overridden_split.member_error.detail(), custom_detail);
    assert_eq!(
        overridden_split.unconsumed_inputs,
        build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(custom_key.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })
    );
    assert_eq!(
        default_into,
        IntoKdfErrorParams {
            disposition: KdfPreEffectDisposition::ValueRefusal,
        }
    );
    assert_eq!(
        overridden_into,
        IntoKdfErrorParams {
            disposition: KdfPreEffectDisposition::PreEffectFailure,
        }
    );
} // test_support_builders_produce_valid_defaults_and_honor_overrides
