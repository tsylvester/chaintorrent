//! Unit tests proving secret-free `Debug`/`Display` diagnostics and whole-value `PartialEq`/`Eq`
//! semantics across `Blake3BaoErrorKind`, `Blake3BaoError`, `Blake3BaoErrorParts`, and parameter
//! structs for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitErrorOverrides, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_commit_error, build_single_use_wrapper,
};
use hashing_port::declaration::{
    HashingOperationKind, HashingSingleUseEncodeErrorOverrides,
    build_hashing_single_use_encode_error,
};
use hashing_port::error::HashingRecoverableDisposition;

use super::test::all_error_kind_samples;
use super::{
    Blake3BaoErrorConstructorParamsOverrides, Blake3BaoErrorKind, Blake3BaoErrorPartsOverrides,
    Blake3BaoSingleUseCommitErrorParamsOverrides, Blake3BaoSingleUseEncodeErrorParamsOverrides,
    build_blake3_bao_error, build_blake3_bao_error_constructor_params,
    build_blake3_bao_error_parts, build_blake3_bao_single_use_commit_error_params,
    build_blake3_bao_single_use_encode_error_params,
};

const SECRET_SENTINEL: &str = "SECRET_BAO_SENTINEL_DO_NOT_LEAK_9876543210";
const PUBLIC_SENTINEL: &str = "PUBLIC_SINGLE_USE_SENTINEL_DO_NOT_LEAK_1234";

fn assert_no_sentinel_leak(rendered: &str, label: &str) {
    assert!(
        !rendered.contains(SECRET_SENTINEL),
        "{label} leaked secret sentinel bytes: {rendered}"
    );
    assert!(
        !rendered.contains(PUBLIC_SENTINEL),
        "{label} leaked public single-use sentinel bytes: {rendered}"
    );
    assert!(
        !rendered.contains("9876543210"),
        "{label} leaked partial secret sentinel: {rendered}"
    );
    assert!(
        !rendered.contains("1234"),
        "{label} leaked partial public sentinel: {rendered}"
    );
}

/// Covers: CR-02@v2, BRANCH-DIAGNOSTICS-DEBUG-AND-DISPLAY-SECRET-FREE@v2
/// Contract: Debug and Display across all 17 Blake3BaoErrorKind variants, Blake3BaoError, Blake3BaoErrorParts, and all three constructor parameter structs emit canonical identifiers, numeric bounds, and form-descriptor summaries while never emitting secret or single-use payload bytes.
/// Arrange: all 17 Blake3BaoErrorKind variants, plus Blake3BaoError, Blake3BaoErrorParts, Blake3BaoErrorConstructorParams, Blake3BaoSingleUseCommitErrorParams, and Blake3BaoSingleUseEncodeErrorParams loaded with ASCII sentinel SingleUseWrapper payloads via direct builders.
/// Act: format every item via Display (where implemented) and Debug.
/// Assert: Display outputs contain their canonical kind_name, member/operation/disposition names, numeric bounds, and form-descriptor byte lengths; Debug outputs contain expected type/length metadata; and zero outputs contain sentinel payload substrings.
#[test]
fn diagnostics_debug_and_display_emit_canonical_metadata_and_never_leak_payload_bytes() {
    // Arrange
    let kind_samples = all_error_kind_samples();
    let secret_sentinel_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: SECRET_SENTINEL.len(),
    };
    let err_with_sentinels = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        kind: Some(Blake3BaoErrorKind::SliceRangeOutOfBounds {
            object_byte_length: 8_192,
            slice_start: 4_096,
            slice_byte_length: 8_192,
        }),
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_sentinel_form),
                        secret_bytes: Some(SECRET_SENTINEL.as_bytes().to_vec()),
                    },
                ))),
                ..Default::default()
            }),
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(
                    PUBLIC_SENTINEL.as_bytes().to_vec(),
                )),
                ..Default::default()
            }),
        ]),
        ..Default::default()
    });
    let parts_with_sentinels = build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
        operation: Some(HashingOperationKind::CommitMerkle),
        kind: Some(Blake3BaoErrorKind::OutboardLengthMismatch {
            object_byte_length: 2_048,
            expected_outboard_bytes: 64,
            actual_outboard_bytes: 32,
        }),
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_sentinel_form),
                        secret_bytes: Some(SECRET_SENTINEL.as_bytes().to_vec()),
                    },
                ))),
                ..Default::default()
            }),
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(
                    PUBLIC_SENTINEL.as_bytes().to_vec(),
                )),
                ..Default::default()
            }),
        ]),
        ..Default::default()
    });
    let ctor_params =
        build_blake3_bao_error_constructor_params(Blake3BaoErrorConstructorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_sentinel_form),
                            secret_bytes: Some(SECRET_SENTINEL.as_bytes().to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });
    let commit_params = build_blake3_bao_single_use_commit_error_params(
        Blake3BaoSingleUseCommitErrorParamsOverrides {
            commit_error: Some(build_single_use_commit_error(
                SingleUseCommitErrorOverrides {
                    unconsumed: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_sentinel_form),
                                    secret_bytes: Some(SECRET_SENTINEL.as_bytes().to_vec()),
                                },
                            ))),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let encode_params = build_blake3_bao_single_use_encode_error_params(
        Blake3BaoSingleUseEncodeErrorParamsOverrides {
            encode_error: Some(build_hashing_single_use_encode_error(
                HashingSingleUseEncodeErrorOverrides {
                    unconsumed_input: Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Public(
                                PUBLIC_SENTINEL.as_bytes().to_vec(),
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let kind_displays: Vec<(String, &'static str)> = kind_samples
        .iter()
        .map(|(kind, expected_name)| (format!("{kind}"), *expected_name))
        .collect();
    let kind_debugs: Vec<String> = kind_samples
        .iter()
        .map(|(kind, _)| format!("{kind:?}"))
        .collect();
    let err_display = format!("{err_with_sentinels}");
    let err_debug = format!("{err_with_sentinels:?}");
    let parts_display = format!("{parts_with_sentinels}");
    let parts_debug = format!("{parts_with_sentinels:?}");
    let ctor_debug = format!("{ctor_params:?}");
    let commit_debug = format!("{commit_params:?}");
    let encode_debug = format!("{encode_params:?}");

    // Assert
    for (rendered, expected_name) in &kind_displays {
        assert!(
            rendered.contains(expected_name),
            "kind Display `{rendered}` must contain `{expected_name}`"
        );
        assert_no_sentinel_leak(rendered, "Blake3BaoErrorKind::Display");
    }
    for rendered in &kind_debugs {
        assert!(!rendered.is_empty());
        assert_no_sentinel_leak(rendered, "Blake3BaoErrorKind::Debug");
    }

    assert!(err_display.contains("blake3_bao"));
    assert!(err_display.contains("verify_slice_proof"));
    assert!(err_display.contains("pre_effect_failure"));
    assert!(err_display.contains("slice_range_out_of_bounds"));
    assert!(err_display.contains("8192"));
    assert!(err_display.contains("4096"));
    assert!(err_display.contains("42B"));
    assert!(err_display.contains("43B"));
    assert_no_sentinel_leak(&err_display, "Blake3BaoError::Display");
    assert!(err_debug.contains("Blake3BaoError"));
    assert!(err_debug.contains("declared_byte_length: 42"));
    assert!(err_debug.contains("declared_byte_length: 43"));
    assert_no_sentinel_leak(&err_debug, "Blake3BaoError::Debug");

    assert!(parts_display.contains("blake3_bao"));
    assert!(parts_display.contains("commit_merkle"));
    assert!(parts_display.contains("value_refusal"));
    assert!(parts_display.contains("outboard_length_mismatch"));
    assert!(parts_display.contains("2048"));
    assert!(parts_display.contains("42B"));
    assert!(parts_display.contains("43B"));
    assert_no_sentinel_leak(&parts_display, "Blake3BaoErrorParts::Display");
    assert!(parts_debug.contains("Blake3BaoErrorParts"));
    assert!(parts_debug.contains("declared_byte_length: 42"));
    assert!(parts_debug.contains("declared_byte_length: 43"));
    assert_no_sentinel_leak(&parts_debug, "Blake3BaoErrorParts::Debug");

    assert!(ctor_debug.contains("Blake3BaoErrorConstructorParams"));
    assert!(ctor_debug.contains("declared_byte_length: 42"));
    assert_no_sentinel_leak(&ctor_debug, "Blake3BaoErrorConstructorParams::Debug");
    assert!(commit_debug.contains("Blake3BaoSingleUseCommitErrorParams"));
    assert!(commit_debug.contains("declared_byte_length: 42"));
    assert_no_sentinel_leak(&commit_debug, "Blake3BaoSingleUseCommitErrorParams::Debug");
    assert!(encode_debug.contains("Blake3BaoSingleUseEncodeErrorParams"));
    assert!(encode_debug.contains("declared_byte_length: 43"));
    assert_no_sentinel_leak(&encode_debug, "Blake3BaoSingleUseEncodeErrorParams::Debug");
} // diagnostics_debug_and_display_emit_canonical_metadata_and_never_leak_payload_bytes

/// Covers: CR-02@v2, BRANCH-EQ-MATCH
/// Contract: PartialEq and Eq on Blake3BaoError and Blake3BaoErrorParts return true when operation, disposition, kind, and unconsumed_single_use_inputs all match.
/// Arrange: identical pairs of Blake3BaoError and Blake3BaoErrorParts carrying matching metadata, kind, and identical SingleUseWrapper payloads built directly via builders.
/// Act: compare each pair in both directions for equality.
/// Assert: both pairs evaluate equal symmetrically for both Blake3BaoError and Blake3BaoErrorParts.
#[test]
fn equality_matches_identical_member_errors_and_parts() {
    // Arrange
    let bytes = vec![0x31; 32];
    let left_err = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::AuditCustodyResponse),
        kind: Some(Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
            expected_bytes: 1_024,
            actual_bytes: 512,
        }),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(bytes.clone()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let right_err = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::AuditCustodyResponse),
        kind: Some(Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
            expected_bytes: 1_024,
            actual_bytes: 512,
        }),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(bytes.clone()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let left_parts = build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
        operation: Some(HashingOperationKind::AuditCustodyResponse),
        kind: Some(Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
            expected_bytes: 1_024,
            actual_bytes: 512,
        }),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(bytes.clone()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let right_parts = build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
        operation: Some(HashingOperationKind::AuditCustodyResponse),
        kind: Some(Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
            expected_bytes: 1_024,
            actual_bytes: 512,
        }),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(bytes),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });

    // Act
    let err_eq_forward = left_err == right_err;
    let err_eq_reverse = right_err == left_err;
    let parts_eq_forward = left_parts == right_parts;
    let parts_eq_reverse = right_parts == left_parts;

    // Assert
    assert!(err_eq_forward);
    assert!(err_eq_reverse);
    assert!(parts_eq_forward);
    assert!(parts_eq_reverse);
} // equality_matches_identical_member_errors_and_parts

/// Covers: CR-02@v2, BRANCH-EQ-FIELD-OR-SINGLE-USE-MISMATCH
/// Contract: PartialEq on Blake3BaoError and Blake3BaoErrorParts returns false whenever operation, disposition, kind, or unconsumed_single_use_inputs (length, form descriptor, or secret bytes under test/test-support) differs.
/// Arrange: baseline Blake3BaoError and Blake3BaoErrorParts values paired with six single-axis variants each differing only in operation, disposition, kind, single-use vector length, single-use form descriptor, or single-use secret bytes with identical form descriptor.
/// Act: compare each baseline against every one of its six single-axis mismatch variants.
/// Assert: all six Blake3BaoError comparisons and all six Blake3BaoErrorParts comparisons evaluate to false.
#[test]
fn equality_detects_every_field_and_single_use_mismatch_on_errors_and_parts() {
    // Arrange
    let alt_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 32,
    };
    let diff_bytes = vec![0x5B; 32];

    let base_err = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        ..Default::default()
    });
    let error_mismatch_cases = [
        (
            "operation",
            build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
                operation: Some(HashingOperationKind::CommitMerkle),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ),
        (
            "disposition",
            build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
                disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ),
        (
            "kind",
            build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
                kind: Some(Blake3BaoErrorKind::ConfidentialSourcePublicOutput),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ),
        ("single_use_len", build_blake3_bao_error(Default::default())),
        (
            "single_use_form",
            build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(alt_form),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
        (
            "single_use_bytes",
            build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(diff_bytes.clone()),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
    ];

    let base_parts = build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        ..Default::default()
    });
    let parts_mismatch_cases = [
        (
            "operation",
            build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
                operation: Some(HashingOperationKind::CommitMerkle),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ),
        (
            "disposition",
            build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
                disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ),
        (
            "kind",
            build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
                kind: Some(Blake3BaoErrorKind::ConfidentialSourcePublicOutput),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ),
        (
            "single_use_len",
            build_blake3_bao_error_parts(Default::default()),
        ),
        (
            "single_use_form",
            build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(alt_form),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
        (
            "single_use_bytes",
            build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(diff_bytes),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
        ),
    ];

    // Act
    let error_results: Vec<(&'static str, bool)> = error_mismatch_cases
        .iter()
        .map(|(axis, candidate)| (*axis, base_err == *candidate))
        .collect();
    let parts_results: Vec<(&'static str, bool)> = parts_mismatch_cases
        .iter()
        .map(|(axis, candidate)| (*axis, base_parts == *candidate))
        .collect();

    // Assert
    for (axis, is_eq) in error_results {
        assert!(!is_eq, "Blake3BaoError::eq must detect {axis} mismatch");
    }
    for (axis, is_eq) in parts_results {
        assert!(
            !is_eq,
            "Blake3BaoErrorParts::eq must detect {axis} mismatch"
        );
    }
} // equality_detects_every_field_and_single_use_mismatch_on_errors_and_parts
