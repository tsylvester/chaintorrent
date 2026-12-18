//! Unit tests proving namespace syntax bounds, lease/retention timing bounds and checked deadlines, and input-fingerprint slot and record constructors in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, MIN_ISSUED_AT_UNIX_MILLIS,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH,
    SecretFormDescriptor, build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};

use super::interface::{
    IdempotencyNamespace, IdempotencyStoreDeclarationError, InputFingerprintRecord,
    InputFingerprintSlot, InputFingerprintSlotForm, LeaseDurationBounds,
    MAX_INPUT_FINGERPRINT_SLOTS, MAX_LEASE_DURATION_MILLIS, MAX_NAMESPACE_BYTE_LENGTH,
    MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS, MIN_NAMESPACE_BYTE_LENGTH,
    MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicy, RetentionBounds,
};
use super::mock::{
    IdempotencyNamespaceConstructorParamsOverrides,
    InputFingerprintRecordConstructorParamsOverrides,
    InputFingerprintSlotConstructorParamsOverrides, LeaseDurationBoundsConstructorParamsOverrides,
    RetentionAndLeasePolicyConstructorParamsOverrides, RetentionBoundsConstructorParamsOverrides,
    build_idempotency_namespace_constructor_params,
    build_input_fingerprint_record_constructor_params, build_input_fingerprint_slot,
    build_input_fingerprint_slot_constructor_params, build_lease_duration_bounds,
    build_lease_duration_bounds_constructor_params, build_retention_and_lease_policy,
    build_retention_and_lease_policy_constructor_params, build_retention_bounds,
    build_retention_bounds_constructor_params,
};

/// Covers: XA-03@v2, BRANCH-NAMESPACE-LENGTH-OUT-OF-BOUNDS, BRANCH-NAMESPACE-INVALID-SYNTAX, BRANCH-NAMESPACE-VALID
/// Contract: IdempotencyNamespace::try_new enforces 1..=128 byte length, lowercase ASCII [a-z0-9_.-], alphanumeric edges, and zero ".." segments, borrowing verbatim via as_str and Display.
/// Arrange: table of empty, 129-byte, uppercase, leading/trailing punctuation, and ".." invalid namespaces alongside 1-byte, 128-byte, and hierarchical valid namespaces.
/// Act: invoke IdempotencyNamespace::try_new across every case and read as_str() and Display on valid outcomes.
/// Assert: out-of-bounds lengths return NamespaceLengthOutOfBounds, syntax violations return InvalidNamespaceSyntax, and valid strings round-trip verbatim.
#[test]
fn idempotency_namespace_enforces_length_and_canonical_syntax() {
    // Arrange
    let max_valid = "a9".repeat(MAX_NAMESPACE_BYTE_LENGTH / 2);
    let oversized = "a".repeat(MAX_NAMESPACE_BYTE_LENGTH.saturating_add(1));
    let invalid_cases = [
        (
            "BRANCH-NAMESPACE-LENGTH-OUT-OF-BOUNDS: empty string",
            String::new(),
            IdempotencyStoreDeclarationError::NamespaceLengthOutOfBounds {
                min_bytes: MIN_NAMESPACE_BYTE_LENGTH,
                max_bytes: MAX_NAMESPACE_BYTE_LENGTH,
                actual_bytes: 0,
            },
        ),
        (
            "BRANCH-NAMESPACE-LENGTH-OUT-OF-BOUNDS: 129 bytes",
            oversized,
            IdempotencyStoreDeclarationError::NamespaceLengthOutOfBounds {
                min_bytes: MIN_NAMESPACE_BYTE_LENGTH,
                max_bytes: MAX_NAMESPACE_BYTE_LENGTH,
                actual_bytes: 129,
            },
        ),
        (
            "BRANCH-NAMESPACE-INVALID-SYNTAX: uppercase character",
            "Surface.holder".to_owned(),
            IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
        ),
        (
            "BRANCH-NAMESPACE-INVALID-SYNTAX: leading dot",
            ".holder.stage".to_owned(),
            IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
        ),
        (
            "BRANCH-NAMESPACE-INVALID-SYNTAX: trailing hyphen",
            "holder.stage-".to_owned(),
            IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
        ),
        (
            "BRANCH-NAMESPACE-INVALID-SYNTAX: consecutive dots",
            "holder..stage".to_owned(),
            IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
        ),
        (
            "BRANCH-NAMESPACE-INVALID-SYNTAX: slash separator",
            "holder/stage".to_owned(),
            IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
        ),
    ];
    let valid_cases = ["a", max_valid.as_str(), "surface.holder_01.stage-v2"];

    for (case_name, raw, expected_err) in invalid_cases {
        let params = build_idempotency_namespace_constructor_params(
            IdempotencyNamespaceConstructorParamsOverrides {
                namespace: Some(raw),
            },
        );

        // Act
        let outcome = IdempotencyNamespace::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    for valid_text in valid_cases {
        let params = build_idempotency_namespace_constructor_params(
            IdempotencyNamespaceConstructorParamsOverrides {
                namespace: Some(valid_text.to_owned()),
            },
        );

        // Act
        let admitted =
            IdempotencyNamespace::try_new(params).expect("BRANCH-NAMESPACE-VALID admits namespace");

        // Assert
        assert_eq!(admitted.as_str(), valid_text);
        assert_eq!(admitted.to_string(), valid_text);
    }
} // idempotency_namespace_enforces_length_and_canonical_syntax

/// Covers: XA-03@v2, BRANCH-LEASE-BOUNDS-INVALID, BRANCH-LEASE-BOUNDS-VALID, BRANCH-RETENTION-BOUNDS-INVALID, BRANCH-RETENTION-BOUNDS-VALID
/// Contract: LeaseDurationBounds::try_new and RetentionBounds::try_new enforce global ceilings and min <= max ordering, and admits checks inclusive membership.
/// Arrange: below-floor, above-ceiling, and inverted (min, max) pairs alongside valid narrow windows for lease and retention bounds.
/// Act: invoke try_new on every invalid and valid pair and test admits at boundary and exterior points.
/// Assert: invalid windows return LeaseBoundsInvalid or RetentionBoundsInvalid, and valid bounds report min_millis, max_millis, and admits accurately.
#[test]
fn lease_and_retention_bounds_enforce_ceilings_and_admit_inclusive_windows() {
    // Arrange
    let invalid_lease_cases = [
        (
            "BRANCH-LEASE-BOUNDS-INVALID: below floor",
            MIN_LEASE_DURATION_MILLIS.saturating_sub(1),
            1_000_u64,
        ),
        (
            "BRANCH-LEASE-BOUNDS-INVALID: above ceiling",
            1_000_u64,
            MAX_LEASE_DURATION_MILLIS.saturating_add(1),
        ),
        (
            "BRANCH-LEASE-BOUNDS-INVALID: inverted min > max",
            5_000_u64,
            4_999_u64,
        ),
    ];
    let invalid_retention_cases = [
        (
            "BRANCH-RETENTION-BOUNDS-INVALID: below floor",
            MIN_RETENTION_DURATION_MILLIS.saturating_sub(1),
            5_000_u64,
        ),
        (
            "BRANCH-RETENTION-BOUNDS-INVALID: above ceiling",
            5_000_u64,
            MAX_RETENTION_DURATION_MILLIS.saturating_add(1),
        ),
        (
            "BRANCH-RETENTION-BOUNDS-INVALID: inverted min > max",
            10_000_u64,
            9_999_u64,
        ),
    ];

    let lease_bounds = build_lease_duration_bounds(LeaseDurationBoundsConstructorParamsOverrides {
        min_millis: Some(500),
        max_millis: Some(10_000),
    });
    let retention_bounds = build_retention_bounds(RetentionBoundsConstructorParamsOverrides {
        min_millis: Some(2_000),
        max_millis: Some(60_000),
    });

    for (case_name, min_millis, max_millis) in invalid_lease_cases {
        let params = build_lease_duration_bounds_constructor_params(
            LeaseDurationBoundsConstructorParamsOverrides {
                min_millis: Some(min_millis),
                max_millis: Some(max_millis),
            },
        );

        // Act
        let outcome = LeaseDurationBounds::try_new(params);

        // Assert
        assert_eq!(
            outcome,
            Err(IdempotencyStoreDeclarationError::LeaseBoundsInvalid {
                min_millis,
                max_millis,
            }),
            "{case_name}"
        );
    }

    for (case_name, min_millis, max_millis) in invalid_retention_cases {
        let params =
            build_retention_bounds_constructor_params(RetentionBoundsConstructorParamsOverrides {
                min_millis: Some(min_millis),
                max_millis: Some(max_millis),
            });

        // Act
        let outcome = RetentionBounds::try_new(params);

        // Assert
        assert_eq!(
            outcome,
            Err(IdempotencyStoreDeclarationError::RetentionBoundsInvalid {
                min_millis,
                max_millis,
            }),
            "{case_name}"
        );
    }

    // Act
    let lease_admissions = [499_u64, 500, 10_000, 10_001].map(|ms| lease_bounds.admits(ms));
    let retention_admissions =
        [1_999_u64, 2_000, 60_000, 60_001].map(|ms| retention_bounds.admits(ms));

    // Assert
    assert_eq!(lease_bounds.min_millis(), 500);
    assert_eq!(lease_bounds.max_millis(), 10_000);
    assert_eq!(lease_admissions, [false, true, true, false]);
    assert_eq!(retention_bounds.min_millis(), 2_000);
    assert_eq!(retention_bounds.max_millis(), 60_000);
    assert_eq!(retention_admissions, [false, true, true, false]);
} // lease_and_retention_bounds_enforce_ceilings_and_admit_inclusive_windows

/// Covers: XA-03@v2, BRANCH-TIMING-POLICY-LEASE-OUT-OF-BOUNDS, BRANCH-TIMING-POLICY-RETENTION-OUT-OF-BOUNDS, BRANCH-TIMING-POLICY-RETENTION-SHORTER-THAN-LEASE, BRANCH-TIMING-POLICY-VALID, BRANCH-DEADLINE-ZERO-BASE-TIMESTAMP, BRANCH-DEADLINE-OVERFLOW, BRANCH-DEADLINE-CHECKED-ADD-SUCCESS
/// Contract: RetentionAndLeasePolicy enforces global and member timing windows, retention >= lease, nonzero base timestamps, and checked u64 deadline arithmetic.
/// Arrange: out-of-bounds and inverted timing policy candidates, a valid policy, stricter member bounds, and zero/overflow/in-bounds base timestamps.
/// Act: evaluate try_new, validate_against_bounds, lease_expires_at_unix_millis, and retention_expires_at_unix_millis.
/// Assert: every out-of-bounds, shorter-retention, zero-timestamp, and overflowing deadline case returns its exact typed error while valid policies and deadlines succeed.
#[test]
fn retention_and_lease_policy_enforces_bounds_and_checked_deadline_addition() {
    // Arrange
    let global_refusals = [
        (
            "BRANCH-TIMING-POLICY-LEASE-OUT-OF-BOUNDS: below min lease",
            MIN_LEASE_DURATION_MILLIS.saturating_sub(1),
            MIN_RETENTION_DURATION_MILLIS,
            IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                min_millis: MIN_LEASE_DURATION_MILLIS,
                max_millis: MAX_LEASE_DURATION_MILLIS,
                actual_millis: MIN_LEASE_DURATION_MILLIS.saturating_sub(1),
            },
        ),
        (
            "BRANCH-TIMING-POLICY-RETENTION-OUT-OF-BOUNDS: above max retention",
            MIN_LEASE_DURATION_MILLIS,
            MAX_RETENTION_DURATION_MILLIS.saturating_add(1),
            IdempotencyStoreDeclarationError::RetentionDurationOutOfBounds {
                min_millis: MIN_RETENTION_DURATION_MILLIS,
                max_millis: MAX_RETENTION_DURATION_MILLIS,
                actual_millis: MAX_RETENTION_DURATION_MILLIS.saturating_add(1),
            },
        ),
        (
            "BRANCH-TIMING-POLICY-RETENTION-SHORTER-THAN-LEASE: retention < lease",
            10_000_u64,
            5_000_u64,
            IdempotencyStoreDeclarationError::RetentionShorterThanLease {
                lease_duration_millis: 10_000,
                retention_duration_millis: 5_000,
            },
        ),
    ];

    let policy =
        build_retention_and_lease_policy(RetentionAndLeasePolicyConstructorParamsOverrides {
            lease_duration_millis: Some(2_000),
            retention_duration_millis: Some(30_000),
        });
    let tight_lease = build_lease_duration_bounds(LeaseDurationBoundsConstructorParamsOverrides {
        min_millis: Some(3_000),
        max_millis: Some(10_000),
    });
    let wide_lease = build_lease_duration_bounds(LeaseDurationBoundsConstructorParamsOverrides {
        min_millis: Some(1_000),
        max_millis: Some(10_000),
    });
    let tight_retention = build_retention_bounds(RetentionBoundsConstructorParamsOverrides {
        min_millis: Some(1_000),
        max_millis: Some(20_000),
    });
    let wide_retention = build_retention_bounds(RetentionBoundsConstructorParamsOverrides {
        min_millis: Some(1_000),
        max_millis: Some(60_000),
    });

    for (case_name, lease_ms, retention_ms, expected_err) in global_refusals {
        let params = build_retention_and_lease_policy_constructor_params(
            RetentionAndLeasePolicyConstructorParamsOverrides {
                lease_duration_millis: Some(lease_ms),
                retention_duration_millis: Some(retention_ms),
            },
        );

        // Act
        let outcome = RetentionAndLeasePolicy::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    // Act
    let tight_lease_outcome = policy.validate_against_bounds(tight_lease, wide_retention);
    let tight_retention_outcome = policy.validate_against_bounds(wide_lease, tight_retention);
    let wide_outcome = policy.validate_against_bounds(wide_lease, wide_retention);
    let zero_lease_deadline =
        policy.lease_expires_at_unix_millis(MIN_ISSUED_AT_UNIX_MILLIS.saturating_sub(1));
    let zero_retention_deadline = policy.retention_expires_at_unix_millis(0);
    let overflow_lease_deadline = policy.lease_expires_at_unix_millis(u64::MAX);
    let overflow_retention_deadline = policy.retention_expires_at_unix_millis(u64::MAX - 10);
    let valid_lease_deadline = policy.lease_expires_at_unix_millis(1_000_000);
    let valid_retention_deadline = policy.retention_expires_at_unix_millis(1_000_000);

    // Assert
    assert_eq!(policy.lease_duration_millis(), 2_000);
    assert_eq!(policy.retention_duration_millis(), 30_000);
    assert_eq!(
        tight_lease_outcome,
        Err(IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
            min_millis: 3_000,
            max_millis: 10_000,
            actual_millis: 2_000,
        })
    );
    assert_eq!(
        tight_retention_outcome,
        Err(
            IdempotencyStoreDeclarationError::RetentionDurationOutOfBounds {
                min_millis: 1_000,
                max_millis: 20_000,
                actual_millis: 30_000,
            }
        )
    );
    assert_eq!(wide_outcome, Ok(policy));
    assert_eq!(
        zero_lease_deadline,
        Err(IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp)
    );
    assert_eq!(
        zero_retention_deadline,
        Err(IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp)
    );
    assert_eq!(
        overflow_lease_deadline,
        Err(
            IdempotencyStoreDeclarationError::TimestampDeadlineOverflow {
                base_unix_millis: u64::MAX,
                duration_millis: 2_000,
            }
        )
    );
    assert_eq!(
        overflow_retention_deadline,
        Err(
            IdempotencyStoreDeclarationError::TimestampDeadlineOverflow {
                base_unix_millis: u64::MAX - 10,
                duration_millis: 30_000,
            }
        )
    );
    assert_eq!(valid_lease_deadline, Ok(1_002_000));
    assert_eq!(valid_retention_deadline, Ok(1_030_000));
} // retention_and_lease_policy_enforces_bounds_and_checked_deadline_addition

/// Covers: XA-03@v2, BRANCH-FINGERPRINT-FORM-PUBLIC-CEILING-OUT-OF-BOUNDS, BRANCH-FINGERPRINT-FORM-SECRET-LENGTH-OUT-OF-BOUNDS, BRANCH-FINGERPRINT-FORM-SINGLE-USE-LENGTH-OUT-OF-BOUNDS, BRANCH-FINGERPRINT-FORM-VALID, BRANCH-FINGERPRINT-SLOT-ZERO-DIGEST, BRANCH-FINGERPRINT-SLOT-VALID, BRANCH-FINGERPRINT-RECORD-EMPTY-SLOTS, BRANCH-FINGERPRINT-RECORD-COUNT-EXCEEDS-MAXIMUM, BRANCH-FINGERPRINT-RECORD-NON-ASCENDING-INDEX, BRANCH-FINGERPRINT-RECORD-VALID
/// Contract: InputFingerprintSlotForm, InputFingerprintSlot, and InputFingerprintRecord enforce byte-length ceilings, non-zero digests, and 1..=16 strictly ascending slot indices.
/// Arrange: out-of-bounds public, secret, and single-use slot forms, zero KeyedDigest, empty/17-slot/non-ascending slot vectors, and valid ascending slot vectors.
/// Act: invoke validate_bounds, InputFingerprintSlot::try_new, InputFingerprintRecord::try_new, and slot_forms().
/// Assert: each invalid form, zero digest, or slot-list violation returns its exact typed error while valid records preserve slots and project slot_forms in order.
#[test]
fn input_fingerprint_forms_slots_and_records_enforce_bounds_and_ascending_indices() {
    // Arrange
    let invalid_forms = [
        (
            "BRANCH-FINGERPRINT-FORM-PUBLIC-CEILING-OUT-OF-BOUNDS: zero ceiling",
            InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: 0,
            },
            IdempotencyStoreDeclarationError::PublicFingerprintByteCeilingOutOfBounds {
                actual_bytes: 0,
                max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-FINGERPRINT-FORM-PUBLIC-CEILING-OUT-OF-BOUNDS: exceeds ceiling",
            InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH
                    .saturating_add(1),
            },
            IdempotencyStoreDeclarationError::PublicFingerprintByteCeilingOutOfBounds {
                actual_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH.saturating_add(1),
                max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-FINGERPRINT-FORM-SECRET-LENGTH-OUT-OF-BOUNDS: zero secret length",
            InputFingerprintSlotForm::SecretWrapperDigest {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 0,
                },
            },
            IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_SECRET_BYTE_LENGTH,
                actual_bytes: 0,
            },
        ),
        (
            "BRANCH-FINGERPRINT-FORM-SINGLE-USE-LENGTH-OUT-OF-BOUNDS: oversized single-use length",
            InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
                },
            },
            IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                actual_bytes: MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
            },
        ),
    ];

    let valid_memory_secret_form = InputFingerprintSlotForm::SecretWrapperDigest {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let zero_digest_params = build_input_fingerprint_slot_constructor_params(
        InputFingerprintSlotConstructorParamsOverrides {
            slot_digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
            ..Default::default()
        },
    );
    let empty_record_params = build_input_fingerprint_record_constructor_params(
        InputFingerprintRecordConstructorParamsOverrides {
            slots: Some(Vec::new()),
            ..Default::default()
        },
    );
    let too_many_slots: Vec<InputFingerprintSlot> = (0_u16..17_u16)
        .map(|idx| {
            build_input_fingerprint_slot(InputFingerprintSlotConstructorParamsOverrides {
                slot_index: Some(idx),
                ..Default::default()
            })
        })
        .collect();
    let oversized_record_params = build_input_fingerprint_record_constructor_params(
        InputFingerprintRecordConstructorParamsOverrides {
            slots: Some(too_many_slots),
            ..Default::default()
        },
    );
    let slot_two = build_input_fingerprint_slot(InputFingerprintSlotConstructorParamsOverrides {
        slot_index: Some(2),
        ..Default::default()
    });
    let slot_one = build_input_fingerprint_slot(InputFingerprintSlotConstructorParamsOverrides {
        slot_index: Some(1),
        slot_form: Some(valid_memory_secret_form),
        ..Default::default()
    });
    let non_ascending_params = build_input_fingerprint_record_constructor_params(
        InputFingerprintRecordConstructorParamsOverrides {
            slots: Some(vec![slot_two, slot_one]),
            ..Default::default()
        },
    );
    let valid_record_params = build_input_fingerprint_record_constructor_params(
        InputFingerprintRecordConstructorParamsOverrides {
            slots: Some(vec![slot_one, slot_two]),
            ..Default::default()
        },
    );
    let expected_composite = valid_record_params.composite_fingerprint;

    for (case_name, form, expected_err) in invalid_forms {
        let slot_params = build_input_fingerprint_slot_constructor_params(
            InputFingerprintSlotConstructorParamsOverrides {
                slot_form: Some(form),
                ..Default::default()
            },
        );

        // Act
        let form_outcome = form.validate_bounds();
        let slot_outcome = InputFingerprintSlot::try_new(slot_params);

        // Assert
        assert_eq!(form_outcome, Err(expected_err.clone()), "{case_name}");
        assert_eq!(
            slot_outcome,
            Err(expected_err),
            "{case_name} propagated through InputFingerprintSlot::try_new"
        );
    }

    // Act
    let valid_form_outcome = valid_memory_secret_form.validate_bounds();
    let zero_digest_outcome = InputFingerprintSlot::try_new(zero_digest_params);
    let empty_record_outcome = InputFingerprintRecord::try_new(empty_record_params);
    let oversized_record_outcome = InputFingerprintRecord::try_new(oversized_record_params);
    let non_ascending_outcome = InputFingerprintRecord::try_new(non_ascending_params);
    let record = InputFingerprintRecord::try_new(valid_record_params)
        .expect("BRANCH-FINGERPRINT-RECORD-VALID admits ascending slots");
    let projected_forms = record.slot_forms();

    // Assert
    assert_eq!(valid_form_outcome, Ok(valid_memory_secret_form));
    assert_eq!(
        zero_digest_outcome,
        Err(IdempotencyStoreDeclarationError::ZeroSlotKeyedDigest)
    );
    assert_eq!(
        empty_record_outcome,
        Err(IdempotencyStoreDeclarationError::EmptyFingerprintSlotList)
    );
    assert_eq!(
        oversized_record_outcome,
        Err(
            IdempotencyStoreDeclarationError::FingerprintSlotCountExceedsMaximum {
                actual_count: 17,
                max_count: MAX_INPUT_FINGERPRINT_SLOTS,
            }
        )
    );
    assert_eq!(
        non_ascending_outcome,
        Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex {
            previous_slot_index: 2,
            offending_slot_index: 1,
        })
    );
    assert_eq!(record.composite_fingerprint(), expected_composite);
    assert_eq!(record.slots(), &[slot_one, slot_two]);
    assert_eq!(
        projected_forms,
        vec![
            valid_memory_secret_form,
            InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            },
        ]
    );
} // input_fingerprint_forms_slots_and_records_enforce_bounds_and_ascending_indices
