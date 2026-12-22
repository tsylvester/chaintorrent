//! Core trait-bound, constant-invariant, and operational-bounds unit tests for [`super`].

use std::collections::BTreeSet;

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MAX_COVERED_ESCROW_RECORDS, MAX_PROOF_MATERIAL_BYTES,
    MAX_RETRY_ATTEMPTS, MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MAX_VERIFIER_KEYS_PER_QUERY,
    MAX_VOUCHER_TTL_SECONDS, MIN_CALL_DEADLINE_MILLIS, MIN_COVERED_ESCROW_RECORDS,
    MIN_PROOF_MATERIAL_BYTES, MIN_UNIX_TIMESTAMP_SECONDS, MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
    MIN_VERIFIER_KEYS_PER_QUERY, MIN_VOUCHER_TTL_SECONDS,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::interface_records::ClaimVerifierOperationalBounds;
use super::mock::{
    ClaimVerifierOperationalBoundsConstructorParamsOverrides,
    build_claim_verifier_operational_bounds_constructor_params,
};

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-BOUNDS-VALID
/// Contract: every declared operational, claim-set, proof-material, and validity-window constant satisfies its declared min/max ordering and ClaimVerifierDeclarationError is Send + Sync + 'static.
/// Arrange: compile-time operational bound constants and ClaimVerifierDeclarationError type bound check.
/// Act: evaluate ordering relations between minimum and maximum constants and verify Send + Sync + 'static on ClaimVerifierDeclarationError.
/// Assert: every constant equals its declared protocol limit and every min <= max invariant holds.
#[test]
fn operational_constants_and_error_thread_safety_hold() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Act
    assert_send_sync_static::<ClaimVerifierDeclarationError>();

    // Assert
    assert_eq!(MIN_COVERED_ESCROW_RECORDS, 1_u32);
    assert_eq!(MAX_COVERED_ESCROW_RECORDS, 4_096_u32);
    assert_eq!(MIN_VERIFIER_KEYS_PER_QUERY, 1_u16);
    assert_eq!(MAX_VERIFIER_KEYS_PER_QUERY, 256_u16);
    assert_eq!(MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, 1);
    assert_eq!(MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, 256);
    assert_eq!(MIN_PROOF_MATERIAL_BYTES, 1);
    assert_eq!(MAX_PROOF_MATERIAL_BYTES, 65_536);
    assert_eq!(MIN_CALL_DEADLINE_MILLIS, 100_u64);
    assert_eq!(MAX_CALL_DEADLINE_MILLIS, 300_000_u64);
    assert_eq!(MAX_RETRY_ATTEMPTS, 5_u8);
    assert_eq!(MIN_VOUCHER_TTL_SECONDS, 60_u64);
    assert_eq!(MAX_VOUCHER_TTL_SECONDS, 86_400_u64);
    assert_eq!(MIN_UNIX_TIMESTAMP_SECONDS, 1_u64);
} // operational_constants_and_error_thread_safety_hold

/// Covers: PC-03, PC-04, PC-06, PC-07, BRANCH-BOUNDS-DEADLINE-OUT-OF-BOUNDS, BRANCH-BOUNDS-RETRY-EXCEEDS-MAXIMUM, BRANCH-BOUNDS-COVERED-RECORDS-OUT-OF-BOUNDS, BRANCH-BOUNDS-KEY-QUERY-LIMIT-OUT-OF-BOUNDS, BRANCH-BOUNDS-PROOF-MATERIAL-OUT-OF-BOUNDS, BRANCH-BOUNDS-UPSTREAM-TARGET-OUT-OF-BOUNDS, BRANCH-BOUNDS-VALID
/// Contract: ClaimVerifierOperationalBounds refuses every out-of-range operational ceiling and admits valid bounded configurations.
/// Arrange: table of below-min and above-max ceiling violations for all six bounds plus exact-boundary valid params.
/// Act: invoke ClaimVerifierOperationalBounds::try_new on each case.
/// Assert: each violation returns its exact typed bound error and valid bounds expose exact accessors.
#[test]
fn operational_bounds_enforces_every_ceiling() {
    // Arrange
    let refusal_cases = [
        (
            "deadline_too_low",
            build_claim_verifier_operational_bounds_constructor_params(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS - 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: MIN_CALL_DEADLINE_MILLIS - 1,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "deadline_too_high",
            build_claim_verifier_operational_bounds_constructor_params(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: MAX_CALL_DEADLINE_MILLIS + 1,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "retry_too_high",
            build_claim_verifier_operational_bounds_constructor_params(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_retry_attempts: Some(MAX_RETRY_ATTEMPTS + 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::RetryAttemptsExceedMaximum {
                actual_attempts: MAX_RETRY_ATTEMPTS + 1,
                max_attempts: MAX_RETRY_ATTEMPTS,
            },
        ),
        (
            "covered_records_zero",
            build_claim_verifier_operational_bounds_constructor_params(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_covered_escrow_records: Some(0),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: MAX_COVERED_ESCROW_RECORDS,
            },
        ),
        (
            "key_query_limit_too_high",
            build_claim_verifier_operational_bounds_constructor_params(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_verifier_keys_per_query: Some(MAX_VERIFIER_KEYS_PER_QUERY + 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VerifierKeyQueryLimitOutOfBounds {
                actual_limit: MAX_VERIFIER_KEYS_PER_QUERY + 1,
                min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
                max_limit: MAX_VERIFIER_KEYS_PER_QUERY,
            },
        ),
        (
            "proof_material_zero",
            build_claim_verifier_operational_bounds_constructor_params(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_proof_material_bytes: Some(0),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ProofMaterialByteLimitOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_PROOF_MATERIAL_BYTES,
                max_bytes: MAX_PROOF_MATERIAL_BYTES,
            },
        ),
        (
            "upstream_target_too_high",
            build_claim_verifier_operational_bounds_constructor_params(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_upstream_target_bytes: Some(MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES + 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::UpstreamTargetByteLimitOutOfBounds {
                actual_bytes: MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES + 1,
                min_bytes: MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
                max_bytes: MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
            },
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                ClaimVerifierOperationalBounds::try_new(params),
                expected,
            )
        })
        .collect();
    let valid = ClaimVerifierOperationalBounds::try_new(
        build_claim_verifier_operational_bounds_constructor_params(
            ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                max_call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
                max_retry_attempts: Some(0),
                retryable_failures: Some(BTreeSet::new()),
                max_covered_escrow_records: Some(MIN_COVERED_ESCROW_RECORDS),
                max_verifier_keys_per_query: Some(MIN_VERIFIER_KEYS_PER_QUERY),
                max_proof_material_bytes: Some(MIN_PROOF_MATERIAL_BYTES),
                max_upstream_target_bytes: Some(MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES),
            },
        ),
    )
    .expect("minimum operational bounds must succeed");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "bounds refusal {case_name}");
    }
    assert_eq!(valid.max_call_deadline_millis(), MIN_CALL_DEADLINE_MILLIS);
    assert_eq!(valid.max_retry_attempts(), 0);
    assert!(valid.retryable_failures().is_empty());
    assert_eq!(
        valid.max_covered_escrow_records(),
        MIN_COVERED_ESCROW_RECORDS
    );
    assert_eq!(
        valid.max_verifier_keys_per_query(),
        MIN_VERIFIER_KEYS_PER_QUERY
    );
    assert_eq!(valid.max_proof_material_bytes(), MIN_PROOF_MATERIAL_BYTES);
    assert_eq!(
        valid.max_upstream_target_bytes(),
        MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES
    );
} // operational_bounds_enforces_every_ceiling
