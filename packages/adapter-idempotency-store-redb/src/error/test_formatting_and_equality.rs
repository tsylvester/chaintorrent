//! Unit tests proving `RedbIdempotencyStoreError` secret-free formatting, `RedbErrorBuildReason` display/source, and equality for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, SingleUseCustodySlotOverrides,
    SingleUseCustodyValue, build_single_use_custody_slot,
};
use idempotency_store_port::error::IdempotencyStoreDisposition;

use super::interface::{RedbErrorBuildReason, RedbErrorDomain};
use super::mock::{
    RedbIdempotencyStoreErrorOverrides, RedbIdempotencyStoreErrorSplitOverrides,
    build_redb_idempotency_store_error, build_redb_idempotency_store_error_split,
};

/// Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-EQUALITY
/// Contract: Debug and Display on RedbIdempotencyStoreError, Debug on RedbIdempotencyStoreErrorSplit, and Display/Error::source on all RedbErrorBuildReason variants emit secret-free form descriptors and canonical names, and PartialEq/Eq distinguishes differing secret custody slots under test/test-support.
/// Arrange: secret-bearing RedbIdempotencyStoreError and RedbIdempotencyStoreErrorSplit carrying sentinel "TOP_SECRET_CUSTODY_DATA!", matching and differing instances, and all RedbErrorBuildReason variants (including Some/None optional table variants).
/// Act: format Debug and Display, inspect RedbErrorBuildReason::source(), and compare equal and unequal errors and splits.
/// Assert: no formatted output contains the secret sentinel, all build reasons report source()==None and include their canonical diagnostic tokens, and equality matches identical values while rejecting altered disposition or secret bytes.
#[test]
fn debug_display_build_reasons_and_equality_are_secret_free_and_exact() {
    // Arrange
    let sentinel = b"TOP_SECRET_CUSTODY_DATA!";
    let alternate = b"ALT_SECRET_CUSTODY_DATA!";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };

    let err_a = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(11),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
            },
        )]),
        ..Default::default()
    });
    let err_a_match = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(11),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
            },
        )]),
        ..Default::default()
    });
    let err_diff_secret = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(11),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(alternate.to_vec()),
                            },
                        ))),
                    },
                ))),
            },
        )]),
        ..Default::default()
    });
    let err_diff_disp = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(11),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
            },
        )]),
        ..Default::default()
    });

    let split_a = build_redb_idempotency_store_error_split(Default::default());
    let split_a_match = build_redb_idempotency_store_error_split(Default::default());
    let split_secret =
        build_redb_idempotency_store_error_split(RedbIdempotencyStoreErrorSplitOverrides {
            error_without_inputs: None,
            recovered_slots: Some(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(12),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(sentinel.to_vec()),
                                },
                            ))),
                        },
                    ))),
                },
            )]),
        });
    let split_diff_secret =
        build_redb_idempotency_store_error_split(RedbIdempotencyStoreErrorSplitOverrides {
            error_without_inputs: None,
            recovered_slots: Some(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(12),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(alternate.to_vec()),
                                },
                            ))),
                        },
                    ))),
                },
            )]),
        });

    let reason_cases = [
        (
            RedbErrorBuildReason::UnknownIdentifierName {
                domain: RedbErrorDomain::StorageFailure,
                unrecognized_name: "bogus".to_owned(),
            },
            "storage_failure",
            "bogus",
        ),
        (
            RedbErrorBuildReason::OperationTableMismatch {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                actual_table: Some(IdempotencyRecordTableKind::SagaRuns),
            },
            "acquire_stage_lease",
            "saga_runs",
        ),
        (
            RedbErrorBuildReason::OperationTableMismatch {
                operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
                expected_table: IdempotencyRecordTableKind::SagaRuns,
                actual_table: None,
            },
            "checkpoint_saga_run",
            "got none",
        ),
        (
            RedbErrorBuildReason::ScanOperationForbidsKeyOrToken {
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
            "list_lapsed_records",
            "forbids",
        ),
        (
            RedbErrorBuildReason::FencingTokenWithoutStageKey,
            "fencing_token",
            "stage_key",
        ),
        (
            RedbErrorBuildReason::StageKeyWithoutNamespace,
            "stage_key",
            "namespace",
        ),
        (
            RedbErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            "saga_runs",
            "stage_execution",
        ),
        (
            RedbErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
                disposition: IdempotencyStoreDisposition::SettledPostEffectFailure,
                slot_count: 3,
            },
            "settled_post_effect_failure",
            "3",
        ),
        (
            RedbErrorBuildReason::StorageTableContextMismatch {
                context_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                failure_table: IdempotencyRecordTableKind::SagaRuns,
            },
            "saga_runs",
            "stage_leases_and_outcomes",
        ),
        (
            RedbErrorBuildReason::StorageTableContextMismatch {
                context_table: None,
                failure_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            },
            "stage_leases_and_outcomes",
            "unscoped",
        ),
    ];

    // Act
    let err_debug = format!("{err_a:?}");
    let err_display = format!("{err_a}");
    let split_debug = format!("{split_secret:?}");
    let reason_outputs: Vec<(bool, String, &'static str, &'static str)> = reason_cases
        .into_iter()
        .map(|(reason, token_a, token_b)| {
            (
                reason.source().is_none(),
                reason.to_string(),
                token_a,
                token_b,
            )
        })
        .collect();

    // Assert
    assert!(!err_debug.contains("TOP_SECRET_CUSTODY_DATA"));
    assert!(!err_display.contains("TOP_SECRET_CUSTODY_DATA"));
    assert!(!split_debug.contains("TOP_SECRET_CUSTODY_DATA"));
    assert!(err_debug.contains("pre_effect_failure"));
    assert!(err_display.contains("pre_effect_failure"));
    assert!(err_display.contains("key_value_storage"));
    assert!(split_debug.contains("RedbIdempotencyStoreErrorSplit"));
    assert!(split_debug.contains("slot_index: 12"));

    assert_eq!(err_a, err_a_match);
    assert_ne!(err_a, err_diff_secret);
    assert_ne!(err_a, err_diff_disp);
    assert_eq!(split_a, split_a_match);
    assert_ne!(split_secret, split_diff_secret);

    for (source_is_none, text, token_a, token_b) in reason_outputs {
        assert!(source_is_none);
        assert!(text.contains(token_a));
        assert!(text.contains(token_b));
    }
} // debug_display_build_reasons_and_equality_are_secret_free_and_exact
