//! Unit tests proving `RedbIdempotencyStoreError` constructors, validation refusals, and thread safety for [`super`].

#![allow(clippy::expect_used)]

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
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition,
};

use super::interface::{
    RedbErrorBuildReason, RedbIdempotencyStoreCause, RedbIdempotencyStoreError,
    RedbIdempotencyStoreErrorRejectedError, RedbIdempotencyStoreErrorSplit, RedbStorageFailureKind,
    RedbTypedFailureCause,
};
use super::mock::{
    PostCustodyRedbErrorParamsOverrides, PreCustodyRedbErrorParamsOverrides,
    RedbIdempotencyStoreErrorConstructorParamsOverrides,
    RedbIdempotencyStoreErrorRejectedErrorOverrides, RedbOperationErrorContextOverrides,
    RedbStorageFailureDetailOverrides, build_post_custody_redb_error_params,
    build_pre_custody_redb_error_params, build_redb_idempotency_store_error_constructor_params,
    build_redb_idempotency_store_error_rejected_error, build_redb_operation_error_context,
    build_redb_storage_failure_detail,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-FROM-PRE-CUSTODY, BRANCH-ERROR-FROM-POST-CUSTODY, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: from_pre_custody and from_post_custody widen dispositions and bind Storage tables infallibly from operation_context, and try_new admits aligned storage/non-storage causes and valid pre- and post-custody slot lists.
/// Arrange: built pre-custody params with use_context_table=true and false, built post-custody params, and built try_new params (including unscoped storage detail and post-custody empty slots).
/// Act: construct errors via from_pre_custody, from_post_custody, and try_new.
/// Assert: dispositions, storage table bindings, and unconsumed custody slots match exact expected values, and all owned error types satisfy Send + Sync + 'static.
#[test]
fn typed_and_fallible_constructors_admit_valid_pre_and_post_custody_errors() {
    // Arrange
    assert_send_sync_static::<RedbIdempotencyStoreCause>();
    assert_send_sync_static::<RedbTypedFailureCause>();
    assert_send_sync_static::<RedbErrorBuildReason>();
    assert_send_sync_static::<RedbIdempotencyStoreErrorRejectedError>();
    assert_send_sync_static::<RedbIdempotencyStoreErrorSplit>();
    assert_send_sync_static::<RedbIdempotencyStoreError>();

    let stage_context = build_redb_operation_error_context(RedbOperationErrorContextOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
        ..Default::default()
    });
    let pre_secret = b"PRE_CUSTODY_SECRET_BYTES";
    let pre_secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: pre_secret.len(),
    };
    let slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(4),
        slot_form: None,
        value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(pre_secret_form),
                        secret_bytes: Some(pre_secret.to_vec()),
                    },
                ))),
            },
        ))),
    });
    let expected_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(4),
        slot_form: None,
        value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(pre_secret_form),
                        secret_bytes: Some(pre_secret.to_vec()),
                    },
                ))),
            },
        ))),
    });
    let pre_with_table_params =
        build_pre_custody_redb_error_params(PreCustodyRedbErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
            operation_context: Some(stage_context.clone()),
            cause: Some(RedbTypedFailureCause::Storage {
                failure_kind: RedbStorageFailureKind::TransactionCommit,
                use_context_table: true,
            }),
            unconsumed_single_use_slots: Some(vec![slot]),
        });
    let pre_without_table_params =
        build_pre_custody_redb_error_params(PreCustodyRedbErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_context: Some(stage_context.clone()),
            cause: Some(RedbTypedFailureCause::Storage {
                failure_kind: RedbStorageFailureKind::DatabaseOpen,
                use_context_table: false,
            }),
            unconsumed_single_use_slots: Some(Vec::new()),
        });
    let post_settled_params =
        build_post_custody_redb_error_params(PostCustodyRedbErrorParamsOverrides {
            disposition: Some(IdempotencyStorePostCustodyDisposition::SettledPostEffect),
            operation_context: Some(stage_context.clone()),
            cause: Some(RedbTypedFailureCause::Storage {
                failure_kind: RedbStorageFailureKind::CustodyInvariant,
                use_context_table: true,
            }),
        });
    let post_ambiguous_params =
        build_post_custody_redb_error_params(PostCustodyRedbErrorParamsOverrides {
            disposition: Some(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
            operation_context: Some(stage_context.clone()),
            cause: Some(RedbTypedFailureCause::Storage {
                failure_kind: RedbStorageFailureKind::CallDeadlineExceeded,
                use_context_table: false,
            }),
        });
    let try_new_params = build_redb_idempotency_store_error_constructor_params(
        RedbIdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            operation_context: Some(stage_context),
            cause: Some(RedbIdempotencyStoreCause::Storage(
                build_redb_storage_failure_detail(RedbStorageFailureDetailOverrides {
                    failure_kind: Some(RedbStorageFailureKind::DatabaseOpen),
                    table_kind: Some(None),
                }),
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
        },
    );

    // Act
    let pre_with_table = RedbIdempotencyStoreError::from_pre_custody(pre_with_table_params);
    let pre_without_table = RedbIdempotencyStoreError::from_pre_custody(pre_without_table_params);
    let post_settled = RedbIdempotencyStoreError::from_post_custody(post_settled_params);
    let post_ambiguous = RedbIdempotencyStoreError::from_post_custody(post_ambiguous_params);
    let via_try_new = RedbIdempotencyStoreError::try_new(try_new_params);

    // Assert
    assert_eq!(
        pre_with_table.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        pre_with_table.storage_failure(),
        Some(build_redb_storage_failure_detail(
            RedbStorageFailureDetailOverrides {
                failure_kind: Some(RedbStorageFailureKind::TransactionCommit),
                table_kind: Some(Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes)),
            }
        ))
    );
    assert!(pre_with_table.has_unconsumed_single_use_inputs());
    assert_eq!(
        pre_with_table.unconsumed_single_use_slots(),
        &[expected_slot]
    );

    assert_eq!(via_try_new, Ok(pre_without_table));
    assert_eq!(
        post_settled.disposition(),
        IdempotencyStoreDisposition::SettledPostEffectFailure
    );
    assert!(!post_settled.has_unconsumed_single_use_inputs());
    assert_eq!(
        post_ambiguous.disposition(),
        IdempotencyStoreDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_ambiguous.storage_failure(),
        Some(build_redb_storage_failure_detail(
            RedbStorageFailureDetailOverrides {
                failure_kind: Some(RedbStorageFailureKind::CallDeadlineExceeded),
                table_kind: Some(None),
            }
        ))
    );
} // typed_and_fallible_constructors_admit_valid_pre_and_post_custody_errors

/// Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-SLOTS-REFUSED, BRANCH-ERROR-TRY-NEW-STORAGE-TABLE-MISMATCH-REFUSED
/// Contract: RedbIdempotencyStoreError::try_new refuses post-custody non-empty custody slots and cross-table or unscoped storage-failure table attribution fail-closed while returning every move-only SingleUseCustodySlot intact inside RedbIdempotencyStoreErrorRejectedError.
/// Arrange: (1) SettledPostEffectFailure and AmbiguousInFlightFailure with secret custody slots; (2) StageLeasesAndOutcomes context with SagaRuns storage detail and unscoped TableScan context with StageLeasesAndOutcomes storage detail, both carrying secret custody slots.
/// Act: invoke RedbIdempotencyStoreError::try_new on each invalid parameter bundle and extract recovered slots from each Err.
/// Assert: each whole rejection error equals the expected RedbIdempotencyStoreErrorRejectedError and returns the original move-only custody slots intact.
#[test]
fn try_new_refuses_post_custody_slots_and_storage_table_mismatch_without_stranding_slots() {
    // Arrange
    let sentinel = b"PRESERVED_ON_TRY_NEW_ERR";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };
    let post_settled_params = build_redb_idempotency_store_error_constructor_params(
        RedbIdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
            unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(7),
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
        },
    );
    let post_ambiguous_params = build_redb_idempotency_store_error_constructor_params(
        RedbIdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
            unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(8),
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
        },
    );
    let cross_table_params = build_redb_idempotency_store_error_constructor_params(
        RedbIdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            operation_context: Some(build_redb_operation_error_context(
                RedbOperationErrorContextOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    ..Default::default()
                },
            )),
            cause: Some(RedbIdempotencyStoreCause::Storage(
                build_redb_storage_failure_detail(RedbStorageFailureDetailOverrides {
                    failure_kind: Some(RedbStorageFailureKind::TableAccess),
                    table_kind: Some(Some(IdempotencyRecordTableKind::SagaRuns)),
                }),
            )),
            unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(9),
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
        },
    );
    let unscoped_scan_mismatch_params = build_redb_idempotency_store_error_constructor_params(
        RedbIdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
            operation_context: Some(build_redb_operation_error_context(
                RedbOperationErrorContextOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::PurgeExpiredRecords),
                    table_kind: Some(None),
                    ..Default::default()
                },
            )),
            cause: Some(RedbIdempotencyStoreCause::Storage(
                build_redb_storage_failure_detail(RedbStorageFailureDetailOverrides {
                    failure_kind: Some(RedbStorageFailureKind::KeyValueStorage),
                    table_kind: Some(Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes)),
                }),
            )),
            unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(10),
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
        },
    );

    // Act
    let settled_err = RedbIdempotencyStoreError::try_new(post_settled_params)
        .expect_err("SettledPostEffectFailure forbids single-use recovery");
    let ambiguous_err = RedbIdempotencyStoreError::try_new(post_ambiguous_params)
        .expect_err("AmbiguousInFlightFailure forbids single-use recovery");
    let cross_table_err = RedbIdempotencyStoreError::try_new(cross_table_params)
        .expect_err("mismatched storage failure table must be refused");
    let unscoped_err = RedbIdempotencyStoreError::try_new(unscoped_scan_mismatch_params)
        .expect_err("unscoped context cannot carry table-scoped storage failure");

    // Assert
    assert_eq!(
        settled_err,
        build_redb_idempotency_store_error_rejected_error(
            RedbIdempotencyStoreErrorRejectedErrorOverrides {
                reason: Some(
                    RedbErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
                        disposition: IdempotencyStoreDisposition::SettledPostEffectFailure,
                        slot_count: 1,
                    },
                ),
                unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                    SingleUseCustodySlotOverrides {
                        slot_index: Some(7),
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
            },
        )
    );
    assert_eq!(
        settled_err.into_unconsumed_single_use_slots(),
        vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(7),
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
            }
        )]
    );

    assert_eq!(
        ambiguous_err,
        build_redb_idempotency_store_error_rejected_error(
            RedbIdempotencyStoreErrorRejectedErrorOverrides {
                reason: Some(
                    RedbErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
                        disposition: IdempotencyStoreDisposition::AmbiguousInFlightFailure,
                        slot_count: 1,
                    },
                ),
                unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                    SingleUseCustodySlotOverrides {
                        slot_index: Some(8),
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
            },
        )
    );
    assert_eq!(
        ambiguous_err.into_unconsumed_single_use_slots(),
        vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(8),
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
            }
        )]
    );

    assert_eq!(
        cross_table_err,
        build_redb_idempotency_store_error_rejected_error(
            RedbIdempotencyStoreErrorRejectedErrorOverrides {
                reason: Some(RedbErrorBuildReason::StorageTableContextMismatch {
                    context_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    failure_table: IdempotencyRecordTableKind::SagaRuns,
                }),
                unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                    SingleUseCustodySlotOverrides {
                        slot_index: Some(9),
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
            },
        )
    );
    assert_eq!(
        cross_table_err.into_unconsumed_single_use_slots(),
        vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(9),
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
            }
        )]
    );

    assert_eq!(
        unscoped_err,
        build_redb_idempotency_store_error_rejected_error(
            RedbIdempotencyStoreErrorRejectedErrorOverrides {
                reason: Some(RedbErrorBuildReason::StorageTableContextMismatch {
                    context_table: None,
                    failure_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                }),
                unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                    SingleUseCustodySlotOverrides {
                        slot_index: Some(10),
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
            },
        )
    );
    assert_eq!(
        unscoped_err.into_unconsumed_single_use_slots(),
        vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(10),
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
            }
        )]
    );
} // try_new_refuses_post_custody_slots_and_storage_table_mismatch_without_stranding_slots
