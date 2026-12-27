//! Unit tests for [`RedbStorageFailure`], [`RedbStorageFailureConstructionError`], by-move
//! single-use input recovery, secret-free diagnostics, and [`lift_redb_storage_error`] in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
};
use storage_port::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageIdentifier,
    StorageRootIdentifier, StorageTableId,
};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, SingleStorageUnconsumedInputParams, StorageDisposition,
    StorageFailureContextOverrides, StorageSingleUseInputKind, StorageUnconsumedInputs,
    StorageUnconsumedInputsOverrides, build_checkpoint_ticket_single_use_input,
    build_secret_wrapper_single_use_input, build_storage_failure_context,
    build_storage_unconsumed_inputs,
};

use super::{
    LiftRedbStorageErrorDepsOverrides, LiftRedbStorageErrorParamsOverrides,
    LiftRedbStorageErrorPayload, RedbCommitPhase, RedbEngineFailureKind, RedbEngineFailureStage,
    RedbStorageError, RedbStorageFailure, RedbStorageFailureConstructionErrorOverrides,
    RedbStorageFailureOverrides, RedbStorageFailureParams, RedbStorageFailureParamsOverrides,
    RedbStorageFailurePartsOverrides, RedbTableInvariantViolation,
    build_lift_redb_storage_error_deps, build_lift_redb_storage_error_params,
    build_redb_storage_failure, build_redb_storage_failure_construction_error,
    build_redb_storage_failure_params, build_redb_storage_failure_parts, lift_redb_storage_error,
};

/// Covers: XA-03@v2, XA-04@v4, BRANCH-FAILURE-TRY-NEW-PRE-CUSTODY-OR-EMPTY
/// Contract: RedbStorageFailure::try_new admits empty StorageUnconsumedInputs for all four StorageDisposition values and admits non-empty StorageUnconsumedInputs for ValueRefusal and PreEffectFailure.
/// Arrange: four RedbStorageError values covering all four dispositions with empty inputs, plus ValueRefusal and PreEffectFailure paired with a CheckpointTicket and a secret-backed BoundaryWrapper.
/// Act: construct RedbStorageFailure via try_new for all six pairings.
/// Assert: all six constructions succeed with matching dispositions and unconsumed-input counts.
#[test]
fn failure_try_new_admits_empty_for_all_dispositions_and_non_empty_for_pre_custody() {
    // Arrange
    let empty_cases = [
        (
            RedbStorageError::StoreRootOutOfScope {
                store_root: StorageRootIdentifier::Configuration,
            },
            StorageDisposition::ValueRefusal,
        ),
        (
            RedbStorageError::Engine {
                store_root: StorageRootIdentifier::JobStore,
                stage: RedbEngineFailureStage::TransactionBegin,
                kind: RedbEngineFailureKind::LockContention,
                phase: RedbCommitPhase::PreDurableWrite,
            },
            StorageDisposition::PreEffectFailure,
        ),
        (
            RedbStorageError::Engine {
                store_root: StorageRootIdentifier::JobStore,
                stage: RedbEngineFailureStage::CommitSync,
                kind: RedbEngineFailureKind::IoFailure,
                phase: RedbCommitPhase::InFlightCommit,
            },
            StorageDisposition::AmbiguousInFlightFailure,
        ),
        (
            RedbStorageError::CallDeadlineExceeded {
                store_root: StorageRootIdentifier::JobStore,
                phase: RedbCommitPhase::PostSettlement,
                deadline_millis: 1_000,
            },
            StorageDisposition::SettledPostEffectFailure,
        ),
    ];
    let ticket_inputs =
        StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
            input: build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ),
        });
    let secret_inputs = build_storage_unconsumed_inputs(StorageUnconsumedInputsOverrides {
        inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides::default(),
        )]),
    });

    // Act
    let empty_built: Vec<(StorageDisposition, bool)> = empty_cases
        .into_iter()
        .map(|(error, expected)| {
            let failure = RedbStorageFailure::try_new(RedbStorageFailureParams {
                error,
                unconsumed_inputs: StorageUnconsumedInputs::from_empty(
                    EmptyStorageUnconsumedInputsParams,
                ),
            })
            .expect("empty unconsumed inputs succeed for any disposition");
            assert_eq!(failure.disposition(), expected);
            (failure.disposition(), failure.has_unconsumed_inputs())
        })
        .collect();
    let value_refusal_with_ticket = RedbStorageFailure::try_new(RedbStorageFailureParams {
        error: RedbStorageError::TableInvariant {
            table_id: StorageTableId::Jobs,
            violation: RedbTableInvariantViolation::KeyEncodingMalformed,
        },
        unconsumed_inputs: ticket_inputs,
    })
    .expect("ValueRefusal admits unconsumed CheckpointTicket");
    let pre_effect_with_secret = RedbStorageFailure::try_new(RedbStorageFailureParams {
        error: RedbStorageError::CallDeadlineExceeded {
            store_root: StorageRootIdentifier::OwnedCiphertext,
            phase: RedbCommitPhase::PreDurableWrite,
            deadline_millis: 3_000,
        },
        unconsumed_inputs: secret_inputs,
    })
    .expect("PreEffectFailure admits unconsumed secret BoundaryWrapper");

    // Assert
    assert_eq!(empty_built.len(), 4);
    assert!(empty_built.iter().all(|(_, has_inputs)| !has_inputs));
    assert_eq!(
        value_refusal_with_ticket.disposition(),
        StorageDisposition::ValueRefusal
    );
    assert_eq!(value_refusal_with_ticket.unconsumed_inputs().len(), 1);
    assert_eq!(
        pre_effect_with_secret.disposition(),
        StorageDisposition::PreEffectFailure
    );
    assert_eq!(pre_effect_with_secret.unconsumed_inputs().len(), 1);
} // failure_try_new_admits_empty_for_all_dispositions_and_non_empty_for_pre_custody

/// Covers: XA-04@v4, BRANCH-FAILURE-TRY-NEW-POST-CUSTODY-WITH-INPUTS-REFUSED
/// Contract: RedbStorageFailure::try_new rejects non-empty StorageUnconsumedInputs paired with SettledPostEffectFailure or AmbiguousInFlightFailure, returning RedbStorageFailureConstructionError with intact error, disposition, Error::source(), secret-free Display, into_parts, and into_unconsumed_inputs.
/// Arrange: AmbiguousInFlightFailure and SettledPostEffectFailure errors paired with unconsumed CheckpointTicket and secret-backed BoundaryWrapper inputs, plus build_redb_storage_failure_construction_error.
/// Act: invoke try_new on both post-custody pairings, inspect accessors/source/Display, and recover via into_parts and into_unconsumed_inputs.
/// Assert: both return Err(RedbStorageFailureConstructionError), Error::source() downcasts to the exact RedbStorageError, Display omits raw secret bytes, and into_parts/into_unconsumed_inputs return every single-use input intact.
#[test]
fn failure_try_new_rejects_post_custody_with_inputs_and_preserves_recovery() {
    // Arrange
    let secret_marker = "POST_CUSTODY_SECRET_BYTES_1234";
    let secret_input =
        build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: secret_marker.len(),
            }),
            secret_bytes: Some(secret_marker.as_bytes().to_vec()),
        });
    let ambiguous_error = RedbStorageError::Engine {
        store_root: StorageRootIdentifier::JobStore,
        stage: RedbEngineFailureStage::CommitSync,
        kind: RedbEngineFailureKind::IoFailure,
        phase: RedbCommitPhase::InFlightCommit,
    };
    let settled_error = RedbStorageError::CallDeadlineExceeded {
        store_root: StorageRootIdentifier::PlaintextCas,
        phase: RedbCommitPhase::PostSettlement,
        deadline_millis: 4_000,
    };
    let built_err = build_redb_storage_failure_construction_error(
        RedbStorageFailureConstructionErrorOverrides::default(),
    );

    // Act
    let err_ambiguous = RedbStorageFailure::try_new(RedbStorageFailureParams {
        error: ambiguous_error,
        unconsumed_inputs: StorageUnconsumedInputs::from_single_input(
            SingleStorageUnconsumedInputParams {
                input: secret_input,
            },
        ),
    })
    .expect_err("AmbiguousInFlightFailure with non-empty inputs must fail closed");
    let err_settled = RedbStorageFailure::try_new(RedbStorageFailureParams {
        error: settled_error,
        unconsumed_inputs: StorageUnconsumedInputs::from_single_input(
            SingleStorageUnconsumedInputParams {
                input: build_checkpoint_ticket_single_use_input(
                    SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
                ),
            },
        ),
    })
    .expect_err("SettledPostEffectFailure with non-empty inputs must fail closed");

    let amb_disp = err_ambiguous.disposition();
    let amb_source = err_ambiguous
        .source()
        .and_then(|src| src.downcast_ref::<RedbStorageError>())
        .map(RedbStorageError::disposition);
    let amb_display = err_ambiguous.to_string();
    let amb_debug = format!("{err_ambiguous:?}");
    let amb_parts = err_ambiguous.into_parts();

    let settled_disp = err_settled.disposition();
    let settled_error_disp = err_settled.error().disposition();
    let settled_input_len = err_settled.unconsumed_inputs().len();
    let recovered_settled = err_settled.into_unconsumed_inputs();

    // Assert
    assert_eq!(amb_disp, StorageDisposition::AmbiguousInFlightFailure);
    assert_eq!(
        amb_source,
        Some(StorageDisposition::AmbiguousInFlightFailure)
    );
    assert!(amb_display.contains("ambiguous_in_flight_failure"));
    assert!(!amb_display.contains(secret_marker));
    assert!(!amb_debug.contains(secret_marker));
    assert_eq!(
        amb_parts.error,
        RedbStorageError::Engine {
            store_root: StorageRootIdentifier::JobStore,
            stage: RedbEngineFailureStage::CommitSync,
            kind: RedbEngineFailureKind::IoFailure,
            phase: RedbCommitPhase::InFlightCommit,
        }
    );
    assert_eq!(amb_parts.unconsumed_inputs.len(), 1);
    assert_eq!(
        amb_parts.unconsumed_inputs.as_slice()[0].kind(),
        StorageSingleUseInputKind::BoundaryWrapper
    );

    assert_eq!(settled_disp, StorageDisposition::SettledPostEffectFailure);
    assert_eq!(
        settled_error_disp,
        StorageDisposition::SettledPostEffectFailure
    );
    assert_eq!(settled_input_len, 1);
    assert_eq!(recovered_settled.len(), 1);
    assert_eq!(
        recovered_settled.as_slice()[0].kind(),
        StorageSingleUseInputKind::CheckpointTicket
    );
    assert_eq!(
        built_err.disposition(),
        StorageDisposition::AmbiguousInFlightFailure
    );
} // failure_try_new_rejects_post_custody_with_inputs_and_preserves_recovery

/// Covers: XA-04@v4, BRANCH-FAILURE-WITHOUT-UNCONSUMED-INPUTS
/// Contract: RedbStorageFailure::without_unconsumed_inputs constructs a failure with empty StorageUnconsumedInputs for both pre-custody and post-custody RedbStorageError values.
/// Arrange: one pre-custody ValueRefusal error and one post-custody SettledPostEffectFailure error.
/// Act: construct both via RedbStorageFailure::without_unconsumed_inputs and inspect has_unconsumed_inputs() and unconsumed_inputs().is_empty().
/// Assert: both report has_unconsumed_inputs() == false, unconsumed_inputs().is_empty() == true, and exact underlying dispositions.
#[test]
fn failure_without_unconsumed_inputs_binds_empty_inputs_for_any_disposition() {
    // Arrange
    let pre = RedbStorageError::StoreRootOutOfScope {
        store_root: StorageRootIdentifier::Temporary,
    };
    let post = RedbStorageError::Engine {
        store_root: StorageRootIdentifier::LogsAndMetrics,
        stage: RedbEngineFailureStage::SavepointRestore,
        kind: RedbEngineFailureKind::PreviousTransactionUncommitted,
        phase: RedbCommitPhase::PostSettlement,
    };

    // Act
    let pre_failure = RedbStorageFailure::without_unconsumed_inputs(pre);
    let post_failure = RedbStorageFailure::without_unconsumed_inputs(post);

    // Assert
    assert_eq!(pre_failure.disposition(), StorageDisposition::ValueRefusal);
    assert!(!pre_failure.has_unconsumed_inputs());
    assert!(pre_failure.unconsumed_inputs().is_empty());
    assert_eq!(
        post_failure.disposition(),
        StorageDisposition::SettledPostEffectFailure
    );
    assert!(!post_failure.has_unconsumed_inputs());
    assert!(post_failure.unconsumed_inputs().is_empty());
} // failure_without_unconsumed_inputs_binds_empty_inputs_for_any_disposition

/// Covers: XA-03@v2, XA-04@v4, BRANCH-FAILURE-INSPECT-DIAGNOSTICS-AND-BY-MOVE-RECOVERY
/// Contract: RedbStorageFailure, RedbStorageFailureParams, and RedbStorageFailureParts support non-consuming inspection, outer PartialEq, secret-free Debug/Display, and intact by-move recovery via into_unconsumed_inputs and into_parts.
/// Arrange: two equal RedbStorageFailure values carrying a secret-backed BoundaryWrapper with marker bytes "FAILURE_SECRET_PAYLOAD_77", plus matching params and parts built via owning builders.
/// Act: inspect error/disposition/has_unconsumed_inputs/unconsumed_inputs, compare via PartialEq, format Debug/Display, and consume via into_parts and into_unconsumed_inputs.
/// Assert: equal pairs compare equal, Debug and Display omit raw secret marker bytes, and by-move extraction recovers the exact error and single-use input intact.
#[test]
fn failure_inspect_diagnostics_equality_and_by_move_recovery_preserve_inputs() {
    // Arrange
    let secret_marker = "FAILURE_SECRET_PAYLOAD_77";
    let make_secret_inputs = || {
        StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
            input: build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: secret_marker.len(),
                }),
                secret_bytes: Some(secret_marker.as_bytes().to_vec()),
            }),
        })
    };
    let failure_a = build_redb_storage_failure(RedbStorageFailureOverrides {
        error: Some(RedbStorageError::TableInvariant {
            table_id: StorageTableId::Settings,
            violation: RedbTableInvariantViolation::CompareAndSwapConflict,
        }),
        unconsumed_inputs: Some(make_secret_inputs()),
    });
    let failure_b = build_redb_storage_failure(RedbStorageFailureOverrides {
        error: Some(RedbStorageError::TableInvariant {
            table_id: StorageTableId::Settings,
            violation: RedbTableInvariantViolation::CompareAndSwapConflict,
        }),
        unconsumed_inputs: Some(make_secret_inputs()),
    });
    let params_a = build_redb_storage_failure_params(RedbStorageFailureParamsOverrides::default());
    let params_b = build_redb_storage_failure_params(RedbStorageFailureParamsOverrides::default());
    let expected_parts = build_redb_storage_failure_parts(RedbStorageFailurePartsOverrides {
        error: Some(RedbStorageError::TableInvariant {
            table_id: StorageTableId::Settings,
            violation: RedbTableInvariantViolation::CompareAndSwapConflict,
        }),
        unconsumed_inputs: Some(make_secret_inputs()),
    });

    // Act
    let failures_equal = failure_a == failure_b;
    let params_equal = params_a == params_b;
    let display_text = failure_a.to_string();
    let debug_text = format!("{failure_a:?}");
    let borrowed_error_disp = failure_a.error().disposition();
    let has_inputs = failure_a.has_unconsumed_inputs();
    let extracted_parts = failure_a.into_parts();
    let extracted_inputs = failure_b.into_unconsumed_inputs();

    // Assert
    assert!(failures_equal);
    assert!(params_equal);
    assert!(display_text.contains(StorageIdentifier::Redb.name()));
    assert!(!display_text.contains(secret_marker));
    assert!(!debug_text.contains(secret_marker));
    assert_eq!(borrowed_error_disp, StorageDisposition::ValueRefusal);
    assert!(has_inputs);
    assert_eq!(extracted_parts, expected_parts);
    assert_eq!(extracted_inputs.len(), 1);
    assert_eq!(
        extracted_inputs.as_slice()[0].kind(),
        StorageSingleUseInputKind::BoundaryWrapper
    );
} // failure_inspect_diagnostics_equality_and_by_move_recovery_preserve_inputs

/// Covers: XA-03@v2, XA-04@v4, BRANCH-LIFT-PRE-CUSTODY-MEMBER-WITH-RECOVERY
/// Contract: lift_redb_storage_error and RedbStorageFailure::into_storage_error lift ValueRefusal and PreEffectFailure into StorageError with member_id Redb, matching disposition, optional StorageFailureContext, downcastable RedbStorageError, and recoverable StorageUnconsumedInputs.
/// Arrange: a PreEffectFailure Engine error carrying a SingleUseStorageCheckpointTicket and a ValueRefusal TableInvariant error carrying empty inputs, with and without StorageFailureContext.
/// Act: lift the PreEffectFailure via lift_redb_storage_error and the ValueRefusal via into_storage_error, downcast member sources, and extract unconsumed inputs by move.
/// Assert: both StorageErrors report member_id Some(Redb), exact dispositions, exact context preservation, intact RedbStorageError downcasting, and recovered CheckpointTicket on PreEffectFailure.
#[test]
fn lift_pre_custody_failure_preserves_member_source_context_and_unconsumed_inputs() {
    // Arrange
    let deps = build_lift_redb_storage_error_deps(LiftRedbStorageErrorDepsOverrides::default());
    let ctx = build_storage_failure_context(StorageFailureContextOverrides::default());
    let params = build_lift_redb_storage_error_params(LiftRedbStorageErrorParamsOverrides {
        context: Some(Some(ctx.clone())),
    });
    let pre_effect_failure = build_redb_storage_failure(RedbStorageFailureOverrides {
        error: Some(RedbStorageError::Engine {
            store_root: StorageRootIdentifier::JobStore,
            stage: RedbEngineFailureStage::TableAccess,
            kind: RedbEngineFailureKind::LockContention,
            phase: RedbCommitPhase::PreDurableWrite,
        }),
        unconsumed_inputs: Some(StorageUnconsumedInputs::from_single_input(
            SingleStorageUnconsumedInputParams {
                input: build_checkpoint_ticket_single_use_input(
                    SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
                ),
            },
        )),
    });
    let value_refusal_failure =
        RedbStorageFailure::without_unconsumed_inputs(RedbStorageError::TableInvariant {
            table_id: StorageTableId::Entitlements,
            violation: RedbTableInvariantViolation::PersistedErrorForbidden,
        });

    // Act
    let lifted_pre = lift_redb_storage_error(
        &deps,
        params,
        LiftRedbStorageErrorPayload {
            failure: pre_effect_failure,
        },
    );
    let lifted_refusal = value_refusal_failure.into_storage_error(None);
    let pre_downcast = lifted_pre.downcast_member_source::<RedbStorageError>();
    let refusal_downcast = lifted_refusal.downcast_member_source::<RedbStorageError>();

    // Assert
    assert_eq!(lifted_pre.member_id(), Some(StorageIdentifier::Redb));
    assert_eq!(
        lifted_pre.disposition(),
        StorageDisposition::PreEffectFailure
    );
    assert_eq!(lifted_pre.context(), Some(&ctx));
    assert_eq!(
        pre_downcast,
        Some(&RedbStorageError::Engine {
            store_root: StorageRootIdentifier::JobStore,
            stage: RedbEngineFailureStage::TableAccess,
            kind: RedbEngineFailureKind::LockContention,
            phase: RedbCommitPhase::PreDurableWrite,
        })
    );
    assert!(lifted_pre.has_unconsumed_single_use_inputs());
    let recovered = lifted_pre.into_unconsumed_inputs();
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        recovered.as_slice()[0].kind(),
        StorageSingleUseInputKind::CheckpointTicket
    );

    assert_eq!(lifted_refusal.member_id(), Some(StorageIdentifier::Redb));
    assert_eq!(
        lifted_refusal.disposition(),
        StorageDisposition::ValueRefusal
    );
    assert_eq!(lifted_refusal.context(), None);
    assert_eq!(
        refusal_downcast,
        Some(&RedbStorageError::TableInvariant {
            table_id: StorageTableId::Entitlements,
            violation: RedbTableInvariantViolation::PersistedErrorForbidden,
        })
    );
    assert!(!lifted_refusal.has_unconsumed_single_use_inputs());
} // lift_pre_custody_failure_preserves_member_source_context_and_unconsumed_inputs

/// Covers: XA-03@v2, XA-04@v4, BRANCH-LIFT-POST-CUSTODY-MEMBER-WITHOUT-RECOVERY
/// Contract: lift_redb_storage_error and RedbStorageFailure::into_storage_error lift SettledPostEffectFailure and AmbiguousInFlightFailure into StorageError with member_id Redb, matching post-custody disposition, intact RedbStorageError downcasting, and zero unconsumed inputs.
/// Arrange: one AmbiguousInFlightFailure Engine failure and one SettledPostEffectFailure CallDeadlineExceeded failure constructed via without_unconsumed_inputs.
/// Act: lift AmbiguousInFlightFailure via lift_redb_storage_error with context and lift SettledPostEffectFailure via into_storage_error without context.
/// Assert: both StorageErrors carry member_id Some(Redb), exact post-custody dispositions, exact downcasted RedbStorageError causes, and has_unconsumed_single_use_inputs() == false.
#[test]
fn lift_post_custody_failure_preserves_member_source_without_unconsumed_inputs() {
    // Arrange
    let deps = build_lift_redb_storage_error_deps(LiftRedbStorageErrorDepsOverrides::default());
    let ctx = build_storage_failure_context(StorageFailureContextOverrides::default());
    let params = build_lift_redb_storage_error_params(LiftRedbStorageErrorParamsOverrides {
        context: Some(Some(ctx.clone())),
    });
    let ambiguous_failure =
        RedbStorageFailure::without_unconsumed_inputs(RedbStorageError::Engine {
            store_root: StorageRootIdentifier::JobStore,
            stage: RedbEngineFailureStage::CommitSync,
            kind: RedbEngineFailureKind::IoFailure,
            phase: RedbCommitPhase::InFlightCommit,
        });
    let settled_failure =
        RedbStorageFailure::without_unconsumed_inputs(RedbStorageError::CallDeadlineExceeded {
            store_root: StorageRootIdentifier::JobStore,
            phase: RedbCommitPhase::PostSettlement,
            deadline_millis: 9_000,
        });

    // Act
    let lifted_ambiguous = lift_redb_storage_error(
        &deps,
        params,
        LiftRedbStorageErrorPayload {
            failure: ambiguous_failure,
        },
    );
    let lifted_settled = settled_failure.into_storage_error(None);

    // Assert
    assert_eq!(lifted_ambiguous.member_id(), Some(StorageIdentifier::Redb));
    assert_eq!(
        lifted_ambiguous.disposition(),
        StorageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(lifted_ambiguous.context(), Some(&ctx));
    assert_eq!(
        lifted_ambiguous.downcast_member_source::<RedbStorageError>(),
        Some(&RedbStorageError::Engine {
            store_root: StorageRootIdentifier::JobStore,
            stage: RedbEngineFailureStage::CommitSync,
            kind: RedbEngineFailureKind::IoFailure,
            phase: RedbCommitPhase::InFlightCommit,
        })
    );
    assert!(!lifted_ambiguous.has_unconsumed_single_use_inputs());

    assert_eq!(lifted_settled.member_id(), Some(StorageIdentifier::Redb));
    assert_eq!(
        lifted_settled.disposition(),
        StorageDisposition::SettledPostEffectFailure
    );
    assert_eq!(lifted_settled.context(), None);
    assert_eq!(
        lifted_settled.downcast_member_source::<RedbStorageError>(),
        Some(&RedbStorageError::CallDeadlineExceeded {
            store_root: StorageRootIdentifier::JobStore,
            phase: RedbCommitPhase::PostSettlement,
            deadline_millis: 9_000,
        })
    );
    assert!(!lifted_settled.has_unconsumed_single_use_inputs());
} // lift_post_custody_failure_preserves_member_source_without_unconsumed_inputs
