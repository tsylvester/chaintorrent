//! Unit tests for `StorageError::try_new`, opaque member-source downcasting, refusal-detail inspection, consuming
//! single-use input extraction, `into_parts`, secret-free diagnostics, outer equality, and thread safety.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::SingleUseDeploymentIdConstructorParamsOverrides;

use crate::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageIdentifier,
    StorageInputSlot, StorageRootIdentifier, StorageTableId,
};

use super::interface::{
    MAX_UNCONSUMED_SINGLE_USE_INPUTS, StorageDisposition, StorageError, StorageErrorCause,
    StorageErrorConstructionError, StorageErrorConstructionReason, StorageErrorParts,
    StorageRefusalDetail, StorageRefusalKind, StorageSingleUseInput, StorageUnconsumedInputs,
};
use super::mock::{
    StorageErrorConstructionErrorOverrides, StorageErrorConstructorParamsOverrides,
    StorageErrorOverrides, StorageErrorPartsOverrides, StorageFailureContextOverrides,
    SyntheticStorageMemberError, SyntheticStorageMemberErrorOverrides,
    build_boxed_storage_member_error, build_checkpoint_ticket_single_use_input,
    build_deployment_id_single_use_input, build_secret_wrapper_single_use_input,
    build_storage_error, build_storage_error_construction_error,
    build_storage_error_constructor_params, build_storage_error_parts,
    build_storage_failure_context, build_synthetic_storage_member_error,
};
use super::single_use_and_causes::single_use_input_descriptors_eq;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03, BRANCH-STORAGE-ERROR-TRY-NEW-EXCEEDS-MAX-SINGLE-USE-INPUTS, BRANCH-STORAGE-ERROR-TRY-NEW-DISPOSITION-FORBIDS-RECOVERY, BRANCH-STORAGE-ERROR-TRY-NEW-REFUSAL-KIND-FORBIDS-RECOVERY
/// Contract: StorageError::try_new refuses > 16 single-use inputs, post-custody dispositions with non-empty inputs, and ReplayedFailure or AlreadyClaimedSingleUseOutput with non-empty inputs while preserving all unconsumed single-use inputs by move.
/// Arrange: 17 single-use inputs, SettledPostEffectFailure and AmbiguousInFlightFailure with single-use inputs, and ReplayedFailure and AlreadyClaimedSingleUseOutput with single-use inputs.
/// Act: call StorageError::try_new on each invalid parameter bundle and extract preserved single-use inputs via into_unconsumed_single_use_inputs.
/// Assert: each invalid try_new call returns the whole expected StorageErrorConstructionError, Error::source downcasts to StorageErrorConstructionReason, and every preserved single-use input vector matches by constant-time equality.
#[test]
fn storage_error_try_new_refuses_invalid_recovery_or_member_attribution_and_preserves_inputs() {
    // Arrange
    let oversized_inputs: Vec<_> = (0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS)
        .map(|_| {
            build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )
        })
        .collect();
    let expected_oversized_inputs: Vec<_> = (0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS)
        .map(|_| {
            build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )
        })
        .collect();
    let expected_oversized_err =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedSingleUseInputsExceedMaximum {
                    actual_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1,
                    max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS,
                },
            ),
            unconsumed_single_use_inputs: Some(expected_oversized_inputs),
        });

    let settled_err_expected =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                    disposition: StorageDisposition::SettledPostEffectFailure,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )]),
        });
    let ambiguous_err_expected =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                    disposition: StorageDisposition::AmbiguousInFlightFailure,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides::default(),
            )]),
        });
    let replayed_err_expected =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForRefusalKind {
                    refusal_kind: StorageRefusalKind::ReplayedFailure,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )]),
        });
    let claimed_err_expected =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForRefusalKind {
                    refusal_kind: StorageRefusalKind::AlreadyClaimedSingleUseOutput,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )]),
        });

    // Act
    let oversized_res = StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: Some(StorageDisposition::ValueRefusal),
            unconsumed_single_use_inputs: Some(oversized_inputs),
            ..StorageErrorConstructorParamsOverrides::default()
        },
    ));
    let settled_res = StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: Some(StorageDisposition::SettledPostEffectFailure),
            unconsumed_single_use_inputs: Some(vec![build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )]),
            ..StorageErrorConstructorParamsOverrides::default()
        },
    ));
    let ambiguous_res = StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: Some(StorageDisposition::AmbiguousInFlightFailure),
            unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides::default(),
            )]),
            ..StorageErrorConstructorParamsOverrides::default()
        },
    ));
    let replayed_res = StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: Some(StorageDisposition::ValueRefusal),
            cause: Some(StorageErrorCause::RefusalDetail(
                StorageRefusalDetail::ReplayedFailure {
                    outcome: build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                    ),
                },
            )),
            unconsumed_single_use_inputs: Some(vec![build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )]),
            ..StorageErrorConstructorParamsOverrides::default()
        },
    ));
    let claimed_res = StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: Some(StorageDisposition::PreEffectFailure),
            cause: Some(StorageErrorCause::RefusalDetail(
                StorageRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            unconsumed_single_use_inputs: Some(vec![build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )]),
            ..StorageErrorConstructorParamsOverrides::default()
        },
    ));

    // Assert
    let oversized_err = oversized_res.expect_err("17 single-use inputs must be refused");
    assert_eq!(oversized_err, expected_oversized_err);
    assert_eq!(
        oversized_err
            .source()
            .and_then(|s| s.downcast_ref::<StorageErrorConstructionReason>()),
        Some(
            &StorageErrorConstructionReason::UnconsumedSingleUseInputsExceedMaximum {
                actual_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1,
                max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS,
            }
        )
    );
    assert_eq!(
        oversized_err.into_unconsumed_single_use_inputs().len(),
        MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1
    );

    assert_eq!(settled_res, Err(settled_err_expected));
    assert_eq!(ambiguous_res, Err(ambiguous_err_expected));
    assert_eq!(replayed_res, Err(replayed_err_expected));
    assert_eq!(claimed_res, Err(claimed_err_expected));
} // storage_error_try_new_refuses_invalid_recovery_or_member_attribution_and_preserves_inputs

/// Covers: XA-03, BRANCH-STORAGE-ERROR-TRY-NEW-VALID
/// Contract: StorageError::try_new admits valid error parameters across all four dispositions when unconsumed_single_use_inputs is empty, and up to MAX_UNCONSUMED_SINGLE_USE_INPUTS (16) under ValueRefusal and PreEffectFailure for permitted causes.
/// Arrange: zero-input errors across all four dispositions (including ReplayedFailure and AlreadyClaimedSingleUseOutput) and a 16-input ValueRefusal error on LiveLeaseConflict.
/// Act: construct each StorageError via StorageError::try_new.
/// Assert: every call returns Ok(StorageError), zero-input errors report has_unconsumed_single_use_inputs() == false, and the 16-input boundary error reports len() == 16 and has_unconsumed_single_use_inputs() == true.
#[test]
fn storage_error_try_new_admits_valid_combinations_up_to_maximum_single_use_capacity() {
    // Arrange
    let max_inputs: Vec<_> = (0..MAX_UNCONSUMED_SINGLE_USE_INPUTS)
        .map(|_| {
            build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )
        })
        .collect();

    // Act
    let disp_errors = StorageDisposition::ALL.map(|disp| {
        StorageError::try_new(build_storage_error_constructor_params(
            StorageErrorConstructorParamsOverrides {
                disposition: Some(disp),
                unconsumed_single_use_inputs: Some(Vec::new()),
                ..StorageErrorConstructorParamsOverrides::default()
            },
        ))
        .expect("empty single-use inputs valid for every disposition")
    });
    let replayed_zero_inputs = StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: Some(StorageDisposition::ValueRefusal),
            cause: Some(StorageErrorCause::RefusalDetail(
                StorageRefusalDetail::ReplayedFailure {
                    outcome: build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                    ),
                },
            )),
            unconsumed_single_use_inputs: Some(Vec::new()),
            ..StorageErrorConstructorParamsOverrides::default()
        },
    ))
    .expect("ReplayedFailure with zero single-use inputs is admitted");
    let max_input_err = StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: Some(StorageDisposition::ValueRefusal),
            cause: Some(StorageErrorCause::RefusalDetail(
                StorageRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_single_use_inputs: Some(max_inputs),
            ..StorageErrorConstructorParamsOverrides::default()
        },
    ))
    .expect("16 single-use inputs under ValueRefusal LiveLeaseConflict are admitted");

    // Assert
    for (idx, err) in disp_errors.iter().enumerate() {
        assert_eq!(err.disposition(), StorageDisposition::ALL[idx]);
        assert!(!err.has_unconsumed_single_use_inputs());
        assert_eq!(err.unconsumed_single_use_inputs().len(), 0);
    }
    assert_eq!(
        replayed_zero_inputs.refusal_kind(),
        Some(StorageRefusalKind::ReplayedFailure)
    );
    assert!(!replayed_zero_inputs.has_unconsumed_single_use_inputs());
    assert!(max_input_err.has_unconsumed_single_use_inputs());
    assert_eq!(
        max_input_err.unconsumed_single_use_inputs().len(),
        MAX_UNCONSUMED_SINGLE_USE_INPUTS
    );
} // storage_error_try_new_admits_valid_combinations_up_to_maximum_single_use_capacity

/// Covers: XA-03, BRANCH-STORAGE-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST, BRANCH-STORAGE-ERROR-INSPECT-REFUSAL-DETAIL
/// Contract: StorageError borrows and downcasts opaque member errors on MemberSource while returning None member_id, None source, and None downcast on RefusalDetail.
/// Arrange: one MemberSource StorageError wrapping SyntheticStorageMemberError, one RefusalDetail StorageError with context metadata, and one RefusalDetail StorageError with None context.
/// Act: inspect disposition, cause, member_id, refusal_detail, refusal_kind, member_source, downcast_member_source (for matching and mismatched types), Error::source, context, unconsumed_inputs, unconsumed_single_use_inputs, and has_unconsumed_single_use_inputs.
/// Assert: MemberSource exposes Some(Redb), None refusal detail/kind, matching typed downcast and Error::source downcast, and None for mismatched downcast types; RefusalDetail exposes Some(detail/kind) and None member_id/member_source/downcast/Error::source.
#[test]
fn storage_error_inspects_member_sources_downcasts_and_projects_refusal_details() {
    // Arrange
    assert_send_sync_static::<StorageError>();
    assert_send_sync_static::<StorageErrorCause>();
    assert_send_sync_static::<StorageSingleUseInput>();
    assert_send_sync_static::<StorageUnconsumedInputs>();
    assert_send_sync_static::<StorageErrorConstructionReason>();
    assert_send_sync_static::<StorageErrorConstructionError>();
    assert_send_sync_static::<SyntheticStorageMemberError>();

    let expected_member_err =
        build_synthetic_storage_member_error(SyntheticStorageMemberErrorOverrides {
            table_id: Some(StorageTableId::Entitlements),
            detail: Some(String::from("write conflict on entitlements B-tree")),
            ..SyntheticStorageMemberErrorOverrides::default()
        });
    let ctx = build_storage_failure_context(StorageFailureContextOverrides::default());
    let member_error = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        cause: Some(StorageErrorCause::MemberSource {
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_member_err.clone()),
        }),
        context: Some(Some(ctx.clone())),
        unconsumed_single_use_inputs: Some(vec![build_checkpoint_ticket_single_use_input(
            SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
        )]),
    });

    let expected_detail = StorageRefusalDetail::ReceiptFormRefusal {
        expected_slot: StorageInputSlot::CheckpointRequestSlot,
    };
    let refusal_with_ctx = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::ValueRefusal),
        cause: Some(StorageErrorCause::RefusalDetail(expected_detail.clone())),
        context: Some(Some(ctx.clone())),
        unconsumed_single_use_inputs: Some(Vec::new()),
    });
    let refusal_no_ctx = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::ValueRefusal),
        cause: Some(StorageErrorCause::RefusalDetail(
            StorageRefusalDetail::KeyPayloadMismatch,
        )),
        context: Some(None),
        unconsumed_single_use_inputs: Some(Vec::new()),
    });

    // Act
    let downcast_hit = member_error.downcast_member_source::<SyntheticStorageMemberError>();
    let downcast_miss = member_error.downcast_member_source::<StorageErrorConstructionReason>();
    let std_source_hit = member_error
        .source()
        .and_then(|s| s.downcast_ref::<SyntheticStorageMemberError>());

    // Assert
    assert_eq!(
        member_error.disposition(),
        StorageDisposition::PreEffectFailure
    );
    assert_eq!(member_error.member_id(), Some(StorageIdentifier::Redb));
    assert_eq!(member_error.refusal_detail(), None);
    assert_eq!(member_error.refusal_kind(), None);
    assert!(member_error.member_source().is_some());
    assert_eq!(downcast_hit, Some(&expected_member_err));
    assert_eq!(std_source_hit, Some(&expected_member_err));
    assert_eq!(downcast_miss, None);
    assert_eq!(member_error.context(), Some(&ctx));
    assert!(member_error.has_unconsumed_single_use_inputs());
    assert_eq!(member_error.unconsumed_inputs().len(), 1);
    assert_eq!(member_error.unconsumed_single_use_inputs().len(), 1);
    assert_eq!(
        member_error.cause(),
        &StorageErrorCause::MemberSource {
            member_id: StorageIdentifier::Redb,
            source: build_boxed_storage_member_error(
                SyntheticStorageMemberErrorOverrides::default(),
            ),
        }
    );

    assert_eq!(
        refusal_with_ctx.disposition(),
        StorageDisposition::ValueRefusal
    );
    assert_eq!(refusal_with_ctx.member_id(), None);
    assert_eq!(refusal_with_ctx.refusal_detail(), Some(&expected_detail));
    assert_eq!(
        refusal_with_ctx.refusal_kind(),
        Some(StorageRefusalKind::ReceiptFormRefusal)
    );
    assert!(refusal_with_ctx.member_source().is_none());
    assert_eq!(
        refusal_with_ctx.downcast_member_source::<SyntheticStorageMemberError>(),
        None
    );
    assert!(refusal_with_ctx.source().is_none());
    assert_eq!(refusal_with_ctx.context(), Some(&ctx));
    assert!(refusal_with_ctx.unconsumed_inputs().is_empty());
    assert!(!refusal_with_ctx.has_unconsumed_single_use_inputs());

    assert_eq!(refusal_no_ctx.member_id(), None);
    assert_eq!(refusal_no_ctx.context(), None);
    assert_eq!(
        refusal_no_ctx.refusal_kind(),
        Some(StorageRefusalKind::KeyPayloadMismatch)
    );
    assert!(refusal_no_ctx.source().is_none());
} // storage_error_inspects_member_sources_downcasts_and_projects_refusal_details

/// Covers: XA-03, BRANCH-STORAGE-ERROR-CONSUMING-SINGLE-USE-EXTRACTION, BRANCH-STORAGE-ERROR-DESCRIPTOR-ONLY-DEBUG-AND-DISPLAY, BRANCH-STORAGE-ERROR-OUTER-EQUALITY
/// Contract: StorageError moves out single-use inputs via into_unconsumed_single_use_inputs and into_parts without cloning, formats descriptor-only Debug and Display diagnostics with zero raw secret bytes, and implements outer PartialEq excluding opaque member sources while comparing single-use recovery slots.
/// Arrange: PreEffectFailure StorageError instances carrying secret-wrapped single-use inputs with ASCII secret sentinels, distinct opaque member errors, and divergent dispositions, contexts, and payloads.
/// Act: format Debug and Display, evaluate PartialEq::eq across matching and divergent error pairs, consume one error via into_unconsumed_single_use_inputs (committing the recovered SingleUseWrapper), and consume another via into_parts.
/// Assert: Debug and Display contain disposition, cause, context, and closed descriptor names while omitting secret sentinel bytes; outer equality ignores differing opaque member error payloads and detects disposition, cause, context, and single-use input differences; consuming extractors yield intact move-only single-use wrappers and full StorageErrorParts.
#[test]
fn storage_error_extracts_single_use_inputs_formats_secret_free_and_compares_outer_equality() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let sentinel_bytes = b"STORAGE_ERR_SECRET_SENTINEL_32B!".to_vec();
    let ctx_a = build_storage_failure_context(StorageFailureContextOverrides::default());
    let ctx_b = build_storage_failure_context(StorageFailureContextOverrides {
        store_root: Some(Some(StorageRootIdentifier::PlaintextCas)),
        ..StorageFailureContextOverrides::default()
    });

    let err_a1 = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        cause: Some(StorageErrorCause::MemberSource {
            member_id: StorageIdentifier::Redb,
            source: build_boxed_storage_member_error(SyntheticStorageMemberErrorOverrides {
                detail: Some(String::from("first opaque adapter instance")),
                ..SyntheticStorageMemberErrorOverrides::default()
            }),
        }),
        context: Some(Some(ctx_a.clone())),
        unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_bytes.clone()),
            },
        )]),
    });
    let err_a2_distinct_opaque = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        cause: Some(StorageErrorCause::MemberSource {
            member_id: StorageIdentifier::Redb,
            source: build_boxed_storage_member_error(SyntheticStorageMemberErrorOverrides {
                table_id: Some(StorageTableId::Health),
                detail: Some(String::from("second distinct opaque adapter instance")),
                ..SyntheticStorageMemberErrorOverrides::default()
            }),
        }),
        context: Some(Some(ctx_a.clone())),
        unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_bytes.clone()),
            },
        )]),
    });
    let err_diff_disp = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::ValueRefusal),
        context: Some(Some(ctx_a.clone())),
        unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_bytes.clone()),
            },
        )]),
        ..StorageErrorOverrides::default()
    });
    let err_diff_ctx = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        context: Some(Some(ctx_b)),
        unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_bytes.clone()),
            },
        )]),
        ..StorageErrorOverrides::default()
    });
    let err_diff_secret_bytes = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        context: Some(Some(ctx_a.clone())),
        unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"DIFFERENT_SECRET_BYTES_32_MARKER".to_vec()),
            },
        )]),
        ..StorageErrorOverrides::default()
    });

    let expected_parts: StorageErrorParts = build_storage_error_parts(StorageErrorPartsOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        context: Some(Some(ctx_a)),
        unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_bytes),
            },
        )]),
        ..StorageErrorPartsOverrides::default()
    });

    // Act
    let debug_text = format!("{err_a1:?}");
    let display_text = err_a1.to_string();
    let same_outer_eq = err_a1 == err_a2_distinct_opaque;
    let diff_disp_eq = err_a1 == err_diff_disp;
    let diff_ctx_eq = err_a1 == err_diff_ctx;
    let diff_secret_ct_eq = err_a1 == err_diff_secret_bytes;
    let same_descriptor_non_test_eq = single_use_input_descriptors_eq(
        err_a1.unconsumed_single_use_inputs(),
        err_diff_secret_bytes.unconsumed_single_use_inputs(),
    );

    let mut recovered_inputs = err_a1.into_unconsumed_single_use_inputs();
    let actual_parts = err_a2_distinct_opaque.into_parts();

    // Assert
    assert!(debug_text.contains("pre_effect_failure"));
    assert!(debug_text.contains("WrappingKey"));
    assert!(!debug_text.contains("STORAGE_ERR_SECRET_SENTINEL"));
    assert!(display_text.contains("pre_effect_failure"));
    assert!(display_text.contains("redb"));
    assert!(display_text.contains("wrapping_key"));
    assert!(!display_text.contains("STORAGE_ERR_SECRET_SENTINEL"));

    assert!(same_outer_eq);
    assert!(!diff_disp_eq);
    assert!(!diff_ctx_eq);
    assert!(!diff_secret_ct_eq);
    assert!(same_descriptor_non_test_eq);

    assert_eq!(recovered_inputs.len(), 1);
    match recovered_inputs.pop().expect("one recovered input") {
        StorageSingleUseInput::BoundaryWrapper(wrapper) => {
            let receipt = wrapper
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                })
                .expect("recovered move-only wrapper remains unconsumed and committable");
            assert_eq!(
                receipt.commit_mode,
                SingleUseCommitMode::DurableStoreCustody
            );
        }
        StorageSingleUseInput::CheckpointTicket(_) | StorageSingleUseInput::DeploymentId(_) => {
            panic!("expected recovered BoundaryWrapper single-use input");
        }
    }

    assert_eq!(actual_parts, expected_parts);
    let recovered_carrier = err_diff_disp.into_unconsumed_inputs();
    assert_eq!(recovered_carrier.len(), 1);
} // storage_error_extracts_single_use_inputs_formats_secret_free_and_compares_outer_equality
