//! Unit tests covering `RedirectInput` receipt decoding, composite fingerprinting, and `RedirectExecutionPayload`.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyPrimitiveError, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper,
};

use super::input_output_and_fingerprint::checked_transcript_addition;
use super::{
    RedirectBackupSnapshotConstructorParamsOverrides, RedirectBackupSnapshotFormOverrides,
    RedirectConsentInput, RedirectConsentSlotForm, RedirectDeclarationError,
    RedirectExecutionPayloadOverrides, RedirectInputOverrides, RedirectInputReceiptParamsOverrides,
    RedirectInputSlotFormsOverrides, RedirectInvocationEnvelope,
    RedirectLoopbackPortConstructorParamsOverrides, RedirectOperationKind,
    RedirectPresenceNonceLengthParamsOverrides, RedirectScopeFormOverrides,
    RedirectScopedBindingForm, RedirectSnapshotLifecycleState, build_redirect_backup_snapshot,
    build_redirect_backup_snapshot_form, build_redirect_execution_payload, build_redirect_input,
    build_redirect_input_fingerprint_params, build_redirect_input_receipt_params,
    build_redirect_input_slot_forms, build_redirect_loopback_port,
    build_redirect_presence_nonce_length, build_redirect_scope_form,
};

/// Covers: SI-07, IC-06, BRANCH-INPUT-SLOT-FORMS-VALID, BRANCH-INPUT-RECEIPT-VALID
/// Contract: RedirectInput::input_slot_forms and decode_receipt validate all slots by shared reference, redact raw nonce bytes in RedirectValidatedInputView Debug, and preserve single-use presence tokens intact for move recovery.
/// Arrange: valid BackupAndApply input with PresenceConfirmed marker "VIEW_RAW_NONCE_MARKER_32_BYTES!!", expected recovered SingleUseWrapper, and valid FinalizeRedirect input with SagaGoverned consent and ProvisionalApplied prior snapshot.
/// Act: call input_slot_forms and decode_receipt on both inputs, format RedirectValidatedInputView via Debug, and recover single-use consent from the apply input.
/// Assert: both succeed with exact slot forms and decoded views, RedirectValidatedInputView Debug omits raw marker bytes while reporting byte length, and the recovered SingleUseWrapper equals the expected wrapper in constant time.
#[test]
fn redirect_input_slot_forms_and_receipt_decode_succeed_without_consuming_consent() {
    // Arrange
    let raw_marker = b"VIEW_RAW_NONCE_MARKER_32_BYTES!!";
    let nonce_len_32 =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(32),
        });
    let apply_input = build_redirect_input(RedirectInputOverrides {
        consent: Some(RedirectConsentInput::PresenceConfirmed {
            presence_nonce: build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
                    material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
                },
            ),
        }),
        ..Default::default()
    });
    let expected_apply_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
            material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
        });
    let apply_params = build_redirect_input_receipt_params(Default::default());

    let prior_snap = build_redirect_backup_snapshot(Default::default());
    let finalize_input = build_redirect_input(RedirectInputOverrides {
        consent: Some(RedirectConsentInput::SagaGoverned),
        prior_snapshot: Some(Some(prior_snap.clone())),
        ..Default::default()
    });
    let finalize_params =
        build_redirect_input_receipt_params(RedirectInputReceiptParamsOverrides {
            operation: Some(RedirectOperationKind::FinalizeRedirect),
            ..Default::default()
        });

    // Act
    let apply_slots = apply_input
        .input_slot_forms()
        .expect("valid apply slot forms");
    let (apply_nonce_bytes, view_debug) = {
        let view = apply_input
            .decode_receipt(apply_params)
            .expect("valid apply input decodes");
        assert!(view.directory_root.is_some());
        assert!(view.prior_snapshot.is_none());
        let debug_text = format!("{view:?}");
        let borrowed = view
            .presence_nonce_bytes
            .expect("presence bytes borrowed")
            .to_vec();
        (borrowed, debug_text)
    };
    let recovered_nonce = apply_input.into_unconsumed_single_use();

    let finalize_slots = finalize_input
        .input_slot_forms()
        .expect("valid finalize slot forms");
    let finalize_view = finalize_input
        .decode_receipt(finalize_params)
        .expect("valid finalize input decodes");

    // Assert
    assert_eq!(apply_slots, apply_params.expected_slot_forms);
    assert_eq!(apply_nonce_bytes.as_slice(), raw_marker);
    assert!(!view_debug.contains("VIEW_RAW_NONCE_MARKER"));
    assert!(view_debug.contains("presence_nonce_byte_length: Some(32)"));
    assert_eq!(recovered_nonce, Some(expected_apply_nonce));
    assert_eq!(finalize_slots, finalize_params.expected_slot_forms);
    assert!(finalize_view.presence_nonce_bytes.is_none());
    assert_eq!(
        finalize_view
            .prior_snapshot
            .expect("prior snapshot view present")
            .form,
        prior_snap.form()
    );
} // redirect_input_slot_forms_and_receipt_decode_succeed_without_consuming_consent

/// Covers: SI-07, IC-06, BRANCH-INPUT-SLOT-FORMS-AND-PRE-COMMIT-RECEIPT-REFUSAL
/// Contract: RedirectInput::decode_receipt refuses scope mismatch, loopback mismatch, disallowed consent, unexpected apply prior snapshot, missing transition prior snapshot, and disallowed prior lifecycle states while keeping single-use consent unconsumed.
/// Arrange: valid presence-confirmed input carrying an explicit 32-byte nonce tested against each mismatch and transition-precondition failure case.
/// Act: call decode_receipt for each invalid case and extract the unconsumed single-use token afterwards.
/// Assert: every refusal returns its exact RedirectDeclarationError variant and into_unconsumed_single_use recovers the exact SingleUseWrapper in constant time.
#[test]
fn redirect_input_pre_commit_refusals_return_exact_errors_and_preserve_single_use() {
    // Arrange
    let nonce_len_32 =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(32),
        });
    let input = build_redirect_input(RedirectInputOverrides {
        consent: Some(RedirectConsentInput::PresenceConfirmed {
            presence_nonce: build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
                    material: Some(SingleUseMaterial::Public(vec![0x5A_u8; 32])),
                },
            ),
        }),
        ..Default::default()
    });
    let expected_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
            material: Some(SingleUseMaterial::Public(vec![0x5A_u8; 32])),
        });
    let alt_scope = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        ..Default::default()
    });
    let alt_port = build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides {
        port: Some(9_001),
    });

    // Act: scope mismatch, port mismatch, disallowed consent (PresenceConfirmed on FinalizeRedirect), missing prior snapshot
    let scope_err = input
        .decode_receipt(build_redirect_input_receipt_params(
            RedirectInputReceiptParamsOverrides {
                expected_slot_forms: Some(build_redirect_input_slot_forms(
                    RedirectInputSlotFormsOverrides {
                        scope_target: Some(alt_scope),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ))
        .err();
    let port_err = input
        .decode_receipt(build_redirect_input_receipt_params(
            RedirectInputReceiptParamsOverrides {
                expected_loopback_port: Some(alt_port),
                ..Default::default()
            },
        ))
        .err();
    let consent_disallowed_err = input
        .decode_receipt(build_redirect_input_receipt_params(
            RedirectInputReceiptParamsOverrides {
                operation: Some(RedirectOperationKind::FinalizeRedirect),
                expected_slot_forms: Some(build_redirect_input_slot_forms(
                    RedirectInputSlotFormsOverrides {
                        consent_nonce: Some(RedirectConsentSlotForm::PresenceConfirmed {
                            nonce_length: build_redirect_presence_nonce_length(Default::default()),
                        }),
                        prior_snapshot: Some(Some(build_redirect_backup_snapshot_form(
                            Default::default(),
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ))
        .err();
    let missing_prior_err = input
        .decode_receipt(build_redirect_input_receipt_params(
            RedirectInputReceiptParamsOverrides {
                operation: Some(RedirectOperationKind::CompensateRestore),
                ..Default::default()
            },
        ))
        .err();
    let recovered = input.into_unconsumed_single_use();

    // Unexpected prior snapshot on BackupAndApply
    let unexpected_apply_input = build_redirect_input(RedirectInputOverrides {
        prior_snapshot: Some(Some(build_redirect_backup_snapshot(Default::default()))),
        ..Default::default()
    });
    let unexpected_apply_err = unexpected_apply_input
        .decode_receipt(build_redirect_input_receipt_params(Default::default()));

    // Disallowed prior lifecycle state (CompensatedRestored on CompensateRestore; FinalizedActive on FinalizeRedirect)
    let compensated_form =
        build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
            lifecycle_state: Some(RedirectSnapshotLifecycleState::CompensatedRestored),
            ..Default::default()
        });
    let compensated_input = build_redirect_input(RedirectInputOverrides {
        prior_snapshot: Some(Some(build_redirect_backup_snapshot(
            RedirectBackupSnapshotConstructorParamsOverrides {
                form: Some(compensated_form),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let compensated_restore_err = compensated_input.decode_receipt(
        build_redirect_input_receipt_params(RedirectInputReceiptParamsOverrides {
            operation: Some(RedirectOperationKind::CompensateRestore),
            expected_slot_forms: Some(build_redirect_input_slot_forms(
                RedirectInputSlotFormsOverrides {
                    prior_snapshot: Some(Some(compensated_form)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    );

    let finalized_form = build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
        lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
        ..Default::default()
    });
    let finalized_input = build_redirect_input(RedirectInputOverrides {
        consent: Some(RedirectConsentInput::SagaGoverned),
        prior_snapshot: Some(Some(build_redirect_backup_snapshot(
            RedirectBackupSnapshotConstructorParamsOverrides {
                form: Some(finalized_form),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let finalized_finalize_err = finalized_input.decode_receipt(
        build_redirect_input_receipt_params(RedirectInputReceiptParamsOverrides {
            operation: Some(RedirectOperationKind::FinalizeRedirect),
            expected_slot_forms: Some(build_redirect_input_slot_forms(
                RedirectInputSlotFormsOverrides {
                    consent_nonce: Some(RedirectConsentSlotForm::SagaGoverned),
                    prior_snapshot: Some(Some(finalized_form)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        scope_err,
        Some(RedirectDeclarationError::ScopeFormMismatch {
            expected_form: alt_scope,
            actual_form: build_redirect_scope_form(Default::default()),
        })
    );
    assert_eq!(
        port_err,
        Some(RedirectDeclarationError::LoopbackPortMismatch {
            expected_port: alt_port,
            actual_port: build_redirect_loopback_port(Default::default()),
        })
    );
    assert_eq!(
        consent_disallowed_err,
        Some(
            RedirectDeclarationError::ConsentFormDisallowedForOperation {
                operation: RedirectOperationKind::FinalizeRedirect,
                consent_form: RedirectConsentSlotForm::PresenceConfirmed {
                    nonce_length: build_redirect_presence_nonce_length(Default::default()),
                },
            }
        )
    );
    assert_eq!(
        missing_prior_err,
        Some(
            RedirectDeclarationError::MissingPriorSnapshotForTransition {
                operation: RedirectOperationKind::CompensateRestore,
            }
        )
    );
    assert_eq!(recovered, Some(expected_nonce));
    assert_eq!(
        unexpected_apply_err,
        Err(RedirectDeclarationError::UnexpectedPriorSnapshotForApply)
    );
    assert_eq!(
        compensated_restore_err,
        Err(
            RedirectDeclarationError::InvalidPriorSnapshotLifecycleForOperation {
                operation: RedirectOperationKind::CompensateRestore,
                lifecycle_state: RedirectSnapshotLifecycleState::CompensatedRestored,
            }
        )
    );
    assert_eq!(
        finalized_finalize_err,
        Err(
            RedirectDeclarationError::InvalidPriorSnapshotLifecycleForOperation {
                operation: RedirectOperationKind::FinalizeRedirect,
                lifecycle_state: RedirectSnapshotLifecycleState::FinalizedActive,
            }
        )
    );
} // redirect_input_pre_commit_refusals_return_exact_errors_and_preserve_single_use

/// Covers: SI-07, IC-06, BRANCH-INPUT-FINGERPRINT-COMPUTATION
/// Contract: RedirectInput::compute_input_fingerprint computes deterministic domain-separated InputFingerprints without consuming consent, distinguishes distinct context/consent/port inputs, surfaces upstream key errors, and returns TranscriptLengthOverflow on checked arithmetic overflow.
/// Arrange: PresenceConfirmed and SagaGoverned RedirectInput instances, expected recovered SingleUseWrapper, valid digest key, empty digest key, and usize::MAX checked-add input.
/// Act: compute fingerprints across identical and varied inputs, attempt empty digest key, recover single-use consent, and test checked_transcript_addition overflow.
/// Assert: identical calls match, varied context/consent diverge, empty key returns SingleUseWrapper(SecretWrapper(EmptyDigestKey)) on presence input and IdempotencyPrimitive(EmptyFingerprintDigestKey) on saga input, consent recovers equal in constant time, and overflow returns TranscriptLengthOverflow.
#[test]
fn input_fingerprint_is_deterministic_injective_non_consuming_and_checked() {
    // Arrange
    let nonce_len_32 =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(32),
        });
    let presence_input = build_redirect_input(RedirectInputOverrides {
        consent: Some(RedirectConsentInput::PresenceConfirmed {
            presence_nonce: build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
                    material: Some(SingleUseMaterial::Public(vec![0x3C_u8; 32])),
                },
            ),
        }),
        ..Default::default()
    });
    let expected_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
            material: Some(SingleUseMaterial::Public(vec![0x3C_u8; 32])),
        });
    let saga_input = build_redirect_input(RedirectInputOverrides {
        consent: Some(RedirectConsentInput::SagaGoverned),
        prior_snapshot: Some(Some(build_redirect_backup_snapshot(Default::default()))),
        ..Default::default()
    });
    let key = b"redirect-port-test-kmac-key-01";
    let params_a = build_redirect_input_fingerprint_params(key, b"ctx-a", Default::default());
    let params_b = build_redirect_input_fingerprint_params(key, b"ctx-b", Default::default());
    let empty_key_params =
        build_redirect_input_fingerprint_params(b"", b"ctx-a", Default::default());

    // Act
    let fp_a1 = presence_input
        .compute_input_fingerprint(params_a)
        .expect("presence fingerprint succeeds");
    let fp_a2 = presence_input
        .compute_input_fingerprint(params_a)
        .expect("repeated presence fingerprint succeeds");
    let fp_b = presence_input
        .compute_input_fingerprint(params_b)
        .expect("altered context fingerprint succeeds");
    let fp_saga = saga_input
        .compute_input_fingerprint(params_a)
        .expect("saga fingerprint succeeds");
    let presence_empty_key_err = presence_input.compute_input_fingerprint(empty_key_params);
    let saga_empty_key_err = saga_input.compute_input_fingerprint(empty_key_params);
    let recovered = presence_input.into_unconsumed_single_use();
    let overflow_err = checked_transcript_addition(usize::MAX, 1);

    // Assert
    assert_eq!(fp_a1, fp_a2);
    assert_ne!(fp_a1, fp_b);
    assert_ne!(fp_a1, fp_saga);
    assert_eq!(
        presence_empty_key_err,
        Err(RedirectDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        saga_empty_key_err,
        Err(RedirectDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        ))
    );
    assert_eq!(recovered, Some(expected_nonce));
    assert_eq!(
        overflow_err,
        Err(RedirectDeclarationError::TranscriptLengthOverflow)
    );
} // input_fingerprint_is_deterministic_injective_non_consuming_and_checked

/// Covers: IC-06, BRANCH-EXECUTION-PAYLOAD-SCOPE-AND-SINGLE-USE-RECOVERY
/// Contract: RedirectExecutionPayload::validate_scope_for_operation enforces ExecutionIdempotencyScopeKind per operation, compares under test-only PartialEq/Eq, and into_unconsumed_single_use recovers the exact SingleUseWrapper on Fresh PresenceConfirmed and None on SagaGoverned or ResumeByKey.
/// Arrange: Fresh PresenceConfirmed payload under StageExecution with an explicit 32-byte nonce, an equal Fresh PresenceConfirmed payload, Fresh SagaGoverned payload, and ResumeByKey payload under SagaFinalizer.
/// Act: evaluate PartialEq comparisons, validate_scope_for_operation, and into_unconsumed_single_use across the payloads.
/// Assert: equal payloads compare equal and distinct envelopes compare unequal, compatible scopes succeed, incompatible scopes return ExecutionScopeDisallowedForOperation, and single-use extraction returns Some(expected_nonce) on Fresh PresenceConfirmed and None otherwise.
#[test]
fn execution_payload_validates_operation_scope_and_recovers_single_use() {
    // Arrange
    let nonce_len_32 =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(32),
        });
    let fresh_presence = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
                            material: Some(SingleUseMaterial::Public(vec![0x6B_u8; 32])),
                        },
                    ),
                }),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let fresh_presence_equal =
        build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
            envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
                build_redirect_input(RedirectInputOverrides {
                    consent: Some(RedirectConsentInput::PresenceConfirmed {
                        presence_nonce: build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    nonce_len_32.into_single_use_form_descriptor(),
                                ),
                                material: Some(SingleUseMaterial::Public(vec![0x6B_u8; 32])),
                            },
                        ),
                    }),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });
    let expected_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
            material: Some(SingleUseMaterial::Public(vec![0x6B_u8; 32])),
        });
    let fresh_saga = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::SagaGoverned),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let resume_finalizer = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            },
        )),
        envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
    });

    // Act
    let eq_same = fresh_presence == fresh_presence_equal;
    let eq_diff_saga = fresh_presence == fresh_saga;
    let eq_diff_resume = fresh_presence == resume_finalizer;
    let apply_ok =
        fresh_presence.validate_scope_for_operation(RedirectOperationKind::BackupAndApply);
    let apply_disallowed =
        fresh_presence.validate_scope_for_operation(RedirectOperationKind::FinalizeRedirect);
    let resume_finalize_ok =
        resume_finalizer.validate_scope_for_operation(RedirectOperationKind::FinalizeRedirect);
    let resume_apply_disallowed =
        resume_finalizer.validate_scope_for_operation(RedirectOperationKind::BackupAndApply);
    let recovered_presence = fresh_presence.into_unconsumed_single_use();
    let recovered_saga = fresh_saga.into_unconsumed_single_use();
    let recovered_resume = resume_finalizer.into_unconsumed_single_use();

    // Assert
    assert!(eq_same);
    assert!(!eq_diff_saga);
    assert!(!eq_diff_resume);
    assert_eq!(apply_ok, Ok(ExecutionIdempotencyScopeKind::StageExecution));
    assert_eq!(
        apply_disallowed,
        Err(
            RedirectDeclarationError::ExecutionScopeDisallowedForOperation {
                operation: RedirectOperationKind::FinalizeRedirect,
                scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            }
        )
    );
    assert_eq!(
        resume_finalize_ok,
        Ok(ExecutionIdempotencyScopeKind::SagaFinalizer)
    );
    assert_eq!(
        resume_apply_disallowed,
        Err(
            RedirectDeclarationError::ExecutionScopeDisallowedForOperation {
                operation: RedirectOperationKind::BackupAndApply,
                scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            }
        )
    );
    assert_eq!(recovered_presence, Some(expected_nonce));
    assert_eq!(recovered_saga, None);
    assert_eq!(recovered_resume, None);
} // execution_payload_validates_operation_scope_and_recovers_single_use
