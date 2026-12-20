//! Unit tests for outer-edge fault states, pre-custody receipt/confinement refusal, deadline/fencing overflow, key-payload mismatch, corrupted retained version, and post-commit fault injection on [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};

use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParamsOverrides, InputFingerprintRecord,
    InputFingerprintSlotConstructorParamsOverrides, SingleSlotInputFingerprintParams,
    build_idempotency_namespace, build_idempotency_outcome_record,
    build_idempotency_store_plan_params, build_input_fingerprint_record,
    build_input_fingerprint_slot, build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, IdempotencyStoreRefusalDetail,
    IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContextOverrides,
    OperationScopedReceiptSlot, ReceiptFormRefusalContext, RecoveredSingleUseInputs,
    ScopedReceiptFormRefusalParams, build_idempotency_store_error,
    build_key_payload_mismatch_context,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayloadOverrides, IdempotencyStorePortParamsOverrides,
    ResumeStageByKeyRequestOverrides, SettleStageOutcomeRequestOverrides,
    StageLeaseAcquisitionDecision, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_idempotency_store_port_params,
    build_resume_stage_by_key_request, build_settle_stage_outcome_request,
};

use super::test::invoke_substitute;
use super::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    TransitionSubstituteStateParamsOverrides, TransitionSubstituteStatePayloadOverrides,
    UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG, build_idempotency_store_port_substitute,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
    build_transition_substitute_state_params, build_transition_substitute_state_payload,
};

struct PreCustodyRefusalCase {
    case_name: &'static str,
    branch_tag: &'static str,
    substitute: super::IdempotencyStorePortSubstitute,
    params: crate::port::IdempotencyStorePortParams,
    payload: crate::port::IdempotencyStorePayload,
    expected_err: IdempotencyStoreError,
    expected_member_err: Option<IdempotencyStoreSubstituteMemberError>,
    expected_recovered: RecoveredSingleUseInputs,
}

/// Covers: XA-03@v2, BRANCH-INVOKE-OUTER-PRE-CUSTODY-UNAVAILABLE, BRANCH-INVOKE-OUTER-PRE-CUSTODY-VALUE-REJECTED, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL@v2, BRANCH-INVOKE-DEADLINE-OR-FENCING-OVERFLOW
/// Contract: pre-custody outer-edge faults, namespace confinement mismatches, and timestamp deadline overflows refuse without mutating store tables, match their whole expected outer and member errors, and recover all unconsumed single-use slots by move in constant time.
/// Arrange: four pre-custody refusal cases covering PreCustodyUnavailable, PreCustodyValueRejected, confined cross-namespace HolderNamespace refusal, and u64 deadline overflow TimingWindow refusal, each carrying one secret SingleUseCustodySlot.
/// Act: invoke IIdempotencyStorePort::invoke for each case, split unconsumed single-use inputs, and inspect the store snapshot.
/// Assert: each case equals its whole expected outer IdempotencyStoreError, downcasts its expected member error where applicable, recovers its SingleUseCustodySlot in constant time, and leaves 0 stage records and 0 active encrypted slots.
#[test]
fn outer_and_intake_pre_custody_refusals_recover_single_use_slots()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let offline_err = IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
    };
    let policy_err = IdempotencyStoreSubstituteMemberError::AdapterPolicyRejected {
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
    };
    let allowed_ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("holder.allowed".to_owned()),
    });
    let intruder_ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("holder.intruder".to_owned()),
    });
    let overflow_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        issued_at_unix_millis: Some(18_446_744_073_709_551_505_u64),
        ..Default::default()
    });
    let cases = [
        PreCustodyRefusalCase {
            case_name: "outer_pre_custody_unavailable",
            branch_tag: "BRANCH-INVOKE-OUTER-PRE-CUSTODY-UNAVAILABLE",
            substitute: build_idempotency_store_port_substitute(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    initial_state: Some(IdempotencyStoreSubstituteState::PreCustodyUnavailable),
                    ..Default::default()
                },
            ),
            params: build_idempotency_store_port_params(Default::default()),
            payload: build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                            Default::default(),
                        )]),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_err: build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(offline_err))),
                ..Default::default()
            }),
            expected_member_err: Some(offline_err),
            expected_recovered: RecoveredSingleUseInputs::from_custody_slots(vec![
                build_single_use_custody_slot(Default::default()),
            ]),
        },
        PreCustodyRefusalCase {
            case_name: "outer_pre_custody_value_rejected",
            branch_tag: "BRANCH-INVOKE-OUTER-PRE-CUSTODY-VALUE-REJECTED",
            substitute: build_idempotency_store_port_substitute(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    initial_state: Some(IdempotencyStoreSubstituteState::PreCustodyValueRejected),
                    ..Default::default()
                },
            ),
            params: build_idempotency_store_port_params(Default::default()),
            payload: build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                            Default::default(),
                        )]),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_err: build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(policy_err))),
                ..Default::default()
            }),
            expected_member_err: Some(policy_err),
            expected_recovered: RecoveredSingleUseInputs::from_custody_slots(vec![
                build_single_use_custody_slot(Default::default()),
            ]),
        },
        PreCustodyRefusalCase {
            case_name: "confined_cross_namespace_refusal",
            branch_tag: "BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL@v2",
            substitute: build_idempotency_store_port_substitute(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    confined_namespace: Some(Some(allowed_ns)),
                    ..Default::default()
                },
            ),
            params: build_idempotency_store_port_params(IdempotencyStorePortParamsOverrides {
                plan_params: Some(build_idempotency_store_plan_params(
                    IdempotencyStorePlanParamsOverrides {
                        namespace: Some(intruder_ns),
                        ..Default::default()
                    },
                )),
            }),
            payload: build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                            Default::default(),
                        )]),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_err: build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                cause: Some(IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
                        ReceiptFormRefusalContext::from_scoped_slot(
                            ScopedReceiptFormRefusalParams {
                                target: OperationScopedReceiptSlot::Universal {
                                    operation_kind:
                                        IdempotencyStoreOperationKind::AcquireStageLease,
                                    rejected_slot:
                                        IdempotencyStoreUniversalSlotKind::HolderNamespace,
                                },
                                declaration_error: None,
                            },
                        ),
                    )),
                )),
                ..Default::default()
            }),
            expected_member_err: None,
            expected_recovered: RecoveredSingleUseInputs::from_custody_slots(vec![
                build_single_use_custody_slot(Default::default()),
            ]),
        },
        PreCustodyRefusalCase {
            case_name: "timestamp_deadline_overflow",
            branch_tag: "BRANCH-INVOKE-DEADLINE-OR-FENCING-OVERFLOW",
            substitute: build_idempotency_store_port_substitute(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    initial_unix_millis: Some(18_446_744_073_709_551_515_u64),
                    ..Default::default()
                },
            ),
            params: build_idempotency_store_port_params(Default::default()),
            payload: build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        stage_key: Some(overflow_key),
                        single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                            Default::default(),
                        )]),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_err: build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                cause: Some(IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
                        ReceiptFormRefusalContext::from_scoped_slot(
                            ScopedReceiptFormRefusalParams {
                                target: OperationScopedReceiptSlot::Universal {
                                    operation_kind:
                                        IdempotencyStoreOperationKind::AcquireStageLease,
                                    rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                                },
                                declaration_error: Some(
                                    IdempotencyStoreDeclarationError::TimestampDeadlineOverflow {
                                        base_unix_millis: 18_446_744_073_709_551_515_u64,
                                        duration_millis: 5_000,
                                    },
                                ),
                            },
                        ),
                    )),
                )),
                ..Default::default()
            }),
            expected_member_err: None,
            expected_recovered: RecoveredSingleUseInputs::from_custody_slots(vec![
                build_single_use_custody_slot(Default::default()),
            ]),
        },
    ];

    for case in cases {
        // Act
        let Err(err) = invoke_substitute(&case.substitute, case.params, case.payload) else {
            return Err(format!("{} ({}) expected error", case.case_name, case.branch_tag).into());
        };
        let split = err.split_unconsumed_single_use_inputs();
        let snap = case.substitute.inspect_snapshot(
            build_inspect_substitute_snapshot_params(
                InspectSubstituteSnapshotParamsOverrides::default(),
            ),
            build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
        );

        // Assert
        assert_eq!(
            split.error_without_inputs, case.expected_err,
            "{} ({})",
            case.case_name, case.branch_tag
        );
        assert_eq!(
            split
                .error_without_inputs
                .downcast_member_source::<IdempotencyStoreSubstituteMemberError>()
                .copied(),
            case.expected_member_err,
            "{} ({})",
            case.case_name,
            case.branch_tag
        );
        assert_eq!(
            split.recovered_inputs, case.expected_recovered,
            "{} ({})",
            case.case_name, case.branch_tag
        );
        assert_eq!(snap.stage_record_count, 0, "{}", case.case_name);
        assert_eq!(
            snap.active_encrypted_custody_slot_count, 0,
            "{}",
            case.case_name
        );
    }
    Ok(())
} // outer_and_intake_pre_custody_refusals_recover_single_use_slots

/// Covers: XA-03@v2, BRANCH-INVOKE-STAGE-KEY-PAYLOAD-MISMATCH
/// Contract: retrying AcquireStageLease under an existing stage key with a divergent InputFingerprint refuses with KeyPayloadMismatch and recovers all single-use inputs by move.
/// Arrange: an active stage lease for key K with fingerprint F1, and a retry AcquireStageLease for key K with divergent fingerprint F2 and one secret SingleUseCustodySlot.
/// Act: acquire initial lease, then invoke retry with F2 and split recovered inputs.
/// Assert: retry equals the whole expected KeyPayloadMismatch ValueRefusal error recording F1 vs F2 and recovers the single-use slot in constant time.
#[test]
fn stage_key_payload_mismatch_refuses_and_recovers_single_use_slots()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let fp1 = build_input_fingerprint_record(Default::default());
    let alt_digest = KeyedDigest {
        bytes: [0xEE_u8; KEYED_DIGEST_BYTE_LENGTH],
    };
    let fp2 = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: build_input_fingerprint(
            InputFingerprintConstructorParamsOverrides {
                digest: Some(alt_digest),
            },
        ),
        slot: build_input_fingerprint_slot(InputFingerprintSlotConstructorParamsOverrides {
            slot_digest: Some(alt_digest),
            ..Default::default()
        }),
    });
    let first_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
            build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                stage_key: Some(key),
                input_fingerprint: Some(fp1.clone()),
                ..Default::default()
            }),
        ))),
    });
    let mismatch_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
            build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                stage_key: Some(key),
                input_fingerprint: Some(fp2.clone()),
                single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ))),
    });
    let mismatch_ctx = build_key_payload_mismatch_context(KeyPayloadMismatchContextOverrides {
        namespace: Some(params.plan_params.namespace().clone()),
        stage_key: Some(key),
        recorded_fingerprint: Some(fp1.composite_fingerprint()),
        presented_fingerprint: Some(fp2.composite_fingerprint()),
        recorded_deduplication: Some(None),
        presented_deduplication: Some(None),
    });
    let expected_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(Box::new(mismatch_ctx)),
        )),
        ..Default::default()
    });
    let expected_recovered =
        RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
            Default::default(),
        )]);

    // Act
    let first_out = invoke_substitute(&substitute, params.clone(), first_payload)?;
    let Err(err) = invoke_substitute(&substitute, params, mismatch_payload) else {
        return Err("expected KeyPayloadMismatch".into());
    };
    let split = err.split_unconsumed_single_use_inputs();

    // Assert
    assert!(matches!(
        first_out,
        IdempotencyStoreOutput::StageLeaseOrReplay(ref r)
            if matches!(r.decision, StageLeaseAcquisitionDecision::LeaseGranted(_))
    ));
    assert_eq!(split.error_without_inputs, expected_err);
    assert_eq!(split.recovered_inputs, expected_recovered);
    Ok(())
} // stage_key_payload_mismatch_refuses_and_recovers_single_use_slots

/// Covers: XA-03@v2, BRANCH-INVOKE-CORRUPTED-RETAINED-RECORD-VERSION, BRANCH-INVOKE-OUTER-PRE-CUSTODY-VALUE-REJECTED
/// Contract: CorruptedRetainedRecordVersion fails closed on settled stage reads and custody-bearing AcquireStageLease retries with ValueRefusal carrying UnreadableRetainedRecordVersion { unsupported_version_tag: 255 } while recovering single-use slots by move.
/// Arrange: a settled OutputProducts stage record, then transition substitute to CorruptedRetainedRecordVersion.
/// Act: invoke ResumeStageByKey and custody-bearing AcquireStageLease on the settled stage key, splitting recovered single-use slots.
/// Assert: both outer errors equal their whole expected ValueRefusal errors downcastable to UnreadableRetainedRecordVersion { unsupported_version_tag: 255 }, and custody-bearing AcquireStageLease recovers its single-use slot in constant time.
#[test]
fn corrupted_retained_record_version_fails_closed_on_settled_read()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let acq_req = build_acquire_stage_lease_request(Default::default());
    let key = acq_req.stage_key;
    let fp = acq_req.input_fingerprint.composite_fingerprint();
    let outcome_form = acq_req.expected_outcome_form.clone();
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
        }),
    )?;
    let record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(key),
            ..Default::default()
        });
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    outcome_record: Some(record),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let _ = substitute.transition_service_state(
        build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
            target_state: Some(IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion),
        }),
        build_transition_substitute_state_payload(TransitionSubstituteStatePayloadOverrides),
    );
    let resume_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
            build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                stage_key: Some(key),
                expected_fingerprint: Some(Some(fp)),
                expected_outcome_form: Some(Some(outcome_form)),
            }),
        ))),
    });
    let custody_acq_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
            build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                stage_key: Some(key),
                single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                    Default::default(),
                )]),
                ..Default::default()
            }),
        ))),
    });
    let unreadable = IdempotencyStoreSubstituteMemberError::UnreadableRetainedRecordVersion {
        unsupported_version_tag: UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
    };
    let expected_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(unreadable))),
        ..Default::default()
    });
    let expected_acq_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(unreadable))),
        ..Default::default()
    });
    let expected_recovered =
        RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
            Default::default(),
        )]);

    // Act
    let Err(err) = invoke_substitute(&substitute, params.clone(), resume_payload) else {
        return Err("expected UnreadableRetainedRecordVersion".into());
    };
    let Err(acq_err) = invoke_substitute(&substitute, params, custody_acq_payload) else {
        return Err("expected UnreadableRetainedRecordVersion on custody acquire".into());
    };
    let acq_split = acq_err.split_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&unreadable)
    );
    assert_eq!(acq_split.error_without_inputs, expected_acq_err);
    assert_eq!(
        acq_split
            .error_without_inputs
            .downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&unreadable)
    );
    assert_eq!(acq_split.recovered_inputs, expected_recovered);
    Ok(())
} // corrupted_retained_record_version_fails_closed_on_settled_read

/// Covers: XA-03@v2, BRANCH-INVOKE-OUTER-POST-COMMIT-AMBIGUOUS-OR-SETTLED-FAILURE
/// Contract: AmbiguousAfterCustodyCommit commits in-flight custody before returning AmbiguousInFlightFailure(InFlightCommitInterrupted) with zero recovered slots, and PostSettlementNotificationLost commits settlement before returning SettledPostEffectFailure(PostCommitResponseDropped).
/// Arrange: substitute transitioned to AmbiguousAfterCustodyCommit for AcquireStageLease with one secret slot, then transitioned to PostSettlementNotificationLost for SettleStageOutcome.
/// Act: invoke AcquireStageLease in AmbiguousAfterCustodyCommit, inspect snapshot, then invoke SettleStageOutcome in PostSettlementNotificationLost and inspect snapshot.
/// Assert: AcquireStageLease equals the whole expected AmbiguousInFlightFailure error while snapshot retains 1 active encrypted slot; SettleStageOutcome equals the whole expected SettledPostEffectFailure error while erasing the in-flight encrypted slot.
#[test]
fn post_commit_ambiguous_and_settled_failures_preserve_committed_store_state()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_state: Some(IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit),
            ..Default::default()
        },
    );
    let params = build_idempotency_store_port_params(Default::default());
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(vec![build_single_use_custody_slot(Default::default())]),
        ..Default::default()
    });
    let key = acq_req.stage_key;
    let acq_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
    });
    let expected_ambig_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        ))),
        ..Default::default()
    });
    let expected_settled_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
            IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            },
        ))),
        ..Default::default()
    });

    // Act
    let Err(ambig_err) = invoke_substitute(&substitute, params.clone(), acq_payload) else {
        return Err("expected AmbiguousInFlightFailure".into());
    };
    let snap_after_ambig = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    let _ = substitute.transition_service_state(
        build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
            target_state: Some(IdempotencyStoreSubstituteState::PostSettlementNotificationLost),
        }),
        build_transition_substitute_state_payload(TransitionSubstituteStatePayloadOverrides),
    );
    let record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(key),
            ..Default::default()
        });
    let settle_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
            build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                outcome_record: Some(record),
                ..Default::default()
            }),
        ))),
    });
    let Err(settled_err) = invoke_substitute(&substitute, params, settle_payload) else {
        return Err("expected SettledPostEffectFailure".into());
    };
    let snap_after_settle = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    assert_eq!(ambig_err, expected_ambig_err);
    assert_eq!(
        ambig_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            }
        )
    );
    assert_eq!(snap_after_ambig.stage_record_count, 1);
    assert_eq!(snap_after_ambig.active_encrypted_custody_slot_count, 1);
    assert_eq!(settled_err, expected_settled_err);
    assert_eq!(
        settled_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            }
        )
    );
    assert_eq!(snap_after_settle.active_encrypted_custody_slot_count, 0);
    assert_eq!(snap_after_settle.erased_encrypted_custody_slot_count, 1);
    Ok(())
} // post_commit_ambiguous_and_settled_failures_preserve_committed_store_state
