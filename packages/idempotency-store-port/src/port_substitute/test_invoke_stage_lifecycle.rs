//! Unit tests for stage lease acquisition, live/lapsed lease conflicts, settled replay and `ReplayedFailure`, lapsed reclamation with custody decryption, lease renewal, fenced settlement (`OutputProducts` and `ObservedServiceSettlement`), and claim-once output erasure on [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, SingleUseCustodySlotForm, SingleUseCustodySlotOverrides,
    build_idempotency_outcome_record_form, build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, LeaseLapsedContextOverrides,
    LiveLeaseConflictContextOverrides, PreCustodyRefusalErrorParams,
    RecordNotFoundContextOverrides, RecoveredSingleUseInputs,
    SupersededFencingTokenContextOverrides, build_lease_lapsed_context,
    build_live_lease_conflict_context, build_record_not_found_context,
    build_superseded_fencing_token_context,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayloadOverrides, RenewStageLeaseRequestOverrides,
    ResumeStageByKeyRequestOverrides, StageLeaseAcquisitionDecision, StageResumeDecision,
    build_acquire_stage_lease_request, build_idempotency_store_payload,
    build_idempotency_store_port_params, build_renew_stage_lease_request,
    build_resume_stage_by_key_request,
};

use super::test::invoke_substitute;
use super::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute, build_inspect_substitute_snapshot_params,
    build_inspect_substitute_snapshot_payload,
};

/// Covers: XA-03@v2, BRANCH-INVOKE-ACQUIRE-FRESH-OR-ZERO-CUSTODY-LAPSED-GRANT, BRANCH-INVOKE-LIVE-OR-LAPSED-LEASE-CONFLICT
/// Contract: AcquireStageLease grants FencingToken::initial() on unseen keys, refuses live retries with LiveLeaseConflict recovering unconsumed slots, refuses lapsed custody-bearing AcquireStageLease with LeaseLapsed, and re-grants lapsed zero-custody stages monotonically with previous_lapsed_token.
/// Arrange: substitute at T=1_700_000_000_000 with lease_duration_millis=5_000, one zero-custody stage key and one custody-bearing stage key.
/// Act: acquire both keys, retry live key, advance clock by 5_000ms, retry lapsed zero-custody key and lapsed custody-bearing key.
/// Assert: fresh grants receive token 1, live retry equals the whole expected LiveLeaseConflict error recovering the slot in constant time, lapsed zero-custody acquire advances to token 2 with previous_lapsed_token=Some(1), and lapsed custody-bearing acquire equals the whole expected LeaseLapsed error recovering the slot in constant time.
#[test]
fn acquire_handles_fresh_live_conflict_and_lapsed_zero_vs_custody_grants()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let zero_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x21_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let custody_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x23_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x24_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let expected_live_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(LiveLeaseConflictContextOverrides {
                    namespace: Some(params.plan_params.namespace().clone()),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(custody_key),
                    active_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(1_700_000_005_000),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_lapsed_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                build_lease_lapsed_context(LeaseLapsedContextOverrides {
                    namespace: Some(params.plan_params.namespace().clone()),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(custody_key),
                    lapsed_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(1_700_000_005_000),
                    observed_at_unix_millis: Some(1_700_000_005_000),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_recovered =
        RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
            Default::default(),
        )]);

    // Act
    let fresh_zero = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(zero_key),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let fresh_custody = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(custody_key),
                    single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                        Default::default(),
                    )]),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let Err(live_err) = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(custody_key),
                    single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                        Default::default(),
                    )]),
                    ..Default::default()
                }),
            ))),
        }),
    ) else {
        return Err("expected LiveLeaseConflict on live custody key".into());
    };
    let live_split = live_err.split_unconsumed_single_use_inputs();
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(5_000),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    let regranted_zero = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(zero_key),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let Err(lapsed_custody_err) = invoke_substitute(
        &substitute,
        params,
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(custody_key),
                    single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                        Default::default(),
                    )]),
                    ..Default::default()
                }),
            ))),
        }),
    ) else {
        return Err("expected LeaseLapsed on lapsed custody-bearing acquire".into());
    };
    let lapsed_split = lapsed_custody_err.split_unconsumed_single_use_inputs();

    // Assert
    let IdempotencyStoreOutput::StageLeaseOrReplay(fresh_zero_resp) = fresh_zero else {
        return Err("expected StageLeaseOrReplay".into());
    };
    let StageLeaseAcquisitionDecision::LeaseGranted(fresh_zero_grant) = fresh_zero_resp.decision
    else {
        return Err("expected LeaseGranted".into());
    };
    assert_eq!(
        fresh_zero_grant.active_fencing_token,
        FencingToken::initial()
    );
    assert_eq!(fresh_zero_grant.previous_lapsed_token, None);

    let IdempotencyStoreOutput::StageLeaseOrReplay(fresh_cust_resp) = fresh_custody else {
        return Err("expected StageLeaseOrReplay".into());
    };
    let StageLeaseAcquisitionDecision::LeaseGranted(fresh_cust_grant) = fresh_cust_resp.decision
    else {
        return Err("expected LeaseGranted".into());
    };
    assert_eq!(fresh_cust_grant.custody_confirmations.len(), 1);
    assert!(fresh_cust_grant.custody_confirmations[0].encrypted_at_rest);
    assert_eq!(
        fresh_cust_grant.custody_confirmations[0]
            .commit_receipt
            .commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );

    assert_eq!(live_split.error_without_inputs, expected_live_err);
    assert_eq!(live_split.recovered_inputs, expected_recovered);

    let IdempotencyStoreOutput::StageLeaseOrReplay(regrant_resp) = regranted_zero else {
        return Err("expected StageLeaseOrReplay".into());
    };
    let StageLeaseAcquisitionDecision::LeaseGranted(regrant) = regrant_resp.decision else {
        return Err("expected LeaseGranted".into());
    };
    assert_eq!(
        regrant.active_fencing_token,
        FencingToken::initial().advance()?
    );
    assert_eq!(regrant.previous_lapsed_token, Some(FencingToken::initial()));

    assert_eq!(lapsed_split.error_without_inputs, expected_lapsed_err);
    assert_eq!(lapsed_split.recovered_inputs, expected_recovered);
    Ok(())
} // acquire_handles_fresh_live_conflict_and_lapsed_zero_vs_custody_grants

/// Covers: XA-03@v2, BRANCH-INVOKE-RESUME-LAPSED-IN-FLIGHT-RECLAMATION, BRANCH-INVOKE-RENEW-STAGE-LEASE
/// Contract: ResumeStageByKey refuses absent keys with RecordNotFound, reclaims lapsed in-flight leases by advancing FencingToken and decrypting all five custody slot variants intact while retaining durable custody, and RenewStageLease validates existence, active token, and live window.
/// Arrange: substitute holding a stage with all five SingleUseCustodySlot variants (RawWrapper, DeploymentAllocation, IssuanceSecret, SignedIntent, ClaimVoucher).
/// Act: resume unknown key, renew with ahead token and current token, advance clock past expiry, renew lapsed lease, then resume lapsed lease.
/// Assert: unknown resume, ahead renew, and lapsed renew equal their whole expected outer errors, live renew extends expiry to 1_700_000_007_000, and lapsed resume advances FencingToken and reconstructs all 5 slots equal in constant time.
#[test]
fn resume_reclaims_all_five_custody_variants_and_renew_enforces_fencing_and_liveness()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x25_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x26_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let missing_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x27_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x28_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let slot_forms = vec![
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 8,
        }),
        SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
    ];
    let slots: Vec<_> = slot_forms
        .iter()
        .enumerate()
        .map(|(idx, &slot_form)| {
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(u16::try_from(idx).unwrap_or(0)),
                slot_form: Some(slot_form),
                value: None,
            })
        })
        .collect();
    let expected_reclaimed_slots: Vec<_> = slot_forms
        .iter()
        .enumerate()
        .map(|(idx, &slot_form)| {
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(u16::try_from(idx).unwrap_or(0)),
                slot_form: Some(slot_form),
                value: None,
            })
        })
        .collect();
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(key),
        single_use_custody_inputs: Some(slots),
        ..Default::default()
    });
    let fp = acq_req.input_fingerprint.composite_fingerprint();
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
        }),
    )?;

    let missing_resume = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
            build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                stage_key: Some(missing_key),
                expected_fingerprint: Some(None),
                expected_outcome_form: Some(None),
            }),
        ))),
    });
    let ahead_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let expected_not_found_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                build_record_not_found_context(RecordNotFoundContextOverrides {
                    namespace: Some(params.plan_params.namespace().clone()),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(missing_key),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_ahead_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                build_superseded_fencing_token_context(SupersededFencingTokenContextOverrides {
                    namespace: Some(params.plan_params.namespace().clone()),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(key),
                    presented_token: Some(ahead_token),
                    current_grant: Some(FencingToken::initial()),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_lapsed_renew_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                build_lease_lapsed_context(LeaseLapsedContextOverrides {
                    namespace: Some(params.plan_params.namespace().clone()),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(key),
                    lapsed_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(1_700_000_007_000),
                    observed_at_unix_millis: Some(1_700_000_007_000),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });

    // Act
    let Err(not_found_err) = invoke_substitute(&substitute, params.clone(), missing_resume) else {
        return Err("expected RecordNotFound on absent key".into());
    };
    let Err(ahead_err) = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::RenewStageLease(
                build_renew_stage_lease_request(RenewStageLeaseRequestOverrides {
                    stage_key: Some(key),
                    fencing_token: Some(ahead_token),
                }),
            )),
        }),
    ) else {
        return Err("expected SupersededFencingToken on ahead renew".into());
    };
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(2_000),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    let renewed_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::RenewStageLease(
                build_renew_stage_lease_request(RenewStageLeaseRequestOverrides {
                    stage_key: Some(key),
                    fencing_token: Some(FencingToken::initial()),
                }),
            )),
        }),
    )?;
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(5_000),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    let Err(lapsed_renew_err) = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::RenewStageLease(
                build_renew_stage_lease_request(RenewStageLeaseRequestOverrides {
                    stage_key: Some(key),
                    fencing_token: Some(FencingToken::initial()),
                }),
            )),
        }),
    ) else {
        return Err("expected LeaseLapsed on expired renew".into());
    };
    let reclaim_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: Some(IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: slot_forms,
            expected_outcome_form: outcome_form.clone(),
        }),
        input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
            build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                stage_key: Some(key),
                expected_fingerprint: Some(Some(fp)),
                expected_outcome_form: Some(Some(outcome_form)),
            }),
        ))),
    });
    let reclaimed_out = invoke_substitute(&substitute, params, reclaim_payload)?;
    let snap = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    assert_eq!(not_found_err, expected_not_found_err);
    assert_eq!(ahead_err, expected_ahead_err);
    let IdempotencyStoreOutput::StageLeaseRenewed(renewed) = renewed_out else {
        return Err("expected StageLeaseRenewed".into());
    };
    assert_eq!(renewed.active_fencing_token, FencingToken::initial());
    assert_eq!(renewed.lease_expires_at_unix_millis, 1_700_000_007_000);
    assert_eq!(lapsed_renew_err, expected_lapsed_renew_err);

    let IdempotencyStoreOutput::StageResumedOrReplay(resumed_resp) = reclaimed_out else {
        return Err("expected StageResumedOrReplay".into());
    };
    let StageResumeDecision::ReclaimedInFlight(reclaimed) = resumed_resp.decision else {
        return Err("expected ReclaimedInFlight".into());
    };
    assert_eq!(
        reclaimed.active_fencing_token,
        FencingToken::initial().advance()?
    );
    assert_eq!(reclaimed.previous_lapsed_token, FencingToken::initial());
    assert_eq!(reclaimed.in_flight_custody_slots, expected_reclaimed_slots);
    assert_eq!(snap.active_encrypted_custody_slot_count, 1);
    Ok(())
} // resume_reclaims_all_five_custody_variants_and_renew_enforces_fencing_and_liveness

/// Covers: XA-03@v2, BRANCH-INVOKE-RESUME-LAPSED-IN-FLIGHT-RECLAMATION, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL@v2
/// Contract: ResumeStageByKey enforces input_form.expected_outcome_form against the stored stage record even when request.expected_outcome_form is None.
/// Arrange: a lapsed zero-custody stage expecting OutputProducts and a ResumeStageByKey payload with request.expected_outcome_form = None and input_form.expected_outcome_form = ObservedSettlement.
/// Act: invoke ResumeStageByKey after advancing the virtual clock past lease expiry.
/// Assert: returns the whole expected ValueRefusal ReceiptFormRefusal error on ResumeStageByKey OutcomeRecordEnvelope.
#[test]
fn resume_with_none_request_outcome_form_enforces_input_form_outcome_form()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x29_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x2A_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(key),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(5_000),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    let observed_form =
        crate::declaration::IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            crate::declaration::ObservedSettlementOutcomeFormParams {
                minimum_record_version:
                    boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: None,
            },
        );
    let mismatched_resume = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: Some(IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form: observed_form,
        }),
        input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
            build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                stage_key: Some(key),
                expected_fingerprint: Some(None),
                expected_outcome_form: Some(None),
            }),
        ))),
    });
    let expected_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        crate::error::PreCustodyReceiptRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            receipt_refusal: crate::error::ReceiptFormRefusalContext::from_scoped_slot(
                crate::error::ScopedReceiptFormRefusalParams {
                    target: crate::error::OperationScopedReceiptSlot::StageTable {
                        stage_operation:
                            crate::error::IdempotencyStoreStageOperationKind::ResumeStageByKey,
                        rejected_slot:
                            crate::error::IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    declaration_error: None,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        },
    );

    // Act
    let Err(err) = invoke_substitute(&substitute, params, mismatched_resume) else {
        return Err(
            "expected ReceiptFormRefusal on mismatched input_form expected_outcome_form".into(),
        );
    };

    // Assert
    assert_eq!(err, expected_err);
    Ok(())
} // resume_with_none_request_outcome_form_enforces_input_form_outcome_form
