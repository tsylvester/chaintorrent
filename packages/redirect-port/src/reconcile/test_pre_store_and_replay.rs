//! Unit tests for pre-store validation, `ResumeStageByKey` store errors, settled replay decoding, and reclaimed custody-slot mismatch in [`super::reconcile_redirect`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprintConstructorParamsOverrides, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    InputFingerprintRecord, InputFingerprintSlot, InputFingerprintSlotConstructorParams,
    InputFingerprintSlotForm, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    SingleSlotInputFingerprintParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStage, SettledOutputSlotClaimEntry,
    SettledOutputSlotStatus, SettledStageReplay, StageResumeDecision, StageResumedOrReplayResponse,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};

use crate::acceptance::RedirectCompositionRefusal;
use crate::declaration::{
    RedirectBackupSnapshotConstructorParamsOverrides, RedirectConsentSlotForm,
    RedirectDeclarationError, RedirectFinalityMode, RedirectIdentifier, RedirectScopedBinding,
    RedirectScopedBindingForm, RedirectStagePlanParamsOverrides, build_redirect_backup_snapshot,
    build_redirect_stage_plan_params,
};
use crate::error::RedirectReceiptSlot;
use crate::port::RedirectPortValidationError;

use super::interface::{
    REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX, RedirectOutcomeSlotVersion,
    RedirectPriorSnapshotFormMismatch, RedirectReconcileError, RedirectReconcileErrorKind,
    RedirectReconcileOutcome, RedirectReconcileOutcomeKind, RedirectSettledSlotDecodeError,
};
use super::mock::{
    RedirectReconcileParamsOverrides, RedirectReconcilePayloadOverrides,
    build_redirect_reconcile_params, build_redirect_reconcile_payload,
};
use super::reconcile_redirect;
use super::test_harness::{
    ScriptedRedirectPort, ScriptedStorePort, SyntheticStoreMemberError, TEST_SENTINEL_SECRET,
    TEST_STORE_MEMBER_MESSAGE, make_deps_with_ports, make_in_flight_lapsed_store,
    make_presence_nonce, make_valid_key_aligned_output, poll_ready, settle_output_in_store,
};
use super::test_telemetry_capture::capture_reconcile;

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-UNSELECTED-REDIRECT-MEMBER
/// Contract: reconcile_redirect refuses unregistered redirect members ahead of acceptance, store calls, or port calls and emits a duration_millis == 0 error event inside "redirect_reconcile".
/// Arrange: RedirectReconcileDeps with empty redirect_members and a ScriptedStorePort verifying zero store calls.
/// Act: execute reconcile_redirect under capture_reconcile.
/// Assert: returns Err(UnselectedMember { identifier: Npm }), zero store calls occur, span "redirect_reconcile" is recorded, and error event reports error_kind == "unselected_member" and duration_millis == 0.
#[test]
fn reconcile_refuses_unselected_redirect_member_before_store() -> Result<(), String> {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let mut deps = make_deps_with_ports(
        ScriptedRedirectPort::new(Vec::new(), Vec::new()),
        store_port.clone(),
    );
    deps.redirect_members.clear();
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());

    // Act
    let captured = capture_reconcile(|| reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        captured.outcome,
        Err(RedirectReconcileError::UnselectedMember {
            identifier: RedirectIdentifier::Npm,
        })
    );
    assert_eq!(store_port.call_count(), 0);
    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.spans[0].name, "redirect_reconcile");
    let err_event = captured
        .events
        .last()
        .ok_or_else(|| "missing outcome event".to_owned())?;
    assert_eq!(
        err_event.fields.str_field("error_kind"),
        Some(RedirectReconcileErrorKind::UnselectedMember.name())
    );
    assert_eq!(err_event.fields.u64_field("duration_millis"), Some(0_u64));
    Ok(())
} // reconcile_refuses_unselected_redirect_member_before_store

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-ZERO-START-TIMESTAMP
/// Contract: reconcile_redirect refuses zero reconcile_started_at_unix_millis ahead of acceptance, store lease reclamation, or host observation.
/// Arrange: valid deps and params paired with reconcile_started_at_unix_millis == 0_u64.
/// Act: execute reconcile_redirect.
/// Assert: returns Err(ZeroStartTimestamp) with zero store and zero redirect-port calls.
#[test]
fn reconcile_refuses_zero_start_timestamp_before_store() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let store_port = ScriptedStorePort::new(Vec::new());
    let deps = make_deps_with_ports(redirect_port.clone(), store_port.clone());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides {
        reconcile_started_at_unix_millis: Some(0_u64),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(outcome, Err(RedirectReconcileError::ZeroStartTimestamp));
    assert_eq!(store_port.call_count(), 0);
    assert_eq!(redirect_port.observe_call_count(), 0);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    Ok(())
} // reconcile_refuses_zero_start_timestamp_before_store

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-PRE-DISPATCH-ACCEPTANCE-REFUSAL
/// Contract: reconcile_redirect runs accept_redirect prior to call_idempotency_store and surfaces RedirectCompositionRefusal intact without advancing FencingToken.
/// Arrange: RedirectReconcileParams with compensation_wired == false violating compensable finality wiring.
/// Act: execute reconcile_redirect.
/// Assert: returns Err(Acceptance(MissingCompensationWiring { .. })) with zero store and zero redirect-port calls.
#[test]
fn reconcile_surfaces_pre_dispatch_acceptance_refusal_before_store() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let store_port = ScriptedStorePort::new(Vec::new());
    let deps = make_deps_with_ports(redirect_port.clone(), store_port.clone());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides {
        redirect_plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                compensation_wired: Some(false),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(RedirectReconcileError::Acceptance(
            RedirectCompositionRefusal::MissingCompensationWiring {
                member: RedirectIdentifier::Npm,
                finality_mode: RedirectFinalityMode::Compensable,
            }
        ))
    );
    assert_eq!(store_port.call_count(), 0);
    assert_eq!(redirect_port.observe_call_count(), 0);
    Ok(())
} // reconcile_surfaces_pre_dispatch_acceptance_refusal_before_store

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-PRIOR-SNAPSHOT-FORM-MISMATCH
/// Contract: reconcile_redirect refuses disagreement between input_slot_forms.prior_snapshot and payload.prior_snapshot ahead of receipt validation and call_idempotency_store.
/// Arrange: valid BackupAndApply params/input_slot_forms (prior_snapshot: None) paired with payload.prior_snapshot: Some(snapshot).
/// Act: execute reconcile_redirect.
/// Assert: returns Err(PriorSnapshotFormMismatch) carrying declared_slot_form == None and payload_snapshot_form == Some(snapshot.form()), with zero store calls.
#[test]
fn reconcile_refuses_prior_snapshot_form_mismatch_before_store() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let store_port = ScriptedStorePort::new(Vec::new());
    let deps = make_deps_with_ports(redirect_port.clone(), store_port.clone());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let unexpected_snapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides::default());
    let expected_payload_form = unexpected_snapshot.form();
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides {
        prior_snapshot: Some(Some(Box::new(unexpected_snapshot))),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(RedirectReconcileError::PriorSnapshotFormMismatch(Box::new(
            RedirectPriorSnapshotFormMismatch {
                declared_slot_form: None,
                payload_snapshot_form: Some(expected_payload_form),
            }
        )))
    );
    assert_eq!(store_port.call_count(), 0);
    assert_eq!(redirect_port.observe_call_count(), 0);
    Ok(())
} // reconcile_refuses_prior_snapshot_form_mismatch_before_store

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-PRE-DISPATCH-OBSERVE-PAYLOAD-REFUSAL
/// Contract: reconcile_redirect validates authorizing_principal, scoped_binding, and prior_snapshot receipts by shared reference ahead of call_idempotency_store without synthesizing placeholder tokens or fingerprints.
/// Arrange: two payloads passing accept_redirect and prior_snapshot form alignment: one carrying a ProtocolBytes64 PrincipalId against an EvmBytes20 scope_target form, and one carrying a User scoped_binding against a Project scope_target form.
/// Act: execute reconcile_redirect on both payloads.
/// Assert: both return exact Err(ObservePayload(DeclarationReceipt { expected_slot: InputScopeTarget, .. })) errors with zero store and zero redirect-port calls.
#[test]
fn reconcile_refuses_invalid_observe_payload_receipts_before_store() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let store_port = ScriptedStorePort::new(Vec::new());
    let deps = make_deps_with_ports(redirect_port.clone(), store_port.clone());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let wrong_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x99_u8; 64],
        }),
    })
    .map_err(|err| format!("{err}"))?;
    let payload_bad_principal =
        build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides {
            authorizing_principal: Some(wrong_principal),
            ..Default::default()
        });
    let expected_principal_form = payload_bad_principal
        .input_slot_forms
        .scope_target
        .principal_form;
    let payload_bad_binding = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides {
        scoped_binding: Some(RedirectScopedBinding::User),
        ..Default::default()
    });
    let expected_binding_form = payload_bad_binding
        .input_slot_forms
        .scope_target
        .scoped_binding;

    // Act
    let r_principal = poll_ready(reconcile_redirect(
        &deps,
        params.clone(),
        payload_bad_principal,
    ))?;
    let r_binding = poll_ready(reconcile_redirect(&deps, params, payload_bad_binding))?;

    // Assert
    assert_eq!(
        r_principal,
        Err(RedirectReconcileError::ObservePayload(
            RedirectPortValidationError::DeclarationReceipt {
                expected_slot: RedirectReceiptSlot::InputScopeTarget,
                source: Box::new(RedirectDeclarationError::DeploymentIdentity(
                    DeploymentIdentityError::PrincipalIdFormMismatch {
                        expected_form: expected_principal_form,
                        actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    }
                )),
            }
        ))
    );
    assert_eq!(
        r_binding,
        Err(RedirectReconcileError::ObservePayload(
            RedirectPortValidationError::DeclarationReceipt {
                expected_slot: RedirectReceiptSlot::InputScopeTarget,
                source: Box::new(RedirectDeclarationError::ScopedBindingFormMismatch {
                    expected_form: expected_binding_form,
                    actual_form: RedirectScopedBindingForm::User,
                }),
            }
        ))
    );
    assert_eq!(store_port.call_count(), 0);
    assert_eq!(redirect_port.observe_call_count(), 0);
    Ok(())
} // reconcile_refuses_invalid_observe_payload_receipts_before_store

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-RESUME-STORE-ERROR-PROPAGATED
/// Contract: reconcile_redirect propagates ResumeStageByKey IdempotencyStoreError (preserving opaque member sources intact) without invoking IRedirectPort.
/// Arrange: ScriptedStorePort returning an opaque SyntheticStoreMemberError on ResumeStageByKey.
/// Act: execute reconcile_redirect.
/// Assert: returns exact Err(IdempotencyStore(_)) whose find_source_in_chain downcasts SyntheticStoreMemberError intact and zero redirect-port calls occurred.
#[test]
fn reconcile_propagates_resume_store_error_with_opaque_source() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE,
        }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_err = RedirectReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(SyntheticStoreMemberError {
                message: TEST_STORE_MEMBER_MESSAGE,
            }),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let store_port = ScriptedStorePort::new(vec![Err(store_err)]);
    let deps = make_deps_with_ports(redirect_port.clone(), store_port.clone());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    let err = match outcome {
        Err(e) => e,
        Ok(ok) => return Err(format!("expected IdempotencyStore error, observed {ok:?}")),
    };
    assert_eq!(err, expected_err);
    assert_eq!(err.kind(), RedirectReconcileErrorKind::IdempotencyStore);
    assert_eq!(
        err.find_source_in_chain::<SyntheticStoreMemberError>(),
        Some(&SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE
        })
    );
    assert_eq!(store_port.call_count(), 1);
    assert_eq!(redirect_port.observe_call_count(), 0);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    Ok(())
} // reconcile_propagates_resume_store_error_with_opaque_source

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-SETTLED-REPLAY-SLOT-DECODE-ERROR
/// Contract: reconcile_redirect fails closed with SettledSlotDecode when ResumeStageByKey replays an OutputProducts record carrying corrupted or unsupported-version slot bytes without invoking IRedirectPort.
/// Arrange: ScriptedStorePort returning StageResumeDecision::SettledReplay with a 1-slot PublicMultiUse record carrying unsupported version tag 9_u8.
/// Act: execute reconcile_redirect.
/// Assert: returns Err(SettledSlotDecode(UnsupportedSlotVersion { unsupported_tag: 9_u8 })) with zero redirect-port calls.
#[test]
fn reconcile_refuses_corrupt_settled_replay_slot_bytes() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let corrupt_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ),
            deduplication_identity: None,
            envelope: SettlementOutcomeEnvelope::try_new(
                SettlementOutcomeEnvelopeConstructorParams {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    fencing_token: FencingToken::initial(),
                    settled_at_unix_millis: payload.reconcile_started_at_unix_millis,
                    payload: SettlementOutcomePayload::OutputProducts {
                        slots: vec![
                            SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                                slot_index: REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX,
                                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                                encoded_bytes: vec![9_u8, 0x01, 0x02],
                            })
                            .map_err(|err| format!("{err}"))?,
                        ],
                    },
                },
            )
            .map_err(|err| format!("{err}"))?,
            output_slot_declarations: vec![slot_decl],
        })
        .map_err(|err| format!("{err}"))?;
    let custodied = match payload.input_slot_forms.consent_nonce {
        RedirectConsentSlotForm::SagaGoverned => Vec::new(),
        RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => vec![
            idempotency_store_port::declaration::SingleUseCustodySlotForm::RawWrapper(
                nonce_length.into_single_use_form_descriptor(),
            ),
        ],
    };
    let replay_output =
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: stage_key.scope_kind(),
                custodied_input_slots: custodied,
                expected_outcome_form,
            },
            decision: StageResumeDecision::SettledReplay(Box::new(SettledStageReplay {
                outcome_record: corrupt_record,
                retention_expires_at_unix_millis: payload
                    .reconcile_started_at_unix_millis
                    .saturating_add(60_000),
                output_slot_statuses: vec![SettledOutputSlotClaimEntry {
                    declaration: slot_decl,
                    status: SettledOutputSlotStatus::MultiUseAvailable,
                }],
            })),
        }));
    let store_port = ScriptedStorePort::new(vec![Ok(replay_output)]);
    let deps = make_deps_with_ports(redirect_port.clone(), store_port);

    // Act
    let outcome = poll_ready(reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(RedirectReconcileError::SettledSlotDecode(Box::new(
            RedirectSettledSlotDecodeError::UnsupportedSlotVersion {
                unsupported_tag: 9_u8,
            }
        )))
    );
    assert_eq!(redirect_port.observe_call_count(), 0);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    Ok(())
} // reconcile_refuses_corrupt_settled_replay_slot_bytes

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-SETTLED-REPLAY-OUTPUT-VALID
/// Contract: reconcile_redirect replays a valid settled OutputProducts record from IdempotencyStorePortSubstitute without invoking IRedirectPort and emits a ReplayedOutput outcome event.
/// Arrange: real IdempotencyStorePortSubstitute pre-seeded with a settled canonical V1 RedirectOutput for the stage key and a ScriptedRedirectPort verifying zero host calls.
/// Act: execute reconcile_redirect under capture_reconcile.
/// Assert: resolves to Ok(ReplayedOutput) matching the settled RedirectOutput with previous_lapsed_token == None, zero redirect-port calls, and outcome event carrying outcome_kind == "replayed_output".
#[test]
fn reconcile_replays_valid_settled_output_without_host_calls() -> Result<(), String> {
    // Arrange
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let (store, fingerprint) = make_in_flight_lapsed_store(&params, &payload, Some(nonce))?;
    let expected_output = make_valid_key_aligned_output(&params, &payload);
    let _settled = settle_output_in_store(
        &store,
        &params,
        &payload,
        fingerprint,
        expected_output.clone(),
    )?;
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let deps = make_deps_with_ports(redirect_port.clone(), store);

    // Act
    let captured = capture_reconcile(|| reconcile_redirect(&deps, params, payload))?;

    // Assert
    match captured.outcome {
        Ok(RedirectReconcileOutcome::ReplayedOutput(replayed)) => {
            assert_eq!(replayed.output, expected_output);
            assert_eq!(replayed.active_fencing_token, FencingToken::initial());
            assert_eq!(replayed.previous_lapsed_token, None);
        }
        other => return Err(format!("expected Ok(ReplayedOutput), observed {other:?}")),
    }
    assert_eq!(redirect_port.observe_call_count(), 0);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    let ok_event = captured
        .events
        .last()
        .ok_or_else(|| "missing outcome event".to_owned())?;
    assert_eq!(
        ok_event.fields.str_field("outcome_kind"),
        Some(RedirectReconcileOutcomeKind::ReplayedOutput.name())
    );
    Ok(())
} // reconcile_replays_valid_settled_output_without_host_calls

/// Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-RECLAIMED-CUSTODY-SLOT-MISMATCH
/// Contract: reconcile_redirect emits "timing_policy.lease_duration_millis" on ReclaimedInFlight and fails closed with CustodySlotMismatch when in_flight_custody_slots disagrees in length or slot form with expected_custodied_slots without calling IRedirectPort.
/// Arrange: PresenceConfirmed payload expecting 1 custody slot paired with a ScriptedStorePort returning ReclaimedInFlight with 0 in_flight_custody_slots.
/// Act: execute reconcile_redirect under capture_reconcile.
/// Assert: resolves to Err(CustodySlotMismatch { expected_slots: 1, actual_slots: 0 }), zero redirect-port calls occur, and captured events include governed_setting == "timing_policy.lease_duration_millis".
#[test]
fn reconcile_refuses_reclaimed_custody_slot_mismatch_and_emits_lease_event() -> Result<(), String> {
    // Arrange
    let redirect_port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let expected_slot_forms = match payload.input_slot_forms.consent_nonce {
        RedirectConsentSlotForm::SagaGoverned => Vec::new(),
        RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => vec![
            idempotency_store_port::declaration::SingleUseCustodySlotForm::RawWrapper(
                nonce_length.into_single_use_form_descriptor(),
            ),
        ],
    };
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 256,
        },
        slot_digest: KeyedDigest {
            bytes: [0x55_u8; 64],
        },
    })
    .map_err(|err| format!("{err}"))?;
    let fp_record = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: build_input_fingerprint(
            InputFingerprintConstructorParamsOverrides::default(),
        ),
        slot: fp_slot,
    });
    let reclaimed_token = FencingToken::initial()
        .advance()
        .map_err(|err| format!("{err}"))?;
    let resumed_output =
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: stage_key.scope_kind(),
                custodied_input_slots: expected_slot_forms,
                expected_outcome_form,
            },
            decision: StageResumeDecision::ReclaimedInFlight(Box::new(ResumedInFlightStage {
                stage_key,
                active_fencing_token: reclaimed_token,
                previous_lapsed_token: FencingToken::initial(),
                granted_at_unix_millis: payload.reconcile_started_at_unix_millis,
                lease_expires_at_unix_millis: payload
                    .reconcile_started_at_unix_millis
                    .saturating_add(5_000),
                recorded_fingerprint: fp_record,
                recorded_deduplication: None,
                in_flight_custody_slots: Vec::new(),
            })),
        }));
    let store_port = ScriptedStorePort::new(vec![Ok(resumed_output)]);
    let deps = make_deps_with_ports(redirect_port.clone(), store_port);

    // Act
    let captured = capture_reconcile(|| reconcile_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        captured.outcome,
        Err(RedirectReconcileError::CustodySlotMismatch {
            expected_slots: 1,
            actual_slots: 0,
        })
    );
    assert_eq!(redirect_port.observe_call_count(), 0);
    assert_eq!(redirect_port.invoke_call_count(), 0);
    assert!(captured.events.iter().any(|ev| {
        ev.fields.str_field("governed_setting") == Some("timing_policy.lease_duration_millis")
    }));
    Ok(())
} // reconcile_refuses_reclaimed_custody_slot_mismatch_and_emits_lease_event
