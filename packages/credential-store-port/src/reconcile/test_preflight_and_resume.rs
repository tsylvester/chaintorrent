//! Unit tests for pre-flight validation, acceptance refusals, and `ResumeStageByKey` store reclamation and replay in [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    build_execution_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, InFlightRecordLease,
    InFlightStageLease, InFlightStageLeaseConstructorParams, NamespacedRecordKey,
    NamespacedRecordKeyPartsParams, NamespacedStageKey, NamespacedStageKeyConstructorParams,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
    SingleUseCustodySlotForm, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams,
    PostCustodyEmittedOutputRefusalParams, PreCustodyMemberErrorParams,
    PreCustodyRefusalErrorParams, RecordNotFoundContext, RecordNotFoundFromKeyParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::declaration::{
    CohesiveCredentialStoreDeclarationParamsOverrides, CredentialStoreDeclaration,
    CredentialStoreFinalityMode, CredentialStoreIdentifier, CredentialStoreOperationKind,
    CredentialStoreStagePlanParams, SingleSlotOperationPlan, SingleSlotStagePlanParamsOverrides,
    SlotTransitionOperationPlan, SlotTransitionStagePlanParamsOverrides, WrappingKeyWidthClass,
    build_cohesive_credential_store_declaration_params, build_credential_store_declaration,
    build_distinct_wrapping_key_slot_pair, build_single_slot_stage_plan_params,
    build_slot_transition_stage_plan_params, build_wrapping_key_slot_id,
};

use super::engine::reconcile_credential_store;
use super::interface::{
    CredentialStoreReconcileError, CredentialStoreReconcileOutcome,
    CredentialStoreReconcileResolution, IncompatibleSettledOutcomeContext,
    SingleSlotReconcileOutcomeParams, SlotTransitionReconcileOutcomeParams,
};
use super::mock::{
    CredentialStoreReconcileParamsOverrides, CredentialStoreReconcilePayloadOverrides,
    build_credential_store_reconcile_params, build_credential_store_reconcile_payload,
};
use super::test_harness::{
    CorruptedIdempotencyStoreFaultProbe, FinalizeParamsAndKey, ReconcileUnitTestReturn,
    ScriptedCredentialStorePort, inspect_substitute_snapshot, make_corrupted_renewed_output,
    make_corrupted_settled_replay_response, make_default_deps, make_deps,
    make_finalize_params_and_key, make_offline_substitute, make_substitute, poll_ready,
    seed_in_flight_stage, seed_settled_output_products_stage, transition_substitute_state,
    with_trace_capture,
};

/// Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-ZERO-CALL-START-TIMESTAMP, BRANCH-RECONCILE-CALL-START-PRECEDES-KEY-ISSUE, BRANCH-RECONCILE-NON-IRREVERSIBLE-OPERATION, BRANCH-RECONCILE-STAGE-KEY-SCOPE-MISMATCH
/// Contract: reconcile_credential_store rejects zero start timestamps, non-causal timestamps, read-only LoadWrappingKey, and execution-scope mismatches ahead of any store or keystore call while emitting outcome tracing events with duration_millis = 0.
/// Arrange: valid deps backed by an offline IdempotencyStorePortSubstitute paired with four invalid pre-flight inputs covering each condition, running under a local TraceCapture subscriber.
/// Act: invoke reconcile_credential_store for each invalid input and poll the ready future.
/// Assert: each call returns the exact expected pre-flight error (not store offline), invokes zero store/keystore methods, and records a credential_store_reconcile span and duration_millis=0 error event.
#[test]
fn preflight_timestamp_operation_and_scope_checks_fail_closed_before_store()
-> ReconcileUnitTestReturn {
    // Arrange
    let base_params = build_credential_store_reconcile_params(Default::default());
    let base_payload = build_credential_store_reconcile_payload(Default::default());
    let issued_at = base_payload.stage_key.issued_at_unix_millis();
    let cred_port = Arc::new(ScriptedCredentialStorePort::new(Vec::new(), Vec::new()));
    let store_port = make_offline_substitute(issued_at);
    let deps = make_default_deps(cred_port.clone(), store_port.clone());

    let earlier_ts = issued_at.saturating_sub(1);
    let cases = [
        (
            "zero_call_start_timestamp",
            base_params.clone(),
            build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
                call_started_at_unix_millis: Some(0),
                ..Default::default()
            }),
            CredentialStoreReconcileError::ZeroCallStartTimestamp,
        ),
        (
            "call_start_precedes_key_issue",
            base_params.clone(),
            build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
                call_started_at_unix_millis: Some(earlier_ts),
                ..Default::default()
            }),
            CredentialStoreReconcileError::CallStartPrecedesStageKeyIssue {
                stage_key_issued_at_unix_millis: issued_at,
                call_started_at_unix_millis: earlier_ts,
            },
        ),
        (
            "non_irreversible_operation",
            build_credential_store_reconcile_params(CredentialStoreReconcileParamsOverrides {
                stage_plan_params: Some(CredentialStoreStagePlanParams::new_single_slot(
                    build_single_slot_stage_plan_params(SingleSlotStagePlanParamsOverrides {
                        operation: Some(SingleSlotOperationPlan::LoadWrappingKey {
                            target_slot_id: build_wrapping_key_slot_id(Default::default()),
                            expected_width: WrappingKeyWidthClass::Bits256,
                        }),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            base_payload,
            CredentialStoreReconcileError::NonIrreversibleOperation {
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            },
        ),
        (
            "stage_key_scope_mismatch",
            base_params,
            build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
                stage_key: Some(build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            CredentialStoreReconcileError::StageKeyScopeMismatch {
                expected_scope: ExecutionIdempotencyScopeKind::StageExecution,
                actual_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
        ),
    ];

    // Act
    let mut polled_results = Vec::with_capacity(cases.len());
    let capture = with_trace_capture(|| {
        for (_, case_params, case_payload, _) in &cases {
            polled_results.push(poll_ready(reconcile_credential_store(
                &deps,
                case_params.clone(),
                *case_payload,
            )));
        }
    });

    // Assert
    for (polled, (case_name, _, _, expected_err)) in polled_results.into_iter().zip(cases) {
        assert_eq!(polled?, Err(expected_err), "{case_name}");
    }
    assert!(cred_port.inspect_calls.lock().is_ok_and(|v| v.is_empty()));
    assert_eq!(
        inspect_substitute_snapshot(&store_port).stage_record_count,
        0
    );
    let spans = capture.spans.lock().map_err(|e| e.to_string())?;
    let events = capture.events.lock().map_err(|e| e.to_string())?;
    assert!(spans.iter().any(|s| s.name == "credential_store_reconcile"));
    assert!(events.iter().any(|e| {
        e.fields.get("outcome").map(String::as_str) == Some("error")
            && e.fields.get("duration_millis").map(String::as_str) == Some("0")
    }));
    Ok(())
} // preflight_timestamp_operation_and_scope_checks_fail_closed_before_store

/// Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-UNSELECTED-MEMBER, BRANCH-RECONCILE-MEMBER-IDENTIFIER-MISMATCH, BRANCH-RECONCILE-ACCEPTANCE-REFUSED
/// Contract: reconcile_credential_store refuses unselected members, miswired map keys, and accept_credential_store refusals ahead of store calls.
/// Arrange: deps backed by an offline IdempotencyStorePortSubstitute missing WindowsDpapi, registering MacosKeychain declaration under WindowsDpapi key, and an unwired RotateWrappingKey stage plan triggering MissingCompensableSagaWiring.
/// Act: invoke reconcile_credential_store for each case.
/// Assert: returns UnselectedCredentialStoreMember, RegisteredMemberIdentifierMismatch, and Acceptance(MissingCompensableSagaWiring) verbatim ahead of store invocation.
#[test]
fn preflight_member_lookup_mismatch_and_acceptance_refusals_fail_closed() -> ReconcileUnitTestReturn
{
    // Arrange
    let payload = build_credential_store_reconcile_payload(Default::default());
    let cred_port = Arc::new(ScriptedCredentialStorePort::new(Vec::new(), Vec::new()));
    let store_port = make_offline_substitute(payload.stage_key.issued_at_unix_millis());
    let default_deps = make_default_deps(cred_port.clone(), store_port.clone());
    let miswired_deps = make_deps(
        CredentialStoreIdentifier::WindowsDpapi,
        CredentialStoreDeclaration::new_cohesive_adapter(
            build_cohesive_credential_store_declaration_params(
                CohesiveCredentialStoreDeclarationParamsOverrides {
                    identifier: Some(CredentialStoreIdentifier::MacosKeychain),
                    ..Default::default()
                },
            ),
        ),
        cred_port,
        IdempotencyStoreIdentifier::Redb,
        build_idempotency_store_declaration(Default::default()),
        store_port.clone(),
    );
    let win_params =
        build_credential_store_reconcile_params(CredentialStoreReconcileParamsOverrides {
            credential_store_identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            ..Default::default()
        });
    let cases = [
        (
            "unselected_member",
            &default_deps,
            win_params.clone(),
            CredentialStoreReconcileError::UnselectedCredentialStoreMember {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
            },
        ),
        (
            "registered_member_identifier_mismatch",
            &miswired_deps,
            win_params,
            CredentialStoreReconcileError::RegisteredMemberIdentifierMismatch {
                requested_identifier: CredentialStoreIdentifier::WindowsDpapi,
                declared_identifier: CredentialStoreIdentifier::MacosKeychain,
            },
        ),
        (
            "acceptance_refused",
            &default_deps,
            build_credential_store_reconcile_params(CredentialStoreReconcileParamsOverrides {
                stage_plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(
                        SlotTransitionStagePlanParamsOverrides {
                            operation: Some(SlotTransitionOperationPlan::RotateWrappingKey {
                                slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                                expected_width: WrappingKeyWidthClass::Bits256,
                                saga_wiring_present: false,
                            }),
                            admits_crash_repetition: Some(true),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            }),
            CredentialStoreReconcileError::Acceptance(Box::new(
                CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                    identifier: CredentialStoreIdentifier::MacosKeychain,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    finality_mode: CredentialStoreFinalityMode::Compensable,
                },
            )),
        ),
    ];

    // Act
    let mut actual_results = Vec::with_capacity(cases.len());
    for (_, case_deps, case_params, _) in &cases {
        actual_results.push(poll_ready(reconcile_credential_store(
            case_deps,
            case_params.clone(),
            payload,
        ))?);
    }

    // Assert
    for (actual, (case_name, _, _, expected_err)) in actual_results.into_iter().zip(cases) {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert_eq!(
        inspect_substitute_snapshot(&store_port).stage_record_count,
        0
    );
    Ok(())
} // preflight_member_lookup_mismatch_and_acceptance_refusals_fail_closed

/// Covers: XA-03, IW-04, BRANCH-RECONCILE-UNSUPPORTED-OUTCOME-RECORD-VERSION
/// Contract: verify_supported_outcome_record_version admits versions present in member.declaration.supported_outcome_record_versions() and refuses versions absent from the set with UnsupportedOutcomeRecordVersion.
/// Arrange: default CredentialStoreDeclaration supporting V1 alongside an empty BTreeSet<SettlementOutcomeRecordVersion> omitting V1.
/// Act: invoke verify_supported_outcome_record_version on both version sets, and format/classify the returned UnsupportedOutcomeRecordVersion error.
/// Assert: declaration's supported set returns Ok(()), empty set returns Err(UnsupportedOutcomeRecordVersion { LinuxSecretService, V1 }), and the error classifies as InspectCallerPreconditions with canonical Display output.
#[test]
fn unsupported_outcome_record_version_surface_and_guard_are_verified() {
    // Arrange
    let declaration = build_credential_store_declaration(Default::default());
    let empty_versions = BTreeSet::new();
    let expected_err = CredentialStoreReconcileError::UnsupportedOutcomeRecordVersion {
        identifier: CredentialStoreIdentifier::LinuxSecretService,
        record_version: SettlementOutcomeRecordVersion::V1,
    };

    // Act
    let admitted = super::validation_and_settlement::verify_supported_outcome_record_version(
        CredentialStoreIdentifier::LinuxSecretService,
        declaration.supported_outcome_record_versions(),
        SettlementOutcomeRecordVersion::V1,
    );
    let refused = super::validation_and_settlement::verify_supported_outcome_record_version(
        CredentialStoreIdentifier::LinuxSecretService,
        &empty_versions,
        SettlementOutcomeRecordVersion::V1,
    );
    let rendered = expected_err.to_string();
    let classification = expected_err.recovery_classification();

    // Assert
    assert_eq!(admitted, Ok(()));
    assert_eq!(refused, Err(expected_err));
    assert!(rendered.contains("linux_secret_service"));
    assert!(rendered.contains("v1"));
    assert_eq!(
        classification,
        super::interface::CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
    );
} // unsupported_outcome_record_version_surface_and_guard_are_verified

/// Covers: XA-03, IW-04, BRANCH-RECONCILE-RESUME-STORE-ERROR, BRANCH-RECONCILE-RESUME-UNEXPECTED-STORE-OUTPUT
/// Contract: ResumeStageByKey store errors (RecordNotFound, LiveLeaseConflict, and PreCustodyUnavailable member error) are preserved verbatim inside IdempotencyStore, and non-conforming IdempotencyStoreOutput arms fail closed with UnexpectedIdempotencyStoreOutput.
/// Arrange: an empty IdempotencyStorePortSubstitute (RecordNotFound), a live-seeded substitute (LiveLeaseConflict) then transitioned to PreCustodyUnavailable, and a CorruptedIdempotencyStoreFaultProbe emitting StageLeaseRenewed on ResumeStageByKey.
/// Act: invoke reconcile_credential_store across all four scenarios and invoke extract_resumed_or_replay on the corrupted output.
/// Assert: empty store returns RecordNotFound verbatim, live store returns LiveLeaseConflict verbatim, offline store preserves StorageBackendOffline via downcast, and corrupted output fails closed with UnexpectedIdempotencyStoreOutput.
#[test]
fn resume_stage_store_error_and_unexpected_output_fail_closed() -> ReconcileUnitTestReturn {
    // Arrange
    let params = build_credential_store_reconcile_params(Default::default());
    let payload = build_credential_store_reconcile_payload(Default::default());
    let stage_key = payload.stage_key.into_stage_idempotency_key();
    let issued_at = payload.stage_key.issued_at_unix_millis();
    let ns = params
        .idempotency_store_params
        .plan_params
        .namespace()
        .clone();
    let lease_ms = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let cred_port = Arc::new(ScriptedCredentialStorePort::new(Vec::new(), Vec::new()));

    let wrap_resume_refusal = |refusal| {
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal,
                unconsumed_single_use_slots: Vec::new(),
            }),
        ))
    };
    let deps_not_found = make_default_deps(cred_port.clone(), make_substitute(issued_at));
    let expected_not_found =
        wrap_resume_refusal(IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
            RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                record_key: NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                    namespace: ns.clone(),
                    key: stage_key,
                }),
            }),
        )));

    let live_store = make_substitute(issued_at);
    let live_token = seed_in_flight_stage(&live_store, &params, stage_key, Some(0x21))?;
    let deps_live = make_default_deps(cred_port.clone(), live_store.clone());
    let expected_live_lease = InFlightStageLease::try_new(InFlightStageLeaseConstructorParams {
        stage_key: NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
            namespace: ns.clone(),
            stage_key,
        })?,
        active_fencing_token: live_token,
        lease_expires_at_unix_millis: issued_at.saturating_add(lease_ms),
    })?;
    let expected_live_conflict = wrap_resume_refusal(
        IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
            LiveLeaseConflictContext::from_in_flight_lease(LiveLeaseConflictFromLeaseParams {
                lease: InFlightRecordLease::Stage(expected_live_lease),
            }),
        )),
    );

    let wrong_out = || {
        make_corrupted_renewed_output(
            &ns,
            stage_key,
            FencingToken::initial(),
            payload.call_started_at_unix_millis,
        )
    };
    let deps_wrong = make_default_deps(
        cred_port,
        Arc::new(CorruptedIdempotencyStoreFaultProbe::new_fault_only(
            IdempotencyStoreOperationKind::ResumeStageByKey,
            vec![wrong_out()],
        )),
    );

    // Act
    let r_not_found = poll_ready(reconcile_credential_store(
        &deps_not_found,
        params.clone(),
        payload,
    ))?;
    let r_live = poll_ready(reconcile_credential_store(
        &deps_live,
        params.clone(),
        payload,
    ))?;
    transition_substitute_state(
        &live_store,
        IdempotencyStoreSubstituteState::PreCustodyUnavailable,
    );
    let r_offline = poll_ready(reconcile_credential_store(
        &deps_live,
        params.clone(),
        payload,
    ))?;
    let r_wrong_call = poll_ready(reconcile_credential_store(&deps_wrong, params, payload))?;
    let r_wrong_extract = super::engine::extract_resumed_or_replay(wrong_out());

    // Assert
    let expected_offline_member = IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
    };
    let expected_offline = CredentialStoreReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(expected_offline_member),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let expected_wrong_call = CredentialStoreReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        ),
    ));
    assert_eq!(r_not_found, Err(expected_not_found));
    assert_eq!(r_live, Err(expected_live_conflict));
    let offline_member = r_offline.as_ref().err().and_then(|e| {
        e.downcast_idempotency_member_source::<IdempotencyStoreSubstituteMemberError>()
    });
    assert_eq!(offline_member, Some(&expected_offline_member));
    assert_eq!(r_offline, Err(expected_offline));
    assert!(
        r_wrong_call
            .as_ref()
            .is_err_and(CredentialStoreReconcileError::requires_operator_escalation)
    );
    assert_eq!(r_wrong_call, Err(expected_wrong_call));
    assert_eq!(
        r_wrong_extract,
        Err(
            CredentialStoreReconcileError::UnexpectedIdempotencyStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                received_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )
    );
    Ok(())
} // resume_stage_store_error_and_unexpected_output_fail_closed

/// Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-SETTLED-REPLAY-INCOMPATIBLE-RECORD, BRANCH-RECONCILE-ALREADY-SETTLED-OUTPUT-REPLAY
/// Contract: SettledReplay records with incompatible output slot schemas fail closed with IncompatibleSettledOutcomeRecord, while conforming SettledReplay records from stateful IdempotencyStorePortSubstitute construct deterministic AlreadySettledReplay outcomes for both single-slot and transition plans without invoking ICredentialStorePort.
/// Arrange: one CorruptedIdempotencyStoreFaultProbe returning a PublicSingleUseClaimOnce SettledReplay, plus two real IdempotencyStorePortSubstitute instances seeded with settled OutputProducts records for RotateWrappingKey and FinalizeWrappingKey.
/// Act: invoke reconcile_credential_store for all three cases.
/// Assert: incompatible record fails with IncompatibleSettledOutcomeRecord; both valid replays resolve to Ok(AlreadySettledReplay) with observed_slot == None and zero ICredentialStorePort calls.
#[test]
fn settled_replay_validates_schema_and_reconstructs_outcomes_without_keystore_calls()
-> ReconcileUnitTestReturn {
    // Arrange
    let rotate_params = build_credential_store_reconcile_params(Default::default());
    let payload = build_credential_store_reconcile_payload(Default::default());
    let stage_key = payload.stage_key.into_stage_idempotency_key();
    let issued_at = payload.stage_key.issued_at_unix_millis();
    let incompat_token = FencingToken::initial().advance()?;
    let settled_at = payload.call_started_at_unix_millis;
    let finalize_slot = build_wrapping_key_slot_id(Default::default());
    let FinalizeParamsAndKey {
        params: finalize_params,
        stage_key: finalize_key,
    } = make_finalize_params_and_key(finalize_slot);
    let finalize_payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(finalize_key),
            call_started_at_unix_millis: Some(settled_at),
            expected_fingerprint: None,
        });

    let incompat_slot =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0,
            custody_mode: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            single_use_custody_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            )),
        })?;
    let incompat_resp = make_corrupted_settled_replay_response(
        &rotate_params,
        stage_key,
        incompat_token,
        settled_at,
        settled_at.saturating_add(60_000),
        incompat_slot,
        vec![0xAA; 16],
    )?;

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(Vec::new(), Vec::new()));
    let deps_incompat = make_default_deps(
        cred_port.clone(),
        Arc::new(CorruptedIdempotencyStoreFaultProbe::new_fault_only(
            IdempotencyStoreOperationKind::ResumeStageByKey,
            vec![incompat_resp],
        )),
    );
    let rotate_store = make_substitute(issued_at);
    let seeded_rotate = seed_settled_output_products_stage(
        &rotate_store,
        &rotate_params,
        stage_key,
        Some(0xBB),
        vec![0xBB; 144],
    )?;
    let deps_rotate = make_default_deps(cred_port.clone(), rotate_store);
    let finalize_store = make_substitute(finalize_key.issued_at_unix_millis());
    let seeded_finalize = seed_settled_output_products_stage(
        &finalize_store,
        &finalize_params,
        finalize_key.into_stage_idempotency_key(),
        None,
        vec![0xCC; 144],
    )?;
    let deps_finalize = make_default_deps(cred_port.clone(), finalize_store);

    // Act
    let r_incompat = poll_ready(reconcile_credential_store(
        &deps_incompat,
        rotate_params.clone(),
        payload,
    ))?;
    let r_rotate = poll_ready(reconcile_credential_store(
        &deps_rotate,
        rotate_params.clone(),
        payload,
    ))??;
    let r_finalize = poll_ready(reconcile_credential_store(
        &deps_finalize,
        finalize_params.clone(),
        finalize_payload,
    ))??;

    // Assert
    assert_eq!(
        r_incompat,
        Err(
            CredentialStoreReconcileError::IncompatibleSettledOutcomeRecord(Box::new(
                IncompatibleSettledOutcomeContext {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    settled_fencing_token: incompat_token,
                }
            ))
        )
    );
    let expected_rotate = CredentialStoreReconcileOutcome::new_slot_transition(
        SlotTransitionReconcileOutcomeParams {
            resolution: CredentialStoreReconcileResolution::AlreadySettledReplay,
            receipt_params: crate::port::SlotTransitionReceiptParams {
                member_identifier: rotate_params.credential_store_identifier,
                holder_principal: rotate_params.stage_plan_params.holder_principal().clone(),
                operation: crate::port::SlotTransitionOperationKind::RotateWrappingKey,
                slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                settled_fencing_token: seeded_rotate.settled_fencing_token,
            },
            retention_expires_at_unix_millis: seeded_rotate.retention_expires_at_unix_millis,
            observed_slot: None,
        },
    );
    let expected_finalize =
        CredentialStoreReconcileOutcome::new_single_slot(SingleSlotReconcileOutcomeParams {
            resolution: CredentialStoreReconcileResolution::AlreadySettledReplay,
            receipt_params: crate::port::SingleSlotIrreversibleReceiptParams {
                member_identifier: finalize_params.credential_store_identifier,
                holder_principal: finalize_params.stage_plan_params.holder_principal().clone(),
                operation: crate::port::SingleSlotIrreversibleOperationKind::FinalizeWrappingKey,
                target_slot_id: finalize_slot,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                settled_fencing_token: seeded_finalize.settled_fencing_token,
            },
            retention_expires_at_unix_millis: seeded_finalize.retention_expires_at_unix_millis,
            observed_slot: None,
        });
    assert_eq!(r_rotate, expected_rotate);
    assert_eq!(r_finalize, expected_finalize);
    assert!(cred_port.inspect_calls.lock().is_ok_and(|v| v.is_empty()));
    assert!(cred_port.invoke_calls.lock().is_ok_and(|v| v.is_empty()));
    Ok(())
} // settled_replay_validates_schema_and_reconstructs_outcomes_without_keystore_calls
