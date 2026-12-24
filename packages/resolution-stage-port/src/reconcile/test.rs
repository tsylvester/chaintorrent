//! Unit tests for `ResolutionStageReconcileOutcomeKind` ordering and projections, secret-free `Debug`/`Display`/`Error::source`/equality, and `mock_reconcile_resolution_stage`.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, ObservedSettlementFactKind,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
    RecoveredSingleUseInputs,
};
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::acceptance::ResolutionStageCompositionRefusal;
use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError, ResolutionStageIdentifier,
    ResolutionStageOperationKind, ResolutionStageOutputForm,
    ResolutionStageUnconsumedSingleUseInputs, ResolutionStageUnconsumedSingleUseInputsParams,
};
use crate::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageMemberErrorParams,
};

use super::interface::{
    ReconcileResolutionStageFn, ResolutionStageReconcileError, ResolutionStageReconcileOutcome,
    ResolutionStageReconcileOutcomeKind, ResolutionStageUnresolvableCause,
};
use super::mock::{
    ReconciledObservedFailureOverrides, ResolutionStageReconcileDepsOverrides,
    ResolutionStageReconcileEntryOverrides, ResolutionStageReconcileMemberOverrides,
    ResolutionStageReconcileParamsOverrides, ResolutionStageReconcilePayloadOverrides,
    ResolutionStageReconcileReportOverrides, build_reconciled_already_settled_failure,
    build_reconciled_already_settled_output, build_reconciled_deferred_retry,
    build_reconciled_live_lease_conflict, build_reconciled_observed_failure,
    build_reconciled_settled_output, build_reconciled_unresolvable_record,
    build_resolution_stage_reconcile_deps, build_resolution_stage_reconcile_entry,
    build_resolution_stage_reconcile_member, build_resolution_stage_reconcile_params,
    build_resolution_stage_reconcile_payload, build_resolution_stage_reconcile_report,
    mock_reconcile_resolution_stage,
};
use super::test_harness::{ScriptedStagePort, SentinelMemberError, make_exec_key, poll_ready};

/// Covers: XA-03@v2, BRANCH-RECONCILE-OUTCOME-KIND-ORDER-AND-PROJECTIONS
/// Contract: ResolutionStageReconcileOutcomeKind::ALL is strictly ascending under derived Ord and BTreeSet, maps each variant to its distinct snake-case name, flags operator escalation solely on UnresolvableForEscalation, and report/entry/outcome helpers tally exact counts and move entries out intact.
/// Arrange: reversed ResolutionStageReconcileOutcomeKind::ALL and a ResolutionStageReconcileReport carrying one entry of each of the seven outcome variants.
/// Act: insert reversed kinds into BTreeSet, read name() and requires_operator_escalation() across all seven variants, query every report count helper, and consume entries via into_entries().
/// Assert: BTreeSet order equals ALL, names match all seven expected spellings, only UnresolvableForEscalation returns true, all report counts equal exact category totals (1, 1, 2, 2, 1), has_unresolvable_entries() is true, and into_entries() returns all 7 entries intact.
#[test]
fn outcome_kind_order_names_escalation_and_report_counts_match_contract() {
    // Arrange
    let mut reversed = ResolutionStageReconcileOutcomeKind::ALL;
    reversed.reverse();
    let entries = vec![
        build_resolution_stage_reconcile_entry(ResolutionStageReconcileEntryOverrides {
            stage_key: Some(make_exec_key(0x01, 100)),
            outcome: Some(ResolutionStageReconcileOutcome::SettledOutput(Box::new(
                build_reconciled_settled_output(Default::default()),
            ))),
        }),
        build_resolution_stage_reconcile_entry(ResolutionStageReconcileEntryOverrides {
            stage_key: Some(make_exec_key(0x02, 100)),
            outcome: Some(ResolutionStageReconcileOutcome::SettledObservedFailure(
                Box::new(build_reconciled_observed_failure(Default::default())),
            )),
        }),
        build_resolution_stage_reconcile_entry(ResolutionStageReconcileEntryOverrides {
            stage_key: Some(make_exec_key(0x03, 100)),
            outcome: Some(ResolutionStageReconcileOutcome::AlreadySettledOutput(
                Box::new(build_reconciled_already_settled_output(Default::default())),
            )),
        }),
        build_resolution_stage_reconcile_entry(ResolutionStageReconcileEntryOverrides {
            stage_key: Some(make_exec_key(0x04, 100)),
            outcome: Some(
                ResolutionStageReconcileOutcome::AlreadySettledObservedFailure(Box::new(
                    build_reconciled_already_settled_failure(Default::default()),
                )),
            ),
        }),
        build_resolution_stage_reconcile_entry(ResolutionStageReconcileEntryOverrides {
            stage_key: Some(make_exec_key(0x05, 100)),
            outcome: Some(ResolutionStageReconcileOutcome::DeferredLiveLeaseConflict(
                Box::new(build_reconciled_live_lease_conflict(Default::default())),
            )),
        }),
        build_resolution_stage_reconcile_entry(ResolutionStageReconcileEntryOverrides {
            stage_key: Some(make_exec_key(0x06, 100)),
            outcome: Some(ResolutionStageReconcileOutcome::DeferredForRetry(Box::new(
                build_reconciled_deferred_retry(Default::default()),
            ))),
        }),
        build_resolution_stage_reconcile_entry(ResolutionStageReconcileEntryOverrides {
            stage_key: Some(make_exec_key(0x07, 100)),
            outcome: Some(ResolutionStageReconcileOutcome::UnresolvableForEscalation(
                Box::new(build_reconciled_unresolvable_record(Default::default())),
            )),
        }),
    ];
    let report = build_resolution_stage_reconcile_report(ResolutionStageReconcileReportOverrides {
        entries: Some(entries),
        ..Default::default()
    });

    // Act
    let sorted: Vec<_> = reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let names: Vec<_> = ResolutionStageReconcileOutcomeKind::ALL
        .into_iter()
        .map(ResolutionStageReconcileOutcomeKind::name)
        .collect();
    let escalation_flags: Vec<_> = ResolutionStageReconcileOutcomeKind::ALL
        .into_iter()
        .map(ResolutionStageReconcileOutcomeKind::requires_operator_escalation)
        .collect();
    let entry_kinds: Vec<_> = report.entries.iter().map(|e| e.outcome_kind()).collect();
    let entry_escalations: Vec<_> = report
        .entries
        .iter()
        .map(|e| e.requires_operator_escalation())
        .collect();
    let counts = (
        report.settled_output_count(),
        report.settled_observed_failure_count(),
        report.already_settled_count(),
        report.deferred_count(),
        report.unresolvable_count(),
        report.has_unresolvable_entries(),
    );
    let moved = report.into_entries();

    // Assert
    assert_eq!(
        sorted.as_slice(),
        ResolutionStageReconcileOutcomeKind::ALL.as_slice()
    );
    for pair in ResolutionStageReconcileOutcomeKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        names,
        vec![
            "settled_output",
            "settled_observed_failure",
            "already_settled_output",
            "already_settled_observed_failure",
            "deferred_live_lease_conflict",
            "deferred_for_retry",
            "unresolvable_for_escalation",
        ]
    );
    assert_eq!(
        escalation_flags,
        vec![false, false, false, false, false, false, true]
    );
    assert_eq!(
        entry_kinds.as_slice(),
        ResolutionStageReconcileOutcomeKind::ALL.as_slice()
    );
    assert_eq!(entry_escalations, escalation_flags);
    assert_eq!(counts, (1, 1, 2, 2, 1, true));
    assert_eq!(moved.len(), 7);
} // outcome_kind_order_names_escalation_and_report_counts_match_contract

/// Covers: XA-03@v2, BRANCH-RECONCILE-DEBUG-DISPLAY-SOURCE-AND-EQUALITY
/// Contract: Debug and Display across reconcile member, outcomes, report, unresolvable cause, and reconcile error emit secret-free metadata/descriptors alone, Error::source delegates to carried callee errors and returns None on local variants, and PartialEq compares outer fields including constant-time custody content equality.
/// Arrange: a non-Debug port member, a ReconciledObservedFailure carrying a secret canary inside RecoveredSingleUseInputs and an opaque SentinelMemberError, two ReconciledObservedFailure values differing only in secret bytes, all callee-wrapped and local ResolutionStageUnresolvableCause variants, and callee-wrapped and local ResolutionStageReconcileError variants.
/// Act: format Debug/Display across all types, inspect Error::source() with downcast_ref, and evaluate PartialEq.
/// Assert: no formatted string contains the secret canary, Error::source() downcasts to exact callee error types (including nested SentinelMemberError) and returns None on local variants, and PartialEq distinguishes differing secret custody content while matching identical values.
#[test]
fn debug_display_error_source_and_outer_equality_are_secret_free_and_exact() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let make_recovered = |bytes: [u8; 32]| -> RecoveredSingleUseInputs {
        let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: secret_form,
            secret_bytes: bytes.to_vec(),
        })
        .expect("valid 32-byte WrappingKey");
        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: su_form,
            material: SingleUseMaterial::Secret(secret),
        })
        .expect("valid SingleUseWrapper");
        let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
            slot_index: 0,
            slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
            value: SingleUseCustodyValue::RawWrapper(wrapper),
        })
        .expect("valid custody slot");
        RecoveredSingleUseInputs::from_custody_slots(vec![slot])
    };
    let canary_bytes = *b"TOP_SECRET_RECONCILE_CANARY_0001";
    let alt_bytes = *b"TOP_SECRET_RECONCILE_CANARY_0002";
    let make_stage_err = |code: u32| -> ResolutionStageError {
        let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: secret_form,
            secret_bytes: canary_bytes.to_vec(),
        })
        .expect("valid secret");
        let extra = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: su_form,
            material: SingleUseMaterial::Secret(secret),
        })
        .expect("valid wrapper");
        ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
            disposition: ResolutionStageDisposition::PreEffectFailure,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            source: Box::new(SentinelMemberError { code }),
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::from_parts(
                ResolutionStageUnconsumedSingleUseInputsParams {
                    signed_intents: Vec::new(),
                    extra_single_use: vec![extra],
                },
            ),
        })
        .expect("valid member error")
    };
    let obs_a = build_reconciled_observed_failure(ReconciledObservedFailureOverrides {
        stage_error: Some(Box::new(make_stage_err(77))),
        released_unconsumed_inputs: Some(make_recovered(canary_bytes)),
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        ..Default::default()
    });
    let obs_a_copy = build_reconciled_observed_failure(ReconciledObservedFailureOverrides {
        stage_error: Some(Box::new(make_stage_err(77))),
        released_unconsumed_inputs: Some(make_recovered(canary_bytes)),
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        ..Default::default()
    });
    let obs_b = build_reconciled_observed_failure(ReconciledObservedFailureOverrides {
        stage_error: Some(Box::new(make_stage_err(77))),
        released_unconsumed_inputs: Some(make_recovered(alt_bytes)),
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        ..Default::default()
    });
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
        member_identifier: None,
        source: Box::new(SentinelMemberError { code: 42 }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let cause_store = ResolutionStageUnresolvableCause::IdempotencyStore(Box::new(store_err));
    let cause_stage =
        ResolutionStageUnresolvableCause::ResolutionStage(Box::new(make_stage_err(88)));
    let cause_prim = ResolutionStageUnresolvableCause::IdempotencyPrimitive(
        IdempotencyPrimitiveError::ZeroIssueTimestamp,
    );
    let cause_store_decl = ResolutionStageUnresolvableCause::IdempotencyStoreDeclaration(
        IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
    );
    let cause_stage_decl = ResolutionStageUnresolvableCause::StageDeclaration(
        ResolutionStageDeclarationError::EmptyHealthProbeComponents,
    );
    let cause_dep = ResolutionStageUnresolvableCause::DeploymentIdentity(
        DeploymentIdentityError::EmptyProductEncoding,
    );
    let cause_local = ResolutionStageUnresolvableCause::TimestampPrecedesObservation {
        observed_at_unix_millis: 500,
        reconciled_at_unix_millis: 400,
    };
    let err_acceptance = ResolutionStageReconcileError::Acceptance(
        ResolutionStageCompositionRefusal::UnsupportedOperatingMode {
            member_id: ResolutionStageIdentifier::HedgedResolution,
            operating_mode: ResolutionOperatingMode::CacheOnly,
        },
    );
    let err_local = ResolutionStageReconcileError::UnexpectedLapsedRecordTable {
        expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        actual_table: IdempotencyRecordTableKind::SagaRuns,
    };
    let err_version = ResolutionStageReconcileError::OutcomeRecordVersionBelowMinimum {
        requested_version: SettlementOutcomeRecordVersion::V1,
        minimum_version: SettlementOutcomeRecordVersion::V1,
    };
    let member = build_resolution_stage_reconcile_member(
        ScriptedStagePort::new(Vec::new()),
        ResolutionStageReconcileMemberOverrides::default(),
    );

    // Act
    let member_dbg = format!("{member:?}");
    let obs_dbg = format!("{obs_a:?}");
    let eq_same = obs_a == obs_a_copy;
    let eq_diff = obs_a == obs_b;
    let cause_stage_dbg = format!("{cause_stage:?}");
    let cause_stage_disp = format!("{cause_stage}");
    let err_local_disp = format!("{err_local}");
    let err_version_disp = format!("{err_version}");

    // Assert
    assert!(member_dbg.contains("ResolutionStageReconcileMember"));
    assert!(!obs_dbg.contains("TOP_SECRET_RECONCILE_CANARY"));
    assert!(!cause_stage_dbg.contains("TOP_SECRET_RECONCILE_CANARY"));
    assert!(!cause_stage_disp.contains("TOP_SECRET_RECONCILE_CANARY"));
    assert!(eq_same);
    assert!(!eq_diff);
    assert_eq!(
        cause_store
            .source()
            .and_then(|s| s.source())
            .and_then(|inner| inner.downcast_ref::<SentinelMemberError>()),
        Some(&SentinelMemberError { code: 42 })
    );
    assert_eq!(
        cause_stage
            .source()
            .and_then(|s| s.source())
            .and_then(|inner| inner.downcast_ref::<SentinelMemberError>()),
        Some(&SentinelMemberError { code: 88 })
    );
    assert_eq!(
        cause_prim
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::ZeroIssueTimestamp)
    );
    assert_eq!(
        cause_store_decl
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreDeclarationError>()),
        Some(&IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)
    );
    assert_eq!(
        cause_stage_decl
            .source()
            .and_then(|s| s.downcast_ref::<ResolutionStageDeclarationError>()),
        Some(&ResolutionStageDeclarationError::EmptyHealthProbeComponents)
    );
    assert_eq!(
        cause_dep
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert!(cause_local.source().is_none());
    assert!(err_acceptance.source().is_some());
    assert!(err_local.source().is_none());
    assert!(err_local_disp.contains("stage_leases_and_outcomes"));
    assert!(err_local_disp.contains("saga_runs"));
    assert!(err_version_disp.contains("v1"));
    assert_eq!(FencingToken::initial(), obs_a.previous_lapsed_token);
    let _ = Arc::new(member);
} // debug_display_error_source_and_outer_equality_are_secret_free_and_exact

/// Covers: XA-03@v2, BRANCH-MOCK-RECONCILE-RESOLUTION-STAGE
/// Contract: mock_reconcile_resolution_stage conforms to ReconcileResolutionStageFn with zero extra parameters and zero deps invocation, returning a ready Send future resolving to an empty conformant report whose expected_output_form matches accepted_input_form and observed_at_unix_millis equals payload.reconciled_at_unix_millis.
/// Arrange: empty ResolutionStageReconcileDeps (zero registered members), valid EnqueueGrantRequestBatch params, and payload at reconciled_at_unix_millis = 1_700_000_099_000.
/// Act: bind mock_reconcile_resolution_stage through ReconcileResolutionStageFn and poll its returned Send future to completion.
/// Assert: future returns Ok(report) with empty entries, next_cursor == None, observed_at_unix_millis == 1_700_000_099_000, and EnqueuedGrantRequestBatch expected_output_form with open_request_authorizes_nothing == true.
#[test]
fn mock_reconcile_resolution_stage_returns_empty_conformant_report_without_calling_deps() {
    // Arrange
    let fn_ptr: ReconcileResolutionStageFn = mock_reconcile_resolution_stage;
    let deps =
        build_resolution_stage_reconcile_deps(ResolutionStageReconcileDepsOverrides::default());
    let params =
        build_resolution_stage_reconcile_params(ResolutionStageReconcileParamsOverrides::default());
    let payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            reconciled_at_unix_millis: Some(1_700_000_099_000),
            ..Default::default()
        });

    // Act
    let result = poll_ready(fn_ptr(&deps, params, payload));

    // Assert
    let report = result.expect("mock_reconcile_resolution_stage must return Ok");
    assert!(report.entries.is_empty());
    assert_eq!(report.next_cursor, None);
    assert_eq!(report.observed_at_unix_millis, 1_700_000_099_000);
    assert_eq!(
        report.operation_kind,
        ResolutionStageOperationKind::EnqueueGrantRequestBatch
    );
    assert!(matches!(
        report.expected_output_form,
        ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            open_request_authorizes_nothing: true,
            ..
        }
    ));
} // mock_reconcile_resolution_stage_returns_empty_conformant_report_without_calling_deps
