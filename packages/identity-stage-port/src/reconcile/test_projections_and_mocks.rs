//! Unit tests covering escalation cause/candidate projections, entry-outcome kind mappings, and `test-support` builders and function mock for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{ServiceDeduplicationForm, SingleUseCustodySlotForm};
use idempotency_store_port::error::{
    DeduplicationDescriptorSummaryOverrides, build_deduplication_descriptor_summary,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    BoundIdentityOutputOverrides, IdentityStageOutput, IdentityStageUnconsumedInputs,
    build_bound_identity_output,
};
use crate::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStagePostEffectMemberErrorParams,
    IdentityStagePostEffectMemberOutcome, IdentityStagePreEffectDisposition,
    IdentityStagePreEffectMemberErrorParams, IdentityStagePreEffectRecoveryAction,
    IdentityStageRecoveryAction, IdentityStageSettledRecoveryAction, StubIdentityStageMemberError,
    StubIdentityStageMemberErrorParamsOverrides, build_stub_identity_stage_member_error,
};

use super::interface::{
    IdentityStageEscalationCandidate, IdentityStageEscalationCause,
    IdentityStageReconcileEntryKind, IdentityStageReconcileEntryOutcome,
    IdentityStageReconcileOutputMismatch, ReconcileLapsedIdentityStageLeasesFn,
};
use super::mock::{
    IdentityStageEscalationCandidateOverrides, IdentityStageReconcileDepsOverrides,
    IdentityStageReconcileEntryRecordOverrides, IdentityStageReconcileMemberOverrides,
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    IdentityStageReconcileReportOverrides, build_identity_stage_escalation_candidate,
    build_identity_stage_reconcile_deps, build_identity_stage_reconcile_entry_record,
    build_identity_stage_reconcile_member, build_identity_stage_reconcile_params,
    build_identity_stage_reconcile_payload, build_identity_stage_reconcile_report,
    mock_reconcile_lapsed_identity_stage_leases,
};
use super::test_harness::{ScriptedIdentityStagePort, assert_params_compatible, poll_ready};

#[derive(Debug, PartialEq, Eq)]
struct UnrelatedProjectionError(u8);

impl Display for UnrelatedProjectionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "unrelated({})", self.0)
    }
}

impl Error for UnrelatedProjectionError {}

/// Covers: XA-03@v4, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-ESCALATION-PROJECTIONS@v2
/// Contract: `IdentityStageReconcileEntryOutcome::kind` maps all six variants bijectively, and `IdentityStageEscalationCause`/`IdentityStageEscalationCandidate` expose `port_error`, `downcast_member_source_ref`, and secret-free `Display`.
/// Arrange: all six `IdentityStageReconcileEntryOutcome` variants and all six `IdentityStageEscalationCause` variants including `PortError` holding a `StubIdentityStageMemberError` with sentinel text.
/// Act: inspect `kind()`, `port_error()`, `downcast_member_source_ref::<StubIdentityStageMemberError>()`, `downcast_member_source_ref::<UnrelatedProjectionError>()`, and `Display`.
/// Assert: all six entry kinds match `IdentityStageReconcileEntryKind::ALL`, `PortError` exposes the inner error and exact opaque member downcast while all non-`PortError` causes return `None`, and `Display` stays secret-free and omits opaque member error text.
#[test]
fn escalation_projections_and_entry_outcome_kinds_preserve_downcast_and_secret_free_display() {
    // Arrange
    let stub_member_err =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("OPAQUE_STAGE_SENTINEL_88C1".to_owned()),
            detail_code: Some(909),
        });
    let stage_err = IdentityStageError::from_post_effect_member_source(
        IdentityStagePostEffectMemberErrorParams {
            outcome: IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: IdentityStageSettledRecoveryAction::VerifyCustodyAndRollback,
            },
            failed_capability: IdentityStageFailedCapability::PqKeyCommitmentRotation,
            member_source: Box::new(stub_member_err.clone()),
        },
    );
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let dedup_summary =
        build_deduplication_descriptor_summary(DeduplicationDescriptorSummaryOverrides {
            deduplication_form: Some(ServiceDeduplicationForm::KeyRotationCounter {
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::MlDsa87,
            }),
            replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::RotationCounter)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
            ..Default::default()
        });
    let causes = vec![
        IdentityStageEscalationCause::UnexpectedSagaRunEntry { run_key },
        IdentityStageEscalationCause::InvalidStageKeyScope {
            scope_kind: IdempotencyScopeKind::SagaRun,
        },
        IdentityStageEscalationCause::MemoryOnlyCustodySlot {
            slot_index: 2,
            slot_form: SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            ),
        },
        IdentityStageEscalationCause::DeduplicationSummaryMismatch {
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_summary: dedup_summary,
        },
        IdentityStageEscalationCause::OutputMismatch(
            IdentityStageReconcileOutputMismatch::PrincipalForm {
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        IdentityStageEscalationCause::PortError(Box::new(stage_err)),
    ];
    let outcomes = [
        IdentityStageReconcileEntryOutcome::SettledOutput(Box::new(
            IdentityStageOutput::BoundIdentity(build_bound_identity_output(
                BoundIdentityOutputOverrides::default(),
            )),
        )),
        IdentityStageReconcileEntryOutcome::SettledObservedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
            recovery_action: IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
        },
        IdentityStageReconcileEntryOutcome::SettledAlreadyClaimed {
            recovery_action: IdentityStageRecoveryAction::UseExistingSettledOutput,
        },
        IdentityStageReconcileEntryOutcome::DeferredLiveLeaseConflict,
        IdentityStageReconcileEntryOutcome::DeferredPreEffectRetry {
            failed_capability: IdentityStageFailedCapability::IdentityBinding,
            recovery_action: IdentityStageRecoveryAction::RetryAfterResolvingDependency,
            error: Box::new(IdentityStageError::from_pre_effect_member_source(
                IdentityStagePreEffectMemberErrorParams {
                    disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
                    failed_capability: IdentityStageFailedCapability::IdentityBinding,
                    recovery_action:
                        IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
                    member_source: Box::new(stub_member_err.clone()),
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                },
            )),
        },
        IdentityStageReconcileEntryOutcome::EscalationRequired(Box::new(
            build_identity_stage_escalation_candidate(
                IdentityStageEscalationCandidateOverrides::default(),
            ),
        )),
    ];

    // Act & Assert
    let kinds: Vec<_> = outcomes
        .iter()
        .map(IdentityStageReconcileEntryOutcome::kind)
        .collect();
    assert_eq!(kinds, IdentityStageReconcileEntryKind::ALL);

    for (idx, cause) in causes.into_iter().enumerate() {
        let displayed = cause.to_string();
        assert!(!displayed.is_empty());
        assert!(!displayed.contains("OPAQUE_STAGE_SENTINEL_88C1"));
        let is_port_error = idx == 5;
        assert_eq!(cause.port_error().is_some(), is_port_error);
        let candidate: IdentityStageEscalationCandidate =
            build_identity_stage_escalation_candidate(IdentityStageEscalationCandidateOverrides {
                cause: Some(cause),
                ..Default::default()
            });
        if is_port_error {
            assert_eq!(
                candidate.downcast_member_source_ref::<StubIdentityStageMemberError>(),
                Some(&stub_member_err)
            );
            assert_eq!(
                candidate
                    .cause
                    .downcast_member_source_ref::<StubIdentityStageMemberError>(),
                Some(&stub_member_err)
            );
            assert!(
                candidate
                    .downcast_member_source_ref::<UnrelatedProjectionError>()
                    .is_none()
            );
        } else {
            assert!(
                candidate
                    .downcast_member_source_ref::<StubIdentityStageMemberError>()
                    .is_none()
            );
        }
    }
} // escalation_projections_and_entry_outcome_kinds_preserve_downcast_and_secret_free_display

/// Covers: XA-03@v4
/// Contract: `mock.rs` builders produce self-consistent owned structs and `mock_reconcile_lapsed_identity_stage_leases` implements `ReconcileLapsedIdentityStageLeasesFn` returning a report aligned with `params`.
/// Arrange: default `IdentityStageReconcileDeps`, `IdentityStageReconcileParams`, `IdentityStageReconcilePayload`, entry record, and report builders.
/// Act: invoke `mock_reconcile_lapsed_identity_stage_leases` through a `ReconcileLapsedIdentityStageLeasesFn` function pointer and poll to completion.
/// Assert: `params` aligns with its input forms, `report` aligns with `(store_identifier, identity_stage_identifier, operation_kind)`, and built entry/report counts match.
#[test]
fn mock_builders_and_function_mock_align_with_reconcile_params() {
    // Arrange
    let fn_ptr: ReconcileLapsedIdentityStageLeasesFn = mock_reconcile_lapsed_identity_stage_leases;
    let deps = build_identity_stage_reconcile_deps(IdentityStageReconcileDepsOverrides::default());
    let params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides::default());
    let entry = build_identity_stage_reconcile_entry_record(
        IdentityStageReconcileEntryRecordOverrides::default(),
    );
    let built_report =
        build_identity_stage_reconcile_report(IdentityStageReconcileReportOverrides {
            entries: Some(vec![entry]),
            ..Default::default()
        });
    let _member = build_identity_stage_reconcile_member(
        ScriptedIdentityStagePort::new(Vec::new()),
        IdentityStageReconcileMemberOverrides::default(),
    );

    // Act
    assert_params_compatible(&params);
    let report = poll_ready(fn_ptr(&deps, params.clone(), payload))
        .expect("mock_reconcile_lapsed_identity_stage_leases resolves Ok");

    // Assert
    assert_eq!(report.store_identifier, params.store_identifier);
    assert_eq!(
        report.identity_stage_identifier,
        params.identity_stage_identifier
    );
    assert_eq!(
        report.operation_kind,
        params.identity_stage_plan_params.operation_kind()
    );
    assert_eq!(report.scanned_count, 0);
    assert_eq!(report.deferred_pre_effect_retry_count, 0);
    assert_eq!(built_report.scanned_count, 1);
    assert_eq!(built_report.settled_output_count, 1);
    assert_eq!(built_report.deferred_pre_effect_retry_count, 0);
} // mock_builders_and_function_mock_align_with_reconcile_params
