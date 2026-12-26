//! Unit tests for [`super::SeedHostReconcileError`] disposition/escalation classification and telemetry summary.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalKind, IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PostCustodyMemberErrorParamsOverrides, PreCustodyMemberErrorParamsOverrides,
    PreCustodyReceiptRefusalErrorParamsOverrides, PreCustodyRefusalErrorParamsOverrides,
    ReceiptFormRefusalContext, ReplayedFailureErrorParamsOverrides,
    ScopedReceiptFormRefusalParamsOverrides, build_already_claimed_output_context,
    build_key_payload_mismatch_context, build_lease_lapsed_context,
    build_live_lease_conflict_context, build_post_custody_member_error_params,
    build_pre_custody_member_error_params, build_pre_custody_receipt_refusal_error_params,
    build_pre_custody_refusal_error_params, build_record_already_settled_context,
    build_record_not_found_context, build_record_not_settled_context,
    build_replayed_failure_error_params, build_scoped_receipt_form_refusal_params,
    build_superseded_fencing_token_context,
};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{SeedHostIdentifier, SeedHostOperationKind, SeedHostOutputSlot};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostDisposition, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParamsOverrides, SeedHostInfallibleCause, SeedHostLeaseTokenFailurePhase,
    SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
    SeedHostReplayDisposition, build_sample_seed_host_member_error,
    build_seed_host_custody_challenge_failure_detail, build_seed_host_error_params,
    build_seed_host_holding_conflict_detail,
};
use crate::port::build_seed_host_lease_context;

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileErrorKind, SeedHostReconcileFailureDisposition,
    SeedHostReconcileOutputViolationKind, SeedHostReconcileValidationError,
};
use super::mock::{
    SeedHostReconcileOutputViolationOverrides, build_seed_host_reconcile_output_violation,
    build_seed_host_store_record_integrity_error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SampleStoreSourceError(&'static str);

impl Display for SampleStoreSourceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for SampleStoreSourceError {}

/// Covers: XA-03@v3, SW-03@v3, BRANCH-ERROR-DISPOSITION-AND-ESCALATION-CLASSIFICATION
/// Contract: SeedHostReconcileError classifies every reconcile variant, IdempotencyStoreError arm/slot, and SeedHostError arm/disposition onto the exact SeedHostReconcileErrorKind, SeedHostReconcileFailureDisposition, requires_operator_escalation, and secret-free SeedHostReconcileErrorInstrumentationView.
/// Arrange: table of SeedHostReconcileError instances covering every reconcile variant, every IdempotencyStoreError refusal/slot/disposition combination, and every SeedHostError refusal/disposition combination.
/// Act: evaluate error_kind(), failure_disposition(), requires_operator_escalation(), and instrumentation_summary() on each case.
/// Assert: every case matches its exact expected (error_kind, failure_disposition, requires_operator_escalation) tuple and telemetry fields.
#[test]
fn reconcile_error_classifies_every_variant_disposition_and_telemetry_projection() {
    // Arrange
    let stage_key = build_stage_idempotency_key(Default::default());
    let token_1 = FencingToken::initial();
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });

    let lease_context = build_seed_host_lease_context(Default::default());
    let store_refusals = [
        (
            IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
        ),
        (
            IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                build_record_not_found_context(Default::default()),
            )),
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
        ),
        (
            IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(Default::default()),
            )),
            SeedHostReconcileFailureDisposition::ContendedOrSupersededLease,
        ),
        (
            IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                build_superseded_fencing_token_context(Default::default()),
            )),
            SeedHostReconcileFailureDisposition::ContendedOrSupersededLease,
        ),
        (
            IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                build_record_already_settled_context(Default::default()),
            )),
            SeedHostReconcileFailureDisposition::AlreadySettledFailureReplay,
        ),
        (
            IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(build_lease_lapsed_context(
                Default::default(),
            ))),
            SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient,
        ),
        (
            IdempotencyStorePreCustodyRefusal::RecordNotSettled(Box::new(
                build_record_not_settled_context(Default::default()),
            )),
            SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient,
        ),
        (
            IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
                build_key_payload_mismatch_context(Default::default()),
            )),
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(Box::new(
                build_already_claimed_output_context(Default::default()),
            )),
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
    ];
    let store_receipt_slots = [
        (
            OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
            },
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
        ),
        (
            OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                rejected_slot: IdempotencyStoreUniversalSlotKind::EmittedOutputForm,
            },
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
            },
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
    ];
    let seed_host_causes = [
        (
            SeedHostInfallibleCause::UnselectedIdentifier {
                identifier: SeedHostIdentifier::Rqbit,
                attribute_member_id: true,
                unconsumed_single_use_ticket: None,
            },
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
        ),
        (
            SeedHostInfallibleCause::PreEffectRefusal {
                disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostPreEffectRefusal::LiveLeaseConflict {
                    stage_key,
                    active_fencing_token: token_2,
                },
                unconsumed_single_use_ticket: None,
            },
            SeedHostReconcileFailureDisposition::ContendedOrSupersededLease,
        ),
        (
            SeedHostInfallibleCause::SupersededLeaseToken {
                member_id: Some(SeedHostIdentifier::Owned),
                stage_key,
                presented_token: token_1,
                current_grant: token_2,
                phase: SeedHostLeaseTokenFailurePhase::PreEffect {
                    unconsumed_single_use_ticket: None,
                },
            },
            SeedHostReconcileFailureDisposition::ContendedOrSupersededLease,
        ),
        (
            SeedHostInfallibleCause::ReplayedFailure {
                disposition: SeedHostReplayDisposition::ValueRefusal,
                member_id: Some(SeedHostIdentifier::Owned),
                stage_key,
                outcome: Box::new(
                    boundary_wrappers::idempotency_primitives::build_settlement_outcome_envelope(
                        Default::default(),
                    ),
                ),
            },
            SeedHostReconcileFailureDisposition::AlreadySettledFailureReplay,
        ),
        (
            SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostAnyDispositionRefusal::OutputReceiptForm {
                    slot: SeedHostOutputSlot::Root,
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            },
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(
                    build_seed_host_holding_conflict_detail(Default::default()),
                )),
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            },
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(SeedHostIdentifier::Rqbit),
                refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                    build_seed_host_custody_challenge_failure_detail(Default::default()),
                )),
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            },
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            SeedHostInfallibleCause::from_member_source(
                SeedHostIdentifier::Owned,
                build_sample_seed_host_member_error(Default::default()),
                SeedHostDispositionCustody::PostOrInFlight {
                    disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                },
            ),
            SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient,
        ),
        (
            SeedHostInfallibleCause::from_member_source(
                SeedHostIdentifier::Owned,
                build_sample_seed_host_member_error(Default::default()),
                SeedHostDispositionCustody::PostOrInFlight {
                    disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
                },
            ),
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            SeedHostInfallibleCause::from_member_source(
                SeedHostIdentifier::Owned,
                build_sample_seed_host_member_error(Default::default()),
                SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            ),
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
    ];

    let mut cases: Vec<(
        SeedHostReconcileError,
        SeedHostReconcileErrorKind,
        SeedHostReconcileFailureDisposition,
    )> = vec![
        (
            SeedHostReconcileError::UnselectedMember {
                identifier: SeedHostIdentifier::Owned,
                declared_member_id: None,
            },
            SeedHostReconcileErrorKind::UnselectedMember,
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
        ),
        (
            SeedHostReconcileError::Validation(
                SeedHostReconcileValidationError::ZeroReconcileStartTimestamp,
            ),
            SeedHostReconcileErrorKind::Validation,
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
        ),
        (
            SeedHostReconcileError::Acceptance(
                SeedHostCompositionRefusal::OperationNotAdmittedByScope {
                    member_id: SeedHostIdentifier::Rqbit,
                    operation: SeedHostOperationKind::PinCustody,
                },
            ),
            SeedHostReconcileErrorKind::Acceptance,
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
        ),
        (
            SeedHostReconcileError::StoreRecordIntegrity(Box::new(
                build_seed_host_store_record_integrity_error(Default::default()),
            )),
            SeedHostReconcileErrorKind::StoreRecordIntegrity,
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            SeedHostReconcileError::EmittedOutputViolation(Box::new(
                build_seed_host_reconcile_output_violation(
                    SeedHostReconcileOutputViolationOverrides {
                        violation_kind: Some(
                            SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
                        ),
                        slot: Some(Some(SeedHostOutputSlot::Locator)),
                        ..Default::default()
                    },
                ),
            )),
            SeedHostReconcileErrorKind::EmittedOutputViolation,
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            SeedHostReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_replayed_failure(build_replayed_failure_error_params(
                    ReplayedFailureErrorParamsOverrides {
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        ..Default::default()
                    },
                )),
            )),
            SeedHostReconcileErrorKind::IdempotencyStore,
            SeedHostReconcileFailureDisposition::AlreadySettledFailureReplay,
        ),
        (
            SeedHostReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_pre_custody_member(
                    build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                        disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        source: Some(Box::new(SampleStoreSourceError("transient"))),
                        ..Default::default()
                    }),
                ),
            )),
            SeedHostReconcileErrorKind::IdempotencyStore,
            SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient,
        ),
        (
            SeedHostReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_post_custody_member(
                    build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
                        disposition: Some(
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        ),
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        source: Some(Box::new(SampleStoreSourceError("ambiguous"))),
                        ..Default::default()
                    }),
                ),
            )),
            SeedHostReconcileErrorKind::IdempotencyStore,
            SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient,
        ),
        (
            SeedHostReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_post_custody_member(
                    build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
                        disposition: Some(
                            IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                        ),
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        source: Some(Box::new(SampleStoreSourceError("settled post effect"))),
                        ..Default::default()
                    }),
                ),
            )),
            SeedHostReconcileErrorKind::IdempotencyStore,
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
        (
            SeedHostReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_pre_custody_member(
                    build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                        disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        source: Some(Box::new(SampleStoreSourceError("value refusal"))),
                        ..Default::default()
                    }),
                ),
            )),
            SeedHostReconcileErrorKind::IdempotencyStore,
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
        ),
    ];

    let store_unselected_index = cases.len();
    for (refusal, expected_disp) in store_refusals {
        cases.push((
            SeedHostReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_pre_custody_refusal(
                    build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        refusal: Some(refusal),
                        ..Default::default()
                    }),
                ),
            )),
            SeedHostReconcileErrorKind::IdempotencyStore,
            expected_disp,
        ));
    }
    for (target, expected_disp) in store_receipt_slots {
        cases.push((
            SeedHostReconcileError::IdempotencyStore(Box::new(
                IdempotencyStoreError::from_pre_custody_receipt_refusal(
                    build_pre_custody_receipt_refusal_error_params(
                        PreCustodyReceiptRefusalErrorParamsOverrides {
                            receipt_refusal: Some(ReceiptFormRefusalContext::from_scoped_slot(
                                build_scoped_receipt_form_refusal_params(
                                    ScopedReceiptFormRefusalParamsOverrides {
                                        target: Some(target),
                                        ..Default::default()
                                    },
                                ),
                            )),
                            ..Default::default()
                        },
                    ),
                ),
            )),
            SeedHostReconcileErrorKind::IdempotencyStore,
            expected_disp,
        ));
    }
    let seed_receipt_index = cases.len().saturating_add(4_usize);
    for (cause, expected_disp) in seed_host_causes {
        cases.push((
            SeedHostReconcileError::SeedHostPort {
                lease_context,
                source: Box::new(SeedHostError::new(build_seed_host_error_params(
                    SeedHostErrorParamsOverrides {
                        cause: Some(cause),
                        ..Default::default()
                    },
                ))),
            },
            SeedHostReconcileErrorKind::SeedHostPort,
            expected_disp,
        ));
    }

    // Act
    let evaluated: Vec<_> = cases
        .iter()
        .map(|(err, _, _)| {
            (
                err.error_kind(),
                err.failure_disposition(),
                err.requires_operator_escalation(),
                err.instrumentation_summary(),
            )
        })
        .collect();
    let emitted_summary = &evaluated[4].3;
    let store_summary = &evaluated[store_unselected_index].3;
    let seed_receipt_summary = &evaluated[seed_receipt_index].3;

    // Assert
    for ((_, expected_kind, expected_disposition), (kind, disp, escalates, summary)) in
        cases.iter().zip(&evaluated)
    {
        assert_eq!(*kind, *expected_kind);
        assert_eq!(*disp, *expected_disposition);
        assert_eq!(
            *escalates,
            expected_disposition.requires_operator_escalation()
        );
        assert_eq!(summary.error_kind, *expected_kind);
        assert_eq!(summary.failure_disposition, *expected_disposition);
        assert_eq!(
            summary.requires_operator_escalation,
            expected_disposition.requires_operator_escalation()
        );
    }

    assert_eq!(
        emitted_summary.output_violation_kind,
        Some(SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot)
    );
    assert_eq!(
        emitted_summary.rejected_output_slot,
        Some(SeedHostOutputSlot::Locator)
    );
    assert_eq!(
        store_summary.store_member,
        Some(IdempotencyStoreIdentifier::Redb)
    );
    assert_eq!(
        store_summary.store_disposition,
        Some(IdempotencyStoreDisposition::ValueRefusal)
    );
    assert_eq!(
        store_summary.store_refusal_kind,
        Some(IdempotencyStoreRefusalKind::UnselectedIdentifier)
    );
    assert_eq!(
        seed_receipt_summary.seed_host_disposition,
        Some(SeedHostDisposition::ValueRefusal)
    );
    assert_eq!(
        seed_receipt_summary.rejected_output_slot,
        Some(SeedHostOutputSlot::Root)
    );
} // reconcile_error_classifies_every_variant_disposition_and_telemetry_projection
