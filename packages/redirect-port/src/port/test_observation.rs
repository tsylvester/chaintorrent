//! Unit tests for [`RedirectSettlementObservation`] and [`RedirectValidatedObservationView`] inspection and receipt verification in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_observed_service_settlement,
};

use crate::declaration::{
    RedirectBackupSnapshotConstructorParamsOverrides, RedirectBackupSnapshotFormOverrides,
    RedirectDeclarationError, RedirectOperationKind, RedirectOutputOverrides,
    RedirectOutputSlotFormsOverrides, RedirectScopeFormOverrides, RedirectScopedBindingForm,
    RedirectSnapshotLifecycleState, RedirectValidatedOutputViewOverrides,
    build_redirect_backup_snapshot, build_redirect_backup_snapshot_form, build_redirect_output,
    build_redirect_output_slot_forms, build_redirect_scope_form,
    build_redirect_validated_output_view,
};
use crate::error::RedirectReceiptSlot;

use super::interface::{
    RedirectSettlementObservation, RedirectSettlementObservationKind,
    RedirectValidatedObservationView,
};
use super::interface_port::RedirectPortValidationError;

/// Covers: SI-07, IC-06, BRANCH-OBSERVATION-UNAPPLIED-INSPECT-AND-VERIFY, BRANCH-OBSERVATION-OBSERVED-SERVICE-STATE-INSPECT-AND-VERIFY
/// Contract: UnappliedOnHost and ObservedServiceState observations inspect kind/borrows accurately and verify into matching RedirectValidatedObservationView variants.
/// Arrange: UnappliedOnHost and ObservedServiceState observations across CounterpartyStateOccupied and RevertedOnServiceState alongside expected RedirectOutputSlotForms.
/// Act: inspect kind(), committed_output(), observed_service_state(), and invoke verify_receipt on each observation and inspect the resulting views.
/// Assert: both source observations and validated views return matching kinds, borrows, and preserved ObservedServiceSettlement payloads.
#[test]
fn observation_unapplied_and_service_state_inspect_and_verify_cleanly() {
    // Arrange
    let expected_forms =
        build_redirect_output_slot_forms(RedirectOutputSlotFormsOverrides::default());
    let unapplied = RedirectSettlementObservation::UnappliedOnHost;
    let drift_settlement =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            observed_fact_bytes: Some(b"external_npmrc_drift_detected".to_vec()),
            ..Default::default()
        });
    let reverted_settlement =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            observed_fact_bytes: Some(b"npmrc_restored_after_crash".to_vec()),
            ..Default::default()
        });
    let drift_obs =
        RedirectSettlementObservation::ObservedServiceState(Box::new(drift_settlement.clone()));
    let reverted_obs =
        RedirectSettlementObservation::ObservedServiceState(Box::new(reverted_settlement.clone()));

    // Act
    let unapplied_view = unapplied.verify_receipt(&expected_forms);
    let drift_view = drift_obs.verify_receipt(&expected_forms);
    let reverted_view = reverted_obs.verify_receipt(&expected_forms);

    // Assert
    assert_eq!(
        unapplied.kind(),
        RedirectSettlementObservationKind::UnappliedOnHost
    );
    assert_eq!(unapplied.committed_output(), None);
    assert_eq!(unapplied.observed_service_state(), None);
    assert_eq!(
        unapplied_view,
        Ok(RedirectValidatedObservationView::UnappliedOnHost)
    );
    if let Ok(view) = unapplied_view {
        assert_eq!(
            view.kind(),
            RedirectSettlementObservationKind::UnappliedOnHost
        );
        assert_eq!(view.committed_output(), None);
        assert_eq!(view.observed_service_state(), None);
    }

    assert_eq!(
        drift_obs.kind(),
        RedirectSettlementObservationKind::ObservedServiceState
    );
    assert_eq!(drift_obs.committed_output(), None);
    assert_eq!(drift_obs.observed_service_state(), Some(&drift_settlement));
    assert_eq!(
        drift_view,
        Ok(RedirectValidatedObservationView::ObservedServiceState(
            Box::new(drift_settlement.clone())
        ))
    );
    if let Ok(view) = drift_view {
        assert_eq!(
            view.kind(),
            RedirectSettlementObservationKind::ObservedServiceState
        );
        assert_eq!(view.committed_output(), None);
        assert_eq!(view.observed_service_state(), Some(&drift_settlement));
    }

    assert_eq!(
        reverted_view,
        Ok(RedirectValidatedObservationView::ObservedServiceState(
            Box::new(reverted_settlement)
        ))
    );
} // observation_unapplied_and_service_state_inspect_and_verify_cleanly

/// Covers: SI-07, IC-06, BRANCH-OBSERVATION-COMMITTED-OUTPUT-OPERATION-MISMATCH, BRANCH-OBSERVATION-COMMITTED-OUTPUT-ACTIVE-SCOPE-MISMATCH, BRANCH-OBSERVATION-COMMITTED-OUTPUT-SNAPSHOT-RECEIPT-REFUSED, BRANCH-OBSERVATION-COMMITTED-OUTPUT-VALID
/// Contract: RedirectSettlementObservation::verify_receipt classifies CommittedOutput failures into OutputOperation, OutputActiveScope, and OutputBackupSnapshot without wildcard matching and boxes valid outputs into RedirectValidatedObservationView::CommittedOutput.
/// Arrange: expected BackupAndApply output forms plus four CommittedOutput observations: wrong operation, wrong active_scope_form, wrong backup_snapshot form, and valid matching output.
/// Act: invoke kind(), committed_output(), observed_service_state(), and verify_receipt across all four observations.
/// Assert: the three invalid observations fail with OutputOperation, OutputActiveScope, and OutputBackupSnapshot wrapping exact RedirectDeclarationError values, and the valid observation returns Ok(CommittedOutput(Box::new(validated_view))) matching inspect accessors.
#[test]
fn observation_committed_output_classifies_all_receipt_slots_and_verifies_valid_output() {
    // Arrange
    let expected_forms =
        build_redirect_output_slot_forms(RedirectOutputSlotFormsOverrides::default());

    let wrong_op_output = build_redirect_output(RedirectOutputOverrides {
        operation: Some(RedirectOperationKind::CompensateRestore),
        ..Default::default()
    });
    let wrong_scope_form = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        ..Default::default()
    });
    let wrong_scope_output = build_redirect_output(RedirectOutputOverrides {
        active_scope_form: Some(wrong_scope_form),
        ..Default::default()
    });
    let wrong_snapshot_form =
        build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
            lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
            ..Default::default()
        });
    let wrong_snapshot_output = build_redirect_output(RedirectOutputOverrides {
        backup_snapshot: Some(build_redirect_backup_snapshot(
            RedirectBackupSnapshotConstructorParamsOverrides {
                form: Some(wrong_snapshot_form),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let valid_output = build_redirect_output(RedirectOutputOverrides::default());
    let expected_inner_view =
        build_redirect_validated_output_view(RedirectValidatedOutputViewOverrides::default());

    let wrong_op_obs = RedirectSettlementObservation::CommittedOutput(Box::new(wrong_op_output));
    let wrong_scope_obs =
        RedirectSettlementObservation::CommittedOutput(Box::new(wrong_scope_output));
    let wrong_snapshot_obs =
        RedirectSettlementObservation::CommittedOutput(Box::new(wrong_snapshot_output));
    let valid_obs = RedirectSettlementObservation::CommittedOutput(Box::new(valid_output.clone()));

    // Act
    let wrong_op_err = wrong_op_obs.verify_receipt(&expected_forms);
    let wrong_scope_err = wrong_scope_obs.verify_receipt(&expected_forms);
    let wrong_snapshot_err = wrong_snapshot_obs.verify_receipt(&expected_forms);
    let valid_view_result = valid_obs.verify_receipt(&expected_forms);

    // Assert
    assert_eq!(
        wrong_op_err,
        Err(RedirectPortValidationError::DeclarationReceipt {
            expected_slot: RedirectReceiptSlot::OutputOperation,
            source: Box::new(RedirectDeclarationError::OutputOperationMismatch {
                expected_operation: RedirectOperationKind::BackupAndApply,
                actual_operation: RedirectOperationKind::CompensateRestore,
            }),
        })
    );
    assert_eq!(
        wrong_scope_err,
        Err(RedirectPortValidationError::DeclarationReceipt {
            expected_slot: RedirectReceiptSlot::OutputActiveScope,
            source: Box::new(RedirectDeclarationError::ScopeFormMismatch {
                expected_form: expected_forms.active_scope_form,
                actual_form: wrong_scope_form,
            }),
        })
    );
    assert_eq!(
        wrong_snapshot_err,
        Err(RedirectPortValidationError::DeclarationReceipt {
            expected_slot: RedirectReceiptSlot::OutputBackupSnapshot,
            source: Box::new(RedirectDeclarationError::BackupSnapshotFormMismatch {
                expected_form: expected_forms.backup_snapshot_form,
                actual_form: wrong_snapshot_form,
            }),
        })
    );

    assert_eq!(
        valid_obs.kind(),
        RedirectSettlementObservationKind::CommittedOutput
    );
    assert_eq!(valid_obs.committed_output(), Some(&valid_output));
    assert_eq!(valid_obs.observed_service_state(), None);
    assert_eq!(
        valid_view_result,
        Ok(RedirectValidatedObservationView::CommittedOutput(Box::new(
            expected_inner_view
        )))
    );
    if let Ok(view) = valid_view_result {
        assert_eq!(
            view.kind(),
            RedirectSettlementObservationKind::CommittedOutput
        );
        assert_eq!(view.committed_output(), Some(&expected_inner_view));
        assert_eq!(view.observed_service_state(), None);
    }
} // observation_committed_output_classifies_all_receipt_slots_and_verifies_valid_output
