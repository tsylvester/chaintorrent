//! Unit tests covering [`DeliveryStageReconcileError`] projections, opaque-source downcasting, secret-free `Display`/`Debug`, `source()`, and [`mock_reconcile_delivery_stage`] for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides,
    build_idempotency_store_error,
};

use crate::declaration::{
    DeliveryStageFinalityMode, DeliveryStageIdentifier, DeliveryStageOperationKind,
};
use crate::error::{PreEffectMemberErrorParamsOverrides, build_delivery_stage_member_error};

use super::interface::{
    DeliveryStageReconcileDeps, DeliveryStageReconcileDomain, DeliveryStageReconcileError,
    DeliveryStageReconcileErrorKind, DeliveryStageReconcileFn,
    DeliveryStageReconcileIdentifierError, DeliveryStageReconcileOutcome,
    DeliveryStageReconcilePortDefect,
};
use super::mock::{
    build_delivery_stage_reconcile_deps, build_delivery_stage_reconcile_params,
    build_delivery_stage_reconcile_payload, build_reconciled_absent_record,
    mock_reconcile_delivery_stage,
};
use super::test_harness::{DummyDeliveryMemberError, DummyStoreMemberError, poll_ready};

// Covers: XA-03@v4, BRANCH-RECONCILE-ERROR-PROJECTIONS-DISPLAY-AND-SOURCE
// Contract: Every DeliveryStageReconcileError arm maps to its exact DeliveryStageReconcileErrorKind, delegates source() and downcast_*_member_source solely on callee error arms, preserves moved inner errors through into_*_error, and renders secret-free Display and Debug omitting opaque concrete member error text; DeliveryStageReconcileIdentifierError formats Display and returns source() == None.
// Arrange: all eleven DeliveryStageReconcileError variants (with sentinel opaque member errors on store, inspection, and rerun arms) plus both DeliveryStageReconcileIdentifierError variants.
// Act: inspect kind, accessors, downcasts, Error::source, Display, Debug, and consuming into_*_error extractors.
// Assert: exact kind, source presence, downcast match/mismatch, moved inner error equality, and zero leakage of opaque concrete sentinel strings in Display or Debug.
#[test]
fn reconcile_error_and_identifier_error_projections_downcast_and_secret_free_formatting() {
    // Arrange
    let store_sentinel = "STORE_OPAQUE_SENTINEL_7B12";
    let delivery_sentinel = "DELIVERY_OPAQUE_SENTINEL_4E89";

    let leaf_cases: [(DeliveryStageReconcileError, DeliveryStageReconcileErrorKind); 8] = [
        (
            DeliveryStageReconcileError::UnselectedDeliveryMember {
                identifier: DeliveryStageIdentifier::SettlementDelivery,
            },
            DeliveryStageReconcileErrorKind::UnselectedDeliveryMember,
        ),
        (
            DeliveryStageReconcileError::ZeroReconcileStartTimestamp,
            DeliveryStageReconcileErrorKind::ZeroReconcileStartTimestamp,
        ),
        (
            DeliveryStageReconcileError::AdmittedOutputFormsInconsistent,
            DeliveryStageReconcileErrorKind::AdmittedOutputFormsInconsistent,
        ),
        (
            DeliveryStageReconcileError::DeliveryOnlyOwnershipGuardMissing {
                operation_kind: DeliveryStageOperationKind::Mint,
            },
            DeliveryStageReconcileErrorKind::DeliveryOnlyOwnershipGuardMissing,
        ),
        (
            DeliveryStageReconcileError::ExecutionScopeDisallowed {
                operation_kind: DeliveryStageOperationKind::Mint,
                finality_mode: DeliveryStageFinalityMode::Terminal,
                declared_scope: ExecutionIdempotencyScopeKind::StageExecution,
                actual_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
            DeliveryStageReconcileErrorKind::ExecutionScopeDisallowed,
        ),
        (
            DeliveryStageReconcileError::ExpectedOutcomeFormInvalid {
                operation_kind: DeliveryStageOperationKind::ClaimLineage,
            },
            DeliveryStageReconcileErrorKind::ExpectedOutcomeFormInvalid,
        ),
        (
            DeliveryStageReconcileError::StorePlanMissingRequiredOperation {
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            },
            DeliveryStageReconcileErrorKind::StorePlanMissingRequiredOperation,
        ),
        (
            DeliveryStageReconcileError::NonConformantPortOutput {
                defect: DeliveryStageReconcilePortDefect::RerunTierBelowMinimum,
                active_fencing_token: FencingToken::initial(),
            },
            DeliveryStageReconcileErrorKind::NonConformantPortOutput,
        ),
    ];
    // Act & Assert
    for (err, expected_kind) in leaf_cases {
        assert_eq!(err.kind(), expected_kind);
        assert!(err.source().is_none());
        assert!(err.idempotency_store_error().is_none());
        assert!(err.delivery_stage_error().is_none());
        assert!(
            err.downcast_store_member_source::<DummyStoreMemberError>()
                .is_none()
        );
        assert!(
            err.downcast_delivery_member_source::<DummyDeliveryMemberError>()
                .is_none()
        );
        let display = format!("{err}");
        let debug = format!("{err:?}");
        assert!(display.contains(expected_kind.name()));
        assert!(!debug.is_empty());
        assert!(err.into_idempotency_store_error().is_none());
    }
    assert!(
        DeliveryStageReconcileError::ZeroReconcileStartTimestamp
            .into_delivery_stage_error()
            .is_none()
    );

    let store_wrapped = DeliveryStageReconcileError::IdempotencyStore {
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                    DummyStoreMemberError {
                        sentinel: store_sentinel,
                    },
                ))),
                ..Default::default()
            },
        )),
    };
    assert_eq!(
        store_wrapped.kind(),
        DeliveryStageReconcileErrorKind::IdempotencyStore
    );
    assert!(store_wrapped.source().is_some());
    assert!(store_wrapped.idempotency_store_error().is_some());
    assert!(store_wrapped.delivery_stage_error().is_none());
    assert_eq!(
        store_wrapped.downcast_store_member_source::<DummyStoreMemberError>(),
        Some(&DummyStoreMemberError {
            sentinel: store_sentinel
        })
    );
    assert!(
        store_wrapped
            .downcast_store_member_source::<DummyDeliveryMemberError>()
            .is_none()
    );
    assert!(
        store_wrapped
            .downcast_delivery_member_source::<DummyDeliveryMemberError>()
            .is_none()
    );
    let store_disp = format!("{store_wrapped}");
    let store_dbg = format!("{store_wrapped:?}");
    assert!(!store_disp.contains(store_sentinel));
    assert!(!store_dbg.contains(store_sentinel));
    assert!(store_disp.contains("resume_stage_by_key"));
    let extracted_store = store_wrapped
        .into_idempotency_store_error()
        .expect("extract store error");
    assert_eq!(
        extracted_store,
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                DummyStoreMemberError {
                    sentinel: store_sentinel,
                },
            ))),
            ..Default::default()
        })
    );

    let inspect_wrapped = DeliveryStageReconcileError::DeliveryStageInspection {
        operation_kind: DeliveryStageOperationKind::Mint,
        active_fencing_token: FencingToken::initial(),
        source: Box::new(build_delivery_stage_member_error(
            Box::new(DummyDeliveryMemberError {
                sentinel: delivery_sentinel,
            }),
            PreEffectMemberErrorParamsOverrides {
                unconsumed_inputs: Some(None),
                ..Default::default()
            },
        )),
    };
    assert_eq!(
        inspect_wrapped.kind(),
        DeliveryStageReconcileErrorKind::DeliveryStageInspection
    );
    assert!(inspect_wrapped.source().is_some());
    assert!(inspect_wrapped.delivery_stage_error().is_some());
    assert_eq!(
        inspect_wrapped.downcast_delivery_member_source::<DummyDeliveryMemberError>(),
        Some(&DummyDeliveryMemberError {
            sentinel: delivery_sentinel
        })
    );
    assert!(!format!("{inspect_wrapped}").contains(delivery_sentinel));
    assert!(!format!("{inspect_wrapped:?}").contains(delivery_sentinel));
    assert_eq!(
        inspect_wrapped
            .into_delivery_stage_error()
            .expect("extract delivery inspection error"),
        build_delivery_stage_member_error(
            Box::new(DummyDeliveryMemberError {
                sentinel: delivery_sentinel,
            }),
            PreEffectMemberErrorParamsOverrides {
                unconsumed_inputs: Some(None),
                ..Default::default()
            },
        )
    );

    let rerun_wrapped = DeliveryStageReconcileError::DeliveryStageRerun {
        operation_kind: DeliveryStageOperationKind::ResaleTransfer,
        active_fencing_token: FencingToken::initial(),
        source: Box::new(build_delivery_stage_member_error(
            Box::new(DummyDeliveryMemberError {
                sentinel: delivery_sentinel,
            }),
            PreEffectMemberErrorParamsOverrides {
                unconsumed_inputs: Some(None),
                ..Default::default()
            },
        )),
    };
    assert_eq!(
        rerun_wrapped.kind(),
        DeliveryStageReconcileErrorKind::DeliveryStageRerun
    );
    assert!(rerun_wrapped.source().is_some());
    assert_eq!(
        rerun_wrapped.downcast_delivery_member_source::<DummyDeliveryMemberError>(),
        Some(&DummyDeliveryMemberError {
            sentinel: delivery_sentinel
        })
    );
    assert!(!format!("{rerun_wrapped}").contains(delivery_sentinel));
    assert!(!format!("{rerun_wrapped:?}").contains(delivery_sentinel));
    assert_eq!(
        rerun_wrapped
            .into_delivery_stage_error()
            .expect("extract delivery rerun error"),
        build_delivery_stage_member_error(
            Box::new(DummyDeliveryMemberError {
                sentinel: delivery_sentinel,
            }),
            PreEffectMemberErrorParamsOverrides {
                unconsumed_inputs: Some(None),
                ..Default::default()
            },
        )
    );

    let id_err_name = DeliveryStageReconcileIdentifierError::UnrecognizedName {
        domain: DeliveryStageReconcileDomain::PortDefect,
        unrecognized_name: String::from("bogus"),
    };
    assert!(id_err_name.source().is_none());
    assert!(format!("{id_err_name}").contains("port_defect"));
    assert!(format!("{id_err_name}").contains("bogus"));

    let id_err_code = DeliveryStageReconcileIdentifierError::InvalidWireCode {
        domain: DeliveryStageReconcileDomain::EscalationReason,
        wire_code: 5_u8,
    };
    assert!(id_err_code.source().is_none());
    assert!(format!("{id_err_code}").contains("escalation_reason"));
    assert!(format!("{id_err_code}").contains('5'));
} // reconcile_error_and_identifier_error_projections_downcast_and_secret_free_formatting

// Covers: XA-03@v4
// Contract: mock_reconcile_delivery_stage implements DeliveryStageReconcileFn and resolves directly to Ok(RecordAbsentInStore(build_reconciled_absent_record(Default::default()))).
// Arrange: function pointer bound to DeliveryStageReconcileFn plus default built deps, params, and payload.
// Act: invoke mock_reconcile_delivery_stage and poll the boxed ready Send future.
// Assert: resolves to Ok(RecordAbsentInStore) matching build_reconciled_absent_record(Default::default()).
#[test]
fn mock_reconcile_delivery_stage_conforms_to_fn_signature() {
    // Arrange
    let f: DeliveryStageReconcileFn = mock_reconcile_delivery_stage;
    let deps: DeliveryStageReconcileDeps = build_delivery_stage_reconcile_deps(Default::default());
    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(Default::default());

    // Act
    let outcome = poll_ready(f(&deps, params, payload)).expect("mock reconcile returns Ok");

    // Assert
    assert_eq!(
        outcome,
        DeliveryStageReconcileOutcome::RecordAbsentInStore(build_reconciled_absent_record(
            Default::default()
        ))
    );
} // mock_reconcile_delivery_stage_conforms_to_fn_signature
