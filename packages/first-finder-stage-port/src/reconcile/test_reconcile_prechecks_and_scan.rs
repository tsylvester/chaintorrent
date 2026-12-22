//! Unit tests for pre-reconciliation member selection, composition admission, and target-key scope checks of [`super::reconcile_first_finder_stage`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;

use crate::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageCollaboratorSetParams,
    FirstFinderStageCompositionRefusal,
};
use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderInnerFamilySelection, FirstFinderStageIdentifier,
};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderStageError, FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
    FirstFinderValueRefusalDetail,
};
use crate::port::FirstFinderStageLifecycleAction;

use super::interface::{FirstFinderReconcileTarget, FirstFinderStageReconcileSourceError};
use super::mock::{
    FirstFinderReconcileTargetKeyOverrides, FirstFinderStageReconcileDepsOverrides,
    FirstFinderStageReconcileMemberOverrides, FirstFinderStageReconcileParamsOverrides,
    FirstFinderStageReconcilePayloadOverrides, build_first_finder_reconcile_target_key,
    build_first_finder_stage_reconcile_deps, build_first_finder_stage_reconcile_member,
    build_first_finder_stage_reconcile_params, build_first_finder_stage_reconcile_payload,
};
use super::reconcile_first_finder_stage;
use super::test::{QueueStagePort, QueueStorePort, block_on_future, run_with_tracing_capture};

/// Covers: XA-03, FF-03, BRANCH-RECONCILE-UNSELECTED-STAGE-MEMBER
/// Contract: When deps.stage_members omits params.stage_member(), reconcile_first_finder_stage refuses ahead of acceptance, store access, and port dispatch with UnselectedIdentifier and emits a zero-duration error telemetry event.
/// Arrange: empty stage_members map, valid params targeting Bootstrap, and a ScanBatch payload.
/// Act: run reconcile_first_finder_stage inside tracing capture.
/// Assert: returns whole expected Err(FirstFinderStageError) (ValueRefusal, RegistryDeploymentAllocation, StageAdmission, CorrectPlanOrFormDeclaration, UnselectedIdentifier(Bootstrap), zero unconsumed inputs), emits span and error outcome event with duration_millis = 0.
#[test]
fn reconcile_refuses_unselected_stage_member_before_store_or_port_access() -> Result<(), String> {
    // Arrange
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::new()),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides::default(),
        )),
    });
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let payload = build_first_finder_stage_reconcile_payload(Default::default());

    // Act
    let captured = run_with_tracing_capture(|| {
        block_on_future(reconcile_first_finder_stage(&deps, params, payload))
    });

    // Assert
    let err = match captured.value {
        Err(err) => err,
        Ok(report) => {
            return Err(format!(
                "expected unselected-member refusal, got {report:?}"
            ));
        }
    };
    let expected = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
        failed_capability: FirstFinderFailedCapability::StageAdmission,
        recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
        payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
            detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
                identifier: FirstFinderStageIdentifier::Bootstrap,
            },
            unconsumed_inputs: None,
        },
    });
    assert_eq!(err, expected);
    assert!(!err.has_unconsumed_inputs());
    assert!(
        captured
            .telemetry
            .spans
            .iter()
            .any(|span| span.name == "first_finder_stage_reconcile")
    );
    assert!(captured.telemetry.events.iter().any(|fields| {
        fields.get("outcome").map(String::as_str) == Some("err")
            && fields.get("duration_millis").map(String::as_str) == Some("0")
    }));
    Ok(())
} // reconcile_refuses_unselected_stage_member_before_store_or_port_access

/// Covers: XA-03, FF-03, BRANCH-RECONCILE-ACCEPTANCE-REFUSED
/// Contract: When admit_first_finder_stage_composition refuses the params, reconcile_first_finder_stage boxes FirstFinderStageCompositionRefusal unchanged as opaque member source without touching store or stage ports.
/// Arrange: wired stage and store ports with params missing collaborator selections (only Ingest wired).
/// Act: invoke reconcile_first_finder_stage.
/// Assert: returns whole expected Err(FirstFinderStageError) (ValueRefusal, StageAdmission, CorrectPlanOrFormDeclaration, zero unconsumed inputs), downcastable to the exact expected FirstFinderStageCompositionRefusal::MissingCollaboratorSelections, with zero store/stage calls.
#[test]
fn reconcile_refuses_non_conformant_composition_preserving_composition_refusal_source()
-> Result<(), String> {
    // Arrange
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(Vec::new());
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let params =
        build_first_finder_stage_reconcile_params(FirstFinderStageReconcileParamsOverrides {
            collaborators: Some(FirstFinderStageCollaboratorSet::from_selections(
                FirstFinderStageCollaboratorSetParams {
                    selections: BTreeSet::from([FirstFinderInnerFamilySelection::Ingest]),
                },
            )),
            ..Default::default()
        });
    let payload = build_first_finder_stage_reconcile_payload(Default::default());
    let mut expected_missing = BTreeSet::from(FirstFinderInnerFamilySelection::ALL);
    expected_missing.remove(&FirstFinderInnerFamilySelection::Ingest);
    let expected_refusal = FirstFinderStageCompositionRefusal::MissingCollaboratorSelections {
        missing: expected_missing,
    };

    // Act
    let result = block_on_future(reconcile_first_finder_stage(&deps, params, payload));

    // Assert
    let err = match result {
        Err(err) => err,
        Ok(report) => return Err(format!("expected composition refusal, got {report:?}")),
    };
    let expected_outer = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
        failed_capability: FirstFinderFailedCapability::StageAdmission,
        recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
            disposition: FirstFinderPreEffectDisposition::ValueRefusal,
            source: Box::new(expected_refusal.clone()),
            unconsumed_inputs: None,
        },
    });
    assert_eq!(err, expected_outer);
    assert!(!err.has_unconsumed_inputs());
    assert_eq!(
        err.downcast_member_source_ref::<FirstFinderStageCompositionRefusal>(),
        Some(&expected_refusal)
    );
    assert_eq!(stage_port.call_count(), 0);
    assert_eq!(store_port.call_count(), 0);
    Ok(())
} // reconcile_refuses_non_conformant_composition_preserving_composition_refusal_source

/// Covers: XA-03, FF-03, BRANCH-RECONCILE-TARGET-KEY-SCOPE-DISALLOWED
/// Contract: When TargetKey carries an execution scope disallowed by lifecycle_action, reconcile_first_finder_stage fails closed before store dispatch preserving FirstFinderStageReconcileSourceError::TargetKeyScopeDisallowed.
/// Arrange: Execute params targeting RegistryDeploymentAllocation and a TargetKey carrying SagaCompensation scope.
/// Act: invoke reconcile_first_finder_stage.
/// Assert: returns whole expected Err(FirstFinderStageError) (ValueRefusal, StageAdmission, CorrectPlanOrFormDeclaration) downcastable to TargetKeyScopeDisallowed with zero store/stage calls.
#[test]
fn reconcile_refuses_target_key_with_disallowed_execution_scope() -> Result<(), String> {
    // Arrange
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(Vec::new());
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let comp_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            correlation_id: Some([0x41; 32]),
            stage_identity_digest: Some([0x41; 64]),
            ..Default::default()
        },
    );
    let payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(FirstFinderReconcileTargetKeyOverrides {
                    stage_key: Some(comp_key),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });
    let expected_source = FirstFinderStageReconcileSourceError::TargetKeyScopeDisallowed {
        stage_key: comp_key,
        scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
        lifecycle_action: FirstFinderStageLifecycleAction::Execute,
    };

    // Act
    let result = block_on_future(reconcile_first_finder_stage(&deps, params, payload));

    // Assert
    let err = match result {
        Err(err) => err,
        Ok(report) => return Err(format!("expected TargetKeyScopeDisallowed, got {report:?}")),
    };
    let expected_outer = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
        failed_capability: FirstFinderFailedCapability::StageAdmission,
        recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
            disposition: FirstFinderPreEffectDisposition::ValueRefusal,
            source: Box::new(expected_source.clone()),
            unconsumed_inputs: None,
        },
    });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source_ref::<FirstFinderStageReconcileSourceError>(),
        Some(&expected_source)
    );
    assert_eq!(stage_port.call_count(), 0);
    assert_eq!(store_port.call_count(), 0);
    Ok(())
} // reconcile_refuses_target_key_with_disallowed_execution_scope
