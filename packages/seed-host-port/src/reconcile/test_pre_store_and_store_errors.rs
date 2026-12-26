//! Unit tests for pre-store member-selection, validation, and acceptance refusal branches of [`super::reconcile_seed_host`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDepsOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordFormConstructorParamsOverrides,
    IdempotencyStoreIdentifier, OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostAuthorityScopeOverrides, SeedHostDeclarationOverrides, SeedHostIdentifier,
    SeedHostInputFormOverrides, SeedHostOperationKind, SeedHostPlanParamsOverrides,
    build_seed_host_authority_scope, build_seed_host_declaration, build_seed_host_input_form,
    build_seed_host_plan_params,
};

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileFailureDisposition, SeedHostReconcileValidationError,
};
use super::mock::{
    SeedHostReconcileDepsOverrides, SeedHostReconcileParamsOverrides,
    SeedHostReconcilePayloadOverrides, SeedHostReconcileRegisteredMemberOverrides,
    build_seed_host_reconcile_deps, build_seed_host_reconcile_params,
    build_seed_host_reconcile_payload, build_seed_host_reconcile_registered_member,
};
use super::reconcile_seed_host;
use super::test_harness::{
    ScriptedSeedHostPort, ScriptedStorePort, TestResult, all_operations_except, poll_ready,
};

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-UNSELECTED-SEED-HOST@v3
/// Contract: reconcile_seed_host refuses absent or miskeyed SeedHostIdentifier ahead of accept_seed_host, call_idempotency_store, and ISeedHostPort::invoke with CallerOrPlanRefusal.
/// Arrange: one deps bundle with empty seed_hosts and one deps bundle keying an Rqbit declaration under Owned, backed by ScriptedStorePort and ScriptedSeedHostPort.
/// Act: invoke reconcile_seed_host for both deps bundles.
/// Assert: empty map yields UnselectedMember { identifier: Owned, declared_member_id: None }, miskeyed map yields UnselectedMember { identifier: Owned, declared_member_id: Some(Rqbit) }, disposition is CallerOrPlanRefusal, and neither store nor seed-host port is invoked.
#[test]
fn reconcile_refuses_absent_and_miskeyed_seed_host_ahead_of_store_and_port() -> TestResult {
    // Arrange
    let params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_identifier: Some(SeedHostIdentifier::Owned),
        ..Default::default()
    });
    let payload = build_seed_host_reconcile_payload(Default::default());
    let store_for_absent = ScriptedStorePort::new(Vec::new());
    let absent_seed_host = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let deps_absent = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_for_absent.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::new()),
    });

    let store_for_miskeyed = ScriptedStorePort::new(Vec::new());
    let miskeyed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Rqbit, Vec::new());
    let rqbit_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        requires_delegated_custody_challenge: Some(true),
        ..Default::default()
    });
    let deps_miskeyed = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_for_miskeyed.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(
                miskeyed_port.clone(),
                SeedHostReconcileRegisteredMemberOverrides {
                    declaration: Some(rqbit_decl),
                },
            ),
        )])),
    });

    // Act
    let absent_result = poll_ready(reconcile_seed_host(&deps_absent, params.clone(), payload));
    let miskeyed_result = poll_ready(reconcile_seed_host(&deps_miskeyed, params, payload));

    // Assert
    let expected_absent = SeedHostReconcileError::UnselectedMember {
        identifier: SeedHostIdentifier::Owned,
        declared_member_id: None,
    };
    let expected_miskeyed = SeedHostReconcileError::UnselectedMember {
        identifier: SeedHostIdentifier::Owned,
        declared_member_id: Some(SeedHostIdentifier::Rqbit),
    };
    assert_eq!(
        absent_result
            .as_ref()
            .err()
            .map(SeedHostReconcileError::failure_disposition),
        Some(SeedHostReconcileFailureDisposition::CallerOrPlanRefusal)
    );
    assert_eq!(
        miskeyed_result
            .as_ref()
            .err()
            .map(SeedHostReconcileError::failure_disposition),
        Some(SeedHostReconcileFailureDisposition::CallerOrPlanRefusal)
    );
    assert_eq!(absent_result, Err(expected_absent));
    assert_eq!(miskeyed_result, Err(expected_miskeyed));
    assert_eq!(store_for_absent.call_count(), 0);
    assert_eq!(store_for_miskeyed.call_count(), 0);
    assert!(absent_seed_host.recorded_calls().is_empty());
    assert!(miskeyed_port.recorded_calls().is_empty());
    Ok(())
} // reconcile_refuses_absent_and_miskeyed_seed_host_ahead_of_store_and_port

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-READ-ONLY-OPERATION-REFUSED@v3
/// Contract: reconcile_seed_host refuses non-irreversible read-only operations (ChallengeCustody and InspectArchive) ahead of store invocation with ReadOnlyOperationNotReconcilable.
/// Arrange: valid wired Owned deps and SeedHostReconcileParams configured for ChallengeCustody and InspectArchive.
/// Act: invoke reconcile_seed_host on both read-only operation parameter bundles.
/// Assert: both calls return Err(Validation(ReadOnlyOperationNotReconcilable { operation })) with CallerOrPlanRefusal and zero store or seed-host invocations.
#[test]
fn reconcile_refuses_read_only_seed_host_operations() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(seed_port.clone(), Default::default()),
        )])),
    });
    let payload = build_seed_host_reconcile_payload(Default::default());

    for operation in [
        SeedHostOperationKind::ChallengeCustody,
        SeedHostOperationKind::InspectArchive,
    ] {
        let plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(operation),
            ..Default::default()
        });
        let params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
            seed_host_plan_params: Some(plan_params),
            ..Default::default()
        });

        // Act
        let outcome = poll_ready(reconcile_seed_host(&deps, params, payload));

        // Assert
        assert_eq!(
            outcome
                .as_ref()
                .err()
                .map(SeedHostReconcileError::failure_disposition),
            Some(SeedHostReconcileFailureDisposition::CallerOrPlanRefusal)
        );
        assert_eq!(
            outcome,
            Err(SeedHostReconcileError::Validation(
                SeedHostReconcileValidationError::ReadOnlyOperationNotReconcilable { operation },
            ))
        );
    }
    assert_eq!(store_port.call_count(), 0);
    assert!(seed_port.recorded_calls().is_empty());
} // reconcile_refuses_read_only_seed_host_operations

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-STAGE-KEY-SCOPE-OR-TIMESTAMP-REFUSED@v3
/// Contract: reconcile_seed_host refuses SagaRun stage keys and zero caller clock timestamps ahead of durable store invocation.
/// Arrange: wired Owned deps, a SagaRun-scoped payload, and a StageExecution payload with call_started_at_unix_millis == 0.
/// Act: invoke reconcile_seed_host on both payloads.
/// Assert: SagaRun returns Err(Validation(SagaRunKeyScopeForbidden { scope_kind: SagaRun })), zero timestamp returns Err(Validation(ZeroReconcileStartTimestamp)), and store/seed-host call counts stay zero.
#[test]
fn reconcile_refuses_saga_run_scope_and_zero_start_timestamp() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(seed_port.clone(), Default::default()),
        )])),
    });
    let params = build_seed_host_reconcile_params(Default::default());
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let saga_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        stage_key: Some(saga_key),
        ..Default::default()
    });
    let zero_ts_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(0_u64),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let saga_outcome = poll_ready(reconcile_seed_host(&deps, params.clone(), saga_payload));
    let zero_ts_outcome = poll_ready(reconcile_seed_host(&deps, params, zero_ts_payload));

    // Assert
    assert_eq!(
        saga_outcome,
        Err(SeedHostReconcileError::Validation(
            SeedHostReconcileValidationError::SagaRunKeyScopeForbidden {
                scope_kind: IdempotencyScopeKind::SagaRun,
            }
        ))
    );
    assert_eq!(
        zero_ts_outcome,
        Err(SeedHostReconcileError::Validation(
            SeedHostReconcileValidationError::ZeroReconcileStartTimestamp,
        ))
    );
    assert_eq!(store_port.call_count(), 0);
    assert!(seed_port.recorded_calls().is_empty());
} // reconcile_refuses_saga_run_scope_and_zero_start_timestamp

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-OUTCOME-OR-TICKET-FORM-VALIDATION-REFUSED@v3
/// Contract: reconcile_seed_host refuses single-use or encrypted expected_outcome_form output slots and invalid DeploymentId single-use ticket byte lengths ahead of acceptance and store invocation.
/// Arrange: wired Owned deps, an EncryptedMultiUse outcome form, a PublicSingleUseClaimOnce outcome form, and a DeploymentId ticket form carrying declared_byte_length 32 instead of 65.
/// Act: invoke reconcile_seed_host on each invalid form combination.
/// Assert: outcome slot violations return SingleUseOrEncryptedOutcomeOutputForbidden with exact slot_index and custody_mode, invalid ticket descriptor returns InvalidSingleUseTicketDescriptor, and zero store/port calls occur.
#[test]
fn reconcile_refuses_single_use_or_encrypted_outcome_slots_and_invalid_ticket_descriptors() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(seed_port.clone(), Default::default()),
        )])),
    });
    let base_payload = build_seed_host_reconcile_payload(Default::default());

    let encrypted_slot =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(0_u16),
            custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
            single_use_custody_form: Some(None),
        });
    let encrypted_outcome_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![encrypted_slot],
            }),
        },
    );
    let single_use_slot =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(1_u16),
            custody_mode: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
            single_use_custody_form: Some(Some(SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ))),
        });
    let single_use_outcome_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![single_use_slot],
            }),
        },
    );
    let bad_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 32_usize,
    };
    let bad_ticket_input_form = build_seed_host_input_form(SeedHostInputFormOverrides {
        deployment_id_form: Some(None),
        single_use_ticket_form: Some(Some(bad_ticket_form)),
        ..Default::default()
    });
    let bad_ticket_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        seed_host_input_form: Some(bad_ticket_input_form),
        ..Default::default()
    });

    // Act
    let encrypted_outcome = poll_ready(reconcile_seed_host(
        &deps,
        build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
            expected_outcome_form: Some(encrypted_outcome_form),
            ..Default::default()
        }),
        base_payload,
    ));
    let single_use_outcome = poll_ready(reconcile_seed_host(
        &deps,
        build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
            expected_outcome_form: Some(single_use_outcome_form),
            ..Default::default()
        }),
        base_payload,
    ));
    let bad_ticket_outcome = poll_ready(reconcile_seed_host(
        &deps,
        build_seed_host_reconcile_params(Default::default()),
        bad_ticket_payload,
    ));

    // Assert
    assert_eq!(
        encrypted_outcome,
        Err(SeedHostReconcileError::Validation(
            SeedHostReconcileValidationError::SingleUseOrEncryptedOutcomeOutputForbidden {
                slot_index: 0_u16,
                custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            }
        ))
    );
    assert_eq!(
        single_use_outcome,
        Err(SeedHostReconcileError::Validation(
            SeedHostReconcileValidationError::SingleUseOrEncryptedOutcomeOutputForbidden {
                slot_index: 1_u16,
                custody_mode: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            }
        ))
    );
    assert_eq!(
        bad_ticket_outcome,
        Err(SeedHostReconcileError::Validation(
            SeedHostReconcileValidationError::InvalidSingleUseTicketDescriptor {
                ticket_form: bad_ticket_form,
            }
        ))
    );
    assert_eq!(store_port.call_count(), 0);
    assert!(seed_port.recorded_calls().is_empty());
} // reconcile_refuses_single_use_or_encrypted_outcome_slots_and_invalid_ticket_descriptors

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-PRE-STORE-ACCEPTANCE-REFUSED@v3
/// Contract: reconcile_seed_host executes accept_seed_host before durable store reclamation and carries SeedHostCompositionRefusal unchanged under Acceptance.
/// Arrange: an Owned declaration whose authority scope excludes PinCustody, wired with ScriptedStorePort and ScriptedSeedHostPort.
/// Act: invoke reconcile_seed_host for a PinCustody stage.
/// Assert: returns Err(Acceptance(OperationNotAdmittedByScope { member_id: Owned, operation: PinCustody })) with CallerOrPlanRefusal and zero store or seed-host calls.
#[test]
fn reconcile_propagates_pre_store_acceptance_refusal_unchanged() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let narrow_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(all_operations_except(SeedHostOperationKind::PinCustody)),
        ..Default::default()
    });
    let declaration = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Owned),
        authority_scope: Some(narrow_scope),
        ..Default::default()
    });
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(
                seed_port.clone(),
                SeedHostReconcileRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )])),
    });
    let params = build_seed_host_reconcile_params(Default::default());
    let payload = build_seed_host_reconcile_payload(Default::default());

    // Act
    let outcome = poll_ready(reconcile_seed_host(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome
            .as_ref()
            .err()
            .map(SeedHostReconcileError::failure_disposition),
        Some(SeedHostReconcileFailureDisposition::CallerOrPlanRefusal)
    );
    assert_eq!(
        outcome,
        Err(SeedHostReconcileError::Acceptance(
            SeedHostCompositionRefusal::OperationNotAdmittedByScope {
                member_id: SeedHostIdentifier::Owned,
                operation: SeedHostOperationKind::PinCustody,
            }
        ))
    );
    assert_eq!(store_port.call_count(), 0);
    assert!(seed_port.recorded_calls().is_empty());
} // reconcile_propagates_pre_store_acceptance_refusal_unchanged
