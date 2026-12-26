//! Unit tests for pre-dispatch validation, custody acceptance, custodied-slot eligibility/parity, and outcome-form checks in [`super::reconcile_custody`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordFormOverrides,
    IdempotencyStoreDeclarationError, MAX_SINGLE_USE_CUSTODY_SLOTS,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::CustodyCompositionRefusal;
use crate::declaration::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyIdentifier,
    CustodyInputFormDescriptor, CustodyMemberDeclarationOverrides, CustodyOperationKind,
    CustodyStagePlanParamsOverrides, DeviceRole, IssuanceCustodyOrigin,
    build_custody_member_declaration, build_custody_stage_plan_params,
};

use super::test_support_ports::{
    ScriptedCustodyPort, ScriptedStorePort, into_shared_custody_port, poll_ready_future,
    scripted_reconcile_deps,
};
use super::{
    CustodyReconcileDeps, CustodyReconcileDepsOverrides, CustodyReconcileError,
    CustodyReconcileMemberOverrides, CustodyReconcileParamsOverrides,
    CustodyReconcilePayloadOverrides, CustodyReconcileSlotRefusal,
    CustodyReconcileVerificationExpectation, FinalizeUpgradeReconcileExpectationOverrides,
    RootRecoveryReconcileExpectationOverrides, UpgradeReconcileExpectationOverrides,
    build_custody_reconcile_deps, build_custody_reconcile_member, build_custody_reconcile_params,
    build_custody_reconcile_payload, build_finalize_upgrade_reconcile_expectation,
    build_root_recovery_reconcile_expectation, build_upgrade_reconcile_expectation,
    reconcile_custody,
};

fn presence_nonce_slot_form() -> SingleUseCustodySlotForm {
    SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    })
}

/// Covers: XA-03@v3, BRANCH-RECONCILE-REFUSE-ZERO-START-TIMESTAMP@v3
/// Contract: reconcile_custody refuses reconcile_started_at_unix_millis == 0 ahead of member lookup, acceptance, or store calls.
/// Arrange: (a) CustodyReconcileDeps with empty custody_members and wired ScriptedStorePort, and (b) wired scripted_reconcile_deps holding both ScriptedCustodyPort and ScriptedStorePort, each paired with a payload having reconcile_started_at_unix_millis = 0.
/// Act: invoke reconcile_custody on both configurations and poll to completion.
/// Assert: both resolve to Err(CustodyReconcileError::ZeroStartTimestamp) (ahead of UnselectedCustodyMember) with zero invocations on the wired custody and store ports.
#[test]
fn refuses_zero_start_timestamp_ahead_of_member_lookup() {
    // Arrange
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port = ScriptedStorePort::from_outcomes(Vec::new());
    let wired_deps = scripted_reconcile_deps(Arc::clone(&custody_port), Arc::clone(&store_port));
    let empty_members_deps = CustodyReconcileDeps {
        custody_members: BTreeMap::new(),
        idempotency_store: wired_deps.idempotency_store.clone(),
    };
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        reconcile_started_at_unix_millis: Some(0),
        ..Default::default()
    });

    // Act
    let outcome_empty_members = poll_ready_future(reconcile_custody(
        &empty_members_deps,
        params.clone(),
        payload.clone(),
    ));
    let outcome_wired = poll_ready_future(reconcile_custody(&wired_deps, params, payload));

    // Assert
    assert_eq!(
        outcome_empty_members,
        Err(CustodyReconcileError::ZeroStartTimestamp)
    );
    assert_eq!(
        outcome_wired,
        Err(CustodyReconcileError::ZeroStartTimestamp)
    );
    assert_eq!(custody_port.invoke_count(), 0);
    assert_eq!(store_port.invoke_count(), 0);
} // refuses_zero_start_timestamp_ahead_of_member_lookup

/// Covers: IW-02@v3, XA-03@v3, BRANCH-RECONCILE-REFUSE-UNSELECTED-CUSTODY-MEMBER@v3
/// Contract: reconcile_custody refuses an unregistered CustodyIdentifier ahead of any store or custody port call.
/// Arrange: CustodyReconcileDeps with an empty custody_members map and params selecting CustodyIdentifier::Keyring.
/// Act: invoke reconcile_custody and poll to completion.
/// Assert: resolves to Err(CustodyReconcileError::UnselectedCustodyMember { identifier: Keyring }).
#[test]
fn refuses_unregistered_custody_member_identifier() {
    // Arrange
    let deps = build_custody_reconcile_deps(CustodyReconcileDepsOverrides::default());
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome,
        Err(CustodyReconcileError::UnselectedCustodyMember {
            identifier: CustodyIdentifier::Keyring,
        })
    );
} // refuses_unregistered_custody_member_identifier

/// Covers: XA-03@v3, BRANCH-RECONCILE-REFUSE-READ-ONLY-OPERATION@v3
/// Contract: reconcile_custody refuses ReadCustodiedMaterial (ReadOnlyNoIrreversibleEffect) ahead of store reclamation.
/// Arrange: registered Keyring member, scripted store port, and params planning ReadCustodiedMaterial on Reader.
/// Act: invoke reconcile_custody and poll to completion.
/// Assert: resolves to Err(CustodyReconcileError::ReadOnlyOperationUnsupported { operation: ReadCustodiedMaterial }) with zero port/store calls.
#[test]
fn refuses_read_only_custody_operation() {
    // Arrange
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port = ScriptedStorePort::from_outcomes(Vec::new());
    let deps = scripted_reconcile_deps(Arc::clone(&custody_port), Arc::clone(&store_port));
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome,
        Err(CustodyReconcileError::ReadOnlyOperationUnsupported {
            operation: CustodyOperationKind::ReadCustodiedMaterial,
        })
    );
    assert_eq!(custody_port.invoke_count(), 0);
    assert_eq!(store_port.invoke_count(), 0);
} // refuses_read_only_custody_operation

/// Covers: XA-03@v3, BRANCH-RECONCILE-REFUSE-EXECUTION-KEY-SCOPE-MISMATCH@v3
/// Contract: reconcile_custody refuses SagaRun keys and stage keys whose IdempotencyScopeKind disagrees with custody_plan_params.execution_scope().
/// Arrange: registered Keyring member planning StageExecution ProvisionRootAuthority, tested with SagaRun and InnerFamilyCall stage keys.
/// Act: invoke reconcile_custody for each mismatched scope key.
/// Assert: resolves to Err(CustodyReconcileError::ExecutionKeyScopeMismatch { expected_scope: StageExecution, actual_scope }) with zero store/port calls.
#[test]
fn refuses_execution_key_scope_mismatch() {
    // Arrange
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port = ScriptedStorePort::from_outcomes(Vec::new());
    let deps = scripted_reconcile_deps(Arc::clone(&custody_port), Arc::clone(&store_port));
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let mismatched_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::InnerFamilyCall,
    ];

    for actual_scope in mismatched_scopes {
        let bad_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(actual_scope),
            ..Default::default()
        });
        let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
            stage_key: Some(bad_key),
            ..Default::default()
        });

        // Act
        let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload));

        // Assert
        assert_eq!(
            outcome,
            Err(CustodyReconcileError::ExecutionKeyScopeMismatch {
                expected_scope: ExecutionIdempotencyScopeKind::StageExecution,
                actual_scope,
            })
        );
    }
    assert_eq!(custody_port.invoke_count(), 0);
    assert_eq!(store_port.invoke_count(), 0);
} // refuses_execution_key_scope_mismatch

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-REFUSE-VERIFICATION-EXPECTATION-OPERATION-MISMATCH@v3
/// Contract: reconcile_custody refuses InPlaceUpgrade, FinalizeUpgrade, or RootRecovery verification expectations when paired with a different planned CustodyOperationKind.
/// Arrange: ProvisionRootAuthority params paired sequentially with InPlaceUpgrade, FinalizeUpgrade, and RootRecovery expectations.
/// Act: invoke reconcile_custody for each mismatched expectation variant.
/// Assert: each resolves to Err(CustodyReconcileError::VerificationExpectationOperationMismatch { operation: ProvisionRootAuthority }) with zero store/port calls.
#[test]
fn refuses_verification_expectation_operation_mismatch() {
    // Arrange
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port = ScriptedStorePort::from_outcomes(Vec::new());
    let deps = scripted_reconcile_deps(Arc::clone(&custody_port), Arc::clone(&store_port));
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let mismatched_expectations = [
        CustodyReconcileVerificationExpectation::InPlaceUpgrade(Box::new(
            build_upgrade_reconcile_expectation(UpgradeReconcileExpectationOverrides::default()),
        )),
        CustodyReconcileVerificationExpectation::FinalizeUpgrade(
            build_finalize_upgrade_reconcile_expectation(
                FinalizeUpgradeReconcileExpectationOverrides::default(),
            ),
        ),
        CustodyReconcileVerificationExpectation::RootRecovery(Box::new(
            build_root_recovery_reconcile_expectation(
                RootRecoveryReconcileExpectationOverrides::default(),
            ),
        )),
    ];

    for expectation in mismatched_expectations {
        let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
            verification_expectation: Some(expectation),
            ..Default::default()
        });

        // Act
        let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload));

        // Assert
        assert_eq!(
            outcome,
            Err(
                CustodyReconcileError::VerificationExpectationOperationMismatch {
                    operation: CustodyOperationKind::ProvisionRootAuthority,
                }
            )
        );
    }
    assert_eq!(custody_port.invoke_count(), 0);
    assert_eq!(store_port.invoke_count(), 0);
} // refuses_verification_expectation_operation_mismatch

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, XA-03@v3, BRANCH-RECONCILE-REFUSE-CUSTODY-ACCEPTANCE@v3
/// Contract: reconcile_custody enforces accept_custody against member.declaration and custody_plan_params ahead of store reclamation, surfacing CustodyCompositionRefusal unchanged.
/// Arrange: Keyring member declaring MayRepeatRequiresPlanAdmission while custody_plan_params sets admits_crash_repetition = false.
/// Act: invoke reconcile_custody and poll to completion.
/// Assert: resolves to Err(CustodyReconcileError::CustodyAcceptance(UnadmittedCrashRepetition)) with zero store/port calls.
#[test]
fn refuses_custody_acceptance_failure_ahead_of_store_call() {
    // Arrange
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port = ScriptedStorePort::from_outcomes(Vec::new());
    let strict_decl = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        crash_repetition_behavior: Some(
            CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
        ),
        ..Default::default()
    });
    let base_deps = scripted_reconcile_deps(Arc::clone(&custody_port), Arc::clone(&store_port));
    let deps = CustodyReconcileDeps {
        custody_members: BTreeMap::from([(
            CustodyIdentifier::Keyring,
            build_custody_reconcile_member(
                into_shared_custody_port(Arc::clone(&custody_port)),
                CustodyReconcileMemberOverrides {
                    declaration: Some(strict_decl),
                },
            ),
        )]),
        idempotency_store: base_deps.idempotency_store,
    };
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome,
        Err(CustodyReconcileError::CustodyAcceptance(Box::new(
            CustodyCompositionRefusal::UnadmittedCrashRepetition {
                identifier: CustodyIdentifier::Keyring,
                operation: CustodyOperationKind::ProvisionRootAuthority,
                behavior: CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
            }
        )))
    );
    assert_eq!(custody_port.invoke_count(), 0);
    assert_eq!(store_port.invoke_count(), 0);
} // refuses_custody_acceptance_failure_ahead_of_store_call

/// Covers: IW-04@v3, IW-05@v3, XA-03@v3, BRANCH-RECONCILE-REFUSE-INELIGIBLE-CUSTODIED-SLOT@v3
/// Contract: reconcile_custody enforces MAX_SINGLE_USE_CUSTODY_SLOTS, custody eligibility (refusing MemoryOnly secrets), and per-operation slot parity across ProvisionRootAuthority, PurgeRevokedDeviceCustody, and StoreErasedRzIssuanceSecret.
/// Arrange: valid Keyring deps and cases covering >16 slots, MemoryOnly RawWrapper, non-empty slot on ProvisionRootAuthority, duplicate presence nonce on PurgeRevokedDeviceCustody, and missing/mismatched/extra slots on StoreErasedRzIssuanceSecret.
/// Act: invoke reconcile_custody for each ineligible custodied_input_slots case.
/// Assert: each resolves to the exact IneligibleCustodiedSlot { slot_index, reason } with zero store/port calls.
#[test]
fn refuses_ineligible_or_mismatched_custodied_input_slots() {
    // Arrange
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port = ScriptedStorePort::from_outcomes(Vec::new());
    let deps = scripted_reconcile_deps(Arc::clone(&custody_port), Arc::clone(&store_port));
    let presence_slot = presence_nonce_slot_form();
    let memory_only_slot =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        });
    let c12_issuance_slot =
        SingleUseCustodySlotForm::IssuanceSecret(IssuanceSecretFormDescriptor::C12MpCat5Asset);
    let bb_issuance_slot = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );

    let root_params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let purge_params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let purge_input_form = CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
        device_role: DeviceRole::Root,
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let issuance_params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let issuance_input_form = CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
        blob_version: CustodyBlobVersion::V1,
        issuance_origin: IssuanceCustodyOrigin::PublisherSeedDerived,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
    };

    let cases = [
        (
            root_params.clone(),
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                custodied_input_slots: Some(vec![presence_slot; MAX_SINGLE_USE_CUSTODY_SLOTS + 1]),
                ..Default::default()
            }),
            MAX_SINGLE_USE_CUSTODY_SLOTS,
            CustodyReconcileSlotRefusal::SlotCountExceedsMaximum {
                actual_count: MAX_SINGLE_USE_CUSTODY_SLOTS + 1,
                max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
            },
        ),
        (
            root_params.clone(),
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                custodied_input_slots: Some(vec![memory_only_slot]),
                ..Default::default()
            }),
            0,
            CustodyReconcileSlotRefusal::IdempotencyDeclaration(Box::new(
                IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            )),
        ),
        (
            root_params,
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                custodied_input_slots: Some(vec![presence_slot]),
                ..Default::default()
            }),
            0,
            CustodyReconcileSlotRefusal::ForbiddenForOperation {
                operation: CustodyOperationKind::ProvisionRootAuthority,
                slot_form: presence_slot,
            },
        ),
        (
            purge_params.clone(),
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                expected_input_form: Some(purge_input_form.clone()),
                custodied_input_slots: Some(vec![c12_issuance_slot]),
                ..Default::default()
            }),
            0,
            CustodyReconcileSlotRefusal::ForbiddenForOperation {
                operation: CustodyOperationKind::PurgeRevokedDeviceCustody,
                slot_form: c12_issuance_slot,
            },
        ),
        (
            purge_params,
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                expected_input_form: Some(purge_input_form),
                custodied_input_slots: Some(vec![presence_slot, presence_slot]),
                ..Default::default()
            }),
            1,
            CustodyReconcileSlotRefusal::DuplicatePresenceNonceSlot,
        ),
        (
            issuance_params.clone(),
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                expected_input_form: Some(issuance_input_form.clone()),
                custodied_input_slots: Some(Vec::new()),
                ..Default::default()
            }),
            0,
            CustodyReconcileSlotRefusal::ForbiddenForOperation {
                operation: CustodyOperationKind::StoreErasedRzIssuanceSecret,
                slot_form: c12_issuance_slot,
            },
        ),
        (
            issuance_params.clone(),
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                expected_input_form: Some(issuance_input_form.clone()),
                custodied_input_slots: Some(vec![bb_issuance_slot]),
                ..Default::default()
            }),
            0,
            CustodyReconcileSlotRefusal::IssuanceFormMismatch {
                expected_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                actual_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            },
        ),
        (
            issuance_params.clone(),
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                expected_input_form: Some(issuance_input_form.clone()),
                custodied_input_slots: Some(vec![c12_issuance_slot, presence_slot, presence_slot]),
                ..Default::default()
            }),
            2,
            CustodyReconcileSlotRefusal::DuplicatePresenceNonceSlot,
        ),
        (
            issuance_params,
            build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
                expected_input_form: Some(issuance_input_form),
                custodied_input_slots: Some(vec![c12_issuance_slot, bb_issuance_slot]),
                ..Default::default()
            }),
            1,
            CustodyReconcileSlotRefusal::ForbiddenForOperation {
                operation: CustodyOperationKind::StoreErasedRzIssuanceSecret,
                slot_form: bb_issuance_slot,
            },
        ),
    ];

    for (params, payload, expected_slot_index, expected_reason) in cases {
        // Act
        let outcome = poll_ready_future(reconcile_custody(&deps, params, payload));

        // Assert
        assert_eq!(
            outcome,
            Err(CustodyReconcileError::IneligibleCustodiedSlot {
                slot_index: expected_slot_index,
                reason: Box::new(expected_reason),
            })
        );
    }
    assert_eq!(custody_port.invoke_count(), 0);
    assert_eq!(store_port.invoke_count(), 0);
} // refuses_ineligible_or_mismatched_custodied_input_slots

/// Covers: IW-02@v3, IW-04@v3, XA-03@v3, BRANCH-RECONCILE-REFUSE-INCOMPATIBLE-OUTCOME-FORM-OR-VERSION@v3
/// Contract: reconcile_custody refuses ObservedSettlement expected outcome forms and OutputProducts declaring non-PublicMultiUse output slots ahead of store reclamation.
/// Arrange: valid Keyring deps and two payloads carrying (a) ObservedSettlement expected_outcome_form and (b) OutputProducts with an EncryptedMultiUse slot.
/// Act: invoke reconcile_custody for each incompatible outcome form.
/// Assert: both resolve to Err(CustodyReconcileError::IncompatibleExpectedOutcomeForm { stage_key }) with zero store/port calls.
#[test]
fn refuses_incompatible_expected_outcome_forms() {
    // Arrange
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port = ScriptedStorePort::from_outcomes(Vec::new());
    let deps = scripted_reconcile_deps(Arc::clone(&custody_port), Arc::clone(&store_port));
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());

    let observed_form =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            }),
        });
    let encrypted_multi_use_slot =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(0),
            custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
            single_use_custody_form: Some(None),
        });
    let encrypted_form =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![encrypted_multi_use_slot],
            }),
        });

    for bad_form in [observed_form, encrypted_form] {
        let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
            expected_outcome_form: Some(bad_form),
            ..Default::default()
        });
        let expected_stage_key = payload.stage_key;

        // Act
        let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload));

        // Assert
        assert_eq!(
            outcome,
            Err(CustodyReconcileError::IncompatibleExpectedOutcomeForm {
                stage_key: Box::new(expected_stage_key),
            })
        );
    }
    assert_eq!(custody_port.invoke_count(), 0);
    assert_eq!(store_port.invoke_count(), 0);
} // refuses_incompatible_expected_outcome_forms
