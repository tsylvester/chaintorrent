//! Unit tests for full irreversible lifecycle transitions and `ICredentialStorePort::inspect_slot` branches in [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use credential_store_port::declaration::{
    CredentialStoreOperationPlanInput, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use credential_store_port::error::CredentialStoreDisposition;
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload,
    CredentialStoreSlotObservation, CredentialStoreSlotPresence, ICredentialStorePort,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{MacosKeychainCauseKind, MacosKeychainError, MacosKeychainOsFailureKind};

use super::interface::AdapterUnitTestReturn;
use super::test::{
    TEST_INITIAL_UNIX_MILLIS, build_in_memory_adapter_for_principal, run_async_paused,
    test_principal, test_slot_id, test_stage_key, test_stage_plan, test_wrapping_key_single_use,
};
use super::{MACOS_KEYCHAIN_TELEMETRY_TARGET, MacosKeychainSimulatedFault};

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-IRREVERSIBLE-SUCCESS, BRANCH-INSPECT-SLOT-HOLDER-SCOPE-OR-RECEIPT-REFUSED, BRANCH-INSPECT-SLOT-BACKEND-ERROR-OR-TIMEOUT, BRANCH-INSPECT-SLOT-OBSERVED
/// Contract: inspect_slot refuses unauthorized principals, surfaces backend errors/timeouts with setting="call_deadline_millis", and observes Absent/Occupied slots without exposing secrets across Store/Finalize/Rotate/Retire/Compensate.
/// Arrange: an in-memory adapter with paused time, authorized principal 0x11, unauthorized principal 0x22, and three distinct slots.
/// Act: inspect unauthorized principal, inspect absent slot, run Store -> Finalize -> Rotate -> Finalize -> Retire and Store -> Compensate, inspect occupied slots, and inspect under DeadlineExceeded.
/// Assert: unauthorized -> ValueRefusal/HolderScopeRefused, absent -> Absent, occupied -> Active/Retired/CompensatedRemoved, timeout -> PreEffectFailure/DeadlineExceeded with setting="call_deadline_millis".
#[test]
fn invoke_irreversible_lifecycle_and_inspect_slot_branches() -> AdapterUnitTestReturn {
    run_async_paused(async {
        // Arrange
        let principal = test_principal(0x11);
        let unauthorized = test_principal(0x22);
        let slot_1 = test_slot_id(0x81);
        let slot_2 = test_slot_id(0x82);
        let slot_3 = test_slot_id(0x83);
        let (_store, adapter) = build_in_memory_adapter_for_principal(
            principal.clone(),
            MacosKeychainSimulatedFault::None,
            200,
        );
        let inspect_payload = CredentialStoreSlotInspectPayload {
            idempotency_key: test_stage_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                0x80,
                0x80,
                TEST_INITIAL_UNIX_MILLIS,
            ),
            fencing_token: FencingToken::initial(),
        };

        // Act
        let unauth_err = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: unauthorized,
                    target_slot_id: slot_1,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                inspect_payload,
            )
            .await
            .expect_err("unauthorized inspect_slot must fail");

        let absent_obs = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal.clone(),
                    target_slot_id: slot_1,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                inspect_payload,
            )
            .await?;

        let _s1 = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::StoreWrappingKey {
                            target_slot_id: slot_1,
                            expected_width: WrappingKeyWidthClass::Bits256,
                            saga_wiring_present: true,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x81,
                        0x81,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"LIFECYCLE_KEY_SLOT_ONE_BYTES_001".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await?;
        let _f1 = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                            target_slot_id: slot_1,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        0x82,
                        0x82,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await?;
        let _r2 = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::RotateWrappingKey {
                            prior_active_slot_id: slot_1,
                            target_slot_id: slot_2,
                            expected_width: WrappingKeyWidthClass::Bits256,
                            saga_wiring_present: true,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x83,
                        0x83,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"LIFECYCLE_KEY_SLOT_TWO_BYTES_002".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await?;
        let _f2 = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                            target_slot_id: slot_2,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        0x84,
                        0x84,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await?;
        let retired_out = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::RetireWrappingKey {
                            retired_slot_id: slot_1,
                            active_replacement_slot_id: slot_2,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x85,
                        0x85,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await?;
        let _s3 = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::StoreWrappingKey {
                            target_slot_id: slot_3,
                            expected_width: WrappingKeyWidthClass::Bits256,
                            saga_wiring_present: true,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x86,
                        0x86,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"LIFECYCLE_KEY_SLOT_THREE_0000003".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await?;
        let comp_out = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::SagaCompensation,
                        CredentialStoreOperationPlanInput::CompensateWrappingKey {
                            target_slot_id: slot_3,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::SagaCompensation,
                        0x87,
                        0x87,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await?;

        let obs_slot1 = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal.clone(),
                    target_slot_id: slot_1,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                inspect_payload,
            )
            .await?;
        let obs_slot2 = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal.clone(),
                    target_slot_id: slot_2,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                inspect_payload,
            )
            .await?;

        adapter.set_simulated_fault(MacosKeychainSimulatedFault::DeadlineExceeded);
        let guard = arm(ArmCaptureParams {
            targets: vec![MACOS_KEYCHAIN_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });
        let inspect_timeout_err = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal,
                    target_slot_id: slot_2,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                inspect_payload,
            )
            .await
            .expect_err("inspect_slot deadline exceeded must fail");
        let inspect_telemetry = guard.finish();

        // Assert
        assert_eq!(
            unauth_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            unauth_err
                .member_source_as::<MacosKeychainError>()
                .map(MacosKeychainError::cause_kind),
            Some(MacosKeychainCauseKind::HolderScopeRefused)
        );
        assert_eq!(absent_obs.presence(), CredentialStoreSlotPresence::Absent);
        assert_eq!(
            retired_out.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Retired
        );
        assert!(retired_out.loaded_wrapping_key().is_none());
        assert_eq!(
            comp_out.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::CompensatedRemoved
        );
        assert!(matches!(
            obs_slot1.observation(),
            CredentialStoreSlotObservation::Occupied(s)
                if s.lifecycle_state == WrappingKeySlotLifecycleState::Retired
        ));
        assert!(matches!(
            obs_slot2.observation(),
            CredentialStoreSlotObservation::Occupied(s)
                if s.lifecycle_state == WrappingKeySlotLifecycleState::Active
        ));
        assert_eq!(
            inspect_timeout_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        assert_eq!(
            inspect_timeout_err
                .member_source_as::<MacosKeychainError>()
                .and_then(MacosKeychainError::os_failure_kind),
            Some(MacosKeychainOsFailureKind::DeadlineExceeded)
        );
        assert!(
            inspect_telemetry
                .events
                .iter()
                .any(|ev| ev.field("setting") == Some("call_deadline_millis"))
        );
        Ok(())
    })
} // invoke_irreversible_lifecycle_and_inspect_slot_branches
