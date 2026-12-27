//! Unit tests for irreversible `invoke` paths (store errors, replay, and pre-effect/precondition failures) in [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use credential_store_port::declaration::{
    CredentialStoreOperationPlanInput, WrappingKeyWidthClass,
};
use credential_store_port::error::{CredentialStoreDisposition, CredentialStoreRefusalDetail};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    ICredentialStorePort,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteState, TransitionSubstituteStateParams,
    TransitionSubstituteStatePayload,
};

use crate::error::{MacosKeychainCauseKind, MacosKeychainError, MacosKeychainOsFailureKind};

use super::MacosKeychainSimulatedFault;
use super::interface::AdapterUnitTestReturn;
use super::test::{
    TEST_INITIAL_UNIX_MILLIS, build_in_memory_adapter_for_principal, run_async, test_principal,
    test_slot_id, test_stage_key, test_stage_plan, test_wrapping_key_single_use,
};

/// Covers: XA-03@v2, XA-04@v2, CR-07, RO-04, RO-05@v2, BRANCH-INVOKE-IDEMPOTENCY-STORE-REFUSAL-OR-ERROR, BRANCH-INVOKE-SETTLED-REPLAY
/// Contract: invoke maps idempotency-store KeyPayloadMismatch and store errors preserving inner IdempotencyStoreError and unconsumed single-use wrapping keys, and replays settled outputs without mutating Keychain.
/// Arrange: an in-memory adapter with a settled StoreWrappingKey stage, a colliding different-payload call on the same key, a ResumeByKey replay, and an offline store backend.
/// Act: invoke Fresh StoreWrappingKey, invoke ResumeByKey replay, invoke Fresh with colliding key+different payload, and invoke with backing store unavailable.
/// Assert: ResumeByKey replays identical settled fencing token, colliding call returns KeyPayloadMismatch recovering single-use key, and offline store preserves inner IdempotencyStoreError and unconsumed key.
#[test]
fn invoke_handles_settled_replay_and_idempotency_store_errors() -> AdapterUnitTestReturn {
    run_async(async {
        // Arrange
        let principal = test_principal(0x11);
        let slot = test_slot_id(0x51);
        let (store_sub, adapter) = build_in_memory_adapter_for_principal(
            principal.clone(),
            MacosKeychainSimulatedFault::None,
            5_000,
        );
        let plan = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        );
        let stage_key = test_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            0x51,
            0x52,
            TEST_INITIAL_UNIX_MILLIS,
        );

        // Act
        let initial = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"INITIAL_SETTLED_WRAPPING_KEY_001".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await?;

        adapter.set_simulated_fault(MacosKeychainSimulatedFault::KeychainLocked);
        let replayed = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
                },
            )
            .await?;
        adapter.set_simulated_fault(MacosKeychainSimulatedFault::None);

        let colliding_bytes = b"COLLIDING_WRAPPING_KEY_BYTES_002".to_vec();
        let collision_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                colliding_bytes.clone(),
                            )),
                        },
                    )),
                },
            )
            .await
            .expect_err("colliding payload must fail");

        let _ = store_sub.transition_service_state(
            TransitionSubstituteStateParams {
                target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
            },
            TransitionSubstituteStatePayload {},
        );
        let offline_key_bytes = b"OFFLINE_STORE_RECOVERY_KEY_00003".to_vec();
        let offline_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x53,
                        0x54,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                offline_key_bytes.clone(),
                            )),
                        },
                    )),
                },
            )
            .await
            .expect_err("offline store must fail");

        // Assert
        assert_eq!(
            replayed.slot_receipt().settled_fencing_token(),
            initial.slot_receipt().settled_fencing_token()
        );
        assert_eq!(
            collision_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            collision_err.refusal_detail(),
            Some(&CredentialStoreRefusalDetail::KeyPayloadMismatch)
        );
        assert_eq!(
            collision_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(colliding_bytes.as_slice())
        );
        assert_eq!(
            offline_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        let mk_err = offline_err
            .member_source_as::<MacosKeychainError>()
            .expect("downcastable MacosKeychainError");
        assert_eq!(
            mk_err.cause_kind(),
            MacosKeychainCauseKind::IdempotencyStore
        );
        assert!(mk_err.idempotency_source().is_some());
        assert_eq!(
            offline_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(offline_key_bytes.as_slice())
        );
        Ok(())
    })
} // invoke_handles_settled_replay_and_idempotency_store_errors

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-MUTATION-PRECONDITION-OR-PRE-EFFECT-FAILURE
/// Contract: pre-mutation Keychain refusal settles NoEffectObserved under AdapterManagedLease releasing unconsumed single-use key once, and returns directly under CallerFencedLease preserving single-use key.
/// Arrange: an in-memory adapter with an occupied slot (for AdapterManagedLease duplicate-slot refusal) and KeychainLocked (for CallerFencedLease pre-effect refusal).
/// Act: invoke StoreWrappingKey on the occupied slot under AdapterManagedLease, retry the same key to verify ReplayedFailure, and invoke StoreWrappingKey under CallerFencedLease while KeychainLocked.
/// Assert: AdapterManagedLease refusal releases single-use key intact and subsequent retry yields ReplayedFailure; CallerFencedLease returns PreEffectFailure with single-use key intact.
#[test]
fn invoke_mutation_precondition_and_pre_effect_failure_recover_single_use_key()
-> AdapterUnitTestReturn {
    run_async(async {
        // Arrange
        let principal = test_principal(0x11);
        let slot = test_slot_id(0x61);
        let (_store, adapter) = build_in_memory_adapter_for_principal(
            principal.clone(),
            MacosKeychainSimulatedFault::None,
            5_000,
        );
        let plan = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        );
        let _first = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x61,
                        0x61,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"FIRST_OCCUPIED_SLOT_KEY_BYTES_01".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await?;

        // Act
        let dup_stage_key = test_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            0x62,
            0x62,
            TEST_INITIAL_UNIX_MILLIS,
        );
        let dup_bytes = b"DUPLICATE_SLOT_RECOVERED_KEY_002".to_vec();
        let dup_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: dup_stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                dup_bytes.clone(),
                            )),
                        },
                    )),
                },
            )
            .await
            .expect_err("occupied slot must refuse");

        let replay_fail_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: dup_stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("replayed no-effect failure must fail");

        adapter.set_simulated_fault(MacosKeychainSimulatedFault::KeychainLocked);
        let fenced_bytes = b"CALLER_FENCED_LOCKED_RECOVER_003".to_vec();
        let fenced_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x63,
                        0x63,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease {
                        fencing_token: FencingToken::initial(),
                    },
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                fenced_bytes.clone(),
                            )),
                        },
                    )),
                },
            )
            .await
            .expect_err("locked keychain under CallerFencedLease must fail");

        // Assert
        assert_eq!(
            dup_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            dup_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(dup_bytes.as_slice())
        );
        assert!(matches!(
            replay_fail_err.refusal_detail(),
            Some(CredentialStoreRefusalDetail::ReplayedFailure { .. })
        ));
        assert!(!replay_fail_err.has_unconsumed_inputs());
        assert_eq!(
            fenced_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        assert_eq!(
            fenced_err
                .member_source_as::<MacosKeychainError>()
                .and_then(MacosKeychainError::os_failure_kind),
            Some(MacosKeychainOsFailureKind::KeychainLocked)
        );
        assert_eq!(
            fenced_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(fenced_bytes.as_slice())
        );
        Ok(())
    })
} // invoke_mutation_precondition_and_pre_effect_failure_recover_single_use_key
