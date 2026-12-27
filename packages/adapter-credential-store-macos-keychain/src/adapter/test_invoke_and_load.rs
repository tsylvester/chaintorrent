//! Unit tests for `ICredentialStorePort::invoke` pre-decode gating and `LoadWrappingKey` paths in [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use credential_store_port::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationPlanInput, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use credential_store_port::error::{CredentialStoreDisposition, CredentialStoreRefusalDetail};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    ICredentialStorePort,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{
    MacosKeychainCauseKind, MacosKeychainError, MacosKeychainOsFailureKind,
    MacosKeychainSlotPreconditionKind,
};

use super::interface::AdapterUnitTestReturn;
use super::test::{
    TEST_INITIAL_UNIX_MILLIS, build_in_memory_adapter_for_principal, run_async, run_async_paused,
    test_principal, test_slot_id, test_stage_key, test_stage_plan, test_wrapping_key_single_use,
};
use super::{MACOS_KEYCHAIN_TELEMETRY_TARGET, MacosKeychainSimulatedFault};

/// Covers: IW-04, CR-07, RO-04, RO-05@v2, BRANCH-INVOKE-EXECUTION-SCOPE-OR-RESUME-REFUSED
/// Contract: invoke refuses key-scope disagreement and ResumeByKey on non-irreversible LoadWrappingKey while recovering Fresh SingleUseWrapper by move.
/// Arrange: an in-memory adapter, a StoreWrappingKey call with mismatched SagaFinalizer key scope, and a LoadWrappingKey call with ResumeByKey.
/// Act: invoke both calls on ICredentialStorePort.
/// Assert: both return ValueRefusal with KeyPayloadMismatch, and the Fresh single-use wrapping key is recovered intact.
#[test]
fn invoke_refuses_scope_mismatch_and_load_resume_by_key() -> AdapterUnitTestReturn {
    run_async(async {
        // Arrange
        let principal = test_principal(0x11);
        let slot = test_slot_id(0x21);
        let (_store, adapter) = build_in_memory_adapter_for_principal(
            principal.clone(),
            MacosKeychainSimulatedFault::None,
            5_000,
        );
        let secret_bytes = b"SCOPE_MISMATCH_RECOVERY_KEY_0001".to_vec();
        let key =
            test_wrapping_key_single_use(WrappingKeyWidthClass::Bits256, secret_bytes.clone());
        let store_plan = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        );
        let wrong_scope_key = test_stage_key(
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            0x10,
            0x20,
            TEST_INITIAL_UNIX_MILLIS,
        );
        let load_plan = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
        );
        let load_key = test_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            0x11,
            0x21,
            TEST_INITIAL_UNIX_MILLIS,
        );

        // Act
        let scope_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: wrong_scope_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(key),
                        },
                    )),
                },
            )
            .await
            .expect_err("scope mismatch must be refused");
        let resume_load_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: load_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("ResumeByKey on LoadWrappingKey must be refused");

        // Assert
        assert_eq!(
            scope_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            scope_err.refusal_detail(),
            Some(&CredentialStoreRefusalDetail::KeyPayloadMismatch)
        );
        let recovered = scope_err.into_unconsumed_inputs();
        assert_eq!(
            recovered
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(secret_bytes.as_slice())
        );
        assert_eq!(
            resume_load_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            resume_load_err.refusal_detail(),
            Some(&CredentialStoreRefusalDetail::KeyPayloadMismatch)
        );
        Ok(())
    })
} // invoke_refuses_scope_mismatch_and_load_resume_by_key

/// Covers: IW-04, CR-07, RO-04, RO-05@v2, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED
/// Contract: invoke refuses unauthorized holder principals, mismatched input principals, and MemoryOnly single-use wrappers ahead of Keychain or store access, returning unconsumed inputs by move.
/// Arrange: an in-memory adapter authorized for principal 0x11, a mismatched input principal 0x22, and a MemoryOnly DecryptedCredential SingleUseWrapper.
/// Act: invoke StoreWrappingKey with mismatched principal and with MemoryOnly single-use wrapper.
/// Assert: both return ValueRefusal with unconsumed SingleUseWrapper recovered intact and downcastable MacosKeychainError or ReceiptFormRefusal.
#[test]
fn invoke_refuses_unauthorized_principal_and_memory_only_wrapper() -> AdapterUnitTestReturn {
    run_async(async {
        // Arrange
        let authorized = test_principal(0x11);
        let unauthorized = test_principal(0x22);
        let slot = test_slot_id(0x31);
        let (_store, adapter) = build_in_memory_adapter_for_principal(
            authorized.clone(),
            MacosKeychainSimulatedFault::None,
            5_000,
        );
        let key_bytes = b"PRINCIPAL_MISMATCH_RECOVERY_0001".to_vec();
        let valid_key =
            test_wrapping_key_single_use(WrappingKeyWidthClass::Bits256, key_bytes.clone());
        let store_plan = test_stage_plan(
            authorized.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        );
        let stage_key = test_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            0x31,
            0x32,
            TEST_INITIAL_UNIX_MILLIS,
        );
        let mem_only_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
            secret_bytes: b"MEMORY_ONLY_SECRET_MUST_NOT_PASS".to_vec(),
        })?;
        let mem_only_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                },
            },
            material: SingleUseMaterial::Secret(mem_only_secret),
        })?;

        // Act
        let mismatch_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: unauthorized,
                            single_use_wrapping_key: Some(valid_key),
                        },
                    )),
                },
            )
            .await
            .expect_err("mismatched input principal must be refused");
        let mem_only_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: stage_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: authorized,
                            single_use_wrapping_key: Some(mem_only_wrapper),
                        },
                    )),
                },
            )
            .await
            .expect_err("MemoryOnly wrapper must be refused");

        // Assert
        assert_eq!(
            mismatch_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        let mk_err = mismatch_err
            .member_source_as::<MacosKeychainError>()
            .expect("downcastable MacosKeychainError");
        assert_eq!(
            mk_err.cause_kind(),
            MacosKeychainCauseKind::HolderScopeRefused
        );
        assert_eq!(
            mismatch_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(key_bytes.as_slice())
        );
        assert_eq!(
            mem_only_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert!(matches!(
            mem_only_err.refusal_detail(),
            Some(CredentialStoreRefusalDetail::ReceiptFormRefusal { .. })
        ));
        assert_eq!(
            mem_only_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(b"MEMORY_ONLY_SECRET_MUST_NOT_PASS".as_slice())
        );
        Ok(())
    })
} // invoke_refuses_unauthorized_principal_and_memory_only_wrapper

/// Covers: IW-04, CR-07, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-LOAD-KEYCHAIN-FAILURE-OR-TIMEOUT, BRANCH-INVOKE-LOAD-SUCCESS
/// Contract: LoadWrappingKey returns ValueRefusal on missing/provisional slots, PreEffectFailure on locked/timeout (emitting setting = "call_deadline_millis"), and Ok(SecretWrapper) on Active slots.
/// Arrange: an in-memory adapter with paused Tokio time, testing absent slot, provisional slot, locked keychain, deadline timeout, and finalized active slot.
/// Act: invoke LoadWrappingKey across each state while capturing telemetry on the timeout and success paths.
/// Assert: absent -> SlotNotFound/ValueRefusal, provisional -> UnexpectedSlotState/ValueRefusal, locked -> KeychainLocked/PreEffectFailure, timeout -> DeadlineExceeded/PreEffectFailure with setting="call_deadline_millis", and active -> Ok with exact secret bytes.
#[test]
fn invoke_load_wrapping_key_failures_timeout_and_success() -> AdapterUnitTestReturn {
    run_async_paused(async {
        // Arrange
        let principal = test_principal(0x11);
        let slot = test_slot_id(0x41);
        let (_store, adapter) = build_in_memory_adapter_for_principal(
            principal.clone(),
            MacosKeychainSimulatedFault::None,
            200,
        );
        let load_plan = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
        );
        let make_load_payload = |byte: u8| CredentialStorePortPayload {
            idempotency_key: test_stage_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                byte,
                0x40,
                TEST_INITIAL_UNIX_MILLIS,
            ),
            lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: principal.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        };

        // Act: 1. Absent slot
        let absent_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan.clone(),
                },
                make_load_payload(0x01),
            )
            .await
            .expect_err("absent slot load must fail");

        // Stage provisional slot
        let key_bytes = b"ACTIVE_LOAD_WRAPPING_KEY_BYTES01".to_vec();
        let store_plan = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        );
        let _stored = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x02,
                        0x41,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                key_bytes.clone(),
                            )),
                        },
                    )),
                },
            )
            .await?;

        // Act: 2. Provisional slot load refused
        let provisional_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan.clone(),
                },
                make_load_payload(0x03),
            )
            .await
            .expect_err("provisional slot load must fail");

        // Finalize slot to Active
        let finalize_plan = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: slot,
                expected_width: WrappingKeyWidthClass::Bits256,
            },
        );
        let _finalized = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: finalize_plan,
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        0x04,
                        0x42,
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

        // Act: 3. Locked keychain
        adapter.set_simulated_fault(MacosKeychainSimulatedFault::KeychainLocked);
        let locked_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan.clone(),
                },
                make_load_payload(0x05),
            )
            .await
            .expect_err("locked keychain load must fail");

        // Act: 4. DeadlineExceeded timeout with telemetry capture
        adapter.set_simulated_fault(MacosKeychainSimulatedFault::DeadlineExceeded);
        let guard = arm(ArmCaptureParams {
            targets: vec![MACOS_KEYCHAIN_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });
        let timeout_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan.clone(),
                },
                make_load_payload(0x06),
            )
            .await
            .expect_err("deadline exceeded load must fail");
        let timeout_telemetry = guard.finish();

        // Act: 5. Healthy active load
        adapter.set_simulated_fault(MacosKeychainSimulatedFault::None);
        let loaded = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan,
                },
                make_load_payload(0x07),
            )
            .await?;

        // Assert
        assert_eq!(
            absent_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            absent_err
                .member_source_as::<MacosKeychainError>()
                .and_then(MacosKeychainError::os_failure_kind),
            Some(MacosKeychainOsFailureKind::SlotNotFound)
        );
        assert_eq!(
            provisional_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert!(matches!(
            provisional_err
                .member_source_as::<MacosKeychainError>()
                .map(MacosKeychainError::cause),
            Some(crate::error::MacosKeychainCause::SlotPrecondition {
                kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                ..
            })
        ));
        assert_eq!(
            locked_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        assert_eq!(
            locked_err
                .member_source_as::<MacosKeychainError>()
                .and_then(MacosKeychainError::os_failure_kind),
            Some(MacosKeychainOsFailureKind::KeychainLocked)
        );
        assert_eq!(
            timeout_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        assert_eq!(
            timeout_err
                .member_source_as::<MacosKeychainError>()
                .and_then(MacosKeychainError::os_failure_kind),
            Some(MacosKeychainOsFailureKind::DeadlineExceeded)
        );
        assert!(
            timeout_telemetry
                .events
                .iter()
                .any(|ev| ev.field("setting") == Some("call_deadline_millis"))
        );
        assert_eq!(
            loaded.slot_receipt().member_identifier(),
            CredentialStoreIdentifier::MacosKeychain
        );
        assert_eq!(
            loaded.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Active
        );
        assert!(loaded.slot_receipt().settled_fencing_token().is_none());
        assert_eq!(
            loaded
                .loaded_wrapping_key()
                .map(SecretWrapper::expose_secret_bytes),
            Some(key_bytes.as_slice())
        );
        Ok(())
    })
} // invoke_load_wrapping_key_failures_timeout_and_success
