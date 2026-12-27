//! Unit tests for ambiguous mutation timeout, `reconcile_credential_store`, and settlement failure in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use credential_store_port::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationPlanInput, WrappingKeyWidthClass,
};
use credential_store_port::error::CredentialStoreDisposition;
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    ICredentialStorePort,
};
use credential_store_port::reconcile::{
    CredentialStoreReconcileDeps, CredentialStoreReconcileMember, CredentialStoreReconcileParams,
    CredentialStoreReconcilePayload, CredentialStoreReconcileResolution,
    reconcile_credential_store,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition, PostCustodyMemberErrorParams,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    MacosKeychainDeclarationBuilderOverrides, build_macos_keychain_declaration,
};
use crate::error::MacosKeychainError;
use crate::settings::{
    MacosKeychainSettingsConstructorParamsOverrides, build_macos_keychain_settings,
};

use super::interface::AdapterUnitTestReturn;
use super::test::{
    TEST_INITIAL_UNIX_MILLIS, build_in_memory_adapter_for_principal, build_test_store_deps,
    run_async_paused, test_principal, test_slot_id, test_stage_key, test_stage_plan,
    test_wrapping_key_single_use,
};
use super::{
    MACOS_KEYCHAIN_TELEMETRY_TARGET, MacosKeychainAdapter,
    MacosKeychainAdapterConstructorParamsOverrides, MacosKeychainAdapterParamsOverrides,
    MacosKeychainSimulatedFault, build_macos_keychain_adapter_constructor_params,
    build_macos_keychain_adapter_params,
};

#[derive(Debug)]
struct ScriptedStoreFailure;

impl std::fmt::Display for ScriptedStoreFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("scripted idempotency store failure")
    }
}

impl std::error::Error for ScriptedStoreFailure {}

struct FailSettleStorePort {
    inner: Arc<dyn IIdempotencyStorePort>,
}

impl IIdempotencyStorePort for FailSettleStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        if payload.input_form.operation_kind() == IdempotencyStoreOperationKind::SettleStageOutcome
        {
            return Box::pin(std::future::ready(Err(
                IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                    disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(ScriptedStoreFailure),
                }),
            )));
        }
        self.inner.invoke(params, payload)
    }
}

/// Covers: XA-03@v2, XA-04@v2, CR-07, RO-04, RO-05@v2, BRANCH-INVOKE-MUTATION-AMBIGUOUS-OR-TIMEOUT, BRANCH-INVOKE-SETTLE-OUTCOME-FAILURE
/// Contract: InterruptedAfterMutation and DeadlineExceeded return AmbiguousInFlightFailure leaving lease unsettled for reconcile_credential_store, and SettleStageOutcome error returns SettledPostEffectFailure preserving IdempotencyStoreError.
/// Arrange: an in-memory adapter with paused time for InterruptedAfterMutation + reconcile_credential_store and DeadlineExceeded, plus a second adapter wired to FailSettleStorePort.
/// Act: invoke StoreWrappingKey under InterruptedAfterMutation, advance store clock and reconcile, invoke under DeadlineExceeded, and invoke against FailSettleStorePort.
/// Assert: InterruptedAfterMutation yields AmbiguousInFlightFailure and reconciles as ObservedAlreadyApplied; DeadlineExceeded emits setting="call_deadline_millis" and AmbiguousInFlightFailure; FailSettleStorePort yields SettledPostEffectFailure with downcastable idempotency_source().
#[test]
fn invoke_ambiguous_timeout_reconcile_and_settle_failure() -> AdapterUnitTestReturn {
    run_async_paused(async {
        // Arrange
        let principal = test_principal(0x11);
        let slot_a = test_slot_id(0x71);
        let slot_b = test_slot_id(0x72);
        let (store_sub, adapter) = build_in_memory_adapter_for_principal(
            principal.clone(),
            MacosKeychainSimulatedFault::InterruptedAfterMutation,
            200,
        );
        let plan_a = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_a,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        );
        let key_a = test_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            0x71,
            0x71,
            TEST_INITIAL_UNIX_MILLIS,
        );

        // Act
        let ambig_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan_a.clone(),
                },
                CredentialStorePortPayload {
                    idempotency_key: key_a,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"AMBIGUOUS_MUTATION_KEY_BYTES_001".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await
            .expect_err("interrupted after mutation must return AmbiguousInFlightFailure");

        adapter.set_simulated_fault(MacosKeychainSimulatedFault::None);
        let advanced = store_sub.advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: 10_000,
            },
            AdvanceSubstituteClockPayload {},
        )?;
        let store_decl = build_idempotency_store_declaration(
            IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
        );
        let reconcile_deps = CredentialStoreReconcileDeps {
            credential_store_members: BTreeMap::from([(
                CredentialStoreIdentifier::MacosKeychain,
                CredentialStoreReconcileMember {
                    declaration: adapter.declaration().clone(),
                    port: Arc::new(adapter.clone()),
                },
            )]),
            idempotency_store_deps: IdempotencyStoreCallDeps {
                members: BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    IdempotencyStoreRegisteredMember {
                        declaration: store_decl,
                        port: Arc::new(store_sub),
                    },
                )]),
            },
        };
        let reconciled = reconcile_credential_store(
            &reconcile_deps,
            CredentialStoreReconcileParams {
                credential_store_identifier: CredentialStoreIdentifier::MacosKeychain,
                stage_plan_params: plan_a,
                idempotency_store_params: adapter.idempotency_store_params().clone(),
                outcome_record_version: adapter.outcome_record_version(),
            },
            CredentialStoreReconcilePayload {
                stage_key: key_a,
                call_started_at_unix_millis: advanced.current_unix_millis,
                expected_fingerprint: None,
            },
        )
        .await?;

        adapter.set_simulated_fault(MacosKeychainSimulatedFault::DeadlineExceeded);
        let plan_b = test_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_b,
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            },
        );
        let guard = arm(ArmCaptureParams {
            targets: vec![MACOS_KEYCHAIN_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });
        let timeout_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: plan_b,
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x72,
                        0x72,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"TIMEOUT_MUTATION_KEY_BYTES_00002".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await
            .expect_err("deadline exceeded during mutation must fail");
        let timeout_telemetry = guard.finish();

        let (inner_store, _) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
        let fail_settle_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                IdempotencyStoreRegisteredMember {
                    declaration: build_idempotency_store_declaration(
                        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
                    ),
                    port: Arc::new(FailSettleStorePort {
                        inner: Arc::new(inner_store),
                    }),
                },
            )]),
        };
        let settings = build_macos_keychain_settings(
            MacosKeychainSettingsConstructorParamsOverrides::default(),
        );
        let decl = build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides {
            settings: Some(settings.clone()),
            authorized_principals: Some(BTreeSet::from([principal.clone()])),
        });
        let settle_adapter = MacosKeychainAdapter::try_new_in_memory(
            build_macos_keychain_adapter_constructor_params(
                fail_settle_deps,
                MacosKeychainAdapterConstructorParamsOverrides {
                    deps: None,
                    params: Some(build_macos_keychain_adapter_params(
                        MacosKeychainAdapterParamsOverrides {
                            settings: Some(settings),
                            declaration: Some(decl),
                            ..Default::default()
                        },
                    )),
                },
            ),
            MacosKeychainSimulatedFault::None,
        )?;
        let settle_err = settle_adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::StoreWrappingKey {
                            target_slot_id: test_slot_id(0x73),
                            expected_width: WrappingKeyWidthClass::Bits256,
                            saga_wiring_present: true,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x73,
                        0x73,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                b"SETTLE_FAILURE_KEY_BYTES_0000003".to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await
            .expect_err("SettleStageOutcome failure must return SettledPostEffectFailure");

        // Assert
        assert_eq!(
            ambig_err.disposition(),
            CredentialStoreDisposition::AmbiguousInFlightFailure
        );
        assert!(!ambig_err.has_unconsumed_inputs());
        assert_eq!(
            reconciled.resolution(),
            CredentialStoreReconcileResolution::ObservedAlreadyApplied
        );
        assert_eq!(
            timeout_err.disposition(),
            CredentialStoreDisposition::AmbiguousInFlightFailure
        );
        assert!(!timeout_err.has_unconsumed_inputs());
        assert!(
            timeout_telemetry
                .events
                .iter()
                .any(|ev| ev.field("setting") == Some("call_deadline_millis"))
        );
        assert_eq!(
            settle_err.disposition(),
            CredentialStoreDisposition::SettledPostEffectFailure
        );
        assert!(!settle_err.has_unconsumed_inputs());
        let mk_settle = settle_err
            .member_source_as::<MacosKeychainError>()
            .expect("downcastable MacosKeychainError");
        assert!(mk_settle.idempotency_source().is_some());
        Ok(())
    })
} // invoke_ambiguous_timeout_reconcile_and_settle_failure
