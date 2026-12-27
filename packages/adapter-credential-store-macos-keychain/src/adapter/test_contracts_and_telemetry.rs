//! Producer, consumer, and port contract runner tests plus `telemetry-capture` secret-free and zero-duration verification for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
    SettlementOutcomeRecordVersion,
};
use credential_store_port::call::{
    CredentialStoreCallDeps, CredentialStoreConsumerContractParams,
    CredentialStoreConsumerContractPayload, CredentialStoreProducerContractParams,
    CredentialStoreProducerContractPayload, run_credential_store_consumer_contract,
    run_credential_store_producer_contract,
};
use credential_store_port::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationPlanInput, WrappingKeyWidthClass,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectMemberErrorParams,
};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload, ICredentialStorePort,
};
use credential_store_port::port_substitute::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    AdvanceCredentialStoreContractClockReturn, CredentialStorePortContractRunnerDeps,
    CredentialStorePortContractRunnerParams, CredentialStorePortContractRunnerPayload,
    ICredentialStorePortContractClock, ICredentialStorePortContractSubjectFactory,
    PrepareCredentialStoreContractSubjectParams, PrepareCredentialStoreContractSubjectPayload,
    PrepareCredentialStoreContractSubjectReturn, PreparedCredentialStoreContractSubject,
    run_credential_store_port_contract,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::PrincipalId;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    MacosKeychainDeclarationBuilderOverrides, build_macos_keychain_declaration,
};
use crate::settings::{
    MacosKeychainSettingsConstructorParamsOverrides, build_macos_keychain_settings,
};

use super::interface::AdapterUnitTestReturn;
use super::test::{
    TEST_INITIAL_UNIX_MILLIS, build_in_memory_adapter_for_principal, run_async, test_principal,
    test_slot_id, test_stage_key, test_stage_plan, test_wrapping_key_single_use,
};
use super::{
    MACOS_KEYCHAIN_TELEMETRY_TARGET, MacosKeychainAdapter,
    MacosKeychainAdapterConstructorParamsOverrides, MacosKeychainAdapterParamsOverrides,
    MacosKeychainSimulatedFault, build_macos_keychain_adapter_constructor_params,
    build_macos_keychain_adapter_params,
};

struct AdapterContractClock {
    store_sub: IdempotencyStorePortSubstitute,
}

impl ICredentialStorePortContractClock for AdapterContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvanceCredentialStoreContractClockParams,
        _payload: AdvanceCredentialStoreContractClockPayload,
    ) -> AdvanceCredentialStoreContractClockReturn {
        self.store_sub
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubstituteClockPayload {},
            )
            .map(|adv| adv.current_unix_millis)
            .map_err(|err| {
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind:
                        credential_store_port::declaration::CredentialStoreOperationKind::LoadWrappingKey,
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    source: Box::new(err),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
            })
    }
}

struct MacosKeychainContractSubjectFactory {
    principals: BTreeSet<PrincipalId>,
}

impl ICredentialStorePortContractSubjectFactory for MacosKeychainContractSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCredentialStoreContractSubjectParams,
        _payload: PrepareCredentialStoreContractSubjectPayload,
    ) -> PrepareCredentialStoreContractSubjectReturn {
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(CredentialStoreError::new_pre_effect_member_source(
                PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind:
                        credential_store_port::declaration::CredentialStoreOperationKind::LoadWrappingKey,
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    source: Box::new(
                        crate::adapter::MacosKeychainAdapterSetupError::KeystoreNamespaceMismatch,
                    ),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            ));
        }

        let principals = match params.confined_holder_scope {
            Some(ref confined) => confined.authorized_principals().clone(),
            None => self.principals.clone(),
        };
        let settings =
            build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
                max_authorized_principals: Some(principals.len().max(1)),
                ..Default::default()
            });
        let declaration =
            build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides {
                settings: Some(settings.clone()),
                authorized_principals: Some(principals),
            });
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                initial_unix_millis: Some(params.initial_unix_millis),
                ..Default::default()
            },
        );
        let store_decl = build_idempotency_store_declaration(
            IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
        );
        let store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                IdempotencyStoreRegisteredMember {
                    declaration: store_decl,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };
        let adapter_params =
            build_macos_keychain_adapter_params(MacosKeychainAdapterParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration.clone()),
                ..Default::default()
            });
        let idempotency_store_params = adapter_params.idempotency_store_params.clone();
        let ctor = build_macos_keychain_adapter_constructor_params(
            store_deps.clone(),
            MacosKeychainAdapterConstructorParamsOverrides {
                deps: None,
                params: Some(adapter_params),
            },
        );
        let adapter = MacosKeychainAdapter::try_new_in_memory(ctor, MacosKeychainSimulatedFault::None)
            .map_err(|err| {
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind:
                        credential_store_port::declaration::CredentialStoreOperationKind::LoadWrappingKey,
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    source: Box::new(err),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
            })?;

        Ok(PreparedCredentialStoreContractSubject {
            declaration,
            port: Arc::new(adapter),
            idempotency_store_deps: store_deps,
            idempotency_store_params,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            current_unix_millis: params.initial_unix_millis,
            pre_seeded_active_slots: BTreeMap::new(),
            clock_driver: Arc::new(AdapterContractClock { store_sub }),
        })
    }
}

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2
/// Contract: MacosKeychainAdapter passes credential-store-port producer and consumer contract runners.
/// Arrange: an in-memory MacosKeychainAdapter registered under CredentialStoreIdentifier::MacosKeychain.
/// Act: execute run_credential_store_producer_contract and run_credential_store_consumer_contract.
/// Assert: both contract runners return Ok with cases_verified > 0.
#[test]
fn adapter_passes_producer_and_consumer_contracts() -> AdapterUnitTestReturn {
    run_async(async {
        // Arrange
        let principal = test_principal(0x11);
        let (_store, adapter) = build_in_memory_adapter_for_principal(
            principal,
            MacosKeychainSimulatedFault::None,
            5_000,
        );
        let declaration = adapter.declaration().clone();
        let port: Arc<dyn ICredentialStorePort> = Arc::new(adapter);
        let call_deps = CredentialStoreCallDeps {
            members: BTreeMap::from([(CredentialStoreIdentifier::MacosKeychain, port)]),
        };

        // Act
        let producer_report = run_credential_store_producer_contract(
            &call_deps,
            CredentialStoreProducerContractParams {
                declaration: declaration.clone(),
                sample_count_per_form: 2,
            },
            CredentialStoreProducerContractPayload {
                deterministic_seed: [0xA1_u8; 32],
                pre_seeded_active_slots: BTreeMap::new(),
            },
        )
        .await?;
        let consumer_report = run_credential_store_consumer_contract(
            &call_deps,
            CredentialStoreConsumerContractParams {
                declaration,
                sample_count_per_form: 2,
            },
            CredentialStoreConsumerContractPayload {
                deterministic_seed: [0xB2_u8; 32],
                pre_seeded_active_slots: BTreeMap::new(),
            },
        )
        .await?;

        // Assert
        assert!(producer_report.cases_verified > 0);
        assert!(consumer_report.cases_verified > 0);
        Ok(())
    })
} // adapter_passes_producer_and_consumer_contracts

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2
/// Contract: MacosKeychainAdapter passes all eight checks of run_credential_store_port_contract.
/// Arrange: a MacosKeychainContractSubjectFactory with two authorized principals and sample_count_per_form = 2.
/// Act: execute run_credential_store_port_contract.
/// Assert: returns Ok with member_identifier == MacosKeychain, verified_check_count == 8, and cases_verified > 0.
#[test]
fn adapter_passes_full_port_contract_runner() -> AdapterUnitTestReturn {
    run_async(async {
        // Arrange
        let factory = Arc::new(MacosKeychainContractSubjectFactory {
            principals: BTreeSet::from([test_principal(0x11), test_principal(0x22)]),
        });
        let deps = CredentialStorePortContractRunnerDeps {
            subject_factory: factory,
        };

        // Act
        let report = run_credential_store_port_contract(
            &deps,
            CredentialStorePortContractRunnerParams {
                sample_count_per_form: 2,
                initial_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            },
            CredentialStorePortContractRunnerPayload {
                deterministic_seed: [0xC3_u8; 32],
            },
        )
        .await?;

        // Assert
        assert_eq!(
            report.member_identifier,
            CredentialStoreIdentifier::MacosKeychain
        );
        assert_eq!(report.verified_check_count, 8);
        assert!(report.cases_verified > 0);
        Ok(())
    })
} // adapter_passes_full_port_contract_runner

/// Covers: CR-07, RO-04, RO-05@v2, BRANCH-INVOKE-IRREVERSIBLE-SUCCESS, BRANCH-INVOKE-LOAD-SUCCESS, BRANCH-INSPECT-SLOT-OBSERVED
/// Contract: invoke and inspect_slot emit secret-free spans and outcome events under MACOS_KEYCHAIN_TELEMETRY_TARGET with zero measured duration fields.
/// Arrange: armed telemetry_capture::capture targeting MACOS_KEYCHAIN_TELEMETRY_TARGET and a distinct ASCII secret wrapping key.
/// Act: run StoreWrappingKey, FinalizeWrappingKey, LoadWrappingKey, and inspect_slot on the arming thread.
/// Assert: invoke and inspect_slot spans and outcome events are captured, parent_span_id links hold, zero fields contain secret bytes, and zero fields measure durations.
#[test]
fn telemetry_spans_and_events_are_secret_free_with_zero_durations() -> AdapterUnitTestReturn {
    run_async(async {
        // Arrange
        let principal = test_principal(0x11);
        let slot = test_slot_id(0x91);
        let secret_marker = "TELEMETRY_SECRET_KEY_SENTINEL_99";
        let (_store, adapter) = build_in_memory_adapter_for_principal(
            principal.clone(),
            MacosKeychainSimulatedFault::None,
            5_000,
        );
        let guard = arm(ArmCaptureParams {
            targets: vec![MACOS_KEYCHAIN_TELEMETRY_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let _s = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::StoreWrappingKey {
                            target_slot_id: slot,
                            expected_width: WrappingKeyWidthClass::Bits256,
                            saga_wiring_present: true,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x91,
                        0x91,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(test_wrapping_key_single_use(
                                WrappingKeyWidthClass::Bits256,
                                secret_marker.as_bytes().to_vec(),
                            )),
                        },
                    )),
                },
            )
            .await?;
        let _f = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                            target_slot_id: slot,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        0x92,
                        0x92,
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
        let _l = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: test_stage_plan(
                        principal.clone(),
                        ExecutionIdempotencyScopeKind::StageExecution,
                        CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: slot,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        },
                    ),
                },
                CredentialStorePortPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x93,
                        0x93,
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
        let _i = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: principal,
                    target_slot_id: slot,
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: test_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x94,
                        0x94,
                        TEST_INITIAL_UNIX_MILLIS,
                    ),
                    fencing_token: FencingToken::initial(),
                },
            )
            .await?;
        let captured = guard.finish();

        // Assert
        assert!(captured.spans.iter().any(|s| s.name == "invoke"));
        assert!(captured.spans.iter().any(|s| s.name == "inspect_slot"));
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok") && e.parent_span_id.is_some())
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("presence") == Some("occupied") && e.parent_span_id.is_some())
        );
        for span in &captured.spans {
            for (k, v) in &span.fields {
                assert!(!v.contains(secret_marker));
                assert!(
                    !k.contains("duration") && !k.contains("elapsed") && !k.contains("latency")
                );
            }
        }
        for ev in &captured.events {
            for (k, v) in &ev.fields {
                assert!(!v.contains(secret_marker));
                assert!(
                    !k.contains("duration") && !k.contains("elapsed") && !k.contains("latency")
                );
            }
        }
        Ok(())
    })
} // telemetry_spans_and_events_are_secret_free_with_zero_durations
