//! Producer, consumer, reconciliation, and full port-contract verification tests driving [`LinuxSecretServiceAdapter`] over [`idempotency_store_port::port_substitute`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use credential_store_port::call::{
    CONTRACT_RUNNER_SEED_BYTE_LENGTH, CredentialStoreCallDeps,
    CredentialStoreConsumerContractParams, CredentialStoreConsumerContractPayload,
    CredentialStoreProducerContractParams, CredentialStoreProducerContractPayload,
    PreSeededActiveSlotsMap, run_credential_store_consumer_contract,
    run_credential_store_producer_contract,
};
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreOperationKind,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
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
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_advance_substitute_clock_payload, build_idempotency_store_port_substitute,
};

use crate::declaration::{
    DeclareLinuxSecretServicePayloadOverrides, MEMBER_IDENTIFIER, PRIMARY_OUTCOME_RECORD_VERSION,
    build_linux_secret_service_declaration,
};
use crate::error::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceBackendFailureKind,
    LinuxSecretServiceError, PreEffectBackendFailureParams,
};
use crate::settings::{
    LinuxSecretServiceBackendMode, LinuxSecretServiceSettings,
    LinuxSecretServiceSettingsConstructorParamsOverrides, build_linux_secret_service_settings,
};

use super::test::{make_principal, make_store_deps_and_sub, run_async_test};
use super::{
    LinuxSecretServiceAdapter, LinuxSecretServiceAdapterConstructorParams,
    LinuxSecretServiceAdapterConstructorParamsOverrides, ScopeLinuxSecretServiceAdapterParams,
    ScopeLinuxSecretServiceAdapterPayload, build_linux_secret_service_adapter,
};

struct AdapterContractClock {
    store: IdempotencyStorePortSubstitute,
}

impl ICredentialStorePortContractClock for AdapterContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvanceCredentialStoreContractClockParams,
        _payload: AdvanceCredentialStoreContractClockPayload,
    ) -> AdvanceCredentialStoreContractClockReturn {
        self.store
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
            )
            .map(|advanced| advanced.current_unix_millis)
            .map_err(|_| {
                LinuxSecretServiceError::new_pre_effect_backend_failure(
                    PreEffectBackendFailureParams {
                        disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                        detail: LinuxSecretServiceBackendFailureDetail {
                            failure_kind:
                                LinuxSecretServiceBackendFailureKind::ProtocolTransportError,
                            slot_id: None,
                            fencing_token: None,
                        },
                        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                    },
                )
                .into_credential_store_error()
            })
    }
}

struct LinuxSecretServiceSubjectFactory {
    settings: LinuxSecretServiceSettings,
    declaration: CredentialStoreDeclaration,
}

impl ICredentialStorePortContractSubjectFactory for LinuxSecretServiceSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCredentialStoreContractSubjectParams,
        _payload: PrepareCredentialStoreContractSubjectPayload,
    ) -> PrepareCredentialStoreContractSubjectReturn {
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                initial_unix_millis: Some(params.initial_unix_millis),
                ..Default::default()
            },
        );
        let store_decl = build_idempotency_store_declaration(Default::default());
        let store_id = store_decl.identifier();
        let store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_id,
                IdempotencyStoreRegisteredMember {
                    declaration: store_decl,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };
        let store_params = IdempotencyStoreCallParams {
            identifier: store_id,
            plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
                namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
                    namespace: "adapter.lss.port_contract".to_owned(),
                })
                .expect("valid namespace"),
                timing_policy: RetentionAndLeasePolicy::try_new(
                    RetentionAndLeasePolicyConstructorParams {
                        lease_duration_millis: 5_000,
                        retention_duration_millis: 60_000,
                    },
                )
                .expect("valid timing"),
                primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                additional_tables: BTreeSet::new(),
                primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                additional_operations: BTreeSet::from([
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                    IdempotencyStoreOperationKind::SettleStageOutcome,
                ]),
            }),
        };
        let adapter =
            LinuxSecretServiceAdapter::try_new(LinuxSecretServiceAdapterConstructorParams {
                settings: self.settings.clone(),
                declaration: self.declaration.clone(),
                idempotency_store_deps: store_deps.clone(),
                idempotency_store_params: store_params.clone(),
                outcome_record_version: PRIMARY_OUTCOME_RECORD_VERSION,
            })
            .map_err(|_| -> CredentialStoreError {
                LinuxSecretServiceError::new_pre_effect_backend_failure(
                    PreEffectBackendFailureParams {
                        disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                        detail: LinuxSecretServiceBackendFailureDetail {
                            failure_kind:
                                LinuxSecretServiceBackendFailureKind::SessionBusUnavailable,
                            slot_id: None,
                            fencing_token: None,
                        },
                        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                    },
                )
                .into_credential_store_error()
            })?;
        let effective_adapter = match params.confined_holder_scope {
            Some(confined_holder_scope) => adapter
                .scope_to_holder(
                    ScopeLinuxSecretServiceAdapterParams {
                        confined_holder_scope,
                    },
                    ScopeLinuxSecretServiceAdapterPayload {},
                )
                .map_err(|_| {
                    LinuxSecretServiceError::new_pre_effect_backend_failure(
                        PreEffectBackendFailureParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                            detail: LinuxSecretServiceBackendFailureDetail {
                                failure_kind:
                                    LinuxSecretServiceBackendFailureKind::PermissionDenied,
                                slot_id: None,
                                fencing_token: None,
                            },
                            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                        },
                    )
                    .into_credential_store_error()
                })?,
            None => adapter,
        };
        Ok(PreparedCredentialStoreContractSubject {
            declaration: effective_adapter.declaration().clone(),
            port: Arc::new(effective_adapter),
            idempotency_store_deps: store_deps,
            idempotency_store_params: store_params,
            outcome_record_version: PRIMARY_OUTCOME_RECORD_VERSION,
            current_unix_millis: params.initial_unix_millis,
            pre_seeded_active_slots: PreSeededActiveSlotsMap::new(),
            clock_driver: Arc::new(AdapterContractClock { store: store_sub }),
        })
    }
}

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2, BRANCH-INVOKE-IRREVERSIBLE-SUCCESS, BRANCH-INVOKE-LOAD-WRAPPING-KEY-SUCCESS, BRANCH-INVOKE-PRE-DISPATCH-ACCEPTANCE-OR-ENVELOPE-REFUSED
/// Contract: LinuxSecretServiceAdapter satisfies both run_credential_store_producer_contract and run_credential_store_consumer_contract from credential_store_port::call.
/// Arrange: a built LinuxSecretServiceAdapter registered in CredentialStoreCallDeps under MEMBER_IDENTIFIER.
/// Act: execute run_credential_store_producer_contract and run_credential_store_consumer_contract with sample_count_per_form = 2.
/// Assert: both contract runners return Ok with non-zero verified case counts.
#[test]
fn adapter_passes_producer_and_consumer_contracts() {
    run_async_test(false, async {
        // Arrange
        let (_sub, store_deps) = make_store_deps_and_sub();
        let settings = build_linux_secret_service_settings(
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                max_authorized_principals: Some(2),
                ..Default::default()
            },
        );
        let declaration =
            build_linux_secret_service_declaration(DeclareLinuxSecretServicePayloadOverrides {
                settings: Some(settings.clone()),
                authorized_principals: Some(BTreeSet::from([
                    make_principal(0x11),
                    make_principal(0x22),
                ])),
            });
        let adapter = build_linux_secret_service_adapter(
            store_deps,
            LinuxSecretServiceAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration.clone()),
                ..Default::default()
            },
        );
        let member_handle: credential_store_port::call::CredentialStoreMemberHandle =
            Arc::new(adapter);
        let call_deps = CredentialStoreCallDeps {
            members: BTreeMap::from([(MEMBER_IDENTIFIER, member_handle)]),
        };

        // Act
        let producer_report = run_credential_store_producer_contract(
            &call_deps,
            CredentialStoreProducerContractParams {
                declaration: declaration.clone(),
                sample_count_per_form: 2,
            },
            CredentialStoreProducerContractPayload {
                deterministic_seed: [0xA5_u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
                pre_seeded_active_slots: PreSeededActiveSlotsMap::new(),
            },
        )
        .await
        .expect("producer contract must pass");

        let consumer_report = run_credential_store_consumer_contract(
            &call_deps,
            CredentialStoreConsumerContractParams {
                declaration,
                sample_count_per_form: 2,
            },
            CredentialStoreConsumerContractPayload {
                deterministic_seed: [0x5A_u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
                pre_seeded_active_slots: PreSeededActiveSlotsMap::new(),
            },
        )
        .await
        .expect("consumer contract must pass");

        // Assert
        assert!(producer_report.cases_verified > 0);
        assert!(consumer_report.cases_verified > 0);
    });
} // adapter_passes_producer_and_consumer_contracts

/// Covers: IW-04, CR-07, XA-03@v2, XA-04@v2, BRANCH-ADAPTER-SETUP-VALID, BRANCH-ADAPTER-SCOPE-HOLDER-DERIVED, BRANCH-INVOKE-IRREVERSIBLE-SUCCESS, BRANCH-INVOKE-IDEMPOTENCY-SETTLED-REPLAY, BRANCH-INSPECT-SLOT-SUCCESS
/// Contract: LinuxSecretServiceAdapter passes all 8 checks of run_credential_store_port_contract (including reconcile_credential_store) in both DbusSecretService and KernelKeyringFallback modes.
/// Arrange: two LinuxSecretServiceSubjectFactory instances (one per LinuxSecretServiceBackendMode) with two authorized principals.
/// Act: execute run_credential_store_port_contract for each backend mode with sample_count_per_form = 1.
/// Assert: both modes return Ok(CredentialStorePortContractReport) with member_identifier == LinuxSecretService, verified_check_count == 8, and cases_verified > 0.
#[test]
fn adapter_passes_full_port_contract_in_both_backend_modes() {
    run_async_test(false, async {
        // Arrange
        let modes = [
            LinuxSecretServiceBackendMode::DbusSecretService,
            LinuxSecretServiceBackendMode::KernelKeyringFallback,
        ];

        for mode in modes {
            let settings = build_linux_secret_service_settings(
                LinuxSecretServiceSettingsConstructorParamsOverrides {
                    backend_mode: Some(mode),
                    max_authorized_principals: Some(2),
                    ..Default::default()
                },
            );
            let declaration =
                build_linux_secret_service_declaration(DeclareLinuxSecretServicePayloadOverrides {
                    settings: Some(settings.clone()),
                    authorized_principals: Some(BTreeSet::from([
                        make_principal(0x11),
                        make_principal(0x22),
                    ])),
                });
            let factory = Arc::new(LinuxSecretServiceSubjectFactory {
                settings,
                declaration,
            });

            // Act
            let report = run_credential_store_port_contract(
                &CredentialStorePortContractRunnerDeps {
                    subject_factory: factory,
                },
                CredentialStorePortContractRunnerParams {
                    sample_count_per_form: 1,
                    initial_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS.saturating_add(1_000_000),
                },
                CredentialStorePortContractRunnerPayload {
                    deterministic_seed: [0x3C_u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
                },
            )
            .await
            .expect("full port contract must pass for both Linux Secret Service backend modes");

            // Assert
            assert_eq!(report.member_identifier, MEMBER_IDENTIFIER);
            assert_eq!(report.verified_check_count, 8);
            assert!(report.cases_verified > 0);
        }
    });
} // adapter_passes_full_port_contract_in_both_backend_modes
