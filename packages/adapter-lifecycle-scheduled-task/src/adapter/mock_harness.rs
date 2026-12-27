//! Deterministic in-process Windows Task Scheduler contract-harness subject factory for [`super::mock`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    MIN_ISSUED_AT_UNIX_MILLIS, SettlementOutcomeRecordVersion,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    build_filesystem_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::IdempotencyStorePlanParams;
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStoreSubstituteState, IdempotencyStoreSubstituteSubjectFactory,
    SubstituteFromFactoryParams, build_idempotency_store_substitute_subject_factory,
};
use lifecycle_port::declaration::LifecycleOperationKind;
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition,
};
use lifecycle_port::port_substitute::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    AdvanceLifecycleContractClockReturn, ApplyLifecycleContractFaultParams,
    ApplyLifecycleContractFaultPayload, ApplyLifecycleContractFaultReturn,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, ILifecyclePortContractClock,
    ILifecyclePortContractFaultInjector, ILifecyclePortContractSubjectFactory,
    LifecycleContractFaultApplied, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, PrepareLifecycleContractSubjectReturn,
    PreparedLifecyclePortContractSubject,
};
use lifecycle_port::reconcile::LifecycleFingerprintCheck;

use crate::error::{
    ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskLifecycleError,
    ScheduledTaskSupervisorFailureKind,
};
use crate::settings::{
    ScheduledTaskLifecycleSettings, ScheduledTaskSettingsDocumentOverrides,
    build_scheduled_task_lifecycle_settings,
};

use super::interface::{
    ScheduledTaskLifecycleAdapter, ScheduledTaskLifecycleAdapterConstructorParams,
    ScheduledTaskSupervisorDriver,
};
use super::mock::{
    build_default_fingerprint_digest_key, build_default_fingerprint_secret,
    build_scheduled_task_store_plan_params, build_service_lifecycle_filesystem_declaration,
};
use super::supervisor::FixtureScheduledTaskHost;

/// Deterministic in-process Windows Task Scheduler contract-harness subject factory implementing [`ILifecyclePortContractSubjectFactory`].
#[derive(Clone)]
pub struct ScheduledTaskAdapterSubjectFactory {
    settings: ScheduledTaskLifecycleSettings,
    store_factory: IdempotencyStoreSubstituteSubjectFactory,
    store_plan_params: IdempotencyStorePlanParams,
    fingerprint_check: LifecycleFingerprintCheck,
}

impl std::fmt::Debug for ScheduledTaskAdapterSubjectFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledTaskAdapterSubjectFactory")
            .field("settings", &self.settings)
            .field("store_plan_params", &self.store_plan_params)
            .field("fingerprint_check", &self.fingerprint_check)
            .finish()
    }
}

struct FixtureClockAndFaultHandle {
    host: Arc<Mutex<FixtureScheduledTaskHost>>,
    store_substitute: IdempotencyStorePortSubstitute,
}

impl ILifecyclePortContractClock for FixtureClockAndFaultHandle {
    fn advance_subject_clock(
        &self,
        params: AdvanceLifecycleContractClockParams,
        _payload: AdvanceLifecycleContractClockPayload,
    ) -> AdvanceLifecycleContractClockReturn {
        let mut guard = self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(updated) = guard.current_unix_millis.checked_add(params.delta_millis) else {
            return Err(Box::new(
                ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
                    operation: LifecycleOperationKind::InspectLock,
                    spec: ScheduledTaskErrorSpec::PreCustodySupervisor {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
                        unconsumed_authorization: None,
                    },
                })
                .into_lifecycle_error(),
            ));
        };
        if self
            .store_substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubstituteClockPayload,
            )
            .is_err()
        {
            return Err(Box::new(
                ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
                    operation: LifecycleOperationKind::InspectLock,
                    spec: ScheduledTaskErrorSpec::PreCustodySupervisor {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
                        unconsumed_authorization: None,
                    },
                })
                .into_lifecycle_error(),
            ));
        }
        guard.current_unix_millis = updated;
        Ok(updated)
    }
}

impl ILifecyclePortContractFaultInjector for FixtureClockAndFaultHandle {
    fn apply_subject_fault(
        &self,
        params: ApplyLifecycleContractFaultParams,
        payload: ApplyLifecycleContractFaultPayload,
    ) -> ApplyLifecycleContractFaultReturn {
        let mut guard = self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.apply_fault_mode(params.fault_mode, payload.target_unit);
        Ok(LifecycleContractFaultApplied {
            active_fault_mode: params.fault_mode,
        })
    }
}

impl ScheduledTaskAdapterSubjectFactory {
    /// Builds a deterministic subject factory using the supplied settings and default `test-support` store and fingerprint fixtures.
    #[must_use]
    pub fn with_settings(settings: ScheduledTaskLifecycleSettings) -> Self {
        let store_factory = build_idempotency_store_substitute_subject_factory(Default::default());
        let store_plan_params = build_scheduled_task_store_plan_params();
        let fingerprint_check = LifecycleFingerprintCheck {
            secret: build_default_fingerprint_secret(),
            digest_key: build_default_fingerprint_digest_key(),
            context: b"chaintorrent.adapter-lifecycle-scheduled-task.ctx.v1".to_vec(),
        };
        Self {
            settings,
            store_factory,
            store_plan_params,
            fingerprint_check,
        }
    }
}

impl ILifecyclePortContractSubjectFactory for ScheduledTaskAdapterSubjectFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        _payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        let Some(initial_nonzero) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        member_source: Box::new(ScheduledTaskLifecycleError::new(
                            ScheduledTaskErrorVerifiedParams {
                                operation: LifecycleOperationKind::InspectLock,
                                spec: ScheduledTaskErrorSpec::PreCustodySupervisor {
                                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                                    failure_kind:
                                        ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                                    unconsumed_authorization: None,
                                },
                            },
                        )),
                        unconsumed_authorization: None,
                    },
                },
            )));
        };
        let store_declaration = self.store_factory.declaration().clone();
        let store_identifier = store_declaration.identifier();
        let store_namespace = self.store_plan_params.namespace().clone();
        let store_sub =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: self.store_factory.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: initial_nonzero,
                confined_namespace: Some(store_namespace),
            });
        let idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_identifier,
                IdempotencyStoreRegisteredMember {
                    declaration: store_declaration,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };
        let store_call_params = IdempotencyStoreCallParams {
            identifier: store_identifier,
            plan_params: self.store_plan_params.clone(),
        };
        let fs_decl = build_service_lifecycle_filesystem_declaration();
        let fs_sub =
            build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(fs_decl.clone()),
                initial_state: Some(FilesystemSubstituteState::Healthy),
                ..Default::default()
            });
        let host = Arc::new(Mutex::new(FixtureScheduledTaskHost::new(
            params.initial_unix_millis,
        )));

        let make_adapter =
            |instance_id: u64| -> Result<ScheduledTaskLifecycleAdapter, Box<LifecycleError>> {
                let mut adapter = ScheduledTaskLifecycleAdapter::try_new(
                    ScheduledTaskLifecycleAdapterConstructorParams {
                        settings: self.settings.clone(),
                        filesystem_declaration: fs_decl.clone(),
                        filesystem_port: Box::new(fs_sub.clone()),
                        idempotency_store: idempotency_store.clone(),
                        store_call_params: store_call_params.clone(),
                        fingerprint_secret: self.fingerprint_check.secret.clone(),
                        fingerprint_digest_key: self.fingerprint_check.digest_key.clone(),
                        fingerprint_context: self.fingerprint_check.context.clone(),
                    },
                )
                .map_err(|_| {
                    Box::new(
                        ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
                            operation: LifecycleOperationKind::InspectLock,
                            spec: ScheduledTaskErrorSpec::PreCustodySupervisor {
                                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                                failure_kind:
                                    ScheduledTaskSupervisorFailureKind::SupervisorUnavailable,
                                unconsumed_authorization: None,
                            },
                        })
                        .into_lifecycle_error(),
                    )
                })?;
                adapter.supervisor = ScheduledTaskSupervisorDriver::Fixture {
                    instance_id,
                    shared: Arc::clone(&host),
                };
                Ok(adapter)
            };

        let call_adapter = make_adapter(1)?;
        let shared_adapter = make_adapter(1)?;
        let competing_adapter = make_adapter(2)?;
        let declaration = call_adapter.declaration().clone();
        let handle = Arc::new(FixtureClockAndFaultHandle {
            host,
            store_substitute: store_sub,
        });

        let _ = (
            MIN_ISSUED_AT_UNIX_MILLIS,
            DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
            SettlementOutcomeRecordVersion::V1,
        );

        let clock_handle = Arc::clone(&handle);
        let clock_driver: Arc<dyn ILifecyclePortContractClock> = clock_handle;
        let fault_injector: Arc<dyn ILifecyclePortContractFaultInjector> = handle;

        Ok(PreparedLifecyclePortContractSubject {
            declaration,
            call_port: Box::new(call_adapter),
            shared_port: Arc::new(shared_adapter),
            competing_port: Box::new(competing_adapter),
            idempotency_store,
            store_call_params,
            fingerprint_check: self.fingerprint_check.clone(),
            current_unix_millis: params.initial_unix_millis,
            clock_driver,
            fault_injector: Some(fault_injector),
        })
    }
}

/// Builds a default [`ScheduledTaskAdapterSubjectFactory`] for `run_lifecycle_port_contract`, `run_lifecycle_producer_contract`, and `run_lifecycle_consumer_contract`.
#[must_use]
pub fn build_scheduled_task_adapter_subject_factory(
    settings_overrides: ScheduledTaskSettingsDocumentOverrides,
) -> ScheduledTaskAdapterSubjectFactory {
    ScheduledTaskAdapterSubjectFactory::with_settings(build_scheduled_task_lifecycle_settings(
        settings_overrides,
    ))
}
