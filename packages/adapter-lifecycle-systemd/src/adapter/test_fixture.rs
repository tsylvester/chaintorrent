//! Deterministic in-process private Linux `systemd` supervisor backend fixture harness wired to `filesystem_port::port_substitute` and `idempotency_store_port::port_substitute` for `#[cfg(test)]`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use lifecycle_port::declaration::{
    LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState,
};
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use lifecycle_port::port_substitute::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    AdvanceLifecycleContractClockReturn, ApplyLifecycleContractFaultParams,
    ApplyLifecycleContractFaultPayload, ApplyLifecycleContractFaultReturn,
    ILifecyclePortContractClock, ILifecyclePortContractFaultInjector,
    ILifecyclePortContractSubjectFactory, LifecycleContractFaultApplied,
    LifecyclePortContractFaultMode, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, PrepareLifecycleContractSubjectReturn,
    PreparedLifecyclePortContractSubject,
};
use lifecycle_port::reconcile::LifecycleFingerprintCheck;

use crate::error::{
    SystemdSupervisorFailure, SystemdSupervisorFailureKind, SystemdSupervisorFailureParams,
    SystemdUnitDiagnosticState,
};
use crate::settings::{
    SystemdLifecycleSettings, SystemdLifecycleSettingsOverrides, build_systemd_lifecycle_settings,
};

use super::interface::{
    ConstructSystemdLifecycleAdapterDeps, ConstructSystemdLifecycleAdapterParams,
    ConstructSystemdLifecycleAdapterPayload, SystemdLifecycleAdapter,
};
use super::mock::{
    build_systemd_idempotency_store_call_params,
    build_systemd_service_lifecycle_filesystem_declaration,
};
use super::setup::construct_with_supervisor;
use super::supervisor::{
    SupervisorActionRequest, SupervisorFuture, SupervisorInspectRequest, SupervisorServiceState,
    SystemdSupervisorBackend, SystemdUnitScopeKey,
};

#[derive(Debug)]
pub(super) struct MockSupervisorState {
    pub(super) current_unix_millis: u64,
    pub(super) fault_mode: LifecyclePortContractFaultMode,
    pub(super) wedged_unit: Option<SystemdUnitScopeKey>,
    pub(super) wedged_all: bool,
    pub(super) services: BTreeMap<SystemdUnitScopeKey, SupervisorServiceState>,
    pub(super) inspect_transient_failures_remaining: u8,
    pub(super) inspect_delay_millis: u64,
    pub(super) mutate_delay_millis: u64,
    pub(super) force_inspect_privilege_denied: bool,
}

impl MockSupervisorState {
    pub(super) fn new(initial_unix_millis: u64) -> Self {
        Self {
            current_unix_millis: initial_unix_millis,
            fault_mode: LifecyclePortContractFaultMode::Normal,
            wedged_unit: None,
            wedged_all: false,
            services: BTreeMap::new(),
            inspect_transient_failures_remaining: 0,
            inspect_delay_millis: 0,
            mutate_delay_millis: 0,
            force_inspect_privilege_denied: false,
        }
    }
}

pub(super) struct InMemorySystemdSupervisorBackend {
    pub(super) holder_instance_id: u64,
    pub(super) state: Arc<Mutex<MockSupervisorState>>,
}

impl SystemdSupervisorBackend for InMemorySystemdSupervisorBackend {
    fn holder_instance_id(&self) -> u64 {
        self.holder_instance_id
    }

    fn now_unix_millis(&self, _fallback_unix_millis: u64) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .current_unix_millis
    }

    fn pre_custody_check(
        &self,
        _operation: LifecycleOperationKind,
        _privilege_scope: LifecyclePrivilegeScope,
    ) -> Result<(), SystemdSupervisorFailure> {
        let mode = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode;
        match mode {
            LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody => Err(
                SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
                    optional_unit_state: None,
                    optional_exit_code: None,
                }),
            ),
            LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody => Err(
                SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::PrivilegeDenied,
                    optional_unit_state: None,
                    optional_exit_code: Some(5),
                }),
            ),
            LifecyclePortContractFaultMode::Normal
            | LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect
            | LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect
            | LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle
            | LifecyclePortContractFaultMode::VerificationFailedAfterSettle
            | LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation => Ok(()),
        }
    }

    fn post_custody_crash_before_effect(&self, _operation: LifecycleOperationKind) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect
    }

    fn post_effect_crash_before_settle(&self, _operation: LifecycleOperationKind) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle
    }

    fn post_settle_verification_failed(&self, _operation: LifecycleOperationKind) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::VerificationFailedAfterSettle
    }

    fn strict_unit_prerequisite(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect
    }

    fn is_wedged_unit(&self, unit_key: &SystemdUnitScopeKey) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.wedged_all || guard.wedged_unit.as_ref().is_some_and(|w| w == unit_key)
    }

    fn inspect_service<'a>(
        &'a self,
        req: SupervisorInspectRequest,
    ) -> SupervisorFuture<'a, Option<SupervisorServiceState>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let (delay_millis, priv_denied, transient_fail, observed) = {
                let mut guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let delay = guard.inspect_delay_millis;
                let denied = guard.force_inspect_privilege_denied;
                let transient = if guard.inspect_transient_failures_remaining > 0 {
                    guard.inspect_transient_failures_remaining =
                        guard.inspect_transient_failures_remaining.saturating_sub(1);
                    true
                } else {
                    false
                };
                let svc = guard.services.get(&req.unit_key).copied();
                (delay, denied, transient, svc)
            };
            if delay_millis > 0 {
                tokio::time::sleep(Duration::from_millis(delay_millis)).await;
            }
            if priv_denied {
                return Err(SystemdSupervisorFailure::new(
                    SystemdSupervisorFailureParams {
                        kind: SystemdSupervisorFailureKind::PrivilegeDenied,
                        optional_unit_state: None,
                        optional_exit_code: Some(5),
                    },
                ));
            }
            if transient_fail {
                return Err(SystemdSupervisorFailure::new(
                    SystemdSupervisorFailureParams {
                        kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
                        optional_unit_state: None,
                        optional_exit_code: Some(1),
                    },
                ));
            }
            Ok(observed)
        })
    }

    fn execute_service_action<'a>(
        &'a self,
        req: SupervisorActionRequest,
    ) -> SupervisorFuture<'a, SupervisorServiceState> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let delay_millis = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .mutate_delay_millis;
            if delay_millis > 0 {
                tokio::time::sleep(Duration::from_millis(delay_millis)).await;
            }
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let existing = guard.services.get(&req.unit_key).copied();
            let boot_reg = if req.enable_on_boot {
                LifecycleServiceRegistrationState::InstalledEnabled
            } else {
                LifecycleServiceRegistrationState::InstalledDisabled
            };
            let existing_runtime =
                existing.map_or(LifecycleServiceRuntimeState::Stopped, |e| e.runtime_state);
            let existing_installed_reg = existing
                .map(|e| e.registration_state)
                .filter(|&r| r != LifecycleServiceRegistrationState::NotInstalled)
                .unwrap_or(boot_reg);

            let new_state = match req.operation {
                LifecycleOperationKind::InstallService => {
                    let reg = if req.provisional {
                        LifecycleServiceRegistrationState::ProvisionalPendingFinalize
                    } else {
                        boot_reg
                    };
                    let st = SupervisorServiceState {
                        registration_state: reg,
                        runtime_state: LifecycleServiceRuntimeState::Stopped,
                    };
                    guard.services.insert(req.unit_key, st);
                    st
                }
                LifecycleOperationKind::FinalizeService => {
                    let st = SupervisorServiceState {
                        registration_state: boot_reg,
                        runtime_state: existing_runtime,
                    };
                    guard.services.insert(req.unit_key, st);
                    st
                }
                LifecycleOperationKind::CompensateService
                | LifecycleOperationKind::RemoveService => {
                    guard.services.remove(&req.unit_key);
                    SupervisorServiceState {
                        registration_state: LifecycleServiceRegistrationState::NotInstalled,
                        runtime_state: LifecycleServiceRuntimeState::Stopped,
                    }
                }
                LifecycleOperationKind::EnableService => {
                    let st = SupervisorServiceState {
                        registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
                        runtime_state: existing_runtime,
                    };
                    guard.services.insert(req.unit_key, st);
                    st
                }
                LifecycleOperationKind::StartService | LifecycleOperationKind::RestartService => {
                    let st = SupervisorServiceState {
                        registration_state: existing_installed_reg,
                        runtime_state: LifecycleServiceRuntimeState::Running,
                    };
                    guard.services.insert(req.unit_key, st);
                    st
                }
                LifecycleOperationKind::StopService => {
                    let st = SupervisorServiceState {
                        registration_state: existing_installed_reg,
                        runtime_state: LifecycleServiceRuntimeState::Stopped,
                    };
                    guard.services.insert(req.unit_key, st);
                    st
                }
                LifecycleOperationKind::AcquireLock
                | LifecycleOperationKind::ReleaseLock
                | LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InspectService => SupervisorServiceState {
                    registration_state: LifecycleServiceRegistrationState::NotInstalled,
                    runtime_state: LifecycleServiceRuntimeState::Stopped,
                },
            };
            let _ = SystemdUnitDiagnosticState::ActiveRunning;
            Ok(new_state)
        })
    }
}

struct SystemdAdapterContractClock {
    state: Arc<Mutex<MockSupervisorState>>,
    store_sub: IdempotencyStorePortSubstitute,
}

impl ILifecyclePortContractClock for SystemdAdapterContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvanceLifecycleContractClockParams,
        _payload: AdvanceLifecycleContractClockPayload,
    ) -> AdvanceLifecycleContractClockReturn {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(updated) = guard.current_unix_millis.checked_add(params.delta_millis) else {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Command,
                        },
                        unconsumed_authorization: None,
                    },
                },
            )));
        };
        let _ = self
            .store_sub
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubstituteClockPayload {},
            )
            .map_err(|_| {
                Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Command,
                        },
                        unconsumed_authorization: None,
                    },
                }))
            })?;
        guard.current_unix_millis = updated;
        Ok(updated)
    }
}

struct SystemdAdapterContractFaultInjector {
    state: Arc<Mutex<MockSupervisorState>>,
}

impl ILifecyclePortContractFaultInjector for SystemdAdapterContractFaultInjector {
    fn apply_subject_fault(
        &self,
        params: ApplyLifecycleContractFaultParams,
        payload: ApplyLifecycleContractFaultPayload,
    ) -> ApplyLifecycleContractFaultReturn {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fault_mode = params.fault_mode;
        if params.fault_mode == LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation {
            match payload.target_unit {
                Some(unit) => {
                    guard.wedged_unit = Some(SystemdUnitScopeKey {
                        privilege_scope: unit.privilege_scope,
                        lock_scope: unit.lock_scope,
                        principal_id_form: unit.principal_id_form,
                        service_unit_id: unit.service_unit_id,
                    });
                    guard.wedged_all = false;
                }
                None => {
                    guard.wedged_unit = None;
                    guard.wedged_all = true;
                }
            }
        } else {
            guard.wedged_unit = None;
            guard.wedged_all = false;
        }
        Ok(LifecycleContractFaultApplied {
            active_fault_mode: params.fault_mode,
        })
    }
}

pub(super) struct SystemdAdapterContractSubjectFactory;

impl ILifecyclePortContractSubjectFactory for SystemdAdapterContractSubjectFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        _payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Command,
                        },
                        unconsumed_authorization: None,
                    },
                },
            )));
        };
        let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
            allowed_privilege_scopes: Some(BTreeSet::from([
                lifecycle_port::declaration::LifecyclePrivilegeScope::SystemElevated,
                lifecycle_port::declaration::LifecyclePrivilegeScope::UserPersistent,
            ])),
            allowed_lock_scopes: Some(BTreeSet::from([
                lifecycle_port::declaration::LifecycleLockScope::MachineSingleInstance,
                lifecycle_port::declaration::LifecycleLockScope::UserPrincipalSingleInstance,
            ])),
            lock_lease_ttl_millis: Some(60_000),
            ..Default::default()
        });
        let bundle = build_test_adapter_bundle(settings, nonzero_ts.get());
        let declaration = bundle.primary.declaration().member_declaration().clone();
        Ok(PreparedLifecyclePortContractSubject {
            declaration,
            call_port: bundle.primary.into_boxed_port(),
            shared_port: Arc::new(bundle.shared),
            competing_port: bundle.competing.into_boxed_port(),
            idempotency_store: bundle.idempotency_store,
            store_call_params: bundle.store_call_params,
            fingerprint_check: bundle.fingerprint_check,
            current_unix_millis: nonzero_ts.get(),
            clock_driver: Arc::new(SystemdAdapterContractClock {
                state: Arc::clone(&bundle.supervisor_state),
                store_sub: bundle.store_sub,
            }),
            fault_injector: Some(Arc::new(SystemdAdapterContractFaultInjector {
                state: bundle.supervisor_state,
            })),
        })
    }
}

pub(super) struct TestAdapterBundle {
    pub(super) primary: SystemdLifecycleAdapter,
    pub(super) shared: SystemdLifecycleAdapter,
    pub(super) competing: SystemdLifecycleAdapter,
    pub(super) supervisor_state: Arc<Mutex<MockSupervisorState>>,
    pub(super) store_sub: IdempotencyStorePortSubstitute,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_call_params: idempotency_store_port::call::IdempotencyStoreCallParams,
    pub(super) fingerprint_check: LifecycleFingerprintCheck,
}

pub(super) fn build_test_adapter_bundle(
    settings: SystemdLifecycleSettings,
    initial_unix_millis: u64,
) -> TestAdapterBundle {
    let store_call_params = build_systemd_idempotency_store_call_params();
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(initial_unix_millis),
            confined_namespace: Some(Some(store_call_params.plan_params.namespace().clone())),
            ..Default::default()
        },
    );
    let idempotency_store = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(store_sub.clone()),
            },
        )]),
    };

    let fs_decl = build_systemd_service_lifecycle_filesystem_declaration();
    let fs_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            ..Default::default()
        });
    let filesystem_port: filesystem_port::reconcile::SharedFilesystemPort = Arc::new(fs_sub);

    let fingerprint_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x5A_u8; 32]),
    });
    let fingerprint_digest_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0xA5_u8; 32]),
    });
    let fingerprint_context = b"adapter-lifecycle-systemd.v1".to_vec();
    let fingerprint_check = LifecycleFingerprintCheck {
        secret: fingerprint_secret.clone(),
        digest_key: fingerprint_digest_key.clone(),
        context: fingerprint_context.clone(),
    };

    let supervisor_state = Arc::new(Mutex::new(MockSupervisorState::new(initial_unix_millis)));
    let make_adapter = |holder_instance_id: u64| {
        let deps = ConstructSystemdLifecycleAdapterDeps {
            idempotency_store: idempotency_store.clone(),
            filesystem_port: Arc::clone(&filesystem_port),
        };
        let params = ConstructSystemdLifecycleAdapterParams {
            settings: settings.clone(),
            store_call_params: store_call_params.clone(),
            filesystem_identifier: filesystem_port::declaration::FilesystemIdentifier::Os,
            filesystem_declaration: fs_decl.clone(),
        };
        let payload = ConstructSystemdLifecycleAdapterPayload {
            fingerprint_secret: fingerprint_secret.clone(),
            fingerprint_digest_key: fingerprint_digest_key.clone(),
            fingerprint_context: fingerprint_context.clone(),
        };
        construct_with_supervisor(
            &deps,
            params,
            payload,
            Arc::new(InMemorySystemdSupervisorBackend {
                holder_instance_id,
                state: Arc::clone(&supervisor_state),
            }),
        )
        .expect("test fixture adapter construction must succeed")
    };

    TestAdapterBundle {
        primary: make_adapter(1),
        shared: make_adapter(1),
        competing: make_adapter(2),
        supervisor_state,
        store_sub,
        idempotency_store,
        store_call_params,
        fingerprint_check,
    }
}
