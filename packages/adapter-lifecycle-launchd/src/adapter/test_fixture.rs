//! Deterministic in-memory `launchd` supervisor fixture implementing [`ILifecyclePortContractSubjectFactory`], [`ILifecyclePortContractClock`], and [`ILifecyclePortContractFaultInjector`] over `filesystem_port::port_substitute` and `idempotency_store_port::port_substitute`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use filesystem_port::declaration::{FilesystemHolderScope, FilesystemIdentifier};
use filesystem_port::port::{
    FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload, IFilesystemPort,
};
use filesystem_port::port_substitute::{
    DeriveSameScopeHandleParams, DeriveSameScopeHandlePayload, FilesystemPortSubstitute,
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceConstructorParamsOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    RetentionAndLeasePolicyOverrides, build_idempotency_namespace,
    build_idempotency_store_declaration, build_retention_and_lease_policy,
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
use lifecycle_port::port::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams,
};
use lifecycle_port::port_substitute::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    AdvanceLifecycleContractClockReturn, ApplyLifecycleContractFaultParams,
    ApplyLifecycleContractFaultPayload, ApplyLifecycleContractFaultReturn,
    ILifecyclePortContractClock, ILifecyclePortContractFaultInjector,
    ILifecyclePortContractSubjectFactory, LifecycleContractFaultApplied, LifecycleHostUnitKey,
    LifecyclePortContractFaultMode, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, PrepareLifecycleContractSubjectReturn,
    PreparedLifecyclePortContractSubject, SharedLifecyclePortContractClock,
    SharedLifecyclePortContractFaultInjector,
};
use lifecycle_port::reconcile::LifecycleFingerprintCheck;

use crate::error::{
    LaunchdLocalFailureDetail, LaunchdLocalFailureKind, LaunchdLocalFailureNewParams,
    LaunchdSupervisorPhase,
};
use crate::settings::{
    LaunchdDomainTarget, LaunchdLifecycleSettingsOverrides, build_launchd_lifecycle_settings,
};

use super::mock::build_default_launchd_filesystem_declaration;
use super::supervisor::{
    AdapterClock, LaunchctlAction, LaunchctlFuture, LaunchctlRequest, LaunchctlSupervisor,
    LaunchctlSupervisorOutcome,
};
use super::{
    LaunchdAdapterFingerprintConfig, LaunchdFilesystemCollaborator,
    LaunchdIdempotencyStoreCollaborator, LaunchdLifecycleAdapter,
    LaunchdLifecycleAdapterConstructorParams, build_launchd_adapter_fingerprint_config,
};

struct SharedAdapterPort(Arc<LaunchdLifecycleAdapter>);

impl ILifecyclePort for SharedAdapterPort {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        self.0.invoke(params, payload)
    }
}

struct SharedFsSubstitutePort(FilesystemPortSubstitute);

impl IFilesystemPort for SharedFsSubstitutePort {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        self.0.invoke(params, payload)
    }
}

#[derive(Clone)]
struct InMemoryLaunchdKernel {
    state: Arc<Mutex<InMemoryKernelState>>,
    store_sub: IdempotencyStorePortSubstitute,
}

struct InMemoryKernelState {
    now_unix_millis: u64,
    fault_mode: LifecyclePortContractFaultMode,
    wedged_unit: Option<LifecycleHostUnitKey>,
    services: BTreeMap<String, LaunchctlSupervisorOutcome>,
}

impl AdapterClock for InMemoryLaunchdKernel {
    fn now_unix_millis(&self) -> u64 {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.now_unix_millis
    }
}

impl ILifecyclePortContractClock for InMemoryLaunchdKernel {
    fn advance_subject_clock(
        &self,
        params: AdvanceLifecycleContractClockParams,
        _payload: AdvanceLifecycleContractClockPayload,
    ) -> AdvanceLifecycleContractClockReturn {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let updated = guard
            .now_unix_millis
            .checked_add(params.delta_millis)
            .ok_or_else(|| {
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
        self.store_sub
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
        guard.now_unix_millis = updated;
        Ok(updated)
    }
}

impl ILifecyclePortContractFaultInjector for InMemoryLaunchdKernel {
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
        guard.wedged_unit = payload.target_unit;
        Ok(LifecycleContractFaultApplied {
            active_fault_mode: params.fault_mode,
        })
    }
}

impl LaunchctlSupervisor for InMemoryLaunchdKernel {
    fn pre_custody_check(
        &self,
        _operation: LifecycleOperationKind,
        _privilege_scope: LifecyclePrivilegeScope,
    ) -> Result<(), LaunchdLocalFailureDetail> {
        let mode = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode;
        match mode {
            LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody => Err(
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::PreFlight,
                    exit_code: None,
                }),
            ),
            LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody => Err(
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::PermissionDenied,
                    phase: LaunchdSupervisorPhase::PreFlight,
                    exit_code: Some(13),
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

    fn is_strict_prerequisite_mode(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect
    }

    fn is_crash_after_custody_before_effect(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect
    }

    fn is_crash_after_effect_before_settle(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle
    }

    fn is_verification_failed_after_settle(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault_mode
            == LifecyclePortContractFaultMode::VerificationFailedAfterSettle
    }

    fn execute<'a>(&'a self, request: LaunchctlRequest) -> LaunchctlFuture<'a> {
        let kernel = self.clone();
        Box::pin(async move {
            let mut guard = kernel
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let is_wedged = guard.fault_mode
                == LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation
                && guard
                    .wedged_unit
                    .as_ref()
                    .is_none_or(|u| request.label.ends_with(u.service_unit_id.as_str()));
            if is_wedged && matches!(request.action, LaunchctlAction::Print) {
                return Ok(LaunchctlSupervisorOutcome {
                    registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
                    runtime_state: LifecycleServiceRuntimeState::Failed,
                });
            }
            let reg_for_boot = if request.enable_on_boot {
                LifecycleServiceRegistrationState::InstalledEnabled
            } else {
                LifecycleServiceRegistrationState::InstalledDisabled
            };
            match request.action {
                LaunchctlAction::Print => {
                    if let Some(existing) = guard.services.get(&request.label).copied() {
                        Ok(existing)
                    } else {
                        Err(LaunchdLocalFailureDetail::new(
                            LaunchdLocalFailureNewParams {
                                kind: LaunchdLocalFailureKind::UnitNotFound,
                                phase: LaunchdSupervisorPhase::DomainControl,
                                exit_code: Some(113),
                            },
                        ))
                    }
                }
                LaunchctlAction::Bootstrap => {
                    let out = LaunchctlSupervisorOutcome {
                        registration_state: reg_for_boot,
                        runtime_state: LifecycleServiceRuntimeState::Stopped,
                    };
                    guard.services.insert(request.label, out);
                    Ok(out)
                }
                LaunchctlAction::Bootout => {
                    guard.services.remove(&request.label);
                    Ok(LaunchctlSupervisorOutcome {
                        registration_state: LifecycleServiceRegistrationState::NotInstalled,
                        runtime_state: LifecycleServiceRuntimeState::Stopped,
                    })
                }
                LaunchctlAction::Kickstart { .. } => {
                    let reg = guard
                        .services
                        .get(&request.label)
                        .map_or(reg_for_boot, |s| s.registration_state);
                    let out = LaunchctlSupervisorOutcome {
                        registration_state: reg,
                        runtime_state: LifecycleServiceRuntimeState::Running,
                    };
                    guard.services.insert(request.label, out);
                    Ok(out)
                }
                LaunchctlAction::Kill => {
                    let reg = guard
                        .services
                        .get(&request.label)
                        .map_or(reg_for_boot, |s| s.registration_state);
                    let out = LaunchctlSupervisorOutcome {
                        registration_state: reg,
                        runtime_state: LifecycleServiceRuntimeState::Stopped,
                    };
                    guard.services.insert(request.label, out);
                    Ok(out)
                }
                LaunchctlAction::Enable => {
                    let runtime = guard
                        .services
                        .get(&request.label)
                        .map_or(LifecycleServiceRuntimeState::Stopped, |s| s.runtime_state);
                    let out = LaunchctlSupervisorOutcome {
                        registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
                        runtime_state: runtime,
                    };
                    guard.services.insert(request.label, out);
                    Ok(out)
                }
            }
        })
    }
}

pub(super) struct LaunchdAdapterSubjectFactory {
    pub(super) domain_target: LaunchdDomainTarget,
}

impl ILifecyclePortContractSubjectFactory for LaunchdAdapterSubjectFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        _payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        if NonZeroU64::new(params.initial_unix_millis).is_none() {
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
        }
        let settings = build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides {
            domain_target: Some(self.domain_target),
            ..Default::default()
        });
        let store_decl = build_idempotency_store_declaration(Default::default());
        let store_id = store_decl.identifier();
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                declaration: Some(store_decl.clone()),
                initial_unix_millis: Some(params.initial_unix_millis),
                ..Default::default()
            },
        );
        let store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_id,
                IdempotencyStoreRegisteredMember {
                    declaration: store_decl,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };
        let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(
                IdempotencyNamespaceConstructorParamsOverrides {
                    namespace: Some("chaintorrent.launchd.contract".to_owned()),
                },
            ),
            timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
                lease_duration_millis: Some(5_000),
                retention_duration_millis: Some(60_000),
            }),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
                IdempotencyStoreOperationKind::ListLapsedRecords,
            ]),
        });
        let store_call_params = IdempotencyStoreCallParams {
            identifier: store_id,
            plan_params: store_plan,
        };

        let fs_decl = build_default_launchd_filesystem_declaration(
            FilesystemIdentifier::Os,
            FilesystemHolderScope::ServiceLifecycleStore,
            65_536,
            5_000,
        );
        let fs_primary =
            build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(fs_decl.clone()),
                ..Default::default()
            });
        let fs_competing = fs_primary
            .derive_same_scope_handle(
                DeriveSameScopeHandleParams {
                    declaration: fs_decl.clone(),
                },
                DeriveSameScopeHandlePayload {},
            )
            .expect("derive_same_scope_handle must succeed");

        let fp_config: LaunchdAdapterFingerprintConfig =
            build_launchd_adapter_fingerprint_config(Default::default());
        let fp_check = LifecycleFingerprintCheck {
            secret: fp_config.secret.clone(),
            digest_key: fp_config.digest_key.clone(),
            context: fp_config.context.clone(),
        };
        let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        });

        let kernel = Arc::new(InMemoryLaunchdKernel {
            state: Arc::new(Mutex::new(InMemoryKernelState {
                now_unix_millis: params.initial_unix_millis,
                fault_mode: LifecyclePortContractFaultMode::Normal,
                wedged_unit: None,
                services: BTreeMap::new(),
            })),
            store_sub,
        });

        let primary = Arc::new(
            LaunchdLifecycleAdapter::try_new_with_harness(
                LaunchdLifecycleAdapterConstructorParams {
                    settings: settings.clone(),
                    filesystem: LaunchdFilesystemCollaborator {
                        identifier: FilesystemIdentifier::Os,
                        declaration: fs_decl.clone(),
                        port: Box::new(SharedFsSubstitutePort(fs_primary)),
                        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                        max_io_bytes: 65_536,
                        call_deadline_millis: 5_000,
                    },
                    idempotency_store: LaunchdIdempotencyStoreCollaborator {
                        deps: store_deps.clone(),
                        call_params: store_call_params.clone(),
                    },
                    fingerprint_config: fp_config.clone(),
                    run_key,
                },
                1_u64,
                Box::new((*kernel).clone()),
                Box::new((*kernel).clone()),
            )
            .expect("primary launchd harness adapter setup must succeed"),
        );

        let competing = LaunchdLifecycleAdapter::try_new_with_harness(
            LaunchdLifecycleAdapterConstructorParams {
                settings,
                filesystem: LaunchdFilesystemCollaborator {
                    identifier: FilesystemIdentifier::Os,
                    declaration: fs_decl,
                    port: Box::new(SharedFsSubstitutePort(fs_competing)),
                    holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                    max_io_bytes: 65_536,
                    call_deadline_millis: 5_000,
                },
                idempotency_store: LaunchdIdempotencyStoreCollaborator {
                    deps: store_deps.clone(),
                    call_params: store_call_params.clone(),
                },
                fingerprint_config: fp_config,
                run_key,
            },
            2_u64,
            Box::new((*kernel).clone()),
            Box::new((*kernel).clone()),
        )
        .expect("competing launchd harness adapter setup must succeed");

        let declaration = primary.member_declaration().clone();
        let clock_kernel = Arc::clone(&kernel);
        let clock_driver: SharedLifecyclePortContractClock = clock_kernel;
        let fault_injector: SharedLifecyclePortContractFaultInjector = kernel;
        Ok(PreparedLifecyclePortContractSubject {
            declaration,
            call_port: Box::new(SharedAdapterPort(Arc::clone(&primary))),
            shared_port: primary,
            competing_port: Box::new(competing),
            idempotency_store: store_deps,
            store_call_params,
            fingerprint_check: fp_check,
            current_unix_millis: params.initial_unix_millis,
            clock_driver,
            fault_injector: Some(fault_injector),
        })
    }
}
