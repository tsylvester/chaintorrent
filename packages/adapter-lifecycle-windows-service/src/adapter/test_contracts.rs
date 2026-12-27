//! Producer, consumer, and full port-contract verification of [`WindowsServiceLifecycleAdapter`] against `lifecycle_port::call` and `lifecycle_port::port_substitute` (`SI-06@v2`, `IC-03@v2`, `XA-03@v2`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use lifecycle_port::call::{
    LifecycleCallDeps, LifecycleConsumerContractParams, LifecycleConsumerContractPayload,
    LifecycleProducerContractParams, LifecycleProducerContractPayload, LifecycleRegisteredMember,
    run_lifecycle_consumer_contract, run_lifecycle_producer_contract,
};
use lifecycle_port::declaration::{LifecycleIdentifier, LifecycleLockScope};
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use lifecycle_port::port_substitute::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    AdvanceLifecycleContractClockReturn, ApplyLifecycleContractFaultParams,
    ApplyLifecycleContractFaultPayload, ApplyLifecycleContractFaultReturn,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, ILifecyclePortContractClock,
    ILifecyclePortContractFaultInjector, ILifecyclePortContractSubjectFactory,
    LifecycleContractFaultApplied, LifecyclePortContractDeps, LifecyclePortContractFaultMode,
    LifecyclePortContractParams, LifecyclePortContractPayload,
    PrepareLifecycleContractSubjectParams, PrepareLifecycleContractSubjectPayload,
    PrepareLifecycleContractSubjectReturn, PreparedLifecyclePortContractSubject,
    run_lifecycle_port_contract,
};
use lifecycle_port::reconcile::LifecycleFingerprintCheck;

use crate::settings::{
    WindowsServiceLifecycleSettingsOverrides, build_windows_service_lifecycle_settings,
};

use super::interface::{
    WindowsServiceLifecycleAdapter, WindowsServiceLifecycleAdapterDeps,
    WindowsServiceLifecycleAdapterParams,
};
use super::mock::{
    WindowsServiceLifecycleAdapterDepsOverrides, WindowsServiceLifecycleAdapterParamsOverrides,
    build_windows_service_lifecycle_adapter, build_windows_service_lifecycle_adapter_deps,
    build_windows_service_lifecycle_adapter_params,
};
use super::scm_backend::{LocalScmFaultMode, LocalWindowsScmSupervisor, ScmServiceKey};

struct AdapterContractController {
    supervisor: Arc<LocalWindowsScmSupervisor>,
    store_sub: IdempotencyStorePortSubstitute,
}

impl ILifecyclePortContractClock for AdapterContractController {
    fn advance_subject_clock(
        &self,
        params: AdvanceLifecycleContractClockParams,
        _payload: AdvanceLifecycleContractClockPayload,
    ) -> AdvanceLifecycleContractClockReturn {
        let Some(next) = self.supervisor.advance_clock(params.delta_millis) else {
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
        Ok(next)
    }
}

impl ILifecyclePortContractFaultInjector for AdapterContractController {
    fn apply_subject_fault(
        &self,
        params: ApplyLifecycleContractFaultParams,
        payload: ApplyLifecycleContractFaultPayload,
    ) -> ApplyLifecycleContractFaultReturn {
        let wedged_unit = payload.target_unit.map(|u| ScmServiceKey {
            lock_scope: u.lock_scope,
            principal_id_form: u.principal_id_form,
            service_unit_id: u.service_unit_id,
        });
        let (mode, wedged_all) = match params.fault_mode {
            LifecyclePortContractFaultMode::Normal => (LocalScmFaultMode::Normal, false),
            LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody => {
                (LocalScmFaultMode::PreCustodyUnavailable, false)
            }
            LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody => {
                (LocalScmFaultMode::PreCustodyAccessDenied, false)
            }
            LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect => {
                (LocalScmFaultMode::StrictPrerequisite, false)
            }
            LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect => {
                (LocalScmFaultMode::PostCustodyCrashBeforeEffect, false)
            }
            LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle => {
                (LocalScmFaultMode::PostEffectCrashBeforeSettle, false)
            }
            LifecyclePortContractFaultMode::VerificationFailedAfterSettle => {
                (LocalScmFaultMode::PostSettlementVerificationFailed, false)
            }
            LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation => {
                (LocalScmFaultMode::Normal, wedged_unit.is_none())
            }
        };
        self.supervisor
            .set_fault_mode(mode, wedged_unit, wedged_all);
        Ok(LifecycleContractFaultApplied {
            active_fault_mode: params.fault_mode,
        })
    }
}

struct WindowsServiceAdapterSubjectFactory;

impl ILifecyclePortContractSubjectFactory for WindowsServiceAdapterSubjectFactory {
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        _payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn {
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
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

        let settings =
            build_windows_service_lifecycle_settings(WindowsServiceLifecycleSettingsOverrides {
                allowed_lock_scopes: Some(BTreeSet::from([
                    LifecycleLockScope::MachineSingleInstance,
                    LifecycleLockScope::UserPrincipalSingleInstance,
                ])),
                ..Default::default()
            });
        let base_deps = build_windows_service_lifecycle_adapter_deps(Default::default());
        let fs_sub = Arc::new(build_filesystem_port_substitute(
            FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(base_deps.filesystem_declaration.clone()),
                ..Default::default()
            },
        ));
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                initial_unix_millis: Some(params.initial_unix_millis),
                ..Default::default()
            },
        );
        let store_deps: IdempotencyStoreCallDeps =
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        Arc::new(store_sub.clone()),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            });
        let adapter_deps = WindowsServiceLifecycleAdapterDeps {
            filesystem_declaration: base_deps.filesystem_declaration,
            filesystem_port: fs_sub,
            idempotency_store: store_deps.clone(),
        };
        let adapter_params: WindowsServiceLifecycleAdapterParams =
            build_windows_service_lifecycle_adapter_params(
                WindowsServiceLifecycleAdapterParamsOverrides {
                    settings: Some(settings.clone()),
                    ..Default::default()
                },
            );
        let fingerprint_check = LifecycleFingerprintCheck {
            secret: adapter_params.fingerprint_secret.clone(),
            digest_key: adapter_params.fingerprint_digest_key.clone(),
            context: adapter_params.fingerprint_context.clone(),
        };
        let supervisor = Arc::new(LocalWindowsScmSupervisor::new_at(
            settings,
            params.initial_unix_millis,
        ));
        let shared_staged = Arc::new(Mutex::new(BTreeMap::new()));

        let sup_primary: Arc<dyn super::scm_backend::WindowsScmSupervisor> = supervisor.clone();
        let mut primary = WindowsServiceLifecycleAdapter::try_new_with_supervisor(
            adapter_deps.clone(),
            adapter_params.clone(),
            sup_primary,
            1,
        )
        .unwrap_or_else(|e| panic!("valid primary adapter: {e}"));
        primary.staged_commands = Arc::clone(&shared_staged);

        let sup_shared: Arc<dyn super::scm_backend::WindowsScmSupervisor> = supervisor.clone();
        let mut shared_instance = WindowsServiceLifecycleAdapter::try_new_with_supervisor(
            adapter_deps.clone(),
            adapter_params.clone(),
            sup_shared,
            1,
        )
        .unwrap_or_else(|e| panic!("valid shared adapter: {e}"));
        shared_instance.staged_commands = Arc::clone(&shared_staged);

        let sup_competing: Arc<dyn super::scm_backend::WindowsScmSupervisor> = supervisor.clone();
        let mut competing = WindowsServiceLifecycleAdapter::try_new_with_supervisor(
            adapter_deps,
            adapter_params.clone(),
            sup_competing,
            2,
        )
        .unwrap_or_else(|e| panic!("valid competing adapter: {e}"));
        competing.staged_commands = Arc::clone(&shared_staged);

        let declaration = primary.declaration().clone();
        let controller = Arc::new(AdapterContractController {
            supervisor,
            store_sub,
        });
        let clock_driver: Arc<dyn ILifecyclePortContractClock> = controller.clone();

        Ok(PreparedLifecyclePortContractSubject {
            declaration,
            call_port: Box::new(primary),
            shared_port: Arc::new(shared_instance),
            competing_port: Box::new(competing),
            idempotency_store: store_deps,
            store_call_params: adapter_params.store_call_params,
            fingerprint_check,
            current_unix_millis: params.initial_unix_millis,
            clock_driver,
            fault_injector: Some(controller),
        })
    }
}

fn block_on_current_thread<F: std::future::Future>(fut: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("current_thread tokio runtime: {e}"));
    rt.block_on(fut)
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-INVOKE-INSPECT-LOCK-SUCCESS, BRANCH-INVOKE-INSPECT-SERVICE-SUCCESS, BRANCH-INVOKE-CUSTODY-COMMITTED-LOCK-MUTATION, BRANCH-INVOKE-CUSTODY-COMMITTED-SERVICE-MUTATION
/// Contract: WindowsServiceLifecycleAdapter satisfies run_lifecycle_producer_contract across all admitted operations, lock scopes, principal widths, and binary codecs.
/// Arrange: a WindowsServiceLifecycleAdapter admitting both lock scopes registered inside LifecycleCallDeps.
/// Act: run run_lifecycle_producer_contract with deterministic seed and bounded cases_per_form = 2.
/// Assert: returns Ok with member == LifecycleIdentifier::WindowsService and cases_verified > 0.
#[test]
fn adapter_passes_lifecycle_producer_contract() {
    // Arrange
    let settings =
        build_windows_service_lifecycle_settings(WindowsServiceLifecycleSettingsOverrides {
            allowed_lock_scopes: Some(BTreeSet::from([
                LifecycleLockScope::MachineSingleInstance,
                LifecycleLockScope::UserPrincipalSingleInstance,
            ])),
            ..Default::default()
        });
    let adapter = build_windows_service_lifecycle_adapter(
        WindowsServiceLifecycleAdapterDepsOverrides::default(),
        WindowsServiceLifecycleAdapterParamsOverrides {
            settings: Some(settings),
            ..Default::default()
        },
    );
    let declaration = adapter.declaration().clone();
    let deps = LifecycleCallDeps {
        members: BTreeMap::from([(
            LifecycleIdentifier::WindowsService,
            LifecycleRegisteredMember {
                declaration,
                port: Box::new(adapter),
            },
        )]),
    };

    // Act
    let report = block_on_current_thread(run_lifecycle_producer_contract(
        &deps,
        LifecycleProducerContractParams {
            identifier: LifecycleIdentifier::WindowsService,
            cases_per_form: 2,
        },
        LifecycleProducerContractPayload {
            seed: [0x42_u8; 32],
            regression_cases: Vec::new(),
        },
    ))
    .unwrap_or_else(|e| panic!("producer contract failed: {e}"));

    // Assert
    assert_eq!(report.member, LifecycleIdentifier::WindowsService);
    assert!(report.cases_verified > 0);
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSAL, BRANCH-INVOKE-EXECUTION-SCOPE-OR-INSPECTION-RESUME-REFUSED, BRANCH-INVOKE-RECEIPT-DECODE-OR-POLICY-REFUSAL
/// Contract: WindowsServiceLifecycleAdapter satisfies run_lifecycle_consumer_contract across accepted forms, boundary extremes, unaccepted descriptors, malformed encodings, relational mismatches, and single-use recovery.
/// Arrange: a WindowsServiceLifecycleAdapter admitting both lock scopes registered inside LifecycleCallDeps.
/// Act: run run_lifecycle_consumer_contract with deterministic seed and bounded cases_per_form = 2.
/// Assert: returns Ok with member == LifecycleIdentifier::WindowsService and nonzero accepted and refusal case counts.
#[test]
fn adapter_passes_lifecycle_consumer_contract() {
    // Arrange
    let settings =
        build_windows_service_lifecycle_settings(WindowsServiceLifecycleSettingsOverrides {
            allowed_lock_scopes: Some(BTreeSet::from([
                LifecycleLockScope::MachineSingleInstance,
                LifecycleLockScope::UserPrincipalSingleInstance,
            ])),
            ..Default::default()
        });
    let adapter = build_windows_service_lifecycle_adapter(
        WindowsServiceLifecycleAdapterDepsOverrides::default(),
        WindowsServiceLifecycleAdapterParamsOverrides {
            settings: Some(settings),
            ..Default::default()
        },
    );
    let declaration = adapter.declaration().clone();
    let deps = LifecycleCallDeps {
        members: BTreeMap::from([(
            LifecycleIdentifier::WindowsService,
            LifecycleRegisteredMember {
                declaration,
                port: Box::new(adapter),
            },
        )]),
    };

    // Act
    let report = block_on_current_thread(run_lifecycle_consumer_contract(
        &deps,
        LifecycleConsumerContractParams {
            identifier: LifecycleIdentifier::WindowsService,
            cases_per_form: 2,
        },
        LifecycleConsumerContractPayload {
            seed: [0x24_u8; 32],
            regression_cases: Vec::new(),
        },
    ))
    .unwrap_or_else(|e| panic!("consumer contract failed: {e}"));

    // Assert
    assert_eq!(report.member, LifecycleIdentifier::WindowsService);
    assert!(report.accepted_cases_verified > 0);
    assert!(report.refusal_cases_verified > 0);
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-INVOKE-STORE-REPLAY-SETTLED-OUTPUT, BRANCH-INVOKE-STORE-PRE-CUSTODY-REFUSAL-OR-REPLAYED-FAILURE, BRANCH-INVOKE-CUSTODY-COMMITTED-LOCK-MUTATION, BRANCH-INVOKE-CUSTODY-COMMITTED-SERVICE-MUTATION, BRANCH-INVOKE-POST-CUSTODY-AMBIGUOUS-OR-SETTLED-FAILURE
/// Contract: WindowsServiceLifecycleAdapter satisfies the full 10-check run_lifecycle_port_contract suite including lock contention/TTL expiry, compensable finalize/compensate, resumable lifecycle, idempotent replay/conflicts, single-use recovery, and lapsed-lease reconciliation.
/// Arrange: WindowsServiceAdapterSubjectFactory wrapped in LifecyclePortContractDeps with require_fault_injection = true.
/// Act: invoke run_lifecycle_port_contract with cases_per_form = 1 and deterministic seed.
/// Assert: returns Ok with member == LifecycleIdentifier::WindowsService and verified_check_count == 9 (all applicable checks for MayFollowOwnEffectAfterAdmission).
#[test]
fn adapter_passes_full_lifecycle_port_contract() {
    // Arrange
    let deps = LifecyclePortContractDeps {
        subject_factory: Arc::new(WindowsServiceAdapterSubjectFactory),
    };

    // Act
    let report = block_on_current_thread(run_lifecycle_port_contract(
        &deps,
        LifecyclePortContractParams {
            cases_per_form: 1,
            initial_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
            require_fault_injection: true,
        },
        LifecyclePortContractPayload {
            seed: [0x77_u8; 32],
            regression_cases: Vec::new(),
        },
    ))
    .unwrap_or_else(|e| panic!("port contract failed: {e}"));

    // Assert
    assert_eq!(report.member, LifecycleIdentifier::WindowsService);
    assert_eq!(report.verified_check_count, 9_u16);
    assert!(report.verified_case_count > 0);
}
