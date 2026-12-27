//! Reusable `test-support` [`OwnedSeedHostContractSubjectFactory`] implementing [`ISeedHostContractHarness`]
//! and [`ISeedHostPortContractSubjectFactory`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::ClockIdentifier;
use clock_port::port_substitute::{
    AdvanceSubstituteClockParams, ClockPortSubstitute,
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use filesystem_port::declaration::FilesystemIdentifier;
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, RetentionAndLeasePolicy, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams as StoreAdvanceClockParams,
    AdvanceSubstituteClockPayload as StoreAdvanceClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStoreSubstituteState,
};
use seed_host_port::call::{
    ISeedHostContractHarness, MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload,
    SeedHostMemberHandle, SpawnHarnessMemberFuture, SpawnHarnessMemberParams,
    SpawnHarnessMemberPayload,
};
use seed_host_port::declaration::{SeedHostDeclaration, SeedHostIdentifier};
use seed_host_port::port_substitute::{
    AdvanceSeedHostContractClockFuture, AdvanceSeedHostContractClockParams,
    AdvanceSeedHostContractClockPayload, ChallengeFaultStaged, ISeedHostPortContractClock,
    ISeedHostPortContractFaultInjector, ISeedHostPortContractSubjectFactory,
    InFlightInterruptionStaged, InterruptInFlightStageFuture, InterruptInFlightStageParams,
    InterruptInFlightStagePayload, PrepareSeedHostContractSubjectFuture,
    PrepareSeedHostContractSubjectParams, PrepareSeedHostContractSubjectPayload,
    PreparedSeedHostContractSubject, ReadPortSubjectDeclarationParams,
    ReadPortSubjectDeclarationPayload, StageContractChallengeFaultFuture,
    StageContractChallengeFaultParams, StageContractChallengeFaultPayload,
};
use seed_host_port::reconcile::{SeedHostReconcileDeps, SeedHostReconcileRegisteredMember};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParams, StorageRegisteredMember,
};
use storage_port::error::{
    PostCustodyMemberStorageErrorParams, StorageError, StoragePostCustodyDisposition,
};
use storage_port::port::{IStoragePort, StorageCallFuture, StoragePayload, StoragePortParams};
use storage_port::port_substitute::{
    InMemoryStoragePort, InMemoryStoragePortConstructorParamsOverrides,
    build_in_memory_storage_port,
};
use transport_port::call::TransportCallDeps;
use transport_port::declaration::TransportIdentifier;
use transport_port::port_substitute::{
    TransportPortSubstituteConstructorParamsOverrides, build_transport_port_substitute,
};

use crate::declaration::{
    DeclareOwnedSeedHostDeps, DeclareOwnedSeedHostParams, DeclareOwnedSeedHostPayload,
    declare_owned_seed_host,
};
use crate::settings::{
    OwnedSeedHostSettings, OwnedSeedHostSettingsOverrides, build_owned_seed_host_settings,
};

use super::interface::{
    OWNED_SEED_HOST_OUTCOME_SLOT_INDEX, OwnedFilesystemCollaborator, OwnedHostEnvironmentState,
    OwnedSeedHostAdapter, OwnedSeedHostAdapterConstructorParams, OwnedSeedHostInnerDeps,
    SharedClockCallDeps,
};
use super::mock::{
    build_default_ciphertext_fs_declaration, build_default_clock_declaration,
    build_default_digest_secret, build_default_hashing_deps, build_default_storage_declaration,
    build_default_store_namespace, build_default_store_timing_policy,
};
use super::mock_contract_fixture::materialize_fixture_via_hashing;

struct InterruptibleStoragePort {
    inner: InMemoryStoragePort,
    interrupt_next: Arc<AtomicBool>,
}

impl IStoragePort for InterruptibleStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        if self.interrupt_next.swap(false, Ordering::SeqCst) {
            let err = StorageError::from_post_custody_member(PostCustodyMemberStorageErrorParams {
                disposition: StoragePostCustodyDisposition::AmbiguousInFlightFailure,
                member_id: storage_port::declaration::StorageIdentifier::Redb,
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "simulated in-flight storage interruption",
                )),
                context: None,
            });
            return Box::pin(ready(Err(err)));
        }
        self.inner.invoke(params, payload)
    }
}

struct OwnedContractClockController {
    clock_sub: ClockPortSubstitute,
    store_sub: IdempotencyStorePortSubstitute,
    current_unix_millis: Mutex<u64>,
}

impl ISeedHostPortContractClock for OwnedContractClockController {
    fn advance_subject_clock<'a>(
        &'a self,
        params: AdvanceSeedHostContractClockParams,
        _payload: AdvanceSeedHostContractClockPayload,
    ) -> AdvanceSeedHostContractClockFuture<'a> {
        let _ = self.clock_sub.advance_clock(AdvanceSubstituteClockParams {
            wall_delta_millis: params.delta_millis,
            monotonic_delta_millis: params.delta_millis,
        });
        let _ = self.store_sub.advance_virtual_clock(
            StoreAdvanceClockParams {
                delta_millis: params.delta_millis,
            },
            StoreAdvanceClockPayload,
        );
        let updated = {
            let mut guard = self
                .current_unix_millis
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = guard.saturating_add(params.delta_millis);
            *guard
        };
        Box::pin(ready(Ok(updated)))
    }
}

struct OwnedContractFaultInjector {
    adapter: Arc<OwnedSeedHostAdapter>,
    interrupt_next: Arc<AtomicBool>,
}

impl ISeedHostPortContractFaultInjector for OwnedContractFaultInjector {
    fn stage_challenge_fault<'a>(
        &'a self,
        params: StageContractChallengeFaultParams,
        payload: StageContractChallengeFaultPayload,
    ) -> StageContractChallengeFaultFuture<'a> {
        self.adapter.stage_test_challenge_fault(
            params.object_role,
            payload.target_root,
            params.mode,
        );
        Box::pin(ready(Ok(ChallengeFaultStaged {
            mode: params.mode,
            object_role: params.object_role,
        })))
    }

    fn interrupt_next_in_flight_stage<'a>(
        &'a self,
        params: InterruptInFlightStageParams,
        _payload: InterruptInFlightStagePayload,
    ) -> InterruptInFlightStageFuture<'a> {
        self.interrupt_next.store(params.enabled, Ordering::SeqCst);
        Box::pin(ready(Ok(InFlightInterruptionStaged {
            enabled: params.enabled,
        })))
    }
}

/// Constructor parameters for [`OwnedSeedHostContractSubjectFactory::new`].
pub struct OwnedSeedHostContractSubjectFactoryConstructorParams {
    /// Base operational settings used to spawn isolated owned seed-host adapters.
    pub settings: OwnedSeedHostSettings,
    /// `hashing-port` collaborator registry (may hold real concrete hashers in `#[cfg(test)]`).
    pub hashing_deps: HashingCallDeps,
    /// Non-zero `WrappingKey` digest secret.
    pub digest_secret: SecretWrapper,
    /// Holder-scoped `idempotency-store-port` namespace.
    pub store_namespace: IdempotencyNamespace,
    /// Store lease/retention timing policy.
    pub store_timing_policy: RetentionAndLeasePolicy,
    /// Default virtual-clock start timestamp in Unix milliseconds.
    pub initial_unix_millis: u64,
}

/// Reusable `test-support` contract subject factory implementing [`ISeedHostContractHarness`] and [`ISeedHostPortContractSubjectFactory`] over [`OwnedSeedHostAdapter`].
pub struct OwnedSeedHostContractSubjectFactory {
    settings: OwnedSeedHostSettings,
    declaration: SeedHostDeclaration,
    hashing_deps: HashingCallDeps,
    digest_secret: SecretWrapper,
    store_namespace: IdempotencyNamespace,
    store_timing_policy: RetentionAndLeasePolicy,
    initial_unix_millis: u64,
}

impl OwnedSeedHostContractSubjectFactory {
    /// Constructs a contract subject factory from explicit settings and hashing dependencies.
    #[must_use]
    pub fn new(params: OwnedSeedHostContractSubjectFactoryConstructorParams) -> Self {
        let bundle = declare_owned_seed_host(
            &DeclareOwnedSeedHostDeps {},
            DeclareOwnedSeedHostParams {},
            DeclareOwnedSeedHostPayload {
                settings: params.settings.clone(),
            },
        )
        .expect("contract subject factory settings must declare cleanly");
        Self {
            settings: params.settings,
            declaration: bundle.declaration().clone(),
            hashing_deps: params.hashing_deps,
            digest_secret: params.digest_secret,
            store_namespace: params.store_namespace,
            store_timing_policy: params.store_timing_policy,
            initial_unix_millis: params.initial_unix_millis,
        }
    }

    /// Constructs a default contract subject factory backed by `test-support` inner substitutes.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(OwnedSeedHostContractSubjectFactoryConstructorParams {
            settings: build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides::default()),
            hashing_deps: build_default_hashing_deps(),
            digest_secret: build_default_digest_secret(),
            store_namespace: build_default_store_namespace(),
            store_timing_policy: build_default_store_timing_policy(),
            initial_unix_millis: 1_700_000_000_000_u64,
        })
    }

    fn spawn_prepared(
        &self,
        declaration: SeedHostDeclaration,
        initial_unix_millis: u64,
    ) -> PreparedSeedHostContractSubject {
        let settings = build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides {
            authority_scope: Some(declaration.authority_scope().clone()),
            capacity_quota: Some(declaration.authority_scope().max_capacity_quota()),
            pause_on_battery: Some(false),
            pause_on_metered_connection: Some(false),
            ..OwnedSeedHostSettingsOverrides::default()
        });

        let clock_decl = build_default_clock_declaration();
        let clock_sub =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                declaration: Some(clock_decl.clone()),
                initial_wall_unix_millis: Some(initial_unix_millis),
                initial_monotonic_millis: Some(10_000_u64),
                ..ClockPortSubstituteConstructorParamsOverrides::default()
            });
        let clock_deps: SharedClockCallDeps = Arc::new(CallClockDeps {
            members: BTreeMap::from([(
                ClockIdentifier::OsClock,
                WiredClockMember {
                    declaration: clock_decl,
                    port: Box::new(clock_sub.clone()),
                },
            )]),
        });

        let fs_decl = build_default_ciphertext_fs_declaration();
        let fs_sub =
            build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(fs_decl.clone()),
                ..FilesystemPortSubstituteConstructorParamsOverrides::default()
            });
        let filesystem = OwnedFilesystemCollaborator {
            identifier: FilesystemIdentifier::Os,
            declaration: fs_decl,
            port: Arc::new(fs_sub),
        };

        let interrupt_next = Arc::new(AtomicBool::new(false));
        let storage_decl = build_default_storage_declaration();
        let storage_inner =
            build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
                declaration: Some(storage_decl.clone()),
                initial_state: None,
            });
        let storage_port = Arc::new(InterruptibleStoragePort {
            inner: storage_inner,
            interrupt_next: Arc::clone(&interrupt_next),
        });
        let storage_deps = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
            members: vec![StorageRegisteredMember {
                declaration: storage_decl,
                port: storage_port,
            }],
        })
        .expect("contract storage deps must build cleanly");

        let transport_sub = build_transport_port_substitute(
            TransportPortSubstituteConstructorParamsOverrides::default(),
        );
        let transport_handle: transport_port::port::SharedTransportPort = Arc::new(transport_sub);
        let transport_deps = TransportCallDeps {
            members: BTreeMap::from([(TransportIdentifier::Rqbit, transport_handle)]),
        };

        let store_decl: IdempotencyStoreDeclaration = build_idempotency_store_declaration(
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                identifier: Some(IdempotencyStoreIdentifier::Redb),
                ..IdempotencyStoreDeclarationConstructorParamsOverrides::default()
            },
        );
        let store_sub = IdempotencyStorePortSubstitute::try_new(
            IdempotencyStorePortSubstituteConstructorParams {
                declaration: store_decl.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis,
                wrapping_key: self.digest_secret.clone(),
                confined_namespace: Some(self.store_namespace.clone()),
            },
        )
        .expect("contract idempotency store substitute must build cleanly");
        let idempotency_store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                IdempotencyStoreRegisteredMember {
                    declaration: store_decl,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };

        let inner_deps = OwnedSeedHostInnerDeps {
            clock_identifier: ClockIdentifier::OsClock,
            clock_deps,
            filesystem,
            storage_deps,
            transport_deps,
            hashing_deps: self.hashing_deps.clone(),
            idempotency_store_deps: idempotency_store_deps.clone(),
        };

        let adapter = Arc::new(
            OwnedSeedHostAdapter::try_new(OwnedSeedHostAdapterConstructorParams {
                settings,
                inner_deps,
                digest_secret: self.digest_secret.clone(),
                store_namespace: self.store_namespace.clone(),
                store_timing_policy: self.store_timing_policy,
                initial_environment: OwnedHostEnvironmentState {
                    on_battery: false,
                    metered_network: false,
                },
            })
            .expect("contract OwnedSeedHostAdapter must build cleanly"),
        );

        let member_decl = adapter.declaration().clone();
        let adapter_clone = Arc::clone(&adapter);
        let member_handle: SeedHostMemberHandle = adapter_clone;
        let reconcile_deps = SeedHostReconcileDeps {
            idempotency_store: idempotency_store_deps,
            seed_hosts: BTreeMap::from([(
                SeedHostIdentifier::Owned,
                SeedHostReconcileRegisteredMember {
                    declaration: member_decl.clone(),
                    port: Arc::clone(&member_handle),
                },
            )]),
        };
        let store_plan_params =
            IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
                namespace: self.store_namespace.clone(),
                timing_policy: self.store_timing_policy,
                primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                additional_tables: BTreeSet::new(),
                primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                additional_operations: BTreeSet::from([
                    IdempotencyStoreOperationKind::AcquireStageLease,
                    IdempotencyStoreOperationKind::RenewStageLease,
                    IdempotencyStoreOperationKind::SettleStageOutcome,
                ]),
            });
        let expected_outcome_form =
            IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
                    ValidOutcomeOutputSlotParams {
                        slot_index: OWNED_SEED_HOST_OUTCOME_SLOT_INDEX,
                        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                            MultiUseOutputCustodyMode::PublicCanonical,
                        ),
                    },
                ),
            });
        let _ = OutputSlotCustodyMode::PublicMultiUse;

        let clock_controller = Arc::new(OwnedContractClockController {
            clock_sub,
            store_sub,
            current_unix_millis: Mutex::new(initial_unix_millis),
        });
        let fault_injector = Arc::new(OwnedContractFaultInjector {
            adapter,
            interrupt_next,
        });

        PreparedSeedHostContractSubject {
            declaration: member_decl,
            member_handle,
            reconcile_deps,
            store_identifier: IdempotencyStoreIdentifier::Redb,
            store_plan_params,
            expected_outcome_form,
            current_unix_millis: initial_unix_millis,
            clock_controller,
            fault_injector: Some(fault_injector),
        }
    }
}

impl ISeedHostContractHarness for OwnedSeedHostContractSubjectFactory {
    fn read_declaration(
        &self,
        _params: ReadHarnessDeclarationParams,
        _payload: ReadHarnessDeclarationPayload,
    ) -> SeedHostDeclaration {
        let _ = &self.settings;
        self.declaration.clone()
    }

    fn spawn_member<'a>(
        &'a self,
        params: SpawnHarnessMemberParams,
        _payload: SpawnHarnessMemberPayload,
    ) -> SpawnHarnessMemberFuture<'a> {
        let prepared = self.spawn_prepared(params.declaration, self.initial_unix_millis);
        Box::pin(ready(Ok(prepared.member_handle)))
    }

    fn materialize_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        Box::pin(ready(materialize_fixture_via_hashing(
            &self.hashing_deps,
            self.initial_unix_millis,
            params,
            payload,
        )))
    }
}

impl ISeedHostPortContractSubjectFactory for OwnedSeedHostContractSubjectFactory {
    fn read_subject_declaration(
        &self,
        _params: ReadPortSubjectDeclarationParams,
        _payload: ReadPortSubjectDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.declaration.clone()
    }

    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareSeedHostContractSubjectParams,
        _payload: PrepareSeedHostContractSubjectPayload,
    ) -> PrepareSeedHostContractSubjectFuture<'a> {
        let prepared = self.spawn_prepared(params.declaration, params.initial_unix_millis);
        Box::pin(ready(Ok(prepared)))
    }

    fn materialize_subject_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        Box::pin(ready(materialize_fixture_via_hashing(
            &self.hashing_deps,
            self.initial_unix_millis,
            params,
            payload,
        )))
    }
}
