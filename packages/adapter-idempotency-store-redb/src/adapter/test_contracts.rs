//! Reusable `idempotency-store-port` producer, consumer, and deterministic port-contract verification tests for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use at_rest_cipher_port::call::{AtRestCipherCallDeps, SharedAtRestCipherPort};
use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
    AtRestCipherIdentifier,
};
use at_rest_cipher_port::port_substitute::{
    AtRestSubstituteServiceState, InMemoryAtRestCipherPort,
    InMemoryAtRestCipherPortConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::ClockIdentifier;
use clock_port::port_substitute::{
    AdvanceSubstituteClockParams, ClockPortSubstitute, ClockPortSubstituteConstructorParams,
    ClockSubstituteServiceState,
};
use filesystem_port::declaration::FilesystemDeclaration;
use filesystem_port::port_substitute::{
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParams, FilesystemSubstituteState,
    SUBSTITUTE_INTEGRITY_KEY_BYTES,
};
use idempotency_store_port::call::{
    IIdempotencyStoreContractSubjectFactory, IdempotencyStoreContractKind,
    IdempotencyStoreContractRunnerDeps, IdempotencyStoreContractRunnerParams,
    IdempotencyStoreContractRunnerPayload, IdempotencyStoreRegisteredMember,
    PrepareRegisteredMemberParams, PrepareRegisteredMemberPayload, PrepareRegisteredMemberReturn,
    SharedIdempotencyStorePort, run_idempotency_store_consumer_contract,
    run_idempotency_store_producer_contract,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, LeaseDurationBounds, LeaseDurationBoundsConstructorParams,
    MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS, MAX_SCAN_BATCH_RECORDS,
    MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, RetentionBounds, RetentionBoundsConstructorParams,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, IIdempotencyStorePortContractClock,
    IIdempotencyStorePortContractSubjectFactory, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerParams, IdempotencyStorePortContractRunnerPayload,
    PreparePortContractSubjectParams, PreparePortContractSubjectPayload,
    PreparePortContractSubjectReturn, PreparedPortContractSubject,
    SharedIdempotencyStorePortContractClock, run_idempotency_store_port_contract,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams,
    DeclareRedbIdempotencyStorePayload, declare_redb_idempotency_store,
};
use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_LEASE_DURATION_MILLIS, DEFAULT_RETENTION_DURATION_MILLIS,
    RedbIdempotencyStoreSettings, RedbIdempotencyStoreSettingsConstructorParams,
};

use super::interface::{
    OwnedFilesystemPort, RedbIdempotencyStoreAdapter, RedbIdempotencyStoreAdapterConstructorParams,
};
use super::mock::default_redb_filesystem_declaration;
use super::test_harness::{
    TEST_INITIAL_MONOTONIC_MILLIS, TEST_INITIAL_WALL_MILLIS, canonical_clock_declaration,
};
use super::test_live::TempDirFilesystemPort;

type FsFactoryFn = Arc<dyn Fn() -> OwnedFilesystemPort + Send + Sync>;

struct SubstituteContractClock {
    clock: ClockPortSubstitute,
}

impl IIdempotencyStorePortContractClock for SubstituteContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvancePortContractClockParams,
        _payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        let snap = self
            .clock
            .advance_clock(AdvanceSubstituteClockParams {
                wall_delta_millis: params.delta_millis,
                monotonic_delta_millis: 0,
            })
            .expect("substitute contract clock advance succeeds");
        Ok(snap.current_wall_unix_millis)
    }
}

/// Multi-namespace contract harness router wiring one holder-scoped `RedbIdempotencyStoreAdapter` per `IdempotencyNamespace` over shared backing clock, filesystem, and at-rest cipher collaborators.
struct MultiNamespaceRedbContractPort {
    clock: ClockPortSubstitute,
    fs_decl: FilesystemDeclaration,
    fs_factory: FsFactoryFn,
    cipher_decl: AtRestCipherDeclaration,
    cipher: Arc<InMemoryAtRestCipherPort>,
    holder_principal: PrincipalId,
    adapters: Mutex<BTreeMap<IdempotencyNamespace, Arc<RedbIdempotencyStoreAdapter>>>,
}

impl MultiNamespaceRedbContractPort {
    fn adapter_for_namespace(
        &self,
        namespace: &IdempotencyNamespace,
    ) -> Arc<RedbIdempotencyStoreAdapter> {
        let mut map = self.adapters.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = map.get(namespace) {
            return Arc::clone(existing);
        }
        let adapter = Arc::new(build_full_range_redb_adapter(
            namespace.clone(),
            self.clock.clone(),
            self.fs_decl.clone(),
            (self.fs_factory)(),
            self.cipher_decl.clone(),
            Arc::clone(&self.cipher),
            self.holder_principal.clone(),
        ));
        map.insert(namespace.clone(), Arc::clone(&adapter));
        adapter
    }
}

impl IIdempotencyStorePort for MultiNamespaceRedbContractPort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let adapter = self.adapter_for_namespace(params.plan_params.namespace());
        Box::pin(async move { adapter.invoke(params, payload).await })
    }
}

fn build_full_range_redb_adapter(
    namespace: IdempotencyNamespace,
    clock: ClockPortSubstitute,
    fs_decl: FilesystemDeclaration,
    fs_port: OwnedFilesystemPort,
    cipher_decl: AtRestCipherDeclaration,
    cipher: Arc<InMemoryAtRestCipherPort>,
    holder_principal: PrincipalId,
) -> RedbIdempotencyStoreAdapter {
    let settings =
        RedbIdempotencyStoreSettings::try_new(RedbIdempotencyStoreSettingsConstructorParams {
            namespace,
            admitted_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
            admitted_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
            lease_duration_bounds: LeaseDurationBounds::try_new(
                LeaseDurationBoundsConstructorParams {
                    min_millis: MIN_LEASE_DURATION_MILLIS,
                    max_millis: MAX_LEASE_DURATION_MILLIS,
                },
            )
            .expect("full lease bounds valid"),
            retention_bounds: RetentionBounds::try_new(RetentionBoundsConstructorParams {
                min_millis: MIN_RETENTION_DURATION_MILLIS,
                max_millis: MAX_RETENTION_DURATION_MILLIS,
            })
            .expect("full retention bounds valid"),
            default_timing_policy: RetentionAndLeasePolicy::try_new(
                RetentionAndLeasePolicyConstructorParams {
                    lease_duration_millis: DEFAULT_LEASE_DURATION_MILLIS,
                    retention_duration_millis: DEFAULT_RETENTION_DURATION_MILLIS,
                },
            )
            .expect("default policy valid"),
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            max_scan_batch_records: MAX_SCAN_BATCH_RECORDS,
        })
        .expect("full-range settings valid");
    let declaration = declare_redb_idempotency_store(
        &DeclareRedbIdempotencyStoreDeps {},
        DeclareRedbIdempotencyStoreParams {},
        DeclareRedbIdempotencyStorePayload::HolderScoped(settings),
    )
    .expect("holder-scoped declaration valid");
    let clock_decl = canonical_clock_declaration();
    let clock_deps = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(clock),
            },
        )]),
    };
    let cipher_shared: SharedAtRestCipherPort = cipher;
    let cipher_deps = AtRestCipherCallDeps {
        members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, cipher_shared)]),
    };
    RedbIdempotencyStoreAdapter::try_new(RedbIdempotencyStoreAdapterConstructorParams {
        declaration,
        holder_principal,
        clock_deps,
        filesystem_declaration: fs_decl,
        filesystem_port: fs_port,
        at_rest_cipher_declaration: cipher_decl,
        at_rest_cipher_deps: cipher_deps,
    })
    .expect("contract adapter constructs cleanly")
}

fn default_contract_principal() -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("principal valid")
}

pub(super) struct RedbSubstituteContractFactory {
    live_root: Option<PathBuf>,
    live_counter: Mutex<u64>,
}

impl RedbSubstituteContractFactory {
    pub(super) fn deterministic() -> Self {
        Self {
            live_root: None,
            live_counter: Mutex::new(0),
        }
    }

    pub(super) fn live(root: PathBuf) -> Self {
        Self {
            live_root: Some(root),
            live_counter: Mutex::new(0),
        }
    }

    fn make_fs_factory(&self, fs_decl: &FilesystemDeclaration) -> FsFactoryFn {
        if let Some(root) = &self.live_root {
            let mut guard = self
                .live_counter
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let id = *guard;
            *guard = guard.saturating_add(1);
            let dir = root.join(format!("subject_{id}"));
            Arc::new(move || Box::new(TempDirFilesystemPort { root: dir.clone() }))
        } else {
            let integrity_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
                },
                secret_bytes: vec![0x55_u8; SUBSTITUTE_INTEGRITY_KEY_BYTES],
            })
            .expect("integrity key valid");
            let fs = FilesystemPortSubstitute::try_new(FilesystemPortSubstituteConstructorParams {
                declaration: fs_decl.clone(),
                initial_state: FilesystemSubstituteState::Healthy,
                integrity_key,
            })
            .expect("filesystem substitute valid");
            Arc::new(move || Box::new(fs.clone()))
        }
    }
}

impl IIdempotencyStorePortContractSubjectFactory for RedbSubstituteContractFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PreparePortContractSubjectParams,
        _payload: PreparePortContractSubjectPayload,
    ) -> PreparePortContractSubjectReturn {
        let clock_decl = canonical_clock_declaration();
        let clock = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
            declaration: clock_decl,
            initial_service_state: ClockSubstituteServiceState::Operational,
            initial_wall_unix_millis: params.initial_unix_millis,
            initial_monotonic_millis: TEST_INITIAL_MONOTONIC_MILLIS,
            auto_step_millis: 0,
            couple_retry_wait_to_wall_clock: false,
            queued_faults: Vec::new(),
        })
        .expect("clock substitute valid");
        let fs_decl = default_redb_filesystem_declaration(DEFAULT_CALL_DEADLINE_MILLIS);
        let fs_factory = self.make_fs_factory(&fs_decl);
        let cipher_decl =
            AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            });
        let cipher = Arc::new(
            InMemoryAtRestCipherPort::try_new(InMemoryAtRestCipherPortConstructorParams {
                declaration: cipher_decl.clone(),
                initial_state: AtRestSubstituteServiceState::Operational,
                deterministic_seed: [0x7A_u8; AT_REST_AES_256_KEY_BYTES],
                max_tracked_ciphertexts: 4_096,
            })
            .expect("cipher substitute valid"),
        );
        let holder_principal = default_contract_principal();

        let (declaration, port): (_, SharedIdempotencyStorePort) = match params.confined_namespace {
            Some(ns) => {
                let adapter = build_full_range_redb_adapter(
                    ns,
                    clock.clone(),
                    fs_decl,
                    fs_factory(),
                    cipher_decl,
                    cipher,
                    holder_principal,
                );
                let member_decl = adapter.declaration().member_declaration().clone();
                (member_decl, Arc::new(adapter))
            }
            None => {
                let static_decl = declare_redb_idempotency_store(
                    &DeclareRedbIdempotencyStoreDeps {},
                    DeclareRedbIdempotencyStoreParams {},
                    DeclareRedbIdempotencyStorePayload::StaticFullCapability,
                )
                .expect("static decl valid");
                let member_decl = static_decl.member_declaration().clone();
                let router = MultiNamespaceRedbContractPort {
                    clock: clock.clone(),
                    fs_decl,
                    fs_factory,
                    cipher_decl,
                    cipher,
                    holder_principal,
                    adapters: Mutex::new(BTreeMap::new()),
                };
                (member_decl, Arc::new(router))
            }
        };
        let clock_driver: SharedIdempotencyStorePortContractClock =
            Arc::new(SubstituteContractClock { clock });
        Ok(PreparedPortContractSubject {
            registered_member: IdempotencyStoreRegisteredMember { declaration, port },
            current_unix_millis: params.initial_unix_millis,
            clock_driver,
        })
    }
}

impl IIdempotencyStoreContractSubjectFactory for RedbSubstituteContractFactory {
    fn prepare_registered_member(
        &self,
        _params: PrepareRegisteredMemberParams,
        _payload: PrepareRegisteredMemberPayload,
    ) -> PrepareRegisteredMemberReturn {
        let prepared = self.prepare_port_contract_subject(
            PreparePortContractSubjectParams {
                initial_unix_millis: TEST_INITIAL_WALL_MILLIS,
                confined_namespace: None,
            },
            PreparePortContractSubjectPayload,
        )?;
        Ok(prepared.registered_member)
    }
}

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-ACQUIRE-FRESH-OR-LAPSED-ZERO-CUSTODY-GRANTED@v2, BRANCH-SETTLE-OUTPUT-PRODUCTS-OR-OBSERVED-SETTLEMENT@v2, BRANCH-CLAIM-SINGLE-USE-OUTPUTS-GRANTED-OR-REFUSED@v2, BRANCH-CHECKPOINT-SAGA-RUN-TRANSITIONS@v2, BRANCH-LIST-LAPSED-RECORDS-PAGINATED@v2, BRANCH-PURGE-EXPIRED-RECORDS-SETTLED-ONLY@v2
/// Contract: RedbIdempotencyStoreAdapter passes run_idempotency_store_producer_contract, run_idempotency_store_consumer_contract, and all ten checks of run_idempotency_store_port_contract wired solely against stateful test-support port substitutes.
/// Arrange: RedbSubstituteContractFactory wired over ClockPortSubstitute, FilesystemPortSubstitute, and InMemoryAtRestCipherPort.
/// Act: execute run_idempotency_store_producer_contract, run_idempotency_store_consumer_contract, and run_idempotency_store_port_contract.
/// Assert: producer and consumer reports succeed for Redb, and port contract passes all 10 checks cleanly.
#[test]
fn redb_adapter_passes_producer_consumer_and_full_port_contract_suites() {
    // Arrange
    let factory = Arc::new(RedbSubstituteContractFactory::deterministic());
    let factory_clone = Arc::clone(&factory);
    let call_factory: idempotency_store_port::call::SharedIdempotencyStoreContractSubjectFactory =
        factory_clone;
    let call_deps = IdempotencyStoreContractRunnerDeps {
        subject_factory: call_factory,
    };
    let call_params = IdempotencyStoreContractRunnerParams {
        seed: [0x42_u8; 32],
        generated_cases_per_operation: 2,
    };

    // Act
    let producer = run_idempotency_store_producer_contract(
        &call_deps,
        call_params,
        IdempotencyStoreContractRunnerPayload,
    )
    .expect("producer contract must pass");
    let consumer = run_idempotency_store_consumer_contract(
        &call_deps,
        call_params,
        IdempotencyStoreContractRunnerPayload,
    )
    .expect("consumer contract must pass");
    let port_report = run_idempotency_store_port_contract(
        &IdempotencyStorePortContractRunnerDeps {
            subject_factory: factory,
        },
        IdempotencyStorePortContractRunnerParams {
            seed: [0x24_u8; 32],
            generated_cases_per_operation: 1,
            initial_unix_millis: TEST_INITIAL_WALL_MILLIS,
        },
        IdempotencyStorePortContractRunnerPayload,
    )
    .expect("all 10 port contract checks must pass");

    // Assert
    assert_eq!(
        producer.contract_kind,
        IdempotencyStoreContractKind::Producer
    );
    assert_eq!(producer.member_identifier, IdempotencyStoreIdentifier::Redb);
    assert_eq!(
        consumer.contract_kind,
        IdempotencyStoreContractKind::Consumer
    );
    assert_eq!(consumer.member_identifier, IdempotencyStoreIdentifier::Redb);
    assert_eq!(
        port_report.member_identifier,
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(port_report.verified_check_count, 10);
    assert!(port_report.verified_case_count >= 10);
}
