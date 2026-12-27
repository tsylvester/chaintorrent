//! `FilesystemCasPortContractSubjectFactory` implementing `ICasPortContractSubjectFactory` and `ICasPortContractClock` for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use cas_port::call::CasRegisteredMember;
use cas_port::declaration::{CasIdentifier, CasOperationKind};
use cas_port::error::CasPreEffectDisposition;
use cas_port::port::{CasCallFuture, CasCallPayload, CasPortParams, ICasPort};
use cas_port::port_substitute::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload, AdvanceCasContractClockReturn,
    CasPortContractSubjectScenario, ICasPortContractClock, ICasPortContractSubjectFactory,
    PrepareCasPortContractSubjectParams, PrepareCasPortContractSubjectPayload,
    PrepareCasPortContractSubjectReturn, PreparedCasPortContractSubject,
};
use cas_port::reconcile::CasReconcileRegisteredMember;
use filesystem_port::declaration::FilesystemHolderScope;
use filesystem_port::port::{
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParams,
    FilesystemSubstituteEntryAnomaly, FilesystemSubstituteState, SUBSTITUTE_INTEGRITY_KEY_BYTES,
    SeedSubstituteEntryAnomalyParams, SeedSubstituteEntryAnomalyPayload,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{HashingIdentifier, HashingMemberDeclaration};
use hashing_port::port::SharedHashingPort;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS,
    MIN_LEASE_DURATION_MILLIS, build_idempotency_store_declaration,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStoreSubstituteState,
    SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
};
use storage_port::call::{
    SharedStoragePort, StorageCallDeps, StorageCallDepsConstructorParams, StorageRegisteredMember,
};
use storage_port::port_substitute::{
    InMemoryStoragePort, InMemoryStoragePortConstructorParams, StorageSubstituteServiceState,
};

use crate::error::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasPreEffectErrorParams,
};
use crate::settings::FilesystemCasSettings;

use super::interface::{FilesystemCasAdapter, FilesystemCasAdapterConstructorParams};
use super::mock::{
    FilesystemCasAdapterDepsOverrides, build_cas_idempotency_plan_params,
    build_cas_plaintext_filesystem_declaration, build_cas_plaintext_storage_declaration,
    build_filesystem_cas_adapter_deps,
};

const DEFAULT_FS_INTEGRITY_FILL: u8 = 0x4B_u8;
const DEFAULT_STORE_WRAP_FILL: u8 = 0x63_u8;

struct SharedAdapterHandle {
    adapter: Arc<FilesystemCasAdapter>,
}

impl ICasPort for SharedAdapterHandle {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        self.adapter.invoke(params, payload)
    }
}

struct SubstituteStoreContractClock {
    store: Arc<IdempotencyStorePortSubstitute>,
}

impl ICasPortContractClock for SubstituteStoreContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvanceCasContractClockParams,
        _payload: AdvanceCasContractClockPayload,
    ) -> AdvanceCasContractClockReturn {
        self.store
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubstituteClockPayload,
            )
            .map(|advanced| advanced.current_unix_millis)
            .map_err(|_| {
                Box::new(
                    FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                        disposition: CasPreEffectDisposition::PreEffectFailure,
                        operation: CasOperationKind::InspectCachePolicy,
                        cause: FilesystemCasErrorCause::BoundaryFailure {
                            kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
                        },
                        unconsumed_single_use_ticket: None,
                    })
                    .into_cas_error(),
                )
            })
    }
}

/// Reusable `cas-port` contract-subject factory wiring [`FilesystemCasAdapter`] over `FilesystemPortSubstitute`, `IdempotencyStorePortSubstitute`, `InMemoryStoragePort`, and an injected [`SharedHashingPort`] (`PR-04`, `PR-05`, `PR-06`, `XA-03@v3`).
#[derive(Clone)]
pub struct FilesystemCasPortContractSubjectFactory {
    hashing_declaration: HashingMemberDeclaration,
    hashing_port: SharedHashingPort,
    settings: FilesystemCasSettings,
    fingerprint_key: SecretWrapper,
    last_store: Arc<Mutex<Option<Arc<IdempotencyStorePortSubstitute>>>>,
}

impl Debug for FilesystemCasPortContractSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemCasPortContractSubjectFactory")
            .field("member_identifier", &CasIdentifier::Filesystem)
            .field("hashing_declaration", &self.hashing_declaration)
            .field("settings", &self.settings)
            .field(
                "fingerprint_key_form",
                &self.fingerprint_key.form_descriptor(),
            )
            .finish()
    }
}

impl FilesystemCasPortContractSubjectFactory {
    /// Constructs a [`FilesystemCasPortContractSubjectFactory`] over an injected `CT-MERKLE-512-4K-V1` [`SharedHashingPort`].
    #[must_use]
    pub fn new(
        hashing_declaration: HashingMemberDeclaration,
        hashing_port: SharedHashingPort,
        settings: FilesystemCasSettings,
        fingerprint_key: SecretWrapper,
    ) -> Self {
        Self {
            hashing_declaration,
            hashing_port,
            settings,
            fingerprint_key,
            last_store: Arc::new(Mutex::new(None)),
        }
    }
}

impl ICasPortContractClock for FilesystemCasPortContractSubjectFactory {
    fn advance_subject_clock(
        &self,
        params: AdvanceCasContractClockParams,
        payload: AdvanceCasContractClockPayload,
    ) -> AdvanceCasContractClockReturn {
        let store_opt = self
            .last_store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match store_opt {
            Some(store) => {
                SubstituteStoreContractClock { store }.advance_subject_clock(params, payload)
            }
            None => Err(Box::new(
                FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::InspectCachePolicy,
                    cause: FilesystemCasErrorCause::BoundaryFailure {
                        kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
                    },
                    unconsumed_single_use_ticket: None,
                })
                .into_cas_error(),
            )),
        }
    }
}

impl ICasPortContractSubjectFactory for FilesystemCasPortContractSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCasPortContractSubjectParams,
        _payload: PrepareCasPortContractSubjectPayload,
    ) -> PrepareCasPortContractSubjectReturn {
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS
            || !(MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS)
                .contains(&params.lease_duration_millis)
        {
            return Err(Box::new(
                FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::InspectCachePolicy,
                    cause: FilesystemCasErrorCause::BoundaryFailure {
                        kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
                    },
                    unconsumed_single_use_ticket: None,
                })
                .into_cas_error(),
            ));
        }

        let fs_decl = build_cas_plaintext_filesystem_declaration();
        let integrity_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
            },
            secret_bytes: vec![DEFAULT_FS_INTEGRITY_FILL; SUBSTITUTE_INTEGRITY_KEY_BYTES],
        })
        .unwrap_or_else(|_| unreachable!());
        let fs_sub = FilesystemPortSubstitute::try_new(FilesystemPortSubstituteConstructorParams {
            declaration: fs_decl.clone(),
            initial_state: FilesystemSubstituteState::Healthy,
            integrity_key,
        })
        .unwrap_or_else(|_| unreachable!());

        match params.scenario {
            CasPortContractSubjectScenario::Healthy => {}
            CasPortContractSubjectScenario::SymlinkContaminatedStaging => {
                let root_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::RootDirectory {
                        holder_scope: FilesystemHolderScope::PlaintextCasStore,
                        includes_same_volume_staging_dir: true,
                    },
                })
                .unwrap_or_else(|_| unreachable!());
                let _ = fs_sub.seed_entry_anomaly(
                    SeedSubstituteEntryAnomalyParams {
                        anomaly: FilesystemSubstituteEntryAnomaly::SymbolicLinkOrReparsePoint,
                    },
                    SeedSubstituteEntryAnomalyPayload {
                        target_path: root_target,
                    },
                );
            }
        }

        let store_decl = build_idempotency_store_declaration(Default::default());
        let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
            },
            secret_bytes: vec![DEFAULT_STORE_WRAP_FILL; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES],
        })
        .unwrap_or_else(|_| unreachable!());
        let store_sub = Arc::new(
            IdempotencyStorePortSubstitute::try_new(
                IdempotencyStorePortSubstituteConstructorParams {
                    declaration: store_decl.clone(),
                    initial_state: IdempotencyStoreSubstituteState::Healthy,
                    initial_unix_millis: params.initial_unix_millis,
                    wrapping_key,
                    confined_namespace: None,
                },
            )
            .unwrap_or_else(|_| unreachable!()),
        );
        let shared_store_concrete = Arc::clone(&store_sub);
        let shared_store: Arc<dyn IIdempotencyStorePort> = shared_store_concrete;
        let idempotency_store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                IdempotencyStoreRegisteredMember {
                    declaration: store_decl,
                    port: shared_store,
                },
            )]),
        };
        let retention_millis = params
            .lease_duration_millis
            .saturating_mul(4)
            .min(MAX_RETENTION_DURATION_MILLIS);
        let idempotency_store_plan_params =
            build_cas_idempotency_plan_params(params.lease_duration_millis, retention_millis);

        let storage_decl = build_cas_plaintext_storage_declaration();
        let storage_port: SharedStoragePort = Arc::new(InMemoryStoragePort::new(
            InMemoryStoragePortConstructorParams {
                declaration: storage_decl.clone(),
                initial_state: StorageSubstituteServiceState::Operational {
                    initial_fencing_floor: None,
                },
            },
        ));
        let storage_deps = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
            members: vec![StorageRegisteredMember {
                declaration: storage_decl,
                port: storage_port,
            }],
        })
        .unwrap_or_else(|_| unreachable!());

        let hashing_deps = HashingCallDeps {
            members: BTreeMap::from([(
                HashingIdentifier::CtMerkle,
                HashingCallMember {
                    declaration: self.hashing_declaration.clone(),
                    port: Arc::clone(&self.hashing_port),
                },
            )]),
        };

        let deps = build_filesystem_cas_adapter_deps(
            Arc::new(fs_sub),
            idempotency_store_deps,
            hashing_deps,
            storage_deps,
            FilesystemCasAdapterDepsOverrides {
                filesystem_declaration: Some(fs_decl),
                idempotency_store_plan_params: Some(idempotency_store_plan_params),
                ..FilesystemCasAdapterDepsOverrides::default()
            },
        );
        let adapter = FilesystemCasAdapter::try_new(FilesystemCasAdapterConstructorParams {
            settings: self.settings.clone(),
            fingerprint_key: self.fingerprint_key.clone(),
            deps,
        })
        .map_err(|err| Box::new(err.into_cas_error()))?
        .with_full_contract_declaration();

        let declaration = adapter.declaration().clone();
        let shared_adapter = Arc::new(adapter);
        *self
            .last_store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&store_sub));

        let call_adapter = Arc::clone(&shared_adapter);
        let reconcile_port: Arc<dyn ICasPort> = shared_adapter;
        Ok(PreparedCasPortContractSubject {
            call_member: CasRegisteredMember {
                declaration: declaration.clone(),
                port: Box::new(SharedAdapterHandle {
                    adapter: call_adapter,
                }),
            },
            reconcile_member: CasReconcileRegisteredMember {
                declaration,
                port: reconcile_port,
            },
            current_unix_millis: params.initial_unix_millis,
            clock_driver: Arc::new(SubstituteStoreContractClock { store: store_sub }),
        })
    }
}
