//! Constructors, same-scope handle derivation, service-state transitions, anomaly controls, snapshots, and [`FilesystemSubstituteSubjectFactory`] for [`super`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};

use crate::declaration::FilesystemDeclaration;

use super::interface::{
    ClearSubstituteEntryAnomalyParams, ClearSubstituteEntryAnomalyPayload,
    ClearSubstituteEntryAnomalyReturn, DeriveSameScopeHandleParams, DeriveSameScopeHandlePayload,
    DeriveSameScopeHandleReturn, FilesystemPortSubstitute,
    FilesystemPortSubstituteConstructorParams, FilesystemPortSubstituteTryNewReturn,
    FilesystemSubstituteControlError, FilesystemSubstituteHostSnapshot,
    FilesystemSubstituteSetupError, FilesystemSubstituteSnapshot, FilesystemSubstituteState,
    FilesystemSubstituteStateTransitioned, FilesystemSubstituteSubjectFactory,
    FilesystemSubstituteSubjectFactoryConstructorParams,
    FilesystemSubstituteSubjectFactoryTryNewReturn, IFilesystemPortContractSubjectFactory,
    InspectFilesystemSubstituteSnapshotParams, InspectFilesystemSubstituteSnapshotPayload,
    InspectSubstituteHostEnvironmentParams, InspectSubstituteHostEnvironmentPayload,
    PrepareFilesystemContractSubjectFuture, PrepareFilesystemContractSubjectParams,
    PrepareFilesystemContractSubjectPayload, PreparedFilesystemContractSubject,
    SUBSTITUTE_INTEGRITY_KEY_BYTES, SeedSubstituteEntryAnomalyParams,
    SeedSubstituteEntryAnomalyPayload, SeedSubstituteEntryAnomalyReturn,
    SubstituteEntryAnomalyCleared, SubstituteEntryAnomalySeeded,
    SubstituteFromSubjectFactoryParams, TransitionFilesystemSubstituteStateParams,
    TransitionFilesystemSubstituteStatePayload,
};
use super::interface_identifiers_and_errors::InternalIntegrityKeyValidationReturn;
use super::interface_substitute::{
    ScopeVirtualTree, StoredCommittedEntry, StoredFilePayload, VirtualHostStore,
};
use super::virtual_tree::canonical_anomaly_key;

fn validate_integrity_key(key: &SecretWrapper) -> InternalIntegrityKeyValidationReturn {
    let expected = SecretFormDescriptor::WrappingKey {
        declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
    };
    let actual_form = key.form_descriptor();
    if actual_form != expected {
        return Err(FilesystemSubstituteSetupError::InvalidIntegrityKeyForm { actual_form });
    }
    let non_zero_acc = key
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if non_zero_acc == 0_u8 {
        return Err(FilesystemSubstituteSetupError::AllZeroIntegrityKeyMaterial);
    }
    Ok(())
}

impl FilesystemPortSubstitute {
    /// Constructs an isolated stateful [`FilesystemPortSubstitute`] after validating its non-zero `32`-byte `WrappingKey` integrity key.
    pub fn try_new(
        params: FilesystemPortSubstituteConstructorParams,
    ) -> FilesystemPortSubstituteTryNewReturn {
        validate_integrity_key(&params.integrity_key)?;
        let mut scopes = BTreeMap::new();
        scopes.insert(params.declaration.holder_scope(), ScopeVirtualTree::empty());
        Ok(Self {
            declaration: params.declaration,
            integrity_key: params.integrity_key,
            shared_host: Arc::new(Mutex::new(VirtualHostStore {
                active_state: params.initial_state,
                scopes,
            })),
        })
    }

    /// Infallibly constructs an isolated stateful [`FilesystemPortSubstitute`] reusing the validated integrity key held by `params.factory`.
    #[must_use]
    pub fn from_subject_factory(params: SubstituteFromSubjectFactoryParams) -> Self {
        let mut scopes = BTreeMap::new();
        scopes.insert(params.declaration.holder_scope(), ScopeVirtualTree::empty());
        Self {
            declaration: params.declaration,
            integrity_key: params.factory.integrity_key.clone(),
            shared_host: Arc::new(Mutex::new(VirtualHostStore {
                active_state: params.initial_state,
                scopes,
            })),
        }
    }

    /// Borrows the least-authority [`FilesystemDeclaration`] confining this substitute handle.
    #[must_use]
    pub const fn declaration(&self) -> &FilesystemDeclaration {
        &self.declaration
    }

    /// Derives a sibling handle over the same shared virtual backing store confined strictly to `self.declaration.holder_scope()` (`SI-05`).
    pub fn derive_same_scope_handle(
        &self,
        params: DeriveSameScopeHandleParams,
        _payload: DeriveSameScopeHandlePayload,
    ) -> DeriveSameScopeHandleReturn {
        let confined_scope = self.declaration.holder_scope();
        let requested_scope = params.declaration.holder_scope();
        if requested_scope != confined_scope {
            return Err(FilesystemSubstituteControlError::ScopeChangeForbidden {
                confined_scope,
                requested_scope,
            });
        }
        Ok(Self {
            declaration: params.declaration,
            integrity_key: self.integrity_key.clone(),
            shared_host: Arc::clone(&self.shared_host),
        })
    }

    /// Transitions the shared backing store's explicit outer-edge [`FilesystemSubstituteState`] and returns the prior and newly active states.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionFilesystemSubstituteStateParams,
        _payload: TransitionFilesystemSubstituteStatePayload,
    ) -> FilesystemSubstituteStateTransitioned {
        let mut guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        drop(guard);
        FilesystemSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Seeds a per-path `SI-05` security anomaly inside `self.declaration.holder_scope()`, refusing cross-scope target paths.
    pub fn seed_entry_anomaly(
        &self,
        params: SeedSubstituteEntryAnomalyParams,
        payload: SeedSubstituteEntryAnomalyPayload,
    ) -> SeedSubstituteEntryAnomalyReturn {
        let confined_scope = self.declaration.holder_scope();
        let requested_scope = payload.target_path.holder_scope();
        if requested_scope != confined_scope {
            return Err(FilesystemSubstituteControlError::ScopeChangeForbidden {
                confined_scope,
                requested_scope,
            });
        }
        let anomaly_key = canonical_anomaly_key(&payload.target_path);
        let mut guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tree = guard
            .scopes
            .entry(confined_scope)
            .or_insert_with(ScopeVirtualTree::empty);
        tree.seeded_anomalies.insert(anomaly_key, params.anomaly);
        drop(guard);
        Ok(SubstituteEntryAnomalySeeded {
            holder_scope: confined_scope,
            anomaly: params.anomaly,
        })
    }

    /// Clears any seeded `SI-05` anomaly on `payload.target_path` inside `self.declaration.holder_scope()`, refusing cross-scope target paths.
    pub fn clear_entry_anomaly(
        &self,
        _params: ClearSubstituteEntryAnomalyParams,
        payload: ClearSubstituteEntryAnomalyPayload,
    ) -> ClearSubstituteEntryAnomalyReturn {
        let confined_scope = self.declaration.holder_scope();
        let requested_scope = payload.target_path.holder_scope();
        if requested_scope != confined_scope {
            return Err(FilesystemSubstituteControlError::ScopeChangeForbidden {
                confined_scope,
                requested_scope,
            });
        }
        let anomaly_key = canonical_anomaly_key(&payload.target_path);
        let mut guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cleared_prior_anomaly = guard
            .scopes
            .get_mut(&confined_scope)
            .and_then(|tree| tree.seeded_anomalies.remove(&anomaly_key));
        drop(guard);
        Ok(SubstituteEntryAnomalyCleared {
            holder_scope: confined_scope,
            cleared_prior_anomaly,
        })
    }

    /// Projects a secret-free diagnostic [`FilesystemSubstituteSnapshot`] over `self.declaration.holder_scope()`.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        _params: InspectFilesystemSubstituteSnapshotParams,
        _payload: InspectFilesystemSubstituteSnapshotPayload,
    ) -> FilesystemSubstituteSnapshot {
        let scope = self.declaration.holder_scope();
        let guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_state = guard.active_state;
        let (
            root_directory_created,
            staging_directory_created,
            committed_directory_count,
            committed_regular_file_count,
            active_staging_temp_count,
            active_provisional_backup_count,
            active_custody_secret_file_count,
            seeded_anomaly_count,
        ) = match guard.scopes.get(&scope) {
            None => (false, false, 0, 0, 0, 0, 0, 0),
            Some(tree) => {
                let mut dir_count = usize::from(tree.root_directory_created);
                let mut file_count = 0_usize;
                let mut secret_count = 0_usize;
                for entry in tree.committed_entries.values() {
                    match entry {
                        StoredCommittedEntry::Directory { .. } => {
                            dir_count = dir_count.saturating_add(1);
                        }
                        StoredCommittedEntry::RegularFile(file) => {
                            file_count = file_count.saturating_add(1);
                            if matches!(file.payload, StoredFilePayload::CustodyProtectedSecret(_))
                            {
                                secret_count = secret_count.saturating_add(1);
                            }
                        }
                    }
                }
                (
                    tree.root_directory_created,
                    tree.staging_directory_created,
                    dir_count,
                    file_count,
                    tree.staging_temps.len(),
                    tree.provisional_backups.len(),
                    secret_count,
                    tree.seeded_anomalies.len(),
                )
            }
        };
        drop(guard);
        FilesystemSubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state,
            root_directory_created,
            staging_directory_created,
            committed_directory_count,
            committed_regular_file_count,
            active_staging_temp_count,
            active_provisional_backup_count,
            active_custody_secret_file_count,
            seeded_anomaly_count,
        }
    }
}

impl FilesystemSubstituteSubjectFactory {
    /// Constructs a validated [`FilesystemSubstituteSubjectFactory`] partitioning virtual host stores by `host_environment_id`.
    pub fn try_new(
        params: FilesystemSubstituteSubjectFactoryConstructorParams,
    ) -> FilesystemSubstituteSubjectFactoryTryNewReturn {
        validate_integrity_key(&params.integrity_key)?;
        Ok(Self {
            integrity_key: params.integrity_key,
            host_environments: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Projects a secret-free [`FilesystemSubstituteHostSnapshot`] reporting whether `params.host_environment_id` exists and how many [`crate::declaration::FilesystemHolderScope`] partitions are initialized in it.
    #[must_use]
    pub fn inspect_host_environment(
        &self,
        params: InspectSubstituteHostEnvironmentParams,
        _payload: InspectSubstituteHostEnvironmentPayload,
    ) -> FilesystemSubstituteHostSnapshot {
        let maybe_host = {
            let env_guard = self
                .host_environments
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            env_guard.get(&params.host_environment_id).map(Arc::clone)
        };
        let (environment_exists, initialized_scope_count) = match maybe_host {
            None => (false, 0),
            Some(host) => {
                let host_guard = host
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let count = host_guard.scopes.len();
                drop(host_guard);
                (true, count)
            }
        };
        FilesystemSubstituteHostSnapshot {
            host_environment_id: params.host_environment_id,
            environment_exists,
            initialized_scope_count,
        }
    }
}

impl IFilesystemPortContractSubjectFactory for FilesystemSubstituteSubjectFactory {
    fn prepare_contract_subject<'a>(
        &'a self,
        params: PrepareFilesystemContractSubjectParams,
        _payload: PrepareFilesystemContractSubjectPayload,
    ) -> PrepareFilesystemContractSubjectFuture<'a> {
        let shared_host = {
            let mut env_guard = self
                .host_environments
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                env_guard
                    .entry(params.host_environment_id)
                    .or_insert_with(|| {
                        Arc::new(Mutex::new(VirtualHostStore {
                            active_state: FilesystemSubstituteState::Healthy,
                            scopes: BTreeMap::new(),
                        }))
                    }),
            )
        };
        {
            let mut host_guard = shared_host
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            host_guard.active_state = FilesystemSubstituteState::Healthy;
            host_guard
                .scopes
                .entry(params.declaration.holder_scope())
                .or_insert_with(ScopeVirtualTree::empty);
        }
        let substitute = FilesystemPortSubstitute {
            declaration: params.declaration.clone(),
            integrity_key: self.integrity_key.clone(),
            shared_host,
        };
        let shared = Arc::new(substitute);
        let shared_port = Arc::clone(&shared);
        let port: crate::reconcile::SharedFilesystemPort = shared_port;
        let fixture_controller: super::SharedFilesystemContractFixtureController = shared;
        let subject = PreparedFilesystemContractSubject {
            declaration: params.declaration,
            port,
            fixture_controller,
        };
        Box::pin(std::future::ready(Ok(subject)))
    }
}
