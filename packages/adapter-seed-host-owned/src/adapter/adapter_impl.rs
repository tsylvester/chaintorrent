//! Implementation of [`evaluate_schedule_and_power_gate`], [`OwnedSeedHostAdapter`] construction,
//! metadata accessors, `environment_state`, `update_environment_state`, secret-free `Debug`,
//! [`construct_owned_seed_host_adapter`], and [`ISeedHostPort`] dispatch for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::{KeyedDigestParams, SecretFormDescriptor};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockRefusalDetail,
};
use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
};
use filesystem_port::error::{
    FilesystemError, FilesystemErrorNewParams, FilesystemMutatingOperationKind,
    FilesystemPreCustodyDisposition, FilesystemPreCustodyRefusalDetail,
    FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageScopeContext, FilesystemTypedFailure,
};
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, RetentionAndLeasePolicy,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};
use seed_host_port::declaration::{SeedHostDeclaration, SeedHostInvocationEnvelope};
use seed_host_port::port::{
    ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
};
use storage_port::declaration::{StorageIdentifier, StorageRootIdentifier, StorageTableId};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageError,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
use transport_port::error::{
    TransportError, TransportUnselectedIdentifierDisposition,
    TransportUnselectedIdentifierErrorParams,
};

use crate::declaration::{
    DeclareOwnedSeedHostDeps, DeclareOwnedSeedHostParams, DeclareOwnedSeedHostPayload,
    OwnedSeedHostDeclarationBundle, OwnedSeedHostDeclarationError, declare_owned_seed_host,
};
use crate::error::{
    OwnedClockDependencyErrorParams, OwnedDeclarationInvariantErrorParams,
    OwnedFilesystemDependencyErrorParams, OwnedHashingDependencyErrorParams,
    OwnedIdempotencyStoreDependencyErrorParams, OwnedPauseReason, OwnedSeedHostError,
    OwnedStorageDependencyErrorParams, OwnedTransportDependencyErrorParams,
};
use crate::settings::OwnedSeedHostSettings;

use super::interface::{
    ConstructOwnedSeedHostAdapterDeps, ConstructOwnedSeedHostAdapterParams,
    ConstructOwnedSeedHostAdapterPayload, ConstructOwnedSeedHostAdapterReturn,
    ConstructOwnedSeedHostAdapterSuccessReturn, EvaluateScheduleAndPowerGateDeps,
    EvaluateScheduleAndPowerGateParams, EvaluateScheduleAndPowerGatePayload,
    EvaluateScheduleAndPowerGateReturn, OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
    OwnedCoordinationState, OwnedHostEnvironmentState, OwnedSeedHostAdapter,
    OwnedSeedHostAdapterConstructorParams, OwnedSeedHostAdapterTryNewReturn,
    ReadEnvironmentStateParams, ReadEnvironmentStatePayload, UpdateEnvironmentStateParams,
    UpdateEnvironmentStatePayload,
};
use super::telemetry::{
    create_invoke_span, emit_active_throttles, emit_outcome_err, emit_outcome_ok,
    envelope_kind_name,
};

/// Evaluates explicit battery-power, metered-network, and half-open UTC schedule windows fail-closed (`ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: ST-06, BRANCH-PAUSE-GATE-BATTERY-PAUSED, BRANCH-PAUSE-GATE-ADMITTED
/// // Contract: evaluate_schedule_and_power_gate pauses on battery power when pause_on_battery is true and admits AC/unmetered traffic when schedule_windows is empty.
/// // Arrange: empty schedule_windows with pause_on_battery and pause_on_metered_connection enabled.
/// // Act: evaluate once on battery and once on AC/unmetered.
/// // Assert: returns Err(OwnedPauseReason::OnBatteryPower) on battery and Ok(()) on AC/unmetered.
/// use adapter_seed_host_owned::adapter::{
///     EvaluateScheduleAndPowerGateDeps, EvaluateScheduleAndPowerGateParams,
///     EvaluateScheduleAndPowerGatePayload, OwnedHostEnvironmentState,
///     evaluate_schedule_and_power_gate,
/// };
/// use adapter_seed_host_owned::error::OwnedPauseReason;
/// use adapter_seed_host_owned::settings::ScheduleDayOfWeek;
///
/// // Arrange
/// let deps = EvaluateScheduleAndPowerGateDeps {};
/// let params = EvaluateScheduleAndPowerGateParams {
///     schedule_windows: &[],
///     pause_on_battery: true,
///     pause_on_metered_connection: true,
/// };
///
/// // Act
/// let on_battery = evaluate_schedule_and_power_gate(
///     &deps,
///     params,
///     EvaluateScheduleAndPowerGatePayload {
///         utc_day: ScheduleDayOfWeek::Monday,
///         utc_minute_of_day: 600,
///         environment: OwnedHostEnvironmentState {
///             on_battery: true,
///             metered_network: false,
///         },
///     },
/// );
/// let on_ac = evaluate_schedule_and_power_gate(
///     &deps,
///     params,
///     EvaluateScheduleAndPowerGatePayload {
///         utc_day: ScheduleDayOfWeek::Monday,
///         utc_minute_of_day: 600,
///         environment: OwnedHostEnvironmentState {
///             on_battery: false,
///             metered_network: false,
///         },
///     },
/// );
///
/// // Assert
/// assert_eq!(on_battery, Err(OwnedPauseReason::OnBatteryPower));
/// assert_eq!(on_ac, Ok(()));
/// ```
pub fn evaluate_schedule_and_power_gate(
    _deps: &EvaluateScheduleAndPowerGateDeps,
    params: EvaluateScheduleAndPowerGateParams<'_>,
    payload: EvaluateScheduleAndPowerGatePayload,
) -> EvaluateScheduleAndPowerGateReturn {
    if params.pause_on_battery && payload.environment.on_battery {
        return Err(OwnedPauseReason::OnBatteryPower);
    }
    if params.pause_on_metered_connection && payload.environment.metered_network {
        return Err(OwnedPauseReason::MeteredNetworkActive);
    }
    if !params.schedule_windows.is_empty() {
        let covered = params.schedule_windows.iter().any(|w| {
            w.days().contains(&payload.utc_day)
                && w.start_minute_utc() <= payload.utc_minute_of_day
                && payload.utc_minute_of_day < w.end_minute_utc()
        });
        if !covered {
            return Err(OwnedPauseReason::OutsideScheduleWindow);
        }
    }
    Ok(())
}

/// Standalone four-slot factory constructing [`OwnedSeedHostAdapter`] with zero I/O.
pub fn construct_owned_seed_host_adapter(
    deps: &ConstructOwnedSeedHostAdapterDeps,
    params: ConstructOwnedSeedHostAdapterParams,
    payload: ConstructOwnedSeedHostAdapterPayload,
) -> ConstructOwnedSeedHostAdapterReturn {
    let adapter = OwnedSeedHostAdapter::try_new(OwnedSeedHostAdapterConstructorParams {
        settings: payload.settings,
        inner_deps: deps.inner_deps.clone(),
        digest_secret: payload.digest_secret,
        store_namespace: params.store_namespace,
        store_timing_policy: params.store_timing_policy,
        initial_environment: params.initial_environment,
    })?;
    Ok(ConstructOwnedSeedHostAdapterSuccessReturn { adapter })
}

impl fmt::Debug for OwnedSeedHostAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSeedHostAdapter")
            .field("declaration_bundle", &self.declaration_bundle)
            .field("store_namespace", &self.store_namespace)
            .field("store_timing_policy", &self.store_timing_policy)
            .finish_non_exhaustive()
    }
}

impl OwnedSeedHostAdapter {
    /// Validates static declaration, `WrappingKey` digest secret, and all six inner collaborator bindings with zero I/O.
    pub fn try_new(
        params: OwnedSeedHostAdapterConstructorParams,
    ) -> OwnedSeedHostAdapterTryNewReturn {
        let declaration_bundle = declare_owned_seed_host(
            &DeclareOwnedSeedHostDeps {},
            DeclareOwnedSeedHostParams {},
            DeclareOwnedSeedHostPayload {
                settings: params.settings.clone(),
            },
        )
        .map_err(|decl_err| {
            OwnedSeedHostError::from_declaration_error(OwnedDeclarationInvariantErrorParams {
                operation: None,
                source: decl_err,
                unconsumed_single_use_ticket: None,
            })
        })?;

        let secret_valid = matches!(
            params.digest_secret.form_descriptor(),
            SecretFormDescriptor::WrappingKey {
                declared_byte_length,
            } if declared_byte_length > 0
        ) && params
            .digest_secret
            .keyed_digest(KeyedDigestParams {
                digest_key: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                customization: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                context: b"adapter-seed-host-owned-try-new-check",
            })
            .is_ok();
        if !secret_valid {
            return Err(OwnedSeedHostError::from_declaration_error(
                OwnedDeclarationInvariantErrorParams {
                    operation: None,
                    source: OwnedSeedHostDeclarationError::SeedHostDeclaration(
                        seed_host_port::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
                    ),
                    unconsumed_single_use_ticket: None,
                },
            ));
        }

        if !params
            .inner_deps
            .clock_deps
            .members
            .contains_key(&params.inner_deps.clock_identifier)
        {
            return Err(OwnedSeedHostError::from_clock_error(
                OwnedClockDependencyErrorParams {
                    operation: None,
                    clock_operation: ClockOperationKind::MonotonicSample,
                    source: ClockError::new(ClockErrorConstructorParams {
                        disposition: ClockDisposition::ValueRefusal,
                        cause: ClockErrorCause::RefusalDetail(
                            ClockRefusalDetail::UnselectedIdentifier {
                                identifier: params.inner_deps.clock_identifier,
                            },
                        ),
                    }),
                },
            ));
        }

        let fs_valid = params.inner_deps.filesystem.identifier == FilesystemIdentifier::Os
            && params.inner_deps.filesystem.declaration.identifier()
                == params.inner_deps.filesystem.identifier
            && params.inner_deps.filesystem.declaration.holder_scope()
                == FilesystemHolderScope::CiphertextStore;
        if !fs_valid {
            let stage_context =
                FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
                    scope: FilesystemStageScopeContext::Ciphertext {
                        optional_merkle_root: None,
                    },
                    operation: FilesystemStageOperationContext::UnkeyedMutation {
                        operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
                    },
                    optional_member_identifier: Some(params.inner_deps.filesystem.identifier),
                });
            return Err(OwnedSeedHostError::from_filesystem_error(
                OwnedFilesystemDependencyErrorParams {
                    operation: None,
                    filesystem_operation: FilesystemOperationKind::AtomicTempThenRenameWrite,
                    source: FilesystemError::new(FilesystemErrorNewParams {
                        stage_context,
                        failure: FilesystemTypedFailure::PreCustodyRefusal {
                            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                            detail: FilesystemPreCustodyRefusalDetail::UnselectedIdentifier {
                                identifier: params.inner_deps.filesystem.identifier,
                            },
                            optional_recovered_inputs: None,
                        },
                    }),
                },
            ));
        }

        let storage_valid = params
            .inner_deps
            .storage_deps
            .member(StorageIdentifier::Redb)
            .is_some_and(|m| {
                m.declaration
                    .scoped_store_roots()
                    .contains(&StorageRootIdentifier::OwnedCiphertext)
            });
        if !storage_valid {
            return Err(OwnedSeedHostError::from_storage_error(
                OwnedStorageDependencyErrorParams {
                    operation: None,
                    storage_table: StorageTableId::CiphertextIndex,
                    source: StorageError::from_pre_custody_refusal(
                        PreCustodyRefusalStorageErrorParams {
                            disposition: StoragePreCustodyDisposition::ValueRefusal,
                            detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
                                identifier: StorageIdentifier::Redb,
                            },
                            context: None,
                            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                                EmptyStorageUnconsumedInputsParams {},
                            ),
                        },
                    ),
                },
            ));
        }

        if !params
            .inner_deps
            .transport_deps
            .members
            .contains_key(&TransportIdentifier::Rqbit)
        {
            return Err(OwnedSeedHostError::from_transport_error(
                OwnedTransportDependencyErrorParams {
                    operation: None,
                    transport_operation: TransportOperationKind::StageVerifiedObjectForSeeding,
                    source: TransportError::unselected_identifier(
                        TransportUnselectedIdentifierErrorParams {
                            identifier: TransportIdentifier::Rqbit,
                            disposition: TransportUnselectedIdentifierDisposition::ValueRefusal,
                            operation_kind: Some(
                                TransportOperationKind::StageVerifiedObjectForSeeding,
                            ),
                            idempotency_key: None,
                        },
                    ),
                },
            ));
        }

        for &hashing_id in declaration_bundle
            .inner_selections()
            .hashing_scheme_bindings()
            .values()
        {
            if !params
                .inner_deps
                .hashing_deps
                .members
                .contains_key(&hashing_id)
            {
                return Err(OwnedSeedHostError::from_hashing_error(
                    OwnedHashingDependencyErrorParams {
                        operation: None,
                        hashing_operation: HashingOperationKind::VerifySliceProof,
                        source: HashingError::new(HashingErrorConstructorParams {
                            origin: HashingErrorOrigin::PreEffectRefusal {
                                disposition: HashingRecoverableDisposition::ValueRefusal,
                                detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                                    identifier: hashing_id,
                                },
                                unconsumed_single_use_inputs: Vec::new(),
                            },
                        }),
                    },
                ));
            }
        }

        let store_valid = params
            .inner_deps
            .idempotency_store_deps
            .members
            .get(&IdempotencyStoreIdentifier::Redb)
            .is_some_and(|m| {
                m.declaration
                    .supported_tables()
                    .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)
                    && params
                        .store_timing_policy
                        .validate_against_bounds(
                            m.declaration.lease_duration_bounds(),
                            m.declaration.retention_bounds(),
                        )
                        .is_ok()
            });
        if !store_valid {
            return Err(OwnedSeedHostError::from_idempotency_store_error(
                OwnedIdempotencyStoreDependencyErrorParams {
                    operation: None,
                    store_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                    source: IdempotencyStoreError::from_pre_custody_refusal(
                        PreCustodyRefusalErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                                identifier: IdempotencyStoreIdentifier::Redb,
                            },
                            unconsumed_single_use_slots: Vec::new(),
                        },
                    ),
                },
            ));
        }

        Ok(Self {
            settings: params.settings,
            declaration_bundle,
            inner_deps: params.inner_deps,
            digest_secret: params.digest_secret,
            store_namespace: params.store_namespace,
            store_timing_policy: params.store_timing_policy,
            state: Mutex::new(OwnedCoordinationState {
                environment: params.initial_environment,
                holdings: BTreeMap::new(),
                lru_sequence: 0_u64,
                obligated_bytes: 0_u64,
                voluntary_bytes: 0_u64,
                obligated_object_count: 0_u64,
                voluntary_object_count: 0_u64,
                in_flight_stages: BTreeMap::new(),
                settled_outputs: BTreeMap::new(),
                corrupted_challenge_targets: BTreeSet::new(),
            }),
        })
    }

    /// Borrows the validated operational settings.
    #[must_use]
    pub const fn settings(&self) -> &OwnedSeedHostSettings {
        &self.settings
    }

    /// Borrows the static [`OwnedSeedHostDeclarationBundle`].
    #[must_use]
    pub const fn declaration_bundle(&self) -> &OwnedSeedHostDeclarationBundle {
        &self.declaration_bundle
    }

    /// Borrows the validated `seed-host-port` [`SeedHostDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &SeedHostDeclaration {
        self.declaration_bundle.declaration()
    }

    /// Borrows the holder-scoped `idempotency-store-port` namespace.
    #[must_use]
    pub const fn store_namespace(&self) -> &IdempotencyNamespace {
        &self.store_namespace
    }

    /// Returns the configured `idempotency-store-port` retention and lease policy.
    #[must_use]
    pub const fn store_timing_policy(&self) -> RetentionAndLeasePolicy {
        self.store_timing_policy
    }

    /// Reads the current explicit [`OwnedHostEnvironmentState`] inside a synchronous lexical mutex scope.
    #[must_use]
    pub fn environment_state(
        &self,
        _params: ReadEnvironmentStateParams,
        _payload: ReadEnvironmentStatePayload,
    ) -> OwnedHostEnvironmentState {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.environment
    }

    /// Updates and returns the active [`OwnedHostEnvironmentState`] inside a synchronous lexical mutex scope.
    #[must_use]
    pub fn update_environment_state(
        &self,
        params: UpdateEnvironmentStateParams,
        _payload: UpdateEnvironmentStatePayload,
    ) -> OwnedHostEnvironmentState {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.environment = params.environment;
        guard.environment
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn stage_test_challenge_fault(
        &self,
        object_role: seed_host_port::declaration::SeedHostObjectRole,
        target_root: protocol_products::merkle_commitment::MerkleRoot,
        mode: seed_host_port::port_substitute::SeedHostChallengeSimulationMode,
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (object_role, target_root);
        match mode {
            seed_host_port::port_substitute::SeedHostChallengeSimulationMode::AuthenticCustody => {
                let _ = guard.corrupted_challenge_targets.remove(&key);
            }
            seed_host_port::port_substitute::SeedHostChallengeSimulationMode::FalsePossessionMissingBytes
            | seed_host_port::port_substitute::SeedHostChallengeSimulationMode::UnmappedExternalLocator
            | seed_host_port::port_substitute::SeedHostChallengeSimulationMode::MismatchedAuditRelation
            | seed_host_port::port_substitute::SeedHostChallengeSimulationMode::CorruptedMerklePathOrLeaf =>
            {
                let _ = guard.corrupted_challenge_targets.insert(key);
            }
        }
    }

    async fn invoke_inner(
        &self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> seed_host_port::port::SeedHostPortReturn {
        let plan_params = params.plan_params;
        let operation = plan_params.operation();
        let stage_key = payload.idempotency_key;
        let lease_context = payload.lease_context;
        let envelope_kind = envelope_kind_name(&payload.envelope);
        let invoke_span =
            create_invoke_span(stage_key, operation, envelope_kind, lease_context.is_some());
        emit_active_throttles(&invoke_span, &self.settings);

        let result = match payload.envelope {
            SeedHostInvocationEnvelope::Fresh(input) => {
                self.invoke_fresh(&invoke_span, plan_params, stage_key, input)
                    .await
            }
            SeedHostInvocationEnvelope::ResumeByKey => {
                self.invoke_resume(&invoke_span, plan_params, stage_key, lease_context)
                    .await
            }
        };

        match &result {
            Ok(out) => {
                let snap = out.capacity_snapshot();
                emit_outcome_ok(
                    &invoke_span,
                    operation,
                    snap.obligated_object_count(),
                    snap.voluntary_object_count(),
                    snap.total_held_bytes(),
                );
            }
            Err(err) => emit_outcome_err(&invoke_span, err),
        }
        result
    }
}

impl ISeedHostPort for OwnedSeedHostAdapter {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        Box::pin(self.invoke_inner(params, payload))
    }
}
