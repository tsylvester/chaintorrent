//! Setup validation, infallible factory construction, peer spawning, state transitions, virtual-clock advances, host seeding, and snapshot inspection for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::MAX_DIGEST_KEY_BYTE_LENGTH;
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStorePlanParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationForm, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteState,
    SubstituteFromFactoryParams,
};

use crate::declaration::{
    LifecycleMemberDeclaration, LifecycleServiceRegistrationState,
    MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES, MIN_LIFECYCLE_DEADLINE_MILLIS,
};
use crate::reconcile::LifecycleFingerprintCheck;

use super::identifiers_and_errors::lock_state;
use super::interface_errors::{
    AdvanceLifecycleSubstituteClockReturn, LifecyclePortSubstituteTryNewReturn,
    LifecycleSubstituteControlError, LifecycleSubstituteSetupError, SeedLifecycleLockStateReturn,
    SeedLifecycleServiceStateReturn, SpawnLifecyclePeerInstanceReturn,
};
use super::interface_identifiers_and_errors::{
    LifecycleSubstituteInstanceId, LifecycleSubstituteInstanceIdFromNonZeroParams,
    LifecycleSubstituteSnapshot, LifecycleSubstituteState,
};
use super::interface_substitute::{
    AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
    InspectLifecycleSubstituteSnapshotParams, InspectLifecycleSubstituteSnapshotPayload,
    LifecycleLockStateSeeded, LifecyclePortSubstitute, LifecyclePortSubstituteConstructorParams,
    LifecycleServiceStateSeeded, LifecycleSubstituteClockAdvanced,
    LifecycleSubstituteFromFactoryParams, LifecycleSubstituteStateTransitioned,
    SeedLifecycleLockStateParams, SeedLifecycleLockStatePayload, SeedLifecycleServiceStateParams,
    SeedLifecycleServiceStatePayload, SpawnLifecyclePeerInstanceParams,
    SpawnLifecyclePeerInstancePayload, SubstituteHostState,
    TransitionLifecycleSubstituteStateParams, TransitionLifecycleSubstituteStatePayload,
};

pub(super) fn validate_deadline_and_fingerprint(
    configured_deadline_millis: u64,
    fingerprint_check: &LifecycleFingerprintCheck,
) -> Result<(), LifecycleSubstituteSetupError> {
    if !(MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS)
        .contains(&configured_deadline_millis)
    {
        return Err(LifecycleSubstituteSetupError::DeadlineCeilingOutOfBounds {
            configured_deadline_millis,
        });
    }
    let key_len = fingerprint_check.digest_key.expose_secret_bytes().len();
    if key_len > MAX_DIGEST_KEY_BYTE_LENGTH {
        return Err(
            LifecycleSubstituteSetupError::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length: key_len,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        );
    }
    let ctx_len = fingerprint_check.context.len();
    if ctx_len > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES {
        return Err(LifecycleSubstituteSetupError::DigestContextExceedsMaximum {
            actual_byte_length: ctx_len,
            max_byte_length: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        });
    }
    Ok(())
}

pub(super) fn validate_store_composition(
    store_declaration: &IdempotencyStoreDeclaration,
    store_plan_params: &IdempotencyStorePlanParams,
) -> Result<(), LifecycleSubstituteSetupError> {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_declaration,
        });
    let required_ops = [
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
            }],
            custody_slots: Vec::new(),
            deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form: expected_outcome_form.clone(),
        },
        IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: expected_outcome_form,
            observed_fact_kind: None,
        },
        IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 1_u16,
        },
    ];
    for operation_slots in required_ops {
        let input_form = operation_slots.to_input_form();
        accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            IdempotencyStoreAcceptanceParams {
                declaration: store_declaration.clone(),
                plan_params: store_plan_params.clone(),
            },
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            },
        )
        .map_err(LifecycleSubstituteSetupError::StoreComposition)?;
    }
    Ok(())
}

fn new_empty_host_state(
    initial_state: LifecycleSubstituteState,
    initial_unix_millis: u64,
) -> SubstituteHostState {
    SubstituteHostState {
        active_state: initial_state,
        current_unix_millis: initial_unix_millis,
        last_instance_id: LifecycleSubstituteInstanceId::initial(),
        locks: BTreeMap::new(),
        services: BTreeMap::new(),
        wedged_fault_unit: None,
        wedged_all_daemon_units: false,
        staged_commands: BTreeMap::new(),
    }
}

impl LifecyclePortSubstitute {
    /// Validates virtual-clock origin, deadline ceiling, fingerprint bounds, and backing store registration/composition, then initializes an empty stateful substitute.
    pub fn try_new(
        params: LifecyclePortSubstituteConstructorParams,
    ) -> LifecyclePortSubstituteTryNewReturn {
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(LifecycleSubstituteSetupError::ZeroInitialTimestamp);
        }
        validate_deadline_and_fingerprint(
            params.configured_deadline_millis,
            &params.fingerprint_check,
        )?;
        let Some(registered_store) = params
            .idempotency_store
            .members
            .get(&params.store_call_params.identifier)
            .filter(|entry| entry.declaration.identifier() == params.store_call_params.identifier)
        else {
            return Err(
                LifecycleSubstituteSetupError::UnregisteredBackingStoreMember {
                    identifier: params.store_call_params.identifier,
                },
            );
        };
        validate_store_composition(
            &registered_store.declaration,
            &params.store_call_params.plan_params,
        )?;
        Ok(Self {
            instance_id: LifecycleSubstituteInstanceId::initial(),
            declaration: params.declaration,
            configured_deadline_millis: params.configured_deadline_millis,
            idempotency_store: params.idempotency_store,
            store_call_params: params.store_call_params,
            store_clock_substitute: params.store_clock_substitute,
            fingerprint_check: params.fingerprint_check,
            shared_state: Arc::new(Mutex::new(new_empty_host_state(
                params.initial_state,
                params.initial_unix_millis,
            ))),
        })
    }

    /// Constructs a fresh isolated substitute paired with a confined [`IdempotencyStorePortSubstitute`] infallibly from a validated [`super::LifecycleSubstituteSubjectFactory`].
    #[must_use]
    pub fn from_subject_factory(params: LifecycleSubstituteFromFactoryParams) -> Self {
        let store_declaration = params.factory.store_factory.declaration().clone();
        let store_identifier = store_declaration.identifier();
        let store_namespace = params.factory.store_plan_params.namespace().clone();
        let store_substitute =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: params.factory.store_factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: params.initial_unix_millis,
                confined_namespace: Some(store_namespace),
            });
        let registered_store = IdempotencyStoreRegisteredMember {
            declaration: store_declaration,
            port: Arc::new(store_substitute.clone()),
        };
        let idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(store_identifier, registered_store)]),
        };
        let store_call_params = IdempotencyStoreCallParams {
            identifier: store_identifier,
            plan_params: params.factory.store_plan_params,
        };
        Self {
            instance_id: LifecycleSubstituteInstanceId::initial(),
            declaration: params.factory.declaration,
            configured_deadline_millis: params.factory.configured_deadline_millis,
            idempotency_store,
            store_call_params,
            store_clock_substitute: Some(store_substitute),
            fingerprint_check: params.factory.fingerprint_check,
            shared_state: Arc::new(Mutex::new(new_empty_host_state(
                params.initial_state,
                params.initial_unix_millis.get(),
            ))),
        }
    }

    /// Returns this handle's unique peer-process [`LifecycleSubstituteInstanceId`].
    #[must_use]
    pub const fn instance_id(&self) -> LifecycleSubstituteInstanceId {
        self.instance_id
    }

    /// Borrows the static [`LifecycleMemberDeclaration`] bound to this substitute.
    #[must_use]
    pub const fn declaration(&self) -> &LifecycleMemberDeclaration {
        &self.declaration
    }

    /// Returns the configured supervisor IPC deadline ceiling in milliseconds.
    #[must_use]
    pub const fn configured_deadline_millis(&self) -> u64 {
        self.configured_deadline_millis
    }

    /// Borrows the backing `idempotency-store-port` member table.
    #[must_use]
    pub const fn idempotency_store(&self) -> &IdempotencyStoreCallDeps {
        &self.idempotency_store
    }

    /// Borrows the holder-scoped `idempotency-store-port` call parameters.
    #[must_use]
    pub const fn store_call_params(&self) -> &IdempotencyStoreCallParams {
        &self.store_call_params
    }

    /// Borrows the secret-keyed `KMAC256` fingerprint check configuration.
    #[must_use]
    pub const fn fingerprint_check(&self) -> &LifecycleFingerprintCheck {
        &self.fingerprint_check
    }

    /// Allocates the next monotonic peer [`LifecycleSubstituteInstanceId`] sharing the underlying host kernel and backing store.
    pub fn spawn_peer_instance(
        &self,
        _params: SpawnLifecyclePeerInstanceParams,
        _payload: SpawnLifecyclePeerInstancePayload,
    ) -> SpawnLifecyclePeerInstanceReturn {
        let mut guard = lock_state(&self.shared_state);
        let last_instance_id = guard.last_instance_id;
        let Some(next_raw) = last_instance_id.get().checked_add(1_u64) else {
            return Err(LifecycleSubstituteControlError::InstanceSequenceExhausted {
                last_instance_id,
            });
        };
        let Some(next_nonzero) = NonZeroU64::new(next_raw) else {
            return Err(LifecycleSubstituteControlError::InstanceSequenceExhausted {
                last_instance_id,
            });
        };
        let next_id = LifecycleSubstituteInstanceId::from_nonzero(
            LifecycleSubstituteInstanceIdFromNonZeroParams { id: next_nonzero },
        );
        guard.last_instance_id = next_id;
        drop(guard);
        Ok(Self {
            instance_id: next_id,
            declaration: self.declaration.clone(),
            configured_deadline_millis: self.configured_deadline_millis,
            idempotency_store: self.idempotency_store.clone(),
            store_call_params: self.store_call_params.clone(),
            store_clock_substitute: self.store_clock_substitute.clone(),
            fingerprint_check: self.fingerprint_check.clone(),
            shared_state: Arc::clone(&self.shared_state),
        })
    }

    /// Transitions the active operational or fault state atomically, clearing any wedged unit fault when returning to `Healthy`.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionLifecycleSubstituteStateParams,
        _payload: TransitionLifecycleSubstituteStatePayload,
    ) -> LifecycleSubstituteStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        if params.target_state == LifecycleSubstituteState::Healthy {
            guard.wedged_fault_unit = None;
            guard.wedged_all_daemon_units = false;
        }
        LifecycleSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances the virtual clock (and any linked [`IdempotencyStorePortSubstitute`] clock) in lockstep without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceLifecycleSubstituteClockParams,
        _payload: AdvanceLifecycleSubstituteClockPayload,
    ) -> AdvanceLifecycleSubstituteClockReturn {
        let mut guard = lock_state(&self.shared_state);
        let previous_unix_millis = guard.current_unix_millis;
        let Some(updated_unix_millis) = previous_unix_millis.checked_add(params.delta_millis)
        else {
            return Err(LifecycleSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: previous_unix_millis,
                delta_millis: params.delta_millis,
            });
        };
        if let Some(store_clock) = &self.store_clock_substitute
            && let Err(store_err) = store_clock.advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubstituteClockPayload,
            )
        {
            return match store_err {
                IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                    current_unix_millis,
                    delta_millis,
                } => Err(LifecycleSubstituteControlError::VirtualClockOverflow {
                    current_unix_millis,
                    delta_millis,
                }),
                IdempotencyStoreSubstituteControlError::NamespaceScopeWideningForbidden {
                    ..
                } => Err(LifecycleSubstituteControlError::VirtualClockOverflow {
                    current_unix_millis: previous_unix_millis,
                    delta_millis: params.delta_millis,
                }),
            };
        }
        guard.current_unix_millis = updated_unix_millis;
        Ok(LifecycleSubstituteClockAdvanced {
            previous_unix_millis,
            current_unix_millis: updated_unix_millis,
        })
    }

    /// Validates and inserts, replaces, or removes one simulated host lock entry under the state mutex.
    pub fn seed_host_lock_state(
        &self,
        params: SeedLifecycleLockStateParams,
        payload: SeedLifecycleLockStatePayload,
    ) -> SeedLifecycleLockStateReturn {
        if let Some(entry) = &payload.entry {
            let actual_form = entry.owner_principal.form_descriptor();
            if actual_form != params.unit_key.principal_id_form {
                return Err(
                    LifecycleSubstituteControlError::PrincipalFormDisagreesWithUnitKey {
                        expected_form: params.unit_key.principal_id_form,
                        actual_form,
                    },
                );
            }
            if entry.acquired_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                return Err(LifecycleSubstituteControlError::ZeroSeedTimestamp);
            }
            if entry.lease_expires_at_unix_millis <= entry.acquired_at_unix_millis {
                return Err(LifecycleSubstituteControlError::InvalidSeedLockExpiry {
                    acquired_at_unix_millis: entry.acquired_at_unix_millis,
                    lease_expires_at_unix_millis: entry.lease_expires_at_unix_millis,
                });
            }
        }
        let mut guard = lock_state(&self.shared_state);
        let previous_entry = match payload.entry {
            Some(entry) => guard.locks.insert(params.unit_key.clone(), entry),
            None => guard.locks.remove(&params.unit_key),
        };
        Ok(LifecycleLockStateSeeded {
            unit_key: params.unit_key,
            previous_entry,
        })
    }

    /// Validates and inserts, replaces, or removes one simulated host daemon service entry under the state mutex.
    pub fn seed_host_service_state(
        &self,
        params: SeedLifecycleServiceStateParams,
        payload: SeedLifecycleServiceStatePayload,
    ) -> SeedLifecycleServiceStateReturn {
        if let Some(entry) = &payload.entry {
            let actual_form = entry.owner_principal.form_descriptor();
            if actual_form != params.unit_key.principal_id_form {
                return Err(
                    LifecycleSubstituteControlError::PrincipalFormDisagreesWithUnitKey {
                        expected_form: params.unit_key.principal_id_form,
                        actual_form,
                    },
                );
            }
            if entry.updated_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                return Err(LifecycleSubstituteControlError::ZeroSeedTimestamp);
            }
            match (entry.registration_state, &entry.active_binary_root) {
                (LifecycleServiceRegistrationState::NotInstalled, Some(_)) => {
                    return Err(LifecycleSubstituteControlError::UninstalledSeedCarriesBinaryRoot);
                }
                (
                    registration_state @ (LifecycleServiceRegistrationState::InstalledDisabled
                    | LifecycleServiceRegistrationState::InstalledEnabled
                    | LifecycleServiceRegistrationState::ProvisionalPendingFinalize),
                    None,
                ) => {
                    return Err(
                        LifecycleSubstituteControlError::InstalledSeedMissingBinaryRoot {
                            registration_state,
                        },
                    );
                }
                (LifecycleServiceRegistrationState::NotInstalled, None)
                | (
                    LifecycleServiceRegistrationState::InstalledDisabled
                    | LifecycleServiceRegistrationState::InstalledEnabled
                    | LifecycleServiceRegistrationState::ProvisionalPendingFinalize,
                    Some(_),
                ) => {}
            }
        }
        let mut guard = lock_state(&self.shared_state);
        let previous_entry = match payload.entry {
            Some(entry) => guard.services.insert(params.unit_key.clone(), entry),
            None => guard.services.remove(&params.unit_key),
        };
        Ok(LifecycleServiceStateSeeded {
            unit_key: params.unit_key,
            previous_entry,
        })
    }

    /// Projects a secret-free metadata snapshot reporting lock, service, and staged-command counts.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectLifecycleSubstituteSnapshotParams,
        _payload: InspectLifecycleSubstituteSnapshotPayload,
    ) -> LifecycleSubstituteSnapshot {
        let guard = lock_state(&self.shared_state);
        let current_unix_millis = guard.current_unix_millis;
        let active_lock_count = if params.include_expired_locks {
            guard.locks.len()
        } else {
            guard
                .locks
                .values()
                .filter(|entry| entry.lease_expires_at_unix_millis > current_unix_millis)
                .count()
        };
        LifecycleSubstituteSnapshot {
            instance_id: self.instance_id,
            declaration: self.declaration.clone(),
            store_namespace: self.store_call_params.plan_params.namespace().clone(),
            active_state: guard.active_state,
            current_unix_millis,
            active_lock_count,
            tracked_service_count: guard.services.len(),
            staged_command_count: guard.staged_commands.len(),
        }
    }
}
