//! Construction, namespace confinement, state transitions, virtual clock control, snapshot inspection, and subject-factory/clock trait implementations for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};

use crate::call::{
    IIdempotencyStoreContractSubjectFactory, IdempotencyStoreRegisteredMember,
    PrepareRegisteredMemberParams, PrepareRegisteredMemberPayload, PrepareRegisteredMemberReturn,
};
use crate::declaration::{
    IdempotencyNamespace, IdempotencyStoreDeclaration, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot, PreCustodyMemberErrorParams,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
    AdvanceSubstituteClockReturn, IIdempotencyStorePortContractClock,
    IIdempotencyStorePortContractSubjectFactory, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStorePortSubstituteTryNewReturn,
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteMemberError,
    IdempotencyStoreSubstituteSetupError, IdempotencyStoreSubstituteSnapshot,
    IdempotencyStoreSubstituteState, IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams,
    IdempotencyStoreSubstituteSubjectFactoryTryNewReturn, InspectSubstituteSnapshotParams,
    InspectSubstituteSnapshotPayload, PreparePortContractSubjectParams,
    PreparePortContractSubjectPayload, PreparePortContractSubjectReturn,
    PreparedPortContractSubject, SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
    ScopeSubstituteNamespaceParams, ScopeSubstituteNamespacePayload,
    ScopeSubstituteNamespaceReturn, SubstituteClockAdvanced, SubstituteFromFactoryParams,
    SubstituteStateTransitioned, TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
};
use super::interface_substitute::{
    StageRecordNamespaceMap, StoredStageRecord, SubstituteStoreState,
};

fn validate_setup_inputs(
    initial_unix_millis: u64,
    wrapping_key: &SecretWrapper,
) -> Result<NonZeroU64, IdempotencyStoreSubstituteSetupError> {
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp);
    };
    let actual_form = wrapping_key.form_descriptor();
    let expected_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
    };
    if actual_form != expected_form {
        return Err(IdempotencyStoreSubstituteSetupError::InvalidWrappingKeyForm { actual_form });
    }
    let non_zero_acc = wrapping_key
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if non_zero_acc == 0_u8 {
        return Err(IdempotencyStoreSubstituteSetupError::AllZeroWrappingKeyMaterial);
    }
    Ok(nonzero_ts)
}

fn new_empty_store_state(
    initial_state: IdempotencyStoreSubstituteState,
    initial_unix_millis: u64,
) -> SubstituteStoreState {
    SubstituteStoreState {
        active_state: initial_state,
        current_unix_millis: initial_unix_millis,
        next_cipher_nonce: 1_u64,
        active_encrypted_custody_slot_count: 0_u32,
        erased_encrypted_custody_slot_count: 0_u32,
        stage_records: BTreeMap::new(),
        saga_records: BTreeMap::new(),
    }
}

fn count_encrypted_slots_in_namespace(records: &StageRecordNamespaceMap) -> u32 {
    records.values().fold(0_u32, |acc, rec| {
        let slot_count = match rec {
            StoredStageRecord::InFlight(in_flight) => in_flight
                .custody_slots
                .iter()
                .filter(|slot| slot.encrypted_at_rest)
                .count(),
            StoredStageRecord::Settled(settled) => settled
                .unclaimed_output_slots
                .values()
                .filter(|slot| slot.encrypted_at_rest)
                .count(),
        };
        let slot_count_u32 = u32::try_from(slot_count).unwrap_or(u32::MAX);
        acc.saturating_add(slot_count_u32)
    })
}

impl IdempotencyStorePortSubstitute {
    /// Validates `initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and a non-zero `32`-byte `WrappingKey`, then initializes an empty stateful substitute.
    pub fn try_new(
        params: IdempotencyStorePortSubstituteConstructorParams,
    ) -> IdempotencyStorePortSubstituteTryNewReturn {
        let nonzero_ts = validate_setup_inputs(params.initial_unix_millis, &params.wrapping_key)?;
        Ok(Self {
            declaration: params.declaration,
            wrapping_key: params.wrapping_key,
            confined_namespace: params.confined_namespace,
            shared_state: Arc::new(Mutex::new(new_empty_store_state(
                params.initial_state,
                nonzero_ts.get(),
            ))),
        })
    }

    /// Constructs a fresh stateful substitute infallibly from an already-validated [`IdempotencyStoreSubstituteSubjectFactory`] and `NonZeroU64` timestamp.
    #[must_use]
    pub fn from_subject_factory(params: SubstituteFromFactoryParams) -> Self {
        Self {
            declaration: params.factory.declaration,
            wrapping_key: params.factory.wrapping_key,
            confined_namespace: params.confined_namespace,
            shared_state: Arc::new(Mutex::new(new_empty_store_state(
                params.initial_state,
                params.initial_unix_millis.get(),
            ))),
        }
    }

    /// Derives a least-authority holder-scoped handle sharing the underlying mutable tables while refusing widening from a distinct already-confined namespace.
    pub fn scope_to_namespace(
        &self,
        params: ScopeSubstituteNamespaceParams,
        _payload: ScopeSubstituteNamespacePayload,
    ) -> ScopeSubstituteNamespaceReturn {
        if let Some(existing) = &self.confined_namespace
            && existing != &params.confined_namespace
        {
            return Err(
                IdempotencyStoreSubstituteControlError::NamespaceScopeWideningForbidden {
                    existing_namespace: existing.clone(),
                    requested_namespace: params.confined_namespace,
                },
            );
        }
        Ok(Self {
            declaration: self.declaration.clone(),
            wrapping_key: self.wrapping_key.clone(),
            confined_namespace: Some(params.confined_namespace),
            shared_state: Arc::clone(&self.shared_state),
        })
    }

    /// Transitions the explicit outer-edge refusal or healthy operational state atomically under the single state mutex.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionSubstituteStateParams,
        _payload: TransitionSubstituteStatePayload,
    ) -> SubstituteStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        SubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances the deterministic virtual clock by `params.delta_millis` via `u64::checked_add` without wall-clock sleeps.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceSubstituteClockParams,
        _payload: AdvanceSubstituteClockPayload,
    ) -> AdvanceSubstituteClockReturn {
        let mut guard = lock_state(&self.shared_state);
        let previous_unix_millis = guard.current_unix_millis;
        let Some(current_unix_millis) = previous_unix_millis.checked_add(params.delta_millis)
        else {
            return Err(
                IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                    current_unix_millis: previous_unix_millis,
                    delta_millis: params.delta_millis,
                },
            );
        };
        guard.current_unix_millis = current_unix_millis;
        Ok(SubstituteClockAdvanced {
            previous_unix_millis,
            current_unix_millis,
        })
    }

    /// Projects a secret-free diagnostic snapshot intersected with `self.confined_namespace` and optional `params.namespace_filter`.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectSubstituteSnapshotParams,
        _payload: InspectSubstituteSnapshotPayload,
    ) -> IdempotencyStoreSubstituteSnapshot {
        let guard = lock_state(&self.shared_state);
        let effective_filter: Option<Option<&IdempotencyNamespace>> =
            match (&self.confined_namespace, &params.namespace_filter) {
                (Some(confined), Some(requested)) if confined != requested => None,
                (Some(confined), _) => Some(Some(confined)),
                (None, Some(requested)) => Some(Some(requested)),
                (None, None) => Some(None),
            };
        let (active_encrypted_custody_slot_count, stage_record_count, saga_record_count) =
            match effective_filter {
                None => (0_u32, 0_usize, 0_usize),
                Some(Some(target_ns)) => {
                    let stage_map = guard.stage_records.get(target_ns);
                    let stages = stage_map.map_or(0_usize, BTreeMap::len);
                    let active_enc = stage_map.map_or(0_u32, count_encrypted_slots_in_namespace);
                    let sagas = guard
                        .saga_records
                        .get(target_ns)
                        .map_or(0_usize, BTreeMap::len);
                    (active_enc, stages, sagas)
                }
                Some(None) => {
                    let stages = guard
                        .stage_records
                        .values()
                        .fold(0_usize, |acc, map| acc.saturating_add(map.len()));
                    let sagas = guard
                        .saga_records
                        .values()
                        .fold(0_usize, |acc, map| acc.saturating_add(map.len()));
                    (guard.active_encrypted_custody_slot_count, stages, sagas)
                }
            };
        IdempotencyStoreSubstituteSnapshot {
            declaration: self.declaration.clone(),
            confined_namespace: self.confined_namespace.clone(),
            active_state: guard.active_state,
            current_unix_millis: guard.current_unix_millis,
            active_encrypted_custody_slot_count,
            erased_encrypted_custody_slot_count: guard.erased_encrypted_custody_slot_count,
            stage_record_count,
            saga_record_count,
        }
    }
}

impl IdempotencyStoreSubstituteSubjectFactory {
    /// Validates `default_initial_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and a non-zero `32`-byte `WrappingKey`.
    pub fn try_new(
        params: IdempotencyStoreSubstituteSubjectFactoryConstructorParams,
    ) -> IdempotencyStoreSubstituteSubjectFactoryTryNewReturn {
        let nonzero_ts =
            validate_setup_inputs(params.default_initial_unix_millis, &params.wrapping_key)?;
        Ok(Self {
            declaration: params.declaration,
            default_initial_unix_millis: nonzero_ts,
            wrapping_key: params.wrapping_key,
        })
    }

    /// Borrows the validated [`IdempotencyStoreDeclaration`] shared across prepared subjects.
    #[must_use]
    pub const fn declaration(&self) -> &IdempotencyStoreDeclaration {
        &self.declaration
    }

    /// Returns the default initial virtual-clock Unix timestamp in milliseconds (`>= 1`).
    #[must_use]
    pub const fn default_initial_unix_millis(&self) -> u64 {
        self.default_initial_unix_millis.get()
    }

    /// Returns the default initial virtual-clock timestamp as [`NonZeroU64`].
    #[must_use]
    pub const fn default_initial_nonzero_unix_millis(&self) -> NonZeroU64 {
        self.default_initial_unix_millis
    }
}

impl IIdempotencyStoreContractSubjectFactory for IdempotencyStoreSubstituteSubjectFactory {
    fn prepare_registered_member(
        &self,
        _params: PrepareRegisteredMemberParams,
        _payload: PrepareRegisteredMemberPayload,
    ) -> PrepareRegisteredMemberReturn {
        let substitute =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: self.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: self.default_initial_nonzero_unix_millis(),
                confined_namespace: None,
            });
        Ok(IdempotencyStoreRegisteredMember {
            declaration: self.declaration.clone(),
            port: Arc::new(substitute),
        })
    }
}

impl IIdempotencyStorePortContractSubjectFactory for IdempotencyStoreSubstituteSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PreparePortContractSubjectParams,
        _payload: PreparePortContractSubjectPayload,
    ) -> PreparePortContractSubjectReturn {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Err(IdempotencyStoreError::from_pre_custody_receipt_refusal(
                PreCustodyReceiptRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    member_identifier: Some(self.declaration.identifier()),
                    receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                        ScopedReceiptFormRefusalParams {
                            target: OperationScopedReceiptSlot::Universal {
                                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                                rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                            },
                            declaration_error: Some(
                                IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
                            ),
                        },
                    ),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ));
        };
        let substitute =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: self.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
                confined_namespace: params.confined_namespace,
            });
        let clock_driver = Arc::new(substitute.clone());
        Ok(PreparedPortContractSubject {
            registered_member: IdempotencyStoreRegisteredMember {
                declaration: self.declaration.clone(),
                port: Arc::new(substitute),
            },
            current_unix_millis: nonzero_ts.get(),
            clock_driver,
        })
    }
}

impl IIdempotencyStorePortContractClock for IdempotencyStorePortSubstitute {
    fn advance_subject_clock(
        &self,
        params: AdvancePortContractClockParams,
        _payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        match self.advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: params.delta_millis,
            },
            AdvanceSubstituteClockPayload,
        ) {
            Ok(advanced) => Ok(advanced.current_unix_millis),
            Err(IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            }) => Err(IdempotencyStoreError::from_pre_custody_member(
                PreCustodyMemberErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    member_identifier: Some(self.declaration.identifier()),
                    source: Box::new(
                        IdempotencyStoreSubstituteMemberError::DeadlineArithmeticOverflow {
                            observed_at_unix_millis: current_unix_millis,
                            duration_millis: delta_millis,
                        },
                    ),
                    unconsumed_single_use_slots: Vec::new(),
                },
            )),
            Err(IdempotencyStoreSubstituteControlError::NamespaceScopeWideningForbidden {
                ..
            }) => Err(IdempotencyStoreError::from_pre_custody_member(
                PreCustodyMemberErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    member_identifier: Some(self.declaration.identifier()),
                    source: Box::new(
                        IdempotencyStoreSubstituteMemberError::AdapterPolicyRejected {
                            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                        },
                    ),
                    unconsumed_single_use_slots: Vec::new(),
                },
            )),
        }
    }
}
