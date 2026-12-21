//! Substitute and subject-factory constructors, non-secret collaborator accessors, least-authority scoping, state/clock/snapshot controls, and port-contract harness trait implementations for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclaration, IdempotencyStoreOperationKind,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload, SubstituteFromFactoryParams,
    build_advance_substitute_clock_payload,
};

use crate::call::PreSeededActiveSlotsMap;
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParams,
    CredentialStoreHolderScope, CredentialStoreOperationKind, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState,
};
use crate::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;

use super::identifiers_and_errors::lock_state;
use super::interface::{
    AdvanceCredentialStoreSubstituteClockParams, AdvanceCredentialStoreSubstituteClockPayload,
    AdvanceCredentialStoreSubstituteClockReturn, CredentialStorePortSubstitute,
    CredentialStorePortSubstituteConstructorParams, CredentialStorePortSubstituteTryNewReturn,
    CredentialStoreSubstituteClockAdvanced, CredentialStoreSubstituteControlError,
    CredentialStoreSubstituteFromFactoryParams, CredentialStoreSubstituteSetupError,
    CredentialStoreSubstituteSnapshot, CredentialStoreSubstituteState,
    CredentialStoreSubstituteStateTransitioned, InspectCredentialStoreSubstituteSnapshotParams,
    InspectCredentialStoreSubstituteSnapshotPayload, SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
    ScopeCredentialStoreSubstituteParams, ScopeCredentialStoreSubstitutePayload,
    ScopeCredentialStoreSubstituteReturn, TransitionCredentialStoreSubstituteStateParams,
    TransitionCredentialStoreSubstituteStatePayload,
};
use super::interface_substitute::{SubstituteKeystoreSlotRecord, SubstituteKeystoreState};
use super::sealing::seal_wrapping_key_bytes;

const REQUIRED_BACKING_STORE_OPERATIONS: [IdempotencyStoreOperationKind; 3] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

pub(super) fn validate_timestamp_and_seal_key(
    initial_unix_millis: u64,
    keystore_master_seal_key: &SecretWrapper,
) -> Result<NonZeroU64, CredentialStoreSubstituteSetupError> {
    let Some(nonzero_ts) = NonZeroU64::new(initial_unix_millis) else {
        return Err(CredentialStoreSubstituteSetupError::ZeroInitialTimestamp);
    };
    let actual_form = keystore_master_seal_key.form_descriptor();
    let expected_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
    };
    if actual_form != expected_form {
        return Err(CredentialStoreSubstituteSetupError::InvalidMasterSealKeyForm { actual_form });
    }
    let non_zero_acc = keystore_master_seal_key
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if non_zero_acc == 0_u8 {
        return Err(CredentialStoreSubstituteSetupError::AllZeroMasterSealKeyMaterial);
    }
    Ok(nonzero_ts)
}

pub(super) fn validate_outcome_version(
    declaration: &CredentialStoreDeclaration,
    record_version: SettlementOutcomeRecordVersion,
) -> Result<(), CredentialStoreSubstituteSetupError> {
    if declaration
        .supported_outcome_record_versions()
        .contains(&record_version)
    {
        Ok(())
    } else {
        Err(
            CredentialStoreSubstituteSetupError::UnsupportedOutcomeRecordVersion {
                identifier: declaration.identifier(),
                record_version,
            },
        )
    }
}

pub(super) fn validate_backing_idempotency_store(
    store_declaration: &IdempotencyStoreDeclaration,
    idempotency_store_params: &IdempotencyStoreCallParams,
    outcome_record_version: SettlementOutcomeRecordVersion,
) -> Result<(), CredentialStoreSubstituteSetupError> {
    if idempotency_store_params.identifier != store_declaration.identifier() {
        return Err(
            CredentialStoreSubstituteSetupError::IdempotencyStoreIdentifierDisagreement {
                requested_identifier: idempotency_store_params.identifier,
                declared_identifier: store_declaration.identifier(),
            },
        );
    }
    let admitted_ops = idempotency_store_params.plan_params.admitted_operations();
    for required_op in REQUIRED_BACKING_STORE_OPERATIONS {
        if !admitted_ops.contains(&required_op) {
            return Err(
                CredentialStoreSubstituteSetupError::MissingRequiredIdempotencyStoreOperation {
                    missing_operation: required_op,
                },
            );
        }
    }
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: outcome_record_version,
            output_slot: slot_declaration,
        });
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: IdempotencyScopeKind::StageExecution,
        custodied_input_slots: Vec::new(),
        expected_outcome_form,
    };
    let input_form = operation_slots.to_input_form();
    accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: store_declaration.clone(),
            plan_params: idempotency_store_params.plan_params.clone(),
        },
        IdempotencyStoreAcceptancePayload {
            input_form,
            operation_slots,
        },
    )
    .map(|_| ())
    .map_err(|refusal| {
        CredentialStoreSubstituteSetupError::IdempotencyStoreAcceptance(Box::new(refusal))
    })
}

fn new_empty_keystore_state(
    initial_state: CredentialStoreSubstituteState,
    initial_unix_millis: u64,
) -> SubstituteKeystoreState {
    SubstituteKeystoreState {
        active_state: initial_state,
        current_unix_millis: initial_unix_millis,
        active_sealed_key_count: 0_u32,
        erased_sealed_key_count: 0_u32,
        slots: BTreeMap::new(),
    }
}

fn build_scoped_declaration(
    base: &CredentialStoreDeclaration,
    confined_scope: &CredentialStoreHolderScope,
) -> CredentialStoreDeclaration {
    match CredentialStoreDeclaration::try_new(CredentialStoreDeclarationConstructorParams {
        identifier: base.identifier(),
        holder_scope: confined_scope.clone(),
        accepted_wrapping_key_widths: base.accepted_wrapping_key_widths().clone(),
        supported_operations: base.supported_operations().clone(),
        required_slot_relations: base.required_slot_relations().clone(),
        inner_selection_policy: base.inner_selection_policy(),
        performs_irreversible_effect: base.performs_irreversible_effect(),
        supported_finality_modes: base.supported_finality_modes().clone(),
        crash_repetition_policy: base.crash_repetition_policy(),
        can_raise_post_admission_refusal_or_failure: base
            .can_raise_post_admission_refusal_or_failure(),
        post_effect_refusal_capability: base.post_effect_refusal_capability(),
        supported_outcome_record_versions: base.supported_outcome_record_versions().clone(),
    }) {
        Ok(scoped) => scoped,
        Err(_) => base.clone(),
    }
}

pub(super) fn is_read_only_load_declaration(declaration: &CredentialStoreDeclaration) -> bool {
    let ops = declaration.supported_operations();
    ops.contains(&CredentialStoreOperationKind::LoadWrappingKey)
        && (!ops.contains(&CredentialStoreOperationKind::StoreWrappingKey)
            || !ops.contains(&CredentialStoreOperationKind::FinalizeWrappingKey))
}

impl CredentialStorePortSubstitute {
    /// Validates timestamp, non-zero `32`-byte master seal key, outcome record version, optional holder scope confinement, and backing `idempotency-store-port` wiring, then constructs an empty stateful substitute.
    pub fn try_new(
        params: CredentialStorePortSubstituteConstructorParams,
    ) -> CredentialStorePortSubstituteTryNewReturn {
        let nonzero_ts = validate_timestamp_and_seal_key(
            params.initial_unix_millis,
            &params.keystore_master_seal_key,
        )?;
        validate_outcome_version(&params.declaration, params.outcome_record_version)?;
        if let Some(ref confined) = params.confined_holder_scope {
            let declared = params.declaration.holder_scope();
            let unauthorized_principal_count = confined
                .authorized_principals()
                .difference(declared.authorized_principals())
                .count();
            if confined.keystore_namespace() != declared.keystore_namespace()
                || unauthorized_principal_count > 0_usize
            {
                return Err(
                    CredentialStoreSubstituteSetupError::ConfinedScopeExceedsDeclaration {
                        declared_namespace: declared.keystore_namespace().to_owned(),
                        confined_namespace: confined.keystore_namespace().to_owned(),
                        unauthorized_principal_count,
                    },
                );
            }
        }
        let store_snapshot = params.idempotency_store_substitute.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload,
        );
        validate_backing_idempotency_store(
            &store_snapshot.declaration,
            &params.idempotency_store_params,
            params.outcome_record_version,
        )?;
        Ok(Self {
            declaration: params.declaration,
            keystore_master_seal_key: params.keystore_master_seal_key,
            idempotency_store_substitute: params.idempotency_store_substitute,
            idempotency_store_params: params.idempotency_store_params,
            outcome_record_version: params.outcome_record_version,
            confined_holder_scope: params.confined_holder_scope,
            shared_state: Arc::new(Mutex::new(new_empty_keystore_state(
                params.initial_state,
                nonzero_ts.get(),
            ))),
        })
    }

    /// Constructs a fresh unconfined substitute infallibly from an already-validated [`super::CredentialStoreSubstituteSubjectFactory`] and `NonZeroU64` timestamp.
    #[must_use]
    pub fn from_subject_factory(params: CredentialStoreSubstituteFromFactoryParams) -> Self {
        let backing_store =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: params.factory.idempotency_store_factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: params.initial_unix_millis,
                confined_namespace: None,
            });
        Self {
            declaration: params.factory.declaration,
            keystore_master_seal_key: params.factory.keystore_master_seal_key,
            idempotency_store_substitute: backing_store,
            idempotency_store_params: params.factory.idempotency_store_params,
            outcome_record_version: params.factory.outcome_record_version,
            confined_holder_scope: None,
            shared_state: Arc::new(Mutex::new(new_empty_keystore_state(
                params.initial_state,
                params.initial_unix_millis.get(),
            ))),
        }
    }

    /// Borrows the base [`CredentialStoreDeclaration`] bound to this substitute.
    #[must_use]
    pub const fn declaration(&self) -> &CredentialStoreDeclaration {
        &self.declaration
    }

    /// Projects the effective [`CredentialStoreDeclaration`], applying `confined_holder_scope` when present.
    #[must_use]
    pub fn effective_declaration(&self) -> CredentialStoreDeclaration {
        match &self.confined_holder_scope {
            Some(confined) => build_scoped_declaration(&self.declaration, confined),
            None => self.declaration.clone(),
        }
    }

    /// Borrows the optional confining [`CredentialStoreHolderScope`] active on this handle.
    #[must_use]
    pub const fn confined_holder_scope(&self) -> Option<&CredentialStoreHolderScope> {
        self.confined_holder_scope.as_ref()
    }

    /// Borrows the backing [`IdempotencyStorePortSubstitute`] coordinating durable stage leases and outcomes.
    #[must_use]
    pub const fn idempotency_store_substitute(&self) -> &IdempotencyStorePortSubstitute {
        &self.idempotency_store_substitute
    }

    /// Builds an [`IdempotencyStoreCallDeps`] registering the backing store substitute under `idempotency_store_params.identifier` for direct handoff to `reconcile_credential_store`.
    #[must_use]
    pub fn idempotency_store_deps(&self) -> IdempotencyStoreCallDeps {
        let store_snap = self.idempotency_store_substitute.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload,
        );
        let registered = IdempotencyStoreRegisteredMember {
            declaration: store_snap.declaration,
            port: Arc::new(self.idempotency_store_substitute.clone()),
        };
        IdempotencyStoreCallDeps {
            members: BTreeMap::from([(self.idempotency_store_params.identifier, registered)]),
        }
    }

    /// Borrows the backing [`IdempotencyStoreCallParams`] configured for this substitute.
    #[must_use]
    pub const fn idempotency_store_params(&self) -> &IdempotencyStoreCallParams {
        &self.idempotency_store_params
    }

    /// Returns the additive [`SettlementOutcomeRecordVersion`] used when settling outcomes.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Derives a least-authority holder-scoped handle over the shared keystore and backing store while refusing namespace changes or principal widening.
    pub fn scope_to_holder(
        &self,
        params: ScopeCredentialStoreSubstituteParams,
        _payload: ScopeCredentialStoreSubstitutePayload,
    ) -> ScopeCredentialStoreSubstituteReturn {
        let active_scope = self
            .confined_holder_scope
            .as_ref()
            .unwrap_or_else(|| self.declaration.holder_scope());
        let unauthorized_principal_count = params
            .confined_holder_scope
            .authorized_principals()
            .difference(active_scope.authorized_principals())
            .count();
        if params.confined_holder_scope.keystore_namespace() != active_scope.keystore_namespace()
            || unauthorized_principal_count > 0_usize
        {
            return Err(
                CredentialStoreSubstituteControlError::HolderScopeWideningForbidden {
                    active_namespace: active_scope.keystore_namespace().to_owned(),
                    requested_namespace: params
                        .confined_holder_scope
                        .keystore_namespace()
                        .to_owned(),
                    unauthorized_principal_count,
                },
            );
        }
        Ok(Self {
            declaration: self.declaration.clone(),
            keystore_master_seal_key: self.keystore_master_seal_key.clone(),
            idempotency_store_substitute: self.idempotency_store_substitute.clone(),
            idempotency_store_params: self.idempotency_store_params.clone(),
            outcome_record_version: self.outcome_record_version,
            confined_holder_scope: Some(params.confined_holder_scope),
            shared_state: Arc::clone(&self.shared_state),
        })
    }

    /// Transitions the explicit outer-edge operational state atomically under the state mutex.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionCredentialStoreSubstituteStateParams,
        _payload: TransitionCredentialStoreSubstituteStatePayload,
    ) -> CredentialStoreSubstituteStateTransitioned {
        let mut guard = lock_state(&self.shared_state);
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        CredentialStoreSubstituteStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances both the backing `IdempotencyStorePortSubstitute` and this keystore substitute virtual clock atomically without holding nested locks or sleeping.
    pub fn advance_virtual_clock(
        &self,
        params: AdvanceCredentialStoreSubstituteClockParams,
        _payload: AdvanceCredentialStoreSubstituteClockPayload,
    ) -> AdvanceCredentialStoreSubstituteClockReturn {
        let (previous_unix_millis, updated_unix_millis) = {
            let guard = lock_state(&self.shared_state);
            let current = guard.current_unix_millis;
            let Some(updated) = current.checked_add(params.delta_millis) else {
                return Err(
                    CredentialStoreSubstituteControlError::VirtualClockOverflow {
                        current_unix_millis: current,
                        delta_millis: params.delta_millis,
                    },
                );
            };
            (current, updated)
        };

        let _backing_advanced = self
            .idempotency_store_substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
            )
            .map_err(CredentialStoreSubstituteControlError::BackingStoreClock)?;

        let mut guard = lock_state(&self.shared_state);
        guard.current_unix_millis = updated_unix_millis;
        Ok(CredentialStoreSubstituteClockAdvanced {
            previous_unix_millis,
            current_unix_millis: updated_unix_millis,
        })
    }

    /// Projects a secret-free diagnostic snapshot intersected with `effective_declaration().holder_scope().authorized_principals()` and optional `params.principal_filter`.
    #[must_use]
    pub fn inspect_snapshot(
        &self,
        params: InspectCredentialStoreSubstituteSnapshotParams,
        _payload: InspectCredentialStoreSubstituteSnapshotPayload,
    ) -> CredentialStoreSubstituteSnapshot {
        let effective = self.effective_declaration();
        let authorized = effective.holder_scope().authorized_principals();
        let guard = lock_state(&self.shared_state);
        let mut provisional_slot_count = 0_u32;
        let mut active_slot_count = 0_u32;
        let mut compensated_removed_slot_count = 0_u32;
        let mut retired_slot_count = 0_u32;
        let mut active_sealed_key_count = 0_u32;

        for (principal, principal_slots) in &guard.slots {
            if !authorized.contains(principal) {
                continue;
            }
            if let Some(ref filter) = params.principal_filter
                && filter != principal
            {
                continue;
            }
            for record in principal_slots.values() {
                match record.lifecycle_state {
                    WrappingKeySlotLifecycleState::Provisional => {
                        provisional_slot_count = provisional_slot_count.saturating_add(1_u32);
                    }
                    WrappingKeySlotLifecycleState::Active => {
                        active_slot_count = active_slot_count.saturating_add(1_u32);
                    }
                    WrappingKeySlotLifecycleState::CompensatedRemoved => {
                        compensated_removed_slot_count =
                            compensated_removed_slot_count.saturating_add(1_u32);
                    }
                    WrappingKeySlotLifecycleState::Retired => {
                        retired_slot_count = retired_slot_count.saturating_add(1_u32);
                    }
                }
                if record.sealed_material.is_some() {
                    active_sealed_key_count = active_sealed_key_count.saturating_add(1_u32);
                }
            }
        }

        CredentialStoreSubstituteSnapshot {
            identifier: self.declaration.identifier(),
            keystore_namespace: effective.holder_scope().keystore_namespace().to_owned(),
            active_state: guard.active_state,
            current_unix_millis: guard.current_unix_millis,
            provisional_slot_count,
            active_slot_count,
            compensated_removed_slot_count,
            retired_slot_count,
            active_sealed_key_count,
            erased_sealed_key_count: guard.erased_sealed_key_count,
        }
    }

    pub(super) fn seed_read_only_active_slots(&self) -> PreSeededActiveSlotsMap {
        let effective = self.effective_declaration();
        let mut seeded = PreSeededActiveSlotsMap::new();
        let namespace = effective.holder_scope().keystore_namespace();
        let mut guard = lock_state(&self.shared_state);

        for &width in effective.accepted_wrapping_key_widths() {
            let slot_fill = 0xD0_u8.saturating_add(width.tag());
            let Ok(slot_id) = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
                bytes: [slot_fill; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
            }) else {
                continue;
            };
            let key_fill = 0xA0_u8.saturating_add(width.tag());
            let mut key_bytes = vec![key_fill; width.declared_byte_length()];
            let mut inserted_any = false;
            for principal in effective.holder_scope().authorized_principals() {
                if let Ok(sealed) = seal_wrapping_key_bytes(
                    &self.keystore_master_seal_key,
                    namespace,
                    principal,
                    slot_id,
                    width,
                    &key_bytes,
                ) {
                    let principal_map = guard.slots.entry(principal.clone()).or_default();
                    let _ = principal_map.insert(
                        slot_id,
                        SubstituteKeystoreSlotRecord {
                            wrapping_key_width: width,
                            lifecycle_state: WrappingKeySlotLifecycleState::Active,
                            recorded_fencing_token: Some(FencingToken::initial()),
                            owner_stage_key: None,
                            sealed_material: Some(sealed),
                        },
                    );
                    guard.active_sealed_key_count =
                        guard.active_sealed_key_count.saturating_add(1_u32);
                    inserted_any = true;
                }
            }
            key_bytes.fill(0_u8);
            if inserted_any {
                let _ = seeded.insert(width, slot_id);
            }
        }
        seeded
    }
}
