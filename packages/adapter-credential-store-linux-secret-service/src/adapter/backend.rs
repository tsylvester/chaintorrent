//! Private Linux Secret Service D-Bus and kernel-keyring storage backend handle for [`super`], delegating `KMAC256` sealing to [`super::backend_seal`] and slot-lifecycle transitions to [`super::backend_lifecycle`].

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
#[cfg(test)]
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use credential_store_port::declaration::{
    CredentialStoreStagePlanParams, WrappingKeySlotId, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use credential_store_port::port::{CredentialStoreObservedSlot, CredentialStoreSlotObservation};
use protocol_products::deployment_identity::PrincipalId;

use crate::error::{LinuxSecretServiceBackendFailureKind, LinuxSecretServicePreEffectCause};
use crate::settings::{LinuxSecretServiceBackendMode, LinuxSecretServiceSettings};

use super::backend_lifecycle::{
    LinuxSecretServiceBackendState, apply_irreversible_mutation_locked,
};
use super::backend_seal::{
    SealedSlotMaterial, new_domain_key_secret, seal_slot_material, unseal_slot_material,
};

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InjectedBackendFault {
    Failure(LinuxSecretServiceBackendFailureKind),
    Delay(Duration),
}

#[derive(Clone)]
pub(super) struct LinuxSecretServiceBackendHandle {
    scope_prefix: String,
    domain_key_secret: SecretWrapper,
    state: Arc<Mutex<LinuxSecretServiceBackendState>>,
}

pub(super) enum BackendSlotOpError {
    PreEffectCause(LinuxSecretServicePreEffectCause),
    BackendFailure(LinuxSecretServiceBackendFailureKind),
}

pub(super) fn is_retryable_backend_failure(kind: LinuxSecretServiceBackendFailureKind) -> bool {
    matches!(
        kind,
        LinuxSecretServiceBackendFailureKind::SessionBusUnavailable
            | LinuxSecretServiceBackendFailureKind::ProtocolTransportError
    )
}

fn lock_state(
    mutex: &Mutex<LinuxSecretServiceBackendState>,
) -> MutexGuard<'_, LinuxSecretServiceBackendState> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl LinuxSecretServiceBackendHandle {
    pub(super) fn new_for_settings(settings: &LinuxSecretServiceSettings) -> Option<Self> {
        let scope_prefix = match settings.backend_mode() {
            LinuxSecretServiceBackendMode::DbusSecretService => format!(
                "/org/freedesktop/secrets/collection/{}|{}",
                settings.collection_label(),
                settings.keystore_namespace()
            ),
            LinuxSecretServiceBackendMode::KernelKeyringFallback => format!(
                "keyring:chaintorrent:{}:{}",
                settings.keystore_namespace(),
                settings.collection_label()
            ),
        };
        let domain_key_secret = new_domain_key_secret()?;
        Some(Self {
            scope_prefix,
            domain_key_secret,
            state: Arc::new(Mutex::new(LinuxSecretServiceBackendState {
                slots: BTreeMap::new(),
                #[cfg(test)]
                injected_faults: VecDeque::new(),
            })),
        })
    }

    pub(super) const fn domain_key_secret(&self) -> &SecretWrapper {
        &self.domain_key_secret
    }

    #[cfg(test)]
    pub(super) fn push_test_fault(&self, fault: InjectedBackendFault) {
        let mut guard = lock_state(&self.state);
        guard.injected_faults.push_back(fault);
    }

    #[cfg(test)]
    pub(super) fn pop_test_fault(&self) -> Option<InjectedBackendFault> {
        let mut guard = lock_state(&self.state);
        guard.injected_faults.pop_front()
    }

    pub(super) fn seal_material(
        &self,
        principal: &PrincipalId,
        slot_id: WrappingKeySlotId,
        width: WrappingKeyWidthClass,
        plaintext: &[u8],
    ) -> Result<SealedSlotMaterial, LinuxSecretServiceBackendFailureKind> {
        seal_slot_material(
            &self.scope_prefix,
            &self.domain_key_secret,
            principal,
            slot_id,
            width,
            plaintext,
        )
    }

    pub(super) fn observe_slot(
        &self,
        principal: &PrincipalId,
        slot_id: WrappingKeySlotId,
    ) -> CredentialStoreSlotObservation {
        let guard = lock_state(&self.state);
        match guard.slots.get(principal).and_then(|map| map.get(&slot_id)) {
            None => CredentialStoreSlotObservation::Absent,
            Some(record) => CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
                wrapping_key_width: record.wrapping_key_width,
                lifecycle_state: record.lifecycle_state,
                recorded_fencing_token: record.recorded_fencing_token,
            }),
        }
    }

    pub(super) fn is_primary_slot_already_applied(
        &self,
        plan_params: &CredentialStoreStagePlanParams,
        active_fencing_token: FencingToken,
    ) -> bool {
        let guard = lock_state(&self.state);
        let principal = plan_params.holder_principal();
        let slot_id = plan_params.primary_target_slot_id();
        let expected_width = plan_params.expected_width();
        let expected_state = plan_params.operation_kind().resulting_slot_state();
        match guard.slots.get(principal).and_then(|map| map.get(&slot_id)) {
            Some(record) => {
                record.wrapping_key_width == expected_width
                    && record.lifecycle_state == expected_state
                    && record
                        .recorded_fencing_token
                        .is_none_or(|recorded| recorded <= active_fencing_token)
            }
            None => false,
        }
    }

    pub(super) fn load_active_slot(
        &self,
        principal: &PrincipalId,
        slot_id: WrappingKeySlotId,
        expected_width: WrappingKeyWidthClass,
    ) -> Result<SecretWrapper, BackendSlotOpError> {
        let sealed_clone = {
            let guard = lock_state(&self.state);
            let Some(record) = guard.slots.get(principal).and_then(|map| map.get(&slot_id)) else {
                return Err(BackendSlotOpError::BackendFailure(
                    LinuxSecretServiceBackendFailureKind::SlotNotFound,
                ));
            };
            if record.lifecycle_state != WrappingKeySlotLifecycleState::Active {
                return Err(BackendSlotOpError::PreEffectCause(
                    LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                        slot_id,
                        expected_state: Some(WrappingKeySlotLifecycleState::Active),
                        observed_state: Some(record.lifecycle_state),
                        fencing_token: record.recorded_fencing_token,
                    },
                ));
            }
            if record.wrapping_key_width != expected_width {
                return Err(BackendSlotOpError::PreEffectCause(
                    LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                        width_class: Some(record.wrapping_key_width),
                    },
                ));
            }
            let Some(sealed) = record.sealed_material.as_ref() else {
                return Err(BackendSlotOpError::BackendFailure(
                    LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
                ));
            };
            sealed.clone_sealed()
        };
        let result = unseal_slot_material(
            &self.scope_prefix,
            &self.domain_key_secret,
            principal,
            slot_id,
            expected_width,
            &sealed_clone,
        )
        .map_err(BackendSlotOpError::BackendFailure);
        drop(sealed_clone);
        result
    }

    pub(super) fn apply_irreversible_mutation(
        &self,
        plan_params: &CredentialStoreStagePlanParams,
        stage_key: ExecutionStageIdempotencyKey,
        fencing_token: FencingToken,
        prepared_sealed: Option<SealedSlotMaterial>,
    ) -> Result<(), BackendSlotOpError> {
        let mut guard = lock_state(&self.state);
        apply_irreversible_mutation_locked(
            &mut guard,
            plan_params,
            stage_key,
            fencing_token,
            prepared_sealed,
        )
    }
}
