//! Module-private platform macOS Keychain backend implementation confining OS handles locally.

use credential_store_port::declaration::{
    CredentialStoreStagePlanParams, WrappingKeySlotId, WrappingKeyWidthClass,
};
use credential_store_port::port::CredentialStoreSlotObservation;
use protocol_products::deployment_identity::PrincipalId;

use crate::error::{MacosKeychainOsFailureKind, MacosKeychainSlotPreconditionKind};
use crate::settings::MacosKeychainAccessibilityPolicy;

#[cfg(any(test, feature = "test-support"))]
use super::interface::MacosKeychainSimulatedFault;
use super::interface::{BackendError, BackendMutationParams, IMacosKeychainBackend};

/// Platform macOS Keychain backend bound to admitted namespace, accessibility, user-presence, and non-synchronizable policy.
pub(super) struct PlatformMacosKeychainBackend {
    keystore_namespace: String,
    keychain_accessibility: MacosKeychainAccessibilityPolicy,
    require_user_presence_for_sensitive_access: bool,
    synchronizable: bool,
}

impl PlatformMacosKeychainBackend {
    pub(super) fn new(
        keystore_namespace: String,
        keychain_accessibility: MacosKeychainAccessibilityPolicy,
        require_user_presence_for_sensitive_access: bool,
        synchronizable: bool,
    ) -> Self {
        Self {
            keystore_namespace,
            keychain_accessibility,
            require_user_presence_for_sensitive_access,
            synchronizable,
        }
    }

    fn unavailable_error(&self, target_slot_id: Option<WrappingKeySlotId>) -> BackendError {
        let _ = (
            self.keystore_namespace.len(),
            self.keychain_accessibility.wire_code(),
            self.require_user_presence_for_sensitive_access,
            self.synchronizable,
        );
        BackendError::PreEffectOs {
            kind: MacosKeychainOsFailureKind::BackendUnavailable,
            os_status_code: None,
            target_slot_id,
        }
    }
}

impl IMacosKeychainBackend for PlatformMacosKeychainBackend {
    fn load_wrapping_key(
        &self,
        _holder_principal: &PrincipalId,
        target_slot_id: WrappingKeySlotId,
        _expected_width: WrappingKeyWidthClass,
    ) -> Result<Vec<u8>, BackendError> {
        Err(self.unavailable_error(Some(target_slot_id)))
    }

    fn apply_irreversible_mutation(
        &self,
        params: BackendMutationParams<'_>,
    ) -> Result<(), BackendError> {
        let target_slot_id = params.stage_plan_params.primary_target_slot_id();
        let consumes_key = params
            .stage_plan_params
            .operation_kind()
            .consumes_single_use_wrapping_key();
        if consumes_key && params.wrapping_key_bytes.is_none() {
            return Err(BackendError::SlotPrecondition {
                kind: MacosKeychainSlotPreconditionKind::MissingSingleUseWrappingKey,
                target_slot_id,
            });
        }
        if !consumes_key && params.wrapping_key_bytes.is_some() {
            return Err(BackendError::SlotPrecondition {
                kind: MacosKeychainSlotPreconditionKind::UnexpectedSingleUseWrappingKey,
                target_slot_id,
            });
        }
        let _ = (
            params.stage_key.issued_at_unix_millis(),
            params.fencing_token.sequence(),
        );
        Err(self.unavailable_error(Some(target_slot_id)))
    }

    fn inspect_slot(
        &self,
        _holder_principal: &PrincipalId,
        target_slot_id: WrappingKeySlotId,
    ) -> Result<CredentialStoreSlotObservation, BackendError> {
        Err(self.unavailable_error(Some(target_slot_id)))
    }

    fn is_primary_slot_already_applied(
        &self,
        _stage_plan_params: &CredentialStoreStagePlanParams,
        _active_fencing_token: boundary_wrappers::idempotency_primitives::FencingToken,
    ) -> bool {
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    fn set_simulated_fault(&self, _fault: MacosKeychainSimulatedFault) {}
}
