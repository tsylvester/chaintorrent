//! Validated [`super::FirewallSubstituteSubjectFactory`], [`super::IFirewallPortContractSubjectFactory`], and lockstep virtual-clock driver implementations for [`super`].

use std::collections::BTreeMap;
use std::future::ready;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStorePlanParams,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, IIdempotencyStorePortContractClock,
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteSetupError,
    IdempotencyStoreSubstituteState, IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};

use crate::call::{FirewallRegisteredMember, FirewallRegisteredMemberParams};
use crate::declaration::FirewallMemberDeclaration;
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use crate::reconcile::FirewallReconcileFingerprintContext;

use super::interface::{
    AdvanceFirewallSubstituteClockParams, AdvanceFirewallSubstituteClockPayload,
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallPortSubstitute,
    FirewallSubstituteSetupError, FirewallSubstituteState, FirewallSubstituteSubjectFactory,
    FirewallSubstituteSubjectFactoryConstructorParams,
    FirewallSubstituteSubjectFactoryTryNewReturn, IFirewallPortContractSubjectFactory,
    OverrideSubstituteHandleStateParams, OverrideSubstituteHandleStatePayload,
    PrepareFirewallContractSubjectFuture, PrepareFirewallContractSubjectParams,
    PrepareFirewallContractSubjectPayload, PreparedFirewallContractSubject,
};
use super::setup_and_control::{new_empty_firewall_state, validate_store_permissions};

fn validate_wrapping_key(wrapping_key: &SecretWrapper) -> Result<(), FirewallSubstituteSetupError> {
    let actual_form = wrapping_key.form_descriptor();
    let expected_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
    };
    if actual_form != expected_form {
        return Err(FirewallSubstituteSetupError::InvalidStoreWrappingKeyForm { actual_form });
    }
    let non_zero = wrapping_key
        .expose_secret_bytes()
        .iter()
        .fold(0_u8, |acc, &byte| acc | byte);
    if non_zero == 0_u8 {
        return Err(FirewallSubstituteSetupError::AllZeroStoreWrappingKey);
    }
    Ok(())
}

impl FirewallSubstituteSubjectFactory {
    /// Validates `default_initial_unix_millis >= 1`, store table/operation permissions, and a non-zero `32`-byte `WrappingKey`, sealing an [`IdempotencyStoreSubstituteSubjectFactory`].
    pub fn try_new(
        params: FirewallSubstituteSubjectFactoryConstructorParams,
    ) -> FirewallSubstituteSubjectFactoryTryNewReturn {
        let Some(nonzero_ts) = NonZeroU64::new(params.default_initial_unix_millis) else {
            return Err(FirewallSubstituteSetupError::ZeroInitialTimestamp);
        };
        validate_store_permissions(&params.store_declaration, &params.store_plan_params)?;
        validate_wrapping_key(&params.store_wrapping_key)?;
        let store_factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
                declaration: params.store_declaration.clone(),
                default_initial_unix_millis: nonzero_ts.get(),
                wrapping_key: params.store_wrapping_key.clone(),
            },
        )
        .map_err(|err| match err {
            IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp => {
                FirewallSubstituteSetupError::ZeroInitialTimestamp
            }
            IdempotencyStoreSubstituteSetupError::InvalidWrappingKeyForm { actual_form } => {
                FirewallSubstituteSetupError::InvalidStoreWrappingKeyForm { actual_form }
            }
            IdempotencyStoreSubstituteSetupError::AllZeroWrappingKeyMaterial => {
                FirewallSubstituteSetupError::AllZeroStoreWrappingKey
            }
        })?;
        Ok(Self {
            declaration: params.declaration,
            store_declaration: params.store_declaration,
            store_plan_params: params.store_plan_params,
            fingerprint_context: params.fingerprint_context,
            store_wrapping_key: params.store_wrapping_key,
            store_factory,
            default_initial_unix_millis: nonzero_ts,
        })
    }

    /// Borrows the validated [`FirewallMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &FirewallMemberDeclaration {
        &self.declaration
    }

    /// Borrows the validated [`IdempotencyStoreDeclaration`].
    #[must_use]
    pub const fn store_declaration(&self) -> &IdempotencyStoreDeclaration {
        &self.store_declaration
    }

    /// Borrows the holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn store_plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.store_plan_params
    }

    /// Borrows the validated [`FirewallReconcileFingerprintContext`].
    #[must_use]
    pub const fn fingerprint_context(&self) -> &FirewallReconcileFingerprintContext {
        &self.fingerprint_context
    }

    /// Returns the default initial virtual-clock Unix timestamp in milliseconds (`>= 1`).
    #[must_use]
    pub const fn default_initial_unix_millis(&self) -> u64 {
        self.default_initial_unix_millis.get()
    }

    /// Returns the default initial virtual-clock Unix timestamp as [`NonZeroU64`].
    #[must_use]
    pub const fn default_initial_nonzero_unix_millis(&self) -> NonZeroU64 {
        self.default_initial_unix_millis
    }
}

struct LockstepFirewallContractClock {
    store_substitute: IdempotencyStorePortSubstitute,
    firewall_substitute: FirewallPortSubstitute,
}

impl IIdempotencyStorePortContractClock for LockstepFirewallContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        let updated_unix_millis = self
            .store_substitute
            .advance_subject_clock(params, payload)?;
        let _ = self.firewall_substitute.advance_virtual_clock(
            AdvanceFirewallSubstituteClockParams {
                delta_millis: params.delta_millis,
            },
            AdvanceFirewallSubstituteClockPayload,
        );
        Ok(updated_unix_millis)
    }
}

impl IFirewallPortContractSubjectFactory for FirewallSubstituteSubjectFactory {
    fn prepare_firewall_contract_subject<'a>(
        &'a self,
        params: PrepareFirewallContractSubjectParams,
        _payload: PrepareFirewallContractSubjectPayload,
    ) -> PrepareFirewallContractSubjectFuture<'a> {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::StagePlanParameters,
                    },
                    unconsumed_presence_nonce: None,
                },
            ))));
        };
        let store_identifier = self.store_declaration.identifier();
        let store_substitute =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: self.store_factory.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
                confined_namespace: Some(self.store_plan_params.namespace().clone()),
            });
        let idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_identifier,
                IdempotencyStoreRegisteredMember {
                    declaration: self.store_declaration.clone(),
                    port: Arc::new(store_substitute.clone()),
                },
            )]),
        };
        let recovery_substitute = FirewallPortSubstitute {
            declaration: self.declaration.clone(),
            idempotency_store: idempotency_store.clone(),
            store_identifier,
            store_plan_params: self.store_plan_params.clone(),
            fingerprint_context: self.fingerprint_context.clone(),
            handle_state_override: None,
            shared_state: Arc::new(Mutex::new(new_empty_firewall_state(
                FirewallSubstituteState::Healthy,
                nonzero_ts.get(),
            ))),
        };
        let primary_substitute = recovery_substitute.with_handle_state_override(
            OverrideSubstituteHandleStateParams {
                state_override: Some(params.initial_state),
            },
            OverrideSubstituteHandleStatePayload,
        );
        let clock_driver = Arc::new(LockstepFirewallContractClock {
            store_substitute,
            firewall_substitute: recovery_substitute.clone(),
        });
        let registered_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: self.declaration.clone(),
            port: Arc::new(primary_substitute),
        });
        let recovery_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: self.declaration.clone(),
            port: Arc::new(recovery_substitute),
        });
        Box::pin(ready(Ok(PreparedFirewallContractSubject {
            registered_member,
            recovery_member,
            idempotency_store,
            store_identifier,
            store_plan_params: self.store_plan_params.clone(),
            fingerprint_context: self.fingerprint_context.clone(),
            current_unix_millis: nonzero_ts.get(),
            clock_driver,
        })))
    }
}
