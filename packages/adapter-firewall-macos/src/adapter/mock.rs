//! Reusable `test-support` builders and [`MacosFirewallContractSubjectFactory`] implementing [`IFirewallPortContractSubjectFactory`] over a private deterministic in-memory macOS backend harness for [`super`].

use std::collections::BTreeMap;
use std::future::ready;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use firewall_port::call::{FirewallRegisteredMember, FirewallRegisteredMemberParams};
use firewall_port::declaration::{FirewallIdentifier, FirewallPortRange};
use firewall_port::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use firewall_port::port_substitute::{
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallSubstituteState,
    IFirewallPortContractSubjectFactory, PrepareFirewallContractSubjectFuture,
    PrepareFirewallContractSubjectParams, PrepareFirewallContractSubjectPayload,
    PreparedFirewallContractSubject,
};
use firewall_port::reconcile::{
    FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    build_firewall_reconcile_fingerprint_context,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStorePlanParams, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_declaration, build_idempotency_store_plan_params,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, IIdempotencyStorePortContractClock,
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};

use crate::declaration::{
    DeclareMacosFirewallMemberDeps, DeclareMacosFirewallMemberParams,
    DeclareMacosFirewallMemberPayload, MACOS_FIREWALL_DECLARATION_IDENTIFIER,
    declare_macos_firewall_member,
};
use crate::settings::{
    DEFAULT_MACOS_CALL_DEADLINE_MILLIS, DEFAULT_MACOS_ENVELOPE_END_PORT,
    DEFAULT_MACOS_ENVELOPE_START_PORT, DEFAULT_MACOS_RETRY_ATTEMPTS, MacosFirewallBackendMode,
    MacosFirewallSettings, MacosFirewallSettingsOverrides, build_macos_firewall_settings,
};

use super::interface::{
    InMemoryMacosBackendState, MacosFirewallAdapter, MacosFirewallAdapterConstructorParams,
    MacosFirewallAdapterHealthSnapshot, MacosFirewallAdapterHealthState, MacosFirewallAdapterState,
    MacosHarnessBehavior,
};

const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

fn default_store_wrapping_key() -> SecretWrapper {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0xA5_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES],
    })
    .unwrap_or_else(|_| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0xA5_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES]),
        })
    })
}

fn build_default_store_deps(
    store_declaration: &IdempotencyStoreDeclaration,
    store_plan_params: &IdempotencyStorePlanParams,
    initial_unix_millis: u64,
) -> (IdempotencyStorePortSubstitute, IdempotencyStoreCallDeps) {
    let nonzero_ts = NonZeroU64::new(initial_unix_millis).unwrap_or(NonZeroU64::MIN);
    let wrapping_key = default_store_wrapping_key();
    let store_factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
            declaration: store_declaration.clone(),
            default_initial_unix_millis: nonzero_ts.get(),
            wrapping_key,
        },
    )
    .ok();
    let store_substitute = match store_factory {
        Some(factory) => {
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory,
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
                confined_namespace: Some(store_plan_params.namespace().clone()),
            })
        }
        None => {
            let fallback_factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
                IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
                    declaration: build_idempotency_store_declaration(
                        IdempotencyStoreDeclarationOverrides::default(),
                    ),
                    default_initial_unix_millis: DEFAULT_INITIAL_UNIX_MILLIS,
                    wrapping_key: default_store_wrapping_key(),
                },
            );
            match fallback_factory {
                Ok(factory) => IdempotencyStorePortSubstitute::from_subject_factory(
                    SubstituteFromFactoryParams {
                        factory,
                        initial_state: IdempotencyStoreSubstituteState::Healthy,
                        initial_unix_millis: nonzero_ts,
                        confined_namespace: Some(store_plan_params.namespace().clone()),
                    },
                ),
                Err(_) => unreachable!("validated default store factory always constructs"),
            }
        }
    };
    let deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            store_declaration.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: store_declaration.clone(),
                port: Arc::new(store_substitute.clone()),
            },
        )]),
    };
    (store_substitute, deps)
}

/// Optional field overrides for [`build_macos_firewall_adapter_constructor_params`].
#[derive(Clone, Default)]
pub struct MacosFirewallAdapterConstructorParamsOverrides {
    /// Optional validated [`MacosFirewallSettings`] override.
    pub settings: Option<MacosFirewallSettings>,
    /// Optional durable `idempotency-store-port` collaborator registry override.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional selected durable store identifier override.
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional durable store plan parameters override.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional `KMAC256` fingerprinting context override.
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
    /// Optional initial monotonic logical call-start timestamp override.
    pub initial_call_started_at_unix_millis: Option<u64>,
}

/// Builds a valid [`MacosFirewallAdapterConstructorParams`] backed by a fresh `IdempotencyStorePortSubstitute`.
#[must_use]
pub fn build_macos_firewall_adapter_constructor_params(
    overrides: MacosFirewallAdapterConstructorParamsOverrides,
) -> MacosFirewallAdapterConstructorParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_macos_firewall_settings(MacosFirewallSettingsOverrides::default())
    });
    let initial_ts = overrides
        .initial_call_started_at_unix_millis
        .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS);
    let store_declaration =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let store_identifier = overrides
        .store_identifier
        .unwrap_or_else(|| store_declaration.identifier());
    let store_plan_params = overrides.store_plan_params.unwrap_or_else(|| {
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
    });
    let idempotency_store = overrides.idempotency_store.unwrap_or_else(|| {
        let (_sub, deps) =
            build_default_store_deps(&store_declaration, &store_plan_params, initial_ts);
        deps
    });
    let fingerprint_context = overrides.fingerprint_context.unwrap_or_else(|| {
        build_firewall_reconcile_fingerprint_context(
            FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
        )
    });
    MacosFirewallAdapterConstructorParams {
        settings,
        idempotency_store,
        store_identifier,
        store_plan_params,
        fingerprint_context,
        initial_call_started_at_unix_millis: initial_ts,
    }
}

/// Optional field overrides for [`build_macos_firewall_adapter_health_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosFirewallAdapterHealthSnapshotOverrides {
    /// Optional platform identifier override.
    pub platform: Option<FirewallIdentifier>,
    /// Optional backend mode override.
    pub backend_mode: Option<MacosFirewallBackendMode>,
    /// Optional live health state override.
    pub health_state: Option<MacosFirewallAdapterHealthState>,
    /// Optional admitted port envelope override.
    pub admitted_port_envelope: Option<FirewallPortRange>,
    /// Optional per-call deadline override in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional max retry attempts override.
    pub max_retry_attempts: Option<u8>,
}

/// Builds a valid [`MacosFirewallAdapterHealthSnapshot`] from fail-closed defaults and caller overrides.
#[must_use]
pub fn build_macos_firewall_adapter_health_snapshot(
    overrides: MacosFirewallAdapterHealthSnapshotOverrides,
) -> MacosFirewallAdapterHealthSnapshot {
    let admitted_port_envelope = overrides.admitted_port_envelope.unwrap_or_else(|| {
        firewall_port::declaration::build_firewall_port_range(
            firewall_port::declaration::FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(DEFAULT_MACOS_ENVELOPE_START_PORT),
                end_port: Some(DEFAULT_MACOS_ENVELOPE_END_PORT),
            },
        )
    });
    MacosFirewallAdapterHealthSnapshot {
        platform: overrides
            .platform
            .unwrap_or(MACOS_FIREWALL_DECLARATION_IDENTIFIER),
        backend_mode: overrides
            .backend_mode
            .unwrap_or(MacosFirewallBackendMode::ApplicationFirewallOnly),
        health_state: overrides
            .health_state
            .unwrap_or(MacosFirewallAdapterHealthState::Ready),
        admitted_port_envelope,
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_MACOS_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MACOS_RETRY_ATTEMPTS),
    }
}

/// Optional field overrides for [`build_macos_firewall_adapter`].
#[derive(Clone, Default)]
pub struct MacosFirewallAdapterOverrides {
    /// Optional validated [`MacosFirewallSettings`] override.
    pub settings: Option<MacosFirewallSettings>,
    /// Optional durable `idempotency-store-port` collaborator registry override.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional selected durable store identifier override.
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional durable store plan parameters override.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional `KMAC256` fingerprinting context override.
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
    /// Optional initial monotonic logical call-start timestamp override.
    pub initial_call_started_at_unix_millis: Option<u64>,
}

/// Builds a validated [`MacosFirewallAdapter`] backed by the private deterministic in-memory macOS firewall harness.
#[must_use]
pub fn build_macos_firewall_adapter(
    overrides: MacosFirewallAdapterOverrides,
) -> MacosFirewallAdapter {
    let params = build_macos_firewall_adapter_constructor_params(
        MacosFirewallAdapterConstructorParamsOverrides {
            settings: overrides.settings,
            idempotency_store: overrides.idempotency_store,
            store_identifier: overrides.store_identifier,
            store_plan_params: overrides.store_plan_params,
            fingerprint_context: overrides.fingerprint_context,
            initial_call_started_at_unix_millis: overrides.initial_call_started_at_unix_millis,
        },
    );
    let declaration = declare_macos_firewall_member(
        &DeclareMacosFirewallMemberDeps {},
        DeclareMacosFirewallMemberParams {},
        DeclareMacosFirewallMemberPayload {
            settings: params.settings.clone(),
        },
    )
    .unwrap_or_else(|_| {
        crate::declaration::build_macos_firewall_member_declaration(
            MacosFirewallSettingsOverrides::default(),
        )
    });
    let state = MacosFirewallAdapterState {
        staged_specs: BTreeMap::new(),
        staged_presence_forms: BTreeMap::new(),
        health_state: MacosFirewallAdapterHealthState::Ready,
        current_call_started_at_unix_millis: params.initial_call_started_at_unix_millis,
        in_memory_backend: Some(InMemoryMacosBackendState {
            behavior: MacosHarnessBehavior::Healthy,
            host_rules: BTreeMap::new(),
            observed_pf_tags: Vec::new(),
        }),
    };
    MacosFirewallAdapter {
        settings: params.settings,
        declaration,
        idempotency_store: params.idempotency_store,
        store_identifier: params.store_identifier,
        store_plan_params: params.store_plan_params,
        fingerprint_context: params.fingerprint_context,
        shared_state: Arc::new(Mutex::new(state)),
        handle_behavior_override: None,
    }
}

#[cfg(test)]
pub(super) fn set_adapter_harness_behavior(
    adapter: &MacosFirewallAdapter,
    behavior: MacosHarnessBehavior,
) {
    let mut guard = adapter
        .shared_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(backend) = guard.in_memory_backend.as_mut() {
        backend.behavior = behavior;
    }
}

pub(crate) fn advance_adapter_logical_clock(
    adapter: &MacosFirewallAdapter,
    delta_millis: u64,
) -> u64 {
    let mut guard = adapter
        .shared_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.current_call_started_at_unix_millis = guard
        .current_call_started_at_unix_millis
        .saturating_add(delta_millis);
    guard.current_call_started_at_unix_millis
}

#[cfg(test)]
pub(super) fn observed_pf_tags_for_adapter(adapter: &MacosFirewallAdapter) -> Vec<String> {
    let guard = adapter
        .shared_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .in_memory_backend
        .as_ref()
        .map_or_else(Vec::new, |b| b.observed_pf_tags.clone())
}

const fn map_substitute_state_to_harness_behavior(
    state: FirewallSubstituteState,
) -> MacosHarnessBehavior {
    match state {
        FirewallSubstituteState::Healthy => MacosHarnessBehavior::Healthy,
        FirewallSubstituteState::PortMappingGatewayUnavailable => {
            MacosHarnessBehavior::PortMappingUnavailable
        }
        FirewallSubstituteState::PrivilegeRefused => MacosHarnessBehavior::PrivilegeRequired,
        FirewallSubstituteState::InteractiveConsentDeclined => MacosHarnessBehavior::ConsentDenied,
        FirewallSubstituteState::FirewallDaemonUnavailable => {
            MacosHarnessBehavior::AnchorUnavailable
        }
        FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation => {
            MacosHarnessBehavior::AmbiguousAfterLeaseBeforeMutation
        }
        FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement => {
            MacosHarnessBehavior::AmbiguousAfterHostMutationBeforeSettlement
        }
        FirewallSubstituteState::PostEffectRollbackFailed => {
            MacosHarnessBehavior::PostEffectRollbackFailed
        }
    }
}

struct LockstepMacosContractClock {
    store_substitute: IdempotencyStorePortSubstitute,
    adapter: MacosFirewallAdapter,
}

impl IIdempotencyStorePortContractClock for LockstepMacosContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        let updated = self
            .store_substitute
            .advance_subject_clock(params, payload)?;
        let _ = advance_adapter_logical_clock(&self.adapter, params.delta_millis);
        Ok(updated)
    }
}

/// Optional overrides for [`build_macos_firewall_contract_subject_factory`].
#[derive(Clone, Default)]
pub struct MacosFirewallContractSubjectFactoryOverrides {
    /// Optional validated [`MacosFirewallSettings`] override.
    pub settings: Option<MacosFirewallSettings>,
    /// Optional durable store declaration override.
    pub store_declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional durable store plan parameters override.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional `KMAC256` fingerprinting context override.
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
}

/// Subject factory implementing [`IFirewallPortContractSubjectFactory`] for `firewall-port` port-contract verification of [`MacosFirewallAdapter`].
#[derive(Clone)]
pub struct MacosFirewallContractSubjectFactory {
    settings: MacosFirewallSettings,
    store_declaration: IdempotencyStoreDeclaration,
    store_plan_params: IdempotencyStorePlanParams,
    fingerprint_context: FirewallReconcileFingerprintContext,
}

impl MacosFirewallContractSubjectFactory {
    /// Constructs a [`MacosFirewallContractSubjectFactory`] from validated settings, store declaration/plan, and fingerprinting context.
    #[must_use]
    pub fn new(
        settings: MacosFirewallSettings,
        store_declaration: IdempotencyStoreDeclaration,
        store_plan_params: IdempotencyStorePlanParams,
        fingerprint_context: FirewallReconcileFingerprintContext,
    ) -> Self {
        Self {
            settings,
            store_declaration,
            store_plan_params,
            fingerprint_context,
        }
    }
}

/// Builds a [`MacosFirewallContractSubjectFactory`] from fail-closed defaults and caller overrides.
#[must_use]
pub fn build_macos_firewall_contract_subject_factory(
    overrides: MacosFirewallContractSubjectFactoryOverrides,
) -> MacosFirewallContractSubjectFactory {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_macos_firewall_settings(MacosFirewallSettingsOverrides::default())
    });
    let store_declaration = overrides.store_declaration.unwrap_or_else(|| {
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default())
    });
    let store_plan_params = overrides.store_plan_params.unwrap_or_else(|| {
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
    });
    let fingerprint_context = overrides.fingerprint_context.unwrap_or_else(|| {
        build_firewall_reconcile_fingerprint_context(
            FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
        )
    });
    MacosFirewallContractSubjectFactory::new(
        settings,
        store_declaration,
        store_plan_params,
        fingerprint_context,
    )
}

impl IFirewallPortContractSubjectFactory for MacosFirewallContractSubjectFactory {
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
        let (store_substitute, idempotency_store) = build_default_store_deps(
            &self.store_declaration,
            &self.store_plan_params,
            nonzero_ts.get(),
        );
        let store_identifier = self.store_declaration.identifier();
        let recovery_adapter = build_macos_firewall_adapter(MacosFirewallAdapterOverrides {
            settings: Some(self.settings.clone()),
            idempotency_store: Some(idempotency_store.clone()),
            store_identifier: Some(store_identifier),
            store_plan_params: Some(self.store_plan_params.clone()),
            fingerprint_context: Some(self.fingerprint_context.clone()),
            initial_call_started_at_unix_millis: Some(nonzero_ts.get()),
        });
        let mut primary_adapter = recovery_adapter.clone();
        primary_adapter.handle_behavior_override = Some(map_substitute_state_to_harness_behavior(
            params.initial_state,
        ));
        let declaration = recovery_adapter.declaration.clone();
        let clock_driver = Arc::new(LockstepMacosContractClock {
            store_substitute,
            adapter: recovery_adapter.clone(),
        });
        let registered_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: declaration.clone(),
            port: Arc::new(primary_adapter),
        });
        let recovery_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration,
            port: Arc::new(recovery_adapter),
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
