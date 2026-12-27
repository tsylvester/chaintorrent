//! `test-support` builders and [`WindowsFirewallPortContractSubjectFactory`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use firewall_port::call::{FirewallRegisteredMember, FirewallRegisteredMemberParams};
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
    FirewallReconcileFingerprintContext, FirewallReconcileFingerprintContextConstructorParams,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, IdempotencyStorePlanParamsConstructorParams,
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, IIdempotencyStorePortContractClock,
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};

use crate::settings::{
    WindowsFirewallSettings, WindowsFirewallSettingsOverrides, build_windows_firewall_settings,
};

use super::interface::{
    WindowsFirewallAdapter, WindowsFirewallAdapterDeps, WindowsFirewallAdapterParams,
    WindowsFirewallAdapterPayload, WindowsFirewallAdapterReturn, WindowsFirewallAdapterState,
    lock_adapter_state,
};
use super::mock_backend::{SimulatedWindowsFirewallBackend, SimulatedWindowsFirewallMode};
use super::setup::build_adapter_with_backend;

/// Default non-zero initial Unix timestamp in milliseconds for test-support adapter builders (`1_700_000_000_000`).
pub const TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000;

/// Fieldless overrides struct for [`build_windows_firewall_adapter_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallAdapterDepsOverrides;

/// Builds [`WindowsFirewallAdapterDeps`] from a handed `idempotency_store` collaborator map.
#[must_use]
pub fn build_windows_firewall_adapter_deps(
    idempotency_store: IdempotencyStoreCallDeps,
    _overrides: WindowsFirewallAdapterDepsOverrides,
) -> WindowsFirewallAdapterDeps {
    WindowsFirewallAdapterDeps { idempotency_store }
}

/// Optional field overrides for [`build_windows_firewall_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallAdapterParamsOverrides {
    /// Optional validated [`WindowsFirewallSettings`].
    pub settings: Option<WindowsFirewallSettings>,
    /// Optional registered [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional holder-scoped [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional initial Unix timestamp in milliseconds.
    pub initial_unix_millis: Option<u64>,
}

/// Builds a valid default [`IdempotencyStorePlanParams`] admitting `StageLeasesAndOutcomes` and all four required firewall store operations.
#[must_use]
pub fn build_default_windows_firewall_store_plan_params() -> IdempotencyStorePlanParams {
    let namespace = match IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "adapter.firewall.windows".to_owned(),
    }) {
        Ok(ns) => ns,
        Err(_) => unreachable!("static default windows firewall namespace is valid"),
    };
    let timing_policy =
        match RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000,
            retention_duration_millis: 60_000,
        }) {
            Ok(policy) => policy,
            Err(_) => unreachable!("static default timing policy is valid"),
        };
    match IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
        namespace,
        timing_policy,
        admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
        admitted_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    }) {
        Ok(plan) => plan,
        Err(_) => unreachable!("static default windows firewall store plan params are valid"),
    }
}

/// Builds [`WindowsFirewallAdapterParams`] with valid defaults and optional overrides.
#[must_use]
pub fn build_windows_firewall_adapter_params(
    overrides: WindowsFirewallAdapterParamsOverrides,
) -> WindowsFirewallAdapterParams {
    WindowsFirewallAdapterParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_windows_firewall_settings(WindowsFirewallSettingsOverrides::default())
        }),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_windows_firewall_store_plan_params),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_windows_firewall_adapter_payload`].
#[derive(Clone, Default)]
pub struct WindowsFirewallAdapterPayloadOverrides {
    /// Optional validated [`FirewallReconcileFingerprintContext`].
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
}

/// Builds a valid default [`FirewallReconcileFingerprintContext`] for test-support adapter construction.
#[must_use]
pub fn build_default_windows_firewall_fingerprint_context() -> FirewallReconcileFingerprintContext {
    let secret = match SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x5A_u8; 32],
    }) {
        Ok(secret) => secret,
        Err(_) => unreachable!("static 32-byte test wrapping key is valid"),
    };
    match FirewallReconcileFingerprintContext::try_new(
        FirewallReconcileFingerprintContextConstructorParams {
            secret,
            digest_key: vec![0x33_u8; 32],
            customization: b"chaintorrent.winfw.test.v1".to_vec(),
        },
    ) {
        Ok(ctx) => ctx,
        Err(_) => unreachable!("static test fingerprint context is valid"),
    }
}

/// Builds [`WindowsFirewallAdapterPayload`] with valid defaults and optional overrides.
#[must_use]
pub fn build_windows_firewall_adapter_payload(
    overrides: WindowsFirewallAdapterPayloadOverrides,
) -> WindowsFirewallAdapterPayload {
    WindowsFirewallAdapterPayload {
        fingerprint_context: overrides
            .fingerprint_context
            .unwrap_or_else(build_default_windows_firewall_fingerprint_context),
    }
}

struct LockstepWindowsFirewallClock {
    store_substitute: IdempotencyStorePortSubstitute,
    adapter_state: Arc<Mutex<WindowsFirewallAdapterState>>,
}

impl IIdempotencyStorePortContractClock for LockstepWindowsFirewallClock {
    fn advance_subject_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        let updated_unix_millis = self
            .store_substitute
            .advance_subject_clock(params, payload)?;
        let mut guard = lock_adapter_state(&self.adapter_state);
        guard.current_unix_millis = updated_unix_millis;
        Ok(updated_unix_millis)
    }
}

/// [`IFirewallPortContractSubjectFactory`] driving `run_firewall_producer_contract`, `run_firewall_consumer_contract`, and `run_firewall_port_contract` against [`WindowsFirewallAdapter`] over [`IdempotencyStorePortSubstitute`].
#[derive(Clone)]
pub struct WindowsFirewallPortContractSubjectFactory {
    settings: WindowsFirewallSettings,
    store_declaration: IdempotencyStoreDeclaration,
    store_plan_params: IdempotencyStorePlanParams,
    fingerprint_context: FirewallReconcileFingerprintContext,
    store_factory: IdempotencyStoreSubstituteSubjectFactory,
}

impl WindowsFirewallPortContractSubjectFactory {
    /// Constructs a validated [`WindowsFirewallPortContractSubjectFactory`] for `settings`.
    #[must_use]
    pub fn new(settings: WindowsFirewallSettings) -> Self {
        let store_declaration = build_idempotency_store_declaration(Default::default());
        let store_plan_params = build_default_windows_firewall_store_plan_params();
        let fingerprint_context = build_default_windows_firewall_fingerprint_context();
        let wrapping_key = match SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
            },
            secret_bytes: vec![0x77_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES],
        }) {
            Ok(key) => key,
            Err(_) => unreachable!("static 32-byte store wrapping key is valid"),
        };
        let store_factory = match IdempotencyStoreSubstituteSubjectFactory::try_new(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
                declaration: store_declaration.clone(),
                default_initial_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
                wrapping_key,
            },
        ) {
            Ok(factory) => factory,
            Err(_) => unreachable!("static idempotency store substitute factory params are valid"),
        };
        Self {
            settings,
            store_declaration,
            store_plan_params,
            fingerprint_context,
            store_factory,
        }
    }
}

impl IFirewallPortContractSubjectFactory for WindowsFirewallPortContractSubjectFactory {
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
        let shared_rules = Arc::new(Mutex::new(BTreeMap::new()));
        let recovery_backend = Arc::new(SimulatedWindowsFirewallBackend {
            shared_rules: Arc::clone(&shared_rules),
            mode: Arc::new(Mutex::new(SimulatedWindowsFirewallMode::SubstituteState(
                FirewallSubstituteState::Healthy,
            ))),
        });
        let primary_backend = Arc::new(SimulatedWindowsFirewallBackend {
            shared_rules,
            mode: Arc::new(Mutex::new(SimulatedWindowsFirewallMode::SubstituteState(
                params.initial_state,
            ))),
        });
        let deps = WindowsFirewallAdapterDeps {
            idempotency_store: idempotency_store.clone(),
        };
        let adapter_params = WindowsFirewallAdapterParams {
            settings: self.settings.clone(),
            store_identifier,
            store_plan_params: self.store_plan_params.clone(),
            initial_unix_millis: nonzero_ts.get(),
        };
        let payload = WindowsFirewallAdapterPayload {
            fingerprint_context: self.fingerprint_context.clone(),
        };
        let recovery_adapter =
            match build_adapter_with_backend(&deps, adapter_params, payload, recovery_backend) {
                Ok(adapter) => adapter,
                Err(_) => {
                    return Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
                        FirewallPreEffectRefusalParams {
                            disposition: FirewallPreEffectDisposition::PreEffectFailure,
                            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                                slot: FirewallReceiptSlot::StagePlanParameters,
                            },
                            unconsumed_presence_nonce: None,
                        },
                    ))));
                }
            };
        let primary_adapter = WindowsFirewallAdapter {
            settings: recovery_adapter.settings.clone(),
            declaration: recovery_adapter.declaration.clone(),
            idempotency_store: recovery_adapter.idempotency_store.clone(),
            store_identifier: recovery_adapter.store_identifier,
            store_plan_params: recovery_adapter.store_plan_params.clone(),
            fingerprint_context: recovery_adapter.fingerprint_context.clone(),
            backend: primary_backend,
            state: Arc::clone(&recovery_adapter.state),
        };
        let clock_driver = Arc::new(LockstepWindowsFirewallClock {
            store_substitute,
            adapter_state: Arc::clone(&recovery_adapter.state),
        });
        let registered_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: primary_adapter.declaration.clone(),
            port: Arc::new(primary_adapter),
        });
        let recovery_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: recovery_adapter.declaration.clone(),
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

/// Helper alias ensuring [`WindowsFirewallAdapterReturn`] is reachable for contract tests.
pub type TestWindowsFirewallAdapterReturn = WindowsFirewallAdapterReturn;
