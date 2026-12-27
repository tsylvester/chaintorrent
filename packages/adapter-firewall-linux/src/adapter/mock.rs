//! Test-support `Option`-override builders and production-typed standalone function mock [`mock_construct_linux_firewall_adapter`] for [`super`].

use std::fmt;
use std::sync::Arc;

use firewall_port::port_substitute::FirewallSubstituteState;
use firewall_port::reconcile::{
    FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    build_firewall_reconcile_fingerprint_context,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_plan_params,
};

use crate::declaration::{
    LinuxFirewallDeclaration, LinuxFirewallDeclarationConstructorParams,
    LinuxFirewallDeclarationOverrides, build_linux_firewall_declaration,
};
use crate::settings::{
    LinuxFirewallSettings, LinuxFirewallSettingsOverrides, build_linux_firewall_settings,
};

use super::backend::backend_to_kind;
use super::backend_in_memory::{InMemoryDriverMode, InMemoryLinuxFirewallDriver};
use super::interface::{
    LinuxFirewallAdapter, LinuxFirewallAdapterConstructDeps, LinuxFirewallAdapterConstructParams,
    LinuxFirewallAdapterConstructPayload, LinuxFirewallAdapterConstructorParams,
    LinuxFirewallAdapterReturn, LinuxFirewallAdapterSetupError,
};

const DEFAULT_ADAPTER_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

fn default_store_plan_params() -> IdempotencyStorePlanParams {
    build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
}

fn default_fingerprint_context() -> FirewallReconcileFingerprintContext {
    build_firewall_reconcile_fingerprint_context(
        FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
    )
}

/// Optional field overrides for [`build_linux_firewall_adapter_construct_deps`] (fieldless because `idempotency_store` is handed directly).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallAdapterConstructDepsOverrides {}

/// Builds [`LinuxFirewallAdapterConstructDeps`] from a handed [`IdempotencyStoreCallDeps`] collaborator.
#[must_use]
pub fn build_linux_firewall_adapter_construct_deps(
    idempotency_store: IdempotencyStoreCallDeps,
    _overrides: LinuxFirewallAdapterConstructDepsOverrides,
) -> LinuxFirewallAdapterConstructDeps {
    LinuxFirewallAdapterConstructDeps { idempotency_store }
}

/// Optional field overrides for [`build_linux_firewall_adapter_construct_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallAdapterConstructParamsOverrides {
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement initial Unix timestamp in milliseconds.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`LinuxFirewallAdapterConstructParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_adapter_construct_params(
    overrides: LinuxFirewallAdapterConstructParamsOverrides,
) -> LinuxFirewallAdapterConstructParams {
    LinuxFirewallAdapterConstructParams {
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(default_store_plan_params),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_ADAPTER_INITIAL_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_linux_firewall_adapter_construct_payload`].
#[derive(Clone, Default)]
pub struct LinuxFirewallAdapterConstructPayloadOverrides {
    /// Optional replacement [`LinuxFirewallSettings`].
    pub settings: Option<LinuxFirewallSettings>,
    /// Optional replacement [`FirewallReconcileFingerprintContext`].
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
}

impl fmt::Debug for LinuxFirewallAdapterConstructPayloadOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxFirewallAdapterConstructPayloadOverrides")
            .field("has_settings", &self.settings.is_some())
            .field(
                "has_fingerprint_context",
                &self.fingerprint_context.is_some(),
            )
            .finish()
    }
}

/// Builds valid [`LinuxFirewallAdapterConstructPayload`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_adapter_construct_payload(
    overrides: LinuxFirewallAdapterConstructPayloadOverrides,
) -> LinuxFirewallAdapterConstructPayload {
    LinuxFirewallAdapterConstructPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_linux_firewall_settings(LinuxFirewallSettingsOverrides::default())
        }),
        fingerprint_context: overrides
            .fingerprint_context
            .unwrap_or_else(default_fingerprint_context),
    }
}

/// Optional field overrides for [`build_linux_firewall_adapter_constructor_params`].
#[derive(Clone, Default)]
pub struct LinuxFirewallAdapterConstructorParamsOverrides {
    /// Optional replacement [`LinuxFirewallDeclaration`].
    pub declaration: Option<LinuxFirewallDeclaration>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement [`FirewallReconcileFingerprintContext`].
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
    /// Optional replacement initial Unix timestamp in milliseconds.
    pub initial_unix_millis: Option<u64>,
}

impl fmt::Debug for LinuxFirewallAdapterConstructorParamsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxFirewallAdapterConstructorParamsOverrides")
            .field("has_declaration", &self.declaration.is_some())
            .field("store_identifier", &self.store_identifier)
            .field("has_store_plan_params", &self.store_plan_params.is_some())
            .field(
                "has_fingerprint_context",
                &self.fingerprint_context.is_some(),
            )
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish()
    }
}

/// Builds valid [`LinuxFirewallAdapterConstructorParams`] from a handed [`IdempotencyStoreCallDeps`] collaborator and overrides.
#[must_use]
pub fn build_linux_firewall_adapter_constructor_params(
    idempotency_store: IdempotencyStoreCallDeps,
    overrides: LinuxFirewallAdapterConstructorParamsOverrides,
) -> LinuxFirewallAdapterConstructorParams {
    LinuxFirewallAdapterConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides::default())
        }),
        idempotency_store,
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(default_store_plan_params),
        fingerprint_context: overrides
            .fingerprint_context
            .unwrap_or_else(default_fingerprint_context),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_ADAPTER_INITIAL_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_linux_firewall_adapter`].
#[derive(Clone, Default)]
pub struct LinuxFirewallAdapterOverrides {
    /// Optional replacement [`LinuxFirewallDeclaration`].
    pub declaration: Option<LinuxFirewallDeclaration>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement [`FirewallReconcileFingerprintContext`].
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
    /// Optional replacement initial Unix timestamp in milliseconds.
    pub initial_unix_millis: Option<u64>,
}

impl fmt::Debug for LinuxFirewallAdapterOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxFirewallAdapterOverrides")
            .field("has_declaration", &self.declaration.is_some())
            .field("store_identifier", &self.store_identifier)
            .field("has_store_plan_params", &self.store_plan_params.is_some())
            .field(
                "has_fingerprint_context",
                &self.fingerprint_context.is_some(),
            )
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish()
    }
}

/// Builds a deterministic in-memory [`LinuxFirewallAdapter`] from a handed [`IdempotencyStoreCallDeps`] collaborator and overrides.
#[must_use]
pub fn build_linux_firewall_adapter(
    idempotency_store: IdempotencyStoreCallDeps,
    overrides: LinuxFirewallAdapterOverrides,
) -> LinuxFirewallAdapter {
    let params = build_linux_firewall_adapter_constructor_params(
        idempotency_store,
        LinuxFirewallAdapterConstructorParamsOverrides {
            declaration: overrides.declaration,
            store_identifier: overrides.store_identifier,
            store_plan_params: overrides.store_plan_params,
            fingerprint_context: overrides.fingerprint_context,
            initial_unix_millis: overrides.initial_unix_millis,
        },
    );
    let driver = Arc::new(InMemoryLinuxFirewallDriver::new(
        backend_to_kind(params.declaration.backend()),
        InMemoryDriverMode::Substitute(FirewallSubstituteState::Healthy),
    ));
    match LinuxFirewallAdapter::try_new_with_driver(params, driver) {
        Ok(adapter) => adapter,
        Err(_) => {
            unreachable!("build_linux_firewall_adapter received invalid test store collaborator")
        }
    }
}

/// Production-typed standalone function mock implementing [`super::ConstructLinuxFirewallAdapterFn`] backed by the deterministic in-memory Linux driver with zero call-recording state.
pub fn mock_construct_linux_firewall_adapter(
    deps: &LinuxFirewallAdapterConstructDeps,
    params: LinuxFirewallAdapterConstructParams,
    payload: LinuxFirewallAdapterConstructPayload,
) -> LinuxFirewallAdapterReturn {
    let declaration =
        LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams {
            settings: payload.settings,
        })
        .map_err(LinuxFirewallAdapterSetupError::Declaration)?;
    let driver = Arc::new(InMemoryLinuxFirewallDriver::new(
        backend_to_kind(declaration.backend()),
        InMemoryDriverMode::Substitute(FirewallSubstituteState::Healthy),
    ));
    LinuxFirewallAdapter::try_new_with_driver(
        LinuxFirewallAdapterConstructorParams {
            declaration,
            idempotency_store: deps.idempotency_store.clone(),
            store_identifier: params.store_identifier,
            store_plan_params: params.store_plan_params,
            fingerprint_context: payload.fingerprint_context,
            initial_unix_millis: params.initial_unix_millis,
        },
        driver,
    )
}
