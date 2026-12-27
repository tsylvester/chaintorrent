//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::declaration::{
    DeclareLinuxSecretServicePayloadOverrides, PRIMARY_OUTCOME_RECORD_VERSION,
    build_linux_secret_service_declaration,
};
use crate::settings::{
    DEFAULT_KEYSTORE_NAMESPACE, LinuxSecretServiceSettings,
    LinuxSecretServiceSettingsConstructorParamsOverrides, build_linux_secret_service_settings,
};

use super::interface::{
    LinuxSecretServiceAdapter, LinuxSecretServiceAdapterConstructorParams,
    ScopeLinuxSecretServiceAdapterParams, ScopeLinuxSecretServiceAdapterPayload,
};

/// Optional field overrides for [`build_linux_secret_service_adapter_constructor_params`] and [`build_linux_secret_service_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxSecretServiceAdapterConstructorParamsOverrides {
    /// Optional replacement validated [`LinuxSecretServiceSettings`].
    pub settings: Option<LinuxSecretServiceSettings>,
    /// Optional replacement validated [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement holder-scoped [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

fn default_idempotency_store_params(
    idempotency_store_deps: &IdempotencyStoreCallDeps,
) -> IdempotencyStoreCallParams {
    let identifier = idempotency_store_deps
        .members
        .keys()
        .next()
        .copied()
        .unwrap_or(IdempotencyStoreIdentifier::Redb);
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "adapter.linux_secret_service.default".to_owned(),
    })
    .expect("default idempotency namespace satisfies IdempotencyNamespace invariants");
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000,
            retention_duration_millis: 60_000,
        })
        .expect("default timing policy satisfies RetentionAndLeasePolicy invariants");
    IdempotencyStoreCallParams {
        identifier,
        plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace,
            timing_policy,
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        }),
    }
}

/// Builds valid [`LinuxSecretServiceAdapterConstructorParams`] pairing handed `idempotency_store_deps` with aligned settings, declaration, and store parameters.
#[must_use]
pub fn build_linux_secret_service_adapter_constructor_params(
    idempotency_store_deps: IdempotencyStoreCallDeps,
    overrides: LinuxSecretServiceAdapterConstructorParamsOverrides,
) -> LinuxSecretServiceAdapterConstructorParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_linux_secret_service_settings(
            LinuxSecretServiceSettingsConstructorParamsOverrides::default(),
        )
    });
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_linux_secret_service_declaration(DeclareLinuxSecretServicePayloadOverrides {
            settings: Some(settings.clone()),
            ..Default::default()
        })
    });
    let idempotency_store_params = overrides
        .idempotency_store_params
        .unwrap_or_else(|| default_idempotency_store_params(&idempotency_store_deps));
    let outcome_record_version = overrides
        .outcome_record_version
        .unwrap_or(PRIMARY_OUTCOME_RECORD_VERSION);

    LinuxSecretServiceAdapterConstructorParams {
        settings,
        declaration,
        idempotency_store_deps,
        idempotency_store_params,
        outcome_record_version,
    }
}

/// Builds a validated [`LinuxSecretServiceAdapter`] via [`LinuxSecretServiceAdapter::try_new`].
#[must_use]
pub fn build_linux_secret_service_adapter(
    idempotency_store_deps: IdempotencyStoreCallDeps,
    overrides: LinuxSecretServiceAdapterConstructorParamsOverrides,
) -> LinuxSecretServiceAdapter {
    let params =
        build_linux_secret_service_adapter_constructor_params(idempotency_store_deps, overrides);
    LinuxSecretServiceAdapter::try_new(params)
        .expect("built LinuxSecretServiceAdapterConstructorParams satisfy adapter setup invariants")
}

/// Optional field overrides for [`build_scope_linux_secret_service_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeLinuxSecretServiceAdapterParamsOverrides {
    /// Optional replacement confined [`CredentialStoreHolderScope`].
    pub confined_holder_scope: Option<CredentialStoreHolderScope>,
}

/// Builds valid [`ScopeLinuxSecretServiceAdapterParams`] defaulting to the default keystore namespace and single default holder principal.
#[must_use]
pub fn build_scope_linux_secret_service_adapter_params(
    overrides: ScopeLinuxSecretServiceAdapterParamsOverrides,
) -> ScopeLinuxSecretServiceAdapterParams {
    ScopeLinuxSecretServiceAdapterParams {
        confined_holder_scope: overrides.confined_holder_scope.unwrap_or_else(|| {
            CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
                keystore_namespace: DEFAULT_KEYSTORE_NAMESPACE.to_owned(),
                authorized_principals: BTreeSet::from([build_principal_id(
                    PrincipalIdConstructorParamsOverrides::default(),
                )]),
            })
            .expect("default confined holder scope satisfies CredentialStoreHolderScope invariants")
        }),
    }
}

/// Empty optional override struct for [`build_scope_linux_secret_service_adapter_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeLinuxSecretServiceAdapterPayloadOverrides {}

/// Builds a [`ScopeLinuxSecretServiceAdapterPayload`].
#[must_use]
pub const fn build_scope_linux_secret_service_adapter_payload(
    _overrides: ScopeLinuxSecretServiceAdapterPayloadOverrides,
) -> ScopeLinuxSecretServiceAdapterPayload {
    ScopeLinuxSecretServiceAdapterPayload {}
}
