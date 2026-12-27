//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use credential_store_port::declaration::CredentialStoreDeclaration;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    RetentionAndLeasePolicyOverrides, build_idempotency_namespace,
    build_retention_and_lease_policy,
};

use crate::declaration::{
    MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION, MacosKeychainDeclarationBuilderOverrides,
    build_macos_keychain_declaration,
};
use crate::settings::{
    MacosKeychainSettings, MacosKeychainSettingsConstructorParamsOverrides,
    build_macos_keychain_settings,
};

use super::interface::{
    MacosKeychainAdapterConstructorParams, MacosKeychainAdapterDeps, MacosKeychainAdapterParams,
};

/// Optional field overrides for [`build_macos_keychain_adapter_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacosKeychainAdapterDepsOverrides {}

/// Builds a valid [`MacosKeychainAdapterDeps`] taking handed `idempotency_store_deps` ahead of `overrides`.
#[must_use]
pub fn build_macos_keychain_adapter_deps(
    idempotency_store_deps: IdempotencyStoreCallDeps,
    overrides: MacosKeychainAdapterDepsOverrides,
) -> MacosKeychainAdapterDeps {
    let _ = overrides;
    MacosKeychainAdapterDeps {
        idempotency_store_deps,
    }
}

/// Optional field overrides for [`build_macos_keychain_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosKeychainAdapterParamsOverrides {
    /// Optional replacement admitted [`MacosKeychainSettings`].
    pub settings: Option<MacosKeychainSettings>,
    /// Optional replacement static [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement holder-scoped [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds a valid [`MacosKeychainAdapterParams`] defaulting to coherent macOS Keychain settings, declaration, and stage-lease store params.
#[must_use]
pub fn build_macos_keychain_adapter_params(
    overrides: MacosKeychainAdapterParamsOverrides,
) -> MacosKeychainAdapterParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides::default())
    });
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides {
            settings: Some(settings.clone()),
            authorized_principals: None,
        })
    });
    let idempotency_store_params = overrides.idempotency_store_params.unwrap_or_else(|| {
        let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides::default()),
            timing_policy: build_retention_and_lease_policy(
                RetentionAndLeasePolicyOverrides::default(),
            ),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        });
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params,
        }
    });
    let outcome_record_version = overrides
        .outcome_record_version
        .unwrap_or(MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION);

    MacosKeychainAdapterParams {
        settings,
        declaration,
        idempotency_store_params,
        outcome_record_version,
    }
}

/// Optional field overrides for [`build_macos_keychain_adapter_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosKeychainAdapterConstructorParamsOverrides {
    /// Optional overrides forwarded to [`build_macos_keychain_adapter_deps`].
    pub deps: Option<MacosKeychainAdapterDepsOverrides>,
    /// Optional replacement [`MacosKeychainAdapterParams`].
    pub params: Option<MacosKeychainAdapterParams>,
}

/// Builds a valid [`MacosKeychainAdapterConstructorParams`] taking handed `idempotency_store_deps` ahead of `overrides`.
#[must_use]
pub fn build_macos_keychain_adapter_constructor_params(
    idempotency_store_deps: IdempotencyStoreCallDeps,
    overrides: MacosKeychainAdapterConstructorParamsOverrides,
) -> MacosKeychainAdapterConstructorParams {
    MacosKeychainAdapterConstructorParams {
        deps: build_macos_keychain_adapter_deps(
            idempotency_store_deps,
            overrides.deps.unwrap_or_default(),
        ),
        params: overrides.params.unwrap_or_else(|| {
            build_macos_keychain_adapter_params(MacosKeychainAdapterParamsOverrides::default())
        }),
    }
}
