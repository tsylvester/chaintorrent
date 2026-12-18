//! Reusable `test-support` `Overrides` structs, `build_*` builders, and `mock_call_storage` for [`super`]'s
//! collaborator registry and family-call surface.

#![allow(clippy::expect_used)]

use crate::declaration::{
    StorageDeclaration, StorageDeclarationConstructorParamsOverrides, StorageIdentifier,
    StoragePlanParams, StoragePlanParamsConstructorParamsOverrides, build_storage_declaration,
    build_storage_plan_params,
};
use crate::port::{
    StorageCallFuture, StorageOutputOverrides, StoragePayload, build_storage_output,
};

use super::interface::{
    SharedStoragePort, StorageCallDeps, StorageCallDepsConstructorParams, StorageCallDepsError,
    StorageCallParams, StorageRegisteredMember,
};

/// Optional field overrides for [`build_storage_registered_member`], whose injected `port` handle is handed ahead of `overrides`.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageRegisteredMemberOverrides {
    /// Optional replacement [`StorageDeclaration`].
    pub declaration: Option<StorageDeclaration>,
}

/// Builds a valid [`StorageRegisteredMember`] taking handed `port: SharedStoragePort` ahead of `overrides` and defaulting
/// `declaration` via [`build_storage_declaration`].
#[must_use]
pub fn build_storage_registered_member(
    port: SharedStoragePort,
    overrides: StorageRegisteredMemberOverrides,
) -> StorageRegisteredMember {
    StorageRegisteredMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default())
        }),
        port,
    }
}

/// Optional field overrides for [`build_storage_call_deps_constructor_params`] and [`build_storage_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct StorageCallDepsConstructorParamsOverrides {
    /// Optional replacement registered `members` vector (defaults to empty `Vec::new()`).
    pub members: Option<Vec<StorageRegisteredMember>>,
}

/// Builds [`StorageCallDepsConstructorParams`] defaulting `members` to `Vec::new()`.
#[must_use]
pub fn build_storage_call_deps_constructor_params(
    overrides: StorageCallDepsConstructorParamsOverrides,
) -> StorageCallDepsConstructorParams {
    StorageCallDepsConstructorParams {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Builds a validated [`StorageCallDeps`] via [`StorageCallDeps::try_new`].
#[must_use]
pub fn build_storage_call_deps(
    overrides: StorageCallDepsConstructorParamsOverrides,
) -> StorageCallDeps {
    StorageCallDeps::try_new(build_storage_call_deps_constructor_params(overrides))
        .expect("built StorageCallDepsConstructorParams contain distinct StorageIdentifier entries")
}

/// Optional field overrides for [`build_storage_call_deps_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageCallDepsErrorOverrides {
    /// Optional replacement colliding [`StorageIdentifier`].
    pub identifier: Option<StorageIdentifier>,
}

/// Builds a [`StorageCallDepsError`] defaulting to `DuplicateMemberIdentifier { identifier: StorageIdentifier::Redb }`.
#[must_use]
pub fn build_storage_call_deps_error(
    overrides: StorageCallDepsErrorOverrides,
) -> StorageCallDepsError {
    StorageCallDepsError::DuplicateMemberIdentifier {
        identifier: overrides.identifier.unwrap_or(StorageIdentifier::Redb),
    }
}

/// Optional field overrides for [`build_storage_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageCallParamsOverrides {
    /// Optional replacement [`StorageIdentifier`].
    pub identifier: Option<StorageIdentifier>,
    /// Optional replacement [`StoragePlanParams`].
    pub plan_params: Option<StoragePlanParams>,
}

/// Builds valid [`StorageCallParams`] defaulting `identifier` to [`StorageIdentifier::Redb`] and `plan_params` via
/// [`build_storage_plan_params`].
#[must_use]
pub fn build_storage_call_params(overrides: StorageCallParamsOverrides) -> StorageCallParams {
    StorageCallParams {
        identifier: overrides.identifier.unwrap_or(StorageIdentifier::Redb),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides::default())
        }),
    }
}

/// Production-typed function mock matching [`super::StorageCallFn`].
#[must_use]
pub fn mock_call_storage<'a>(
    _deps: &'a StorageCallDeps,
    _params: StorageCallParams,
    _payload: StoragePayload,
) -> StorageCallFuture<'a> {
    Box::pin(async move { Ok(build_storage_output(StorageOutputOverrides::default())) })
}
