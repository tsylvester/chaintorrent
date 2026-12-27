//! `test-support` builders for [`super`] declaration dependencies, parameters, bundle, and inner-declaration verification payloads.

use cas_port::declaration::CasMemberDeclaration;
use hashing_port::declaration::HashingMemberDeclaration;
use package_host_port::declaration::{
    PackageHostMemberDeclaration, PackageHostMemberDeclarationConstructorParamsOverrides,
    build_package_host_member_declaration,
};
use storage_port::declaration::StorageDeclaration;

use crate::settings::{
    NpmPackageHostSettings, NpmPackageHostSettingsConstructorParamsOverrides,
    build_npm_package_host_settings,
};

use super::declare_npm_package_host_member;
use super::interface::{
    DeclareNpmPackageHostMemberDeps, DeclareNpmPackageHostMemberParams,
    NpmPackageHostDeclarationBundle, NpmPackageHostInnerDeclarationsPayload,
    NpmPackageHostInnerExpectations, VerifyNpmPackageHostInnerDeclarationsDeps,
    VerifyNpmPackageHostInnerDeclarationsParams,
};

/// Optional field overrides for [`build_declare_npm_package_host_member_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareNpmPackageHostMemberDepsOverrides {}

/// Optional field overrides for [`build_declare_npm_package_host_member_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareNpmPackageHostMemberParamsOverrides {}

/// Optional field overrides for [`build_npm_package_host_declaration_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmPackageHostDeclarationBundleOverrides {
    /// Optional replacement validated settings used to derive the declaration bundle.
    pub admitted_settings: Option<NpmPackageHostSettings>,
    /// Optional replacement static [`PackageHostMemberDeclaration`].
    pub member_declaration: Option<PackageHostMemberDeclaration>,
    /// Optional replacement fixed [`NpmPackageHostInnerExpectations`].
    pub inner_expectations: Option<NpmPackageHostInnerExpectations>,
}

/// Optional field overrides for [`build_verify_npm_package_host_inner_declarations_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyNpmPackageHostInnerDeclarationsDepsOverrides {}

/// Optional field overrides for [`build_verify_npm_package_host_inner_declarations_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyNpmPackageHostInnerDeclarationsParamsOverrides {}

/// Fieldless overrides struct for [`build_npm_package_host_inner_declarations_payload`] whose borrowed declarations are handed as leading arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmPackageHostInnerDeclarationsPayloadOverrides {}

/// Builds fieldless [`DeclareNpmPackageHostMemberDeps`].
#[must_use]
pub fn build_declare_npm_package_host_member_deps(
    _overrides: DeclareNpmPackageHostMemberDepsOverrides,
) -> DeclareNpmPackageHostMemberDeps {
    DeclareNpmPackageHostMemberDeps {}
}

/// Builds fieldless [`DeclareNpmPackageHostMemberParams`].
#[must_use]
pub fn build_declare_npm_package_host_member_params(
    _overrides: DeclareNpmPackageHostMemberParamsOverrides,
) -> DeclareNpmPackageHostMemberParams {
    DeclareNpmPackageHostMemberParams {}
}

/// Builds a valid [`NpmPackageHostDeclarationBundle`] via [`declare_npm_package_host_member`].
#[must_use]
pub fn build_npm_package_host_declaration_bundle(
    overrides: NpmPackageHostDeclarationBundleOverrides,
) -> NpmPackageHostDeclarationBundle {
    let settings = overrides.admitted_settings.unwrap_or_else(|| {
        build_npm_package_host_settings(NpmPackageHostSettingsConstructorParamsOverrides::default())
    });
    let deps = build_declare_npm_package_host_member_deps(
        DeclareNpmPackageHostMemberDepsOverrides::default(),
    );
    let params = build_declare_npm_package_host_member_params(
        DeclareNpmPackageHostMemberParamsOverrides::default(),
    );
    let declared = declare_npm_package_host_member(&deps, params, settings.clone());
    assert!(
        declared.is_ok(),
        "valid NpmPackageHostSettings must produce a valid NpmPackageHostDeclarationBundle: {declared:?}"
    );
    let base = if let Ok(bundle) = declared {
        bundle
    } else {
        NpmPackageHostDeclarationBundle {
            member_declaration: build_package_host_member_declaration(
                PackageHostMemberDeclarationConstructorParamsOverrides::default(),
            ),
            inner_expectations: NpmPackageHostInnerExpectations::fixed(),
            admitted_settings: settings,
        }
    };
    NpmPackageHostDeclarationBundle {
        member_declaration: overrides
            .member_declaration
            .unwrap_or(base.member_declaration),
        inner_expectations: overrides
            .inner_expectations
            .unwrap_or(base.inner_expectations),
        admitted_settings: base.admitted_settings,
    }
}

/// Builds fieldless [`VerifyNpmPackageHostInnerDeclarationsDeps`].
#[must_use]
pub fn build_verify_npm_package_host_inner_declarations_deps(
    _overrides: VerifyNpmPackageHostInnerDeclarationsDepsOverrides,
) -> VerifyNpmPackageHostInnerDeclarationsDeps {
    VerifyNpmPackageHostInnerDeclarationsDeps {}
}

/// Builds fieldless [`VerifyNpmPackageHostInnerDeclarationsParams`].
#[must_use]
pub fn build_verify_npm_package_host_inner_declarations_params(
    _overrides: VerifyNpmPackageHostInnerDeclarationsParamsOverrides,
) -> VerifyNpmPackageHostInnerDeclarationsParams {
    VerifyNpmPackageHostInnerDeclarationsParams {}
}

/// Builds [`NpmPackageHostInnerDeclarationsPayload`] from handed upstream inner declarations ahead of `overrides`.
#[must_use]
pub fn build_npm_package_host_inner_declarations_payload<'a>(
    hashing: &'a HashingMemberDeclaration,
    storage: &'a StorageDeclaration,
    cas: &'a CasMemberDeclaration,
    _overrides: NpmPackageHostInnerDeclarationsPayloadOverrides,
) -> NpmPackageHostInnerDeclarationsPayload<'a> {
    NpmPackageHostInnerDeclarationsPayload {
        hashing,
        storage,
        cas,
    }
}
