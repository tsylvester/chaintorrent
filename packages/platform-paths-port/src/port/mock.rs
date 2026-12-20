//! Reusable `test-support` `*Overrides` and `build_*` builders for [`super`] host-target and store-root boundary products and views.

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, PathSyntaxKind, PrincipalPermissionScope,
    StoreRootFormDescriptor, StoreRootFormDescriptorParams, StoreRootKind, StoreRootPathByteLimit,
    StoreRootSlotSpec, ValidatedStoreRootSlotSpecParams, build_store_root_path_byte_limit,
};

use super::interface::{
    HostTargetProduct, HostTargetProductConstructorParams, HostTargetReceiptParams, HostTargetView,
    StoreRootDirectoryProduct, StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
    StoreRootReceiptParams,
};

pub(super) fn default_directory_path(
    store_root_kind: StoreRootKind,
    path_syntax: PathSyntaxKind,
    max_path_bytes: u16,
) -> String {
    let short_tag = match store_root_kind {
        StoreRootKind::Config => "cfg",
        StoreRootKind::PlaintextCas => "cas",
        StoreRootKind::CiphertextStore => "enc",
        StoreRootKind::JobStore => "job",
        StoreRootKind::LogsAndMetrics => "log",
        StoreRootKind::Temporary => "tmp",
    };
    let full = match path_syntax {
        PathSyntaxKind::PosixAbsolute => format!("/var/lib/ct/{}", store_root_kind.name()),
        PathSyntaxKind::WindowsAbsolute => {
            format!("C:\\ProgramData\\ct\\{}", store_root_kind.name())
        }
    };
    if full.len() <= usize::from(max_path_bytes) {
        return full;
    }
    match path_syntax {
        PathSyntaxKind::PosixAbsolute => format!("/ct/{short_tag}"),
        PathSyntaxKind::WindowsAbsolute => format!("C:\\ct\\{short_tag}"),
    }
}

/// Optional field overrides for [`build_host_target_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetViewOverrides {
    /// Optional replacement [`PathSyntaxKind`].
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement [`HostArchitectureIdentifier`].
    pub architecture: Option<HostArchitectureIdentifier>,
    /// Optional replacement [`PrincipalPermissionScope`].
    pub permission_scope: Option<PrincipalPermissionScope>,
}

/// Builds a valid [`HostTargetView`] defaulting to POSIX `X86_64` `HolderUserExclusive`.
#[must_use]
pub fn build_host_target_view(overrides: HostTargetViewOverrides) -> HostTargetView {
    HostTargetView {
        path_syntax: overrides
            .path_syntax
            .unwrap_or(PathSyntaxKind::PosixAbsolute),
        architecture: overrides
            .architecture
            .unwrap_or(HostArchitectureIdentifier::X86_64),
        permission_scope: overrides
            .permission_scope
            .unwrap_or(PrincipalPermissionScope::HolderUserExclusive),
    }
}

/// Optional field overrides for [`build_host_target_product_constructor_params`] and [`build_host_target_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetProductConstructorParamsOverrides {
    /// Optional replacement [`HostTargetFormDescriptor`].
    pub form_descriptor: Option<HostTargetFormDescriptor>,
    /// Optional replacement [`HostTargetView`].
    pub view: Option<HostTargetView>,
}

/// Builds valid [`HostTargetProductConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
#[must_use]
pub fn build_host_target_product_constructor_params(
    overrides: HostTargetProductConstructorParamsOverrides,
) -> HostTargetProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (
            form,
            HostTargetView {
                path_syntax: form.path_syntax(),
                architecture: form.architecture(),
                permission_scope: form.permission_scope(),
            },
        ),
        (None, None) => {
            let default_view = build_host_target_view(HostTargetViewOverrides::default());
            (default_view.form_descriptor(), default_view)
        }
    };
    HostTargetProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`HostTargetProduct`] via [`HostTargetProduct::try_new`].
#[must_use]
pub fn build_host_target_product(
    overrides: HostTargetProductConstructorParamsOverrides,
) -> HostTargetProduct {
    HostTargetProduct::try_new(build_host_target_product_constructor_params(overrides))
        .expect("built HostTargetProductConstructorParams satisfy HostTargetProduct invariants")
}

/// Optional field overrides for [`build_host_target_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetReceiptParamsOverrides {
    /// Optional replacement accepted [`HostTargetFormDescriptor`].
    pub accepted_form: Option<HostTargetFormDescriptor>,
}

/// Builds valid [`HostTargetReceiptParams`] defaulting to POSIX `X86_64` `HolderUserExclusive`.
#[must_use]
pub fn build_host_target_receipt_params(
    overrides: HostTargetReceiptParamsOverrides,
) -> HostTargetReceiptParams {
    HostTargetReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_host_target_view(Default::default()).form_descriptor()),
    }
}

/// Optional field overrides for [`build_store_root_directory_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootDirectoryViewOverrides {
    /// Optional replacement [`StoreRootKind`].
    pub store_root_kind: Option<StoreRootKind>,
    /// Optional replacement holder [`PrincipalIdFormDescriptor`].
    pub holder_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`PathSyntaxKind`].
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement [`PrincipalPermissionScope`].
    pub permission_scope: Option<PrincipalPermissionScope>,
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
    /// Optional replacement absolute directory path string.
    pub directory_path: Option<String>,
}

/// Builds a valid [`StoreRootDirectoryView`] matching the requested root kind, syntax, and byte ceiling.
#[must_use]
pub fn build_store_root_directory_view(
    overrides: StoreRootDirectoryViewOverrides,
) -> StoreRootDirectoryView {
    let store_root_kind = overrides.store_root_kind.unwrap_or(StoreRootKind::Config);
    let path_syntax = overrides
        .path_syntax
        .unwrap_or(PathSyntaxKind::PosixAbsolute);
    let path_byte_limit = overrides
        .path_byte_limit
        .unwrap_or_else(|| build_store_root_path_byte_limit(Default::default()));
    let directory_path = overrides.directory_path.unwrap_or_else(|| {
        default_directory_path(store_root_kind, path_syntax, path_byte_limit.as_u16())
    });
    StoreRootDirectoryView {
        store_root_kind,
        holder_principal_form: overrides
            .holder_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        path_syntax,
        permission_scope: overrides
            .permission_scope
            .unwrap_or(PrincipalPermissionScope::HolderUserExclusive),
        path_byte_limit,
        directory_path,
    }
}

/// Optional field overrides for [`build_store_root_directory_product_constructor_params`] and [`build_store_root_directory_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootDirectoryProductConstructorParamsOverrides {
    /// Optional replacement [`StoreRootFormDescriptor`].
    pub form_descriptor: Option<StoreRootFormDescriptor>,
    /// Optional replacement [`StoreRootDirectoryView`].
    pub view: Option<StoreRootDirectoryView>,
}

/// Builds valid [`StoreRootDirectoryProductConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
#[must_use]
pub fn build_store_root_directory_product_constructor_params(
    overrides: StoreRootDirectoryProductConstructorParamsOverrides,
) -> StoreRootDirectoryProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (
            form,
            build_store_root_directory_view(StoreRootDirectoryViewOverrides {
                store_root_kind: Some(form.store_root_kind()),
                path_syntax: Some(form.path_syntax()),
                permission_scope: Some(form.permission_scope()),
                path_byte_limit: Some(form.path_byte_limit()),
                ..Default::default()
            }),
        ),
        (None, None) => {
            let default_view = build_store_root_directory_view(Default::default());
            (default_view.form_descriptor(), default_view)
        }
    };
    StoreRootDirectoryProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`StoreRootDirectoryProduct`] via [`StoreRootDirectoryProduct::try_new`].
#[must_use]
pub fn build_store_root_directory_product(
    overrides: StoreRootDirectoryProductConstructorParamsOverrides,
) -> StoreRootDirectoryProduct {
    StoreRootDirectoryProduct::try_new(build_store_root_directory_product_constructor_params(
        overrides,
    ))
    .expect(
        "built StoreRootDirectoryProductConstructorParams satisfy StoreRootDirectoryProduct invariants",
    )
}

/// Optional field overrides for [`build_store_root_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootReceiptParamsOverrides {
    /// Optional replacement accepted [`StoreRootFormDescriptor`].
    pub accepted_form: Option<StoreRootFormDescriptor>,
    /// Optional replacement expected holder [`PrincipalIdFormDescriptor`].
    pub expected_holder_principal_form: Option<PrincipalIdFormDescriptor>,
}

/// Builds valid [`StoreRootReceiptParams`] defaulting to `Config` POSIX `HolderUserExclusive` `512`-byte ceiling and `EvmBytes20`.
#[must_use]
pub fn build_store_root_receipt_params(
    overrides: StoreRootReceiptParamsOverrides,
) -> StoreRootReceiptParams {
    StoreRootReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
                store_root_kind: StoreRootKind::Config,
                spec: StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
                    path_syntax: PathSyntaxKind::PosixAbsolute,
                    permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                    path_byte_limit: build_store_root_path_byte_limit(Default::default()),
                }),
            })
        }),
        expected_holder_principal_form: overrides
            .expected_holder_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
    }
}
