//! Reusable `test-support` `*Overrides` and `build_*` builders for [`super`] six-root bundles, discovery inputs, port envelopes, error-conversion params, and handed-borrow params.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_principal_id,
};

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsInputForms, PlatformPathsOutputForms,
    PlatformPathsPlanParameters, StoreRootKind, build_platform_paths_input_forms,
    build_platform_paths_output_forms, build_platform_paths_plan_parameters,
};

use super::interface::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
    DiscoveredPlatformPathsReceiptParams, DiscoveredPlatformPathsView,
    DiscoveredPlatformPathsViewConstructorParams, HostTargetProduct, HostTargetView,
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams,
    PlatformPathsDiscoveryInputView, PlatformPathsInputFingerprintParams,
    PlatformPathsInvocationEnvelope, PlatformPathsKeyedDigestParams, PlatformPathsPortParams,
    PlatformPathsPortPayload, ProductErrorToFamilyErrorParams, StoreRootDirectoryProduct,
    StoreRootDirectoryView,
};
use super::mock::{
    StoreRootDirectoryProductConstructorParamsOverrides, StoreRootDirectoryViewOverrides,
    build_host_target_product, build_host_target_view, build_store_root_directory_product,
    build_store_root_directory_view,
};

/// Optional field overrides for [`build_discovered_platform_paths_view_constructor_params`] and [`build_discovered_platform_paths_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPathsViewConstructorParamsOverrides {
    /// Optional replacement six-root [`PlatformPathsOutputForms`].
    pub output_forms: Option<PlatformPathsOutputForms>,
    /// Optional replacement map of six `ST-02` [`StoreRootDirectoryView`] entries.
    pub store_roots: Option<BTreeMap<StoreRootKind, StoreRootDirectoryView>>,
}

/// Builds valid [`DiscoveredPlatformPathsViewConstructorParams`] with six distinct non-coincident store roots aligned to `output_forms`.
#[must_use]
pub fn build_discovered_platform_paths_view_constructor_params(
    overrides: DiscoveredPlatformPathsViewConstructorParamsOverrides,
) -> DiscoveredPlatformPathsViewConstructorParams {
    let output_forms = overrides
        .output_forms
        .unwrap_or_else(|| build_platform_paths_output_forms(Default::default()));
    let store_roots = overrides.store_roots.unwrap_or_else(|| {
        StoreRootKind::ALL
            .into_iter()
            .map(|store_root_kind| {
                let slot_spec = output_forms.slot_spec();
                let view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
                    store_root_kind: Some(store_root_kind),
                    holder_principal_form: Some(output_forms.holder_principal()),
                    path_syntax: Some(slot_spec.path_syntax()),
                    permission_scope: Some(slot_spec.permission_scope()),
                    path_byte_limit: Some(slot_spec.path_byte_limit()),
                    directory_path: None,
                });
                (store_root_kind, view)
            })
            .collect()
    });
    DiscoveredPlatformPathsViewConstructorParams {
        output_forms,
        store_roots,
    }
}

/// Builds a validated [`DiscoveredPlatformPathsView`] via [`DiscoveredPlatformPathsView::try_new`].
#[must_use]
pub fn build_discovered_platform_paths_view(
    overrides: DiscoveredPlatformPathsViewConstructorParamsOverrides,
) -> DiscoveredPlatformPathsView {
    DiscoveredPlatformPathsView::try_new(build_discovered_platform_paths_view_constructor_params(
        overrides,
    ))
    .expect("built DiscoveredPlatformPathsViewConstructorParams satisfy all ST-02 invariants")
}

/// Optional field overrides for [`build_discovered_platform_paths_constructor_params`] and [`build_discovered_platform_paths`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPathsConstructorParamsOverrides {
    /// Optional replacement six-root [`PlatformPathsOutputForms`].
    pub output_forms: Option<PlatformPathsOutputForms>,
    /// Optional replacement map of six `ST-02` [`StoreRootDirectoryProduct`] entries.
    pub store_roots: Option<BTreeMap<StoreRootKind, StoreRootDirectoryProduct>>,
}

/// Builds valid [`DiscoveredPlatformPathsConstructorParams`] with six distinct non-coincident [`StoreRootDirectoryProduct`] entries aligned to `output_forms`.
#[must_use]
pub fn build_discovered_platform_paths_constructor_params(
    overrides: DiscoveredPlatformPathsConstructorParamsOverrides,
) -> DiscoveredPlatformPathsConstructorParams {
    let output_forms = overrides
        .output_forms
        .unwrap_or_else(|| build_platform_paths_output_forms(Default::default()));
    let store_roots = overrides.store_roots.unwrap_or_else(|| {
        StoreRootKind::ALL
            .into_iter()
            .map(|store_root_kind| {
                let descriptor = output_forms.store_root(store_root_kind);
                let slot_spec = output_forms.slot_spec();
                let view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
                    store_root_kind: Some(store_root_kind),
                    holder_principal_form: Some(output_forms.holder_principal()),
                    path_syntax: Some(slot_spec.path_syntax()),
                    permission_scope: Some(slot_spec.permission_scope()),
                    path_byte_limit: Some(slot_spec.path_byte_limit()),
                    directory_path: None,
                });
                let product = build_store_root_directory_product(
                    StoreRootDirectoryProductConstructorParamsOverrides {
                        form_descriptor: Some(descriptor),
                        view: Some(view),
                    },
                );
                (store_root_kind, product)
            })
            .collect()
    });
    DiscoveredPlatformPathsConstructorParams {
        output_forms,
        store_roots,
    }
}

/// Builds a validated [`DiscoveredPlatformPaths`] via [`DiscoveredPlatformPaths::try_new`].
#[must_use]
pub fn build_discovered_platform_paths(
    overrides: DiscoveredPlatformPathsConstructorParamsOverrides,
) -> DiscoveredPlatformPaths {
    DiscoveredPlatformPaths::try_new(build_discovered_platform_paths_constructor_params(
        overrides,
    ))
    .expect("built DiscoveredPlatformPathsConstructorParams satisfy all ST-02 invariants")
}

/// Optional field overrides for [`build_discovered_platform_paths_receipt_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPathsReceiptParamsOverrides {
    /// Optional replacement expected six-root [`PlatformPathsOutputForms`].
    pub expected_output_forms: Option<PlatformPathsOutputForms>,
}

/// Builds valid [`DiscoveredPlatformPathsReceiptParams`].
#[must_use]
pub fn build_discovered_platform_paths_receipt_params(
    overrides: DiscoveredPlatformPathsReceiptParamsOverrides,
) -> DiscoveredPlatformPathsReceiptParams {
    DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: overrides
            .expected_output_forms
            .unwrap_or_else(|| build_platform_paths_output_forms(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_discovery_input_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlatformPathsDiscoveryInputViewOverrides {
    /// Optional replacement decoded [`PrincipalIdView`].
    pub holder_principal: Option<PrincipalIdView>,
    /// Optional replacement decoded [`HostTargetView`].
    pub host_target: Option<HostTargetView>,
}

/// Builds a valid [`PlatformPathsDiscoveryInputView`].
#[must_use]
pub fn build_platform_paths_discovery_input_view(
    overrides: PlatformPathsDiscoveryInputViewOverrides,
) -> PlatformPathsDiscoveryInputView {
    PlatformPathsDiscoveryInputView {
        holder_principal: overrides.holder_principal.unwrap_or_else(|| {
            PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
                EvmBytes20PrincipalViewOverrides::default(),
            ))
        }),
        host_target: overrides
            .host_target
            .unwrap_or_else(|| build_host_target_view(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_discovery_input_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsDiscoveryInputReceiptParamsOverrides {
    /// Optional replacement accepted [`PlatformPathsInputForms`].
    pub accepted_forms: Option<PlatformPathsInputForms>,
}

/// Builds valid [`PlatformPathsDiscoveryInputReceiptParams`].
#[must_use]
pub fn build_platform_paths_discovery_input_receipt_params(
    overrides: PlatformPathsDiscoveryInputReceiptParamsOverrides,
) -> PlatformPathsDiscoveryInputReceiptParams {
    PlatformPathsDiscoveryInputReceiptParams {
        accepted_forms: overrides
            .accepted_forms
            .unwrap_or_else(|| build_platform_paths_input_forms(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_discovery_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsDiscoveryInputOverrides {
    /// Optional replacement holder [`PrincipalId`].
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement [`HostTargetProduct`].
    pub host_target: Option<HostTargetProduct>,
}

/// Builds a valid [`PlatformPathsDiscoveryInput`] pairing `EvmBytes20` principal and POSIX `X86_64` `HolderUserExclusive` host target by default.
#[must_use]
pub fn build_platform_paths_discovery_input(
    overrides: PlatformPathsDiscoveryInputOverrides,
) -> PlatformPathsDiscoveryInput {
    PlatformPathsDiscoveryInput {
        holder_principal: overrides.holder_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        host_target: overrides
            .host_target
            .unwrap_or_else(|| build_host_target_product(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortParamsOverrides {
    /// Optional replacement [`PlatformPathsPlanParameters`].
    pub plan_parameters: Option<PlatformPathsPlanParameters>,
}

/// Builds a valid [`PlatformPathsPortParams`].
#[must_use]
pub fn build_platform_paths_port_params(
    overrides: PlatformPathsPortParamsOverrides,
) -> PlatformPathsPortParams {
    PlatformPathsPortParams {
        plan_parameters: overrides
            .plan_parameters
            .unwrap_or_else(|| build_platform_paths_plan_parameters(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_port_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortPayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`PlatformPathsInvocationEnvelope`].
    pub envelope: Option<PlatformPathsInvocationEnvelope>,
}

/// Builds a valid [`PlatformPathsPortPayload`] carrying a `StageExecution` key and `Fresh` discovery input by default.
#[must_use]
pub fn build_platform_paths_port_payload(
    overrides: PlatformPathsPortPayloadOverrides,
) -> PlatformPathsPortPayload {
    PlatformPathsPortPayload {
        execution_key: overrides
            .execution_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        envelope: overrides.envelope.unwrap_or_else(|| {
            PlatformPathsInvocationEnvelope::Fresh(build_platform_paths_discovery_input(
                Default::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_product_error_to_family_error_params`].
///
/// Optional context fields are wrapped in `Option<Option<...>>` so callers can leave defaults
/// unchanged (`None`), clear them (`Some(None)`), or replace them (`Some(Some(value))`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProductErrorToFamilyErrorParamsOverrides {
    /// Optional replacement for `execution_key`.
    pub execution_key: Option<Option<ExecutionStageIdempotencyKey>>,
    /// Optional replacement for `member`.
    pub member: Option<Option<PlatformPathsIdentifier>>,
    /// Optional replacement for `principal_form`.
    pub principal_form: Option<Option<PrincipalIdFormDescriptor>>,
}

/// Builds a valid [`ProductErrorToFamilyErrorParams`].
#[must_use]
pub fn build_product_error_to_family_error_params(
    overrides: ProductErrorToFamilyErrorParamsOverrides,
) -> ProductErrorToFamilyErrorParams {
    ProductErrorToFamilyErrorParams {
        execution_key: overrides
            .execution_key
            .unwrap_or_else(|| Some(build_execution_stage_idempotency_key(Default::default()))),
        member: overrides
            .member
            .unwrap_or(Some(PlatformPathsIdentifier::Linux)),
        principal_form: overrides
            .principal_form
            .unwrap_or(Some(PrincipalIdFormDescriptor::EvmBytes20)),
    }
}

/// Unit overrides struct for [`build_platform_paths_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsKeyedDigestParamsOverrides;

/// Builds [`PlatformPathsKeyedDigestParams`], taking handed borrows `secret`, `digest_key`, and `context` ahead of `overrides`.
#[must_use]
pub fn build_platform_paths_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: PlatformPathsKeyedDigestParamsOverrides,
) -> PlatformPathsKeyedDigestParams<'a> {
    PlatformPathsKeyedDigestParams {
        secret,
        digest_key,
        context,
    }
}

/// Unit overrides struct for [`build_platform_paths_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsInputFingerprintParamsOverrides;

/// Builds [`PlatformPathsInputFingerprintParams`], taking handed borrows `secret`, `digest_key`, and `context` ahead of `overrides`.
#[must_use]
pub fn build_platform_paths_input_fingerprint_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: PlatformPathsInputFingerprintParamsOverrides,
) -> PlatformPathsInputFingerprintParams<'a> {
    PlatformPathsInputFingerprintParams {
        secret,
        digest_key,
        context,
    }
}
