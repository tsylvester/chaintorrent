//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] core identifier and interval products.

#![allow(clippy::expect_used)]

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdReceiptParams,
    EntitlementIdView, EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexReceiptParams,
    IntervalIndexView, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView,
};

pub(super) const DEFAULT_DEPLOYMENT_ID_BYTE: u8 = 0x11;
pub(super) const DEFAULT_SUITE_ID_BYTE: u8 = 0x22;
pub(super) const DEFAULT_PARAM_DIGEST_BYTE: u8 = 0x33;
pub(super) const DEFAULT_PRINCIPAL_EVM_BYTE: u8 = 0x44;
pub(super) const DEFAULT_PRINCIPAL_PROTOCOL_BYTE: u8 = 0x55;
pub(super) const DEFAULT_ENTITLEMENT_EVM_BYTE: u8 = 0x66;
pub(super) const DEFAULT_ENTITLEMENT_PROTOCOL_BYTE: u8 = 0x77;
pub(super) const DEFAULT_PAYMENT_ASSET_BYTE: u8 = 0x88;
pub(super) const DEFAULT_CONTENT_TERMS_DIGEST_BYTE: u8 = 0x99;
pub(super) const DEFAULT_NATIVE_CAIP19: &str = "eip155:1/slip44:60";
pub(super) const DEFAULT_CONTRACT_CAIP19: &str =
    "eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
pub(super) const DEFAULT_LICENSE_ID: &str = "LicenseRef-ChainTorrent-Commercial-1.0";
pub(super) const DEFAULT_CONTENT_TERMS_TEXT: &str =
    "Rights-holder commercial distribution and entitlement terms v1.";

/// Optional field overrides for [`build_deployment_id_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentIdViewOverrides {
    /// Optional replacement `64`-byte deployment identifier array.
    pub bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`DeploymentIdView`] with non-zero default bytes.
pub fn build_deployment_id_view(overrides: DeploymentIdViewOverrides) -> DeploymentIdView {
    DeploymentIdView {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_DEPLOYMENT_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_deployment_id_constructor_params`] and [`build_deployment_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentIdConstructorParamsOverrides {
    /// Optional replacement [`DeploymentIdFormDescriptor`].
    pub form_descriptor: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement [`DeploymentIdView`].
    pub view: Option<DeploymentIdView>,
}

/// Builds valid [`DeploymentIdConstructorParams`].
pub fn build_deployment_id_constructor_params(
    overrides: DeploymentIdConstructorParamsOverrides,
) -> DeploymentIdConstructorParams {
    DeploymentIdConstructorParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        view: overrides
            .view
            .unwrap_or_else(|| build_deployment_id_view(DeploymentIdViewOverrides::default())),
    }
}

/// Builds a real [`DeploymentId`] via [`DeploymentId::try_new`].
pub fn build_deployment_id(overrides: DeploymentIdConstructorParamsOverrides) -> DeploymentId {
    DeploymentId::try_new(build_deployment_id_constructor_params(overrides))
        .expect("built DeploymentIdConstructorParams satisfy DeploymentId invariants")
}

/// Optional field overrides for [`build_deployment_id_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentIdReceiptParamsOverrides {
    /// Optional replacement accepted [`DeploymentIdFormDescriptor`].
    pub accepted_form: Option<DeploymentIdFormDescriptor>,
}

/// Builds [`DeploymentIdReceiptParams`].
pub fn build_deployment_id_receipt_params(
    overrides: DeploymentIdReceiptParamsOverrides,
) -> DeploymentIdReceiptParams {
    DeploymentIdReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
    }
}

/// Optional field overrides for [`build_compatibility_suite_id_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteIdViewOverrides {
    /// Optional replacement `64`-byte compatibility-suite identifier array.
    pub bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`CompatibilitySuiteIdView`] with non-zero default bytes.
pub fn build_compatibility_suite_id_view(
    overrides: CompatibilitySuiteIdViewOverrides,
) -> CompatibilitySuiteIdView {
    CompatibilitySuiteIdView {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_SUITE_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_compatibility_suite_id_constructor_params`] and [`build_compatibility_suite_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteIdConstructorParamsOverrides {
    /// Optional replacement [`CompatibilitySuiteIdFormDescriptor`].
    pub form_descriptor: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement [`CompatibilitySuiteIdView`].
    pub view: Option<CompatibilitySuiteIdView>,
}

/// Builds valid [`CompatibilitySuiteIdConstructorParams`].
pub fn build_compatibility_suite_id_constructor_params(
    overrides: CompatibilitySuiteIdConstructorParamsOverrides,
) -> CompatibilitySuiteIdConstructorParams {
    CompatibilitySuiteIdConstructorParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        view: overrides.view.unwrap_or_else(|| {
            build_compatibility_suite_id_view(CompatibilitySuiteIdViewOverrides::default())
        }),
    }
}

/// Builds a real [`CompatibilitySuiteId`] via [`CompatibilitySuiteId::try_new`].
pub fn build_compatibility_suite_id(
    overrides: CompatibilitySuiteIdConstructorParamsOverrides,
) -> CompatibilitySuiteId {
    CompatibilitySuiteId::try_new(build_compatibility_suite_id_constructor_params(overrides))
        .expect(
            "built CompatibilitySuiteIdConstructorParams satisfy CompatibilitySuiteId invariants",
        )
}

/// Optional field overrides for [`build_compatibility_suite_id_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteIdReceiptParamsOverrides {
    /// Optional replacement accepted [`CompatibilitySuiteIdFormDescriptor`].
    pub accepted_form: Option<CompatibilitySuiteIdFormDescriptor>,
}

/// Builds [`CompatibilitySuiteIdReceiptParams`].
pub fn build_compatibility_suite_id_receipt_params(
    overrides: CompatibilitySuiteIdReceiptParamsOverrides,
) -> CompatibilitySuiteIdReceiptParams {
    CompatibilitySuiteIdReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
    }
}

/// Optional field overrides for [`build_parameter_set_digest_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ParameterSetDigestViewOverrides {
    /// Optional replacement `64`-byte parameter-set digest array.
    pub bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`ParameterSetDigestView`] with non-zero default bytes.
pub fn build_parameter_set_digest_view(
    overrides: ParameterSetDigestViewOverrides,
) -> ParameterSetDigestView {
    ParameterSetDigestView {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_PARAM_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_parameter_set_digest_constructor_params`] and [`build_parameter_set_digest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ParameterSetDigestConstructorParamsOverrides {
    /// Optional replacement [`ParameterSetDigestFormDescriptor`].
    pub form_descriptor: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement [`ParameterSetDigestView`].
    pub view: Option<ParameterSetDigestView>,
}

/// Builds valid [`ParameterSetDigestConstructorParams`].
pub fn build_parameter_set_digest_constructor_params(
    overrides: ParameterSetDigestConstructorParamsOverrides,
) -> ParameterSetDigestConstructorParams {
    ParameterSetDigestConstructorParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        view: overrides.view.unwrap_or_else(|| {
            build_parameter_set_digest_view(ParameterSetDigestViewOverrides::default())
        }),
    }
}

/// Builds a real [`ParameterSetDigest`] via [`ParameterSetDigest::try_new`].
pub fn build_parameter_set_digest(
    overrides: ParameterSetDigestConstructorParamsOverrides,
) -> ParameterSetDigest {
    ParameterSetDigest::try_new(build_parameter_set_digest_constructor_params(overrides))
        .expect("built ParameterSetDigestConstructorParams satisfy ParameterSetDigest invariants")
}

/// Optional field overrides for [`build_parameter_set_digest_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ParameterSetDigestReceiptParamsOverrides {
    /// Optional replacement accepted [`ParameterSetDigestFormDescriptor`].
    pub accepted_form: Option<ParameterSetDigestFormDescriptor>,
}

/// Builds [`ParameterSetDigestReceiptParams`].
pub fn build_parameter_set_digest_receipt_params(
    overrides: ParameterSetDigestReceiptParamsOverrides,
) -> ParameterSetDigestReceiptParams {
    ParameterSetDigestReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
    }
}

/// Optional field overrides for [`build_evm_bytes20_principal_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvmBytes20PrincipalViewOverrides {
    /// Optional replacement `20`-byte EVM principal address array.
    pub bytes: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
}

/// Builds a valid [`EvmBytes20PrincipalView`] with non-zero default bytes.
pub fn build_evm_bytes20_principal_view(
    overrides: EvmBytes20PrincipalViewOverrides,
) -> EvmBytes20PrincipalView {
    EvmBytes20PrincipalView {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_PRINCIPAL_EVM_BYTE; EVM_PRINCIPAL_ID_BYTES]),
    }
}

/// Optional field overrides for [`build_protocol_bytes64_principal_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtocolBytes64PrincipalViewOverrides {
    /// Optional replacement `64`-byte protocol principal identifier array.
    pub bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`ProtocolBytes64PrincipalView`] with non-zero default bytes.
pub fn build_protocol_bytes64_principal_view(
    overrides: ProtocolBytes64PrincipalViewOverrides,
) -> ProtocolBytes64PrincipalView {
    ProtocolBytes64PrincipalView {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_PRINCIPAL_PROTOCOL_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_principal_id_constructor_params`] and [`build_principal_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrincipalIdConstructorParamsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub form_descriptor: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`PrincipalIdView`].
    pub view: Option<PrincipalIdView>,
}

/// Builds valid [`PrincipalIdConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_principal_id_constructor_params(
    overrides: PrincipalIdConstructorParamsOverrides,
) -> PrincipalIdConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(PrincipalIdFormDescriptor::EvmBytes20), None) | (None, None) => (
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
                EvmBytes20PrincipalViewOverrides::default(),
            )),
        ),
        (Some(PrincipalIdFormDescriptor::ProtocolBytes64), None) => (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            PrincipalIdView::ProtocolBytes64(build_protocol_bytes64_principal_view(
                ProtocolBytes64PrincipalViewOverrides::default(),
            )),
        ),
    };
    PrincipalIdConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`PrincipalId`] via [`PrincipalId::try_new`].
pub fn build_principal_id(overrides: PrincipalIdConstructorParamsOverrides) -> PrincipalId {
    PrincipalId::try_new(build_principal_id_constructor_params(overrides))
        .expect("built PrincipalIdConstructorParams satisfy PrincipalId invariants")
}

/// Optional field overrides for [`build_principal_id_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrincipalIdReceiptParamsOverrides {
    /// Optional replacement accepted [`PrincipalIdFormDescriptor`].
    pub accepted_form: Option<PrincipalIdFormDescriptor>,
}

/// Builds [`PrincipalIdReceiptParams`].
pub fn build_principal_id_receipt_params(
    overrides: PrincipalIdReceiptParamsOverrides,
) -> PrincipalIdReceiptParams {
    PrincipalIdReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
    }
}

/// Optional field overrides for [`build_evm_uint256_entitlement_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvmUint256EntitlementViewOverrides {
    /// Optional replacement `32`-byte big-endian `uint256` entitlement array.
    pub bytes: Option<[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]>,
}

/// Builds a valid [`EvmUint256EntitlementView`] with non-zero default bytes.
pub fn build_evm_uint256_entitlement_view(
    overrides: EvmUint256EntitlementViewOverrides,
) -> EvmUint256EntitlementView {
    EvmUint256EntitlementView {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_ENTITLEMENT_EVM_BYTE; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
    }
}

/// Optional field overrides for [`build_protocol_bytes64_entitlement_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtocolBytes64EntitlementViewOverrides {
    /// Optional replacement `64`-byte protocol entitlement array.
    pub bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`ProtocolBytes64EntitlementView`] with non-zero default bytes.
pub fn build_protocol_bytes64_entitlement_view(
    overrides: ProtocolBytes64EntitlementViewOverrides,
) -> ProtocolBytes64EntitlementView {
    ProtocolBytes64EntitlementView {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_ENTITLEMENT_PROTOCOL_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_entitlement_id_constructor_params`] and [`build_entitlement_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntitlementIdConstructorParamsOverrides {
    /// Optional replacement [`EntitlementIdFormDescriptor`].
    pub form_descriptor: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement [`EntitlementIdView`].
    pub view: Option<EntitlementIdView>,
}

/// Builds valid [`EntitlementIdConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_entitlement_id_constructor_params(
    overrides: EntitlementIdConstructorParamsOverrides,
) -> EntitlementIdConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(EntitlementIdFormDescriptor::EvmUint256), None) | (None, None) => (
            EntitlementIdFormDescriptor::EvmUint256,
            EntitlementIdView::EvmUint256(build_evm_uint256_entitlement_view(
                EvmUint256EntitlementViewOverrides::default(),
            )),
        ),
        (Some(EntitlementIdFormDescriptor::ProtocolBytes64), None) => (
            EntitlementIdFormDescriptor::ProtocolBytes64,
            EntitlementIdView::ProtocolBytes64(build_protocol_bytes64_entitlement_view(
                ProtocolBytes64EntitlementViewOverrides::default(),
            )),
        ),
    };
    EntitlementIdConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`EntitlementId`] via [`EntitlementId::try_new`].
pub fn build_entitlement_id(overrides: EntitlementIdConstructorParamsOverrides) -> EntitlementId {
    EntitlementId::try_new(build_entitlement_id_constructor_params(overrides))
        .expect("built EntitlementIdConstructorParams satisfy EntitlementId invariants")
}

/// Optional field overrides for [`build_entitlement_id_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntitlementIdReceiptParamsOverrides {
    /// Optional replacement accepted [`EntitlementIdFormDescriptor`].
    pub accepted_form: Option<EntitlementIdFormDescriptor>,
}

/// Builds [`EntitlementIdReceiptParams`].
pub fn build_entitlement_id_receipt_params(
    overrides: EntitlementIdReceiptParamsOverrides,
) -> EntitlementIdReceiptParams {
    EntitlementIdReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(EntitlementIdFormDescriptor::EvmUint256),
    }
}

/// Optional field overrides for [`build_interval_index_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntervalIndexViewOverrides {
    /// Optional replacement `u64` interval index (`0` by default).
    pub interval: Option<u64>,
}

/// Builds an [`IntervalIndexView`] (`interval: 0` by default).
pub fn build_interval_index_view(overrides: IntervalIndexViewOverrides) -> IntervalIndexView {
    IntervalIndexView {
        interval: overrides.interval.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_interval_index_constructor_params`] and [`build_interval_index`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntervalIndexConstructorParamsOverrides {
    /// Optional replacement [`IntervalIndexFormDescriptor`].
    pub form_descriptor: Option<IntervalIndexFormDescriptor>,
    /// Optional replacement [`IntervalIndexView`].
    pub view: Option<IntervalIndexView>,
}

/// Builds valid [`IntervalIndexConstructorParams`], choosing matching defaults when only one field is overridden.
pub fn build_interval_index_constructor_params(
    overrides: IntervalIndexConstructorParamsOverrides,
) -> IntervalIndexConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => {
            let inferred_form = if explicit_view.interval == 0 {
                IntervalIndexFormDescriptor::GenesisZero
            } else {
                IntervalIndexFormDescriptor::PostGenesisPositive
            };
            (inferred_form, explicit_view)
        }
        (Some(IntervalIndexFormDescriptor::GenesisZero), None) | (None, None) => (
            IntervalIndexFormDescriptor::GenesisZero,
            build_interval_index_view(IntervalIndexViewOverrides { interval: Some(0) }),
        ),
        (Some(IntervalIndexFormDescriptor::PostGenesisPositive), None) => (
            IntervalIndexFormDescriptor::PostGenesisPositive,
            build_interval_index_view(IntervalIndexViewOverrides { interval: Some(1) }),
        ),
        (Some(IntervalIndexFormDescriptor::UnconstrainedU64), None) => (
            IntervalIndexFormDescriptor::UnconstrainedU64,
            build_interval_index_view(IntervalIndexViewOverrides { interval: Some(7) }),
        ),
    };
    IntervalIndexConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`IntervalIndex`] via [`IntervalIndex::try_new`].
pub fn build_interval_index(overrides: IntervalIndexConstructorParamsOverrides) -> IntervalIndex {
    IntervalIndex::try_new(build_interval_index_constructor_params(overrides))
        .expect("built IntervalIndexConstructorParams satisfy IntervalIndex invariants")
}

/// Optional field overrides for [`build_interval_index_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntervalIndexReceiptParamsOverrides {
    /// Optional replacement accepted [`IntervalIndexFormDescriptor`].
    pub accepted_form: Option<IntervalIndexFormDescriptor>,
}

/// Builds [`IntervalIndexReceiptParams`].
pub fn build_interval_index_receipt_params(
    overrides: IntervalIndexReceiptParamsOverrides,
) -> IntervalIndexReceiptParams {
    IntervalIndexReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
    }
}
