//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`super`] (with zero `port_substitute` and zero enum builders).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, build_execution_stage_idempotency_key,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    SidecarEntryFormDescriptor, SidecarEntryProduct, SidecarEntryProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProduct, WrappedPieceGroupKeyProductConstructorParamsOverrides,
    build_capsule_product, build_encapsulated_key_product, build_piece_group_key_product,
    build_sidecar_entry_product, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product, build_wrapped_piece_group_key_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, ParameterSetDigest, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    GroupIndexForm, GroupIndexProduct, GroupIndexProductOverrides, build_group_index_product,
};

use crate::declaration::{
    SidecarEncapsulatedKeyInput, SidecarInputSlot, SidecarPieceGroupKeyInput,
    SidecarPieceGroupKeyOutput, SidecarStageIdentifier, SidecarUnwrapPlanParams,
    SidecarWrapPlanParams, build_sidecar_unwrap_plan_params, build_sidecar_wrap_plan_params,
};
use crate::derivation_context::{DerivationContext, build_derivation_context};

use super::interface::{
    ReceiptFormRefusalParams, SidecarUnwrapSourceInput, UnwrapPieceGroupKeyInput,
    UnwrapPieceGroupKeyOutput, UnwrapPieceGroupKeyParams, UnwrapPieceGroupKeyPayload,
    WrapPieceGroupKeyInput, WrapPieceGroupKeyOutput, WrapPieceGroupKeyParams,
    WrapPieceGroupKeyPayload,
};
pub use super::mock_build_validate::{
    BuildHeaderSidecarInputOverrides, BuildHeaderSidecarOutputOverrides,
    BuildHeaderSidecarParamsOverrides, BuildHeaderSidecarPayloadOverrides,
    SidecarEncapsulateGroupBuildInputOverrides, SidecarKeyedVerificationBuildInputOverrides,
    ValidateManifestAndSidecarInputOverrides, ValidateManifestAndSidecarOutputOverrides,
    ValidateManifestAndSidecarParamsOverrides, ValidateManifestAndSidecarPayloadOverrides,
    build_build_header_sidecar_input, build_build_header_sidecar_output,
    build_build_header_sidecar_params, build_build_header_sidecar_payload,
    build_sidecar_encapsulate_group_build_input, build_sidecar_keyed_verification_build_input,
    build_validate_manifest_and_sidecar_input, build_validate_manifest_and_sidecar_output,
    build_validate_manifest_and_sidecar_params, build_validate_manifest_and_sidecar_payload,
};

pub(super) fn default_stage_idempotency_key() -> StageIdempotencyKey {
    build_execution_stage_idempotency_key(Default::default()).into_stage_idempotency_key()
}

/// Optional field overrides for [`build_receipt_form_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReceiptFormRefusalParamsOverrides {
    /// Optional replacement `Option<SidecarStageIdentifier>`.
    pub member_identifier: Option<Option<SidecarStageIdentifier>>,
    /// Optional replacement rejected [`SidecarInputSlot`].
    pub expected_slot: Option<SidecarInputSlot>,
}

/// Builds a valid [`ReceiptFormRefusalParams`] defaulting to `Some(SidecarStage)` and `WrapContext`.
#[must_use]
pub fn build_receipt_form_refusal_params(
    overrides: ReceiptFormRefusalParamsOverrides,
) -> ReceiptFormRefusalParams {
    ReceiptFormRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(SidecarStageIdentifier::SidecarStage)),
        expected_slot: overrides
            .expected_slot
            .unwrap_or(SidecarInputSlot::WrapContext),
    }
}

/// Optional field overrides for [`build_wrap_piece_group_key_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrapPieceGroupKeyParamsOverrides {
    /// Optional replacement [`SidecarWrapPlanParams`].
    pub plan_params: Option<SidecarWrapPlanParams>,
}

/// Builds a valid [`WrapPieceGroupKeyParams`] with default post-quantum wrap plan parameters.
#[must_use]
pub fn build_wrap_piece_group_key_params(
    overrides: WrapPieceGroupKeyParamsOverrides,
) -> WrapPieceGroupKeyParams {
    WrapPieceGroupKeyParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_sidecar_wrap_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_wrap_piece_group_key_input`].
#[derive(Debug, Default)]
pub struct WrapPieceGroupKeyInputOverrides {
    /// Optional replacement `SidecarKeyWrap` [`DerivationContext`].
    pub wrap_context: Option<DerivationContext>,
    /// Optional replacement [`SidecarEncapsulatedKeyInput`].
    pub encapsulated_key: Option<SidecarEncapsulatedKeyInput>,
    /// Optional replacement [`SidecarPieceGroupKeyInput`].
    pub piece_group_key: Option<SidecarPieceGroupKeyInput>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`GroupIndexProduct`].
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement [`CapsuleProduct`].
    pub capsule: Option<CapsuleProduct>,
}

/// Builds a valid [`WrapPieceGroupKeyInput`] aligned to `C12MpCat5Asset` / `SixtyFourIvSixtyFour` / `EvmAbi`.
#[must_use]
pub fn build_wrap_piece_group_key_input(
    overrides: WrapPieceGroupKeyInputOverrides,
) -> WrapPieceGroupKeyInput {
    WrapPieceGroupKeyInput {
        wrap_context: overrides
            .wrap_context
            .unwrap_or_else(|| build_derivation_context(Default::default())),
        encapsulated_key: overrides.encapsulated_key.unwrap_or_else(|| {
            SidecarEncapsulatedKeyInput::MultiUseInMemory(build_encapsulated_key_product(
                EncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ))
        }),
        piece_group_key: overrides.piece_group_key.unwrap_or_else(|| {
            SidecarPieceGroupKeyInput::MultiUseInMemory(build_piece_group_key_product(
                PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    view: None,
                },
            ))
        }),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_deployment_id(Default::default())),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        group_index: overrides.group_index.unwrap_or_else(|| {
            build_group_index_product(GroupIndexProductOverrides {
                form: Some(GroupIndexForm::EvmAbi),
                view: None,
            })
        }),
        capsule: overrides.capsule.unwrap_or_else(|| {
            build_capsule_product(CapsuleProductConstructorParamsOverrides {
                form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_wrap_piece_group_key_payload`].
#[derive(Debug, Default)]
pub struct WrapPieceGroupKeyPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`WrapPieceGroupKeyInput`].
    pub input: Option<WrapPieceGroupKeyInput>,
}

/// Builds a valid [`WrapPieceGroupKeyPayload`] with execution-scoped idempotency key defaults.
#[must_use]
pub fn build_wrap_piece_group_key_payload(
    overrides: WrapPieceGroupKeyPayloadOverrides,
) -> WrapPieceGroupKeyPayload {
    WrapPieceGroupKeyPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(default_stage_idempotency_key),
        input: overrides
            .input
            .unwrap_or_else(|| build_wrap_piece_group_key_input(Default::default())),
    }
}

/// Optional field overrides for [`build_wrap_piece_group_key_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrapPieceGroupKeyOutputOverrides {
    /// Optional replacement [`WrappedPieceGroupKeyProduct`].
    pub wrapped_piece_group_key: Option<WrappedPieceGroupKeyProduct>,
    /// Optional replacement [`SidecarEntryProduct`].
    pub sidecar_entry: Option<SidecarEntryProduct>,
}

/// Builds a valid [`WrapPieceGroupKeyOutput`] aligned to `Kmac256SixtyFourIvSixtyFour` and `C12MpCat5AssetKmac256`.
#[must_use]
pub fn build_wrap_piece_group_key_output(
    overrides: WrapPieceGroupKeyOutputOverrides,
) -> WrapPieceGroupKeyOutput {
    WrapPieceGroupKeyOutput {
        wrapped_piece_group_key: overrides.wrapped_piece_group_key.unwrap_or_else(|| {
            build_wrapped_piece_group_key_product(
                WrappedPieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                    ),
                    view: None,
                },
            )
        }),
        sidecar_entry: overrides.sidecar_entry.unwrap_or_else(|| {
            build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
                form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_unwrap_piece_group_key_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnwrapPieceGroupKeyParamsOverrides {
    /// Optional replacement [`SidecarUnwrapPlanParams`].
    pub plan_params: Option<SidecarUnwrapPlanParams>,
}

/// Builds a valid [`UnwrapPieceGroupKeyParams`] with default post-quantum unwrap plan parameters.
#[must_use]
pub fn build_unwrap_piece_group_key_params(
    overrides: UnwrapPieceGroupKeyParamsOverrides,
) -> UnwrapPieceGroupKeyParams {
    UnwrapPieceGroupKeyParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_sidecar_unwrap_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_unwrap_piece_group_key_input`].
#[derive(Debug, Default)]
pub struct UnwrapPieceGroupKeyInputOverrides {
    /// Optional replacement `SidecarKeyWrap` [`DerivationContext`].
    pub wrap_context: Option<DerivationContext>,
    /// Optional replacement [`SidecarEncapsulatedKeyInput`].
    pub encapsulated_key: Option<SidecarEncapsulatedKeyInput>,
    /// Optional replacement [`SidecarUnwrapSourceInput`].
    pub unwrap_source: Option<SidecarUnwrapSourceInput>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`GroupIndexProduct`].
    pub group_index: Option<GroupIndexProduct>,
}

/// Builds a valid [`UnwrapPieceGroupKeyInput`] aligned to `SingleUseMoveOnly` `C12MpCat5Asset` and `C12MpCat5AssetKmac256`.
#[must_use]
pub fn build_unwrap_piece_group_key_input(
    overrides: UnwrapPieceGroupKeyInputOverrides,
) -> UnwrapPieceGroupKeyInput {
    UnwrapPieceGroupKeyInput {
        wrap_context: overrides
            .wrap_context
            .unwrap_or_else(|| build_derivation_context(Default::default())),
        encapsulated_key: overrides.encapsulated_key.unwrap_or_else(|| {
            SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        view: None,
                    },
                ),
            )
        }),
        unwrap_source: overrides.unwrap_source.unwrap_or_else(|| {
            SidecarUnwrapSourceInput::SidecarEntry(build_sidecar_entry_product(
                SidecarEntryProductConstructorParamsOverrides {
                    form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                    view: None,
                },
            ))
        }),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_deployment_id(Default::default())),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        group_index: overrides.group_index.unwrap_or_else(|| {
            build_group_index_product(GroupIndexProductOverrides {
                form: Some(GroupIndexForm::EvmAbi),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_unwrap_piece_group_key_payload`].
#[derive(Debug, Default)]
pub struct UnwrapPieceGroupKeyPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`UnwrapPieceGroupKeyInput`].
    pub input: Option<UnwrapPieceGroupKeyInput>,
}

/// Builds a valid [`UnwrapPieceGroupKeyPayload`] with execution-scoped idempotency key defaults.
#[must_use]
pub fn build_unwrap_piece_group_key_payload(
    overrides: UnwrapPieceGroupKeyPayloadOverrides,
) -> UnwrapPieceGroupKeyPayload {
    UnwrapPieceGroupKeyPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(default_stage_idempotency_key),
        input: overrides
            .input
            .unwrap_or_else(|| build_unwrap_piece_group_key_input(Default::default())),
    }
}

/// Optional field overrides for [`build_unwrap_piece_group_key_output`].
#[derive(Debug, Default)]
pub struct UnwrapPieceGroupKeyOutputOverrides {
    /// Optional replacement [`SidecarPieceGroupKeyOutput`].
    pub piece_group_key: Option<SidecarPieceGroupKeyOutput>,
}

/// Builds a valid [`UnwrapPieceGroupKeyOutput`] defaulting to `SingleUseMoveOnly` `SixtyFourIvSixtyFour`.
#[must_use]
pub fn build_unwrap_piece_group_key_output(
    overrides: UnwrapPieceGroupKeyOutputOverrides,
) -> UnwrapPieceGroupKeyOutput {
    UnwrapPieceGroupKeyOutput {
        piece_group_key: overrides.piece_group_key.unwrap_or_else(|| {
            SidecarPieceGroupKeyOutput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    view: None,
                },
            ))
        }),
    }
}
