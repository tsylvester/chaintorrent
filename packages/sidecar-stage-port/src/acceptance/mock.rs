//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and standalone function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::{MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES};

use crate::declaration::{
    SidecarInputSlot, SidecarStageIdentifier, SidecarStageInputForm, SidecarStageMemberDeclaration,
    SidecarStageOperationKind, SidecarStageOutputForm, SidecarStagePlanParams,
    SidecarWrapInputFormOverrides, SidecarWrapOutputFormOverrides, SidecarWrapPlanParamsOverrides,
    build_sidecar_wrap_input_form, build_sidecar_wrap_output_form, build_sidecar_wrap_plan_params,
};

use super::interface::{
    SidecarAssetParameterSetSlot, SidecarGeometryPlanPolicy, SidecarMemoryOnlySecretSlotBinding,
    SidecarParameterSetLifecycleState, SidecarParameterSetLivenessPolicy,
    SidecarPlannedGeometryBounds, SidecarSingleUseInputBinding, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParams, SidecarStageAcceptancePayload, SidecarStageAcceptanceReturn,
    SidecarStageAcceptedForms,
};

/// Optional field overrides for [`build_sidecar_stage_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`SidecarStageAcceptanceDeps`].
#[must_use]
pub const fn build_sidecar_stage_acceptance_deps(
    _overrides: SidecarStageAcceptanceDepsOverrides,
) -> SidecarStageAcceptanceDeps {
    SidecarStageAcceptanceDeps
}

/// Optional field overrides for [`build_sidecar_asset_parameter_set_slot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarAssetParameterSetSlotOverrides {
    /// Optional replacement bounded parameter-set ordinal (`0..32_u8`).
    pub slot_ordinal: Option<u8>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`SidecarWrapSuiteIdentifier`].
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    /// Optional replacement [`SidecarParameterSetLifecycleState`].
    pub lifecycle_state: Option<SidecarParameterSetLifecycleState>,
    /// Optional replacement live-entitlement flag.
    pub has_live_entitlements: Option<bool>,
}

/// Builds a valid active [`SidecarAssetParameterSetSlot`] (`slot_ordinal = 0`, `C12MpCat5Asset`, `Kmac256OptionH1`, `Live`, `has_live_entitlements = true` by default).
#[must_use]
pub fn build_sidecar_asset_parameter_set_slot(
    overrides: SidecarAssetParameterSetSlotOverrides,
) -> SidecarAssetParameterSetSlot {
    SidecarAssetParameterSetSlot {
        slot_ordinal: overrides.slot_ordinal.unwrap_or(0_u8),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        lifecycle_state: overrides
            .lifecycle_state
            .unwrap_or(SidecarParameterSetLifecycleState::Live),
        has_live_entitlements: overrides.has_live_entitlements.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_sidecar_planned_geometry_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarPlannedGeometryBoundsOverrides {
    /// Optional replacement power-of-two piece byte width.
    pub piece_size_bytes: Option<u32>,
    /// Optional replacement `16`-byte-aligned piece-group byte width.
    pub piece_group_size_bytes: Option<u32>,
    /// Optional replacement total byte extent.
    pub total_extent_bytes: Option<u128>,
    /// Optional replacement `Option<u64>` target group index (`Some(None)` clears it; `Some(Some(i))` sets `i`).
    pub target_group_index: Option<Option<u64>>,
}

/// Builds valid [`SidecarPlannedGeometryBounds`] (`16 KiB` piece, `4 MiB` group, `4 MiB` extent, `Some(0)` target group by default).
#[must_use]
pub fn build_sidecar_planned_geometry_bounds(
    overrides: SidecarPlannedGeometryBoundsOverrides,
) -> SidecarPlannedGeometryBounds {
    SidecarPlannedGeometryBounds {
        piece_size_bytes: overrides.piece_size_bytes.unwrap_or(MIN_PIECE_SIZE_BYTES),
        piece_group_size_bytes: overrides
            .piece_group_size_bytes
            .unwrap_or(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
        total_extent_bytes: overrides
            .total_extent_bytes
            .unwrap_or_else(|| u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES)),
        target_group_index: overrides.target_group_index.unwrap_or(Some(0_u64)),
    }
}

/// Optional field overrides for [`build_sidecar_memory_only_secret_slot_binding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarMemoryOnlySecretSlotBindingOverrides {
    /// Optional replacement [`SidecarInputSlot`].
    pub slot: Option<SidecarInputSlot>,
    /// Optional replacement memory-only [`SecretFormDescriptor`].
    pub secret_form: Option<SecretFormDescriptor>,
}

/// Builds a valid [`SidecarMemoryOnlySecretSlotBinding`] (`PieceGroupKey`, `32`-byte memory-only `PieceGroupKey` secret form by default).
#[must_use]
pub fn build_sidecar_memory_only_secret_slot_binding(
    overrides: SidecarMemoryOnlySecretSlotBindingOverrides,
) -> SidecarMemoryOnlySecretSlotBinding {
    SidecarMemoryOnlySecretSlotBinding {
        slot: overrides.slot.unwrap_or(SidecarInputSlot::PieceGroupKey),
        secret_form: overrides
            .secret_form
            .unwrap_or(SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
            }),
    }
}

/// Optional field overrides for [`build_sidecar_single_use_input_binding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarSingleUseInputBindingOverrides {
    /// Optional replacement [`SidecarInputSlot`].
    pub slot: Option<SidecarInputSlot>,
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub single_use_form: Option<SingleUseFormDescriptor>,
}

/// Builds a valid [`SidecarSingleUseInputBinding`] (`PieceGroupKey`, unscoped `32`-byte `PieceGroupKey` single-use descriptor by default).
#[must_use]
pub fn build_sidecar_single_use_input_binding(
    overrides: SidecarSingleUseInputBindingOverrides,
) -> SidecarSingleUseInputBinding {
    SidecarSingleUseInputBinding {
        slot: overrides.slot.unwrap_or(SidecarInputSlot::PieceGroupKey),
        single_use_form: overrides
            .single_use_form
            .unwrap_or(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                },
            }),
    }
}

/// Optional field overrides for [`build_sidecar_stage_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageAcceptanceParamsOverrides {
    /// Optional replacement [`SidecarStagePlanParams`].
    pub stage_plan_params: Option<SidecarStagePlanParams>,
    /// Optional replacement [`SidecarParameterSetLivenessPolicy`].
    pub liveness_policy: Option<SidecarParameterSetLivenessPolicy>,
    /// Optional replacement [`SidecarGeometryPlanPolicy`].
    pub geometry_policy: Option<SidecarGeometryPlanPolicy>,
}

/// Builds valid [`SidecarStageAcceptanceParams`] defaulting to `WrapPieceGroupKey`, `SingleTargetActiveSet`, and `DescriptorFormAlignmentOnly`.
#[must_use]
pub fn build_sidecar_stage_acceptance_params(
    overrides: SidecarStageAcceptanceParamsOverrides,
) -> SidecarStageAcceptanceParams {
    SidecarStageAcceptanceParams {
        stage_plan_params: overrides.stage_plan_params.unwrap_or_else(|| {
            SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
                SidecarWrapPlanParamsOverrides::default(),
            ))
        }),
        liveness_policy: overrides
            .liveness_policy
            .unwrap_or(SidecarParameterSetLivenessPolicy::SingleTargetActiveSet),
        geometry_policy: overrides
            .geometry_policy
            .unwrap_or(SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly),
    }
}

/// Optional field overrides for [`build_sidecar_stage_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageAcceptancePayloadOverrides {
    /// Optional replacement [`SidecarStageInputForm`].
    pub input_form: Option<SidecarStageInputForm>,
}

/// Builds a valid [`SidecarStageAcceptancePayload`] pairing handed `declaration` with `WrapPieceGroupKey` input slot forms by default.
#[must_use]
pub fn build_sidecar_stage_acceptance_payload<'a>(
    declaration: &'a SidecarStageMemberDeclaration,
    overrides: SidecarStageAcceptancePayloadOverrides,
) -> SidecarStageAcceptancePayload<'a> {
    SidecarStageAcceptancePayload {
        declaration,
        input_form: overrides.input_form.unwrap_or_else(|| {
            SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
                SidecarWrapInputFormOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_sidecar_stage_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageAcceptedFormsOverrides {
    /// Optional replacement admitted [`SidecarStageIdentifier`].
    pub admitted_member: Option<SidecarStageIdentifier>,
    /// Optional replacement [`SidecarStageOperationKind`].
    pub operation_kind: Option<SidecarStageOperationKind>,
    /// Optional replacement [`SidecarStageOutputForm`].
    pub output_form: Option<SidecarStageOutputForm>,
    /// Optional replacement deployment [`CommitmentSchemeId`].
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement `Option<CommitmentSchemeId>` Option C1 plaintext commitment scheme.
    pub plaintext_commitment_scheme: Option<Option<CommitmentSchemeId>>,
    /// Optional replacement [`SuiteKemConstructionIdentifier`].
    pub resolved_suite_kem: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement [`SuiteKdfIdentifier`].
    pub resolved_suite_kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement [`SuitePayloadCipherIdentifier`].
    pub resolved_payload_cipher: Option<SuitePayloadCipherIdentifier>,
    /// Optional replacement memory-only secret input slot binding set.
    pub memory_only_secret_inputs: Option<BTreeSet<SidecarMemoryOnlySecretSlotBinding>>,
    /// Optional replacement `Option<SecretFormDescriptor>` emitted memory-only secret form.
    pub emitted_memory_only_secret_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement single-use input slot binding set.
    pub single_use_input_bindings: Option<BTreeSet<SidecarSingleUseInputBinding>>,
    /// Optional replacement `Option<SingleUseFormDescriptor>` emitted single-use output form.
    pub emitted_single_use_output_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `Option<u64>` computed group count.
    pub computed_group_count: Option<Option<u64>>,
    /// Optional replacement `Option<usize>` admitted live parameter-set count.
    pub admitted_live_set_count: Option<Option<usize>>,
}

/// Builds valid [`SidecarStageAcceptedForms`] matching the exact admitted result of default `WrapPieceGroupKey` inputs.
#[must_use]
pub fn build_sidecar_stage_accepted_forms(
    overrides: SidecarStageAcceptedFormsOverrides,
) -> SidecarStageAcceptedForms {
    let default_secret_inputs = BTreeSet::from([
        build_sidecar_memory_only_secret_slot_binding(
            SidecarMemoryOnlySecretSlotBindingOverrides {
                slot: Some(SidecarInputSlot::EncapsulatedKey),
                secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                        .key_byte_length(),
                }),
            },
        ),
        build_sidecar_memory_only_secret_slot_binding(
            SidecarMemoryOnlySecretSlotBindingOverrides {
                slot: Some(SidecarInputSlot::PieceGroupKey),
                secret_form: Some(SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
                        .key_byte_length(),
                }),
            },
        ),
    ]);
    SidecarStageAcceptedForms {
        admitted_member: overrides
            .admitted_member
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(SidecarStageOperationKind::WrapPieceGroupKey),
        output_form: overrides.output_form.unwrap_or_else(|| {
            SidecarStageOutputForm::WrapPieceGroupKey(build_sidecar_wrap_output_form(
                SidecarWrapOutputFormOverrides::default(),
            ))
        }),
        deployment_commitment_scheme: overrides
            .deployment_commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        plaintext_commitment_scheme: overrides
            .plaintext_commitment_scheme
            .unwrap_or(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
        resolved_suite_kem: overrides
            .resolved_suite_kem
            .unwrap_or(SuiteKemConstructionIdentifier::C12Mp),
        resolved_suite_kdf: overrides
            .resolved_suite_kdf
            .unwrap_or(SuiteKdfIdentifier::Kmac256),
        resolved_payload_cipher: overrides
            .resolved_payload_cipher
            .unwrap_or(SuitePayloadCipherIdentifier::Aes256Ctr),
        memory_only_secret_inputs: overrides
            .memory_only_secret_inputs
            .unwrap_or(default_secret_inputs),
        emitted_memory_only_secret_form: overrides.emitted_memory_only_secret_form.unwrap_or(None),
        single_use_input_bindings: overrides.single_use_input_bindings.unwrap_or_default(),
        emitted_single_use_output_form: overrides.emitted_single_use_output_form.unwrap_or(None),
        computed_group_count: overrides.computed_group_count.unwrap_or(None),
        admitted_live_set_count: overrides.admitted_live_set_count.unwrap_or(None),
    }
}

/// Standalone function mock matching [`super::AcceptSidecarStageFormsFn`] with zero extra parameters, returning `Ok(build_sidecar_stage_accepted_forms(Default::default()))`.
pub fn mock_accept_sidecar_stage_forms(
    _deps: &SidecarStageAcceptanceDeps,
    _params: SidecarStageAcceptanceParams,
    _payload: SidecarStageAcceptancePayload<'_>,
) -> SidecarStageAcceptanceReturn {
    Ok(build_sidecar_stage_accepted_forms(
        SidecarStageAcceptedFormsOverrides::default(),
    ))
}
