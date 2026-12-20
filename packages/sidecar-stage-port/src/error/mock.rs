//! Reusable `test-support` [`SyntheticSidecarMemberError`] and owned-object `<Type>Overrides` / `build_<type>` builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::deployment_identity::SingleUseDeploymentId;
use protocol_products::piece_geometry::{GroupIndex, build_group_index};

use crate::declaration::{
    SidecarInputSlot, SidecarStageIdentifier, SidecarStageOperationKind,
    SidecarUnconsumedSingleUseItem,
};

use super::interface::{
    OpaqueMemberError, PostCustodyMemberSourceErrorParams, PostCustodySidecarDisposition,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, PreEffectSidecarDisposition,
    PreEffectSidecarRefusalDetail, RefusalWithoutRecoveryErrorParams,
    SidecarRecoveredSingleUseInputs, SidecarStageCause, SidecarStageDisposition, SidecarStageError,
    SidecarStageErrorConstructorParams, SidecarStageErrorParts, SidecarStageRefusalDetail,
};

/// Secret-free deterministic synthetic concrete member error enabling opaque member-source downcasting proofs without coupling `sidecar-stage-port` to concrete packages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticSidecarMemberError {
    /// Closed [`SidecarStageOperationKind`] raising this synthetic concrete failure.
    pub operation: SidecarStageOperationKind,
    /// Zero-based [`GroupIndex`] associated with this synthetic concrete failure.
    pub group_index: GroupIndex,
}

impl Display for SyntheticSidecarMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "synthetic_sidecar_member_error(operation={}, group_index={})",
            self.operation.name(),
            self.group_index.index()
        )
    }
}

impl Error for SyntheticSidecarMemberError {}

/// Optional field overrides for [`build_synthetic_sidecar_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyntheticSidecarMemberErrorOverrides {
    /// Optional replacement [`SidecarStageOperationKind`].
    pub operation: Option<SidecarStageOperationKind>,
    /// Optional replacement [`GroupIndex`].
    pub group_index: Option<GroupIndex>,
}

/// Builds a valid [`SyntheticSidecarMemberError`] with documented defaults.
#[must_use]
pub fn build_synthetic_sidecar_member_error(
    overrides: SyntheticSidecarMemberErrorOverrides,
) -> SyntheticSidecarMemberError {
    SyntheticSidecarMemberError {
        operation: overrides
            .operation
            .unwrap_or(SidecarStageOperationKind::WrapPieceGroupKey),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(Default::default())),
    }
}

/// Optional field overrides for [`build_sidecar_stage_error_constructor_params`] and [`build_sidecar_stage_error`].
#[derive(Debug, Default)]
pub struct SidecarStageErrorConstructorParamsOverrides {
    /// Optional replacement [`SidecarStageDisposition`].
    pub disposition: Option<SidecarStageDisposition>,
    /// Optional replacement `Option<SidecarStageOperationKind>`.
    pub operation: Option<Option<SidecarStageOperationKind>>,
    /// Optional replacement `Option<SidecarStageIdentifier>`.
    pub member_identifier: Option<Option<SidecarStageIdentifier>>,
    /// Optional replacement [`SidecarStageCause`].
    pub cause: Option<SidecarStageCause>,
    /// Optional replacement unconsumed move-only single-use inputs.
    pub unconsumed_single_use_inputs: Option<Vec<SidecarUnconsumedSingleUseItem>>,
}

/// Builds valid [`SidecarStageErrorConstructorParams`] defaulting to a pre-effect `ValueRefusal` carrying [`SyntheticSidecarMemberError`].
#[must_use]
pub fn build_sidecar_stage_error_constructor_params(
    overrides: SidecarStageErrorConstructorParamsOverrides,
) -> SidecarStageErrorConstructorParams {
    SidecarStageErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(SidecarStageDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(SidecarStageIdentifier::SidecarStage)),
        cause: overrides.cause.unwrap_or_else(|| {
            SidecarStageCause::MemberSource(Box::new(build_synthetic_sidecar_member_error(
                Default::default(),
            )))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a real [`SidecarStageError`] via [`SidecarStageError::try_new`].
#[must_use]
pub fn build_sidecar_stage_error(
    overrides: SidecarStageErrorConstructorParamsOverrides,
) -> SidecarStageError {
    SidecarStageError::try_new(build_sidecar_stage_error_constructor_params(overrides))
        .expect("built SidecarStageErrorConstructorParams satisfy SidecarStageError::try_new")
}

/// Optional field overrides for [`build_pre_effect_member_source_error_params`].
#[derive(Debug, Default)]
pub struct PreEffectMemberSourceErrorParamsOverrides {
    /// Optional replacement [`PreEffectSidecarDisposition`].
    pub disposition: Option<PreEffectSidecarDisposition>,
    /// Optional replacement `Option<SidecarStageOperationKind>`.
    pub operation: Option<Option<SidecarStageOperationKind>>,
    /// Optional replacement `Option<SidecarStageIdentifier>`.
    pub member_identifier: Option<Option<SidecarStageIdentifier>>,
    /// Optional replacement [`OpaqueMemberError`].
    pub source: Option<OpaqueMemberError>,
    /// Optional replacement unconsumed move-only single-use inputs.
    pub unconsumed_single_use_inputs: Option<Vec<SidecarUnconsumedSingleUseItem>>,
}

/// Builds valid [`PreEffectMemberSourceErrorParams`] with documented defaults.
#[must_use]
pub fn build_pre_effect_member_source_error_params(
    overrides: PreEffectMemberSourceErrorParamsOverrides,
) -> PreEffectMemberSourceErrorParams {
    PreEffectMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectSidecarDisposition::PreEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(SidecarStageIdentifier::SidecarStage)),
        source: overrides
            .source
            .unwrap_or_else(|| Box::new(build_synthetic_sidecar_member_error(Default::default()))),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_post_custody_member_source_error_params`].
#[derive(Debug, Default)]
pub struct PostCustodyMemberSourceErrorParamsOverrides {
    /// Optional replacement [`PostCustodySidecarDisposition`].
    pub disposition: Option<PostCustodySidecarDisposition>,
    /// Optional replacement `Option<SidecarStageOperationKind>`.
    pub operation: Option<Option<SidecarStageOperationKind>>,
    /// Optional replacement `Option<SidecarStageIdentifier>`.
    pub member_identifier: Option<Option<SidecarStageIdentifier>>,
    /// Optional replacement [`OpaqueMemberError`].
    pub source: Option<OpaqueMemberError>,
}

/// Builds valid [`PostCustodyMemberSourceErrorParams`] with documented defaults.
#[must_use]
pub fn build_post_custody_member_source_error_params(
    overrides: PostCustodyMemberSourceErrorParamsOverrides,
) -> PostCustodyMemberSourceErrorParams {
    PostCustodyMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodySidecarDisposition::SettledPostEffect),
        operation: overrides
            .operation
            .unwrap_or(Some(SidecarStageOperationKind::BuildHeaderSidecar)),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(SidecarStageIdentifier::SidecarStage)),
        source: overrides
            .source
            .unwrap_or_else(|| Box::new(build_synthetic_sidecar_member_error(Default::default()))),
    }
}

/// Optional field overrides for [`build_pre_effect_refusal_error_params`].
#[derive(Debug, Default)]
pub struct PreEffectRefusalErrorParamsOverrides {
    /// Optional replacement [`PreEffectSidecarDisposition`].
    pub disposition: Option<PreEffectSidecarDisposition>,
    /// Optional replacement `Option<SidecarStageOperationKind>`.
    pub operation: Option<Option<SidecarStageOperationKind>>,
    /// Optional replacement `Option<SidecarStageIdentifier>`.
    pub member_identifier: Option<Option<SidecarStageIdentifier>>,
    /// Optional replacement [`PreEffectSidecarRefusalDetail`].
    pub detail: Option<PreEffectSidecarRefusalDetail>,
    /// Optional replacement unconsumed move-only single-use inputs.
    pub unconsumed_single_use_inputs: Option<Vec<SidecarUnconsumedSingleUseItem>>,
}

/// Builds valid [`PreEffectRefusalErrorParams`] defaulting to `ValueRefusal` with `ReceiptFormRefusal`.
#[must_use]
pub fn build_pre_effect_refusal_error_params(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> PreEffectRefusalErrorParams {
    PreEffectRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectSidecarDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(Some(SidecarStageOperationKind::ValidateManifestAndSidecar)),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(SidecarStageIdentifier::SidecarStage)),
        detail: overrides
            .detail
            .unwrap_or(PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                expected_slot: SidecarInputSlot::HashCard,
            }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_refusal_without_recovery_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefusalWithoutRecoveryErrorParamsOverrides {
    /// Optional replacement [`SidecarStageDisposition`].
    pub disposition: Option<SidecarStageDisposition>,
    /// Optional replacement `Option<SidecarStageOperationKind>`.
    pub operation: Option<Option<SidecarStageOperationKind>>,
    /// Optional replacement `Option<SidecarStageIdentifier>`.
    pub member_identifier: Option<Option<SidecarStageIdentifier>>,
    /// Optional replacement [`SidecarStageRefusalDetail`].
    pub detail: Option<SidecarStageRefusalDetail>,
}

/// Builds valid [`RefusalWithoutRecoveryErrorParams`] defaulting to `ValueRefusal` with `AlreadyClaimedSingleUseOutput`.
#[must_use]
pub fn build_refusal_without_recovery_error_params(
    overrides: RefusalWithoutRecoveryErrorParamsOverrides,
) -> RefusalWithoutRecoveryErrorParams {
    RefusalWithoutRecoveryErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(SidecarStageDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(Some(SidecarStageOperationKind::UnwrapPieceGroupKey)),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(SidecarStageIdentifier::SidecarStage)),
        detail: overrides
            .detail
            .unwrap_or(SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput),
    }
}

/// Optional field overrides for [`build_sidecar_recovered_single_use_inputs`].
#[derive(Debug, Default)]
pub struct SidecarRecoveredSingleUseInputsOverrides {
    /// Optional replacement recovered piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement recovered encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
    /// Optional replacement recovered deployment identities.
    pub deployment_identities: Option<Vec<SingleUseDeploymentId>>,
    /// Optional replacement recovered capsule-coin entropy wrappers.
    pub capsule_coins: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`SidecarRecoveredSingleUseInputs`] defaulting to empty recovery vectors.
#[must_use]
pub fn build_sidecar_recovered_single_use_inputs(
    overrides: SidecarRecoveredSingleUseInputsOverrides,
) -> SidecarRecoveredSingleUseInputs {
    SidecarRecoveredSingleUseInputs {
        piece_group_keys: overrides.piece_group_keys.unwrap_or_default(),
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_default(),
        deployment_identities: overrides.deployment_identities.unwrap_or_default(),
        capsule_coins: overrides.capsule_coins.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_sidecar_stage_error_parts`].
#[derive(Debug, Default)]
pub struct SidecarStageErrorPartsOverrides {
    /// Optional replacement [`SidecarStageDisposition`].
    pub disposition: Option<SidecarStageDisposition>,
    /// Optional replacement `Option<SidecarStageOperationKind>`.
    pub operation: Option<Option<SidecarStageOperationKind>>,
    /// Optional replacement `Option<SidecarStageIdentifier>`.
    pub member_identifier: Option<Option<SidecarStageIdentifier>>,
    /// Optional replacement [`SidecarStageCause`].
    pub cause: Option<SidecarStageCause>,
    /// Optional replacement unconsumed move-only single-use inputs.
    pub unconsumed_single_use_inputs: Option<Vec<SidecarUnconsumedSingleUseItem>>,
}

/// Builds a valid [`SidecarStageErrorParts`] defaulting to a pre-effect `ValueRefusal` carrying [`SyntheticSidecarMemberError`].
#[must_use]
pub fn build_sidecar_stage_error_parts(
    overrides: SidecarStageErrorPartsOverrides,
) -> SidecarStageErrorParts {
    SidecarStageErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(SidecarStageDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(Some(SidecarStageOperationKind::WrapPieceGroupKey)),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(SidecarStageIdentifier::SidecarStage)),
        cause: overrides.cause.unwrap_or_else(|| {
            SidecarStageCause::MemberSource(Box::new(build_synthetic_sidecar_member_error(
                Default::default(),
            )))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}
