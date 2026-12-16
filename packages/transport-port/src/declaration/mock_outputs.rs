//! Reusable `test-support` builders for [`VerifiedPieceAcquisitionOutput`], [`VerifiedSeedStagingOutput`], and [`ValidateTransportFamilyOutputParams`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorProduct,
    SwarmLocatorView,
};

use super::interface::TransportVerifiedOutputForm;
use super::interface_envelopes::{
    ObjectSeedingTransferEnvelope, PieceAcquisitionTransferEnvelope,
    ValidateAcquisitionOutputAgainstRequestParams, ValidateSeedStagingOutputAgainstRequestParams,
    ValidateTransportFamilyOutputParams, ValidateVerifiedPieceAcquisitionOutputParams,
    ValidateVerifiedSeedStagingOutputParams, VerifiedPieceAcquisitionOutput,
    VerifiedPieceAcquisitionOutputConstructorParams, VerifiedPieceAcquisitionOutputView,
    VerifiedSeedStagingOutput, VerifiedSeedStagingOutputConstructorParams,
    VerifiedSeedStagingOutputView,
};
use super::interface_products::{
    SwarmObjectTarget, SwarmObjectTargetView, ValidateSwarmObjectTargetParams,
    ValidateVerifiedPieceBatchParams, VerifiedPieceBatchPayload, VerifiedPieceBatchPayloadView,
};
use super::mock::{
    SwarmObjectTargetOverrides, build_locator_for_target, build_root_leaf_slice_for_target,
    build_swarm_object_target, build_transport_object_target_form,
};
use super::mock_pieces_and_translation::{
    VerifiedTransportPieceOverrides, build_verified_transport_piece,
};

fn default_acquisition_output_form() -> TransportVerifiedOutputForm {
    TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form: build_transport_object_target_form(Default::default()),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    }
}

fn default_seed_staging_output_form() -> TransportVerifiedOutputForm {
    TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form: build_transport_object_target_form(Default::default()),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    }
}

/// Optional field overrides for [`build_verified_piece_acquisition_output_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedPieceAcquisitionOutputConstructorParamsOverrides {
    /// Optional replacement [`TransportVerifiedOutputForm`].
    pub form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`SwarmLocatorProduct`].
    pub active_locator: Option<SwarmLocatorProduct>,
    /// Optional replacement [`VerifiedPieceBatchPayload`].
    pub verified_payload: Option<VerifiedPieceBatchPayload>,
    /// Optional replacement `remaining_unfetched_piece_count`.
    pub remaining_unfetched_piece_count: Option<u64>,
}

/// Builds valid [`VerifiedPieceAcquisitionOutputConstructorParams`].
pub fn build_verified_piece_acquisition_output_constructor_params(
    overrides: VerifiedPieceAcquisitionOutputConstructorParamsOverrides,
) -> VerifiedPieceAcquisitionOutputConstructorParams {
    let target = match (&overrides.target, overrides.form) {
        (Some(target), _) => target.clone(),
        (None, Some(form)) => build_swarm_object_target(SwarmObjectTargetOverrides {
            form: Some(form.target_form()),
            ..Default::default()
        }),
        (None, None) => build_swarm_object_target(Default::default()),
    };
    let form = overrides
        .form
        .unwrap_or(TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form: target.form(),
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let (locator_kind, codec_kind) = match form {
        TransportVerifiedOutputForm::LocatorTranslation(inner) => {
            (inner.locator_kind, inner.swarm_codec_kind)
        }
        TransportVerifiedOutputForm::VerifiedPieceBatch {
            locator_kind,
            swarm_codec_kind,
            ..
        }
        | TransportVerifiedOutputForm::StagedSeedReceipt {
            locator_kind,
            swarm_codec_kind,
            ..
        } => (locator_kind, swarm_codec_kind),
    };
    let active_locator = overrides
        .active_locator
        .unwrap_or_else(|| build_locator_for_target(&target, locator_kind, codec_kind, 0x3A));
    let verified_payload = overrides.verified_payload.unwrap_or_else(|| {
        if target.piece_count() == 0 {
            VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                root_leaf_slice: build_root_leaf_slice_for_target(&target),
            }
        } else {
            VerifiedPieceBatchPayload::Pieces {
                pieces: vec![build_verified_transport_piece(
                    VerifiedTransportPieceOverrides {
                        expected_target_form: Some(target.form()),
                        target: Some(target.clone()),
                        piece_index: Some(build_piece_index(
                            PieceIndexConstructorParamsOverrides { index: Some(0) },
                        )),
                        verified_slices: None,
                    },
                )],
            }
        }
    });
    let delivered_count = match &verified_payload {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => 0_u64,
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            u64::try_from(pieces.len()).expect("piece batch count fits u64")
        }
    };
    let remaining_unfetched_piece_count = overrides
        .remaining_unfetched_piece_count
        .unwrap_or_else(|| target.piece_count().saturating_sub(delivered_count));
    VerifiedPieceAcquisitionOutputConstructorParams {
        form,
        target,
        active_locator,
        verified_payload,
        remaining_unfetched_piece_count,
    }
}

/// Optional field overrides for [`build_verified_piece_acquisition_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedPieceAcquisitionOutputOverrides {
    /// Optional replacement [`TransportVerifiedOutputForm`].
    pub form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`SwarmLocatorProduct`].
    pub active_locator: Option<SwarmLocatorProduct>,
    /// Optional replacement [`VerifiedPieceBatchPayload`].
    pub verified_payload: Option<VerifiedPieceBatchPayload>,
    /// Optional replacement `remaining_unfetched_piece_count`.
    pub remaining_unfetched_piece_count: Option<u64>,
}

/// Builds a valid real [`VerifiedPieceAcquisitionOutput`] via [`VerifiedPieceAcquisitionOutput::try_new`].
pub fn build_verified_piece_acquisition_output(
    overrides: VerifiedPieceAcquisitionOutputOverrides,
) -> VerifiedPieceAcquisitionOutput {
    VerifiedPieceAcquisitionOutput::try_new(
        build_verified_piece_acquisition_output_constructor_params(
            VerifiedPieceAcquisitionOutputConstructorParamsOverrides {
                form: overrides.form,
                target: overrides.target,
                active_locator: overrides.active_locator,
                verified_payload: overrides.verified_payload,
                remaining_unfetched_piece_count: overrides.remaining_unfetched_piece_count,
            },
        ),
    )
    .expect("built VerifiedPieceAcquisitionOutputConstructorParams satisfy acquisition output invariants")
}

/// Optional field overrides for [`build_validate_verified_piece_acquisition_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateVerifiedPieceAcquisitionOutputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportVerifiedOutputForm>,
}

/// Builds [`ValidateVerifiedPieceAcquisitionOutputParams`] with documented defaults.
pub fn build_validate_verified_piece_acquisition_output_params(
    overrides: ValidateVerifiedPieceAcquisitionOutputParamsOverrides,
) -> ValidateVerifiedPieceAcquisitionOutputParams {
    ValidateVerifiedPieceAcquisitionOutputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_acquisition_output_form),
    }
}

/// Optional field overrides for [`build_validate_acquisition_output_against_request_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateAcquisitionOutputAgainstRequestParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportVerifiedOutputForm>,
}

/// Builds [`ValidateAcquisitionOutputAgainstRequestParams`] borrowing handed `request` ahead of `overrides`.
pub fn build_validate_acquisition_output_against_request_params<'a>(
    request: &'a PieceAcquisitionTransferEnvelope,
    overrides: ValidateAcquisitionOutputAgainstRequestParamsOverrides,
) -> ValidateAcquisitionOutputAgainstRequestParams<'a> {
    let default_form = match request.form() {
        super::interface::TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind,
            swarm_codec_kind,
            ..
        } => TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form,
            locator_kind: accepted_locator_kind,
            swarm_codec_kind,
        },
        super::interface::TransportTransferEnvelopeForm::TranslateRootToLocator { .. }
        | super::interface::TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            ..
        } => default_acquisition_output_form(),
    };
    ValidateAcquisitionOutputAgainstRequestParams {
        accepted_form: overrides.accepted_form.unwrap_or(default_form),
        request,
    }
}

/// Optional field overrides for [`build_verified_piece_acquisition_output_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedPieceAcquisitionOutputViewOverrides {
    /// Optional replacement [`TransportVerifiedOutputForm`].
    pub form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement [`SwarmObjectTargetView`].
    pub target: Option<SwarmObjectTargetView>,
    /// Optional replacement [`SwarmLocatorView`].
    pub active_locator: Option<SwarmLocatorView>,
    /// Optional replacement [`VerifiedPieceBatchPayloadView`].
    pub verified_payload: Option<VerifiedPieceBatchPayloadView>,
    /// Optional replacement `remaining_unfetched_piece_count`.
    pub remaining_unfetched_piece_count: Option<u64>,
}

/// Builds a valid [`VerifiedPieceAcquisitionOutputView`].
pub fn build_verified_piece_acquisition_output_view(
    overrides: VerifiedPieceAcquisitionOutputViewOverrides,
) -> VerifiedPieceAcquisitionOutputView {
    let default_output = build_verified_piece_acquisition_output(Default::default());
    let target_view: SwarmObjectTargetView = default_output
        .target()
        .validate_receipt(ValidateSwarmObjectTargetParams {
            accepted_form: default_output.target().form(),
        })
        .expect("default target validates cleanly");
    let locator_view: SwarmLocatorView = default_output
        .active_locator()
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: default_output.form().locator_form(),
        })
        .expect("default active locator decodes cleanly")
        .view;
    let payload_view: VerifiedPieceBatchPayloadView = default_output
        .verified_payload()
        .validate_for_target(ValidateVerifiedPieceBatchParams {
            target: default_output.target(),
            expected_target_form: default_output.target().form(),
        })
        .expect("default verified payload validates cleanly");
    VerifiedPieceAcquisitionOutputView {
        form: overrides.form.unwrap_or(default_output.form()),
        target: overrides.target.unwrap_or(target_view),
        active_locator: overrides.active_locator.unwrap_or(locator_view),
        verified_payload: overrides.verified_payload.unwrap_or(payload_view),
        remaining_unfetched_piece_count: overrides
            .remaining_unfetched_piece_count
            .unwrap_or(default_output.remaining_unfetched_piece_count()),
    }
}

/// Optional field overrides for [`build_verified_seed_staging_output_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedSeedStagingOutputConstructorParamsOverrides {
    /// Optional replacement [`TransportVerifiedOutputForm`].
    pub form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement `Vec<SwarmLocatorProduct>`.
    pub registered_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `staged_piece_count`.
    pub staged_piece_count: Option<u64>,
    /// Optional replacement `complete_object_staged`.
    pub complete_object_staged: Option<bool>,
}

/// Builds valid [`VerifiedSeedStagingOutputConstructorParams`].
pub fn build_verified_seed_staging_output_constructor_params(
    overrides: VerifiedSeedStagingOutputConstructorParamsOverrides,
) -> VerifiedSeedStagingOutputConstructorParams {
    let target = match (&overrides.target, overrides.form) {
        (Some(target), _) => target.clone(),
        (None, Some(form)) => build_swarm_object_target(SwarmObjectTargetOverrides {
            form: Some(form.target_form()),
            ..Default::default()
        }),
        (None, None) => build_swarm_object_target(Default::default()),
    };
    let form = overrides
        .form
        .unwrap_or(TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form: target.form(),
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let (locator_kind, codec_kind) = match form {
        TransportVerifiedOutputForm::LocatorTranslation(inner) => {
            (inner.locator_kind, inner.swarm_codec_kind)
        }
        TransportVerifiedOutputForm::VerifiedPieceBatch {
            locator_kind,
            swarm_codec_kind,
            ..
        }
        | TransportVerifiedOutputForm::StagedSeedReceipt {
            locator_kind,
            swarm_codec_kind,
            ..
        } => (locator_kind, swarm_codec_kind),
    };
    let registered_locators = overrides.registered_locators.unwrap_or_else(|| {
        vec![build_locator_for_target(
            &target,
            locator_kind,
            codec_kind,
            0x3A,
        )]
    });
    let staged_piece_count = overrides
        .staged_piece_count
        .unwrap_or_else(|| target.piece_count());
    let complete_object_staged = overrides
        .complete_object_staged
        .unwrap_or(staged_piece_count == target.piece_count());
    VerifiedSeedStagingOutputConstructorParams {
        form,
        target,
        registered_locators,
        staged_piece_count,
        complete_object_staged,
    }
}

/// Optional field overrides for [`build_verified_seed_staging_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedSeedStagingOutputOverrides {
    /// Optional replacement [`TransportVerifiedOutputForm`].
    pub form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement `Vec<SwarmLocatorProduct>`.
    pub registered_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `staged_piece_count`.
    pub staged_piece_count: Option<u64>,
    /// Optional replacement `complete_object_staged`.
    pub complete_object_staged: Option<bool>,
}

/// Builds a valid real [`VerifiedSeedStagingOutput`] via [`VerifiedSeedStagingOutput::try_new`].
pub fn build_verified_seed_staging_output(
    overrides: VerifiedSeedStagingOutputOverrides,
) -> VerifiedSeedStagingOutput {
    VerifiedSeedStagingOutput::try_new(build_verified_seed_staging_output_constructor_params(
        VerifiedSeedStagingOutputConstructorParamsOverrides {
            form: overrides.form,
            target: overrides.target,
            registered_locators: overrides.registered_locators,
            staged_piece_count: overrides.staged_piece_count,
            complete_object_staged: overrides.complete_object_staged,
        },
    ))
    .expect(
        "built VerifiedSeedStagingOutputConstructorParams satisfy seed staging output invariants",
    )
}

/// Optional field overrides for [`build_validate_verified_seed_staging_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateVerifiedSeedStagingOutputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportVerifiedOutputForm>,
}

/// Builds [`ValidateVerifiedSeedStagingOutputParams`] with documented defaults.
pub fn build_validate_verified_seed_staging_output_params(
    overrides: ValidateVerifiedSeedStagingOutputParamsOverrides,
) -> ValidateVerifiedSeedStagingOutputParams {
    ValidateVerifiedSeedStagingOutputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_seed_staging_output_form),
    }
}

/// Optional field overrides for [`build_validate_seed_staging_output_against_request_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateSeedStagingOutputAgainstRequestParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportVerifiedOutputForm>,
}

/// Builds [`ValidateSeedStagingOutputAgainstRequestParams`] borrowing handed `request` ahead of `overrides`.
pub fn build_validate_seed_staging_output_against_request_params<'a>(
    request: &'a ObjectSeedingTransferEnvelope,
    overrides: ValidateSeedStagingOutputAgainstRequestParamsOverrides,
) -> ValidateSeedStagingOutputAgainstRequestParams<'a> {
    let default_form = match request.form() {
        super::interface::TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form,
            locator_kind,
            swarm_codec_kind,
            ..
        } => TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form,
            locator_kind,
            swarm_codec_kind,
        },
        super::interface::TransportTransferEnvelopeForm::TranslateRootToLocator { .. }
        | super::interface::TransportTransferEnvelopeForm::AcquireVerifiedPieces { .. } => {
            default_seed_staging_output_form()
        }
    };
    ValidateSeedStagingOutputAgainstRequestParams {
        accepted_form: overrides.accepted_form.unwrap_or(default_form),
        request,
    }
}

/// Optional field overrides for [`build_verified_seed_staging_output_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedSeedStagingOutputViewOverrides {
    /// Optional replacement [`TransportVerifiedOutputForm`].
    pub form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement [`SwarmObjectTargetView`].
    pub target: Option<SwarmObjectTargetView>,
    /// Optional replacement `Vec<SwarmLocatorView>`.
    pub registered_locators: Option<Vec<SwarmLocatorView>>,
    /// Optional replacement `staged_piece_count`.
    pub staged_piece_count: Option<u64>,
    /// Optional replacement `complete_object_staged`.
    pub complete_object_staged: Option<bool>,
}

/// Builds a valid [`VerifiedSeedStagingOutputView`].
pub fn build_verified_seed_staging_output_view(
    overrides: VerifiedSeedStagingOutputViewOverrides,
) -> VerifiedSeedStagingOutputView {
    let default_output = build_verified_seed_staging_output(Default::default());
    let default_view = default_output
        .validate_receipt(ValidateVerifiedSeedStagingOutputParams {
            accepted_form: default_output.form(),
        })
        .expect("default seed staging output validates cleanly");
    VerifiedSeedStagingOutputView {
        form: overrides.form.unwrap_or(default_view.form),
        target: overrides.target.unwrap_or(default_view.target),
        registered_locators: overrides
            .registered_locators
            .unwrap_or(default_view.registered_locators),
        staged_piece_count: overrides
            .staged_piece_count
            .unwrap_or(default_view.staged_piece_count),
        complete_object_staged: overrides
            .complete_object_staged
            .unwrap_or(default_view.complete_object_staged),
    }
}

/// Optional field overrides for [`build_validate_transport_family_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateTransportFamilyOutputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportVerifiedOutputForm>,
}

/// Builds [`ValidateTransportFamilyOutputParams`] with documented defaults.
pub fn build_validate_transport_family_output_params(
    overrides: ValidateTransportFamilyOutputParamsOverrides,
) -> ValidateTransportFamilyOutputParams {
    ValidateTransportFamilyOutputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_acquisition_output_form),
    }
}
