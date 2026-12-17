//! Reusable `test-support` synthetic member error and owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, MAX_PIECE_INDEX, PieceGeometryForm, PieceIndex,
    PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportIdentifier, TransportLocatorTranslationFormOverrides,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm, build_transport_locator_translation_form,
    build_transport_object_target_form,
};

use super::interface::{
    TransportDisposition, TransportError, TransportErrorCause, TransportErrorConstructorParams,
    TransportInterruptionReason, TransportObjectErrorScope, TransportRefusalDetail,
    TransportResumableWindowProgress, TransportResumableWindowProgressConstructorParams,
};
use super::interface_narrowings_and_params::{
    CompareInputEnvelopeFormsParams, CompareInputFingerprintsParams,
    CompareOutputEnvelopeFormsParams, DistinctInputEnvelopeForms, DistinctInputFingerprints,
    DistinctOutputEnvelopeForms, InitialWindowGeometry, InitialWindowProgressParams,
    TransportWindowProgressParams, TransportWindowProgressState, VerifiedWindowPieceCount,
};

const DEFAULT_SYNTHETIC_MEMBER_LABEL: &str = "synthetic_peer_stream_reset";
const DEFAULT_SYNTHETIC_MEMBER_CODE: u32 = 1_001;
const DEFAULT_TOTAL_PIECE_COUNT: u64 = 4;
const DEFAULT_VERIFIED_PIECE_COUNT: u64 = 2;

/// Concrete-independent synthetic member error for testing opaque `MemberSource` downcasting without importing an adapter package.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SyntheticTransportMemberError {
    /// Static secret-free diagnostic label identifying the synthetic failure.
    pub label: &'static str,
    /// Non-secret numeric synthetic failure detail code.
    pub detail_code: u32,
}

impl Display for SyntheticTransportMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "synthetic transport member error {} (code {})",
            self.label, self.detail_code
        )
    }
}

impl std::error::Error for SyntheticTransportMemberError {}

/// Optional field overrides for [`build_synthetic_transport_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SyntheticTransportMemberErrorOverrides {
    /// Optional replacement static diagnostic label.
    pub label: Option<&'static str>,
    /// Optional replacement numeric failure detail code.
    pub detail_code: Option<u32>,
}

/// Builds a valid [`SyntheticTransportMemberError`] with documented secret-free defaults.
#[must_use]
pub fn build_synthetic_transport_member_error(
    overrides: SyntheticTransportMemberErrorOverrides,
) -> SyntheticTransportMemberError {
    SyntheticTransportMemberError {
        label: overrides.label.unwrap_or(DEFAULT_SYNTHETIC_MEMBER_LABEL),
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_SYNTHETIC_MEMBER_CODE),
    }
}

/// Optional field overrides for [`build_compare_input_envelope_forms_params`] and [`build_distinct_input_envelope_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompareInputEnvelopeFormsParamsOverrides {
    /// Optional replacement expected [`TransportTransferEnvelopeForm`].
    pub expected_form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement actual [`TransportTransferEnvelopeForm`].
    pub actual_form: Option<TransportTransferEnvelopeForm>,
}

/// Builds [`CompareInputEnvelopeFormsParams`] defaulting to two distinct input transfer-envelope forms.
#[must_use]
pub fn build_compare_input_envelope_forms_params(
    overrides: CompareInputEnvelopeFormsParamsOverrides,
) -> CompareInputEnvelopeFormsParams {
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let default_acquire = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let default_translate = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_form = overrides.expected_form.unwrap_or(default_acquire);
    let default_actual = if expected_form == default_translate {
        default_acquire
    } else {
        default_translate
    };
    CompareInputEnvelopeFormsParams {
        expected_form,
        actual_form: overrides.actual_form.unwrap_or(default_actual),
    }
}

/// Builds a valid real [`DistinctInputEnvelopeForms`] via [`DistinctInputEnvelopeForms::try_new`].
#[must_use]
pub fn build_distinct_input_envelope_forms(
    overrides: CompareInputEnvelopeFormsParamsOverrides,
) -> DistinctInputEnvelopeForms {
    DistinctInputEnvelopeForms::try_new(build_compare_input_envelope_forms_params(overrides))
        .expect("built CompareInputEnvelopeFormsParams carry distinct input envelope forms")
}

/// Optional field overrides for [`build_compare_output_envelope_forms_params`] and [`build_distinct_output_envelope_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompareOutputEnvelopeFormsParamsOverrides {
    /// Optional replacement expected [`TransportVerifiedOutputForm`].
    pub expected_form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement actual [`TransportVerifiedOutputForm`].
    pub actual_form: Option<TransportVerifiedOutputForm>,
}

/// Builds [`CompareOutputEnvelopeFormsParams`] defaulting to two distinct verified-output forms.
#[must_use]
pub fn build_compare_output_envelope_forms_params(
    overrides: CompareOutputEnvelopeFormsParamsOverrides,
) -> CompareOutputEnvelopeFormsParams {
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let default_staged = TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let default_translated =
        TransportVerifiedOutputForm::LocatorTranslation(build_transport_locator_translation_form(
            TransportLocatorTranslationFormOverrides::default(),
        ));
    let expected_form = overrides.expected_form.unwrap_or(default_staged);
    let default_actual = if expected_form == default_translated {
        default_staged
    } else {
        default_translated
    };
    CompareOutputEnvelopeFormsParams {
        expected_form,
        actual_form: overrides.actual_form.unwrap_or(default_actual),
    }
}

/// Builds a valid real [`DistinctOutputEnvelopeForms`] via [`DistinctOutputEnvelopeForms::try_new`].
#[must_use]
pub fn build_distinct_output_envelope_forms(
    overrides: CompareOutputEnvelopeFormsParamsOverrides,
) -> DistinctOutputEnvelopeForms {
    DistinctOutputEnvelopeForms::try_new(build_compare_output_envelope_forms_params(overrides))
        .expect("built CompareOutputEnvelopeFormsParams carry distinct verified output forms")
}

/// Optional field overrides for [`build_compare_input_fingerprints_params`] and [`build_distinct_input_fingerprints`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompareInputFingerprintsParamsOverrides {
    /// Optional replacement expected [`InputFingerprint`].
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional replacement actual [`InputFingerprint`].
    pub actual_fingerprint: Option<InputFingerprint>,
}

/// Builds [`CompareInputFingerprintsParams`] defaulting to two distinct stage input fingerprints.
#[must_use]
pub fn build_compare_input_fingerprints_params(
    overrides: CompareInputFingerprintsParamsOverrides,
) -> CompareInputFingerprintsParams {
    let default_fp_a =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let default_fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x9E_u8; 64]),
        })),
    });
    let expected_fingerprint = overrides.expected_fingerprint.unwrap_or(default_fp_a);
    let default_actual = if expected_fingerprint == default_fp_b {
        default_fp_a
    } else {
        default_fp_b
    };
    CompareInputFingerprintsParams {
        expected_fingerprint,
        actual_fingerprint: overrides.actual_fingerprint.unwrap_or(default_actual),
    }
}

/// Builds a valid real [`DistinctInputFingerprints`] via [`DistinctInputFingerprints::try_new`].
#[must_use]
pub fn build_distinct_input_fingerprints(
    overrides: CompareInputFingerprintsParamsOverrides,
) -> DistinctInputFingerprints {
    DistinctInputFingerprints::try_new(build_compare_input_fingerprints_params(overrides))
        .expect("built CompareInputFingerprintsParams carry distinct input fingerprints")
}

/// Optional field overrides for [`build_initial_window_progress_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InitialWindowProgressParamsOverrides {
    /// Optional replacement [`PieceGeometryForm`].
    pub geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement [`InitialWindowGeometry`].
    pub window: Option<InitialWindowGeometry>,
}

/// Builds valid [`InitialWindowProgressParams`] defaulting to a 4-piece `0`-verified initial window starting at `PieceIndex(0)`.
#[must_use]
pub fn build_initial_window_progress_params(
    overrides: InitialWindowProgressParamsOverrides,
) -> InitialWindowProgressParams {
    InitialWindowProgressParams {
        geometry_form: overrides
            .geometry_form
            .unwrap_or(PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        window: overrides
            .window
            .unwrap_or_else(|| InitialWindowGeometry::NonEmpty {
                first_missing_piece_index: build_piece_index(
                    PieceIndexConstructorParamsOverrides { index: Some(0) },
                ),
                additional_pieces_after_first: 3,
            }),
    }
}

/// Optional field overrides for [`build_transport_window_progress_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportWindowProgressParamsOverrides {
    /// Optional replacement [`PieceGeometryForm`].
    pub geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement [`TransportWindowProgressState`].
    pub state: Option<TransportWindowProgressState>,
}

/// Builds valid [`TransportWindowProgressParams`] defaulting to a 4-piece incomplete window with 2 verified pieces and resumption cursor `PieceIndex(2)`.
#[must_use]
pub fn build_transport_window_progress_params(
    overrides: TransportWindowProgressParamsOverrides,
) -> TransportWindowProgressParams {
    TransportWindowProgressParams {
        geometry_form: overrides
            .geometry_form
            .unwrap_or(PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        state: overrides.state.unwrap_or_else(|| {
            TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces: VerifiedWindowPieceCount::WindowCount(2),
                next_missing_piece_index: build_piece_index(PieceIndexConstructorParamsOverrides {
                    index: Some(2),
                }),
                additional_pieces_beyond_floor: 1,
            }
        }),
    }
}

/// Optional field overrides for [`build_transport_resumable_window_progress_constructor_params`] and [`build_transport_resumable_window_progress`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportResumableWindowProgressConstructorParamsOverrides {
    /// Optional replacement [`PieceGeometryForm`].
    pub geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement total piece count.
    pub total_piece_count: Option<u64>,
    /// Optional replacement verified piece count.
    pub verified_piece_count: Option<u64>,
    /// Optional replacement `Option<PieceIndex>` resumption cursor.
    pub next_missing_piece_index: Option<Option<PieceIndex>>,
}

/// Builds valid [`TransportResumableWindowProgressConstructorParams`] aligning default verified counts and resumption cursor with `total_piece_count`.
#[must_use]
pub fn build_transport_resumable_window_progress_constructor_params(
    overrides: TransportResumableWindowProgressConstructorParamsOverrides,
) -> TransportResumableWindowProgressConstructorParams {
    let total_piece_count = overrides
        .total_piece_count
        .unwrap_or(DEFAULT_TOTAL_PIECE_COUNT);
    let verified_piece_count = overrides
        .verified_piece_count
        .unwrap_or_else(|| DEFAULT_VERIFIED_PIECE_COUNT.min(total_piece_count));
    let next_missing_piece_index = overrides.next_missing_piece_index.unwrap_or_else(|| {
        if verified_piece_count < total_piece_count {
            Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(verified_piece_count.min(MAX_PIECE_INDEX)),
            }))
        } else {
            None
        }
    });
    TransportResumableWindowProgressConstructorParams {
        geometry_form: overrides
            .geometry_form
            .unwrap_or(PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        total_piece_count,
        verified_piece_count,
        next_missing_piece_index,
    }
}

/// Builds a valid real [`TransportResumableWindowProgress`] via [`TransportResumableWindowProgress::try_new`].
#[must_use]
pub fn build_transport_resumable_window_progress(
    overrides: TransportResumableWindowProgressConstructorParamsOverrides,
) -> TransportResumableWindowProgress {
    TransportResumableWindowProgress::try_new(
        build_transport_resumable_window_progress_constructor_params(overrides),
    )
    .expect("built TransportResumableWindowProgressConstructorParams satisfy window progress invariants")
}

/// Builds a valid [`TransportObjectErrorScope`] defaulting to `DeploymentCiphertext` under `CtMerkle512_4kV1`.
#[must_use]
pub fn build_transport_object_error_scope() -> TransportObjectErrorScope {
    TransportObjectErrorScope::DeploymentCiphertext {
        deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        object_root: build_merkle_root(MerkleRootConstructorParamsOverrides::default()),
    }
}

/// Builds a valid [`TransportRefusalDetail`] defaulting to a resumable piece-acquisition interruption snapshot.
#[must_use]
pub fn build_transport_refusal_detail() -> TransportRefusalDetail {
    TransportRefusalDetail::ResumableTransferInterrupted {
        operation_kind: TransportOperationKind::AcquireVerifiedPieces,
        object_scope: build_transport_object_error_scope(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        reason: TransportInterruptionReason::PeerDisconnected,
        progress: build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides::default(),
        ),
    }
}

/// Optional field overrides for [`build_transport_error_constructor_params`] and [`build_transport_error`].
#[derive(Debug, Default)]
pub struct TransportErrorConstructorParamsOverrides {
    /// Optional replacement [`TransportDisposition`].
    pub disposition: Option<TransportDisposition>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`TransportErrorCause`].
    pub cause: Option<TransportErrorCause>,
}

/// Builds valid [`TransportErrorConstructorParams`] aligning default disposition, operation kind, and idempotency key with `cause`.
#[must_use]
pub fn build_transport_error_constructor_params(
    overrides: TransportErrorConstructorParamsOverrides,
) -> TransportErrorConstructorParams {
    let cause = overrides
        .cause
        .unwrap_or_else(|| TransportErrorCause::MemberSource {
            member_identifier: TransportIdentifier::Rqbit,
            source: Box::new(build_synthetic_transport_member_error(
                SyntheticTransportMemberErrorOverrides::default(),
            )),
        });
    let (default_disposition, default_operation_kind, default_idempotency_key) = match &cause {
        TransportErrorCause::MemberSource { .. } => (
            TransportDisposition::PreEffectFailure,
            Some(TransportOperationKind::AcquireVerifiedPieces),
            None,
        ),
        TransportErrorCause::RefusalDetail { detail, .. } => (
            detail.default_disposition(),
            detail.implied_operation_kind(),
            detail.implied_idempotency_key(),
        ),
    };
    TransportErrorConstructorParams {
        disposition: overrides.disposition.unwrap_or(default_disposition),
        operation_kind: overrides.operation_kind.unwrap_or(default_operation_kind),
        idempotency_key: overrides.idempotency_key.unwrap_or(default_idempotency_key),
        cause,
    }
}

/// Builds a valid real [`TransportError`] via [`TransportError::try_new`].
#[must_use]
pub fn build_transport_error(
    overrides: TransportErrorConstructorParamsOverrides,
) -> TransportError {
    TransportError::try_new(build_transport_error_constructor_params(overrides))
        .expect("built TransportErrorConstructorParams satisfy TransportError invariants")
}
