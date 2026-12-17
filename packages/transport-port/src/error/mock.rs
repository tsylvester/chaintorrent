//! Reusable `test-support` synthetic member error and owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceIndex,
    PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{TransportIdentifier, TransportOperationKind};

use super::interface::{
    TransportDisposition, TransportError, TransportErrorCause, TransportErrorConstructorParams,
    TransportInterruptionReason, TransportObjectErrorScope, TransportRefusalDetail,
    TransportResumableWindowProgress, TransportResumableWindowProgressConstructorParams,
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
    let default_next_missing = if verified_piece_count < total_piece_count {
        Some(build_piece_index(PieceIndexConstructorParamsOverrides {
            index: Some(verified_piece_count),
        }))
    } else {
        None
    };
    TransportResumableWindowProgressConstructorParams {
        geometry_form: overrides
            .geometry_form
            .unwrap_or(PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        total_piece_count,
        verified_piece_count,
        next_missing_piece_index: overrides
            .next_missing_piece_index
            .unwrap_or(default_next_missing),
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
