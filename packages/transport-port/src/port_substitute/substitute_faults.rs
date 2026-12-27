//! Fault-state transition, root-to-locator synthesis, corruption-rule matching, and infallible window-progress helpers for [`super::TransportPortSubstitute`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::piece_geometry::{PieceGeometryForm, PieceIndex};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MAGNET_BTIH_PREFIX, MerkleStreamLocatorView,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use crate::declaration::{
    PieceAcquisitionSelection, RootToLocatorTranslationEnvelope, SwarmObjectIdentity,
    SwarmObjectTarget, TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION, TransportDeclarationError,
    TransportFamilyOutput, TransportFingerprintParams, TransportIdentifier,
    TransportLocatorTranslationConstructorParams, TransportLocatorTranslationProduct,
    TransportOperationKind, TransportStagePlanParams, TransportTransferEnvelope,
    TransportVerifiedOutputForm, VerifiedPieceBatchPayload, VerifiedTransportPiece,
};
use crate::error::{
    InitialWindowGeometry, InitialWindowProgressParams, TransportAlreadyClaimedOutputErrorParams,
    TransportDeclarationValidationRefusalParams, TransportError,
    TransportKeyPayloadMismatchErrorParams, TransportLiveLeaseConflictErrorParams,
    TransportMemberSourceErrorParams, TransportObjectErrorScope, TransportReceiptBoundary,
    TransportReplayedFailureErrorParams, TransportResumableWindowProgress,
    TransportWindowProgressParams, TransportWindowProgressState, VerifiedWindowPieceCount,
};

use super::interface::{
    InternalBoxedPortReturn, TransportDisconnectRule, TransportPieceCorruptionRule,
    TransportSubstituteFaultPersistence, TransportSubstituteServiceState,
};

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) const fn service_state_label(state: &TransportSubstituteServiceState) -> &'static str {
    match state {
        TransportSubstituteServiceState::HealthySwarm => "healthy_swarm",
        TransportSubstituteServiceState::CorruptedPieceFault(_) => "corrupted_piece_fault",
        TransportSubstituteServiceState::DisconnectFault(_) => "disconnect_fault",
        TransportSubstituteServiceState::OpaqueMemberSourceFault(_) => "opaque_member_source_fault",
        TransportSubstituteServiceState::LiveLeaseConflictFault(_) => "live_lease_conflict_fault",
        TransportSubstituteServiceState::KeyPayloadMismatchFault(_) => "key_payload_mismatch_fault",
        TransportSubstituteServiceState::AlreadyClaimedOutputFault(_) => {
            "already_claimed_output_fault"
        }
        TransportSubstituteServiceState::ReplayedFailureFault(_) => "replayed_failure_fault",
    }
}

pub(super) const fn service_state_persistence(
    state: &TransportSubstituteServiceState,
) -> Option<&'static str> {
    match state {
        TransportSubstituteServiceState::HealthySwarm => None,
        TransportSubstituteServiceState::CorruptedPieceFault(rule) => Some(rule.persistence.name()),
        TransportSubstituteServiceState::DisconnectFault(rule) => Some(rule.persistence.name()),
        TransportSubstituteServiceState::OpaqueMemberSourceFault(cfg) => {
            Some(cfg.persistence.name())
        }
        TransportSubstituteServiceState::LiveLeaseConflictFault(cfg) => {
            Some(cfg.persistence.name())
        }
        TransportSubstituteServiceState::KeyPayloadMismatchFault(cfg) => {
            Some(cfg.persistence.name())
        }
        TransportSubstituteServiceState::AlreadyClaimedOutputFault(cfg) => {
            Some(cfg.persistence.name())
        }
        TransportSubstituteServiceState::ReplayedFailureFault(cfg) => Some(cfg.persistence.name()),
    }
}

const fn should_reset_on_trigger(persistence: TransportSubstituteFaultPersistence) -> bool {
    match persistence {
        TransportSubstituteFaultPersistence::OneShot => true,
        TransportSubstituteFaultPersistence::Permanent => false,
    }
}

pub(super) fn project_object_error_scope(target: &SwarmObjectTarget) -> TransportObjectErrorScope {
    let object_root = target.decoded_root();
    match target.identity() {
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            TransportObjectErrorScope::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root,
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => TransportObjectErrorScope::HeaderSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root,
        },
        SwarmObjectIdentity::RootScopedCiphertext => {
            TransportObjectErrorScope::RootScopedCiphertext { object_root }
        }
    }
}

fn format_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = LOWERCASE_HEX_DIGITS[usize::from(byte.wrapping_shr(4))];
        let lo = LOWERCASE_HEX_DIGITS[usize::from(byte & 0x0F_u8)];
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}

pub(super) fn translate_envelope_to_output(
    member: TransportIdentifier,
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    full_envelope: &TransportTransferEnvelope,
    translation_envelope: &RootToLocatorTranslationEnvelope,
    cached_btih: Option<[u8; BTIH_V1_BYTE_LENGTH]>,
) -> (InternalBoxedPortReturn, Option<[u8; BTIH_V1_BYTE_LENGTH]>) {
    let computed_output_form = plan_params.computed_output_form();
    let TransportVerifiedOutputForm::LocatorTranslation(translation_form) = computed_output_form
    else {
        return (
            Err(Box::new(TransportError::declaration_validation_refusal(
                TransportDeclarationValidationRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(plan_params.operation_kind()),
                    idempotency_key: Some(idempotency_key),
                    boundary: TransportReceiptBoundary::EmittedOutput,
                    error: TransportDeclarationError::VerifiedOutputFormMismatch {
                        expected_form: computed_output_form,
                        actual_form: computed_output_form,
                    },
                },
            ))),
            None,
        );
    };

    let target = translation_envelope.target();
    let locator_target = match target.identity() {
        SwarmObjectIdentity::RootScopedCiphertext => SwarmLocatorTargetView::RootOnly {
            object_root: target.decoded_root(),
        },
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: target.decoded_root(),
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root: target.decoded_root(),
        },
    };

    let mut computed_btih: Option<[u8; BTIH_V1_BYTE_LENGTH]> = None;
    let addressing = match translation_form.locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih = if let Some(btih) = cached_btih {
                btih
            } else {
                let fingerprint =
                    match full_envelope.compute_envelope_fingerprint(TransportFingerprintParams {
                        digest_key: TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
                        secret_context: None,
                    }) {
                        Ok(fp) => fp,
                        Err(error) => {
                            return (
                                Err(Box::new(TransportError::declaration_validation_refusal(
                                    TransportDeclarationValidationRefusalParams {
                                        member_identifier: Some(member),
                                        operation_kind: Some(plan_params.operation_kind()),
                                        idempotency_key: Some(idempotency_key),
                                        boundary: TransportReceiptBoundary::EmittedOutput,
                                        error,
                                    },
                                ))),
                                None,
                            );
                        }
                    };
                let mut derived = [0_u8; BTIH_V1_BYTE_LENGTH];
                derived.copy_from_slice(&fingerprint.as_bytes()[..BTIH_V1_BYTE_LENGTH]);
                if derived == [0_u8; BTIH_V1_BYTE_LENGTH] {
                    derived[0] = 1_u8;
                }
                computed_btih = Some(derived);
                derived
            };
            let magnet_uri = format!("{MAGNET_BTIH_PREFIX}{}", format_lowercase_hex(&btih));
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView { btih, magnet_uri })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: translation_envelope.relay_hint_uri().map(str::to_owned),
            })
        }
    };

    let locator = match SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: translation_form.swarm_locator_form(),
        view: SwarmLocatorView {
            target: locator_target,
            addressing,
        },
    }) {
        Ok(loc) => loc,
        Err(err) => {
            return (
                Err(Box::new(TransportError::declaration_validation_refusal(
                    TransportDeclarationValidationRefusalParams {
                        member_identifier: Some(member),
                        operation_kind: Some(plan_params.operation_kind()),
                        idempotency_key: Some(idempotency_key),
                        boundary: TransportReceiptBoundary::EmittedOutput,
                        error: TransportDeclarationError::SwarmLocators(err),
                    },
                ))),
                computed_btih,
            );
        }
    };

    let translation_product = match TransportLocatorTranslationProduct::try_new(
        TransportLocatorTranslationConstructorParams {
            form: translation_form,
            target: target.clone(),
            locator,
        },
    ) {
        Ok(prod) => prod,
        Err(error) => {
            return (
                Err(Box::new(TransportError::declaration_validation_refusal(
                    TransportDeclarationValidationRefusalParams {
                        member_identifier: Some(member),
                        operation_kind: Some(plan_params.operation_kind()),
                        idempotency_key: Some(idempotency_key),
                        boundary: TransportReceiptBoundary::EmittedOutput,
                        error,
                    },
                ))),
                computed_btih,
            );
        }
    };

    (
        Ok(TransportFamilyOutput::LocatorTranslated(
            translation_product,
        )),
        computed_btih,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CorruptedPieceMatch {
    NotMatched,
    Matched {
        offending_piece_index: Option<PieceIndex>,
    },
}

fn match_corrupted_piece_target(
    rule: TransportPieceCorruptionRule,
    envelope: &TransportTransferEnvelope,
) -> CorruptedPieceMatch {
    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(_) => CorruptedPieceMatch::NotMatched,
        TransportTransferEnvelope::AcquireVerifiedPieces(acq) => match acq.selection() {
            PieceAcquisitionSelection::EmptyObjectRootLeaf => match rule.target_piece_index {
                None => CorruptedPieceMatch::Matched {
                    offending_piece_index: None,
                },
                Some(_) => CorruptedPieceMatch::NotMatched,
            },
            PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                match rule.target_piece_index {
                    None => piece_indices.first().copied().map_or(
                        CorruptedPieceMatch::NotMatched,
                        |leading| CorruptedPieceMatch::Matched {
                            offending_piece_index: Some(leading),
                        },
                    ),
                    Some(target_idx) => {
                        if piece_indices.contains(&target_idx) {
                            CorruptedPieceMatch::Matched {
                                offending_piece_index: Some(target_idx),
                            }
                        } else {
                            CorruptedPieceMatch::NotMatched
                        }
                    }
                }
            }
        },
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed) => {
            match seed.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
                    match rule.target_piece_index {
                        None => CorruptedPieceMatch::Matched {
                            offending_piece_index: None,
                        },
                        Some(_) => CorruptedPieceMatch::NotMatched,
                    }
                }
                VerifiedPieceBatchPayload::Pieces { pieces } => match rule.target_piece_index {
                    None => pieces
                        .first()
                        .map(VerifiedTransportPiece::piece_index)
                        .map_or(CorruptedPieceMatch::NotMatched, |leading| {
                            CorruptedPieceMatch::Matched {
                                offending_piece_index: Some(leading),
                            }
                        }),
                    Some(target_idx) => {
                        if pieces.iter().any(|piece| piece.piece_index() == target_idx) {
                            CorruptedPieceMatch::Matched {
                                offending_piece_index: Some(target_idx),
                            }
                        } else {
                            CorruptedPieceMatch::NotMatched
                        }
                    }
                },
            }
        }
    }
}

pub(super) enum PendingFaultAction {
    None,
    OuterEdge(Box<TransportError>),
    CorruptedPiece {
        rule: TransportPieceCorruptionRule,
        offending_piece_index: Option<PieceIndex>,
    },
    Disconnect(TransportDisconnectRule),
}

pub(super) fn evaluate_pending_fault_action(
    active_state: &mut TransportSubstituteServiceState,
    member: TransportIdentifier,
    op: TransportOperationKind,
    idempotency_key: StageIdempotencyKey,
    envelope: &TransportTransferEnvelope,
) -> PendingFaultAction {
    match &*active_state {
        TransportSubstituteServiceState::HealthySwarm => PendingFaultAction::None,
        TransportSubstituteServiceState::OpaqueMemberSourceFault(cfg) => {
            let cloned = cfg.clone();
            if should_reset_on_trigger(cloned.persistence) {
                *active_state = TransportSubstituteServiceState::HealthySwarm;
            }
            PendingFaultAction::OuterEdge(Box::new(TransportError::from_member_source(
                TransportMemberSourceErrorParams {
                    disposition: cloned.disposition,
                    member_identifier: member,
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    source: Box::new(cloned.member_error),
                },
            )))
        }
        TransportSubstituteServiceState::LiveLeaseConflictFault(cfg) => {
            let copied = *cfg;
            if should_reset_on_trigger(copied.persistence) {
                *active_state = TransportSubstituteServiceState::HealthySwarm;
            }
            PendingFaultAction::OuterEdge(Box::new(TransportError::live_lease_conflict(
                TransportLiveLeaseConflictErrorParams {
                    disposition: copied.disposition,
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key,
                    active_fencing_token: copied.active_fencing_token,
                },
            )))
        }
        TransportSubstituteServiceState::KeyPayloadMismatchFault(cfg) => {
            let copied = *cfg;
            if should_reset_on_trigger(copied.persistence) {
                *active_state = TransportSubstituteServiceState::HealthySwarm;
            }
            PendingFaultAction::OuterEdge(Box::new(TransportError::key_payload_mismatch(
                TransportKeyPayloadMismatchErrorParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key,
                    fingerprints: copied.fingerprints,
                },
            )))
        }
        TransportSubstituteServiceState::AlreadyClaimedOutputFault(cfg) => {
            let copied = *cfg;
            if should_reset_on_trigger(copied.persistence) {
                *active_state = TransportSubstituteServiceState::HealthySwarm;
            }
            PendingFaultAction::OuterEdge(Box::new(
                TransportError::already_claimed_single_use_output(
                    TransportAlreadyClaimedOutputErrorParams {
                        disposition: copied.disposition,
                        member_identifier: Some(member),
                        operation_kind: Some(op),
                        idempotency_key,
                    },
                ),
            ))
        }
        TransportSubstituteServiceState::ReplayedFailureFault(cfg) => {
            let cloned = cfg.clone();
            if should_reset_on_trigger(cloned.persistence) {
                *active_state = TransportSubstituteServiceState::HealthySwarm;
            }
            PendingFaultAction::OuterEdge(Box::new(TransportError::replayed_failure(
                TransportReplayedFailureErrorParams {
                    disposition: cloned.disposition,
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key,
                    outcome: cloned.outcome,
                },
            )))
        }
        TransportSubstituteServiceState::CorruptedPieceFault(rule) => {
            let copied = *rule;
            match match_corrupted_piece_target(copied, envelope) {
                CorruptedPieceMatch::NotMatched => PendingFaultAction::None,
                CorruptedPieceMatch::Matched {
                    offending_piece_index,
                } => {
                    if should_reset_on_trigger(copied.persistence) {
                        *active_state = TransportSubstituteServiceState::HealthySwarm;
                    }
                    PendingFaultAction::CorruptedPiece {
                        rule: copied,
                        offending_piece_index,
                    }
                }
            }
        }
        TransportSubstituteServiceState::DisconnectFault(rule) => {
            if matches!(
                envelope,
                TransportTransferEnvelope::TranslateRootToLocator(_)
            ) {
                PendingFaultAction::None
            } else {
                let copied = *rule;
                if should_reset_on_trigger(copied.persistence) {
                    *active_state = TransportSubstituteServiceState::HealthySwarm;
                }
                PendingFaultAction::Disconnect(copied)
            }
        }
    }
}

pub(super) fn build_interrupted_window_progress(
    geometry_form: PieceGeometryForm,
    target_piece_count: u64,
    cumulative_verified_count: u64,
    next_missing_piece_index: Option<PieceIndex>,
) -> TransportResumableWindowProgress {
    let Some(next_missing) = next_missing_piece_index else {
        return TransportResumableWindowProgress::from_initial_geometry(
            InitialWindowProgressParams {
                geometry_form,
                window: InitialWindowGeometry::EmptyObject,
            },
        );
    };
    let clamped_verified = cumulative_verified_count.min(target_piece_count.saturating_sub(1_u64));
    let verified_u32 = u32::try_from(clamped_verified).unwrap_or(u32::MAX);
    if verified_u32 == 0 {
        let floor_after_first = next_missing.index().saturating_add(1_u64);
        let additional_pieces_after_first = target_piece_count.saturating_sub(floor_after_first);
        TransportResumableWindowProgress::from_initial_geometry(InitialWindowProgressParams {
            geometry_form,
            window: InitialWindowGeometry::NonEmpty {
                first_missing_piece_index: next_missing,
                additional_pieces_after_first,
            },
        })
    } else {
        let verified_u64 = u64::from(verified_u32);
        let highest_occupied_bound =
            verified_u64.saturating_add(next_missing.index().saturating_sub(verified_u64));
        let minimum_total_piece_count = highest_occupied_bound.saturating_add(1_u64);
        let additional_pieces_beyond_floor =
            target_piece_count.saturating_sub(minimum_total_piece_count);
        TransportResumableWindowProgress::from_window_state(TransportWindowProgressParams {
            geometry_form,
            state: TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces: VerifiedWindowPieceCount::WindowCount(verified_u32),
                next_missing_piece_index: next_missing,
                additional_pieces_beyond_floor,
            },
        })
    }
}
