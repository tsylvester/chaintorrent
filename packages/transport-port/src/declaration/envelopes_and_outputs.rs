//! Constructors, receipt validators, and domain-separated `KMAC256` fingerprinting for transfer input envelopes and verified family output products.

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{DecodeMerkleOutboardParams, MerkleOutboardProduct};
use protocol_products::piece_geometry::ResolvePieceSpanParams;
use protocol_products::swarm_locators::{
    CandidatePeerDeduplicationKey, CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, MerkleStreamLocatorView, SwarmLocatorForm,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::batches_and_translation::validate_locator_matches_target;
use super::interface::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    MAX_TRANSPORT_PIECE_BATCH_COUNT, TransportObjectTargetForm, TransportTransferEnvelopeForm,
};
use super::interface_declaration::{
    InternalLocatorsViewReturn, InternalOutboardViewReturn, InternalPeersViewReturn,
    InternalUnitReturn, TransportDeclarationError,
};
use super::interface_envelopes::{
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionEnvelopeTryNewReturn,
    PieceAcquisitionEnvelopeView, PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope,
    RootToLocatorTranslationEnvelope, RootToLocatorTranslationEnvelopeConstructorParams,
    RootToLocatorTranslationEnvelopeTryNewReturn, RootToLocatorTranslationEnvelopeView,
    ValidatePieceAcquisitionEnvelopeParams, ValidatePieceAcquisitionEnvelopeReturn,
    ValidateRootToLocatorEnvelopeParams, ValidateRootToLocatorEnvelopeReturn,
};
use super::interface_products::{
    SwarmObjectIdentity, SwarmObjectTarget, SwarmObjectTargetView, ValidateSwarmObjectTargetParams,
    VerifiedPieceBatchPayload, VerifiedPieceBatchPayloadView,
};

pub(super) fn validate_locator_set(
    locators: &[SwarmLocatorProduct],
    accepted_form: SwarmLocatorForm,
    target_view: &SwarmObjectTargetView,
) -> InternalLocatorsViewReturn {
    if locators.is_empty() {
        return Err(TransportDeclarationError::EmptyLocatorSet);
    }
    if locators.len() > MAX_TRANSPORT_LOCATOR_SET_COUNT {
        return Err(TransportDeclarationError::LocatorSetExceedsMaximum {
            actual_count: locators.len(),
            max_count: MAX_TRANSPORT_LOCATOR_SET_COUNT,
        });
    }
    let mut views = Vec::with_capacity(locators.len());
    for (idx, locator) in locators.iter().enumerate() {
        if let Some(prefix) = locators.get(..idx)
            && prefix.contains(locator)
        {
            return Err(TransportDeclarationError::DuplicateSwarmLocatorInSet);
        }
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams { accepted_form })
            .map_err(TransportDeclarationError::SwarmLocators)?;
        validate_locator_matches_target(target_view, &decoded.view)?;
        if views.contains(&decoded.view) {
            return Err(TransportDeclarationError::DuplicateSwarmLocatorInSet);
        }
        views.push(decoded.view);
    }
    Ok(views)
}

pub(super) fn validate_candidate_peer_set(
    candidate_peers: &[CandidatePeerProduct],
    accepted_form: CandidatePeerForm,
    expected_root: protocol_products::merkle_commitment::MerkleRoot,
) -> InternalPeersViewReturn {
    if candidate_peers.len() > MAX_TRANSPORT_CANDIDATE_PEERS {
        return Err(
            TransportDeclarationError::CandidatePeerCountExceedsMaximum {
                actual_count: candidate_peers.len(),
                max_count: MAX_TRANSPORT_CANDIDATE_PEERS,
            },
        );
    }
    let mut seen_keys: BTreeSet<CandidatePeerDeduplicationKey> = BTreeSet::new();
    let mut views = Vec::with_capacity(candidate_peers.len());
    for peer in candidate_peers {
        let decoded = peer
            .decode_receipt(DecodeCandidatePeerParams { accepted_form })
            .map_err(TransportDeclarationError::SwarmLocators)?;
        if decoded.view.object_root != expected_root {
            return Err(TransportDeclarationError::CandidatePeerRootDisagreement);
        }
        if !seen_keys.insert(decoded.view.deduplication_key()) {
            return Err(TransportDeclarationError::DuplicateCandidatePeerEndpoint);
        }
        views.push(decoded.view);
    }
    Ok(views)
}

pub(super) fn verify_candidate_peer_set(
    candidate_peers: &[CandidatePeerProduct],
    accepted_form: CandidatePeerForm,
    expected_root: protocol_products::merkle_commitment::MerkleRoot,
) -> InternalUnitReturn {
    if candidate_peers.len() > MAX_TRANSPORT_CANDIDATE_PEERS {
        return Err(
            TransportDeclarationError::CandidatePeerCountExceedsMaximum {
                actual_count: candidate_peers.len(),
                max_count: MAX_TRANSPORT_CANDIDATE_PEERS,
            },
        );
    }
    let mut seen_keys: BTreeSet<CandidatePeerDeduplicationKey> = BTreeSet::new();
    for peer in candidate_peers {
        let decoded = peer
            .decode_receipt(DecodeCandidatePeerParams { accepted_form })
            .map_err(TransportDeclarationError::SwarmLocators)?;
        if decoded.view.object_root != expected_root {
            return Err(TransportDeclarationError::CandidatePeerRootDisagreement);
        }
        if !seen_keys.insert(decoded.view.deduplication_key()) {
            return Err(TransportDeclarationError::DuplicateCandidatePeerEndpoint);
        }
    }
    Ok(())
}

pub(super) fn verify_outboard_for_target(
    outboard: &MerkleOutboardProduct,
    target_view: &SwarmObjectTargetView,
) -> InternalUnitReturn {
    let _ = validate_outboard_for_target(outboard, target_view)?;
    Ok(())
}

pub(super) fn validate_outboard_for_target(
    outboard: &MerkleOutboardProduct,
    target_view: &SwarmObjectTargetView,
) -> InternalOutboardViewReturn {
    let decoded = outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: target_view.form.merkle_outboard_form(),
        })
        .map_err(TransportDeclarationError::MerkleCommitment)?;
    if decoded.view.root != target_view.object_root
        || decoded.view.total_byte_length != target_view.total_byte_length
    {
        return Err(
            TransportDeclarationError::OutboardRootOrExtentDisagreement {
                expected_total_bytes: target_view.total_byte_length,
                actual_total_bytes: decoded.view.total_byte_length,
            },
        );
    }
    Ok(decoded.view)
}

fn verify_translation_relay_hint(
    target: &SwarmObjectTarget,
    target_view: &SwarmObjectTargetView,
    target_form: TransportObjectTargetForm,
    emitted_locator_kind: SwarmLocatorKind,
    emitted_swarm_codec_kind: protocol_products::swarm_locators::SwarmCodecKind,
    relay_hint_uri: &Option<String>,
) -> InternalUnitReturn {
    match emitted_locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            if relay_hint_uri.is_some() {
                return Err(TransportDeclarationError::RelayHintForbiddenOnBitTorrentLocator);
            }
        }
        SwarmLocatorKind::MerkleStreamNative => {
            let locator_target = match target.identity() {
                SwarmObjectIdentity::RootScopedCiphertext => SwarmLocatorTargetView::RootOnly {
                    object_root: target_view.object_root,
                },
                SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
                    SwarmLocatorTargetView::DeploymentCiphertext {
                        deployment_id: deployment_id.clone(),
                        object_root: target_view.object_root,
                    }
                }
                SwarmObjectIdentity::HeaderSidecar {
                    deployment_id,
                    parameter_set_digest,
                } => SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id: deployment_id.clone(),
                    parameter_set_digest: parameter_set_digest.clone(),
                    object_root: target_view.object_root,
                },
            };
            let _ = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                form: target_form.expected_swarm_locator_form(
                    SwarmLocatorKind::MerkleStreamNative,
                    emitted_swarm_codec_kind,
                ),
                view: SwarmLocatorView {
                    target: locator_target,
                    addressing: SwarmLocatorPayloadView::MerkleStreamNative(
                        MerkleStreamLocatorView {
                            relay_hint_uri: relay_hint_uri.clone(),
                        },
                    ),
                },
            })
            .map_err(TransportDeclarationError::SwarmLocators)?;
        }
    }
    Ok(())
}

fn verify_translation_envelope_parts(
    form: TransportTransferEnvelopeForm,
    target: &SwarmObjectTarget,
    outboard: &MerkleOutboardProduct,
    verified_payload: &VerifiedPieceBatchPayload,
    relay_hint_uri: &Option<String>,
) -> InternalUnitReturn {
    let TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form,
        emitted_locator_kind,
        emitted_swarm_codec_kind,
    } = form
    else {
        let fallback_expected = TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form: form.target_form(),
            emitted_locator_kind: form.locator_form().locator_kind(),
            emitted_swarm_codec_kind: form.locator_form().codec_kind(),
        };
        return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    verify_outboard_for_target(outboard, &target_view)?;
    verify_translation_relay_hint(
        target,
        &target_view,
        target_form,
        emitted_locator_kind,
        emitted_swarm_codec_kind,
        relay_hint_uri,
    )?;

    let delivered_pieces =
        verified_payload.verify_with_decoded_target(&target_view, target_form)?;
    if matches!(verified_payload, VerifiedPieceBatchPayload::Pieces { .. }) {
        let expected_piece_count = target.piece_count();
        let Ok(expected_usize) = usize::try_from(expected_piece_count) else {
            return Err(
                TransportDeclarationError::TranslationRequiresCompleteObjectPieces {
                    expected_piece_count,
                    actual_piece_count: delivered_pieces,
                },
            );
        };
        if delivered_pieces != expected_usize {
            return Err(
                TransportDeclarationError::TranslationRequiresCompleteObjectPieces {
                    expected_piece_count,
                    actual_piece_count: delivered_pieces,
                },
            );
        }
    }

    Ok(())
}

fn validate_translation_envelope_parts(
    form: TransportTransferEnvelopeForm,
    target: &SwarmObjectTarget,
    outboard: &MerkleOutboardProduct,
    verified_payload: &VerifiedPieceBatchPayload,
    relay_hint_uri: &Option<String>,
) -> ValidateRootToLocatorEnvelopeReturn {
    let TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form,
        emitted_locator_kind,
        emitted_swarm_codec_kind,
    } = form
    else {
        let fallback_expected = TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form: form.target_form(),
            emitted_locator_kind: form.locator_form().locator_kind(),
            emitted_swarm_codec_kind: form.locator_form().codec_kind(),
        };
        return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    let outboard_view = validate_outboard_for_target(outboard, &target_view)?;
    verify_translation_relay_hint(
        target,
        &target_view,
        target_form,
        emitted_locator_kind,
        emitted_swarm_codec_kind,
        relay_hint_uri,
    )?;

    let payload_view = verified_payload.validate_with_decoded_target(&target_view, target_form)?;
    if let VerifiedPieceBatchPayloadView::Pieces { ref pieces } = payload_view {
        let expected_piece_count = target.piece_count();
        let Ok(expected_usize) = usize::try_from(expected_piece_count) else {
            return Err(
                TransportDeclarationError::TranslationRequiresCompleteObjectPieces {
                    expected_piece_count,
                    actual_piece_count: pieces.len(),
                },
            );
        };
        if pieces.len() != expected_usize {
            return Err(
                TransportDeclarationError::TranslationRequiresCompleteObjectPieces {
                    expected_piece_count,
                    actual_piece_count: pieces.len(),
                },
            );
        }
    }

    Ok(RootToLocatorTranslationEnvelopeView {
        form,
        target: target_view,
        outboard: outboard_view,
        verified_payload: payload_view,
        relay_hint_uri: relay_hint_uri.clone(),
    })
}

impl RootToLocatorTranslationEnvelope {
    /// Validates translation form, target, outboard, relay hint, and complete verified object coverage and constructs [`RootToLocatorTranslationEnvelope`].
    pub fn try_new(
        params: RootToLocatorTranslationEnvelopeConstructorParams,
    ) -> RootToLocatorTranslationEnvelopeTryNewReturn {
        verify_translation_envelope_parts(
            params.form,
            &params.target,
            &params.outboard,
            &params.verified_payload,
            &params.relay_hint_uri,
        )?;
        Ok(Self {
            form: params.form,
            target: params.target,
            outboard: params.outboard,
            verified_payload: params.verified_payload,
            relay_hint_uri: params.relay_hint_uri,
        })
    }

    /// Validates `self.form == params.accepted_form`, re-verifies all constituent slots, and projects [`RootToLocatorTranslationEnvelopeView`].
    pub fn validate_receipt(
        &self,
        params: ValidateRootToLocatorEnvelopeParams,
    ) -> ValidateRootToLocatorEnvelopeReturn {
        if self.form != params.accepted_form {
            return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        validate_translation_envelope_parts(
            self.form,
            &self.target,
            &self.outboard,
            &self.verified_payload,
            &self.relay_hint_uri,
        )
    }

    /// Returns the closed [`TransportTransferEnvelopeForm`].
    #[must_use]
    pub const fn form(&self) -> TransportTransferEnvelopeForm {
        self.form
    }

    /// Borrows the [`SwarmObjectTarget`].
    #[must_use]
    pub const fn target(&self) -> &SwarmObjectTarget {
        &self.target
    }

    /// Borrows the [`MerkleOutboardProduct`].
    #[must_use]
    pub const fn outboard(&self) -> &MerkleOutboardProduct {
        &self.outboard
    }

    /// Borrows the complete [`VerifiedPieceBatchPayload`].
    #[must_use]
    pub const fn verified_payload(&self) -> &VerifiedPieceBatchPayload {
        &self.verified_payload
    }

    /// Borrows the optional DNS relay hint URI.
    #[must_use]
    pub fn relay_hint_uri(&self) -> Option<&str> {
        self.relay_hint_uri.as_deref()
    }
}

fn validate_acquisition_envelope_parts(
    form: TransportTransferEnvelopeForm,
    target: &SwarmObjectTarget,
    locators: &[SwarmLocatorProduct],
    selection: &PieceAcquisitionSelection,
    candidate_peers: &[CandidatePeerProduct],
) -> ValidatePieceAcquisitionEnvelopeReturn {
    let TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form,
        accepted_locator_kind,
        swarm_codec_kind,
        candidate_peer_policy,
    } = form
    else {
        let fallback_expected = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form: form.target_form(),
            accepted_locator_kind: form.locator_form().locator_kind(),
            swarm_codec_kind: form.locator_form().codec_kind(),
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        };
        return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    if candidate_peer_policy == CandidatePeerPolicy::ObservedUnfiltered {
        return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
    }
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    let expected_locator_form =
        target_form.expected_swarm_locator_form(accepted_locator_kind, swarm_codec_kind);
    let locator_views = validate_locator_set(locators, expected_locator_form, &target_view)?;

    match selection {
        PieceAcquisitionSelection::EmptyObjectRootLeaf => {
            if target.piece_count() > 0 {
                return Err(TransportDeclarationError::NonEmptyObjectRequiresPieceBatch);
            }
        }
        PieceAcquisitionSelection::MissingPieces { piece_indices } => {
            if target.piece_count() == 0 {
                let actual_piece_count = u64::try_from(piece_indices.len())
                    .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
                return Err(
                    TransportDeclarationError::EmptyObjectRequiresRootLeafPayload {
                        actual_piece_count,
                    },
                );
            }
            if piece_indices.is_empty() {
                return Err(TransportDeclarationError::EmptyMissingPieceSelection);
            }
            if piece_indices.len() > MAX_TRANSPORT_PIECE_BATCH_COUNT {
                return Err(
                    TransportDeclarationError::MissingPieceSelectionExceedsMaximum {
                        actual_count: piece_indices.len(),
                        max_count: MAX_TRANSPORT_PIECE_BATCH_COUNT,
                    },
                );
            }
            let mut previous_index: Option<u64> = None;
            for &piece_index in piece_indices {
                let _ = target_view
                    .geometry
                    .resolve_piece(ResolvePieceSpanParams { piece_index })
                    .map_err(TransportDeclarationError::PieceGeometry)?;
                if let Some(prev) = previous_index
                    && prev >= piece_index.index()
                {
                    return Err(
                        TransportDeclarationError::NonAscendingMissingPieceSelection {
                            previous_piece_index: prev,
                            offending_piece_index: piece_index.index(),
                        },
                    );
                }
                previous_index = Some(piece_index.index());
            }
        }
    }

    let peer_form = match candidate_peer_policy {
        CandidatePeerPolicy::LocalNetworkAdmitted => CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted => CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::ObservedUnfiltered => {
            return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
        }
    };
    let peer_views =
        validate_candidate_peer_set(candidate_peers, peer_form, target_view.object_root)?;

    Ok(PieceAcquisitionEnvelopeView {
        form,
        target: target_view,
        locators: locator_views,
        selection: selection.clone(),
        candidate_peers: peer_views,
    })
}

impl PieceAcquisitionTransferEnvelope {
    /// Validates acquisition form, peer dial policy, deduplicated locators, resumable selection, and deduplicated candidate peers and constructs [`PieceAcquisitionTransferEnvelope`].
    pub fn try_new(
        params: PieceAcquisitionEnvelopeConstructorParams,
    ) -> PieceAcquisitionEnvelopeTryNewReturn {
        let _ = validate_acquisition_envelope_parts(
            params.form,
            &params.target,
            &params.locators,
            &params.selection,
            &params.candidate_peers,
        )?;
        Ok(Self {
            form: params.form,
            target: params.target,
            locators: params.locators,
            selection: params.selection,
            candidate_peers: params.candidate_peers,
        })
    }

    /// Validates `self.form == params.accepted_form`, re-verifies all constituent slots, and projects [`PieceAcquisitionEnvelopeView`].
    pub fn validate_receipt(
        &self,
        params: ValidatePieceAcquisitionEnvelopeParams,
    ) -> ValidatePieceAcquisitionEnvelopeReturn {
        if self.form != params.accepted_form {
            return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        validate_acquisition_envelope_parts(
            self.form,
            &self.target,
            &self.locators,
            &self.selection,
            &self.candidate_peers,
        )
    }

    /// Returns the closed [`TransportTransferEnvelopeForm`].
    #[must_use]
    pub const fn form(&self) -> TransportTransferEnvelopeForm {
        self.form
    }

    /// Borrows the [`SwarmObjectTarget`].
    #[must_use]
    pub const fn target(&self) -> &SwarmObjectTarget {
        &self.target
    }

    /// Borrows the deduplicated compatible [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }

    /// Borrows the [`PieceAcquisitionSelection`].
    #[must_use]
    pub const fn selection(&self) -> &PieceAcquisitionSelection {
        &self.selection
    }

    /// Borrows the deduplicated [`CandidatePeerProduct`] slice.
    #[must_use]
    pub fn candidate_peers(&self) -> &[CandidatePeerProduct] {
        &self.candidate_peers
    }
}
