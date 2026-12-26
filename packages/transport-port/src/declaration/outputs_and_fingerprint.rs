//! Unified [`TransportTransferEnvelope`] validation and `KMAC256` fingerprinting.

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, MAX_DIGEST_CONTEXT_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH,
};
use protocol_products::merkle_commitment::MerkleOutboardView;
use protocol_products::piece_geometry::{ExtentWireWidth, PieceGeometryWireEncoding};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerView, SwarmLocatorPayloadView, SwarmLocatorView,
};

use super::interface::{
    TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION, TransportOperationKind,
    TransportTransferEnvelopeForm,
};
use super::interface_declaration::{
    InternalBytesReturn, InternalUnitReturn, TransportDeclarationError,
};
use super::interface_envelopes::{
    PieceAcquisitionSelection, TransportFingerprintParams, TransportFingerprintReturn,
    TransportTransferEnvelope, TransportTransferEnvelopeView, ValidateObjectSeedingEnvelopeParams,
    ValidatePieceAcquisitionEnvelopeParams, ValidateRootToLocatorEnvelopeParams,
    ValidateTransportTransferEnvelopeParams, ValidateTransportTransferEnvelopeReturn,
};
use super::interface_products::{
    SwarmObjectTarget, SwarmObjectTargetView, VerifiedPieceBatchPayloadView,
};

fn push_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) -> InternalUnitReturn {
    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    buf.extend_from_slice(&len_u32.to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn push_target_transcript(buf: &mut Vec<u8>, target: &SwarmObjectTargetView) -> InternalUnitReturn {
    buf.push(target.form.object_kind.wire_code());
    buf.push(target.form.commitment_scheme_id.wire_code());
    buf.push(target.form.merkle_codec_kind.wire_code());
    let geom_enc_tag = match target.form.geometry_form.wire_encoding() {
        PieceGeometryWireEncoding::FieldFrame => 1_u8,
        PieceGeometryWireEncoding::EvmAbi => 2_u8,
    };
    let extent_tag = match target.form.geometry_form.extent_width() {
        ExtentWireWidth::SixtyFour => 1_u8,
        ExtentWireWidth::TwoFiftySix => 2_u8,
    };
    buf.push(geom_enc_tag);
    buf.push(target.form.geometry_form.counter_layout().wire_code());
    buf.push(extent_tag);
    match &target.deployment_id {
        Some(dep) => {
            buf.push(1_u8);
            buf.extend_from_slice(&dep.bytes);
        }
        None => buf.push(0_u8),
    }
    match &target.parameter_set_digest {
        Some(param) => {
            buf.push(1_u8);
            buf.extend_from_slice(&param.bytes);
        }
        None => buf.push(0_u8),
    }
    buf.extend_from_slice(target.object_root.as_bytes());
    buf.extend_from_slice(&target.geometry.piece_size().bytes().to_le_bytes());
    buf.extend_from_slice(&target.geometry.piece_group_size().bytes().to_le_bytes());
    buf.extend_from_slice(&target.total_byte_length.to_le_bytes());
    buf.extend_from_slice(&target.geometry.piece_count().to_le_bytes());
    Ok(())
}

fn push_chunk_reduced_bytes(
    buf: &mut Vec<u8>,
    digest_key: &[u8],
    bytes: &[u8],
) -> InternalUnitReturn {
    let total_len_u32 = u32::try_from(bytes.len())
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    buf.extend_from_slice(&total_len_u32.to_le_bytes());
    if bytes.is_empty() {
        buf.extend_from_slice(&0_u32.to_le_bytes());
        return Ok(());
    }
    let chunk_count = bytes
        .len()
        .div_ceil(MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH);
    let chunk_count_u32 = u32::try_from(chunk_count)
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    buf.extend_from_slice(&chunk_count_u32.to_le_bytes());
    for chunk in bytes.chunks(MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH) {
        let chunk_fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key,
            customization: TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: chunk,
            secret_digests: &[],
        })
        .map_err(TransportDeclarationError::IdempotencyPrimitives)?;
        buf.extend_from_slice(chunk_fp.as_bytes());
    }
    Ok(())
}

fn push_outboard_transcript(
    buf: &mut Vec<u8>,
    digest_key: &[u8],
    outboard: &MerkleOutboardView,
) -> InternalUnitReturn {
    buf.push(outboard.scheme_id.wire_code());
    buf.extend_from_slice(outboard.root.as_bytes());
    buf.extend_from_slice(&outboard.total_byte_length.to_le_bytes());
    push_chunk_reduced_bytes(buf, digest_key, &outboard.outboard_bytes)
}

fn push_payload_transcript(
    buf: &mut Vec<u8>,
    digest_key: &[u8],
    payload: &VerifiedPieceBatchPayloadView,
) -> InternalUnitReturn {
    match payload {
        VerifiedPieceBatchPayloadView::EmptyObjectRootLeaf { root_leaf_view } => {
            buf.push(1_u8);
            buf.push(root_leaf_view.scheme_id.wire_code());
            buf.extend_from_slice(root_leaf_view.root.as_bytes());
            buf.extend_from_slice(&root_leaf_view.total_byte_length.to_le_bytes());
            push_chunk_reduced_bytes(buf, digest_key, &root_leaf_view.proof_bytes)?;
            push_chunk_reduced_bytes(buf, digest_key, &root_leaf_view.slice_bytes)?;
            push_chunk_reduced_bytes(buf, digest_key, &root_leaf_view.leading_leaf_prefix_bytes)?;
            push_chunk_reduced_bytes(buf, digest_key, &root_leaf_view.trailing_leaf_suffix_bytes)?;
        }
        VerifiedPieceBatchPayloadView::Pieces { pieces } => {
            buf.push(2_u8);
            let piece_count_u32 = u32::try_from(pieces.len())
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            buf.extend_from_slice(&piece_count_u32.to_le_bytes());
            for piece in pieces {
                buf.extend_from_slice(&piece.piece_index.index().to_le_bytes());
                buf.extend_from_slice(&piece.piece_byte_offset.to_le_bytes());
                buf.extend_from_slice(&piece.piece_byte_length.to_le_bytes());
                let slice_count_u32 = u32::try_from(piece.decoded_slices.len())
                    .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
                buf.extend_from_slice(&slice_count_u32.to_le_bytes());
                for slice in &piece.decoded_slices {
                    buf.extend_from_slice(&slice.slice_start.to_le_bytes());
                    buf.extend_from_slice(&slice.first_leaf_index.to_le_bytes());
                    buf.extend_from_slice(&slice.spanned_leaf_count.to_le_bytes());
                    buf.extend_from_slice(&slice.final_leaf_byte_length.to_le_bytes());
                    push_chunk_reduced_bytes(buf, digest_key, &slice.proof_bytes)?;
                    push_chunk_reduced_bytes(buf, digest_key, &slice.slice_bytes)?;
                    push_chunk_reduced_bytes(buf, digest_key, &slice.leading_leaf_prefix_bytes)?;
                    push_chunk_reduced_bytes(buf, digest_key, &slice.trailing_leaf_suffix_bytes)?;
                }
            }
        }
    }
    Ok(())
}

fn push_locators_transcript(
    buf: &mut Vec<u8>,
    locators: &[SwarmLocatorView],
) -> InternalUnitReturn {
    let count_u32 = u32::try_from(locators.len())
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    buf.extend_from_slice(&count_u32.to_le_bytes());
    for locator in locators {
        buf.push(locator.target.scope().wire_code());
        buf.push(locator.addressing.locator_kind().wire_code());
        match &locator.addressing {
            SwarmLocatorPayloadView::BitTorrentV1(bt) => {
                buf.extend_from_slice(&bt.btih);
                push_len_prefixed_bytes(buf, bt.magnet_uri.as_bytes())?;
            }
            SwarmLocatorPayloadView::MerkleStreamNative(ms) => match &ms.relay_hint_uri {
                Some(uri) => {
                    buf.push(1_u8);
                    push_len_prefixed_bytes(buf, uri.as_bytes())?;
                }
                None => buf.push(0_u8),
            },
        }
    }
    Ok(())
}

fn push_peers_transcript(buf: &mut Vec<u8>, peers: &[CandidatePeerView]) -> InternalUnitReturn {
    let count_u32 = u32::try_from(peers.len())
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    buf.extend_from_slice(&count_u32.to_le_bytes());
    for peer in peers {
        let key = peer.deduplication_key();
        buf.push(key.object_root.scheme_id().wire_code());
        buf.extend_from_slice(key.object_root.as_bytes());
        buf.push(key.endpoint.kind().wire_code());
        match &key.endpoint {
            CandidatePeerEndpoint::Ipv4(v4) => {
                buf.extend_from_slice(&v4.octets);
                buf.extend_from_slice(&v4.port.to_le_bytes());
            }
            CandidatePeerEndpoint::Ipv6(v6) => {
                buf.extend_from_slice(&v6.octets);
                buf.extend_from_slice(&v6.port.to_le_bytes());
            }
            CandidatePeerEndpoint::OverlayRelay(relay) => {
                buf.extend_from_slice(&relay.endpoint_id);
                push_len_prefixed_bytes(buf, relay.relay_uri.as_bytes())?;
            }
        }
    }
    Ok(())
}

fn assemble_envelope_public_transcript(
    view: &TransportTransferEnvelopeView,
    digest_key: &[u8],
) -> InternalBytesReturn {
    let mut buf = Vec::with_capacity(256);
    match view {
        TransportTransferEnvelopeView::TranslateRootToLocator(inner) => {
            buf.push(inner.form.operation_kind().wire_code());
            buf.push(inner.form.locator_form().locator_kind().wire_code());
            buf.push(inner.form.locator_form().codec_kind().wire_code());
            push_target_transcript(&mut buf, &inner.target)?;
            push_outboard_transcript(&mut buf, digest_key, &inner.outboard)?;
            push_payload_transcript(&mut buf, digest_key, &inner.verified_payload)?;
            match &inner.relay_hint_uri {
                Some(uri) => {
                    buf.push(1_u8);
                    push_len_prefixed_bytes(&mut buf, uri.as_bytes())?;
                }
                None => buf.push(0_u8),
            }
        }
        TransportTransferEnvelopeView::AcquireVerifiedPieces(inner) => {
            buf.push(inner.form.operation_kind().wire_code());
            buf.push(inner.form.locator_form().locator_kind().wire_code());
            buf.push(inner.form.locator_form().codec_kind().wire_code());
            if let Some(peer_form) = inner.form.candidate_peer_form() {
                buf.push(peer_form.policy().wire_code());
            }
            push_target_transcript(&mut buf, &inner.target)?;
            push_locators_transcript(&mut buf, &inner.locators)?;
            match &inner.selection {
                PieceAcquisitionSelection::EmptyObjectRootLeaf => buf.push(1_u8),
                PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                    buf.push(2_u8);
                    let count_u32 = u32::try_from(piece_indices.len())
                        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
                    buf.extend_from_slice(&count_u32.to_le_bytes());
                    for idx in piece_indices {
                        buf.extend_from_slice(&idx.index().to_le_bytes());
                    }
                }
            }
            push_peers_transcript(&mut buf, &inner.candidate_peers)?;
        }
        TransportTransferEnvelopeView::StageVerifiedObjectForSeeding(inner) => {
            buf.push(inner.form.operation_kind().wire_code());
            buf.push(inner.form.locator_form().locator_kind().wire_code());
            buf.push(inner.form.locator_form().codec_kind().wire_code());
            if let Some(peer_form) = inner.form.candidate_peer_form() {
                buf.push(peer_form.policy().wire_code());
            }
            push_target_transcript(&mut buf, &inner.target)?;
            push_locators_transcript(&mut buf, &inner.locators)?;
            push_outboard_transcript(&mut buf, digest_key, &inner.outboard)?;
            push_payload_transcript(&mut buf, digest_key, &inner.verified_payload)?;
            push_peers_transcript(&mut buf, &inner.candidate_peers)?;
        }
    }
    Ok(buf)
}

fn reduce_public_transcript(mut transcript: Vec<u8>, digest_key: &[u8]) -> InternalBytesReturn {
    while transcript.len() > MAX_DIGEST_CONTEXT_BYTE_LENGTH {
        let mut next = Vec::with_capacity(
            transcript
                .len()
                .div_ceil(MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH)
                .saturating_mul(64)
                .saturating_add(9),
        );
        // Domain-separate chunk-reduced transcripts from unreduced transcripts (which begin with TransportOperationKind::wire_code() in 1..=3).
        next.push(0xFF_u8);
        push_chunk_reduced_bytes(&mut next, digest_key, &transcript)?;
        transcript = next;
    }
    Ok(transcript)
}

impl TransportTransferEnvelope {
    /// Projects the closed [`TransportTransferEnvelopeForm`].
    #[must_use]
    pub const fn form(&self) -> TransportTransferEnvelopeForm {
        match self {
            Self::TranslateRootToLocator(inner) => inner.form(),
            Self::AcquireVerifiedPieces(inner) => inner.form(),
            Self::StageVerifiedObjectForSeeding(inner) => inner.form(),
        }
    }

    /// Projects the [`TransportOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> TransportOperationKind {
        self.form().operation_kind()
    }

    /// Borrows the [`SwarmObjectTarget`].
    #[must_use]
    pub const fn target(&self) -> &SwarmObjectTarget {
        match self {
            Self::TranslateRootToLocator(inner) => inner.target(),
            Self::AcquireVerifiedPieces(inner) => inner.target(),
            Self::StageVerifiedObjectForSeeding(inner) => inner.target(),
        }
    }

    /// Checks `self.form() == params.accepted_form` and delegates receipt validation to the inner envelope arm.
    pub fn validate_receipt(
        &self,
        params: ValidateTransportTransferEnvelopeParams,
    ) -> ValidateTransportTransferEnvelopeReturn {
        if self.form() != params.accepted_form {
            return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form(),
            });
        }
        match self {
            Self::TranslateRootToLocator(inner) => inner
                .validate_receipt(ValidateRootToLocatorEnvelopeParams {
                    accepted_form: params.accepted_form,
                })
                .map(TransportTransferEnvelopeView::TranslateRootToLocator),
            Self::AcquireVerifiedPieces(inner) => inner
                .validate_receipt(ValidatePieceAcquisitionEnvelopeParams {
                    accepted_form: params.accepted_form,
                })
                .map(TransportTransferEnvelopeView::AcquireVerifiedPieces),
            Self::StageVerifiedObjectForSeeding(inner) => inner
                .validate_receipt(ValidateObjectSeedingEnvelopeParams {
                    accepted_form: params.accepted_form,
                })
                .map(TransportTransferEnvelopeView::StageVerifiedObjectForSeeding),
        }
    }

    /// Computes a deterministic domain-separated `64`-byte `KMAC256` [`InputFingerprint`] under [`TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION`].
    pub fn compute_envelope_fingerprint(
        &self,
        params: TransportFingerprintParams<'_>,
    ) -> TransportFingerprintReturn {
        let validated = self.validate_receipt(ValidateTransportTransferEnvelopeParams {
            accepted_form: self.form(),
        })?;
        if let Some(secret) = params.secret_context
            && (params.digest_key.is_empty()
                || params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH)
        {
            let _ = secret
                .keyed_digest(KeyedDigestParams {
                    digest_key: params.digest_key,
                    customization: TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
                    context: &[],
                })
                .map_err(TransportDeclarationError::SecretWrapper)?;
        }
        let raw_transcript = assemble_envelope_public_transcript(&validated, params.digest_key)?;
        let public_transcript = reduce_public_transcript(raw_transcript, params.digest_key)?;
        match params.secret_context {
            Some(secret) => {
                let secret_digest = secret
                    .keyed_digest(KeyedDigestParams {
                        digest_key: params.digest_key,
                        customization: TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
                        context: &public_transcript,
                    })
                    .map_err(TransportDeclarationError::SecretWrapper)?;
                let digests = [secret_digest];
                InputFingerprint::from_components(CompositeInputFingerprintParams {
                    digest_key: params.digest_key,
                    customization: TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
                    public_input_bytes: &public_transcript,
                    secret_digests: &digests,
                })
                .map_err(TransportDeclarationError::IdempotencyPrimitives)
            }
            None => InputFingerprint::from_components(CompositeInputFingerprintParams {
                digest_key: params.digest_key,
                customization: TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
                public_input_bytes: &public_transcript,
                secret_digests: &[],
            })
            .map_err(TransportDeclarationError::IdempotencyPrimitives),
        }
    }
}
