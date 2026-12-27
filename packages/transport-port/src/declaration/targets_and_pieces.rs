//! Receipt validation and constructors for [`SwarmObjectTarget`] and [`VerifiedTransportPiece`].

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams, MerkleRoot, MerkleRootView,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceView,
};
use protocol_products::piece_geometry::{
    DecodePieceGeometryReceiptParams, PieceIndex, ResolvePieceSpanParams,
};

use super::interface::{
    MAX_TRANSPORT_PIECE_PAYLOAD_BYTES, MAX_VERIFIED_SLICES_PER_PIECE, TransportObjectTargetForm,
};
use super::interface_declaration::{
    DecodedTargetComponents, InternalDecodedSlicesReturn, InternalDecodedTargetReturn,
    InternalUnitReturn, TransportDeclarationError,
};
use super::interface_products::{
    ReassembleVerifiedPieceReturn, SwarmObjectIdentity, SwarmObjectTarget,
    SwarmObjectTargetConstructorParams, SwarmObjectTargetTryNewReturn, SwarmObjectTargetView,
    ValidateSwarmObjectTargetParams, ValidateSwarmObjectTargetReturn,
    ValidateVerifiedTransportPieceParams, ValidateVerifiedTransportPieceReturn,
    VerifiedTransportPiece, VerifiedTransportPieceConstructorParams,
    VerifiedTransportPieceTryNewReturn, VerifiedTransportPieceView,
};

fn decode_and_check_target(
    form: TransportObjectTargetForm,
    identity: &SwarmObjectIdentity,
    object_root_product: &protocol_products::merkle_commitment::MerkleRootProduct,
    piece_geometry_product: &protocol_products::piece_geometry::PieceGeometryProduct,
) -> InternalDecodedTargetReturn {
    let actual_kind = identity.object_kind();
    if actual_kind != form.object_kind {
        return Err(TransportDeclarationError::ObjectIdentityKindMismatch {
            expected_kind: form.object_kind,
            actual_kind,
        });
    }
    let (deployment_id, parameter_set_digest) = match identity {
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            let dep_view = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(TransportDeclarationError::DeploymentIdentity)?;
            (Some(dep_view), None)
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => {
            let dep_view = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(TransportDeclarationError::DeploymentIdentity)?;
            let param_view = parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(TransportDeclarationError::DeploymentIdentity)?;
            (Some(dep_view), Some(param_view))
        }
        SwarmObjectIdentity::RootScopedCiphertext => (None, None),
    };
    let root_decoded = object_root_product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: form.merkle_root_form(),
        })
        .map_err(TransportDeclarationError::MerkleCommitment)?;
    let object_root = match root_decoded.view {
        MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::ClaimSet { root } => root,
        MerkleRootView::PlaintextAbsent => {
            return Err(TransportDeclarationError::MerkleCommitment(
                protocol_products::merkle_commitment::MerkleCommitmentError::FormDescriptorMismatch,
            ));
        }
    };
    let geometry_view = piece_geometry_product
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: form.geometry_form,
        })
        .map_err(TransportDeclarationError::PieceGeometry)?;
    let geometry = geometry_view.geometry;
    let Some(total_byte_length) = geometry.addressable_extent().total_bytes_u64() else {
        return Err(
            TransportDeclarationError::ExtentExceedsStreamingU64Ceiling {
                total_bytes: geometry.addressable_extent().total_bytes(),
            },
        );
    };
    let piece_size_bytes = geometry.piece_size().bytes();
    let Ok(piece_size_usize) = usize::try_from(piece_size_bytes) else {
        return Err(
            TransportDeclarationError::PieceSizeExceedsTransportCeiling {
                piece_size_bytes,
                max_piece_payload_bytes: MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
            },
        );
    };
    if piece_size_usize > MAX_TRANSPORT_PIECE_PAYLOAD_BYTES {
        return Err(
            TransportDeclarationError::PieceSizeExceedsTransportCeiling {
                piece_size_bytes,
                max_piece_payload_bytes: MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
            },
        );
    }
    Ok(DecodedTargetComponents {
        deployment_id,
        parameter_set_digest,
        object_root,
        geometry,
        total_byte_length,
    })
}

impl SwarmObjectTarget {
    /// Validates `identity`, `object_root`, `piece_geometry`, `u64` streaming ceiling, and `16 MiB` piece ceiling and constructs [`SwarmObjectTarget`].
    pub fn try_new(params: SwarmObjectTargetConstructorParams) -> SwarmObjectTargetTryNewReturn {
        let decoded = decode_and_check_target(
            params.form,
            &params.identity,
            &params.object_root,
            &params.piece_geometry,
        )?;
        Ok(Self {
            form: params.form,
            identity: params.identity,
            object_root_product: params.object_root,
            piece_geometry_product: params.piece_geometry,
            decoded_root: decoded.object_root,
            total_byte_length: decoded.total_byte_length,
            piece_size_bytes: decoded.geometry.piece_size().bytes(),
            piece_count: decoded.geometry.piece_count(),
        })
    }

    /// Validates `self.form == params.accepted_form`, re-decodes constituent product wrappers, and projects [`SwarmObjectTargetView`].
    pub fn validate_receipt(
        &self,
        params: ValidateSwarmObjectTargetParams,
    ) -> ValidateSwarmObjectTargetReturn {
        if self.form != params.accepted_form {
            return Err(TransportDeclarationError::TargetFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        let decoded = decode_and_check_target(
            self.form,
            &self.identity,
            &self.object_root_product,
            &self.piece_geometry_product,
        )?;
        Ok(SwarmObjectTargetView {
            form: self.form,
            deployment_id: decoded.deployment_id,
            parameter_set_digest: decoded.parameter_set_digest,
            object_root: decoded.object_root,
            geometry: decoded.geometry,
            total_byte_length: decoded.total_byte_length,
        })
    }

    /// Returns the closed [`TransportObjectTargetForm`].
    #[must_use]
    pub const fn form(&self) -> TransportObjectTargetForm {
        self.form
    }

    /// Borrows the validated [`SwarmObjectIdentity`].
    #[must_use]
    pub const fn identity(&self) -> &SwarmObjectIdentity {
        &self.identity
    }

    /// Borrows the underlying [`protocol_products::merkle_commitment::MerkleRootProduct`].
    #[must_use]
    pub const fn object_root_product(
        &self,
    ) -> &protocol_products::merkle_commitment::MerkleRootProduct {
        &self.object_root_product
    }

    /// Borrows the underlying [`protocol_products::piece_geometry::PieceGeometryProduct`].
    #[must_use]
    pub const fn piece_geometry_product(
        &self,
    ) -> &protocol_products::piece_geometry::PieceGeometryProduct {
        &self.piece_geometry_product
    }

    /// Returns the decoded `64`-byte object [`MerkleRoot`].
    #[must_use]
    pub const fn decoded_root(&self) -> MerkleRoot {
        self.decoded_root
    }

    /// Returns the validated `u64` object byte length.
    #[must_use]
    pub const fn total_byte_length(&self) -> u64 {
        self.total_byte_length
    }

    /// Returns the validated piece byte width (`<= MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`).
    #[must_use]
    pub const fn piece_size_bytes(&self) -> u32 {
        self.piece_size_bytes
    }

    /// Returns the total piece count covering `total_byte_length`.
    #[must_use]
    pub const fn piece_count(&self) -> u64 {
        self.piece_count
    }
}

fn verify_piece_slices_streaming(
    target_form: TransportObjectTargetForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
    expected_offset: u64,
    expected_byte_length: u32,
    verified_slices: &[MerkleVerifiedSliceProduct],
    mut on_view: impl FnMut(MerkleVerifiedSliceView),
) -> InternalUnitReturn {
    if verified_slices.is_empty() {
        return Err(TransportDeclarationError::EmptyVerifiedSliceList);
    }
    if verified_slices.len() > MAX_VERIFIED_SLICES_PER_PIECE {
        return Err(
            TransportDeclarationError::VerifiedSliceCountExceedsMaximum {
                actual_count: verified_slices.len(),
                max_count: MAX_VERIFIED_SLICES_PER_PIECE,
            },
        );
    }
    let slice_form = target_form.merkle_verified_slice_form();
    let mut running_offset = expected_offset;
    let mut accumulated_bytes_usize: usize = 0;

    for slice_product in verified_slices {
        let decoded = slice_product
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: slice_form,
            })
            .map_err(TransportDeclarationError::MerkleCommitment)?;
        let view = decoded.view;
        if view.root != expected_root || view.total_byte_length != expected_total_bytes {
            return Err(
                TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                    expected_total_bytes,
                    actual_total_bytes: view.total_byte_length,
                },
            );
        }
        let next_bytes_usize = accumulated_bytes_usize
            .checked_add(view.slice_bytes.len())
            .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
        if next_bytes_usize > MAX_TRANSPORT_PIECE_PAYLOAD_BYTES {
            return Err(
                TransportDeclarationError::VerifiedPiecePayloadExceedsMaximum {
                    actual_bytes: next_bytes_usize,
                    max_bytes: MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
                },
            );
        }
        if view.slice_start != running_offset {
            return Err(
                TransportDeclarationError::NonContiguousVerifiedSliceWindow {
                    expected_slice_start: running_offset,
                    actual_slice_start: view.slice_start,
                },
            );
        }
        let slice_len_u64 = u64::try_from(view.slice_bytes.len())
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        running_offset = running_offset
            .checked_add(slice_len_u64)
            .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
        accumulated_bytes_usize = next_bytes_usize;
        on_view(view);
    }

    let actual_verified_bytes = u32::try_from(accumulated_bytes_usize)
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    if actual_verified_bytes != expected_byte_length {
        return Err(TransportDeclarationError::IncompleteVerifiedPieceSpan {
            expected_piece_bytes: expected_byte_length,
            actual_verified_bytes,
        });
    }
    Ok(())
}

fn decode_and_verify_piece_slices(
    target_form: TransportObjectTargetForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
    expected_offset: u64,
    expected_byte_length: u32,
    verified_slices: &[MerkleVerifiedSliceProduct],
) -> InternalDecodedSlicesReturn {
    let mut decoded_views = Vec::with_capacity(verified_slices.len());
    verify_piece_slices_streaming(
        target_form,
        expected_root,
        expected_total_bytes,
        expected_offset,
        expected_byte_length,
        verified_slices,
        |view| decoded_views.push(view),
    )?;
    Ok(decoded_views)
}

impl VerifiedTransportPiece {
    pub(super) fn try_new_with_decoded_target(
        target_view: &SwarmObjectTargetView,
        expected_target_form: TransportObjectTargetForm,
        piece_index: PieceIndex,
        verified_slices: Vec<MerkleVerifiedSliceProduct>,
    ) -> VerifiedTransportPieceTryNewReturn {
        if target_view.form != expected_target_form {
            return Err(TransportDeclarationError::TargetFormMismatch {
                expected_form: expected_target_form,
                actual_form: target_view.form,
            });
        }
        let piece_span = target_view
            .geometry
            .resolve_piece(ResolvePieceSpanParams { piece_index })
            .map_err(TransportDeclarationError::PieceGeometry)?;
        let piece_byte_offset = u64::try_from(piece_span.byte_offset)
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        verify_piece_slices_streaming(
            expected_target_form,
            target_view.object_root,
            target_view.total_byte_length,
            piece_byte_offset,
            piece_span.byte_length,
            &verified_slices,
            |_| {},
        )?;
        Ok(Self {
            target_form: expected_target_form,
            object_root: target_view.object_root,
            total_byte_length: target_view.total_byte_length,
            piece_index,
            piece_byte_offset,
            piece_byte_length: piece_span.byte_length,
            verified_slices,
        })
    }

    pub(super) fn verify_with_decoded_target(
        &self,
        target_view: &SwarmObjectTargetView,
        expected_target_form: TransportObjectTargetForm,
    ) -> InternalUnitReturn {
        if self.target_form != expected_target_form {
            return Err(TransportDeclarationError::TargetFormMismatch {
                expected_form: expected_target_form,
                actual_form: self.target_form,
            });
        }
        let piece_span = target_view
            .geometry
            .resolve_piece(ResolvePieceSpanParams {
                piece_index: self.piece_index,
            })
            .map_err(TransportDeclarationError::PieceGeometry)?;
        let piece_byte_offset = u64::try_from(piece_span.byte_offset)
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        verify_piece_slices_streaming(
            expected_target_form,
            target_view.object_root,
            target_view.total_byte_length,
            piece_byte_offset,
            piece_span.byte_length,
            &self.verified_slices,
            |_| {},
        )
    }

    pub(super) fn validate_with_decoded_target(
        &self,
        target_view: &SwarmObjectTargetView,
        expected_target_form: TransportObjectTargetForm,
    ) -> ValidateVerifiedTransportPieceReturn {
        if self.target_form != expected_target_form {
            return Err(TransportDeclarationError::TargetFormMismatch {
                expected_form: expected_target_form,
                actual_form: self.target_form,
            });
        }
        let piece_span = target_view
            .geometry
            .resolve_piece(ResolvePieceSpanParams {
                piece_index: self.piece_index,
            })
            .map_err(TransportDeclarationError::PieceGeometry)?;
        let piece_byte_offset = u64::try_from(piece_span.byte_offset)
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        let decoded_slices = decode_and_verify_piece_slices(
            expected_target_form,
            target_view.object_root,
            target_view.total_byte_length,
            piece_byte_offset,
            piece_span.byte_length,
            &self.verified_slices,
        )?;
        Ok(VerifiedTransportPieceView {
            target_form: self.target_form,
            object_root: target_view.object_root,
            piece_index: self.piece_index,
            piece_byte_offset,
            piece_byte_length: piece_span.byte_length,
            decoded_slices,
        })
    }

    /// Validates `target`, `piece_index` range, and contiguous `MerkleVerifiedSliceProduct` coverage and constructs [`VerifiedTransportPiece`].
    pub fn try_new(
        params: VerifiedTransportPieceConstructorParams,
    ) -> VerifiedTransportPieceTryNewReturn {
        let target_view = params
            .target
            .validate_receipt(ValidateSwarmObjectTargetParams {
                accepted_form: params.expected_target_form,
            })?;
        Self::try_new_with_decoded_target(
            &target_view,
            params.expected_target_form,
            params.piece_index,
            params.verified_slices,
        )
    }

    /// Validates this piece against `params.target` and `params.expected_target_form` and projects [`VerifiedTransportPieceView`].
    pub fn validate_receipt(
        &self,
        params: ValidateVerifiedTransportPieceParams<'_>,
    ) -> ValidateVerifiedTransportPieceReturn {
        let target_view = params
            .target
            .validate_receipt(ValidateSwarmObjectTargetParams {
                accepted_form: params.expected_target_form,
            })?;
        self.validate_with_decoded_target(&target_view, params.expected_target_form)
    }

    /// Re-decodes all verified slices and concatenates their authenticated `slice_bytes` in order into an exact `piece_byte_length`-byte buffer.
    pub fn reassemble_verified_bytes(&self) -> ReassembleVerifiedPieceReturn {
        let capacity = usize::try_from(self.piece_byte_length)
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        let mut out = Vec::with_capacity(capacity);
        verify_piece_slices_streaming(
            self.target_form,
            self.object_root,
            self.total_byte_length,
            self.piece_byte_offset,
            self.piece_byte_length,
            &self.verified_slices,
            |slice_view| out.extend_from_slice(&slice_view.slice_bytes),
        )?;
        Ok(out)
    }

    /// Returns the closed [`TransportObjectTargetForm`].
    #[must_use]
    pub const fn target_form(&self) -> TransportObjectTargetForm {
        self.target_form
    }

    /// Returns the authenticated `64`-byte object [`MerkleRoot`].
    #[must_use]
    pub const fn object_root(&self) -> MerkleRoot {
        self.object_root
    }

    /// Returns the validated [`PieceIndex`].
    #[must_use]
    pub const fn piece_index(&self) -> PieceIndex {
        self.piece_index
    }

    /// Returns the exact starting byte offset of this piece within `target`.
    #[must_use]
    pub const fn piece_byte_offset(&self) -> u64 {
        self.piece_byte_offset
    }

    /// Returns the exact occupied byte length of this piece.
    #[must_use]
    pub const fn piece_byte_length(&self) -> u32 {
        self.piece_byte_length
    }

    /// Borrows the contiguous [`MerkleVerifiedSliceProduct`] frames composing this piece.
    #[must_use]
    pub fn verified_slices(&self) -> &[MerkleVerifiedSliceProduct] {
        &self.verified_slices
    }
}
