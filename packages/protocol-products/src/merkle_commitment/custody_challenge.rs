//! Form encoder and standalone/relational receipt-decoder conformance check for [`MerkleCustodyChallengeProduct`].

use canonical_codec::field_frame::FieldValue;

use super::codec_framing::{
    challenge_audit_frame_schema, challenge_request_frame_schema, decode_canonical_frame,
    encode_canonical_frame,
};
use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeReturn,
    LeafGeometryParams, MAX_CHALLENGE_PATH_BYTES, MerkleCommitmentError,
    MerkleCustodyChallengeProductTryNewReturn, MerkleRoot, MerkleRootConstructorParams,
};
use super::interface_products::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleCustodyChallengeSuccessReturn,
    MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView,
};
use super::streaming_products::parse_merkle_u64le_prefix;

const CHALLENGE_REQUEST_PHASE_WIRE_CODE: u8 = 1_u8;
const CHALLENGE_AUDIT_PACKET_PHASE_WIRE_CODE: u8 = 2_u8;

fn validate_request_view(
    expected_scheme: CommitmentSchemeId,
    req: &MerkleCustodyChallengeRequestView,
) -> Result<(), MerkleCommitmentError> {
    if req.scheme_id != expected_scheme || req.target_root.scheme_id() != expected_scheme {
        return Err(MerkleCommitmentError::ViewDoesNotMatchForm);
    }
    if req.challenge_nonce == [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES] {
        return Err(MerkleCommitmentError::AllZeroChallengeNonce);
    }
    let total_leaf_count = expected_scheme.total_leaf_count(req.total_byte_length);
    if req.challenged_leaf_index >= total_leaf_count {
        return Err(MerkleCommitmentError::ChallengeLeafIndexOutOfBounds {
            total_leaf_count,
            challenged_leaf_index: req.challenged_leaf_index,
        });
    }
    let expected_leaf_bytes = expected_scheme
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: req.total_byte_length,
            leaf_index: req.challenged_leaf_index,
        })
        .unwrap_or(0);
    if req.expected_leaf_byte_length != expected_leaf_bytes {
        return Err(MerkleCommitmentError::ChallengeLeafByteLengthMismatch {
            expected_leaf_bytes,
            actual_leaf_bytes: req.expected_leaf_byte_length,
        });
    }
    Ok(())
}

fn validate_audit_packet_view(
    expected_scheme: CommitmentSchemeId,
    pkt: &MerkleCustodyChallengeAuditPacketView,
) -> Result<(), MerkleCommitmentError> {
    if pkt.scheme_id != expected_scheme || pkt.target_root.scheme_id() != expected_scheme {
        return Err(MerkleCommitmentError::ViewDoesNotMatchForm);
    }
    if pkt.challenge_nonce == [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES] {
        return Err(MerkleCommitmentError::AllZeroChallengeNonce);
    }
    let total_leaf_count = expected_scheme.total_leaf_count(pkt.total_byte_length);
    if pkt.challenged_leaf_index >= total_leaf_count {
        return Err(MerkleCommitmentError::ChallengeLeafIndexOutOfBounds {
            total_leaf_count,
            challenged_leaf_index: pkt.challenged_leaf_index,
        });
    }
    let expected_leaf_bytes = expected_scheme
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: pkt.total_byte_length,
            leaf_index: pkt.challenged_leaf_index,
        })
        .unwrap_or(0);
    let actual_leaf_bytes = u32::try_from(pkt.leaf_bytes.len()).unwrap_or(u32::MAX);
    if actual_leaf_bytes != expected_leaf_bytes {
        return Err(MerkleCommitmentError::ChallengeLeafByteLengthMismatch {
            expected_leaf_bytes,
            actual_leaf_bytes,
        });
    }
    let prefix_total_bytes = parse_merkle_u64le_prefix(&pkt.merkle_path_bytes)?;
    if prefix_total_bytes != pkt.total_byte_length {
        return Err(MerkleCommitmentError::ChallengePathLengthPrefixMismatch {
            declared_total_bytes: pkt.total_byte_length,
            prefix_total_bytes,
        });
    }
    let expected_path_bytes = expected_scheme
        .expected_single_leaf_path_byte_length(LeafGeometryParams {
            total_byte_length: pkt.total_byte_length,
            leaf_index: pkt.challenged_leaf_index,
        })
        .unwrap_or(MAX_CHALLENGE_PATH_BYTES);
    if pkt.merkle_path_bytes.len() != expected_path_bytes {
        return Err(MerkleCommitmentError::ChallengePathByteLengthMismatch {
            expected_path_bytes,
            actual_path_bytes: pkt.merkle_path_bytes.len(),
        });
    }
    Ok(())
}

fn build_request_fields(req: &MerkleCustodyChallengeRequestView) -> Vec<FieldValue> {
    vec![
        FieldValue::Uint8(CHALLENGE_REQUEST_PHASE_WIRE_CODE),
        FieldValue::Uint8(req.scheme_id.wire_code()),
        FieldValue::Bytes32(req.challenge_nonce),
        FieldValue::Bytes64(req.target_root.to_bytes()),
        FieldValue::Uint64(req.total_byte_length),
        FieldValue::Uint64(req.challenged_leaf_index),
        FieldValue::Uint32(req.expected_leaf_byte_length),
    ]
}

fn build_audit_packet_fields(pkt: &MerkleCustodyChallengeAuditPacketView) -> Vec<FieldValue> {
    vec![
        FieldValue::Uint8(CHALLENGE_AUDIT_PACKET_PHASE_WIRE_CODE),
        FieldValue::Uint8(pkt.scheme_id.wire_code()),
        FieldValue::Bytes32(pkt.challenge_nonce),
        FieldValue::Bytes64(pkt.target_root.to_bytes()),
        FieldValue::Uint64(pkt.total_byte_length),
        FieldValue::Uint64(pkt.challenged_leaf_index),
        FieldValue::Bytes(pkt.leaf_bytes.clone()),
        FieldValue::Bytes(pkt.merkle_path_bytes.clone()),
    ]
}

impl MerkleCustodyChallengeProduct {
    /// Validates `(params.form, params.view)` and encodes a canonical `7`-field `Request` or `8`-field `AuditPacket`
    /// [`MerkleCustodyChallengeProduct`].
    pub fn try_new(
        params: MerkleCustodyChallengeProductConstructorParams,
    ) -> MerkleCustodyChallengeProductTryNewReturn {
        let canonical_bytes = match (params.form, &params.view) {
            (
                MerkleCustodyChallengeForm::Request {
                    scheme_id,
                    codec_kind,
                },
                MerkleCustodyChallengeView::Request(req),
            ) => {
                validate_request_view(scheme_id, req)?;
                let schema = challenge_request_frame_schema()?;
                encode_canonical_frame(codec_kind, schema, build_request_fields(req))?
            }
            (
                MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id,
                    codec_kind,
                },
                MerkleCustodyChallengeView::AuditPacket(pkt),
            ) => {
                validate_audit_packet_view(scheme_id, pkt)?;
                let schema = challenge_audit_frame_schema()?;
                encode_canonical_frame(codec_kind, schema, build_audit_packet_fields(pkt))?
            }
            (
                MerkleCustodyChallengeForm::Request { .. },
                MerkleCustodyChallengeView::AuditPacket(_),
            )
            | (
                MerkleCustodyChallengeForm::AuditPacket { .. },
                MerkleCustodyChallengeView::Request(_),
            ) => return Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        };
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns the closed [`MerkleCustodyChallengeForm`] descriptor of this product.
    #[must_use]
    pub const fn form(&self) -> MerkleCustodyChallengeForm {
        self.form
    }

    /// Validates standalone challenge framing and invariants, and when `params.expected_request` is `Some(request)`
    /// verifies exact `(scheme_id, challenge_nonce, target_root, total_byte_length, challenged_leaf_index)` agreement.
    pub fn decode_receipt(
        &self,
        params: DecodeMerkleCustodyChallengeParams<'_>,
    ) -> DecodeMerkleCustodyChallengeReturn {
        let accepted = params.accepted_form;
        if self.form != accepted {
            return Err(MerkleCommitmentError::FormDescriptorMismatch);
        }
        let view = match accepted {
            MerkleCustodyChallengeForm::Request {
                scheme_id,
                codec_kind,
            } => {
                let schema = challenge_request_frame_schema()?;
                let frame =
                    decode_canonical_frame(codec_kind, schema.clone(), &self.canonical_bytes)?;
                let [
                    FieldValue::Uint8(phase_code),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32(nonce),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total_byte_length),
                    FieldValue::Uint64(challenged_leaf_index),
                    FieldValue::Uint32(expected_leaf_byte_length),
                ] = frame.fields()
                else {
                    return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
                };
                if *phase_code != CHALLENGE_REQUEST_PHASE_WIRE_CODE
                    || *scheme_code != scheme_id.wire_code()
                {
                    return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
                }
                let target_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id,
                    bytes: *root_bytes,
                })?;
                let req = MerkleCustodyChallengeRequestView {
                    scheme_id,
                    challenge_nonce: *nonce,
                    target_root,
                    total_byte_length: *total_byte_length,
                    challenged_leaf_index: *challenged_leaf_index,
                    expected_leaf_byte_length: *expected_leaf_byte_length,
                };
                validate_request_view(scheme_id, &req)?;
                let reencoded =
                    encode_canonical_frame(codec_kind, schema, build_request_fields(&req))?;
                if reencoded != self.canonical_bytes {
                    return Err(MerkleCommitmentError::NonCanonicalReencoding);
                }
                MerkleCustodyChallengeView::Request(req)
            }
            MerkleCustodyChallengeForm::AuditPacket {
                scheme_id,
                codec_kind,
            } => {
                let schema = challenge_audit_frame_schema()?;
                let frame =
                    decode_canonical_frame(codec_kind, schema.clone(), &self.canonical_bytes)?;
                let [
                    FieldValue::Uint8(phase_code),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32(nonce),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total_byte_length),
                    FieldValue::Uint64(challenged_leaf_index),
                    FieldValue::Bytes(leaf_bytes),
                    FieldValue::Bytes(merkle_path_bytes),
                ] = frame.fields()
                else {
                    return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
                };
                if *phase_code != CHALLENGE_AUDIT_PACKET_PHASE_WIRE_CODE
                    || *scheme_code != scheme_id.wire_code()
                {
                    return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
                }
                let target_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id,
                    bytes: *root_bytes,
                })?;
                let pkt = MerkleCustodyChallengeAuditPacketView {
                    scheme_id,
                    challenge_nonce: *nonce,
                    target_root,
                    total_byte_length: *total_byte_length,
                    challenged_leaf_index: *challenged_leaf_index,
                    leaf_bytes: leaf_bytes.clone(),
                    merkle_path_bytes: merkle_path_bytes.clone(),
                };
                validate_audit_packet_view(scheme_id, &pkt)?;
                let reencoded =
                    encode_canonical_frame(codec_kind, schema, build_audit_packet_fields(&pkt))?;
                if reencoded != self.canonical_bytes {
                    return Err(MerkleCommitmentError::NonCanonicalReencoding);
                }
                MerkleCustodyChallengeView::AuditPacket(pkt)
            }
        };

        if let Some(expected_request) = params.expected_request {
            let MerkleCustodyChallengeView::AuditPacket(ref pkt) = view else {
                return Err(MerkleCommitmentError::CustodyChallengeRelationMismatch);
            };
            let req_form = expected_request.form();
            if req_form.is_audit_packet() || req_form.scheme_id() != accepted.scheme_id() {
                return Err(MerkleCommitmentError::CustodyChallengeRelationMismatch);
            }
            let decoded_req =
                expected_request.decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: req_form,
                    expected_request: None,
                })?;
            let MerkleCustodyChallengeView::Request(req_view) = decoded_req.view else {
                return Err(MerkleCommitmentError::CustodyChallengeRelationMismatch);
            };
            if pkt.challenge_nonce != req_view.challenge_nonce
                || pkt.target_root != req_view.target_root
                || pkt.total_byte_length != req_view.total_byte_length
                || pkt.challenged_leaf_index != req_view.challenged_leaf_index
            {
                return Err(MerkleCommitmentError::CustodyChallengeRelationMismatch);
            }
        }

        Ok(DecodeMerkleCustodyChallengeSuccessReturn { view })
    }
}
