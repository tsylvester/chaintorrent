//! Form-encoder constructors (`try_new`), form projections (`form`), receipt-decoder conformance checks
//! (`decode_receipt`), and shared canonical codec framing helpers for [`SwarmLocatorProduct`].

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameCodec, FieldFrameCodecConstructorParams,
    FieldFrameConstructorParams, FieldFrameSchema, FieldValue, ICanonicalWordCodec,
};

use crate::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};

use super::interface::{
    BTIH_V1_BYTE_LENGTH, ENCODING_VERSION_TAG_BYTES, InternalBoolReturn, InternalBtihReturn,
    InternalBytes64Return, InternalBytesReturn, InternalFrameReturn, InternalU8Return,
    InternalU16Return, MAX_SWARM_LOCATOR_ENCODED_BYTES, SwarmCodecKind,
    SwarmLocatorEncodingVersion, SwarmLocatorKind, SwarmLocatorScope, SwarmLocatorsError,
};
use super::interface_products::{
    BitTorrentV1LocatorView, DecodeSwarmLocatorParams, DecodeSwarmLocatorReturn,
    DecodeSwarmLocatorSuccessReturn, DecodedLocatorTargetWithNextIndex,
    InternalDecodedTargetReturn, InternalPayloadViewReturn, MerkleStreamLocatorView,
    SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorProductTryNewReturn, SwarmLocatorTargetView,
    SwarmLocatorView,
};
use super::reachability_and_uris::{
    validate_bittorrent_v1_magnet, validate_merkle_stream_relay_hint,
};

pub(super) fn encode_versioned_frame_with_codec(
    codec_kind: SwarmCodecKind,
    schema: FieldFrameSchema,
    max_outer_bytes: usize,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(SwarmLocatorsError::CanonicalCodec)?;
    let params = EncodeFrameParams { schema };
    let payload = EncodeFramePayload { frame: &frame };
    let encoded = match codec_kind {
        SwarmCodecKind::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams).encode_frame(params, payload)
        }
        SwarmCodecKind::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams).encode_frame(params, payload)
        }
    }
    .map_err(SwarmLocatorsError::CanonicalCodec)?;
    let Some(versioned_len) = ENCODING_VERSION_TAG_BYTES.checked_add(encoded.bytes.len()) else {
        return Err(SwarmLocatorsError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: max_outer_bytes,
                actual_bytes: usize::MAX,
            },
        ));
    };
    if versioned_len > max_outer_bytes {
        return Err(SwarmLocatorsError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: max_outer_bytes,
                actual_bytes: versioned_len,
            },
        ));
    }
    let mut versioned = Vec::with_capacity(versioned_len);
    versioned.push(SwarmLocatorEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&encoded.bytes);
    Ok(versioned)
}

pub(super) fn decode_frame_with_codec(
    codec_kind: SwarmCodecKind,
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> InternalFrameReturn {
    let params = DecodeFrameParams { schema };
    let payload = DecodeFramePayload { bytes };
    let decoded = match codec_kind {
        SwarmCodecKind::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams).decode_frame(params, payload)
        }
        SwarmCodecKind::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams).decode_frame(params, payload)
        }
    }
    .map_err(SwarmLocatorsError::CanonicalCodec)?;
    Ok(decoded.frame)
}

pub(super) fn extract_u8_field(fields: &[FieldValue], index: usize) -> InternalU8Return {
    match fields.get(index) {
        Some(FieldValue::Uint8(val)) => Ok(*val),
        None
        | Some(
            FieldValue::Bool(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes64(_)
            | FieldValue::Bytes(_),
        ) => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

pub(super) fn extract_u16_field(fields: &[FieldValue], index: usize) -> InternalU16Return {
    match fields.get(index) {
        Some(FieldValue::Uint16(val)) => Ok(*val),
        None
        | Some(
            FieldValue::Bool(_)
            | FieldValue::Uint8(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes64(_)
            | FieldValue::Bytes(_),
        ) => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn extract_bool_field(fields: &[FieldValue], index: usize) -> InternalBoolReturn {
    match fields.get(index) {
        Some(FieldValue::Bool(val)) => Ok(*val),
        None
        | Some(
            FieldValue::Uint8(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes64(_)
            | FieldValue::Bytes(_),
        ) => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn extract_bytes20_field(fields: &[FieldValue], index: usize) -> InternalBtihReturn {
    match fields.get(index) {
        Some(FieldValue::Bytes20(arr)) => Ok(*arr),
        None
        | Some(
            FieldValue::Bool(_)
            | FieldValue::Uint8(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes64(_)
            | FieldValue::Bytes(_),
        ) => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

pub(super) fn extract_bytes64_field(fields: &[FieldValue], index: usize) -> InternalBytes64Return {
    match fields.get(index) {
        Some(FieldValue::Bytes64(arr)) => Ok(*arr),
        None
        | Some(
            FieldValue::Bool(_)
            | FieldValue::Uint8(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes(_),
        ) => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

pub(super) fn extract_bytes_field(fields: &[FieldValue], index: usize) -> InternalBytesReturn {
    match fields.get(index) {
        Some(FieldValue::Bytes(vec)) => Ok(vec.clone()),
        None
        | Some(
            FieldValue::Bool(_)
            | FieldValue::Uint8(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes64(_),
        ) => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn serialize_locator_view(form: SwarmLocatorForm, view: &SwarmLocatorView) -> InternalBytesReturn {
    if view.target.scope() != form.scope()
        || view.addressing.locator_kind() != form.locator_kind()
        || view.target.object_root().scheme_id() != form.scheme_id()
    {
        return Err(SwarmLocatorsError::LocatorViewDoesNotMatchForm);
    }

    let mut fields = vec![
        FieldValue::Uint8(form.locator_kind().wire_code()),
        FieldValue::Uint8(form.scope().wire_code()),
        FieldValue::Uint8(form.scheme_id().wire_code()),
    ];

    match &view.target {
        SwarmLocatorTargetView::RootOnly { object_root } => {
            fields.push(FieldValue::Bytes64(object_root.to_bytes()));
        }
        SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id,
            object_root,
        } => {
            let dep_view = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(SwarmLocatorsError::DeploymentIdentity)?;
            fields.push(FieldValue::Bytes64(dep_view.bytes));
            fields.push(FieldValue::Bytes64(object_root.to_bytes()));
        }
        SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id,
            parameter_set_digest,
            object_root,
        } => {
            let dep_view = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(SwarmLocatorsError::DeploymentIdentity)?;
            let param_view = parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(SwarmLocatorsError::DeploymentIdentity)?;
            fields.push(FieldValue::Bytes64(dep_view.bytes));
            fields.push(FieldValue::Bytes64(param_view.bytes));
            fields.push(FieldValue::Bytes64(object_root.to_bytes()));
        }
    }

    match &view.addressing {
        SwarmLocatorPayloadView::BitTorrentV1(bt_view) => {
            validate_bittorrent_v1_magnet(bt_view.btih, &bt_view.magnet_uri)?;
            fields.push(FieldValue::Bytes20(bt_view.btih));
            fields.push(FieldValue::Bytes(bt_view.magnet_uri.as_bytes().to_vec()));
        }
        SwarmLocatorPayloadView::MerkleStreamNative(ms_view) => match &ms_view.relay_hint_uri {
            None => {
                fields.push(FieldValue::Bool(false));
                fields.push(FieldValue::Bytes(Vec::new()));
            }
            Some(hint_uri) => {
                validate_merkle_stream_relay_hint(hint_uri)?;
                fields.push(FieldValue::Bool(true));
                fields.push(FieldValue::Bytes(hint_uri.as_bytes().to_vec()));
            }
        },
    }

    let schema = form.schema()?;
    encode_versioned_frame_with_codec(
        form.codec_kind(),
        schema,
        MAX_SWARM_LOCATOR_ENCODED_BYTES,
        fields,
    )
}

fn decode_locator_target(
    scope: SwarmLocatorScope,
    scheme_id: CommitmentSchemeId,
    fields: &[FieldValue],
) -> InternalDecodedTargetReturn {
    match scope {
        SwarmLocatorScope::RootOnly => {
            let root_bytes = extract_bytes64_field(fields, 3)?;
            let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(SwarmLocatorsError::MerkleCommitment)?;
            Ok(DecodedLocatorTargetWithNextIndex {
                target: SwarmLocatorTargetView::RootOnly { object_root },
                addressing_start_index: 4,
            })
        }
        SwarmLocatorScope::DeploymentCiphertext => {
            let dep_bytes = extract_bytes64_field(fields, 3)?;
            let root_bytes = extract_bytes64_field(fields, 4)?;
            let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes: dep_bytes },
            })
            .map_err(SwarmLocatorsError::DeploymentIdentity)?;
            let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(SwarmLocatorsError::MerkleCommitment)?;
            Ok(DecodedLocatorTargetWithNextIndex {
                target: SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id,
                    object_root,
                },
                addressing_start_index: 5,
            })
        }
        SwarmLocatorScope::DeploymentSidecar => {
            let dep_bytes = extract_bytes64_field(fields, 3)?;
            let param_bytes = extract_bytes64_field(fields, 4)?;
            let root_bytes = extract_bytes64_field(fields, 5)?;
            let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes: dep_bytes },
            })
            .map_err(SwarmLocatorsError::DeploymentIdentity)?;
            let parameter_set_digest =
                ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                    form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    view: ParameterSetDigestView { bytes: param_bytes },
                })
                .map_err(SwarmLocatorsError::DeploymentIdentity)?;
            let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(SwarmLocatorsError::MerkleCommitment)?;
            Ok(DecodedLocatorTargetWithNextIndex {
                target: SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id,
                    parameter_set_digest,
                    object_root,
                },
                addressing_start_index: 6,
            })
        }
    }
}

fn decode_locator_addressing(
    locator_kind: SwarmLocatorKind,
    fields: &[FieldValue],
    start_index: usize,
) -> InternalPayloadViewReturn {
    let second_index = start_index
        .checked_add(1_usize)
        .ok_or(SwarmLocatorsError::NonCanonicalReencoding)?;
    match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih = extract_bytes20_field(fields, start_index)?;
            let magnet_bytes = extract_bytes_field(fields, second_index)?;
            if btih == [0_u8; BTIH_V1_BYTE_LENGTH] {
                return Err(SwarmLocatorsError::AllZeroBtih);
            }
            let Ok(magnet_str) = std::str::from_utf8(&magnet_bytes) else {
                return Err(SwarmLocatorsError::InvalidMagnetUri {
                    byte_length: magnet_bytes.len(),
                });
            };
            validate_bittorrent_v1_magnet(btih, magnet_str)?;
            Ok(SwarmLocatorPayloadView::BitTorrentV1(
                BitTorrentV1LocatorView {
                    btih,
                    magnet_uri: magnet_str.to_owned(),
                },
            ))
        }
        SwarmLocatorKind::MerkleStreamNative => {
            let has_hint = extract_bool_field(fields, start_index)?;
            let hint_bytes = extract_bytes_field(fields, second_index)?;
            if !has_hint {
                if !hint_bytes.is_empty() {
                    return Err(SwarmLocatorsError::NonCanonicalEmptyRelayHint {
                        actual_bytes: hint_bytes.len(),
                    });
                }
                return Ok(SwarmLocatorPayloadView::MerkleStreamNative(
                    MerkleStreamLocatorView {
                        relay_hint_uri: None,
                    },
                ));
            }
            let Ok(hint_str) = std::str::from_utf8(&hint_bytes) else {
                return Err(SwarmLocatorsError::InvalidRelayHintUri {
                    byte_length: hint_bytes.len(),
                });
            };
            validate_merkle_stream_relay_hint(hint_str)?;
            Ok(SwarmLocatorPayloadView::MerkleStreamNative(
                MerkleStreamLocatorView {
                    relay_hint_uri: Some(hint_str.to_owned()),
                },
            ))
        }
    }
}

impl SwarmLocatorProduct {
    /// Validates `params.view` against `params.form` and constructs an owned [`SwarmLocatorProduct`].
    pub fn try_new(
        params: SwarmLocatorProductConstructorParams,
    ) -> SwarmLocatorProductTryNewReturn {
        let canonical_bytes = serialize_locator_view(params.form, &params.view)?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns the closed [`SwarmLocatorForm`] carried by this wrapper.
    #[must_use]
    pub const fn form(&self) -> SwarmLocatorForm {
        self.form
    }

    /// Validates and decodes this wrapper against `params.accepted_form`, returning its [`SwarmLocatorView`].
    pub fn decode_receipt(&self, params: DecodeSwarmLocatorParams) -> DecodeSwarmLocatorReturn {
        let accepted = params.accepted_form;
        if self.form != accepted {
            return Err(SwarmLocatorsError::LocatorFormMismatch {
                expected_form: accepted,
                actual_form: self.form,
            });
        }
        let Some((&version_wire_code, inner_frame_bytes)) = self.canonical_bytes.split_first()
        else {
            return Err(SwarmLocatorsError::EmptyCanonicalEncoding);
        };
        let Ok(SwarmLocatorEncodingVersion::V1) =
            SwarmLocatorEncodingVersion::try_from_wire_code(version_wire_code)
        else {
            return Err(SwarmLocatorsError::UnsupportedEncodingVersion {
                wire_code: version_wire_code,
            });
        };
        let schema = accepted.schema()?;
        let frame = decode_frame_with_codec(accepted.codec_kind(), schema, inner_frame_bytes)?;
        let fields = frame.fields();

        let decoded_kind = SwarmLocatorKind::try_from_wire_code(extract_u8_field(fields, 0)?)?;
        let decoded_scope = SwarmLocatorScope::try_from_wire_code(extract_u8_field(fields, 1)?)?;
        let decoded_scheme = CommitmentSchemeId::try_from_wire_code(extract_u8_field(fields, 2)?)
            .map_err(SwarmLocatorsError::MerkleCommitment)?;

        if decoded_kind != accepted.locator_kind()
            || decoded_scope != accepted.scope()
            || decoded_scheme != accepted.scheme_id()
        {
            return Err(SwarmLocatorsError::EncodedHeaderTagMismatch);
        }

        let DecodedLocatorTargetWithNextIndex {
            target,
            addressing_start_index,
        } = decode_locator_target(accepted.scope(), accepted.scheme_id(), fields)?;
        let addressing =
            decode_locator_addressing(accepted.locator_kind(), fields, addressing_start_index)?;
        let view = SwarmLocatorView { target, addressing };

        let reencoded = serialize_locator_view(accepted, &view)?;
        if reencoded != self.canonical_bytes {
            return Err(SwarmLocatorsError::NonCanonicalReencoding);
        }
        Ok(DecodeSwarmLocatorSuccessReturn { view })
    }
}
