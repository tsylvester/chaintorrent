//! Form-encoder constructors (`try_new`), form projections (`form`), and receipt-decoder conformance checks
//! (`decode_receipt`) for [`SwarmLocatorProduct`] and [`CandidatePeerProduct`].

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    DecodeFrameParams, DecodeFramePayload, EncodeFrameParams, EncodeFramePayload, FieldFrame,
    FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldValue, ICanonicalWordCodec,
};

use crate::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};

use super::interface::{
    BTIH_V1_BYTE_LENGTH, CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerPolicy,
    DiscoverySourceId, EncodedCandidateEndpointFields, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH,
    InternalBoolReturn, InternalBtihReturn, InternalBytes64Return, InternalBytesReturn,
    InternalFrameReturn, InternalU8Return, InternalU16Return, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
    MAX_RELAY_HINT_URI_BYTES, MIN_RELAY_HINT_URI_BYTES, OVERLAY_ENDPOINT_ID_BYTES,
    OverlayRelayPeerEndpoint, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorScope,
    SwarmLocatorsError,
};
use super::interface_products::{
    BitTorrentV1LocatorView, CandidatePeerForm, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerProductTryNewReturn, CandidatePeerView,
    DecodeCandidatePeerParams, DecodeCandidatePeerReturn, DecodeCandidatePeerSuccessReturn,
    DecodeSwarmLocatorParams, DecodeSwarmLocatorReturn, DecodeSwarmLocatorSuccessReturn,
    DecodedLocatorTargetWithNextIndex, InternalCandidateEndpointReturn,
    InternalDecodedTargetReturn, InternalPayloadViewReturn, MerkleStreamLocatorView,
    SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorProductTryNewReturn, SwarmLocatorTargetView,
    SwarmLocatorView,
};
use super::reachability_and_uris::{
    validate_bittorrent_v1_magnet, validate_merkle_stream_relay_hint,
};

fn encode_frame_with_codec(
    codec_kind: SwarmCodecKind,
    schema: FieldFrameSchema,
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
    Ok(encoded.bytes)
}

fn decode_frame_with_codec(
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

fn extract_u8_field(fields: &[FieldValue], index: usize) -> InternalU8Return {
    match fields.get(index) {
        Some(FieldValue::Uint8(val)) => Ok(*val),
        _ => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn extract_u16_field(fields: &[FieldValue], index: usize) -> InternalU16Return {
    match fields.get(index) {
        Some(FieldValue::Uint16(val)) => Ok(*val),
        _ => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn extract_bool_field(fields: &[FieldValue], index: usize) -> InternalBoolReturn {
    match fields.get(index) {
        Some(FieldValue::Bool(val)) => Ok(*val),
        _ => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn extract_bytes20_field(fields: &[FieldValue], index: usize) -> InternalBtihReturn {
    match fields.get(index) {
        Some(FieldValue::Bytes20(arr)) => Ok(*arr),
        _ => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn extract_bytes64_field(fields: &[FieldValue], index: usize) -> InternalBytes64Return {
    match fields.get(index) {
        Some(FieldValue::Bytes64(arr)) => Ok(*arr),
        _ => Err(SwarmLocatorsError::NonCanonicalReencoding),
    }
}

fn extract_bytes_field(fields: &[FieldValue], index: usize) -> InternalBytesReturn {
    match fields.get(index) {
        Some(FieldValue::Bytes(vec)) => Ok(vec.clone()),
        _ => Err(SwarmLocatorsError::NonCanonicalReencoding),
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
    encode_frame_with_codec(form.codec_kind(), schema, fields)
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
    match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih = extract_bytes20_field(fields, start_index)?;
            let magnet_bytes = extract_bytes_field(fields, start_index + 1)?;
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
            let hint_bytes = extract_bytes_field(fields, start_index + 1)?;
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
        let schema = accepted.schema()?;
        let frame = decode_frame_with_codec(accepted.codec_kind(), schema, &self.canonical_bytes)?;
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

fn encode_candidate_endpoint_fields(
    endpoint: &CandidatePeerEndpoint,
) -> EncodedCandidateEndpointFields {
    match endpoint {
        CandidatePeerEndpoint::Ipv4(ep) => EncodedCandidateEndpointFields {
            port_or_zero: ep.port,
            payload_bytes: ep.octets.to_vec(),
        },
        CandidatePeerEndpoint::Ipv6(ep) => EncodedCandidateEndpointFields {
            port_or_zero: ep.port,
            payload_bytes: ep.octets.to_vec(),
        },
        CandidatePeerEndpoint::OverlayRelay(ep) => {
            let mut payload_bytes =
                Vec::with_capacity(OVERLAY_ENDPOINT_ID_BYTES + ep.relay_uri.len());
            payload_bytes.extend_from_slice(&ep.endpoint_id);
            payload_bytes.extend_from_slice(ep.relay_uri.as_bytes());
            EncodedCandidateEndpointFields {
                port_or_zero: 0_u16,
                payload_bytes,
            }
        }
    }
}

fn serialize_candidate_peer_view(
    form: CandidatePeerForm,
    view: &CandidatePeerView,
) -> InternalBytesReturn {
    if view.object_root.scheme_id() != form.scheme_id() {
        return Err(SwarmLocatorsError::CandidatePeerSchemeMismatch {
            expected_scheme_id: form.scheme_id(),
            actual_scheme_id: view.object_root.scheme_id(),
        });
    }
    let endpoint_kind = view.endpoint.satisfies_policy(form.policy())?;
    let encoded_ep = encode_candidate_endpoint_fields(&view.endpoint);
    let fields = vec![
        FieldValue::Uint8(form.policy().wire_code()),
        FieldValue::Uint8(form.scheme_id().wire_code()),
        FieldValue::Uint8(view.source_id.wire_code()),
        FieldValue::Bytes64(view.object_root.to_bytes()),
        FieldValue::Uint8(endpoint_kind.wire_code()),
        FieldValue::Uint16(encoded_ep.port_or_zero),
        FieldValue::Bytes(encoded_ep.payload_bytes),
    ];
    let schema = form.schema()?;
    encode_frame_with_codec(form.codec_kind(), schema, fields)
}

fn decode_candidate_endpoint_from_frame(
    endpoint_kind: CandidatePeerEndpointKind,
    port: u16,
    payload_bytes: &[u8],
) -> InternalCandidateEndpointReturn {
    match endpoint_kind {
        CandidatePeerEndpointKind::Ipv4 => {
            if payload_bytes.len() != IPV4_OCTET_LENGTH {
                return Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
                    endpoint_kind,
                    actual_bytes: payload_bytes.len(),
                });
            }
            let mut octets = [0_u8; IPV4_OCTET_LENGTH];
            octets.copy_from_slice(payload_bytes);
            Ok(CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets,
                port,
            }))
        }
        CandidatePeerEndpointKind::Ipv6 => {
            if payload_bytes.len() != IPV6_OCTET_LENGTH {
                return Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
                    endpoint_kind,
                    actual_bytes: payload_bytes.len(),
                });
            }
            let mut octets = [0_u8; IPV6_OCTET_LENGTH];
            octets.copy_from_slice(payload_bytes);
            Ok(CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets,
                port,
            }))
        }
        CandidatePeerEndpointKind::OverlayRelay => {
            if port != 0 {
                return Err(SwarmLocatorsError::NonZeroOverlayRelayPort { actual_port: port });
            }
            let min_len = OVERLAY_ENDPOINT_ID_BYTES + MIN_RELAY_HINT_URI_BYTES;
            let max_len = OVERLAY_ENDPOINT_ID_BYTES + MAX_RELAY_HINT_URI_BYTES;
            if !(min_len..=max_len).contains(&payload_bytes.len()) {
                return Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
                    endpoint_kind,
                    actual_bytes: payload_bytes.len(),
                });
            }
            let mut endpoint_id = [0_u8; OVERLAY_ENDPOINT_ID_BYTES];
            endpoint_id.copy_from_slice(&payload_bytes[..OVERLAY_ENDPOINT_ID_BYTES]);
            let uri_bytes = &payload_bytes[OVERLAY_ENDPOINT_ID_BYTES..];
            let Ok(uri_str) = std::str::from_utf8(uri_bytes) else {
                return Err(SwarmLocatorsError::InvalidOverlayRelayUri {
                    byte_length: uri_bytes.len(),
                });
            };
            Ok(CandidatePeerEndpoint::OverlayRelay(
                OverlayRelayPeerEndpoint {
                    endpoint_id,
                    relay_uri: uri_str.to_owned(),
                },
            ))
        }
    }
}

impl CandidatePeerProduct {
    /// Validates `params.view` against `params.form` and constructs an owned [`CandidatePeerProduct`].
    pub fn try_new(
        params: CandidatePeerProductConstructorParams,
    ) -> CandidatePeerProductTryNewReturn {
        let canonical_bytes = serialize_candidate_peer_view(params.form, &params.view)?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns the closed [`CandidatePeerForm`] carried by this wrapper.
    #[must_use]
    pub const fn form(&self) -> CandidatePeerForm {
        self.form
    }

    /// Validates and decodes this wrapper against `params.accepted_form`, returning its [`CandidatePeerView`].
    pub fn decode_receipt(&self, params: DecodeCandidatePeerParams) -> DecodeCandidatePeerReturn {
        let accepted = params.accepted_form;
        if self.form != accepted {
            return Err(SwarmLocatorsError::CandidatePeerFormMismatch {
                expected_form: accepted,
                actual_form: self.form,
            });
        }
        let schema = accepted.schema()?;
        let frame = decode_frame_with_codec(accepted.codec_kind(), schema, &self.canonical_bytes)?;
        let fields = frame.fields();

        let decoded_policy = CandidatePeerPolicy::try_from_wire_code(extract_u8_field(fields, 0)?)?;
        let decoded_scheme = CommitmentSchemeId::try_from_wire_code(extract_u8_field(fields, 1)?)
            .map_err(SwarmLocatorsError::MerkleCommitment)?;
        let source_id = DiscoverySourceId::try_from_wire_code(extract_u8_field(fields, 2)?)?;
        let endpoint_kind =
            CandidatePeerEndpointKind::try_from_wire_code(extract_u8_field(fields, 4)?)?;

        if decoded_policy != accepted.policy() || decoded_scheme != accepted.scheme_id() {
            return Err(SwarmLocatorsError::EncodedHeaderTagMismatch);
        }

        let root_bytes = extract_bytes64_field(fields, 3)?;
        let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: accepted.scheme_id(),
            bytes: root_bytes,
        })
        .map_err(SwarmLocatorsError::MerkleCommitment)?;

        let port = extract_u16_field(fields, 5)?;
        let endpoint_payload = extract_bytes_field(fields, 6)?;
        let endpoint =
            decode_candidate_endpoint_from_frame(endpoint_kind, port, &endpoint_payload)?;
        endpoint.satisfies_policy(accepted.policy())?;

        let view = CandidatePeerView {
            source_id,
            object_root,
            endpoint,
        };
        let reencoded = serialize_candidate_peer_view(accepted, &view)?;
        if reencoded != self.canonical_bytes {
            return Err(SwarmLocatorsError::NonCanonicalReencoding);
        }
        Ok(DecodeCandidatePeerSuccessReturn { view })
    }
}
