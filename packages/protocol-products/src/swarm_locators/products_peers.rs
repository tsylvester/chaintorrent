//! Form-encoder constructor (`try_new`), form projection (`form`), and receipt-decoder conformance check
//! (`decode_receipt`) for [`CandidatePeerProduct`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};

use super::interface::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerPolicy, DiscoverySourceId,
    EncodedCandidateEndpointFields, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH, InternalBytesReturn,
    InternalEncodedCandidateEndpointReturn, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
    MAX_CANDIDATE_PEER_ENCODED_BYTES, MAX_RELAY_HINT_URI_BYTES, MIN_RELAY_HINT_URI_BYTES,
    OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint, SwarmLocatorEncodingVersion,
    SwarmLocatorsError,
};
use super::interface_products::{
    CandidatePeerForm, CandidatePeerProduct, CandidatePeerProductConstructorParams,
    CandidatePeerProductTryNewReturn, CandidatePeerView, DecodeCandidatePeerParams,
    DecodeCandidatePeerReturn, DecodeCandidatePeerSuccessReturn, InternalCandidateEndpointReturn,
};
use super::products::{
    decode_frame_with_codec, encode_versioned_frame_with_codec, extract_bytes_field,
    extract_bytes64_field, extract_u8_field, extract_u16_field,
};

fn encode_candidate_endpoint_fields(
    endpoint: &CandidatePeerEndpoint,
) -> InternalEncodedCandidateEndpointReturn {
    match endpoint {
        CandidatePeerEndpoint::Ipv4(ep) => Ok(EncodedCandidateEndpointFields {
            port_or_zero: ep.port,
            payload_bytes: ep.octets.to_vec(),
        }),
        CandidatePeerEndpoint::Ipv6(ep) => Ok(EncodedCandidateEndpointFields {
            port_or_zero: ep.port,
            payload_bytes: ep.octets.to_vec(),
        }),
        CandidatePeerEndpoint::OverlayRelay(ep) => {
            let Some(capacity) = OVERLAY_ENDPOINT_ID_BYTES.checked_add(ep.relay_uri.len()) else {
                return Err(SwarmLocatorsError::CanonicalCodec(
                    CanonicalCodecError::EncodedFrameExceedsLimit {
                        max_encoded_bytes: MAX_CANDIDATE_PEER_ENCODED_BYTES,
                        actual_bytes: usize::MAX,
                    },
                ));
            };
            let mut payload_bytes = Vec::with_capacity(capacity);
            payload_bytes.extend_from_slice(&ep.endpoint_id);
            payload_bytes.extend_from_slice(ep.relay_uri.as_bytes());
            Ok(EncodedCandidateEndpointFields {
                port_or_zero: 0_u16,
                payload_bytes,
            })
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
    let encoded_ep = encode_candidate_endpoint_fields(&view.endpoint)?;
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
    encode_versioned_frame_with_codec(
        form.codec_kind(),
        schema,
        MAX_CANDIDATE_PEER_ENCODED_BYTES,
        fields,
    )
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
            let actual_bytes = payload_bytes.len();
            let (Some(min_len), Some(max_len)) = (
                OVERLAY_ENDPOINT_ID_BYTES.checked_add(MIN_RELAY_HINT_URI_BYTES),
                OVERLAY_ENDPOINT_ID_BYTES.checked_add(MAX_RELAY_HINT_URI_BYTES),
            ) else {
                return Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
                    endpoint_kind,
                    actual_bytes,
                });
            };
            if !(min_len..=max_len).contains(&actual_bytes) {
                return Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
                    endpoint_kind,
                    actual_bytes,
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
