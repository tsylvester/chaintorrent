//! Canonical `EvmAbiCodec` sub-frame helpers for `deployment_identity` and `piece_geometry` wrappers in [`super`].

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams, EncodeFramePayload,
    FieldDescriptor, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, ContentTermsPolicyIdentifier,
    ContentTermsProduct, ContentTermsProductConstructorParams, ContentTermsProductReceiptParams,
    ContentTermsView, DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, DeploymentIdView, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParams, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, MAX_CONTENT_TERMS_ENCODED_BYTES,
    MAX_CONTENT_TERMS_TEXT_BYTES, MAX_LICENSE_IDENTIFIER_BYTES, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    DecodePieceGeometryReceiptParams, EncodePieceGeometryParams, ExtentWireWidth, PieceGeometry,
    PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
    PieceGeometryWireEncoding, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
    PieceSizeConstructorParams,
};

use super::interface::{BaseAbiBindingError, BaseAbiProductErrorKind};

pub(super) fn evm_codec() -> EvmAbiCodec {
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
}

pub(super) fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
    payload_len: usize,
) -> Result<FieldFrameSchema, BaseAbiBindingError> {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(|source| BaseAbiBindingError::CanonicalCodec {
        payload_byte_length: payload_len,
        source,
    })
}

pub(super) fn encode_abi_fields(
    descriptors: Vec<FieldDescriptor>,
    fields: Vec<FieldValue>,
    max_encoded_bytes: usize,
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let schema = build_schema(descriptors, max_encoded_bytes, 0)?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields }).map_err(|source| {
        BaseAbiBindingError::CanonicalCodec {
            payload_byte_length: 0,
            source,
        }
    })?;
    evm_codec()
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map(|ok| ok.bytes)
        .map_err(|source| BaseAbiBindingError::CanonicalCodec {
            payload_byte_length: 0,
            source,
        })
}

pub(super) fn decode_abi_fields(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
    raw: &[u8],
    outer_payload_len: usize,
) -> Result<Vec<FieldValue>, BaseAbiBindingError> {
    let schema = build_schema(descriptors, max_encoded_bytes, outer_payload_len)?;
    evm_codec()
        .decode_frame(
            DecodeFrameParams { schema },
            DecodeFramePayload { bytes: raw },
        )
        .map(|ok| ok.frame.fields().to_vec())
        .map_err(|source| BaseAbiBindingError::CanonicalCodec {
            payload_byte_length: outer_payload_len,
            source,
        })
}

pub(super) fn decode_evm_principal_bytes(
    principal: &PrincipalId,
    payload_len: usize,
) -> Result<[u8; EVM_PRINCIPAL_ID_BYTES], BaseAbiBindingError> {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })?;
    match view {
        PrincipalIdView::EvmBytes20(v) => Ok(v.bytes),
        PrincipalIdView::ProtocolBytes64(_) => Err(BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        }),
    }
}

pub(super) fn construct_evm_principal(
    bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
    payload_len: usize,
) -> Result<PrincipalId, BaseAbiBindingError> {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: payload_len,
        kind: BaseAbiProductErrorKind::DeploymentIdentity,
    })
}

pub(super) fn decode_evm_entitlement_bytes(
    entitlement: &EntitlementId,
    payload_len: usize,
) -> Result<[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES], BaseAbiBindingError> {
    let view = entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: EntitlementIdFormDescriptor::EvmUint256,
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })?;
    match view {
        EntitlementIdView::EvmUint256(v) => Ok(v.bytes),
        EntitlementIdView::ProtocolBytes64(_) => Err(BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        }),
    }
}

pub(super) fn construct_evm_entitlement(
    bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    payload_len: usize,
) -> Result<EntitlementId, BaseAbiBindingError> {
    EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes }),
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: payload_len,
        kind: BaseAbiProductErrorKind::DeploymentIdentity,
    })
}

pub(super) fn decode_deployment_id_bytes(
    id: &DeploymentId,
    payload_len: usize,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], BaseAbiBindingError> {
    id.decode_receipt(DeploymentIdReceiptParams {
        accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    })
    .map(|v| v.bytes)
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: payload_len,
        kind: BaseAbiProductErrorKind::DeploymentIdentity,
    })
}

pub(super) fn construct_deployment_id(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    payload_len: usize,
) -> Result<DeploymentId, BaseAbiBindingError> {
    DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes },
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: payload_len,
        kind: BaseAbiProductErrorKind::DeploymentIdentity,
    })
}

pub(super) fn decode_parameter_set_digest_bytes(
    digest: &ParameterSetDigest,
    payload_len: usize,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], BaseAbiBindingError> {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|v| v.bytes)
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })
}

pub(super) fn construct_parameter_set_digest(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    payload_len: usize,
) -> Result<ParameterSetDigest, BaseAbiBindingError> {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: payload_len,
        kind: BaseAbiProductErrorKind::DeploymentIdentity,
    })
}

fn content_terms_subframe_descriptors() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 1,
            max_bytes: MAX_LICENSE_IDENTIFIER_BYTES,
        }),
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 1,
            max_bytes: MAX_CONTENT_TERMS_TEXT_BYTES,
        }),
        FieldDescriptor::Bool,
        FieldDescriptor::Bool,
    ]
}

pub(super) fn encode_content_terms_subframe(
    product: &ContentTermsProduct,
    payload_len: usize,
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let view = product
        .decode_receipt(ContentTermsProductReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })?;
    encode_abi_fields(
        content_terms_subframe_descriptors(),
        vec![
            FieldValue::Uint8(view.policy.wire_code()),
            FieldValue::Bytes(view.spdx_or_license_id.into_bytes()),
            FieldValue::Bytes64(view.terms_digest),
            FieldValue::Bytes(view.terms_text.into_bytes()),
            FieldValue::Bool(view.obligates_entitlement_for_use),
            FieldValue::Bool(view.obligates_license_per_distributed_copy),
        ],
        MAX_CONTENT_TERMS_ENCODED_BYTES,
    )
}

pub(super) fn decode_content_terms_subframe(
    raw: &[u8],
    outer_len: usize,
) -> Result<ContentTermsProduct, BaseAbiBindingError> {
    if raw.is_empty() {
        return Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator {
            payload_byte_length: outer_len,
        });
    }
    let fields = decode_abi_fields(
        content_terms_subframe_descriptors(),
        MAX_CONTENT_TERMS_ENCODED_BYTES,
        raw,
        outer_len,
    )?;
    let (
        Some(FieldValue::Uint8(policy_code)),
        Some(FieldValue::Bytes(license_bytes)),
        Some(FieldValue::Bytes64(terms_digest)),
        Some(FieldValue::Bytes(text_bytes)),
        Some(FieldValue::Bool(obligates_use)),
        Some(FieldValue::Bool(obligates_copy)),
    ) = (
        fields.first(),
        fields.get(1),
        fields.get(2),
        fields.get(3),
        fields.get(4),
        fields.get(5),
    )
    else {
        return Err(BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        });
    };
    let policy = ContentTermsPolicyIdentifier::try_from_wire_code(*policy_code).map_err(|_| {
        BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        }
    })?;
    let form_descriptor = match policy {
        ContentTermsPolicyIdentifier::RightsHolder => ContentTermsFormDescriptor::RightsHolder,
        ContentTermsPolicyIdentifier::ProjectPackage => ContentTermsFormDescriptor::ProjectPackage,
    };
    let spdx_or_license_id = String::from_utf8(license_bytes.clone()).map_err(|_| {
        BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        }
    })?;
    let terms_text =
        String::from_utf8(text_bytes.clone()).map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })?;
    ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
        form_descriptor,
        view: ContentTermsView {
            policy,
            spdx_or_license_id,
            terms_digest: *terms_digest,
            terms_text,
            obligates_entitlement_for_use: *obligates_use,
            obligates_license_per_distributed_copy: *obligates_copy,
        },
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::DeploymentIdentity,
    })
}

fn piece_geometry_subframe_descriptors() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint32,
        FieldDescriptor::Uint32,
        FieldDescriptor::Uint256,
    ]
}

pub(super) fn encode_piece_geometry_subframe(
    product: &PieceGeometryProduct,
    payload_len: usize,
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let form = product.form();
    let view = product
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: form,
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::PieceGeometry,
        })?;
    let wire_code = match form.wire_encoding() {
        PieceGeometryWireEncoding::FieldFrame => 1_u8,
        PieceGeometryWireEncoding::EvmAbi => 2_u8,
    };
    let width_code = match form.extent_width() {
        ExtentWireWidth::SixtyFour => 1_u8,
        ExtentWireWidth::TwoFiftySix => 2_u8,
    };
    let mut extent_be = [0_u8; 32];
    extent_be[16..32].copy_from_slice(
        &view
            .geometry
            .addressable_extent()
            .total_bytes()
            .to_be_bytes(),
    );
    encode_abi_fields(
        piece_geometry_subframe_descriptors(),
        vec![
            FieldValue::Uint8(wire_code),
            FieldValue::Uint8(form.counter_layout().wire_code()),
            FieldValue::Uint8(width_code),
            FieldValue::Uint32(view.geometry.piece_size().bytes()),
            FieldValue::Uint32(view.geometry.piece_group_size().bytes()),
            FieldValue::Uint256(extent_be),
        ],
        256,
    )
}

pub(super) fn decode_piece_geometry_subframe(
    raw: &[u8],
    outer_len: usize,
) -> Result<PieceGeometryProduct, BaseAbiBindingError> {
    let fields = decode_abi_fields(piece_geometry_subframe_descriptors(), 256, raw, outer_len)?;
    let (
        Some(FieldValue::Uint8(wire_code)),
        Some(FieldValue::Uint8(layout_code)),
        Some(FieldValue::Uint8(width_code)),
        Some(FieldValue::Uint32(piece_bytes)),
        Some(FieldValue::Uint32(group_bytes)),
        Some(FieldValue::Uint256(extent_be)),
    ) = (
        fields.first(),
        fields.get(1),
        fields.get(2),
        fields.get(3),
        fields.get(4),
        fields.get(5),
    )
    else {
        return Err(BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::PieceGeometry,
        });
    };
    let wire_encoding = match *wire_code {
        1_u8 => PieceGeometryWireEncoding::FieldFrame,
        2_u8 => PieceGeometryWireEncoding::EvmAbi,
        _ => {
            return Err(BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::PieceGeometry,
            });
        }
    };
    let counter_layout = CounterLayout::try_from_wire_code(*layout_code).map_err(|_| {
        BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::PieceGeometry,
        }
    })?;
    let extent_width = match *width_code {
        1_u8 => ExtentWireWidth::SixtyFour,
        2_u8 => ExtentWireWidth::TwoFiftySix,
        _ => {
            return Err(BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::PieceGeometry,
            });
        }
    };
    if extent_be[0..16].iter().any(|&b| b != 0_u8) {
        return Err(BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::PieceGeometry,
        });
    }
    let mut low16 = [0_u8; 16];
    low16.copy_from_slice(&extent_be[16..32]);
    let total_bytes = u128::from_be_bytes(low16);
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams {
        bytes: *piece_bytes,
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::PieceGeometry,
    })?;
    let piece_group_size = PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
        bytes: *group_bytes,
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::PieceGeometry,
    })?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout,
        total_bytes,
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::PieceGeometry,
    })?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::PieceGeometry,
    })?;
    let form = match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => PieceGeometryForm::FieldFrame {
            counter_layout,
            extent_width,
        },
        PieceGeometryWireEncoding::EvmAbi => PieceGeometryForm::EvmAbi {
            counter_layout,
            extent_width,
        },
    };
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form,
        view: PieceGeometryView { geometry },
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::PieceGeometry,
    })
}
