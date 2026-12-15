//! Canonical `EvmAbiCodec` sub-frame encoders, canonical re-encoding receipt decoders (`NonCanonicalEmbeddedSubframe`), and upstream product extractors for [`super::DeploymentHashCardProduct`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldDescriptor, FieldValue};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use crate::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView,
};
use crate::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    DecodePieceGeometryReceiptParams, EncodePieceGeometryParams, ExtentWireWidth,
    PIECE_GEOMETRY_MAX_ENCODED_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryEncodingVersion, PieceGeometryError, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryView, PieceGeometryWireEncoding, PieceGroupSize, PieceGroupSizeConstructorParams,
    PieceSize, PieceSizeConstructorParams,
};

use super::descriptors_and_views::build_schema;
use super::interface::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteSchemaReturn, InternalAdmissionReturn,
    InternalBytesReturn,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_products::{
    CompatibilityStatementConstructorParams, CompatibilityStatementProduct,
};
use super::products_statement_and_release::{
    decode_statement_wire_bytes, decode_subframe_strict, encode_evm_frame, extract_v1_abi_slice,
};

pub(super) fn extract_deployment_id_bytes(
    deployment_id: &DeploymentId,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(CompatibilitySuiteError::DeploymentIdentity)
}

pub(super) fn extract_principal_bytes(
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> InternalBytesReturn {
    let actual_form = principal.form_descriptor();
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: actual_form,
        })
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
    if actual_form != expected_form {
        return Err(CompatibilitySuiteError::PrincipalFormMismatch {
            expected_form,
            actual_form,
        });
    }
    match view {
        PrincipalIdView::EvmBytes20(evm) => Ok(evm.bytes.to_vec()),
        PrincipalIdView::ProtocolBytes64(pq) => Ok(pq.bytes.to_vec()),
    }
}

pub(super) fn decode_principal_wire_bytes(
    principal_form: PrincipalIdFormDescriptor,
    raw_bytes: &[u8],
) -> InternalAdmissionReturn<PrincipalId> {
    match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            if raw_bytes.len() != EVM_PRINCIPAL_ID_BYTES {
                return Err(CompatibilitySuiteError::InvalidPrincipalByteWidth {
                    form_descriptor: principal_form,
                    actual_bytes: raw_bytes.len(),
                });
            }
            let mut arr = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            arr.copy_from_slice(raw_bytes);
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: principal_form,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: arr }),
            })
            .map_err(CompatibilitySuiteError::DeploymentIdentity)
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            if raw_bytes.len() != BYTES64_IDENTIFIER_BYTES {
                return Err(CompatibilitySuiteError::InvalidPrincipalByteWidth {
                    form_descriptor: principal_form,
                    actual_bytes: raw_bytes.len(),
                });
            }
            let mut arr = [0_u8; BYTES64_IDENTIFIER_BYTES];
            arr.copy_from_slice(raw_bytes);
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: principal_form,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: arr }),
            })
            .map_err(CompatibilitySuiteError::DeploymentIdentity)
        }
    }
}

pub(super) fn extract_initial_pq_anchor_bytes(
    pq_commitment: &PqKeyCommitment,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let actual_form = pq_commitment.form_descriptor();
    let view = pq_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: actual_form,
        })
        .map_err(CompatibilitySuiteError::KeyCommitment)?;
    if actual_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
        return Err(CompatibilitySuiteError::NonInitialPqAnchorForm { actual_form });
    }
    match view {
        PqKeyCommitmentView::InitialAnchor(initial) => Ok(initial.commitment),
        PqKeyCommitmentView::RotationGuarded(_) => {
            Err(CompatibilitySuiteError::NonInitialPqAnchorForm { actual_form })
        }
    }
}

pub(super) fn decode_statement_subframe(
    stmt_form: CompatibilityStatementFormDescriptor,
    raw_subframe: &[u8],
) -> InternalAdmissionReturn<CompatibilityStatementProduct> {
    let abi_slice = extract_v1_abi_slice(raw_subframe)?;
    let expected_len = match stmt_form {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            super::interface::PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner
        | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            super::interface::PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES
        }
    };
    if raw_subframe.len() != expected_len {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    }
    let schema = stmt_form.schema()?;
    let _ = decode_subframe_strict(schema, abi_slice)?;
    let view = decode_statement_wire_bytes(stmt_form, abi_slice)?;
    let product =
        CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
            form_descriptor: stmt_form,
            view,
        })?;
    if product.encoding.as_slice() != raw_subframe {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    }
    Ok(product)
}

fn geometry_evm_schema(extent_width: ExtentWireWidth) -> CompatibilitySuiteSchemaReturn {
    let extent_desc = match extent_width {
        ExtentWireWidth::SixtyFour => FieldDescriptor::Uint64,
        ExtentWireWidth::TwoFiftySix => FieldDescriptor::Uint256,
    };
    let inner_ceiling = PIECE_GEOMETRY_MAX_ENCODED_BYTES
        .checked_sub(ENCODING_VERSION_TAG_BYTES)
        .ok_or(CompatibilitySuiteError::PieceGeometry(
            PieceGeometryError::ArithmeticOverflow,
        ))?;
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            extent_desc,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
        ],
        inner_ceiling,
    )
}

fn u128_to_be_uint256(total_bytes: u128) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out[16..32].copy_from_slice(&total_bytes.to_be_bytes());
    out
}

pub(super) fn encode_geometry_evm_subframe(
    product: &PieceGeometryProduct,
    expected_layout: CounterLayout,
) -> InternalBytesReturn {
    let geom_form = product.form();
    let geom_view = product
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: geom_form,
        })
        .map_err(CompatibilitySuiteError::PieceGeometry)?;
    if geom_form.counter_layout() != expected_layout {
        return Err(CompatibilitySuiteError::CounterLayoutMismatch {
            expected_layout,
            actual_layout: geom_form.counter_layout(),
        });
    }
    let extent = geom_view.geometry.addressable_extent();
    let extent_field = match geom_form.extent_width() {
        ExtentWireWidth::SixtyFour => {
            let Some(total_u64) = extent.total_bytes_u64() else {
                return Err(CompatibilitySuiteError::PieceGeometry(
                    PieceGeometryError::ExtentExceedsUint64WireWidth {
                        total_bytes: extent.total_bytes(),
                    },
                ));
            };
            FieldValue::Uint64(total_u64)
        }
        ExtentWireWidth::TwoFiftySix => {
            FieldValue::Uint256(u128_to_be_uint256(extent.total_bytes()))
        }
    };
    let schema = geometry_evm_schema(geom_form.extent_width())?;
    let abi_bytes = encode_evm_frame(
        schema,
        vec![
            FieldValue::Uint8(expected_layout.wire_code()),
            FieldValue::Uint32(geom_view.geometry.piece_size().bytes()),
            FieldValue::Uint32(geom_view.geometry.piece_group_size().bytes()),
            extent_field,
            FieldValue::Uint64(geom_view.geometry.piece_count()),
            FieldValue::Uint64(geom_view.geometry.group_count()),
        ],
    )?;
    let Some(versioned_len) = ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len()) else {
        return Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: PIECE_GEOMETRY_MAX_ENCODED_BYTES,
                actual_bytes: abi_bytes.len(),
            },
        ));
    };
    let mut versioned = Vec::with_capacity(versioned_len);
    versioned.push(PieceGeometryEncodingVersion::V1.wire_tag());
    versioned.extend_from_slice(&abi_bytes);
    Ok(versioned)
}

pub(super) fn decode_geometry_evm_subframe(
    wire_encoding: PieceGeometryWireEncoding,
    extent_width: ExtentWireWidth,
    expected_layout: CounterLayout,
    raw_subframe: &[u8],
) -> InternalAdmissionReturn<PieceGeometryProduct> {
    let Some((&wire_tag, abi_slice)) = raw_subframe.split_first() else {
        return Err(CompatibilitySuiteError::PieceGeometry(
            PieceGeometryError::EmptyProductEncoding,
        ));
    };
    let version = PieceGeometryEncodingVersion::try_from_wire_tag(wire_tag)
        .map_err(CompatibilitySuiteError::PieceGeometry)?;
    let PieceGeometryEncodingVersion::V1 = version;
    if raw_subframe.len() != PIECE_GEOMETRY_MAX_ENCODED_BYTES {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    }
    let schema = geometry_evm_schema(extent_width)?;
    let frame = decode_subframe_strict(schema, abi_slice)?;
    let [
        FieldValue::Uint8(raw_layout),
        FieldValue::Uint32(raw_piece),
        FieldValue::Uint32(raw_group),
        extent_slot,
        FieldValue::Uint64(decl_pieces),
        FieldValue::Uint64(decl_groups),
    ] = frame.fields()
    else {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    };

    let actual_layout = CounterLayout::try_from_wire_code(*raw_layout)
        .map_err(CompatibilitySuiteError::PieceGeometry)?;
    if actual_layout != expected_layout {
        return Err(CompatibilitySuiteError::CounterLayoutMismatch {
            expected_layout,
            actual_layout,
        });
    }
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: *raw_piece })
        .map_err(CompatibilitySuiteError::PieceGeometry)?;
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: *raw_group })
            .map_err(CompatibilitySuiteError::PieceGeometry)?;
    let zero_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: actual_layout,
        total_bytes: 0,
    })
    .map_err(CompatibilitySuiteError::PieceGeometry)?;
    let _ = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent: zero_extent,
    })
    .map_err(CompatibilitySuiteError::PieceGeometry)?;

    let total_bytes = match extent_slot {
        FieldValue::Uint64(raw_u64) => u128::from(*raw_u64),
        FieldValue::Uint256(raw_be) => {
            let mut upper = [0_u8; 16];
            upper.copy_from_slice(&raw_be[..16]);
            if upper != [0_u8; 16] {
                return Err(CompatibilitySuiteError::PieceGeometry(
                    PieceGeometryError::Uint256ExtentOverflow {
                        upper_be_bytes: upper,
                    },
                ));
            }
            let mut lower = [0_u8; 16];
            lower.copy_from_slice(&raw_be[16..32]);
            u128::from_be_bytes(lower)
        }
        FieldValue::Bool(_)
        | FieldValue::Uint8(_)
        | FieldValue::Uint16(_)
        | FieldValue::Uint32(_)
        | FieldValue::Bytes20(_)
        | FieldValue::Bytes32(_)
        | FieldValue::Bytes64(_)
        | FieldValue::Bytes(_) => {
            return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
        }
    };

    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: actual_layout,
        total_bytes,
    })
    .map_err(CompatibilitySuiteError::PieceGeometry)?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(CompatibilitySuiteError::PieceGeometry)?;

    if *decl_pieces != geometry.piece_count() {
        return Err(CompatibilitySuiteError::PieceGeometry(
            PieceGeometryError::PieceCountMismatch {
                expected_piece_count: geometry.piece_count(),
                actual_piece_count: *decl_pieces,
            },
        ));
    }
    if *decl_groups != geometry.group_count() {
        return Err(CompatibilitySuiteError::PieceGeometry(
            PieceGeometryError::GroupCountMismatch {
                expected_group_count: geometry.group_count(),
                actual_group_count: *decl_groups,
            },
        ));
    }

    let form = match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => PieceGeometryForm::FieldFrame {
            counter_layout: actual_layout,
            extent_width,
        },
        PieceGeometryWireEncoding::EvmAbi => PieceGeometryForm::EvmAbi {
            counter_layout: actual_layout,
            extent_width,
        },
    };
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form,
        view: PieceGeometryView { geometry },
    })
    .map_err(CompatibilitySuiteError::PieceGeometry)
}
