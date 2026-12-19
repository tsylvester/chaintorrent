//! Private structured derivation-context receipt decoding and canonical `FieldFrameCodec` / `EvmAbiCodec` framing for [`super`].

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use kdf_port::declaration::{KdfContextKind, KdfDomainProfile, KdfInputSlot};
use kdf_port::port::{
    DeploymentPieceGroupContext, DualKemCapsuleTranscriptContext, KdfContextInput,
    SidecarParameterSetGroupContext,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleProductReceiptParams, CapsuleView, MAX_C12_MP_CAPSULE_C_A_BYTES,
    MAX_C12_MP_CAPSULE_C_U_BYTES,
};
use protocol_products::credential_forms::{BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::piece_geometry::{DecodeGroupIndexReceiptParams, PieceGeometryWireEncoding};

use crate::declaration::KMAC256_MAX_CONTEXT_BYTES;
use crate::error::Kmac256Error;

use super::interface::{
    ExtractedCapsuleFields, FramedContext, FramedContextBytes, InternalEncodedBytesReturn,
    InternalExtractedCapsuleFieldsReturn, InternalFramedContextReturn, PieceGroupProvenance,
};

fn encode_structured_frame(
    domain_profile: KdfDomainProfile,
    wire_encoding: PieceGeometryWireEncoding,
    descriptors: Vec<FieldDescriptor>,
    fields: Vec<FieldValue>,
) -> InternalEncodedBytesReturn {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes: KMAC256_MAX_CONTEXT_BYTES,
    })
    .map_err(|err| Kmac256Error::TranscriptFraming {
        domain_profile,
        source: Box::new(err),
    })?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields }).map_err(|err| {
        Kmac256Error::TranscriptFraming {
            domain_profile,
            source: Box::new(err),
        }
    })?;
    let encoded = match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams).encode_frame(
                EncodeFrameParams { schema },
                EncodeFramePayload { frame: &frame },
            )
        }
        PieceGeometryWireEncoding::EvmAbi => EvmAbiCodec::new(EvmAbiCodecConstructorParams)
            .encode_frame(
                EncodeFrameParams { schema },
                EncodeFramePayload { frame: &frame },
            ),
    }
    .map_err(|err| Kmac256Error::TranscriptFraming {
        domain_profile,
        source: Box::new(err),
    })?;
    Ok(encoded.bytes)
}

fn frame_deployment_piece_group(
    domain_profile: KdfDomainProfile,
    ctx: &DeploymentPieceGroupContext,
) -> InternalFramedContextReturn<'static> {
    let dep_view = ctx
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: ctx.deployment_id.form_descriptor(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let grp_view = ctx
        .group_index
        .decode_receipt(DecodeGroupIndexReceiptParams {
            accepted_form: ctx.group_index.form(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let bytes = encode_structured_frame(
        domain_profile,
        ctx.group_index.form().wire_encoding(),
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
        ],
        vec![
            FieldValue::Uint8(ctx.counter_layout.wire_code()),
            FieldValue::Bytes64(dep_view.bytes),
            FieldValue::Uint64(grp_view.group_index.index()),
        ],
    )?;
    Ok(FramedContext {
        message_bytes: FramedContextBytes::Owned(bytes),
        piece_group_provenance: Some(PieceGroupProvenance {
            deployment_id: ctx.deployment_id.clone(),
            group_index: grp_view.group_index,
            counter_layout: ctx.counter_layout,
        }),
        parameter_set_digest: None,
    })
}

fn frame_sidecar_parameter_set_group(
    domain_profile: KdfDomainProfile,
    ctx: &SidecarParameterSetGroupContext,
) -> InternalFramedContextReturn<'static> {
    let dep_view = ctx
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: ctx.deployment_id.form_descriptor(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let digest_view = ctx
        .parameter_set_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ctx.parameter_set_digest.form_descriptor(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let grp_view = ctx
        .group_index
        .decode_receipt(DecodeGroupIndexReceiptParams {
            accepted_form: ctx.group_index.form(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let bytes = encode_structured_frame(
        domain_profile,
        ctx.group_index.form().wire_encoding(),
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
        ],
        vec![
            FieldValue::Uint8(ctx.wrap_suite.wire_code()),
            FieldValue::Uint8(ctx.counter_layout.wire_code()),
            FieldValue::Uint8(ctx.credential_form.wire_code()),
            FieldValue::Bytes64(dep_view.bytes),
            FieldValue::Bytes64(digest_view.bytes),
            FieldValue::Uint64(grp_view.group_index.index()),
        ],
    )?;
    Ok(FramedContext {
        message_bytes: FramedContextBytes::Owned(bytes),
        piece_group_provenance: Some(PieceGroupProvenance {
            deployment_id: ctx.deployment_id.clone(),
            group_index: grp_view.group_index,
            counter_layout: ctx.counter_layout,
        }),
        parameter_set_digest: Some(ctx.parameter_set_digest.clone()),
    })
}

fn extract_capsule_fields(view: CapsuleView) -> InternalExtractedCapsuleFieldsReturn {
    let (param_digest, c_a, c_u, point_u_g2, point_v_g1, point_w_g1) = match view {
        CapsuleView::C12MpCat5Asset(v) | CapsuleView::C12MpCat3Asset(v) => (
            v.parameter_set_digest,
            v.c_a_bytes,
            v.c_u_bytes,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
        CapsuleView::BonehBoyenBls12_381Asset(v)
        | CapsuleView::BonehBoyenBls12_381Entitlement(v) => (
            v.parameter_set_digest,
            Vec::new(),
            Vec::new(),
            v.point_u_g2.to_vec(),
            v.point_v_g1.to_vec(),
            v.point_w_g1.to_vec(),
        ),
        CapsuleView::BonehBoyenBn254Asset(v) | CapsuleView::BonehBoyenBn254Entitlement(v) => (
            v.parameter_set_digest,
            Vec::new(),
            Vec::new(),
            v.point_u_g2.to_vec(),
            v.point_v_g1.to_vec(),
            v.point_w_g1.to_vec(),
        ),
        CapsuleView::AlternativeDDualEntitlement(v) => (
            v.parameter_set_digest,
            v.c_a_bytes,
            v.c_u_bytes,
            v.point_u_g2.to_vec(),
            v.point_v_g1.to_vec(),
            v.point_w_g1.to_vec(),
        ),
    };
    let capsule_digest_view = param_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: param_digest.form_descriptor(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    Ok(ExtractedCapsuleFields {
        capsule_digest: capsule_digest_view.bytes,
        c_a,
        c_u,
        point_u_g2,
        point_v_g1,
        point_w_g1,
    })
}

fn frame_dual_kem_capsule_transcript(
    domain_profile: KdfDomainProfile,
    ctx: &DualKemCapsuleTranscriptContext,
) -> InternalFramedContextReturn<'static> {
    let dep_view = ctx
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: ctx.deployment_id.form_descriptor(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let digest_view = ctx
        .parameter_set_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ctx.parameter_set_digest.form_descriptor(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let grp_view = ctx
        .group_index
        .decode_receipt(DecodeGroupIndexReceiptParams {
            accepted_form: ctx.group_index.form(),
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let capsule_form = ctx.capsule.form_descriptor();
    let capsule_view = ctx
        .capsule
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: capsule_form,
        })
        .map_err(|err| Kmac256Error::InputDecode {
            slot: KdfInputSlot::DerivationContext,
            source: Box::new(err),
        })?;
    let extracted = extract_capsule_fields(capsule_view)?;
    let bytes = encode_structured_frame(
        domain_profile,
        ctx.group_index.form().wire_encoding(),
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_C12_MP_CAPSULE_C_U_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: BLS12_381_EIP2537_G2_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: BLS12_381_EIP2537_G1_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: BLS12_381_EIP2537_G1_BYTES,
            }),
        ],
        vec![
            FieldValue::Uint8(capsule_form.wire_code()),
            FieldValue::Bytes64(dep_view.bytes),
            FieldValue::Bytes64(digest_view.bytes),
            FieldValue::Uint64(grp_view.group_index.index()),
            FieldValue::Bytes64(extracted.capsule_digest),
            FieldValue::Bytes(extracted.c_a),
            FieldValue::Bytes(extracted.c_u),
            FieldValue::Bytes(extracted.point_u_g2),
            FieldValue::Bytes(extracted.point_v_g1),
            FieldValue::Bytes(extracted.point_w_g1),
        ],
    )?;
    Ok(FramedContext {
        message_bytes: FramedContextBytes::Owned(bytes),
        piece_group_provenance: None,
        parameter_set_digest: Some(ctx.parameter_set_digest.clone()),
    })
}

pub(super) fn decode_and_frame_context<'a>(
    domain_profile: KdfDomainProfile,
    context: &'a KdfContextInput,
) -> InternalFramedContextReturn<'a> {
    match context {
        KdfContextInput::BoundedPublicTranscript(ctx) => {
            if !ctx.is_within_declared_ceiling() {
                return Err(Kmac256Error::ContextLengthExceedsMaximum {
                    context_kind: KdfContextKind::BoundedPublicTranscript,
                    actual_bytes: ctx.byte_length(),
                    max_bytes: KMAC256_MAX_CONTEXT_BYTES,
                });
            }
            Ok(FramedContext {
                message_bytes: FramedContextBytes::Borrowed(ctx.transcript_bytes.as_slice()),
                piece_group_provenance: None,
                parameter_set_digest: None,
            })
        }
        KdfContextInput::PairwiseSessionTranscript(ctx) => {
            if ctx.transcript_bytes.is_empty() {
                return Err(Kmac256Error::EmptyRequiredContext {
                    domain_profile,
                    context_kind: KdfContextKind::PairwiseSessionTranscript,
                });
            }
            if !ctx.is_non_empty_within_declared_ceiling() {
                return Err(Kmac256Error::ContextLengthExceedsMaximum {
                    context_kind: KdfContextKind::PairwiseSessionTranscript,
                    actual_bytes: ctx.byte_length(),
                    max_bytes: KMAC256_MAX_CONTEXT_BYTES,
                });
            }
            Ok(FramedContext {
                message_bytes: FramedContextBytes::Borrowed(ctx.transcript_bytes.as_slice()),
                piece_group_provenance: None,
                parameter_set_digest: None,
            })
        }
        KdfContextInput::DeploymentPieceGroup(ctx) => {
            frame_deployment_piece_group(domain_profile, ctx)
        }
        KdfContextInput::SidecarParameterSetGroup(ctx) => {
            frame_sidecar_parameter_set_group(domain_profile, ctx)
        }
        KdfContextInput::DualKemCapsuleTranscript(ctx) => {
            frame_dual_kem_capsule_transcript(domain_profile, ctx)
        }
    }
}
