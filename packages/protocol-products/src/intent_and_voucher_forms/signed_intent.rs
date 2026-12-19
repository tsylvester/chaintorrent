//! Signed-intent `CAIP-2` chain-ID projection, unsigned transcript framing, form encoder (`SignedIntentProduct::try_new`), and borrow-only receipt-decoder conformance check (`SignedIntentProduct::decode_receipt`) (`BS32@v3`, `LC-13@v2`, `X33@v2`, `XA-01@v3`).

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue,
    ICanonicalWordCodec,
};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use crate::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::identifiers::signature_byte_bounds_for_scheme;
use super::interface::{
    EIP712_HASH_BYTES, IntentActionKind, IntentAndVoucherEncodingVersion, IntentNonce,
    IntentNonceConstructorParams, InternalBytes20Return, InternalBytes32Return,
    InternalBytes64Return, InternalBytesReturn, InternalFrameReturn, InternalU8Return,
    InternalU16Return, InternalU64Return, InternalUnitReturn, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
    SIGNED_INTENT_DOMAIN_TAG, SignedIntentFormDescriptor,
};
use super::interface_caip2::{
    Caip2ChainId, Caip2ChainIdAdmissionReturn, Caip2ChainIdConstructorParams,
};
use super::interface_error::IntentAndVoucherFormsError;
use super::interface_products::{
    EvmSignedIntentView, PqSignedIntentView, SignedIntentConstructorParams, SignedIntentProduct,
    SignedIntentProductDecodeReceiptReturn, SignedIntentProductTryNewReturn,
    SignedIntentReceiptParams, SignedIntentView, UnsignedFrameEncodeReturn,
};

pub(super) fn extract_u8(fields: &[FieldValue], index: usize) -> InternalU8Return {
    if let Some(FieldValue::Uint8(v)) = fields.get(index) {
        Ok(*v)
    } else {
        Err(IntentAndVoucherFormsError::NonCanonicalReencoding)
    }
}

pub(super) fn extract_u16(fields: &[FieldValue], index: usize) -> InternalU16Return {
    if let Some(FieldValue::Uint16(v)) = fields.get(index) {
        Ok(*v)
    } else {
        Err(IntentAndVoucherFormsError::NonCanonicalReencoding)
    }
}

pub(super) fn extract_u64(fields: &[FieldValue], index: usize) -> InternalU64Return {
    if let Some(FieldValue::Uint64(v)) = fields.get(index) {
        Ok(*v)
    } else {
        Err(IntentAndVoucherFormsError::NonCanonicalReencoding)
    }
}

pub(super) fn extract_bytes20(fields: &[FieldValue], index: usize) -> InternalBytes20Return {
    if let Some(FieldValue::Bytes20(v)) = fields.get(index) {
        Ok(*v)
    } else {
        Err(IntentAndVoucherFormsError::NonCanonicalReencoding)
    }
}

pub(super) fn extract_bytes32(fields: &[FieldValue], index: usize) -> InternalBytes32Return {
    if let Some(FieldValue::Bytes32(v)) = fields.get(index) {
        Ok(*v)
    } else {
        Err(IntentAndVoucherFormsError::NonCanonicalReencoding)
    }
}

pub(super) fn extract_bytes64(fields: &[FieldValue], index: usize) -> InternalBytes64Return {
    if let Some(FieldValue::Bytes64(v)) = fields.get(index) {
        Ok(*v)
    } else {
        Err(IntentAndVoucherFormsError::NonCanonicalReencoding)
    }
}

pub(super) fn extract_bytes(fields: &[FieldValue], index: usize) -> InternalBytesReturn {
    if let Some(FieldValue::Bytes(v)) = fields.get(index) {
        Ok(v.clone())
    } else {
        Err(IntentAndVoucherFormsError::NonCanonicalReencoding)
    }
}

pub(super) fn validate_evm_principal(bytes: [u8; EVM_PRINCIPAL_ID_BYTES]) -> InternalUnitReturn {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
    })
    .map(|_| ())
    .map_err(IntentAndVoucherFormsError::DeploymentIdentity)
}

pub(super) fn validate_protocol_principal(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalUnitReturn {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
    })
    .map(|_| ())
    .map_err(IntentAndVoucherFormsError::DeploymentIdentity)
}

pub(super) fn validate_signature_for_scheme(
    scheme_id: SignatureSchemeId,
    signature_bytes: &[u8],
) -> InternalUnitReturn {
    let bounds = signature_byte_bounds_for_scheme(scheme_id);
    let actual_bytes = signature_bytes.len();
    if !(bounds.min_bytes..=bounds.max_bytes).contains(&actual_bytes) {
        return Err(IntentAndVoucherFormsError::SignatureLengthOutOfBounds {
            scheme_id,
            min_bytes: bounds.min_bytes,
            max_bytes: bounds.max_bytes,
            actual_bytes,
        });
    }
    if signature_bytes.iter().all(|byte| *byte == 0) {
        return Err(IntentAndVoucherFormsError::ZeroSignatureBytes { scheme_id });
    }
    Ok(())
}

pub(super) fn encode_evm_abi_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(IntentAndVoucherFormsError::CanonicalCodec)?;
    let encoded = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(IntentAndVoucherFormsError::CanonicalCodec)?;
    Ok(encoded.bytes)
}

pub(super) fn decode_evm_abi_frame(schema: FieldFrameSchema, bytes: &[u8]) -> InternalFrameReturn {
    let decoded = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .decode_frame(DecodeFrameParams { schema }, DecodeFramePayload { bytes })
        .map_err(IntentAndVoucherFormsError::CanonicalCodec)?;
    Ok(decoded.frame)
}

pub(super) fn encode_versioned_evm_abi_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let max_encoded_bytes = schema.max_encoded_bytes();
    let abi_bytes = encode_evm_abi_frame(schema, fields)?;
    let total_len = ENCODING_VERSION_TAG_BYTES
        .checked_add(abi_bytes.len())
        .ok_or(IntentAndVoucherFormsError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes: abi_bytes.len(),
            },
        ))?;
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(IntentAndVoucherEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&abi_bytes);
    Ok(versioned)
}

pub(super) fn decode_versioned_evm_abi_frame(
    schema: FieldFrameSchema,
    versioned_bytes: &[u8],
) -> InternalFrameReturn {
    let Some((&version_wire_code, abi_bytes)) = versioned_bytes.split_first() else {
        return Err(IntentAndVoucherFormsError::EmptyProductEncoding);
    };
    let version =
        IntentAndVoucherEncodingVersion::try_from_wire_code(version_wire_code).map_err(|_| {
            IntentAndVoucherFormsError::UnsupportedEncodingVersion {
                wire_code: version_wire_code,
            }
        })?;
    match version {
        IntentAndVoucherEncodingVersion::V1 => {
            if abi_bytes.is_empty() {
                return Err(IntentAndVoucherFormsError::EmptyProductEncoding);
            }
            decode_evm_abi_frame(schema, abi_bytes)
        }
    }
}

fn validate_call_payload_bounds(call_payload: &[u8]) -> InternalUnitReturn {
    let actual_bytes = call_payload.len();
    if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES).contains(&actual_bytes) {
        return Err(
            IntentAndVoucherFormsError::IntentCallPayloadLengthOutOfBounds {
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                actual_bytes,
            },
        );
    }
    Ok(())
}

fn validate_evm_unsigned_fields(view: &EvmSignedIntentView) -> InternalUnitReturn {
    if view.chain_id == 0 {
        return Err(IntentAndVoucherFormsError::ZeroChainId);
    }
    validate_evm_principal(view.target_contract)?;
    validate_evm_principal(view.acting_identity)?;
    if view.expires_at_unix_seconds == 0 {
        return Err(IntentAndVoucherFormsError::ZeroIntentExpiry);
    }
    if view.eip712_domain_separator == [0_u8; EIP712_HASH_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroEip712DomainSeparator);
    }
    if view.eip712_struct_hash == [0_u8; EIP712_HASH_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroEip712StructHash);
    }
    validate_call_payload_bounds(&view.call_payload)
}

fn validate_pq_unsigned_fields(view: &PqSignedIntentView) -> InternalUnitReturn {
    if view.chain_id == 0 {
        return Err(IntentAndVoucherFormsError::ZeroChainId);
    }
    validate_protocol_principal(view.target_contract)?;
    validate_protocol_principal(view.acting_identity)?;
    if view.expires_at_unix_seconds == 0 {
        return Err(IntentAndVoucherFormsError::ZeroIntentExpiry);
    }
    if view.unsigned_intent_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroUnsignedIntentDigest);
    }
    validate_call_payload_bounds(&view.call_payload)
}

fn validate_signed_intent_signer(
    form_descriptor: SignedIntentFormDescriptor,
    signer_scheme: SignatureSchemeId,
    signer_key_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    signature_bytes: &[u8],
) -> InternalUnitReturn {
    if form_descriptor == SignedIntentFormDescriptor::PqNativeMlDsa87
        && !signer_scheme.has_pq_rotation_and_migration_authority()
    {
        return Err(IntentAndVoucherFormsError::NonMlDsa87PqIntentSigner {
            actual_scheme: signer_scheme,
        });
    }
    if *signer_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroSignerKeyCommitment);
    }
    validate_signature_for_scheme(signer_scheme, signature_bytes)
}

fn signed_intent_view_to_fields(view: &SignedIntentView) -> Vec<FieldValue> {
    match view {
        SignedIntentView::EvmEip712(evm) => vec![
            FieldValue::Uint64(evm.chain_id),
            FieldValue::Bytes20(evm.target_contract),
            FieldValue::Bytes20(evm.acting_identity),
            FieldValue::Uint8(evm.action_kind.wire_code()),
            FieldValue::Uint64(evm.intent_nonce.counter()),
            FieldValue::Uint64(evm.expires_at_unix_seconds),
            FieldValue::Bytes32(evm.eip712_domain_separator),
            FieldValue::Bytes32(evm.eip712_struct_hash),
            FieldValue::Bytes(evm.call_payload.clone()),
            FieldValue::Uint16(evm.signer_scheme.wire_code()),
            FieldValue::Bytes64(evm.signer_key_commitment),
            FieldValue::Bytes(evm.signature_bytes.clone()),
        ],
        SignedIntentView::PqNativeMlDsa87(pq) => vec![
            FieldValue::Uint64(pq.chain_id),
            FieldValue::Bytes64(pq.target_contract),
            FieldValue::Bytes64(pq.acting_identity),
            FieldValue::Uint8(pq.action_kind.wire_code()),
            FieldValue::Uint64(pq.intent_nonce.counter()),
            FieldValue::Uint64(pq.expires_at_unix_seconds),
            FieldValue::Bytes64(pq.unsigned_intent_digest),
            FieldValue::Bytes(pq.call_payload.clone()),
            FieldValue::Uint16(pq.signer_scheme.wire_code()),
            FieldValue::Bytes64(pq.signer_key_commitment),
            FieldValue::Bytes(pq.signature_bytes.clone()),
        ],
    }
}

impl SignedIntentView {
    /// Projects the closed [`SignedIntentFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> SignedIntentFormDescriptor {
        match self {
            Self::EvmEip712(_) => SignedIntentFormDescriptor::EvmEip712,
            Self::PqNativeMlDsa87(_) => SignedIntentFormDescriptor::PqNativeMlDsa87,
        }
    }

    /// Projects the explicit monotonic [`IntentNonce`] carried by this view (`X33@v2`).
    #[must_use]
    pub const fn intent_nonce(&self) -> IntentNonce {
        match self {
            Self::EvmEip712(v) => v.intent_nonce,
            Self::PqNativeMlDsa87(v) => v.intent_nonce,
        }
    }

    /// Projects this view's `CAIP-2` chain identifier (`eip155:<chain_id>` for `EvmEip712`, `chainpq:<chain_id>` for `PqNativeMlDsa87`, `BS32`).
    pub fn caip2_chain_id(&self) -> Caip2ChainIdAdmissionReturn {
        let chain_id = match self {
            Self::EvmEip712(v) => v.chain_id,
            Self::PqNativeMlDsa87(v) => v.chain_id,
        };
        Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: self.form_descriptor().caip2_namespace(),
            chain_id,
        })
    }

    /// Validates `self.caip2_chain_id()` and unsigned intent fields and serializes the `CAIP-2`-bound domain-separated unsigned transcript frame excluding signer and signature bytes (`BS32`, `LC-13@v2`, `X33@v2`).
    pub fn encode_unsigned_frame(&self) -> UnsignedFrameEncodeReturn {
        let caip2_chain_id = self.caip2_chain_id()?;
        let namespace_code = caip2_chain_id.namespace().wire_code();
        let tag_bounds = ByteLengthBounds {
            min_bytes: SIGNED_INTENT_DOMAIN_TAG.len(),
            max_bytes: SIGNED_INTENT_DOMAIN_TAG.len(),
        };
        let payload_bounds = ByteLengthBounds {
            min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
            max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
        };
        match self {
            Self::EvmEip712(evm) => {
                validate_evm_unsigned_fields(evm)?;
                let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
                    descriptors: vec![
                        FieldDescriptor::Bytes(tag_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes20,
                        FieldDescriptor::Bytes20,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(payload_bounds),
                    ],
                    max_encoded_bytes: MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES,
                })
                .map_err(IntentAndVoucherFormsError::CanonicalCodec)?;
                encode_evm_abi_frame(
                    schema,
                    vec![
                        FieldValue::Bytes(SIGNED_INTENT_DOMAIN_TAG.to_vec()),
                        FieldValue::Uint8(self.form_descriptor().wire_code()),
                        FieldValue::Uint8(namespace_code),
                        FieldValue::Uint64(evm.chain_id),
                        FieldValue::Bytes20(evm.target_contract),
                        FieldValue::Bytes20(evm.acting_identity),
                        FieldValue::Uint8(evm.action_kind.wire_code()),
                        FieldValue::Uint64(evm.intent_nonce.counter()),
                        FieldValue::Uint64(evm.expires_at_unix_seconds),
                        FieldValue::Bytes32(evm.eip712_domain_separator),
                        FieldValue::Bytes32(evm.eip712_struct_hash),
                        FieldValue::Bytes(evm.call_payload.clone()),
                    ],
                )
            }
            Self::PqNativeMlDsa87(pq) => {
                validate_pq_unsigned_fields(pq)?;
                let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
                    descriptors: vec![
                        FieldDescriptor::Bytes(tag_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(payload_bounds),
                    ],
                    max_encoded_bytes: MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES,
                })
                .map_err(IntentAndVoucherFormsError::CanonicalCodec)?;
                encode_evm_abi_frame(
                    schema,
                    vec![
                        FieldValue::Bytes(SIGNED_INTENT_DOMAIN_TAG.to_vec()),
                        FieldValue::Uint8(self.form_descriptor().wire_code()),
                        FieldValue::Uint8(namespace_code),
                        FieldValue::Uint64(pq.chain_id),
                        FieldValue::Bytes64(pq.target_contract),
                        FieldValue::Bytes64(pq.acting_identity),
                        FieldValue::Uint8(pq.action_kind.wire_code()),
                        FieldValue::Uint64(pq.intent_nonce.counter()),
                        FieldValue::Uint64(pq.expires_at_unix_seconds),
                        FieldValue::Bytes64(pq.unsigned_intent_digest),
                        FieldValue::Bytes(pq.call_payload.clone()),
                    ],
                )
            }
        }
    }
}

impl SignedIntentProduct {
    /// Form encoder validating `params.form_descriptor` and `params.view` and wrapping canonical `EvmAbiCodec` bytes into custody-protected `!Clone` [`SingleUseWrapper`] custody.
    pub fn try_new(params: SignedIntentConstructorParams) -> SignedIntentProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(IntentAndVoucherFormsError::SignedIntentFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        match &params.view {
            SignedIntentView::EvmEip712(evm) => {
                validate_evm_unsigned_fields(evm)?;
                validate_signed_intent_signer(
                    params.form_descriptor,
                    evm.signer_scheme,
                    &evm.signer_key_commitment,
                    &evm.signature_bytes,
                )?;
            }
            SignedIntentView::PqNativeMlDsa87(pq) => {
                validate_pq_unsigned_fields(pq)?;
                validate_signed_intent_signer(
                    params.form_descriptor,
                    pq.signer_scheme,
                    &pq.signer_key_commitment,
                    &pq.signature_bytes,
                )?;
            }
        }
        let schema = params.form_descriptor.schema()?;
        let versioned_bytes =
            encode_versioned_evm_abi_frame(schema, signed_intent_view_to_fields(&params.view))?;
        let declared_byte_length = versioned_bytes.len();
        let custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length,
            },
            material: SingleUseMaterial::Public(versioned_bytes),
        })
        .map_err(IntentAndVoucherFormsError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            custody,
        })
    }

    /// Non-consuming borrow-only receipt-decoder conformance check validating `params.accepted_form`, `PublicUnscoped` wrapper custody, `V1` encoding version, canonical `EvmAbiCodec` framing, closed wire codes, domain invariants, and deterministic `V1`-prefixed re-encoding.
    pub fn decode_receipt(
        &self,
        params: SignedIntentReceiptParams,
    ) -> SignedIntentProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IntentAndVoucherFormsError::SignedIntentFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_single_use = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: self.custody.form_descriptor().declared_byte_length(),
        };
        let versioned_bytes = self
            .custody
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: expected_single_use,
            })
            .map_err(IntentAndVoucherFormsError::SingleUseWrapper)?;
        let schema = params.accepted_form.schema()?;
        let frame = decode_versioned_evm_abi_frame(schema.clone(), versioned_bytes)?;
        let fields = frame.fields();

        let view = match params.accepted_form {
            SignedIntentFormDescriptor::EvmEip712 => {
                let action_kind = IntentActionKind::try_from_wire_code(extract_u8(fields, 3)?)?;
                let signer_scheme = SignatureSchemeId::try_from_wire_code(extract_u16(fields, 9)?)
                    .map_err(IntentAndVoucherFormsError::KeyCommitment)?;
                let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    counter: extract_u64(fields, 4)?,
                })?;
                let evm = EvmSignedIntentView {
                    chain_id: extract_u64(fields, 0)?,
                    target_contract: extract_bytes20(fields, 1)?,
                    acting_identity: extract_bytes20(fields, 2)?,
                    action_kind,
                    intent_nonce,
                    expires_at_unix_seconds: extract_u64(fields, 5)?,
                    eip712_domain_separator: extract_bytes32(fields, 6)?,
                    eip712_struct_hash: extract_bytes32(fields, 7)?,
                    call_payload: extract_bytes(fields, 8)?,
                    signer_scheme,
                    signer_key_commitment: extract_bytes64(fields, 10)?,
                    signature_bytes: extract_bytes(fields, 11)?,
                };
                validate_evm_unsigned_fields(&evm)?;
                validate_signed_intent_signer(
                    params.accepted_form,
                    evm.signer_scheme,
                    &evm.signer_key_commitment,
                    &evm.signature_bytes,
                )?;
                SignedIntentView::EvmEip712(evm)
            }
            SignedIntentFormDescriptor::PqNativeMlDsa87 => {
                let action_kind = IntentActionKind::try_from_wire_code(extract_u8(fields, 3)?)?;
                let signer_scheme = SignatureSchemeId::try_from_wire_code(extract_u16(fields, 8)?)
                    .map_err(IntentAndVoucherFormsError::KeyCommitment)?;
                let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    counter: extract_u64(fields, 4)?,
                })?;
                let pq = PqSignedIntentView {
                    chain_id: extract_u64(fields, 0)?,
                    target_contract: extract_bytes64(fields, 1)?,
                    acting_identity: extract_bytes64(fields, 2)?,
                    action_kind,
                    intent_nonce,
                    expires_at_unix_seconds: extract_u64(fields, 5)?,
                    unsigned_intent_digest: extract_bytes64(fields, 6)?,
                    call_payload: extract_bytes(fields, 7)?,
                    signer_scheme,
                    signer_key_commitment: extract_bytes64(fields, 9)?,
                    signature_bytes: extract_bytes(fields, 10)?,
                };
                validate_pq_unsigned_fields(&pq)?;
                validate_signed_intent_signer(
                    params.accepted_form,
                    pq.signer_scheme,
                    &pq.signer_key_commitment,
                    &pq.signature_bytes,
                )?;
                SignedIntentView::PqNativeMlDsa87(pq)
            }
        };

        let reencoded =
            encode_versioned_evm_abi_frame(schema, signed_intent_view_to_fields(&view))?;
        if reencoded.as_slice() != versioned_bytes {
            return Err(IntentAndVoucherFormsError::NonCanonicalReencoding);
        }
        Ok(view)
    }
}
