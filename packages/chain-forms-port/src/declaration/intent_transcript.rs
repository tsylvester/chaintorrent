//! [`ChainIntentTranscriptProduct`] form encoder (`try_new`), form-descriptor reader (`form_descriptor`), single-use target projection (`target_signed_intent_single_use_form`), receipt decoder (`decode_receipt`), and chunk-folded `KMAC256` keyed digest (`keyed_digest`).

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
    ProductKeyedDigestParams,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, EIP712_HASH_BYTES,
    IntentActionKind, IntentNonce, IntentNonceConstructorParams, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::digest_and_wire::{
    FrameCursor, PRODUCT_TAG_INTENT_TRANSCRIPT, checked_add_len, checked_u32_len,
    compute_public_keyed_digest, decode_principal_product, extract_principal_bytes, is_all_zero,
};
use super::interface::{
    CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG, ChainFormsEncodingVersion,
    ChainIntentTranscriptFormDescriptor, ChainWordLayout, EVM_TRANSCRIPT_DIGEST_BYTES,
    InternalBytesReturn, InternalUnitReturn, MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES,
    MAX_INTENT_TRANSCRIPT_WIRE_BYTES, MIN_INTENT_TRANSCRIPT_WIRE_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
};
use super::interface_error::ChainFormsDeclarationError;
use super::interface_products::{
    ChainFormsKeyedDigestReturn, ChainIntentTranscriptConstructorParams,
    ChainIntentTranscriptDecodeReceiptReturn, ChainIntentTranscriptProduct,
    ChainIntentTranscriptReceiptParams, ChainIntentTranscriptTryNewReturn,
    ChainIntentTranscriptView, EvmIntentTranscriptView, PqIntentTranscriptView,
};

const fn principal_width(form: PrincipalIdFormDescriptor) -> usize {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    }
}

fn validate_intent_slices(
    word_layout: ChainWordLayout,
    call_payload: &[u8],
    canonical_unsigned_transcript_bytes: &[u8],
) -> InternalUnitReturn {
    let call_len = call_payload.len();
    if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES).contains(&call_len) {
        return Err(
            ChainFormsDeclarationError::IntentCallPayloadLengthOutOfBounds {
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                actual_bytes: call_len,
            },
        );
    }
    let wire_len = canonical_unsigned_transcript_bytes.len();
    if !(MIN_INTENT_TRANSCRIPT_WIRE_BYTES..=MAX_INTENT_TRANSCRIPT_WIRE_BYTES).contains(&wire_len) {
        return Err(
            ChainFormsDeclarationError::IntentTranscriptWireLengthOutOfBounds {
                min_bytes: MIN_INTENT_TRANSCRIPT_WIRE_BYTES,
                max_bytes: MAX_INTENT_TRANSCRIPT_WIRE_BYTES,
                actual_bytes: wire_len,
            },
        );
    }
    if !word_layout.is_word_aligned(wire_len) {
        return Err(ChainFormsDeclarationError::TranscriptNotWordAligned {
            word_layout,
            word_bytes: word_layout.word_bytes(),
            actual_bytes: wire_len,
        });
    }
    if is_all_zero(canonical_unsigned_transcript_bytes) {
        return Err(ChainFormsDeclarationError::ZeroCanonicalTranscriptBytes);
    }
    Ok(())
}

struct IntentFrameParts<'a> {
    form: ChainIntentTranscriptFormDescriptor,
    caip2_chain_id: &'a Caip2ChainId,
    target_contract_bytes: &'a [u8],
    acting_identity_bytes: &'a [u8],
    action_kind: IntentActionKind,
    intent_nonce: IntentNonce,
    expires_at_unix_seconds: u64,
    digest_block: &'a [u8],
    call_payload: &'a [u8],
    canonical_unsigned_transcript_bytes: &'a [u8],
}

fn serialize_intent_frame(parts: IntentFrameParts<'_>) -> InternalBytesReturn {
    let expected_namespace = parts.form.caip2_namespace();
    let actual_namespace = parts.caip2_chain_id.namespace();
    if actual_namespace != expected_namespace {
        return Err(ChainFormsDeclarationError::Caip2NamespaceMismatch {
            expected_namespace,
            actual_namespace,
        });
    }
    if parts.caip2_chain_id.chain_id() == 0 {
        return Err(ChainFormsDeclarationError::ZeroChainId);
    }
    let replay_mode = parts.intent_nonce.replay_mode();
    if replay_mode != ReplayKeyingModeIdentifier::IntentCounter {
        return Err(ChainFormsDeclarationError::InvalidIntentReplayKeyingMode {
            actual_mode: replay_mode,
        });
    }
    if parts.expires_at_unix_seconds == 0 {
        return Err(ChainFormsDeclarationError::ZeroIntentExpiry);
    }
    validate_intent_slices(
        parts.form.word_layout(),
        parts.call_payload,
        parts.canonical_unsigned_transcript_bytes,
    )?;

    let call_len_u32 = checked_u32_len(parts.call_payload.len())?;
    let wire_len_u32 = checked_u32_len(parts.canonical_unsigned_transcript_bytes.len())?;

    let mut cap = checked_add_len(1, CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG.len())?;
    cap = checked_add_len(cap, 11)?;
    cap = checked_add_len(cap, parts.target_contract_bytes.len())?;
    cap = checked_add_len(cap, parts.acting_identity_bytes.len())?;
    cap = checked_add_len(cap, 18)?;
    cap = checked_add_len(cap, parts.digest_block.len())?;
    cap = checked_add_len(cap, 4)?;
    cap = checked_add_len(cap, parts.call_payload.len())?;
    cap = checked_add_len(cap, 4)?;
    cap = checked_add_len(cap, parts.canonical_unsigned_transcript_bytes.len())?;
    if cap > MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES {
        return Err(ChainFormsDeclarationError::EncodedLengthExceedsCeiling {
            actual_bytes: cap,
            max_bytes: MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES,
        });
    }

    let mut out = Vec::with_capacity(cap);
    out.push(ChainFormsEncodingVersion::V1.wire_code());
    out.extend_from_slice(CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG);
    out.push(parts.form.wire_code());
    out.push(actual_namespace.wire_code());
    out.extend_from_slice(&parts.caip2_chain_id.chain_id().to_be_bytes());
    out.push(parts.form.principal_form().wire_code());
    out.extend_from_slice(parts.target_contract_bytes);
    out.extend_from_slice(parts.acting_identity_bytes);
    out.push(parts.action_kind.wire_code());
    out.push(replay_mode.wire_code());
    out.extend_from_slice(&parts.intent_nonce.counter().to_be_bytes());
    out.extend_from_slice(&parts.expires_at_unix_seconds.to_be_bytes());
    out.extend_from_slice(parts.digest_block);
    out.extend_from_slice(&call_len_u32.to_be_bytes());
    out.extend_from_slice(parts.call_payload);
    out.extend_from_slice(&wire_len_u32.to_be_bytes());
    out.extend_from_slice(parts.canonical_unsigned_transcript_bytes);
    Ok(out)
}

impl ChainIntentTranscriptProduct {
    /// Validates `CAIP-2` namespace, `PrincipalId` widths, `IntentCounter` explicit `IntentNonce`, call-payload bounds, non-zero signing and `unsigned_txid` digests, and word alignment, then encodes a `V1`-prefixed signature-free canonical transcript (`BS33`, `X33`).
    pub fn try_new(
        params: ChainIntentTranscriptConstructorParams,
    ) -> ChainIntentTranscriptTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(ChainFormsDeclarationError::IntentTranscriptFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let principal_form = params.form_descriptor.principal_form();
        let encoding = match &params.view {
            ChainIntentTranscriptView::EvmEip712(view) => {
                let target_bytes = extract_principal_bytes(&view.target_contract, principal_form)?;
                let acting_bytes = extract_principal_bytes(&view.acting_identity, principal_form)?;
                if is_all_zero(&view.eip712_domain_separator)
                    || is_all_zero(&view.eip712_struct_hash)
                    || is_all_zero(&view.eip712_signing_digest)
                    || is_all_zero(&view.unsigned_txid)
                {
                    return Err(ChainFormsDeclarationError::ZeroIntentDigest);
                }
                let mut digests = Vec::with_capacity(128);
                digests.extend_from_slice(&view.eip712_domain_separator);
                digests.extend_from_slice(&view.eip712_struct_hash);
                digests.extend_from_slice(&view.eip712_signing_digest);
                digests.extend_from_slice(&view.unsigned_txid);
                serialize_intent_frame(IntentFrameParts {
                    form: params.form_descriptor,
                    caip2_chain_id: &view.caip2_chain_id,
                    target_contract_bytes: &target_bytes,
                    acting_identity_bytes: &acting_bytes,
                    action_kind: view.action_kind,
                    intent_nonce: view.intent_nonce,
                    expires_at_unix_seconds: view.expires_at_unix_seconds,
                    digest_block: &digests,
                    call_payload: &view.call_payload,
                    canonical_unsigned_transcript_bytes: &view.canonical_unsigned_transcript_bytes,
                })?
            }
            ChainIntentTranscriptView::PqMlDsa87(view) => {
                let target_bytes = extract_principal_bytes(&view.target_contract, principal_form)?;
                let acting_bytes = extract_principal_bytes(&view.acting_identity, principal_form)?;
                if is_all_zero(&view.unsigned_intent_digest) || is_all_zero(&view.unsigned_txid) {
                    return Err(ChainFormsDeclarationError::ZeroIntentDigest);
                }
                let mut digests = Vec::with_capacity(128);
                digests.extend_from_slice(&view.unsigned_intent_digest);
                digests.extend_from_slice(&view.unsigned_txid);
                serialize_intent_frame(IntentFrameParts {
                    form: params.form_descriptor,
                    caip2_chain_id: &view.caip2_chain_id,
                    target_contract_bytes: &target_bytes,
                    acting_identity_bytes: &acting_bytes,
                    action_kind: view.action_kind,
                    intent_nonce: view.intent_nonce,
                    expires_at_unix_seconds: view.expires_at_unix_seconds,
                    digest_block: &digests,
                    call_payload: &view.call_payload,
                    canonical_unsigned_transcript_bytes: &view.canonical_unsigned_transcript_bytes,
                })?
            }
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the closed [`ChainIntentTranscriptFormDescriptor`] without decoding `self.encoding`.
    #[must_use]
    pub const fn form_descriptor(&self) -> ChainIntentTranscriptFormDescriptor {
        self.form_descriptor
    }

    /// Projects the target move-only [`SingleUseFormDescriptor`] (`PublicSingleUseMaterialKind::SignedIntent`) for an assembled signed intent of `declared_byte_length` without decoding `self.encoding`.
    #[must_use]
    pub const fn target_signed_intent_single_use_form(
        &self,
        declared_byte_length: usize,
    ) -> SingleUseFormDescriptor {
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length,
        }
    }

    /// Receipt-decoder conformance check validating `params.accepted_form`, `ChainFormsEncodingVersion::V1`, domain framing, `CAIP-2` namespace, `PrincipalId` widths, `IntentCounter` replay mode, non-zero digests, word alignment, no trailing bytes, and canonical `V1` re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: ChainIntentTranscriptReceiptParams,
    ) -> ChainIntentTranscriptDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(ChainFormsDeclarationError::IntentTranscriptFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let Some(&leading_byte) = self.encoding.first() else {
            return Err(ChainFormsDeclarationError::EmptyProductEncoding);
        };
        let version =
            ChainFormsEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
                ChainFormsDeclarationError::UnsupportedEncodingVersion {
                    wire_code: leading_byte,
                }
            })?;
        match version {
            ChainFormsEncodingVersion::V1 => {}
        }
        if self.encoding.len() > MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES {
            return Err(ChainFormsDeclarationError::EncodedLengthExceedsCeiling {
                actual_bytes: self.encoding.len(),
                max_bytes: MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES,
            });
        }

        let mut cursor = FrameCursor::new(&self.encoding, 1);
        cursor.expect_domain_tag(CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG)?;
        let wire_form_code = cursor.read_u8()?;
        let wire_form = ChainIntentTranscriptFormDescriptor::try_from_wire_code(wire_form_code)?;
        if wire_form != params.accepted_form {
            return Err(ChainFormsDeclarationError::IntentTranscriptFormMismatch {
                expected_form: params.accepted_form,
                actual_form: wire_form,
            });
        }

        let ns_code = cursor.read_u8()?;
        let wire_namespace = Caip2ChainNamespace::try_from_wire_code(ns_code)
            .map_err(ChainFormsDeclarationError::IntentAndVoucherForms)?;
        let expected_namespace = params.accepted_form.caip2_namespace();
        if wire_namespace != expected_namespace {
            return Err(ChainFormsDeclarationError::Caip2NamespaceMismatch {
                expected_namespace,
                actual_namespace: wire_namespace,
            });
        }
        let chain_id = cursor.read_u64_be()?;
        let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: wire_namespace,
            chain_id,
        })
        .map_err(ChainFormsDeclarationError::IntentAndVoucherForms)?;

        let p_form_code = cursor.read_u8()?;
        let wire_principal_form = PrincipalIdFormDescriptor::try_from_wire_code(p_form_code)
            .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
        let expected_principal_form = params.accepted_form.principal_form();
        if wire_principal_form != expected_principal_form {
            return Err(ChainFormsDeclarationError::InvalidPrincipalByteWidth {
                form_descriptor: expected_principal_form,
                actual_bytes: principal_width(wire_principal_form),
            });
        }
        let p_len = principal_width(expected_principal_form);
        let target_raw = cursor.read_slice(p_len)?;
        let acting_raw = cursor.read_slice(p_len)?;
        let target_contract = decode_principal_product(expected_principal_form, target_raw)?;
        let acting_identity = decode_principal_product(expected_principal_form, acting_raw)?;

        let action_code = cursor.read_u8()?;
        let action_kind = IntentActionKind::try_from_wire_code(action_code)
            .map_err(ChainFormsDeclarationError::IntentAndVoucherForms)?;
        let replay_code = cursor.read_u8()?;
        let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(replay_code)
            .map_err(ChainFormsDeclarationError::KeyCommitment)?;
        if replay_mode != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(ChainFormsDeclarationError::InvalidIntentReplayKeyingMode {
                actual_mode: replay_mode,
            });
        }
        let counter = cursor.read_u64_be()?;
        let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
            replay_mode,
            counter,
        })
        .map_err(ChainFormsDeclarationError::IntentAndVoucherForms)?;
        let expires_at_unix_seconds = cursor.read_u64_be()?;

        let view = match params.accepted_form {
            ChainIntentTranscriptFormDescriptor::EvmEip712 => {
                let eip712_domain_separator = cursor.read_fixed_bytes::<EIP712_HASH_BYTES>()?;
                let eip712_struct_hash = cursor.read_fixed_bytes::<EIP712_HASH_BYTES>()?;
                let eip712_signing_digest =
                    cursor.read_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>()?;
                let unsigned_txid = cursor.read_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>()?;
                let call_payload = cursor.read_u32_prefixed_slice()?.to_vec();
                let canonical_unsigned_transcript_bytes =
                    cursor.read_u32_prefixed_slice()?.to_vec();
                ChainIntentTranscriptView::EvmEip712(EvmIntentTranscriptView {
                    caip2_chain_id,
                    target_contract,
                    acting_identity,
                    action_kind,
                    intent_nonce,
                    expires_at_unix_seconds,
                    call_payload,
                    eip712_domain_separator,
                    eip712_struct_hash,
                    eip712_signing_digest,
                    unsigned_txid,
                    canonical_unsigned_transcript_bytes,
                })
            }
            ChainIntentTranscriptFormDescriptor::PqMlDsa87 => {
                let unsigned_intent_digest =
                    cursor.read_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>()?;
                let unsigned_txid = cursor.read_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>()?;
                let call_payload = cursor.read_u32_prefixed_slice()?.to_vec();
                let canonical_unsigned_transcript_bytes =
                    cursor.read_u32_prefixed_slice()?.to_vec();
                ChainIntentTranscriptView::PqMlDsa87(PqIntentTranscriptView {
                    caip2_chain_id,
                    target_contract,
                    acting_identity,
                    action_kind,
                    intent_nonce,
                    expires_at_unix_seconds,
                    call_payload,
                    unsigned_intent_digest,
                    unsigned_txid,
                    canonical_unsigned_transcript_bytes,
                })
            }
        };
        cursor.finish_no_trailing()?;

        let reencoded = Self::try_new(ChainIntentTranscriptConstructorParams {
            form_descriptor: params.accepted_form,
            view: view.clone(),
        })?;
        if reencoded.encoding != self.encoding {
            return Err(ChainFormsDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a chunk-folded domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint over `self.encoding`.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> ChainFormsKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_INTENT_TRANSCRIPT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
