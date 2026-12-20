//! `WalletSigningRequest` encoder, receipt decoder, untrusted frame decoder, and chunk-folded `KMAC256` `keyed_digest`.

use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PRODUCT_DIGEST_HEADER_BYTES, PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ProductKeyedDigestParams,
};
use protocol_products::intent_and_voucher_forms::{
    ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams, EIP712_HASH_BYTES,
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind, IntentNonce,
    IntentNonceConstructorParams, MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    WALLET_DIGEST_ENCODING_CHUNK_BYTES, WALLET_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    WALLET_PRODUCT_DIGEST_CUSTOMIZATION, WalletEncodingVersion, WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{
    ChainPqCaip10AccountId, ChainPqCaip10AccountIdConstructorParams, Eip155Caip10AccountId,
    Eip155Caip10AccountIdConstructorParams,
};
use super::interface_error::{
    InternalSliceReturn, InternalU16Return, InternalU32Return, InternalU64Return,
    WalletDeclarationError,
};
use super::interface_products::{
    BaseEip712SigningRequestView, ChainPqSigningRequestView,
    UntrustedWalletSigningRequestDecodeParams, WalletProductDigestReturn, WalletSigningRequest,
    WalletSigningRequestConstructorParams, WalletSigningRequestDecodeReceiptReturn,
    WalletSigningRequestReceiptParams, WalletSigningRequestTryNewReturn, WalletSigningRequestView,
};

const PRODUCT_TAG_SIGNING_REQUEST: u8 = 2_u8;

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn slice_checked<'a>(bytes: &'a [u8], offset: usize, len: usize) -> InternalSliceReturn<'a> {
    let end = offset
        .checked_add(len)
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    bytes
        .get(offset..end)
        .ok_or(WalletDeclarationError::TruncatedEncodingFrame {
            expected_min_bytes: end,
            actual_bytes: bytes.len(),
        })
}

fn read_u64_be(bytes: &[u8], offset: usize) -> InternalU64Return {
    let slice = slice_checked(bytes, offset, 8)?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
    Ok(u64::from_be_bytes(arr))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> InternalU32Return {
    let slice = slice_checked(bytes, offset, 4)?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
    Ok(u32::from_be_bytes(arr))
}

fn read_u16_be(bytes: &[u8], offset: usize) -> InternalU16Return {
    let slice = slice_checked(bytes, offset, 2)?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
    Ok(u16::from_be_bytes(arr))
}

fn read_array<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> Result<[u8; N], WalletDeclarationError> {
    let slice = slice_checked(bytes, offset, N)?;
    slice
        .try_into()
        .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)
}

fn decode_request_bytes_for_form(
    target_form: WalletSigningRequestFormDescriptor,
    bytes: &[u8],
) -> WalletSigningRequestDecodeReceiptReturn {
    let Some((&version_byte, _)) = bytes.split_first() else {
        return Err(WalletDeclarationError::EmptyProductEncoding);
    };
    let max_bytes = target_form.max_encoded_byte_length();
    if bytes.len() > max_bytes {
        return Err(WalletDeclarationError::ProductEncodingExceedsMaximum {
            max_bytes,
            actual_bytes: bytes.len(),
        });
    }
    let version = WalletEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
        WalletDeclarationError::UnsupportedEncodingVersion {
            wire_code: version_byte,
        }
    })?;
    match version {
        WalletEncodingVersion::V1 => {}
    }
    let header_len = target_form.header_byte_length();
    if bytes.len() < header_len {
        return Err(WalletDeclarationError::TruncatedEncodingFrame {
            expected_min_bytes: header_len,
            actual_bytes: bytes.len(),
        });
    }
    let payload_len_offset = header_len
        .checked_sub(4)
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    let declared_payload_u32 = read_u32_be(bytes, payload_len_offset)?;
    let declared_payload_len = usize::try_from(declared_payload_u32)
        .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
    let expected_total = header_len
        .checked_add(declared_payload_len)
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    if bytes.len() < expected_total {
        return Err(WalletDeclarationError::TruncatedEncodingFrame {
            expected_min_bytes: expected_total,
            actual_bytes: bytes.len(),
        });
    }
    if bytes.len() > expected_total {
        return Err(WalletDeclarationError::TrailingEncodingBytes {
            expected_bytes: expected_total,
            actual_bytes: bytes.len(),
        });
    }
    let chain_id_u64 = read_u64_be(bytes, 1)?;
    let call_payload = slice_checked(bytes, header_len, declared_payload_len)?.to_vec();
    let view = match target_form {
        WalletSigningRequestFormDescriptor::BaseEip712 => {
            let chain_id = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
                chain_id: chain_id_u64,
            })
            .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
            let target_contract = read_array::<EVM_PRINCIPAL_ID_BYTES>(bytes, 9)?;
            let acting_identity = read_array::<EVM_PRINCIPAL_ID_BYTES>(bytes, 29)?;
            let signer_addr = read_array::<EVM_PRINCIPAL_ID_BYTES>(bytes, 49)?;
            let expected_signer_account =
                Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
                    chain_id: chain_id.clone(),
                    address_bytes: signer_addr,
                })?;
            let action_byte = *slice_checked(bytes, 69, 1)?
                .first()
                .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
            let action_kind = IntentActionKind::try_from_wire_code(action_byte)
                .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
            let nonce_counter = read_u64_be(bytes, 70)?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter: nonce_counter,
            })
            .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
            let expires_at_unix_seconds = read_u64_be(bytes, 78)?;
            let eip712_domain_separator = read_array::<EIP712_HASH_BYTES>(bytes, 86)?;
            let eip712_struct_hash = read_array::<EIP712_HASH_BYTES>(bytes, 118)?;
            let scheme_code = read_u16_be(bytes, 150)?;
            let expected_signer_scheme = SignatureSchemeId::try_from_wire_code(scheme_code)
                .map_err(WalletDeclarationError::KeyCommitment)?;
            let expected_signer_key_commitment =
                read_array::<BYTES64_IDENTIFIER_BYTES>(bytes, 152)?;
            WalletSigningRequestView::BaseEip712(BaseEip712SigningRequestView {
                chain_id,
                target_contract,
                acting_identity,
                expected_signer_account,
                action_kind,
                intent_nonce,
                expires_at_unix_seconds,
                eip712_domain_separator,
                eip712_struct_hash,
                call_payload,
                expected_signer_scheme,
                expected_signer_key_commitment,
            })
        }
        WalletSigningRequestFormDescriptor::ChainPqSignIntent => {
            let chain_id = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
                chain_id: chain_id_u64,
            })
            .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
            let target_contract = read_array::<BYTES64_IDENTIFIER_BYTES>(bytes, 9)?;
            let acting_identity = read_array::<BYTES64_IDENTIFIER_BYTES>(bytes, 73)?;
            let signer_addr = read_array::<BYTES64_IDENTIFIER_BYTES>(bytes, 137)?;
            let expected_signer_account =
                ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
                    chain_id: chain_id.clone(),
                    address_bytes: signer_addr,
                })?;
            let action_byte = *slice_checked(bytes, 201, 1)?
                .first()
                .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
            let action_kind = IntentActionKind::try_from_wire_code(action_byte)
                .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
            let nonce_counter = read_u64_be(bytes, 202)?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter: nonce_counter,
            })
            .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
            let expires_at_unix_seconds = read_u64_be(bytes, 210)?;
            let unsigned_intent_digest = read_array::<BYTES64_IDENTIFIER_BYTES>(bytes, 218)?;
            let scheme_code = read_u16_be(bytes, 282)?;
            let expected_signer_scheme = SignatureSchemeId::try_from_wire_code(scheme_code)
                .map_err(WalletDeclarationError::KeyCommitment)?;
            let expected_signer_key_commitment =
                read_array::<BYTES64_IDENTIFIER_BYTES>(bytes, 284)?;
            WalletSigningRequestView::ChainPqSignIntent(ChainPqSigningRequestView {
                chain_id,
                target_contract,
                acting_identity,
                expected_signer_account,
                action_kind,
                intent_nonce,
                expires_at_unix_seconds,
                unsigned_intent_digest,
                call_payload,
                expected_signer_scheme,
                expected_signer_key_commitment,
            })
        }
    };
    let reencoded = WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
        form_descriptor: target_form,
        view: view.clone(),
    })?;
    if reencoded.encoding.as_slice() != bytes {
        return Err(WalletDeclarationError::NonCanonicalReencoding);
    }
    Ok(view)
}

impl WalletSigningRequest {
    /// Form encoder validating `params.view` against `params.form_descriptor`, payload bounds, and `BS32` signer-scheme rules.
    pub fn try_new(
        params: WalletSigningRequestConstructorParams,
    ) -> WalletSigningRequestTryNewReturn {
        let form = params.form_descriptor;
        let view = params.view;
        let actual_form = view.form_descriptor();
        if form != actual_form {
            return Err(WalletDeclarationError::SigningRequestFormMismatch {
                expected_form: form,
                actual_form,
            });
        }
        let expected_chain = view.caip2_chain_id();
        if view.expected_signer_account().chain_id() != &expected_chain {
            return Err(WalletDeclarationError::AccountChainIdMismatch {
                expected_chain_id: Box::new(expected_chain),
                actual_chain_id: Box::new(view.expected_signer_account().chain_id().clone()),
            });
        }
        match view {
            WalletSigningRequestView::BaseEip712(v) => {
                if is_all_zero(&v.target_contract) {
                    return Err(WalletDeclarationError::ZeroTargetContract);
                }
                if is_all_zero(&v.acting_identity) {
                    return Err(WalletDeclarationError::ZeroActingIdentity);
                }
                if v.expires_at_unix_seconds == 0 {
                    return Err(WalletDeclarationError::ZeroIntentExpiry);
                }
                if is_all_zero(&v.eip712_domain_separator) {
                    return Err(WalletDeclarationError::ZeroEip712DomainSeparator);
                }
                if is_all_zero(&v.eip712_struct_hash) {
                    return Err(WalletDeclarationError::ZeroEip712StructHash);
                }
                if is_all_zero(&v.expected_signer_key_commitment) {
                    return Err(WalletDeclarationError::ZeroSignerKeyCommitment);
                }
                if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES)
                    .contains(&v.call_payload.len())
                {
                    return Err(WalletDeclarationError::CallPayloadLengthOutOfBounds {
                        min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                        max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                        actual_bytes: v.call_payload.len(),
                    });
                }
                if !form.admits_signer_scheme(v.expected_signer_scheme, v.action_kind) {
                    return Err(
                        WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                            protocol: form.signing_protocol(),
                            action_kind: v.action_kind,
                            actual_scheme: v.expected_signer_scheme,
                        },
                    );
                }
                let payload_len_u32 = u32::try_from(v.call_payload.len())
                    .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
                let total_len = form
                    .header_byte_length()
                    .checked_add(v.call_payload.len())
                    .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
                let mut encoding = Vec::with_capacity(total_len);
                encoding.push(WalletEncodingVersion::V1.wire_code());
                encoding.extend_from_slice(&v.chain_id.chain_id().to_be_bytes());
                encoding.extend_from_slice(&v.target_contract);
                encoding.extend_from_slice(&v.acting_identity);
                encoding.extend_from_slice(v.expected_signer_account.address_bytes());
                encoding.push(v.action_kind.wire_code());
                encoding.extend_from_slice(&v.intent_nonce.counter().to_be_bytes());
                encoding.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
                encoding.extend_from_slice(&v.eip712_domain_separator);
                encoding.extend_from_slice(&v.eip712_struct_hash);
                encoding.extend_from_slice(&v.expected_signer_scheme.wire_code().to_be_bytes());
                encoding.extend_from_slice(&v.expected_signer_key_commitment);
                encoding.extend_from_slice(&payload_len_u32.to_be_bytes());
                encoding.extend_from_slice(&v.call_payload);
                Ok(Self {
                    form_descriptor: form,
                    encoding,
                })
            }
            WalletSigningRequestView::ChainPqSignIntent(v) => {
                if is_all_zero(&v.target_contract) {
                    return Err(WalletDeclarationError::ZeroTargetContract);
                }
                if is_all_zero(&v.acting_identity) {
                    return Err(WalletDeclarationError::ZeroActingIdentity);
                }
                if v.expires_at_unix_seconds == 0 {
                    return Err(WalletDeclarationError::ZeroIntentExpiry);
                }
                if is_all_zero(&v.unsigned_intent_digest) {
                    return Err(WalletDeclarationError::ZeroUnsignedIntentDigest);
                }
                if is_all_zero(&v.expected_signer_key_commitment) {
                    return Err(WalletDeclarationError::ZeroSignerKeyCommitment);
                }
                if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES)
                    .contains(&v.call_payload.len())
                {
                    return Err(WalletDeclarationError::CallPayloadLengthOutOfBounds {
                        min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                        max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                        actual_bytes: v.call_payload.len(),
                    });
                }
                if !form.admits_signer_scheme(v.expected_signer_scheme, v.action_kind) {
                    return Err(
                        WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                            protocol: form.signing_protocol(),
                            action_kind: v.action_kind,
                            actual_scheme: v.expected_signer_scheme,
                        },
                    );
                }
                let payload_len_u32 = u32::try_from(v.call_payload.len())
                    .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
                let total_len = form
                    .header_byte_length()
                    .checked_add(v.call_payload.len())
                    .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
                let mut encoding = Vec::with_capacity(total_len);
                encoding.push(WalletEncodingVersion::V1.wire_code());
                encoding.extend_from_slice(&v.chain_id.chain_id().to_be_bytes());
                encoding.extend_from_slice(&v.target_contract);
                encoding.extend_from_slice(&v.acting_identity);
                encoding.extend_from_slice(v.expected_signer_account.address_bytes());
                encoding.push(v.action_kind.wire_code());
                encoding.extend_from_slice(&v.intent_nonce.counter().to_be_bytes());
                encoding.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
                encoding.extend_from_slice(&v.unsigned_intent_digest);
                encoding.extend_from_slice(&v.expected_signer_scheme.wire_code().to_be_bytes());
                encoding.extend_from_slice(&v.expected_signer_key_commitment);
                encoding.extend_from_slice(&payload_len_u32.to_be_bytes());
                encoding.extend_from_slice(&v.call_payload);
                Ok(Self {
                    form_descriptor: form,
                    encoding,
                })
            }
        }
    }

    /// Returns the closed [`WalletSigningRequestFormDescriptor`] of `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> WalletSigningRequestFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check validating `self` against `params.accepted_form`.
    pub fn decode_receipt(
        &self,
        params: WalletSigningRequestReceiptParams,
    ) -> WalletSigningRequestDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(WalletDeclarationError::SigningRequestFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        decode_request_bytes_for_form(params.accepted_form, &self.encoding)
    }

    /// Validates an untrusted `V1`-prefixed raw signing-request byte frame under `params.expected_form`.
    pub fn decode_untrusted_bytes(
        params: UntrustedWalletSigningRequestDecodeParams<'_>,
    ) -> WalletSigningRequestTryNewReturn {
        let view = decode_request_bytes_for_form(params.expected_form, params.raw_bytes)?;
        Self::try_new(WalletSigningRequestConstructorParams {
            form_descriptor: params.expected_form,
            view,
        })
    }

    /// Computes a chunk-folded `NIST SP 800-185` `KMAC256` keyed digest across encodings up to `1_573_216` bytes within `MAX_DIGEST_CONTEXT_BYTE_LENGTH`.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> WalletProductDigestReturn {
        if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
            return Err(WalletDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            });
        }
        let overflow = || WalletDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: params.context.len(),
            encoding_bytes: self.encoding.len(),
        };
        let mut chunk_digests: Vec<KeyedDigest> = Vec::new();
        for (chunk_idx, chunk) in self
            .encoding
            .chunks(WALLET_DIGEST_ENCODING_CHUNK_BYTES)
            .enumerate()
        {
            let idx_u32 = u32::try_from(chunk_idx).map_err(|_| overflow())?;
            let chunk_len_u32 = u32::try_from(chunk.len()).map_err(|_| overflow())?;
            let chunk_cap = PRODUCT_DIGEST_HEADER_BYTES
                .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
                .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
                .and_then(|n| n.checked_add(chunk.len()))
                .ok_or_else(overflow)?;
            let mut chunk_ctx = Vec::with_capacity(chunk_cap);
            chunk_ctx.push(PRODUCT_TAG_SIGNING_REQUEST);
            chunk_ctx.push(self.form_descriptor.wire_code());
            chunk_ctx.extend_from_slice(&idx_u32.to_le_bytes());
            chunk_ctx.extend_from_slice(&chunk_len_u32.to_le_bytes());
            chunk_ctx.extend_from_slice(chunk);
            let digest = params
                .secret
                .keyed_digest(KeyedDigestParams {
                    digest_key: params.digest_key,
                    customization: WALLET_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                    context: &chunk_ctx,
                })
                .map_err(WalletDeclarationError::SecretWrapper)?;
            chunk_digests.push(digest);
        }
        let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| overflow())?;
        let total_len_u32 = u32::try_from(self.encoding.len()).map_err(|_| overflow())?;
        let chunk_count_u32 = u32::try_from(chunk_digests.len()).map_err(|_| overflow())?;
        let digest_bytes_len = chunk_digests
            .len()
            .checked_mul(KEYED_DIGEST_BYTE_LENGTH)
            .ok_or_else(overflow)?;
        let folded_cap = PRODUCT_DIGEST_HEADER_BYTES
            .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
            .and_then(|n| n.checked_add(params.context.len()))
            .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
            .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
            .and_then(|n| n.checked_add(digest_bytes_len))
            .ok_or_else(overflow)?;
        let mut folded = Vec::with_capacity(folded_cap);
        folded.push(PRODUCT_TAG_SIGNING_REQUEST);
        folded.push(self.form_descriptor.wire_code());
        folded.extend_from_slice(&context_len_u32.to_le_bytes());
        folded.extend_from_slice(params.context);
        folded.extend_from_slice(&total_len_u32.to_le_bytes());
        folded.extend_from_slice(&chunk_count_u32.to_le_bytes());
        for digest in chunk_digests {
            folded.extend_from_slice(&digest.bytes);
        }
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: WALLET_PRODUCT_DIGEST_CUSTOMIZATION,
                context: &folded,
            })
            .map_err(WalletDeclarationError::SecretWrapper)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn from_raw_for_test(
        form_descriptor: WalletSigningRequestFormDescriptor,
        encoding: Vec<u8>,
    ) -> Self {
        Self {
            form_descriptor,
            encoding,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn raw_encoding_for_test(&self) -> &[u8] {
        &self.encoding
    }
}
