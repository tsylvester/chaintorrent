//! Form encoder (`try_new`), receipt decoder (`decode_receipt`), untrusted frame decoder (`decode_untrusted_bytes`), and `KMAC256` `keyed_digest` for [`WalletSessionBinding`].

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView, ProductKeyedDigestParams,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    MAX_WALLET_SESSION_BINDING_ENCODED_BYTES, WALLET_PRODUCT_DIGEST_CUSTOMIZATION,
    WalletCustodyIsolationPosture, WalletEncodingVersion, WalletIdentifier,
    WalletSessionFormDescriptor, WalletSigningProtocol,
};
use super::interface_account_scope::{Caip10AccountId, Caip10AccountIdConstructorParams};
use super::interface_error::{
    InternalSliceReturn, InternalTranscriptDimensionsReturn, InternalU16Return, InternalU64Return,
    TranscriptDimensions, WalletDeclarationError,
};
use super::interface_products::{
    UntrustedWalletSessionDecodeParams, WalletProductDigestReturn, WalletSessionBinding,
    WalletSessionBindingConstructorParams, WalletSessionBindingDecodeReceiptReturn,
    WalletSessionBindingReceiptParams, WalletSessionBindingTryNewReturn, WalletSessionBindingView,
};

const PRODUCT_TAG_SESSION_BINDING: u8 = 1_u8;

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

fn read_u16_be(bytes: &[u8], offset: usize) -> InternalU16Return {
    let slice = slice_checked(bytes, offset, 2)?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
    Ok(u16::from_be_bytes(arr))
}

fn checked_session_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalTranscriptDimensionsReturn {
    let overflow = || WalletDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .ok_or_else(overflow)?;
    Ok(TranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

fn decode_session_bytes_for_form(
    target_form: WalletSessionFormDescriptor,
    bytes: &[u8],
) -> WalletSessionBindingDecodeReceiptReturn {
    let Some((&version_byte, _)) = bytes.split_first() else {
        return Err(WalletDeclarationError::EmptyProductEncoding);
    };
    if bytes.len() > MAX_WALLET_SESSION_BINDING_ENCODED_BYTES {
        return Err(WalletDeclarationError::ProductEncodingExceedsMaximum {
            max_bytes: MAX_WALLET_SESSION_BINDING_ENCODED_BYTES,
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
    let expected_len = target_form.encoded_byte_length();
    if bytes.len() != expected_len {
        return Err(WalletDeclarationError::InvalidFixedEncodingLength {
            expected_bytes: expected_len,
            actual_bytes: bytes.len(),
        });
    }
    let wallet_identifier = WalletIdentifier::try_from_wire_code(bytes[1])?;
    let namespace = Caip2ChainNamespace::try_from_wire_code(bytes[2])
        .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
    let chain_id_u64 = read_u64_be(bytes, 3)?;
    let active_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace,
        chain_id: chain_id_u64,
    })
    .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
    let principal_offset = 11_usize;
    let (principal, after_principal) = match target_form.caip2_namespace() {
        Caip2ChainNamespace::Eip155 => {
            let raw = slice_checked(bytes, principal_offset, EVM_PRINCIPAL_ID_BYTES)?;
            let arr: [u8; EVM_PRINCIPAL_ID_BYTES] = raw
                .try_into()
                .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
            let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: arr }),
            })
            .map_err(WalletDeclarationError::DeploymentIdentity)?;
            let next = principal_offset
                .checked_add(EVM_PRINCIPAL_ID_BYTES)
                .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
            (principal, next)
        }
        Caip2ChainNamespace::ChainPq => {
            let raw = slice_checked(bytes, principal_offset, BYTES64_IDENTIFIER_BYTES)?;
            let arr: [u8; BYTES64_IDENTIFIER_BYTES] = raw
                .try_into()
                .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
            let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: arr }),
            })
            .map_err(WalletDeclarationError::DeploymentIdentity)?;
            let next = principal_offset
                .checked_add(BYTES64_IDENTIFIER_BYTES)
                .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
            (principal, next)
        }
    };
    let active_account = Caip10AccountId::try_new(Caip10AccountIdConstructorParams {
        chain_id: active_chain_id.clone(),
        principal,
    })?;
    let protocol_byte = *slice_checked(bytes, after_principal, 1)?
        .first()
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    let signing_protocol = WalletSigningProtocol::try_from_wire_code(protocol_byte)?;
    let scheme_offset = after_principal
        .checked_add(1)
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    let scheme_code = read_u16_be(bytes, scheme_offset)?;
    let signer_scheme = SignatureSchemeId::try_from_wire_code(scheme_code)
        .map_err(WalletDeclarationError::KeyCommitment)?;
    let commitment_offset = scheme_offset
        .checked_add(2)
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    let commitment_slice = slice_checked(bytes, commitment_offset, BYTES64_IDENTIFIER_BYTES)?;
    let signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES] = commitment_slice
        .try_into()
        .map_err(|_| WalletDeclarationError::EncodingLengthOverflow)?;
    let posture_offset = commitment_offset
        .checked_add(BYTES64_IDENTIFIER_BYTES)
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    let posture_byte = *slice_checked(bytes, posture_offset, 1)?
        .first()
        .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
    let isolation_posture = WalletCustodyIsolationPosture::try_from_wire_code(posture_byte)?;

    let view = WalletSessionBindingView {
        wallet_identifier,
        active_chain_id,
        active_account,
        signing_protocol,
        signer_scheme,
        signer_key_commitment,
        isolation_posture,
    };
    let reencoded = WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
        form_descriptor: target_form,
        view: view.clone(),
    })?;
    if reencoded.encoding.as_slice() != bytes {
        return Err(WalletDeclarationError::NonCanonicalReencoding);
    }
    Ok(view)
}

impl WalletSessionBinding {
    /// Form encoder validating `params.view` against `params.form_descriptor`, `BS32`, and `IW-07` invariants and serializing the `V1`-prefixed canonical encoding.
    pub fn try_new(
        params: WalletSessionBindingConstructorParams,
    ) -> WalletSessionBindingTryNewReturn {
        let form = params.form_descriptor;
        let view = params.view;
        if view.wallet_identifier != form.wallet_identifier() {
            return Err(WalletDeclarationError::SessionWalletMemberMismatch {
                expected_member: form.wallet_identifier(),
                actual_member: view.wallet_identifier,
            });
        }
        if view.active_chain_id.namespace() != form.caip2_namespace() {
            return Err(WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                wallet_identifier: view.wallet_identifier,
                namespace: view.active_chain_id.namespace(),
            });
        }
        if view.signing_protocol != form.signing_protocol() {
            return Err(WalletDeclarationError::SessionProtocolMismatch {
                expected_protocol: form.signing_protocol(),
                actual_protocol: view.signing_protocol,
            });
        }
        if view.active_account.chain_id() != &view.active_chain_id {
            return Err(WalletDeclarationError::AccountChainIdMismatch {
                expected_chain_id: Box::new(view.active_chain_id),
                actual_chain_id: Box::new(view.active_account.chain_id().clone()),
            });
        }
        if form == WalletSessionFormDescriptor::WalletConnectChainPqSignIntent
            && !view.signer_scheme.has_pq_rotation_and_migration_authority()
        {
            return Err(
                WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                    protocol: view.signing_protocol,
                    action_kind: IntentActionKind::BindHandshakeKey,
                    actual_scheme: view.signer_scheme,
                },
            );
        }
        if is_all_zero(&view.signer_key_commitment) {
            return Err(WalletDeclarationError::ZeroSignerKeyCommitment);
        }
        let decoded_principal = view
            .active_account
            .principal()
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: form.principal_form(),
            })
            .map_err(WalletDeclarationError::DeploymentIdentity)?;

        let total_len = ENCODING_VERSION_TAG_BYTES
            .checked_add(
                form.encoded_byte_length()
                    .checked_sub(ENCODING_VERSION_TAG_BYTES)
                    .ok_or(WalletDeclarationError::EncodingLengthOverflow)?,
            )
            .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
        let mut encoding = Vec::with_capacity(total_len);
        encoding.push(WalletEncodingVersion::V1.wire_code());
        encoding.push(view.wallet_identifier.wire_code());
        encoding.push(view.active_chain_id.namespace().wire_code());
        encoding.extend_from_slice(&view.active_chain_id.chain_id().to_be_bytes());
        match decoded_principal {
            PrincipalIdView::EvmBytes20(evm) => encoding.extend_from_slice(&evm.bytes),
            PrincipalIdView::ProtocolBytes64(pq) => encoding.extend_from_slice(&pq.bytes),
        }
        encoding.push(view.signing_protocol.wire_code());
        encoding.extend_from_slice(&view.signer_scheme.wire_code().to_be_bytes());
        encoding.extend_from_slice(&view.signer_key_commitment);
        encoding.push(view.isolation_posture.wire_code());

        Ok(Self {
            form_descriptor: form,
            encoding,
        })
    }

    /// Returns the closed [`WalletSessionFormDescriptor`] of `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> WalletSessionFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check validating `self` against `params.accepted_form` and returning the typed view.
    pub fn decode_receipt(
        &self,
        params: WalletSessionBindingReceiptParams,
    ) -> WalletSessionBindingDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(WalletDeclarationError::SessionFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        decode_session_bytes_for_form(params.accepted_form, &self.encoding)
    }

    /// Validates an untrusted `V1`-prefixed raw session byte frame under `params.expected_form`.
    pub fn decode_untrusted_bytes(
        params: UntrustedWalletSessionDecodeParams<'_>,
    ) -> WalletSessionBindingTryNewReturn {
        let view = decode_session_bytes_for_form(params.expected_form, params.raw_bytes)?;
        Self::try_new(WalletSessionBindingConstructorParams {
            form_descriptor: params.expected_form,
            view,
        })
    }

    /// Computes a domain-separated `NIST SP 800-185` `KMAC256` keyed digest over `self` without exposing raw secret bytes.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> WalletProductDigestReturn {
        if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
            return Err(WalletDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            });
        }
        let dims =
            checked_session_transcript_dimensions(params.context.len(), self.encoding.len())?;
        let mut transcript = Vec::with_capacity(dims.capacity);
        transcript.push(PRODUCT_TAG_SESSION_BINDING);
        transcript.push(self.form_descriptor.wire_code());
        transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
        transcript.extend_from_slice(params.context);
        transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
        transcript.extend_from_slice(&self.encoding);
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: WALLET_PRODUCT_DIGEST_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(WalletDeclarationError::SecretWrapper)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn from_raw_for_test(
        form_descriptor: WalletSessionFormDescriptor,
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
