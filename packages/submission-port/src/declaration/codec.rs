//! Checked canonical binary cursor helpers, shared `KMAC256` product digest framing, and [`SubmissionDeduplicationKey`] implementation (`LC-13`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView, ProductKeyedDigestParams,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
    IntentNonce, IntentNonceConstructorParams, SignedIntentView,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::interface::{
    BASE_DEDUP_KEY_ENCODED_BYTES, PQ_DEDUP_KEY_ENCODED_BYTES,
    SUBMISSION_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, SUBMISSION_DEDUP_FINGERPRINT_CUSTOMIZATION,
    SubmissionCanonicalBytesReturn, SubmissionDeclarationError, SubmissionDeduplicationKey,
    SubmissionDeduplicationKeyConstructorParams, SubmissionDeduplicationKeyTryNewReturn,
    SubmissionEncodingVersion, SubmissionFingerprintParams, SubmissionFingerprintReturn,
    SubmissionKeyedDigestReturn,
};

pub(super) const PRODUCT_TAG_SPONSORSHIP_ENVELOPE: u8 = 1;
pub(super) const PRODUCT_TAG_QUOTA_ALLOWANCE: u8 = 2;
pub(super) const PRODUCT_TAG_SUBMISSION_RECEIPT: u8 = 3;

pub(super) struct BinaryCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Result<Self, SubmissionDeclarationError> {
        if bytes.is_empty() {
            return Err(SubmissionDeclarationError::EmptyCanonicalEncoding);
        }
        Ok(Self { bytes, pos: 0 })
    }

    pub(super) fn read_slice(
        &mut self,
        len: usize,
    ) -> Result<&'a [u8], SubmissionDeclarationError> {
        let end = self.pos.checked_add(len).ok_or(
            SubmissionDeclarationError::TruncatedCanonicalFrame {
                expected_min_bytes: usize::MAX,
                actual_bytes: self.bytes.len(),
            },
        )?;
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err(SubmissionDeclarationError::TruncatedCanonicalFrame {
                expected_min_bytes: end,
                actual_bytes: self.bytes.len(),
            });
        };
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, SubmissionDeclarationError> {
        let slice = self.read_slice(1)?;
        let Some(&first) = slice.first() else {
            return Err(SubmissionDeclarationError::TruncatedCanonicalFrame {
                expected_min_bytes: self.pos,
                actual_bytes: self.bytes.len(),
            });
        };
        Ok(first)
    }

    pub(super) fn read_u16_be(&mut self) -> Result<u16, SubmissionDeclarationError> {
        let slice = self.read_slice(2)?;
        let bytes: [u8; 2] =
            slice
                .try_into()
                .map_err(|_| SubmissionDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: self.pos,
                    actual_bytes: self.bytes.len(),
                })?;
        Ok(u16::from_be_bytes(bytes))
    }

    pub(super) fn read_u32_be(&mut self) -> Result<u32, SubmissionDeclarationError> {
        let slice = self.read_slice(4)?;
        let bytes: [u8; 4] =
            slice
                .try_into()
                .map_err(|_| SubmissionDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: self.pos,
                    actual_bytes: self.bytes.len(),
                })?;
        Ok(u32::from_be_bytes(bytes))
    }

    pub(super) fn read_u64_be(&mut self) -> Result<u64, SubmissionDeclarationError> {
        let slice = self.read_slice(8)?;
        let bytes: [u8; 8] =
            slice
                .try_into()
                .map_err(|_| SubmissionDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: self.pos,
                    actual_bytes: self.bytes.len(),
                })?;
        Ok(u64::from_be_bytes(bytes))
    }

    pub(super) fn read_bytes64(
        &mut self,
    ) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], SubmissionDeclarationError> {
        let slice = self.read_slice(BYTES64_IDENTIFIER_BYTES)?;
        let bytes: [u8; BYTES64_IDENTIFIER_BYTES] =
            slice
                .try_into()
                .map_err(|_| SubmissionDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: self.pos,
                    actual_bytes: self.bytes.len(),
                })?;
        Ok(bytes)
    }

    pub(super) fn read_version(
        &mut self,
    ) -> Result<SubmissionEncodingVersion, SubmissionDeclarationError> {
        let code = self.read_u8()?;
        SubmissionEncodingVersion::try_from_wire_code(code)
            .map_err(|_| SubmissionDeclarationError::UnsupportedEncodingVersion { wire_code: code })
    }

    pub(super) fn ensure_eof(&self) -> Result<(), SubmissionDeclarationError> {
        if self.pos != self.bytes.len() {
            return Err(SubmissionDeclarationError::TrailingCanonicalBytes {
                consumed_bytes: self.pos,
                actual_bytes: self.bytes.len(),
            });
        }
        Ok(())
    }
}

#[must_use]
pub(super) const fn principal_form_for_namespace(
    namespace: Caip2ChainNamespace,
) -> PrincipalIdFormDescriptor {
    match namespace {
        Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
        Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
    }
}

pub(super) fn write_principal(
    out: &mut Vec<u8>,
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> Result<(), SubmissionDeclarationError> {
    let actual_form = principal.form_descriptor();
    if actual_form != expected_form {
        return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
            expected_form,
            actual_form,
        });
    }
    let decoded = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(SubmissionDeclarationError::DeploymentIdentity)?;
    match decoded {
        PrincipalIdView::EvmBytes20(view) => {
            let len_u8 = u8::try_from(EVM_PRINCIPAL_ID_BYTES)
                .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
            out.push(len_u8);
            out.extend_from_slice(&view.bytes);
        }
        PrincipalIdView::ProtocolBytes64(view) => {
            let len_u8 = u8::try_from(BYTES64_IDENTIFIER_BYTES)
                .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
            out.push(len_u8);
            out.extend_from_slice(&view.bytes);
        }
    }
    Ok(())
}

pub(super) fn read_principal(
    cursor: &mut BinaryCursor<'_>,
    expected_form: PrincipalIdFormDescriptor,
) -> Result<PrincipalId, SubmissionDeclarationError> {
    let len_byte = cursor.read_u8()?;
    let expected_len = match expected_form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    };
    let len_usize = usize::from(len_byte);
    if len_usize != expected_len {
        let actual_form = if len_usize == EVM_PRINCIPAL_ID_BYTES {
            PrincipalIdFormDescriptor::EvmBytes20
        } else if len_usize == BYTES64_IDENTIFIER_BYTES {
            PrincipalIdFormDescriptor::ProtocolBytes64
        } else {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        };
        return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
            expected_form,
            actual_form,
        });
    }
    let raw = cursor.read_slice(expected_len)?;
    let view = match expected_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let bytes: [u8; EVM_PRINCIPAL_ID_BYTES] = raw
                .try_into()
                .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let bytes: [u8; BYTES64_IDENTIFIER_BYTES] = raw
                .try_into()
                .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: expected_form,
        view,
    })
    .map_err(SubmissionDeclarationError::DeploymentIdentity)
}

pub(super) fn compute_product_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> SubmissionKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(SubmissionDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let overflow = || SubmissionDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes: params.context.len(),
        encoding_bytes: encoding.len(),
    };
    let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding.len()).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(params.context.len()))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding.len()))
        .ok_or_else(overflow)?;
    let mut transcript = Vec::with_capacity(capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: SUBMISSION_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(SubmissionDeclarationError::SecretWrapper)
}

impl SubmissionDeduplicationKey {
    /// Validates namespace-aligned principals, positive expiry, non-zero unsigned commitment, and `IntentCounter` mode (`X33`).
    pub fn try_new(
        params: SubmissionDeduplicationKeyConstructorParams,
    ) -> SubmissionDeduplicationKeyTryNewReturn {
        let expected_form = principal_form_for_namespace(params.chain_id.namespace());
        let acting_form = params.acting_identity.form_descriptor();
        if acting_form != expected_form {
            return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
                expected_form,
                actual_form: acting_form,
            });
        }
        let target_form = params.target_contract.form_descriptor();
        if target_form != expected_form {
            return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
                expected_form,
                actual_form: target_form,
            });
        }
        if params.expires_at_unix_seconds == 0 {
            return Err(SubmissionDeclarationError::ZeroExpiryTimestamp);
        }
        if params.unsigned_intent_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SubmissionDeclarationError::ZeroUnsignedIntentCommitment);
        }
        let actual_mode = params.intent_nonce.replay_mode();
        if actual_mode != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(SubmissionDeclarationError::InvalidReplayKeyingMode { actual_mode });
        }
        Ok(Self {
            chain_id: params.chain_id,
            acting_identity: params.acting_identity,
            target_contract: params.target_contract,
            action_kind: params.action_kind,
            intent_nonce: params.intent_nonce,
            expires_at_unix_seconds: params.expires_at_unix_seconds,
            unsigned_intent_commitment: params.unsigned_intent_commitment,
        })
    }

    /// Derives a signature-byte-independent [`SubmissionDeduplicationKey`] from a [`SignedIntentView`] (`X33`).
    pub fn from_signed_intent_view(
        view: &SignedIntentView,
    ) -> SubmissionDeduplicationKeyTryNewReturn {
        let chain_id = view
            .caip2_chain_id()
            .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        match view {
            SignedIntentView::EvmEip712(evm) => {
                let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: evm.acting_identity,
                    }),
                })
                .map_err(SubmissionDeclarationError::DeploymentIdentity)?;
                let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: evm.target_contract,
                    }),
                })
                .map_err(SubmissionDeclarationError::DeploymentIdentity)?;
                let mut commitment = [0_u8; BYTES64_IDENTIFIER_BYTES];
                if let Some(first_half) = commitment.get_mut(..32) {
                    first_half.copy_from_slice(&evm.eip712_domain_separator);
                }
                if let Some(second_half) = commitment.get_mut(32..) {
                    second_half.copy_from_slice(&evm.eip712_struct_hash);
                }
                Self::try_new(SubmissionDeduplicationKeyConstructorParams {
                    chain_id,
                    acting_identity,
                    target_contract,
                    action_kind: evm.action_kind,
                    intent_nonce: evm.intent_nonce,
                    expires_at_unix_seconds: evm.expires_at_unix_seconds,
                    unsigned_intent_commitment: commitment,
                })
            }
            SignedIntentView::PqNativeMlDsa87(pq) => {
                let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.acting_identity,
                    }),
                })
                .map_err(SubmissionDeclarationError::DeploymentIdentity)?;
                let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.target_contract,
                    }),
                })
                .map_err(SubmissionDeclarationError::DeploymentIdentity)?;
                Self::try_new(SubmissionDeduplicationKeyConstructorParams {
                    chain_id,
                    acting_identity,
                    target_contract,
                    action_kind: pq.action_kind,
                    intent_nonce: pq.intent_nonce,
                    expires_at_unix_seconds: pq.expires_at_unix_seconds,
                    unsigned_intent_commitment: pq.unsigned_intent_digest,
                })
            }
        }
    }

    /// Borrows the validated `CAIP-2` chain identifier.
    #[must_use]
    pub const fn chain_id(&self) -> &Caip2ChainId {
        &self.chain_id
    }

    /// Borrows the authorizing acting identity principal.
    #[must_use]
    pub const fn acting_identity(&self) -> &PrincipalId {
        &self.acting_identity
    }

    /// Borrows the target contract principal.
    #[must_use]
    pub const fn target_contract(&self) -> &PrincipalId {
        &self.target_contract
    }

    /// Returns the closed [`IntentActionKind`].
    #[must_use]
    pub const fn action_kind(&self) -> IntentActionKind {
        self.action_kind
    }

    /// Returns the explicit monotonic [`IntentNonce`].
    #[must_use]
    pub const fn intent_nonce(&self) -> IntentNonce {
        self.intent_nonce
    }

    /// Returns the expiration timestamp in Unix seconds.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> u64 {
        self.expires_at_unix_seconds
    }

    /// Borrows the signature-independent `64`-byte unsigned intent commitment.
    #[must_use]
    pub const fn unsigned_intent_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.unsigned_intent_commitment
    }

    /// Serializes this deduplication key into its exact canonical binary frame (`132` bytes `Base`, `220` bytes `Chain_PQ`).
    pub fn encode_canonical(&self) -> SubmissionCanonicalBytesReturn {
        let capacity = match self.chain_id.namespace() {
            Caip2ChainNamespace::Eip155 => BASE_DEDUP_KEY_ENCODED_BYTES,
            Caip2ChainNamespace::ChainPq => PQ_DEDUP_KEY_ENCODED_BYTES,
        };
        let expected_form = principal_form_for_namespace(self.chain_id.namespace());
        let mut out = Vec::with_capacity(capacity);
        out.push(self.chain_id.namespace().wire_code());
        out.extend_from_slice(&self.chain_id.chain_id().to_be_bytes());
        write_principal(&mut out, &self.acting_identity, expected_form)?;
        write_principal(&mut out, &self.target_contract, expected_form)?;
        out.push(self.action_kind.wire_code());
        out.extend_from_slice(&self.intent_nonce.counter().to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix_seconds.to_be_bytes());
        out.extend_from_slice(&self.unsigned_intent_commitment);
        if out.len() != capacity {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(out)
    }

    pub(super) fn decode_from_cursor(
        cursor: &mut BinaryCursor<'_>,
    ) -> SubmissionDeduplicationKeyTryNewReturn {
        let ns_code = cursor.read_u8()?;
        let namespace = Caip2ChainNamespace::try_from_wire_code(ns_code)
            .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let chain_num = cursor.read_u64_be()?;
        let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace,
            chain_id: chain_num,
        })
        .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let expected_form = principal_form_for_namespace(namespace);
        let acting_identity = read_principal(cursor, expected_form)?;
        let target_contract = read_principal(cursor, expected_form)?;
        let action_code = cursor.read_u8()?;
        let action_kind = IntentActionKind::try_from_wire_code(action_code)
            .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let counter = cursor.read_u64_be()?;
        let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            counter,
        })
        .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let expires_at_unix_seconds = cursor.read_u64_be()?;
        let unsigned_intent_commitment = cursor.read_bytes64()?;
        Self::try_new(SubmissionDeduplicationKeyConstructorParams {
            chain_id,
            acting_identity,
            target_contract,
            action_kind,
            intent_nonce,
            expires_at_unix_seconds,
            unsigned_intent_commitment,
        })
    }

    /// Decodes and validates a canonical deduplication key frame with zero trailing bytes.
    pub fn decode_canonical(bytes: &[u8]) -> SubmissionDeduplicationKeyTryNewReturn {
        let mut cursor = BinaryCursor::new(bytes)?;
        let key = Self::decode_from_cursor(&mut cursor)?;
        cursor.ensure_eof()?;
        Ok(key)
    }

    /// Derives a domain-separated `KMAC256` [`InputFingerprint`] over this deduplication key's canonical bytes.
    pub fn input_fingerprint(
        &self,
        params: SubmissionFingerprintParams<'_>,
    ) -> SubmissionFingerprintReturn {
        let encoded = self.encode_canonical()?;
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: SUBMISSION_DEDUP_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &encoded,
            secret_digests: &[],
        })
        .map_err(SubmissionDeclarationError::IdempotencyPrimitive)
    }
}
