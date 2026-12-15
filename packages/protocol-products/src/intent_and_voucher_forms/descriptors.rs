//! Validated `CAIP-2` chain-ID parser/formatter (`Caip2ChainId`), explicit replay-keying value objects (`IntentNonce`, `VoucherNonce`), and closed bounded form descriptors (`SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`) with `EvmAbiCodec` `FieldFrameSchema` definitions (`BS32`, `LC-13@v2`, `PC-03@v2`, `X33@v2`, `XA-01@v2`).

use std::fmt::{Display, Formatter};

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use crate::deployment_identity::PrincipalIdFormDescriptor;
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    Caip2ChainId, Caip2ChainIdAdmissionReturn, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
    ClaimVoucherFormDescriptor, ClaimVoucherFormDescriptorAdmissionReturn, IntentAndVoucherDomain,
    IntentNonce, IntentNonceConstructorParams, IntentNonceTryNewReturn,
    IntentVoucherFormSchemaReturn, MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES, MAX_CAIP2_CHAIN_ID_BYTES,
    MAX_CLASSICAL_SIGNATURE_BYTES, MAX_EVM_SIGNED_INTENT_ABI_BYTES, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MAX_PQ_SIGNED_INTENT_ABI_BYTES, MAX_SIGNATURE_BYTES, MIN_CAIP2_CHAIN_ID_BYTES,
    MIN_CLASSICAL_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, MIN_SIGNATURE_BYTES,
    PQ_CLAIM_VOUCHER_ABI_BYTES, SignedIntentFormDescriptor,
    SignedIntentFormDescriptorAdmissionReturn, VoucherNonce, VoucherNonceConstructorParams,
    VoucherNonceTryNewReturn,
};
use super::interface_error::IntentAndVoucherFormsError;

impl Caip2ChainId {
    /// Validates `params.chain_id >= 1` and formats canonical `<namespace>:<chain_id>` ASCII text (`BS32`, `XA-01@v2`).
    pub fn try_new(params: Caip2ChainIdConstructorParams) -> Caip2ChainIdAdmissionReturn {
        if params.chain_id == 0 {
            return Err(IntentAndVoucherFormsError::ZeroChainId);
        }
        let reference = params.chain_id.to_string();
        let caip2_text = format!("{}:{reference}", params.namespace.name());
        Ok(Self {
            namespace: params.namespace,
            chain_id: params.chain_id,
            reference,
            caip2_text,
        })
    }

    /// Parses and validates untrusted `CAIP-2` `<namespace>:<reference>` ASCII text within `MIN_CAIP2_CHAIN_ID_BYTES..=MAX_CAIP2_CHAIN_ID_BYTES` (`BS32`, `XA-01@v2`).
    pub fn try_from_caip2_text(caip2_text: &str) -> Caip2ChainIdAdmissionReturn {
        let byte_length = caip2_text.len();
        if !(MIN_CAIP2_CHAIN_ID_BYTES..=MAX_CAIP2_CHAIN_ID_BYTES).contains(&byte_length) {
            return Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length });
        }
        let Some((namespace_str, reference_str)) = caip2_text.split_once(':') else {
            return Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length });
        };
        let valid_ns_syntax = (3_usize..=8_usize).contains(&namespace_str.len())
            && namespace_str
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let valid_ref_syntax = (1_usize..=32_usize).contains(&reference_str.len())
            && reference_str
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_ns_syntax || !valid_ref_syntax {
            return Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length });
        }
        let namespace = Caip2ChainNamespace::try_from_name(namespace_str)?;
        let ref_len = reference_str.len();
        if !reference_str.bytes().all(|b| b.is_ascii_digit())
            || (ref_len > 1 && reference_str.starts_with('0'))
        {
            return Err(IntentAndVoucherFormsError::InvalidCaip2ChainReference {
                namespace,
                byte_length: ref_len,
            });
        }
        let Ok(chain_id) = reference_str.parse::<u64>() else {
            return Err(IntentAndVoucherFormsError::InvalidCaip2ChainReference {
                namespace,
                byte_length: ref_len,
            });
        };
        Self::try_new(Caip2ChainIdConstructorParams {
            namespace,
            chain_id,
        })
    }

    /// Returns the admitted [`Caip2ChainNamespace`] (`Eip155` or `ChainPq`).
    #[must_use]
    pub const fn namespace(&self) -> Caip2ChainNamespace {
        self.namespace
    }

    /// Returns the validated non-zero numeric chain identifier (`>= 1`).
    #[must_use]
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Borrows the canonical decimal `<reference>` segment without leading zeros.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// Borrows the canonical `<namespace>:<chain_id>` ASCII representation.
    #[must_use]
    pub fn as_caip2_text(&self) -> &str {
        &self.caip2_text
    }
}

impl Display for Caip2ChainId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.caip2_text)
    }
}

impl TryFrom<&str> for Caip2ChainId {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> Caip2ChainIdAdmissionReturn {
        Self::try_from_caip2_text(value)
    }
}

impl IntentNonce {
    /// Validates `params.replay_mode == ReplayKeyingModeIdentifier::IntentCounter` and constructs an [`IntentNonce`] (`LC-13`, `X33`).
    pub fn try_new(params: IntentNonceConstructorParams) -> IntentNonceTryNewReturn {
        if params.replay_mode != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(IntentAndVoucherFormsError::InvalidIntentReplayKeyingMode {
                actual_mode: params.replay_mode,
            });
        }
        Ok(Self {
            counter: params.counter,
        })
    }

    /// Returns the monotonic account sequence counter (`0..=u64::MAX`).
    #[must_use]
    pub const fn counter(self) -> u64 {
        self.counter
    }

    /// Returns [`ReplayKeyingModeIdentifier::IntentCounter`].
    #[must_use]
    pub const fn replay_mode(self) -> ReplayKeyingModeIdentifier {
        ReplayKeyingModeIdentifier::IntentCounter
    }

    /// Advances the monotonic account sequence counter by `1`, refusing `u64::MAX` wraparound.
    pub fn checked_next(self) -> IntentNonceTryNewReturn {
        let next_counter = self
            .counter
            .checked_add(1)
            .ok_or(IntentAndVoucherFormsError::IntentNonceOverflow)?;
        Self::try_new(IntentNonceConstructorParams {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            counter: next_counter,
        })
    }
}

impl VoucherNonce {
    /// Validates `params.replay_mode == ReplayKeyingModeIdentifier::VoucherIdentifier` and `params.nonce >= 1` (`PC-03`, `X33`, `XA-01`).
    pub fn try_new(params: VoucherNonceConstructorParams) -> VoucherNonceTryNewReturn {
        if params.replay_mode != ReplayKeyingModeIdentifier::VoucherIdentifier {
            return Err(IntentAndVoucherFormsError::InvalidVoucherReplayKeyingMode {
                actual_mode: params.replay_mode,
            });
        }
        if params.nonce == 0 {
            return Err(IntentAndVoucherFormsError::ZeroVoucherNonce);
        }
        Ok(Self {
            nonce: params.nonce,
        })
    }

    /// Returns the non-zero signed claim-voucher replay identifier (`>= 1`).
    #[must_use]
    pub const fn nonce(self) -> u64 {
        self.nonce
    }

    /// Returns [`ReplayKeyingModeIdentifier::VoucherIdentifier`].
    #[must_use]
    pub const fn replay_mode(self) -> ReplayKeyingModeIdentifier {
        ReplayKeyingModeIdentifier::VoucherIdentifier
    }
}

impl SignedIntentFormDescriptor {
    /// Complete ordered array of both closed [`SignedIntentFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::EvmEip712, Self::PqNativeMlDsa87];

    /// Total canonical lowercase snake-case spelling for this signed-intent form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmEip712 => "signed_intent_evm_eip712",
            Self::PqNativeMlDsa87 => "signed_intent_pq_native_ml_dsa_87",
        }
    }

    /// Admits boundary text into its owning [`SignedIntentFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> SignedIntentFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IntentAndVoucherDomain::SignedIntentForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmEip712 => 1,
            Self::PqNativeMlDsa87 => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignedIntentFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignedIntentFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            IntentAndVoucherDomain::SignedIntentForm,
            wire_code,
        )
    }

    /// Projects the [`PrincipalIdFormDescriptor`] governing contract and identity principals for `self`.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::EvmEip712 => PrincipalIdFormDescriptor::EvmBytes20,
            Self::PqNativeMlDsa87 => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the [`Caip2ChainNamespace`] isolating external wallet signing for `self` (`BS32`).
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::EvmEip712 => Caip2ChainNamespace::Eip155,
            Self::PqNativeMlDsa87 => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Parses `caip2_text` and refuses cross-namespace `CAIP-2` chain IDs for `self` (`BS32`).
    pub fn admit_caip2_chain_id(self, caip2_text: &str) -> Caip2ChainIdAdmissionReturn {
        let caip2_id = Caip2ChainId::try_from_caip2_text(caip2_text)?;
        let expected_namespace = self.caip2_namespace();
        let actual_namespace = caip2_id.namespace();
        if actual_namespace != expected_namespace {
            return Err(IntentAndVoucherFormsError::Caip2NamespaceMismatch {
                form_descriptor: self,
                expected_namespace,
                actual_namespace,
            });
        }
        Ok(caip2_id)
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for `self`.
    pub fn schema(self) -> IntentVoucherFormSchemaReturn {
        let payload_bounds = ByteLengthBounds {
            min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
            max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
        };
        let params = match self {
            Self::EvmEip712 => FieldFrameSchemaConstructorParams {
                descriptors: vec![
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes(payload_bounds),
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: MIN_SIGNATURE_BYTES,
                        max_bytes: MAX_SIGNATURE_BYTES,
                    }),
                ],
                max_encoded_bytes: MAX_EVM_SIGNED_INTENT_ABI_BYTES,
            },
            Self::PqNativeMlDsa87 => FieldFrameSchemaConstructorParams {
                descriptors: vec![
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(payload_bounds),
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: ML_DSA_87_SIGNATURE_BYTES,
                        max_bytes: ML_DSA_87_SIGNATURE_BYTES,
                    }),
                ],
                max_encoded_bytes: MAX_PQ_SIGNED_INTENT_ABI_BYTES,
            },
        };
        FieldFrameSchema::try_new(params).map_err(IntentAndVoucherFormsError::CanonicalCodec)
    }
}

impl TryFrom<&str> for SignedIntentFormDescriptor {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> SignedIntentFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SignedIntentFormDescriptor {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: u8) -> SignedIntentFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ClaimVoucherFormDescriptor {
    /// Complete ordered array of both closed [`ClaimVoucherFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::BaseDualSigned, Self::PqPureMlDsa87];

    /// Total canonical lowercase snake-case spelling for this claim-voucher form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BaseDualSigned => "claim_voucher_base_dual_signed",
            Self::PqPureMlDsa87 => "claim_voucher_pq_pure_ml_dsa_87",
        }
    }

    /// Admits boundary text into its owning [`ClaimVoucherFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> ClaimVoucherFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IntentAndVoucherDomain::ClaimVoucherForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BaseDualSigned => 1,
            Self::PqPureMlDsa87 => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`ClaimVoucherFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ClaimVoucherFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            IntentAndVoucherDomain::ClaimVoucherForm,
            wire_code,
        )
    }

    /// Projects the [`PrincipalIdFormDescriptor`] governing registry and claimant principals for `self`.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::BaseDualSigned => PrincipalIdFormDescriptor::EvmBytes20,
            Self::PqPureMlDsa87 => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for `self`.
    pub fn schema(self) -> IntentVoucherFormSchemaReturn {
        let mldsa87_bounds = ByteLengthBounds {
            min_bytes: ML_DSA_87_SIGNATURE_BYTES,
            max_bytes: ML_DSA_87_SIGNATURE_BYTES,
        };
        let params = match self {
            Self::BaseDualSigned => FieldFrameSchemaConstructorParams {
                descriptors: vec![
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(mldsa87_bounds),
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: MIN_CLASSICAL_SIGNATURE_BYTES,
                        max_bytes: MAX_CLASSICAL_SIGNATURE_BYTES,
                    }),
                ],
                max_encoded_bytes: MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES,
            },
            Self::PqPureMlDsa87 => FieldFrameSchemaConstructorParams {
                descriptors: vec![
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(mldsa87_bounds),
                ],
                max_encoded_bytes: PQ_CLAIM_VOUCHER_ABI_BYTES,
            },
        };
        FieldFrameSchema::try_new(params).map_err(IntentAndVoucherFormsError::CanonicalCodec)
    }
}

impl TryFrom<&str> for ClaimVoucherFormDescriptor {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: &str) -> ClaimVoucherFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ClaimVoucherFormDescriptor {
    type Error = IntentAndVoucherFormsError;

    fn try_from(value: u8) -> ClaimVoucherFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
