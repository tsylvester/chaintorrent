//! Validated explicit replay-keying value objects (`IntentNonce`, `VoucherNonce`) and closed bounded form descriptors (`SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`) with `EvmAbiCodec` `FieldFrameSchema` definitions (`LC-13`, `PC-03`, `X33`, `XA-01`).

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use crate::deployment_identity::PrincipalIdFormDescriptor;
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    ClaimVoucherFormDescriptor, ClaimVoucherFormDescriptorAdmissionReturn, IntentAndVoucherDomain,
    IntentNonce, IntentNonceConstructorParams, IntentNonceTryNewReturn,
    IntentVoucherFormSchemaReturn, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_CLASSICAL_SIGNATURE_BYTES, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, MAX_SIGNATURE_BYTES,
    MIN_CLASSICAL_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, MIN_SIGNATURE_BYTES,
    PQ_CLAIM_VOUCHER_ENCODED_BYTES, SignedIntentFormDescriptor,
    SignedIntentFormDescriptorAdmissionReturn, VoucherNonce, VoucherNonceConstructorParams,
    VoucherNonceTryNewReturn,
};
use super::interface_error::IntentAndVoucherFormsError;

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
                max_encoded_bytes: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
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
                max_encoded_bytes: MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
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
                max_encoded_bytes: MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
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
                max_encoded_bytes: PQ_CLAIM_VOUCHER_ENCODED_BYTES,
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
