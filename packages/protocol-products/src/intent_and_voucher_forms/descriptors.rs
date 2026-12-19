//! Validated `CAIP-2` chain-ID parser/formatter (`Caip2ChainId`), namespace-narrowed `CAIP-2` value objects (`Eip155Caip2ChainId`, `ChainPqCaip2ChainId`, `Caip2ChainIdNarrowing`), explicit replay-keying value objects (`IntentNonce`, `VoucherNonce`), and closed bounded form descriptors (`SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`) with `EvmAbiCodec` `FieldFrameSchema` definitions (`BS32@v3`, `LC-13@v2`, `PC-03@v2`, `X33@v2`, `XA-01@v3`).

use std::fmt::{Display, Formatter};
use std::num::NonZeroU64;

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use crate::deployment_identity::PrincipalIdFormDescriptor;
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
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
use super::interface_caip2::{
    Caip2ChainId, Caip2ChainIdAdmissionReturn, Caip2ChainIdConstructorParams,
    Caip2ChainIdNarrowing, Caip2ChainNamespace, ChainPqCaip2ChainId,
    ChainPqCaip2ChainIdAdmissionReturn, ChainPqCaip2ChainIdConstructorParams, Eip155Caip2ChainId,
    Eip155Caip2ChainIdAdmissionReturn, Eip155Caip2ChainIdConstructorParams,
    ValidatedCaip2ChainIdParams, ValidatedChainPqCaip2ChainIdParams,
    ValidatedEip155Caip2ChainIdParams,
};
use super::interface_error::IntentAndVoucherFormsError;

impl Caip2ChainId {
    /// Validates `params.chain_id >= 1` via [`NonZeroU64::new`] and delegates to infallible [`Self::from_validated`] (`BS32@v3`, `XA-01@v3`).
    pub fn try_new(params: Caip2ChainIdConstructorParams) -> Caip2ChainIdAdmissionReturn {
        let nonzero_chain_id =
            NonZeroU64::new(params.chain_id).ok_or(IntentAndVoucherFormsError::ZeroChainId)?;
        Ok(Self::from_validated(ValidatedCaip2ChainIdParams {
            namespace: params.namespace,
            chain_id: nonzero_chain_id,
        }))
    }

    /// Infallibly formats canonical `<namespace>:<chain_id>` ASCII text from pre-validated `(namespace, NonZeroU64)` with zero runtime checks (`BS32@v3`, `XA-01@v3`).
    #[must_use]
    pub fn from_validated(params: ValidatedCaip2ChainIdParams) -> Self {
        let reference = params.chain_id.to_string();
        let caip2_text = format!("{}:{reference}", params.namespace.name());
        Self {
            namespace: params.namespace,
            chain_id: params.chain_id,
            reference,
            caip2_text,
        }
    }

    /// Parses and validates untrusted `CAIP-2` `<namespace>:<reference>` ASCII text within `MIN_CAIP2_CHAIN_ID_BYTES..=MAX_CAIP2_CHAIN_ID_BYTES` (`BS32@v3`, `XA-01@v3`).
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
        self.chain_id.get()
    }

    /// Returns the validated [`NonZeroU64`] chain identifier.
    #[must_use]
    pub const fn nonzero_chain_id(&self) -> NonZeroU64 {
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

    /// Consumes `self` and partitions it into [`Caip2ChainIdNarrowing`] via one exhaustive `match` on `self.namespace` checking nothing again (`BS32@v3`, `XA-01@v3`).
    #[must_use]
    pub fn into_narrowing(self) -> Caip2ChainIdNarrowing {
        match self.namespace {
            Caip2ChainNamespace::Eip155 => {
                Caip2ChainIdNarrowing::Eip155(Eip155Caip2ChainId { inner: self })
            }
            Caip2ChainNamespace::ChainPq => {
                Caip2ChainIdNarrowing::ChainPq(ChainPqCaip2ChainId { inner: self })
            }
        }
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

/// Implements boundary `try_new`, infallible `from_validated`, fixed-namespace projections, `into_caip2_chain_id` widening, and `Display` for a namespace-narrowed `CAIP-2` chain-identifier wrapper.
macro_rules! impl_narrowed_caip2_chain_id {
    (
        $ty:ident,
        $ctor_params:ident,
        $admit_ret:ident,
        $validated_params:ident,
        $ns_variant:ident
    ) => {
        impl $ty {
            /// Validates `params.chain_id >= 1` via [`NonZeroU64::new`] and delegates to infallible [`Self::from_validated`] (`BS32@v3`, `XA-01@v3`).
            pub fn try_new(params: $ctor_params) -> $admit_ret {
                let nonzero_chain_id = NonZeroU64::new(params.chain_id)
                    .ok_or(IntentAndVoucherFormsError::ZeroChainId)?;
                Ok(Self::from_validated($validated_params {
                    chain_id: nonzero_chain_id,
                }))
            }

            /// Infallibly constructs a namespace-locked `CAIP-2` chain identifier from a pre-validated [`NonZeroU64`] with zero runtime checks (`BS32@v3`, `XA-01@v3`).
            #[must_use]
            pub fn from_validated(params: $validated_params) -> Self {
                Self {
                    inner: Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
                        namespace: Caip2ChainNamespace::$ns_variant,
                        chain_id: params.chain_id,
                    }),
                }
            }

            /// Returns this narrowed identifier's fixed [`Caip2ChainNamespace`].
            #[must_use]
            pub const fn namespace(&self) -> Caip2ChainNamespace {
                Caip2ChainNamespace::$ns_variant
            }

            /// Returns the validated non-zero numeric chain identifier (`>= 1`).
            #[must_use]
            pub const fn chain_id(&self) -> u64 {
                self.inner.chain_id()
            }

            /// Returns the validated [`NonZeroU64`] chain identifier.
            #[must_use]
            pub const fn nonzero_chain_id(&self) -> NonZeroU64 {
                self.inner.nonzero_chain_id()
            }

            /// Borrows the canonical decimal `<reference>` segment without leading zeros.
            #[must_use]
            pub fn reference(&self) -> &str {
                self.inner.reference()
            }

            /// Borrows the canonical `<namespace>:<chain_id>` ASCII representation.
            #[must_use]
            pub fn as_caip2_text(&self) -> &str {
                self.inner.as_caip2_text()
            }

            /// Borrows the underlying validated [`Caip2ChainId`].
            #[must_use]
            pub const fn as_caip2_chain_id(&self) -> &Caip2ChainId {
                &self.inner
            }

            /// Widens `self` infallibly into [`Caip2ChainId`] with zero runtime checks or reallocation.
            #[must_use]
            pub fn into_caip2_chain_id(self) -> Caip2ChainId {
                self.inner
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                Display::fmt(&self.inner, f)
            }
        }
    };
}

impl_narrowed_caip2_chain_id!(
    Eip155Caip2ChainId,
    Eip155Caip2ChainIdConstructorParams,
    Eip155Caip2ChainIdAdmissionReturn,
    ValidatedEip155Caip2ChainIdParams,
    Eip155
);

impl_narrowed_caip2_chain_id!(
    ChainPqCaip2ChainId,
    ChainPqCaip2ChainIdConstructorParams,
    ChainPqCaip2ChainIdAdmissionReturn,
    ValidatedChainPqCaip2ChainIdParams,
    ChainPq
);

impl Caip2ChainIdNarrowing {
    /// Returns the closed [`Caip2ChainNamespace`] guaranteed by this narrowed arm.
    #[must_use]
    pub const fn namespace(&self) -> Caip2ChainNamespace {
        match self {
            Self::Eip155(_) => Caip2ChainNamespace::Eip155,
            Self::ChainPq(_) => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Borrows the underlying validated [`Caip2ChainId`].
    #[must_use]
    pub const fn as_caip2_chain_id(&self) -> &Caip2ChainId {
        match self {
            Self::Eip155(narrowed) => narrowed.as_caip2_chain_id(),
            Self::ChainPq(narrowed) => narrowed.as_caip2_chain_id(),
        }
    }

    /// Widens `self` infallibly back into [`Caip2ChainId`] with zero runtime checks or reallocation.
    #[must_use]
    pub fn into_caip2_chain_id(self) -> Caip2ChainId {
        match self {
            Self::Eip155(narrowed) => narrowed.into_caip2_chain_id(),
            Self::ChainPq(narrowed) => narrowed.into_caip2_chain_id(),
        }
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

/// Implements `ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `principal_form`, `TryFrom<&str>`, and `TryFrom<u8>` for a two-variant `(EvmBytes20, ProtocolBytes64)` form descriptor.
macro_rules! impl_two_variant_form_descriptor {
    (
        $ty:ident,
        $admit_ret:ident,
        $domain_variant:ident,
        ($evm_var:ident, $evm_name:literal),
        ($pq_var:ident, $pq_name:literal)
    ) => {
        impl $ty {
            /// Complete ordered array of both closed form-descriptor variants.
            pub const ALL: [Self; 2] = [Self::$evm_var, Self::$pq_var];

            /// Total canonical lowercase snake-case spelling for this form descriptor.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    Self::$evm_var => $evm_name,
                    Self::$pq_var => $pq_name,
                }
            }

            /// Admits boundary text into its owning form-descriptor variant.
            pub fn try_from_name(name: &str) -> $admit_ret {
                admit_by_name(
                    &Self::ALL,
                    Self::name,
                    IntentAndVoucherDomain::$domain_variant,
                    name,
                )
            }

            /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    Self::$evm_var => 1,
                    Self::$pq_var => 2,
                }
            }

            /// Admits a boundary `u8` wire code into its owning form-descriptor variant.
            pub fn try_from_wire_code(wire_code: u8) -> $admit_ret {
                admit_by_u8_wire_code(
                    &Self::ALL,
                    Self::wire_code,
                    IntentAndVoucherDomain::$domain_variant,
                    wire_code,
                )
            }

            /// Projects the [`PrincipalIdFormDescriptor`] governing principals for `self`.
            #[must_use]
            pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
                match self {
                    Self::$evm_var => PrincipalIdFormDescriptor::EvmBytes20,
                    Self::$pq_var => PrincipalIdFormDescriptor::ProtocolBytes64,
                }
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IntentAndVoucherFormsError;

            fn try_from(value: &str) -> $admit_ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = IntentAndVoucherFormsError;

            fn try_from(value: u8) -> $admit_ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_two_variant_form_descriptor!(
    SignedIntentFormDescriptor,
    SignedIntentFormDescriptorAdmissionReturn,
    SignedIntentForm,
    (EvmEip712, "signed_intent_evm_eip712"),
    (PqNativeMlDsa87, "signed_intent_pq_native_ml_dsa_87")
);

impl SignedIntentFormDescriptor {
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

impl_two_variant_form_descriptor!(
    ClaimVoucherFormDescriptor,
    ClaimVoucherFormDescriptorAdmissionReturn,
    ClaimVoucherForm,
    (BaseDualSigned, "claim_voucher_base_dual_signed"),
    (PqPureMlDsa87, "claim_voucher_pq_pure_ml_dsa_87")
);

impl ClaimVoucherFormDescriptor {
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
