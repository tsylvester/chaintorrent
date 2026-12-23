//! Implementations of [`SignatureMessageFormDescriptor`], [`DigitalSignatureFormDescriptor`], and [`SignatureVerificationFormDescriptor`] (`CR-03`, `LC08`, `S40`, `X33`).

use protocol_products::intent_and_voucher_forms::{
    EIP712_HASH_BYTES, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    MAX_SIGNATURE_MESSAGE_BYTES, MIN_SIGNATURE_MESSAGE_BYTES, SignatureByteWidthBounds,
    SignatureContextPolicy, SignatureDeclarationDomain, SignatureInheritedProperty,
    SignatureInputSlot, SignatureKeyUsageIsolation, SignatureLayerRole, SignatureOperationKind,
};
use super::interface_descriptors::{
    DigitalSignatureFormDescriptor, DigitalSignatureFormDescriptorAdmissionReturn,
    SignatureMessageFormDescriptor, SignatureMessageFormDescriptorAdmissionReturn,
    SignatureOutputFormInheritance, SignatureSlotInheritance, SignatureVerificationFormDescriptor,
    SignatureVerificationFormDescriptorAdmissionReturn,
};
use super::interface_error::SignatureDeclarationError;

const MSG_MAX_NO_COUNTER_EMPTY_CTX: usize = 2_097_164;
const MSG_MAX_NO_COUNTER_NON_EMPTY_CTX: usize = 2_097_419;
const MSG_MAX_ROTATION_NON_EMPTY_CTX: usize = 2_097_427;
const MSG_MAX_EIP712_DIGEST_EMPTY_CTX: usize = 53;
const MSG_MAX_MODE_COUNTER_NON_EMPTY_CTX: usize = 2_097_428;

const SIG_MAX_MLDSA87: usize = 4_701;
const SIG_MAX_MLDSA65: usize = 3_383;
const SIG_MAX_COMP87: usize = 4_805;
const SIG_MAX_COMP65: usize = 3_487;
const SIG_MAX_ED25519: usize = 138;
const SIG_MAX_SECP256K1: usize = 139;
const SIG_MAX_P256: usize = 146;
const SIG_MAX_P384: usize = 178;
const SIGNATURE_VERIFICATION_MAX_ENCODED_BYTES: usize = 79;

const DIGITAL_SIGNATURE_INHERITED_FIELDS: [SignatureSlotInheritance; 5] = [
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::SchemeId,
        source_slot: SignatureInputSlot::SigningKey,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::UsageIsolation,
        source_slot: SignatureInputSlot::SigningKey,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::SignerKeyCommitment,
        source_slot: SignatureInputSlot::SigningKey,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::LayerRole,
        source_slot: SignatureInputSlot::MessageTranscript,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::ContextPolicy,
        source_slot: SignatureInputSlot::MessageTranscript,
    },
];

const SIGNATURE_VERIFICATION_INHERITED_FIELDS: [SignatureSlotInheritance; 5] = [
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::SchemeId,
        source_slot: SignatureInputSlot::VerifyingKey,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::VerifiedKeyCommitment,
        source_slot: SignatureInputSlot::VerifyingKey,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::LayerRole,
        source_slot: SignatureInputSlot::MessageTranscript,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::ContextPolicy,
        source_slot: SignatureInputSlot::MessageTranscript,
    },
    SignatureSlotInheritance {
        property: SignatureInheritedProperty::ReplayBinding,
        source_slot: SignatureInputSlot::MessageTranscript,
    },
];

macro_rules! impl_form_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning form-descriptor variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning form-descriptor variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_u8_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SignatureDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SignatureDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl SignatureMessageFormDescriptor {
    /// Complete ordered array of all ten closed [`SignatureMessageFormDescriptor`] variants.
    pub const ALL: [Self; 10] = [
        Self::HandshakeAndContentNonEmptyContext,
        Self::DidRfc9964EmptyContext,
        Self::ClaimVoucherNonEmptyContext,
        Self::BaseChainExplicitContextIntent,
        Self::BaseChainEip712DigestIntent,
        Self::ChainPqNativeIntentNonEmptyContext,
        Self::ChainPqContractIntentNonEmptyContext,
        Self::PqAnchorRotationNonEmptyContext,
        Self::UpstreamIngestEmptyContext,
        Self::UpstreamIngestNonEmptyContext,
    ];

    /// Total canonical lowercase snake-case spelling for this message-transcript form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeAndContentNonEmptyContext => "handshake_and_content_non_empty_context",
            Self::DidRfc9964EmptyContext => "did_rfc9964_empty_context",
            Self::ClaimVoucherNonEmptyContext => "claim_voucher_non_empty_context",
            Self::BaseChainExplicitContextIntent => "base_chain_explicit_context_intent",
            Self::BaseChainEip712DigestIntent => "base_chain_eip712_digest_intent",
            Self::ChainPqNativeIntentNonEmptyContext => "chain_pq_native_intent_non_empty_context",
            Self::ChainPqContractIntentNonEmptyContext => {
                "chain_pq_contract_intent_non_empty_context"
            }
            Self::PqAnchorRotationNonEmptyContext => "pq_anchor_rotation_non_empty_context",
            Self::UpstreamIngestEmptyContext => "upstream_ingest_empty_context",
            Self::UpstreamIngestNonEmptyContext => "upstream_ingest_non_empty_context",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HandshakeAndContentNonEmptyContext => 1,
            Self::DidRfc9964EmptyContext => 2,
            Self::ClaimVoucherNonEmptyContext => 3,
            Self::BaseChainExplicitContextIntent => 4,
            Self::BaseChainEip712DigestIntent => 5,
            Self::ChainPqNativeIntentNonEmptyContext => 6,
            Self::ChainPqContractIntentNonEmptyContext => 7,
            Self::PqAnchorRotationNonEmptyContext => 8,
            Self::UpstreamIngestEmptyContext => 9,
            Self::UpstreamIngestNonEmptyContext => 10,
        }
    }

    /// Returns the governing [`SignatureLayerRole`] of this message form.
    #[must_use]
    pub const fn layer_role(self) -> SignatureLayerRole {
        match self {
            Self::HandshakeAndContentNonEmptyContext => SignatureLayerRole::HandshakeAndContent,
            Self::DidRfc9964EmptyContext => SignatureLayerRole::DidRfc9964Profile,
            Self::ClaimVoucherNonEmptyContext => SignatureLayerRole::ClaimVoucherAttestation,
            Self::BaseChainExplicitContextIntent | Self::BaseChainEip712DigestIntent => {
                SignatureLayerRole::BaseChainAccountAndIntent
            }
            Self::ChainPqNativeIntentNonEmptyContext => SignatureLayerRole::ChainPqNativeIntent,
            Self::ChainPqContractIntentNonEmptyContext => SignatureLayerRole::ChainPqContractSigner,
            Self::PqAnchorRotationNonEmptyContext => {
                SignatureLayerRole::PqAnchorRotationAndMigration
            }
            Self::UpstreamIngestEmptyContext | Self::UpstreamIngestNonEmptyContext => {
                SignatureLayerRole::UpstreamIngestAttestation
            }
        }
    }

    /// Returns the governing [`SignatureContextPolicy`] of this message form.
    #[must_use]
    pub const fn context_policy(self) -> SignatureContextPolicy {
        match self {
            Self::DidRfc9964EmptyContext
            | Self::BaseChainEip712DigestIntent
            | Self::UpstreamIngestEmptyContext => SignatureContextPolicy::EmptyExternalStandard,
            Self::HandshakeAndContentNonEmptyContext
            | Self::ClaimVoucherNonEmptyContext
            | Self::BaseChainExplicitContextIntent
            | Self::ChainPqNativeIntentNonEmptyContext
            | Self::ChainPqContractIntentNonEmptyContext
            | Self::PqAnchorRotationNonEmptyContext
            | Self::UpstreamIngestNonEmptyContext => SignatureContextPolicy::RequiredNonEmpty,
        }
    }

    /// Returns the mandatory explicit [`ReplayKeyingModeIdentifier`] for `self.layer_role()` (`X33`).
    #[must_use]
    pub const fn required_replay_keying_mode(self) -> Option<ReplayKeyingModeIdentifier> {
        self.layer_role().required_replay_keying_mode()
    }

    /// Returns `1..=255` or `0..=0` domain-context byte-width bounds for `self.context_policy()`.
    #[must_use]
    pub const fn context_byte_bounds(self) -> SignatureByteWidthBounds {
        self.context_policy().context_byte_bounds()
    }

    /// Returns exact `EIP712_HASH_BYTES..=EIP712_HASH_BYTES` (`32..=32`) for `BaseChainEip712DigestIntent` and `MIN_SIGNATURE_MESSAGE_BYTES..=MAX_SIGNATURE_MESSAGE_BYTES` (`1..=2_097_152`) for the other nine variants (`CR-03@v4`, `X33@v2`).
    #[must_use]
    pub const fn message_byte_bounds(self) -> SignatureByteWidthBounds {
        match self {
            Self::BaseChainEip712DigestIntent => SignatureByteWidthBounds {
                min_bytes: EIP712_HASH_BYTES,
                max_bytes: EIP712_HASH_BYTES,
            },
            Self::HandshakeAndContentNonEmptyContext
            | Self::DidRfc9964EmptyContext
            | Self::ClaimVoucherNonEmptyContext
            | Self::BaseChainExplicitContextIntent
            | Self::ChainPqNativeIntentNonEmptyContext
            | Self::ChainPqContractIntentNonEmptyContext
            | Self::PqAnchorRotationNonEmptyContext
            | Self::UpstreamIngestEmptyContext
            | Self::UpstreamIngestNonEmptyContext => SignatureByteWidthBounds {
                min_bytes: MIN_SIGNATURE_MESSAGE_BYTES,
                max_bytes: MAX_SIGNATURE_MESSAGE_BYTES,
            },
        }
    }

    /// Returns `true` if `scheme_id` is admitted for `(self.layer_role(), self.context_policy())` (`CR-03`, `LC08`, `S40`, `X33`).
    #[must_use]
    pub const fn admits_scheme(self, scheme_id: SignatureSchemeId) -> bool {
        self.layer_role()
            .admits_context_policy(scheme_id, self.context_policy())
    }

    /// Returns the maximum `V1`-versioned canonical encoded byte length of [`super::SignatureMessageProduct`] under `self`.
    #[must_use]
    pub const fn max_encoded_bytes(self) -> usize {
        match self {
            Self::DidRfc9964EmptyContext | Self::UpstreamIngestEmptyContext => {
                MSG_MAX_NO_COUNTER_EMPTY_CTX
            }
            Self::HandshakeAndContentNonEmptyContext | Self::UpstreamIngestNonEmptyContext => {
                MSG_MAX_NO_COUNTER_NON_EMPTY_CTX
            }
            Self::PqAnchorRotationNonEmptyContext => MSG_MAX_ROTATION_NON_EMPTY_CTX,
            Self::BaseChainEip712DigestIntent => MSG_MAX_EIP712_DIGEST_EMPTY_CTX,
            Self::ClaimVoucherNonEmptyContext
            | Self::BaseChainExplicitContextIntent
            | Self::ChainPqNativeIntentNonEmptyContext
            | Self::ChainPqContractIntentNonEmptyContext => MSG_MAX_MODE_COUNTER_NON_EMPTY_CTX,
        }
    }
}

impl_form_admissions!(
    SignatureMessageFormDescriptor,
    SignatureMessageFormDescriptorAdmissionReturn,
    SignatureDeclarationDomain::MessageTranscriptForm
);

impl DigitalSignatureFormDescriptor {
    /// Complete ordered array of all eight closed [`DigitalSignatureFormDescriptor`] variants.
    pub const ALL: [Self; 8] = [
        Self::MlDsa87,
        Self::MlDsa65,
        Self::CompositeMlDsa87P384,
        Self::CompositeMlDsa65P384,
        Self::Ed25519,
        Self::Secp256k1,
        Self::EcdsaP256,
        Self::EcdsaP384,
    ];

    /// Total canonical lowercase snake-case spelling for this digital-signature form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "digital_signature_ml_dsa_87",
            Self::MlDsa65 => "digital_signature_ml_dsa_65",
            Self::CompositeMlDsa87P384 => "digital_signature_composite_mldsa87_p384",
            Self::CompositeMlDsa65P384 => "digital_signature_composite_mldsa65_p384",
            Self::Ed25519 => "digital_signature_ed25519",
            Self::Secp256k1 => "digital_signature_secp256k1",
            Self::EcdsaP256 => "digital_signature_p256",
            Self::EcdsaP384 => "digital_signature_p384",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlDsa87 => 1,
            Self::MlDsa65 => 2,
            Self::CompositeMlDsa87P384 => 3,
            Self::CompositeMlDsa65P384 => 4,
            Self::Ed25519 => 5,
            Self::Secp256k1 => 6,
            Self::EcdsaP256 => 7,
            Self::EcdsaP384 => 8,
        }
    }

    /// Maps `scheme_id` onto its unique [`DigitalSignatureFormDescriptor`].
    #[must_use]
    pub const fn for_scheme(scheme_id: SignatureSchemeId) -> Self {
        match scheme_id {
            SignatureSchemeId::MlDsa87 => Self::MlDsa87,
            SignatureSchemeId::MlDsa65 => Self::MlDsa65,
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => Self::CompositeMlDsa87P384,
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => Self::CompositeMlDsa65P384,
            SignatureSchemeId::Ed25519 => Self::Ed25519,
            SignatureSchemeId::Secp256k1 => Self::Secp256k1,
            SignatureSchemeId::EcdsaP256 => Self::EcdsaP256,
            SignatureSchemeId::EcdsaP384 => Self::EcdsaP384,
        }
    }

    /// Returns the cryptographic [`SignatureSchemeId`] owned by this digital-signature form.
    #[must_use]
    pub const fn scheme_id(self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87 => SignatureSchemeId::MlDsa87,
            Self::MlDsa65 => SignatureSchemeId::MlDsa65,
            Self::CompositeMlDsa87P384 => SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            Self::CompositeMlDsa65P384 => SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            Self::Ed25519 => SignatureSchemeId::Ed25519,
            Self::Secp256k1 => SignatureSchemeId::Secp256k1,
            Self::EcdsaP256 => SignatureSchemeId::EcdsaP256,
            Self::EcdsaP384 => SignatureSchemeId::EcdsaP384,
        }
    }

    /// Returns the [`SignatureKeyUsageIsolation`] mode for `self.scheme_id()` (`S40`).
    #[must_use]
    pub const fn usage_isolation(self) -> SignatureKeyUsageIsolation {
        SignatureKeyUsageIsolation::for_scheme(self.scheme_id())
    }

    /// Projects `signature_byte_bounds_for_scheme(self.scheme_id())` into [`SignatureByteWidthBounds`].
    #[must_use]
    pub const fn signature_byte_bounds(self) -> SignatureByteWidthBounds {
        let bounds = signature_byte_bounds_for_scheme(self.scheme_id());
        SignatureByteWidthBounds {
            min_bytes: bounds.min_bytes,
            max_bytes: bounds.max_bytes,
        }
    }

    /// Returns the maximum `V1`-versioned canonical encoded byte length of [`super::DigitalSignatureProduct`] under `self`.
    #[must_use]
    pub const fn max_encoded_bytes(self) -> usize {
        match self {
            Self::MlDsa87 => SIG_MAX_MLDSA87,
            Self::MlDsa65 => SIG_MAX_MLDSA65,
            Self::CompositeMlDsa87P384 => SIG_MAX_COMP87,
            Self::CompositeMlDsa65P384 => SIG_MAX_COMP65,
            Self::Ed25519 => SIG_MAX_ED25519,
            Self::Secp256k1 => SIG_MAX_SECP256K1,
            Self::EcdsaP256 => SIG_MAX_P256,
            Self::EcdsaP384 => SIG_MAX_P384,
        }
    }

    /// Returns the static strictly ascending [`SignatureOutputFormInheritance`] table for `sign`.
    #[must_use]
    pub const fn output_inheritance(self) -> SignatureOutputFormInheritance {
        SignatureOutputFormInheritance {
            operation: SignatureOperationKind::Sign,
            inherited_fields: &DIGITAL_SIGNATURE_INHERITED_FIELDS,
        }
    }
}

impl_form_admissions!(
    DigitalSignatureFormDescriptor,
    DigitalSignatureFormDescriptorAdmissionReturn,
    SignatureDeclarationDomain::DigitalSignatureForm
);

impl SignatureVerificationFormDescriptor {
    /// Complete ordered array of all eight closed [`SignatureVerificationFormDescriptor`] variants.
    pub const ALL: [Self; 8] = [
        Self::MlDsa87,
        Self::MlDsa65,
        Self::CompositeMlDsa87P384,
        Self::CompositeMlDsa65P384,
        Self::Ed25519,
        Self::Secp256k1,
        Self::EcdsaP256,
        Self::EcdsaP384,
    ];

    /// Total canonical lowercase snake-case spelling for this verification-receipt form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "signature_verification_ml_dsa_87",
            Self::MlDsa65 => "signature_verification_ml_dsa_65",
            Self::CompositeMlDsa87P384 => "signature_verification_composite_mldsa87_p384",
            Self::CompositeMlDsa65P384 => "signature_verification_composite_mldsa65_p384",
            Self::Ed25519 => "signature_verification_ed25519",
            Self::Secp256k1 => "signature_verification_secp256k1",
            Self::EcdsaP256 => "signature_verification_p256",
            Self::EcdsaP384 => "signature_verification_p384",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlDsa87 => 1,
            Self::MlDsa65 => 2,
            Self::CompositeMlDsa87P384 => 3,
            Self::CompositeMlDsa65P384 => 4,
            Self::Ed25519 => 5,
            Self::Secp256k1 => 6,
            Self::EcdsaP256 => 7,
            Self::EcdsaP384 => 8,
        }
    }

    /// Maps `scheme_id` onto its unique [`SignatureVerificationFormDescriptor`].
    #[must_use]
    pub const fn for_scheme(scheme_id: SignatureSchemeId) -> Self {
        match scheme_id {
            SignatureSchemeId::MlDsa87 => Self::MlDsa87,
            SignatureSchemeId::MlDsa65 => Self::MlDsa65,
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => Self::CompositeMlDsa87P384,
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => Self::CompositeMlDsa65P384,
            SignatureSchemeId::Ed25519 => Self::Ed25519,
            SignatureSchemeId::Secp256k1 => Self::Secp256k1,
            SignatureSchemeId::EcdsaP256 => Self::EcdsaP256,
            SignatureSchemeId::EcdsaP384 => Self::EcdsaP384,
        }
    }

    /// Returns the cryptographic [`SignatureSchemeId`] owned by this verification-receipt form.
    #[must_use]
    pub const fn scheme_id(self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87 => SignatureSchemeId::MlDsa87,
            Self::MlDsa65 => SignatureSchemeId::MlDsa65,
            Self::CompositeMlDsa87P384 => SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            Self::CompositeMlDsa65P384 => SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            Self::Ed25519 => SignatureSchemeId::Ed25519,
            Self::Secp256k1 => SignatureSchemeId::Secp256k1,
            Self::EcdsaP256 => SignatureSchemeId::EcdsaP256,
            Self::EcdsaP384 => SignatureSchemeId::EcdsaP384,
        }
    }

    /// Returns the maximum `V1`-versioned canonical encoded byte length of [`super::SignatureVerificationProduct`] under `self`.
    #[must_use]
    pub const fn max_encoded_bytes(self) -> usize {
        SIGNATURE_VERIFICATION_MAX_ENCODED_BYTES
    }

    /// Returns the static strictly ascending [`SignatureOutputFormInheritance`] table for `verify`.
    #[must_use]
    pub const fn output_inheritance(self) -> SignatureOutputFormInheritance {
        SignatureOutputFormInheritance {
            operation: SignatureOperationKind::Verify,
            inherited_fields: &SIGNATURE_VERIFICATION_INHERITED_FIELDS,
        }
    }
}

impl_form_admissions!(
    SignatureVerificationFormDescriptor,
    SignatureVerificationFormDescriptorAdmissionReturn,
    SignatureDeclarationDomain::VerificationReceiptForm
);
