//! Implementations of narrowed operation-scoped input-slot closed sets, narrowed scheme-scoped signing-key and accepted-message form closed sets, and [`SignatureSchemeDeclarationForms`] (`CR-03@v2`, `LC08`, `S40`, `X33`).

use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    SignatureInputSlot, SignatureSignInputSlot, SignatureSignInputSlotNarrowing,
    SignatureVerifyInputSlot, SignatureVerifyInputSlotNarrowing,
};
use super::interface_descriptors::{SignatureMessageFormDescriptor, SigningKeyFormDescriptor};
use super::interface_plan_and_forms::{
    CompositeMlDsa65P384SigningKeyForm, CompositeMlDsa87P384SigningKeyForm,
    CompositeP384AcceptedMessageForm, EcdsaNistAcceptedMessageForm, Ed25519AcceptedMessageForm,
    MlDsa65AcceptedMessageForm, MlDsa65SigningKeyForm, MlDsa87AcceptedMessageForm,
    MlDsa87SigningKeyForm, Secp256k1AcceptedMessageForm, SignatureSchemeDeclarationForms,
};

impl SignatureInputSlot {
    /// Partitions `self` for [`super::SignatureOperationKind::Sign`] via one exhaustive consuming `match` (`CR-03@v2`).
    #[must_use]
    pub const fn narrow_for_sign(self) -> SignatureSignInputSlotNarrowing {
        match self {
            Self::SigningKey => {
                SignatureSignInputSlotNarrowing::Admitted(SignatureSignInputSlot::SigningKey)
            }
            Self::MessageTranscript => {
                SignatureSignInputSlotNarrowing::Admitted(SignatureSignInputSlot::MessageTranscript)
            }
            Self::VerifyingKey | Self::DigitalSignature => {
                SignatureSignInputSlotNarrowing::Disallowed(self)
            }
        }
    }

    /// Partitions `self` for [`super::SignatureOperationKind::Verify`] via one exhaustive consuming `match` (`CR-03@v2`).
    #[must_use]
    pub const fn narrow_for_verify(self) -> SignatureVerifyInputSlotNarrowing {
        match self {
            Self::VerifyingKey => {
                SignatureVerifyInputSlotNarrowing::Admitted(SignatureVerifyInputSlot::VerifyingKey)
            }
            Self::MessageTranscript => SignatureVerifyInputSlotNarrowing::Admitted(
                SignatureVerifyInputSlot::MessageTranscript,
            ),
            Self::DigitalSignature => SignatureVerifyInputSlotNarrowing::Admitted(
                SignatureVerifyInputSlot::DigitalSignature,
            ),
            Self::SigningKey => SignatureVerifyInputSlotNarrowing::Disallowed(self),
        }
    }
}

impl SignatureSignInputSlot {
    /// Complete ordered array of both closed [`SignatureSignInputSlot`] variants.
    pub const ALL: [Self; 2] = [Self::SigningKey, Self::MessageTranscript];

    /// Total canonical lowercase snake-case spelling matching [`SignatureInputSlot::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SigningKey => SignatureInputSlot::SigningKey.name(),
            Self::MessageTranscript => SignatureInputSlot::MessageTranscript.name(),
        }
    }

    /// Widens `self` infallibly into [`SignatureInputSlot`].
    #[must_use]
    pub const fn into_input_slot(self) -> SignatureInputSlot {
        match self {
            Self::SigningKey => SignatureInputSlot::SigningKey,
            Self::MessageTranscript => SignatureInputSlot::MessageTranscript,
        }
    }
}

impl SignatureVerifyInputSlot {
    /// Complete ordered array of all three closed [`SignatureVerifyInputSlot`] variants.
    pub const ALL: [Self; 3] = [
        Self::VerifyingKey,
        Self::MessageTranscript,
        Self::DigitalSignature,
    ];

    /// Total canonical lowercase snake-case spelling matching [`SignatureInputSlot::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifyingKey => SignatureInputSlot::VerifyingKey.name(),
            Self::MessageTranscript => SignatureInputSlot::MessageTranscript.name(),
            Self::DigitalSignature => SignatureInputSlot::DigitalSignature.name(),
        }
    }

    /// Widens `self` infallibly into [`SignatureInputSlot`].
    #[must_use]
    pub const fn into_input_slot(self) -> SignatureInputSlot {
        match self {
            Self::VerifyingKey => SignatureInputSlot::VerifyingKey,
            Self::MessageTranscript => SignatureInputSlot::MessageTranscript,
            Self::DigitalSignature => SignatureInputSlot::DigitalSignature,
        }
    }
}

impl MlDsa87SigningKeyForm {
    /// Complete ordered array of all four closed [`MlDsa87SigningKeyForm`] variants.
    pub const ALL: [Self; 4] = [
        Self::IdentitySeed,
        Self::IdentityExpanded,
        Self::PqAnchorSeed,
        Self::PqAnchorExpanded,
    ];

    /// Total canonical lowercase snake-case spelling for this `ML-DSA-87` signing-key form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdentitySeed => "ml_dsa_87_identity_seed",
            Self::IdentityExpanded => "ml_dsa_87_identity_expanded",
            Self::PqAnchorSeed => "ml_dsa_87_pq_anchor_seed",
            Self::PqAnchorExpanded => "ml_dsa_87_pq_anchor_expanded",
        }
    }

    /// Widens `self` infallibly into [`SigningKeyFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor {
        match self {
            Self::IdentitySeed => SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            Self::IdentityExpanded => SigningKeyFormDescriptor::MlDsa87IdentityExpanded,
            Self::PqAnchorSeed => SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
            Self::PqAnchorExpanded => SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded,
        }
    }
}

impl MlDsa65SigningKeyForm {
    /// Complete ordered array of both closed [`MlDsa65SigningKeyForm`] variants.
    pub const ALL: [Self; 2] = [Self::Seed, Self::Expanded];

    /// Total canonical lowercase snake-case spelling for this `ML-DSA-65` signing-key form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Seed => "ml_dsa_65_identity_seed",
            Self::Expanded => "ml_dsa_65_identity_expanded",
        }
    }

    /// Widens `self` infallibly into [`SigningKeyFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor {
        match self {
            Self::Seed => SigningKeyFormDescriptor::MlDsa65IdentitySeed,
            Self::Expanded => SigningKeyFormDescriptor::MlDsa65IdentityExpanded,
        }
    }
}

impl CompositeMlDsa87P384SigningKeyForm {
    /// Complete ordered array of both closed [`CompositeMlDsa87P384SigningKeyForm`] variants.
    pub const ALL: [Self; 2] = [Self::Seed, Self::Expanded];

    /// Total canonical lowercase snake-case spelling for this `.49` composite signing-key form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Seed => "composite_mldsa87_p384_seed",
            Self::Expanded => "composite_mldsa87_p384_expanded",
        }
    }

    /// Widens `self` infallibly into [`SigningKeyFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor {
        match self {
            Self::Seed => SigningKeyFormDescriptor::CompositeMlDsa87P384Seed,
            Self::Expanded => SigningKeyFormDescriptor::CompositeMlDsa87P384Expanded,
        }
    }
}

impl CompositeMlDsa65P384SigningKeyForm {
    /// Complete ordered array of both closed [`CompositeMlDsa65P384SigningKeyForm`] variants.
    pub const ALL: [Self; 2] = [Self::Seed, Self::Expanded];

    /// Total canonical lowercase snake-case spelling for this `.46` composite signing-key form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Seed => "composite_mldsa65_p384_seed",
            Self::Expanded => "composite_mldsa65_p384_expanded",
        }
    }

    /// Widens `self` infallibly into [`SigningKeyFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor {
        match self {
            Self::Seed => SigningKeyFormDescriptor::CompositeMlDsa65P384Seed,
            Self::Expanded => SigningKeyFormDescriptor::CompositeMlDsa65P384Expanded,
        }
    }
}

impl MlDsa87AcceptedMessageForm {
    /// Complete ordered array of all seven closed [`MlDsa87AcceptedMessageForm`] variants.
    pub const ALL: [Self; 7] = [
        Self::HandshakeAndContentNonEmptyContext,
        Self::DidRfc9964EmptyContext,
        Self::ClaimVoucherNonEmptyContext,
        Self::BaseChainExplicitContextIntent,
        Self::ChainPqNativeIntentNonEmptyContext,
        Self::ChainPqContractIntentNonEmptyContext,
        Self::PqAnchorRotationNonEmptyContext,
    ];

    /// Total canonical lowercase snake-case spelling for this `ML-DSA-87` accepted message form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeAndContentNonEmptyContext => "handshake_and_content_non_empty_context",
            Self::DidRfc9964EmptyContext => "did_rfc9964_empty_context",
            Self::ClaimVoucherNonEmptyContext => "claim_voucher_non_empty_context",
            Self::BaseChainExplicitContextIntent => "base_chain_explicit_context_intent",
            Self::ChainPqNativeIntentNonEmptyContext => "chain_pq_native_intent_non_empty_context",
            Self::ChainPqContractIntentNonEmptyContext => {
                "chain_pq_contract_intent_non_empty_context"
            }
            Self::PqAnchorRotationNonEmptyContext => "pq_anchor_rotation_non_empty_context",
        }
    }

    /// Widens `self` infallibly into [`SignatureMessageFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SignatureMessageFormDescriptor {
        match self {
            Self::HandshakeAndContentNonEmptyContext => {
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
            }
            Self::DidRfc9964EmptyContext => SignatureMessageFormDescriptor::DidRfc9964EmptyContext,
            Self::ClaimVoucherNonEmptyContext => {
                SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext
            }
            Self::BaseChainExplicitContextIntent => {
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
            }
            Self::ChainPqNativeIntentNonEmptyContext => {
                SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext
            }
            Self::ChainPqContractIntentNonEmptyContext => {
                SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext
            }
            Self::PqAnchorRotationNonEmptyContext => {
                SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext
            }
        }
    }
}

impl MlDsa65AcceptedMessageForm {
    /// Complete ordered array of all four closed [`MlDsa65AcceptedMessageForm`] variants.
    pub const ALL: [Self; 4] = [
        Self::HandshakeAndContentNonEmptyContext,
        Self::DidRfc9964EmptyContext,
        Self::BaseChainExplicitContextIntent,
        Self::ChainPqContractIntentNonEmptyContext,
    ];

    /// Total canonical lowercase snake-case spelling for this `ML-DSA-65` accepted message form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeAndContentNonEmptyContext => "handshake_and_content_non_empty_context",
            Self::DidRfc9964EmptyContext => "did_rfc9964_empty_context",
            Self::BaseChainExplicitContextIntent => "base_chain_explicit_context_intent",
            Self::ChainPqContractIntentNonEmptyContext => {
                "chain_pq_contract_intent_non_empty_context"
            }
        }
    }

    /// Widens `self` infallibly into [`SignatureMessageFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SignatureMessageFormDescriptor {
        match self {
            Self::HandshakeAndContentNonEmptyContext => {
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
            }
            Self::DidRfc9964EmptyContext => SignatureMessageFormDescriptor::DidRfc9964EmptyContext,
            Self::BaseChainExplicitContextIntent => {
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
            }
            Self::ChainPqContractIntentNonEmptyContext => {
                SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext
            }
        }
    }
}

impl CompositeP384AcceptedMessageForm {
    /// Complete ordered array of all three closed [`CompositeP384AcceptedMessageForm`] variants.
    pub const ALL: [Self; 3] = [
        Self::HandshakeAndContentNonEmptyContext,
        Self::BaseChainExplicitContextIntent,
        Self::ChainPqContractIntentNonEmptyContext,
    ];

    /// Total canonical lowercase snake-case spelling for this `P-384` composite accepted message form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeAndContentNonEmptyContext => "handshake_and_content_non_empty_context",
            Self::BaseChainExplicitContextIntent => "base_chain_explicit_context_intent",
            Self::ChainPqContractIntentNonEmptyContext => {
                "chain_pq_contract_intent_non_empty_context"
            }
        }
    }

    /// Widens `self` infallibly into [`SignatureMessageFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SignatureMessageFormDescriptor {
        match self {
            Self::HandshakeAndContentNonEmptyContext => {
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
            }
            Self::BaseChainExplicitContextIntent => {
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
            }
            Self::ChainPqContractIntentNonEmptyContext => {
                SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext
            }
        }
    }
}

impl Ed25519AcceptedMessageForm {
    /// Complete ordered array of all three closed [`Ed25519AcceptedMessageForm`] variants.
    pub const ALL: [Self; 3] = [
        Self::HandshakeAndContentNonEmptyContext,
        Self::ClaimVoucherNonEmptyContext,
        Self::BaseChainExplicitContextIntent,
    ];

    /// Total canonical lowercase snake-case spelling for this `Ed25519` accepted message form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeAndContentNonEmptyContext => "handshake_and_content_non_empty_context",
            Self::ClaimVoucherNonEmptyContext => "claim_voucher_non_empty_context",
            Self::BaseChainExplicitContextIntent => "base_chain_explicit_context_intent",
        }
    }

    /// Widens `self` infallibly into [`SignatureMessageFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SignatureMessageFormDescriptor {
        match self {
            Self::HandshakeAndContentNonEmptyContext => {
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
            }
            Self::ClaimVoucherNonEmptyContext => {
                SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext
            }
            Self::BaseChainExplicitContextIntent => {
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
            }
        }
    }
}

impl Secp256k1AcceptedMessageForm {
    /// Complete ordered array of all three closed [`Secp256k1AcceptedMessageForm`] variants.
    pub const ALL: [Self; 3] = [
        Self::ClaimVoucherNonEmptyContext,
        Self::BaseChainExplicitContextIntent,
        Self::BaseChainEip712DigestIntent,
    ];

    /// Total canonical lowercase snake-case spelling for this `secp256k1` accepted message form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClaimVoucherNonEmptyContext => "claim_voucher_non_empty_context",
            Self::BaseChainExplicitContextIntent => "base_chain_explicit_context_intent",
            Self::BaseChainEip712DigestIntent => "base_chain_eip712_digest_intent",
        }
    }

    /// Widens `self` infallibly into [`SignatureMessageFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SignatureMessageFormDescriptor {
        match self {
            Self::ClaimVoucherNonEmptyContext => {
                SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext
            }
            Self::BaseChainExplicitContextIntent => {
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
            }
            Self::BaseChainEip712DigestIntent => {
                SignatureMessageFormDescriptor::BaseChainEip712DigestIntent
            }
        }
    }
}

impl EcdsaNistAcceptedMessageForm {
    /// Complete ordered array of all four closed [`EcdsaNistAcceptedMessageForm`] variants.
    pub const ALL: [Self; 4] = [
        Self::ClaimVoucherNonEmptyContext,
        Self::BaseChainExplicitContextIntent,
        Self::UpstreamIngestEmptyContext,
        Self::UpstreamIngestNonEmptyContext,
    ];

    /// Total canonical lowercase snake-case spelling for this NIST `ECDSA` accepted message form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClaimVoucherNonEmptyContext => "claim_voucher_non_empty_context",
            Self::BaseChainExplicitContextIntent => "base_chain_explicit_context_intent",
            Self::UpstreamIngestEmptyContext => "upstream_ingest_empty_context",
            Self::UpstreamIngestNonEmptyContext => "upstream_ingest_non_empty_context",
        }
    }

    /// Widens `self` infallibly into [`SignatureMessageFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SignatureMessageFormDescriptor {
        match self {
            Self::ClaimVoucherNonEmptyContext => {
                SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext
            }
            Self::BaseChainExplicitContextIntent => {
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
            }
            Self::UpstreamIngestEmptyContext => {
                SignatureMessageFormDescriptor::UpstreamIngestEmptyContext
            }
            Self::UpstreamIngestNonEmptyContext => {
                SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext
            }
        }
    }
}

impl SignatureSchemeDeclarationForms {
    /// Projects the [`SignatureSchemeId`] governed by `self` (`CR-03@v2`).
    #[must_use]
    pub const fn scheme_id(&self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87 { .. } => SignatureSchemeId::MlDsa87,
            Self::MlDsa65 { .. } => SignatureSchemeId::MlDsa65,
            Self::CompositeMlDsa87EcdsaP384Sha512 { .. } => {
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            }
            Self::CompositeMlDsa65EcdsaP384Sha512 { .. } => {
                SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
            }
            Self::Ed25519 { .. } => SignatureSchemeId::Ed25519,
            Self::Secp256k1 { .. } => SignatureSchemeId::Secp256k1,
            Self::EcdsaP256 { .. } => SignatureSchemeId::EcdsaP256,
            Self::EcdsaP384 { .. } => SignatureSchemeId::EcdsaP384,
        }
    }
}
