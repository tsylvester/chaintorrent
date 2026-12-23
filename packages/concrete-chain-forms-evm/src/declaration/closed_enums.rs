//! Closed Stage-1 `Base` EVM classification enum `ALL` tables, canonical lowercase snake-case spellings, and port-descriptor projections for [`super`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
};

use super::interface::{
    EvmChainFormsDeclarationRefusalKind, EvmDeliveryTranscriptFamily,
    EvmIntentSignerAuthorityClass, EvmPopTranscriptFamily,
};

impl EvmDeliveryTranscriptFamily {
    /// Complete ordered array of all `3` closed [`EvmDeliveryTranscriptFamily`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::ChainedSchnorr,
        Self::UnchainedLnp22,
        Self::AlternativeDConjunctive,
    ];

    /// Exhaustive total canonical lowercase snake-case spelling (`CR-09`, `BS33`, `S32`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ChainedSchnorr => "chained_schnorr",
            Self::UnchainedLnp22 => "unchained_lnp22",
            Self::AlternativeDConjunctive => "alternative_d_conjunctive",
        }
    }

    /// Bijective total projection onto Stage-1 `Base` EVM [`ChainDeliveryTranscriptFormDescriptor`] variants (`CR-09`, `BS33`, `S32`).
    #[must_use]
    pub const fn to_port_descriptor(self) -> ChainDeliveryTranscriptFormDescriptor {
        match self {
            Self::ChainedSchnorr => ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            Self::UnchainedLnp22 => ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
            Self::AlternativeDConjunctive => {
                ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive
            }
        }
    }

    /// Reports whether this delivery transcript family binds a mandatory non-zero `64`-byte `Alternative D` `shared_t3_context_digest` (`true` solely for [`Self::AlternativeDConjunctive`], `S32`).
    #[must_use]
    pub const fn carries_shared_t3_context_digest(self) -> bool {
        match self {
            Self::AlternativeDConjunctive => true,
            Self::ChainedSchnorr | Self::UnchainedLnp22 => false,
        }
    }
}

impl EvmPopTranscriptFamily {
    /// Complete ordered array of all `3` closed [`EvmPopTranscriptFamily`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::ClassicalSchnorr,
        Self::MlweT1ShortKey,
        Self::AlternativeDDual,
    ];

    /// Exhaustive total canonical lowercase snake-case spelling (`CR-09`, `BS33`, `S32`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClassicalSchnorr => "classical_schnorr",
            Self::MlweT1ShortKey => "mlwe_t1_short_key",
            Self::AlternativeDDual => "alternative_d_dual",
        }
    }

    /// Bijective total projection onto Stage-1 `Base` EVM [`ChainPopTranscriptFormDescriptor`] variants (`CR-09`, `BS33`, `S32`).
    #[must_use]
    pub const fn to_port_descriptor(self) -> ChainPopTranscriptFormDescriptor {
        match self {
            Self::ClassicalSchnorr => ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
            Self::MlweT1ShortKey => ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
            Self::AlternativeDDual => ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
        }
    }
}

impl EvmIntentSignerAuthorityClass {
    /// Complete ordered array of both closed [`EvmIntentSignerAuthorityClass`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::DeviceRegistryAccount, Self::PostQuantumRotationAnchor];

    /// Exhaustive total canonical lowercase snake-case spelling (`LC-13`, `X33`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeviceRegistryAccount => "device_registry_account",
            Self::PostQuantumRotationAnchor => "post_quantum_rotation_anchor",
        }
    }
}

impl EvmChainFormsDeclarationRefusalKind {
    /// Complete ordered array of all `6` closed [`EvmChainFormsDeclarationRefusalKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::MemberMismatch,
        Self::PlanParamsMemberMismatch,
        Self::DisallowedDeliveryPurpose,
        Self::PairwisePopRefusal,
        Self::SignerAuthorityRefusal,
        Self::PortDeclarationFailure,
    ];

    /// Exhaustive total canonical lowercase snake-case spelling (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberMismatch => "member_mismatch",
            Self::PlanParamsMemberMismatch => "plan_params_member_mismatch",
            Self::DisallowedDeliveryPurpose => "disallowed_delivery_purpose",
            Self::PairwisePopRefusal => "pairwise_pop_refusal",
            Self::SignerAuthorityRefusal => "signer_authority_refusal",
            Self::PortDeclarationFailure => "port_declaration_failure",
        }
    }
}
