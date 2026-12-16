//! Composite statement-transcript and unsigned intent-transcript form-descriptor implementations and typed view projections for [`super`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDomain, ChainFormsIdentifier,
    ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptFormDescriptorAdmissionReturn,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptorAdmissionReturn, ChainWordLayout,
    EVM_TRANSCRIPT_DIGEST_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES, StatementTranscriptKind,
};
use super::interface_error::ChainFormsDeclarationError;
use super::interface_products::{ChainIntentTranscriptView, ChainStatementTranscriptView};

impl ChainStatementTranscriptFormDescriptor {
    /// Complete ordered array of all `10` closed [`ChainStatementTranscriptFormDescriptor`] variants (`1_u8..=10_u8`).
    pub const ALL: [Self; 10] = [
        Self::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr),
        Self::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22),
        Self::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive),
        Self::Delivery(ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22),
        Self::Delivery(ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive),
        Self::RecipientPop(ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr),
        Self::RecipientPop(ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey),
        Self::RecipientPop(ChainPopTranscriptFormDescriptor::EvmAlternativeDDual),
        Self::RecipientPop(ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey),
        Self::RecipientPop(ChainPopTranscriptFormDescriptor::PqAlternativeDDual),
    ];

    /// Total canonical lowercase snake-case spelling (`"delivery_transcript_*"` or `"pop_transcript_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Delivery(delivery) => delivery.name(),
            Self::RecipientPop(pop) => pop.name(),
        }
    }

    /// Admits boundary text into [`ChainStatementTranscriptFormDescriptor`].
    pub fn try_from_name(name: &str) -> ChainStatementTranscriptFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::StatementTranscriptForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr) => 1,
            Self::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22) => 2,
            Self::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive) => 3,
            Self::Delivery(ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22) => 4,
            Self::Delivery(ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive) => 5,
            Self::RecipientPop(ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr) => 6,
            Self::RecipientPop(ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey) => 7,
            Self::RecipientPop(ChainPopTranscriptFormDescriptor::EvmAlternativeDDual) => 8,
            Self::RecipientPop(ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey) => 9,
            Self::RecipientPop(ChainPopTranscriptFormDescriptor::PqAlternativeDDual) => 10,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainStatementTranscriptFormDescriptor`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> ChainStatementTranscriptFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::StatementTranscriptForm,
            wire_code,
        )
    }

    /// Classifies whether this transcript serves [`StatementTranscriptKind::DeliverySettlement`] or [`StatementTranscriptKind::RecipientPopRegistration`].
    #[must_use]
    pub const fn kind(self) -> StatementTranscriptKind {
        match self {
            Self::Delivery(_) => StatementTranscriptKind::DeliverySettlement,
            Self::RecipientPop(_) => StatementTranscriptKind::RecipientPopRegistration,
        }
    }

    /// Projects the owning [`ChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::Delivery(delivery) => delivery.chain_forms_identifier(),
            Self::RecipientPop(pop) => pop.chain_forms_identifier(),
        }
    }

    /// Projects the canonical [`ChainWordLayout`] (`BS33`).
    #[must_use]
    pub const fn word_layout(self) -> ChainWordLayout {
        match self {
            Self::Delivery(delivery) => delivery.word_layout(),
            Self::RecipientPop(pop) => pop.word_layout(),
        }
    }

    /// Projects the required [`PrincipalIdFormDescriptor`] (`LC04`).
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::Delivery(delivery) => delivery.principal_form(),
            Self::RecipientPop(pop) => pop.principal_form(),
        }
    }

    /// Returns the carried [`ChainDeliveryTranscriptFormDescriptor`], or `None` on `RecipientPop`.
    #[must_use]
    pub const fn delivery_form(self) -> Option<ChainDeliveryTranscriptFormDescriptor> {
        match self {
            Self::Delivery(delivery) => Some(delivery),
            Self::RecipientPop(_) => None,
        }
    }

    /// Returns the carried [`ChainPopTranscriptFormDescriptor`], or `None` on `Delivery`.
    #[must_use]
    pub const fn pop_form(self) -> Option<ChainPopTranscriptFormDescriptor> {
        match self {
            Self::Delivery(_) => None,
            Self::RecipientPop(pop) => Some(pop),
        }
    }
}

impl TryFrom<&str> for ChainStatementTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainStatementTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainStatementTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainStatementTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainIntentTranscriptFormDescriptor {
    /// Complete ordered array of both closed [`ChainIntentTranscriptFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::EvmEip712, Self::PqMlDsa87];

    /// Total canonical lowercase snake-case spelling (`"intent_transcript_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmEip712 => "intent_transcript_evm_eip712_unsigned",
            Self::PqMlDsa87 => "intent_transcript_pq_ml_dsa_87_unsigned",
        }
    }

    /// Admits boundary text into [`ChainIntentTranscriptFormDescriptor`].
    pub fn try_from_name(name: &str) -> ChainIntentTranscriptFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::IntentTranscriptForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmEip712 => 1,
            Self::PqMlDsa87 => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainIntentTranscriptFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainIntentTranscriptFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::IntentTranscriptForm,
            wire_code,
        )
    }

    /// Selects the unique [`ChainIntentTranscriptFormDescriptor`] for `chain_forms`.
    #[must_use]
    pub const fn for_chain_forms(chain_forms: ChainFormsIdentifier) -> Self {
        match chain_forms {
            ChainFormsIdentifier::Evm => Self::EvmEip712,
            ChainFormsIdentifier::Pq => Self::PqMlDsa87,
        }
    }

    /// Projects the owning [`ChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::EvmEip712 => ChainFormsIdentifier::Evm,
            Self::PqMlDsa87 => ChainFormsIdentifier::Pq,
        }
    }

    /// Projects the canonical [`ChainWordLayout`] (`BS33`).
    #[must_use]
    pub const fn word_layout(self) -> ChainWordLayout {
        self.chain_forms_identifier().word_layout()
    }

    /// Projects the required [`PrincipalIdFormDescriptor`] (`20` B vs `64` B, `LC04`).
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.chain_forms_identifier().principal_form()
    }

    /// Projects the required `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        self.chain_forms_identifier().caip2_namespace()
    }

    /// Projects the target [`SignedIntentFormDescriptor`] (`EvmEip712` vs `PqNativeMlDsa87`).
    #[must_use]
    pub const fn signed_intent_form(self) -> SignedIntentFormDescriptor {
        self.chain_forms_identifier().signed_intent_form()
    }

    /// Canonical signing digest byte width (`32` on `EvmEip712`, `64` on `PqMlDsa87`, `BS32`, `BS33`).
    #[must_use]
    pub const fn signing_digest_bytes(self) -> usize {
        match self {
            Self::EvmEip712 => EVM_TRANSCRIPT_DIGEST_BYTES,
            Self::PqMlDsa87 => PQ_TRANSCRIPT_DIGEST_BYTES,
        }
    }

    /// Canonical signature-byte-independent `unsigned_txid` byte width (`32` vs `64`, `X33`).
    #[must_use]
    pub const fn txid_bytes(self) -> usize {
        match self {
            Self::EvmEip712 => EVM_TRANSCRIPT_DIGEST_BYTES,
            Self::PqMlDsa87 => PQ_TRANSCRIPT_DIGEST_BYTES,
        }
    }

    /// Checks whether `scheme_id` is authorized to sign an intent of `action_kind` under this transcript form (`LC-13`, `BS32`, `X33`).
    #[must_use]
    pub const fn admits_signer_scheme(
        self,
        scheme_id: SignatureSchemeId,
        action_kind: IntentActionKind,
    ) -> bool {
        self.chain_forms_identifier()
            .admits_intent_signer_scheme(scheme_id, action_kind)
    }
}

impl TryFrom<&str> for ChainIntentTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainIntentTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainIntentTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainIntentTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainStatementTranscriptView {
    /// Projects the [`ChainStatementTranscriptFormDescriptor`] corresponding to this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> ChainStatementTranscriptFormDescriptor {
        match self {
            Self::EvmChainedSchnorr(_) => ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            ),
            Self::EvmUnchainedLnp22(_) => ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
            ),
            Self::EvmAlternativeDConjunctive(_) => {
                ChainStatementTranscriptFormDescriptor::Delivery(
                    ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
                )
            }
            Self::PqUnchainedLnp22(_) => ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
            ),
            Self::PqAlternativeDConjunctive(_) => ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
            ),
            Self::EvmRecipientPop(pop) => {
                ChainStatementTranscriptFormDescriptor::RecipientPop(pop.pop_form)
            }
            Self::PqRecipientPop(pop) => {
                ChainStatementTranscriptFormDescriptor::RecipientPop(pop.pop_form)
            }
        }
    }
}

impl ChainIntentTranscriptView {
    /// Projects the [`ChainIntentTranscriptFormDescriptor`] corresponding to this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> ChainIntentTranscriptFormDescriptor {
        match self {
            Self::EvmEip712(_) => ChainIntentTranscriptFormDescriptor::EvmEip712,
            Self::PqMlDsa87(_) => ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        }
    }
}
