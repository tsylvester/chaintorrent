//! Closed bounded form-descriptor implementations and typed view descriptor projections for [`super`].

use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, DeliveryStatementVersion,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EntitlementIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    ChainDeliveryTranscriptFormDescriptor, ChainDeliveryTranscriptFormDescriptorAdmissionReturn,
    ChainDeliveryTranscriptFormResolveReturn, ChainFormsDomain, ChainFormsIdentifier,
    ChainIdentityFormDescriptor, ChainIdentityFormDescriptorAdmissionReturn,
    ChainPopTranscriptFormDescriptor, ChainPopTranscriptFormDescriptorAdmissionReturn,
    ChainPopTranscriptFormResolveReturn, ChainWordLayout,
};
use super::interface_error::ChainFormsDeclarationError;

impl ChainIdentityFormDescriptor {
    /// Complete ordered array of both closed [`ChainIdentityFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::EvmBytes20, Self::PqBytes64Native];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmBytes20 => "chain_identity_evm_bytes20_account",
            Self::PqBytes64Native => "chain_identity_pq_bytes64_native_account",
        }
    }

    /// Admits boundary text into [`ChainIdentityFormDescriptor`].
    pub fn try_from_name(name: &str) -> ChainIdentityFormDescriptorAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, ChainFormsDomain::IdentityForm, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmBytes20 => 1,
            Self::PqBytes64Native => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainIdentityFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainIdentityFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::IdentityForm,
            wire_code,
        )
    }

    /// Projects the owning [`ChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::EvmBytes20 => ChainFormsIdentifier::Evm,
            Self::PqBytes64Native => ChainFormsIdentifier::Pq,
        }
    }

    /// Projects the governing [`ChainWordLayout`] (`BS33`).
    #[must_use]
    pub const fn word_layout(self) -> ChainWordLayout {
        self.chain_forms_identifier().word_layout()
    }

    /// Projects the emitted [`PrincipalIdFormDescriptor`] (`EvmBytes20` `20` B vs `ProtocolBytes64` `64` B, `LC04`).
    #[must_use]
    pub const fn output_principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::EvmBytes20 => PrincipalIdFormDescriptor::EvmBytes20,
            Self::PqBytes64Native => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the companion [`EntitlementIdFormDescriptor`] (`EvmUint256` `32` B vs `ProtocolBytes64` `64` B, `LC04`).
    #[must_use]
    pub const fn output_entitlement_form(self) -> EntitlementIdFormDescriptor {
        match self {
            Self::EvmBytes20 => EntitlementIdFormDescriptor::EvmUint256,
            Self::PqBytes64Native => EntitlementIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the emitted principal byte width (`20` vs `64`, `LC04`).
    #[must_use]
    pub const fn principal_byte_width(self) -> usize {
        match self {
            Self::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
            Self::PqBytes64Native => BYTES64_IDENTIFIER_BYTES,
        }
    }

    /// Reports whether genesis principal derivation requires a handshake key-commitment slot (`true` on `EvmBytes20`, `false` on `PqBytes64Native`).
    #[must_use]
    pub const fn requires_handshake_key_commitment_slot(self) -> bool {
        match self {
            Self::EvmBytes20 => true,
            Self::PqBytes64Native => false,
        }
    }

    /// Projects the mandatory genesis post-quantum anchor form ([`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`]).
    #[must_use]
    pub const fn required_pq_anchor_form(self) -> PqKeyCommitmentFormDescriptor {
        match self {
            Self::EvmBytes20 | Self::PqBytes64Native => {
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
            }
        }
    }

    /// Admits solely the compact on-chain `bytes64` JCS digest form ([`DidDocumentAnchorFormDescriptor::OnChainJcsDigest`]) on account derivation.
    #[must_use]
    pub const fn admits_did_anchor_form(
        self,
        did_anchor_form: DidDocumentAnchorFormDescriptor,
    ) -> bool {
        match (self, did_anchor_form) {
            (
                Self::EvmBytes20 | Self::PqBytes64Native,
                DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            ) => true,
            (
                Self::EvmBytes20 | Self::PqBytes64Native,
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile
                | DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
            ) => false,
        }
    }
}

impl TryFrom<&str> for ChainIdentityFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainIdentityFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainIdentityFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainIdentityFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainDeliveryTranscriptFormDescriptor {
    /// Complete ordered array of all `5` closed [`ChainDeliveryTranscriptFormDescriptor`] variants.
    pub const ALL: [Self; 5] = [
        Self::EvmChainedSchnorr,
        Self::EvmUnchainedLnp22,
        Self::EvmAlternativeDConjunctive,
        Self::PqUnchainedLnp22,
        Self::PqAlternativeDConjunctive,
    ];

    /// Total canonical lowercase snake-case spelling (`"delivery_transcript_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmChainedSchnorr => "delivery_transcript_evm_chained_schnorr",
            Self::EvmUnchainedLnp22 => "delivery_transcript_evm_unchained_lnp22",
            Self::EvmAlternativeDConjunctive => "delivery_transcript_evm_alternative_d_conjunctive",
            Self::PqUnchainedLnp22 => "delivery_transcript_pq_unchained_lnp22",
            Self::PqAlternativeDConjunctive => "delivery_transcript_pq_alternative_d_conjunctive",
        }
    }

    /// Admits boundary text into [`ChainDeliveryTranscriptFormDescriptor`].
    pub fn try_from_name(name: &str) -> ChainDeliveryTranscriptFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::DeliveryTranscriptForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmChainedSchnorr => 1,
            Self::EvmUnchainedLnp22 => 2,
            Self::EvmAlternativeDConjunctive => 3,
            Self::PqUnchainedLnp22 => 4,
            Self::PqAlternativeDConjunctive => 5,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainDeliveryTranscriptFormDescriptor`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> ChainDeliveryTranscriptFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::DeliveryTranscriptForm,
            wire_code,
        )
    }

    /// Projects the owning [`ChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::EvmChainedSchnorr
            | Self::EvmUnchainedLnp22
            | Self::EvmAlternativeDConjunctive => ChainFormsIdentifier::Evm,
            Self::PqUnchainedLnp22 | Self::PqAlternativeDConjunctive => ChainFormsIdentifier::Pq,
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

    /// Projects the required [`EntitlementIdFormDescriptor`] (`32` B vs `64` B, `LC04`).
    #[must_use]
    pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor {
        self.chain_forms_identifier().entitlement_form()
    }

    /// Projects the [`DeliveryStatementVersion`] (`ChainedSchnorr`, `UnchainedLnp22`, or `AlternativeDConjunctive`).
    #[must_use]
    pub const fn statement_version(self) -> DeliveryStatementVersion {
        match self {
            Self::EvmChainedSchnorr => DeliveryStatementVersion::ChainedSchnorr,
            Self::EvmUnchainedLnp22 | Self::PqUnchainedLnp22 => {
                DeliveryStatementVersion::UnchainedLnp22
            }
            Self::EvmAlternativeDConjunctive | Self::PqAlternativeDConjunctive => {
                DeliveryStatementVersion::AlternativeDConjunctive
            }
        }
    }

    /// Reports whether this delivery transcript form binds a `64`-byte `Alternative D` `shared_t3_context_digest` (`S32`).
    #[must_use]
    pub const fn carries_shared_t3_context_digest(self) -> bool {
        match self {
            Self::EvmAlternativeDConjunctive | Self::PqAlternativeDConjunctive => true,
            Self::EvmChainedSchnorr | Self::EvmUnchainedLnp22 | Self::PqUnchainedLnp22 => false,
        }
    }

    /// Checks whether `statement_form` matches this transcript form's chain capability and statement version.
    #[must_use]
    pub const fn admits_statement_form(
        self,
        statement_form: DeliveryStatementFormDescriptor,
    ) -> bool {
        if !self
            .chain_forms_identifier()
            .admits_capability_choice(statement_form.capability_choice())
        {
            return false;
        }
        match (self.statement_version(), statement_form.statement_version()) {
            (
                DeliveryStatementVersion::ChainedSchnorr,
                DeliveryStatementVersion::ChainedSchnorr,
            )
            | (
                DeliveryStatementVersion::UnchainedLnp22,
                DeliveryStatementVersion::UnchainedLnp22,
            )
            | (
                DeliveryStatementVersion::AlternativeDConjunctive,
                DeliveryStatementVersion::AlternativeDConjunctive,
            ) => true,
            (
                DeliveryStatementVersion::ChainedSchnorr,
                DeliveryStatementVersion::UnchainedLnp22
                | DeliveryStatementVersion::AlternativeDConjunctive,
            )
            | (
                DeliveryStatementVersion::UnchainedLnp22,
                DeliveryStatementVersion::ChainedSchnorr
                | DeliveryStatementVersion::AlternativeDConjunctive,
            )
            | (
                DeliveryStatementVersion::AlternativeDConjunctive,
                DeliveryStatementVersion::ChainedSchnorr | DeliveryStatementVersion::UnchainedLnp22,
            ) => false,
        }
    }

    /// Resolves the unique [`ChainDeliveryTranscriptFormDescriptor`] for `(chain_forms, statement_form)`, refusing standalone classical pairing forms on `Chain_PQ` (`CR-09`, `S32`).
    pub const fn resolve(
        chain_forms: ChainFormsIdentifier,
        statement_form: DeliveryStatementFormDescriptor,
    ) -> ChainDeliveryTranscriptFormResolveReturn {
        if !chain_forms.admits_capability_choice(statement_form.capability_choice()) {
            return Err(
                ChainFormsDeclarationError::UnsupportedStatementFormForChain {
                    chain_forms,
                    statement_form,
                },
            );
        }
        match (chain_forms, statement_form.statement_version()) {
            (ChainFormsIdentifier::Evm, DeliveryStatementVersion::ChainedSchnorr) => {
                Ok(Self::EvmChainedSchnorr)
            }
            (ChainFormsIdentifier::Evm, DeliveryStatementVersion::UnchainedLnp22) => {
                Ok(Self::EvmUnchainedLnp22)
            }
            (ChainFormsIdentifier::Evm, DeliveryStatementVersion::AlternativeDConjunctive) => {
                Ok(Self::EvmAlternativeDConjunctive)
            }
            (ChainFormsIdentifier::Pq, DeliveryStatementVersion::UnchainedLnp22) => {
                Ok(Self::PqUnchainedLnp22)
            }
            (ChainFormsIdentifier::Pq, DeliveryStatementVersion::AlternativeDConjunctive) => {
                Ok(Self::PqAlternativeDConjunctive)
            }
            (ChainFormsIdentifier::Pq, DeliveryStatementVersion::ChainedSchnorr) => Err(
                ChainFormsDeclarationError::UnsupportedStatementFormForChain {
                    chain_forms,
                    statement_form,
                },
            ),
        }
    }
}

impl TryFrom<&str> for ChainDeliveryTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainDeliveryTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainDeliveryTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainDeliveryTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainPopTranscriptFormDescriptor {
    /// Complete ordered array of all `5` closed [`ChainPopTranscriptFormDescriptor`] variants.
    pub const ALL: [Self; 5] = [
        Self::EvmClassicalSchnorr,
        Self::EvmMlweT1ShortKey,
        Self::EvmAlternativeDDual,
        Self::PqMlweT1ShortKey,
        Self::PqAlternativeDDual,
    ];

    /// Total canonical lowercase snake-case spelling (`"pop_transcript_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmClassicalSchnorr => "pop_transcript_evm_classical_schnorr",
            Self::EvmMlweT1ShortKey => "pop_transcript_evm_mlwe_t1_short_key",
            Self::EvmAlternativeDDual => "pop_transcript_evm_alternative_d_dual",
            Self::PqMlweT1ShortKey => "pop_transcript_pq_mlwe_t1_short_key",
            Self::PqAlternativeDDual => "pop_transcript_pq_alternative_d_dual",
        }
    }

    /// Admits boundary text into [`ChainPopTranscriptFormDescriptor`].
    pub fn try_from_name(name: &str) -> ChainPopTranscriptFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::PopTranscriptForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmClassicalSchnorr => 1,
            Self::EvmMlweT1ShortKey => 2,
            Self::EvmAlternativeDDual => 3,
            Self::PqMlweT1ShortKey => 4,
            Self::PqAlternativeDDual => 5,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainPopTranscriptFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainPopTranscriptFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::PopTranscriptForm,
            wire_code,
        )
    }

    /// Projects the owning [`ChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::EvmClassicalSchnorr | Self::EvmMlweT1ShortKey | Self::EvmAlternativeDDual => {
                ChainFormsIdentifier::Evm
            }
            Self::PqMlweT1ShortKey | Self::PqAlternativeDDual => ChainFormsIdentifier::Pq,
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

    /// Checks whether `pop_form` is an admitted on-chain recipient PoP for this transcript form.
    #[must_use]
    pub const fn admits_pop_form(self, pop_form: PopStatementFormDescriptor) -> bool {
        match (self, pop_form) {
            (
                Self::EvmClassicalSchnorr,
                PopStatementFormDescriptor::SchnorrBls12_381Pop
                | PopStatementFormDescriptor::SchnorrBn254Pop,
            )
            | (
                Self::EvmMlweT1ShortKey | Self::PqMlweT1ShortKey,
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
                | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            )
            | (
                Self::EvmAlternativeDDual | Self::PqAlternativeDDual,
                PopStatementFormDescriptor::AlternativeDDualPop,
            ) => true,
            (
                Self::EvmClassicalSchnorr,
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
                | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop
                | PopStatementFormDescriptor::AlternativeDDualPop
                | PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
                | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            )
            | (
                Self::EvmMlweT1ShortKey | Self::PqMlweT1ShortKey,
                PopStatementFormDescriptor::SchnorrBls12_381Pop
                | PopStatementFormDescriptor::SchnorrBn254Pop
                | PopStatementFormDescriptor::AlternativeDDualPop
                | PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
                | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            )
            | (
                Self::EvmAlternativeDDual | Self::PqAlternativeDDual,
                PopStatementFormDescriptor::SchnorrBls12_381Pop
                | PopStatementFormDescriptor::SchnorrBn254Pop
                | PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
                | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop
                | PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
                | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            ) => false,
        }
    }

    /// Resolves the unique [`ChainPopTranscriptFormDescriptor`] for `(chain_forms, pop_form)`, refusing `Q17g` pairwise device-pairing PoPs and classical `Pq` PoPs.
    pub const fn resolve(
        chain_forms: ChainFormsIdentifier,
        pop_form: PopStatementFormDescriptor,
    ) -> ChainPopTranscriptFormResolveReturn {
        if !pop_form.envelope_algebra().is_recipient_delivery_algebra() {
            return Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form });
        }
        match (chain_forms, pop_form) {
            (
                ChainFormsIdentifier::Evm,
                PopStatementFormDescriptor::SchnorrBls12_381Pop
                | PopStatementFormDescriptor::SchnorrBn254Pop,
            ) => Ok(Self::EvmClassicalSchnorr),
            (
                ChainFormsIdentifier::Pq,
                PopStatementFormDescriptor::SchnorrBls12_381Pop
                | PopStatementFormDescriptor::SchnorrBn254Pop,
            ) => Err(ChainFormsDeclarationError::UnsupportedPopFormForChain {
                chain_forms,
                pop_form,
            }),
            (
                ChainFormsIdentifier::Evm,
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
                | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            ) => Ok(Self::EvmMlweT1ShortKey),
            (
                ChainFormsIdentifier::Pq,
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
                | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            ) => Ok(Self::PqMlweT1ShortKey),
            (ChainFormsIdentifier::Evm, PopStatementFormDescriptor::AlternativeDDualPop) => {
                Ok(Self::EvmAlternativeDDual)
            }
            (ChainFormsIdentifier::Pq, PopStatementFormDescriptor::AlternativeDDualPop) => {
                Ok(Self::PqAlternativeDDual)
            }
            (
                ChainFormsIdentifier::Evm | ChainFormsIdentifier::Pq,
                PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
                | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            ) => Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form }),
        }
    }
}

impl TryFrom<&str> for ChainPopTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainPopTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainPopTranscriptFormDescriptor {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainPopTranscriptFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
