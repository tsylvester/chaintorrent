//! Closed domain, encoding-version, member-selection, word-layout, statement-kind, and operation-kind identifier implementations for [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ChainFormsDomain, ChainFormsDomainAdmissionReturn, ChainFormsEncodingVersion,
    ChainFormsEncodingVersionAdmissionReturn, ChainFormsIdentifier,
    ChainFormsIdentifierAdmissionReturn, ChainIdentityFormDescriptor,
    ChainIntentTranscriptFormDescriptor, ChainWordLayout, InternalAdmissionReturn,
};
use super::interface_error::ChainFormsDeclarationError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ChainFormsDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(ChainFormsDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: ChainFormsDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(ChainFormsDeclarationError::UnknownWireCode { domain, wire_code })
}

impl ChainFormsDomain {
    /// Complete ordered array of all `11` closed [`ChainFormsDomain`] variants.
    pub const ALL: [Self; 11] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::MemberIdentifier,
        Self::WordLayout,
        Self::IdentityForm,
        Self::StatementTranscriptKind,
        Self::DeliveryTranscriptForm,
        Self::PopTranscriptForm,
        Self::StatementTranscriptForm,
        Self::IntentTranscriptForm,
        Self::OperationKind,
    ];

    /// Total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::MemberIdentifier => "chain_forms_identifier",
            Self::WordLayout => "chain_word_layout",
            Self::IdentityForm => "chain_identity_form",
            Self::StatementTranscriptKind => "statement_transcript_kind",
            Self::DeliveryTranscriptForm => "chain_delivery_transcript_form",
            Self::PopTranscriptForm => "chain_pop_transcript_form",
            Self::StatementTranscriptForm => "chain_statement_transcript_form",
            Self::IntentTranscriptForm => "chain_intent_transcript_form",
            Self::OperationKind => "chain_forms_operation_kind",
        }
    }

    /// Admits boundary text into [`ChainFormsDomain`].
    pub fn try_from_name(name: &str) -> ChainFormsDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=11_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::MemberIdentifier => 3,
            Self::WordLayout => 4,
            Self::IdentityForm => 5,
            Self::StatementTranscriptKind => 6,
            Self::DeliveryTranscriptForm => 7,
            Self::PopTranscriptForm => 8,
            Self::StatementTranscriptForm => 9,
            Self::IntentTranscriptForm => 10,
            Self::OperationKind => 11,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for ChainFormsDomain {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainFormsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsDomain {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainFormsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsEncodingVersion {
    /// Complete ordered array of all closed [`ChainFormsEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into [`ChainFormsEncodingVersion`].
    pub fn try_from_name(name: &str) -> ChainFormsEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsEncodingVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsEncodingVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ChainFormsEncodingVersion {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainFormsEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsEncodingVersion {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainFormsEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsIdentifier {
    /// Complete ordered array of both closed [`ChainFormsIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Evm, Self::Pq];

    /// Total canonical lowercase snake-case spelling (`"evm"` or `"pq"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Evm => "evm",
            Self::Pq => "pq",
        }
    }

    /// Admits boundary text into [`ChainFormsIdentifier`].
    pub fn try_from_name(name: &str) -> ChainFormsIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsDomain::MemberIdentifier,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Evm => 1,
            Self::Pq => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsDomain::MemberIdentifier,
            wire_code,
        )
    }

    /// Bijective projection onto [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn to_suite_chain_forms(self) -> SuiteChainFormsIdentifier {
        match self {
            Self::Evm => SuiteChainFormsIdentifier::Evm,
            Self::Pq => SuiteChainFormsIdentifier::ChainPq,
        }
    }

    /// Bijective conversion from [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn from_suite_chain_forms(suite_id: SuiteChainFormsIdentifier) -> Self {
        match suite_id {
            SuiteChainFormsIdentifier::Evm => Self::Evm,
            SuiteChainFormsIdentifier::ChainPq => Self::Pq,
        }
    }

    /// Projects the canonical [`ChainWordLayout`] (`EvmWords256` `32` B vs `PqWords512` `64` B, `BS33`).
    #[must_use]
    pub const fn word_layout(self) -> ChainWordLayout {
        match self {
            Self::Evm => ChainWordLayout::EvmWords256,
            Self::Pq => ChainWordLayout::PqWords512,
        }
    }

    /// Projects the account derivation [`ChainIdentityFormDescriptor`].
    #[must_use]
    pub const fn identity_form(self) -> ChainIdentityFormDescriptor {
        match self {
            Self::Evm => ChainIdentityFormDescriptor::EvmBytes20,
            Self::Pq => ChainIdentityFormDescriptor::PqBytes64Native,
        }
    }

    /// Projects the principal addressing [`PrincipalIdFormDescriptor`] (`20` B vs `64` B, `LC04`).
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::Evm => PrincipalIdFormDescriptor::EvmBytes20,
            Self::Pq => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the entitlement addressing [`EntitlementIdFormDescriptor`] (`32` B vs `64` B, `LC04`).
    #[must_use]
    pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor {
        match self {
            Self::Evm => EntitlementIdFormDescriptor::EvmUint256,
            Self::Pq => EntitlementIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::Evm => Caip2ChainNamespace::Eip155,
            Self::Pq => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Projects the target [`SignedIntentFormDescriptor`] (`EvmEip712` vs `PqNativeMlDsa87`).
    #[must_use]
    pub const fn signed_intent_form(self) -> SignedIntentFormDescriptor {
        match self {
            Self::Evm => SignedIntentFormDescriptor::EvmEip712,
            Self::Pq => SignedIntentFormDescriptor::PqNativeMlDsa87,
        }
    }

    /// Projects the unsigned [`ChainIntentTranscriptFormDescriptor`] (`EvmEip712` vs `PqMlDsa87`).
    #[must_use]
    pub const fn intent_transcript_form(self) -> ChainIntentTranscriptFormDescriptor {
        match self {
            Self::Evm => ChainIntentTranscriptFormDescriptor::EvmEip712,
            Self::Pq => ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        }
    }

    /// Projects the claim-voucher form ([`ClaimVoucherFormDescriptor::BaseDualSigned`] vs [`ClaimVoucherFormDescriptor::PqPureMlDsa87`]).
    #[must_use]
    pub const fn claim_voucher_form(self) -> ClaimVoucherFormDescriptor {
        match self {
            Self::Evm => ClaimVoucherFormDescriptor::BaseDualSigned,
            Self::Pq => ClaimVoucherFormDescriptor::PqPureMlDsa87,
        }
    }

    /// Checks whether `capability_choice` is admitted on this chain-forms member (`CR-09`).
    #[must_use]
    pub const fn admits_capability_choice(
        self,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        match self {
            Self::Evm => match capability_choice {
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::Bn254
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381
                | AlgebraicCapabilityChoice::ModuleLweCat3 => true,
            },
            Self::Pq => {
                SuiteChainFormsIdentifier::ChainPq.admits_capability_choice(capability_choice)
            }
        }
    }

    /// Checks whether `statement_form` is admitted on this chain-forms member, refusing `ClassicalPairingLaunch` on `Pq`.
    #[must_use]
    pub const fn admits_compatibility_statement_form(
        self,
        statement_form: CompatibilityStatementFormDescriptor,
    ) -> bool {
        match (self, statement_form) {
            (
                Self::Evm,
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice
                | CompatibilityStatementFormDescriptor::HybridDualCombiner
                | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            )
            | (
                Self::Pq,
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice
                | CompatibilityStatementFormDescriptor::HybridDualCombiner,
            ) => true,
            (Self::Pq, CompatibilityStatementFormDescriptor::ClassicalPairingLaunch) => false,
        }
    }

    /// Enforces `ML-DSA-87`-only authority on `Chain_PQ` and on `RotatePqKeyCommitment` across both chains, while admitting all `8` device-registry schemes on non-rotation `Evm` intents (`LC-13`, `BS32`, `X33`).
    #[must_use]
    pub const fn admits_intent_signer_scheme(
        self,
        scheme_id: SignatureSchemeId,
        action_kind: IntentActionKind,
    ) -> bool {
        match (self, action_kind) {
            (
                Self::Pq,
                IntentActionKind::BindHandshakeKey
                | IntentActionKind::RotatePqKeyCommitment
                | IntentActionKind::AdmitDevice
                | IntentActionKind::RescopeDevice
                | IntentActionKind::RevokeDevice
                | IntentActionKind::RegisterEnvelopeKeys
                | IntentActionKind::RequestGrants
                | IntentActionKind::WithdrawGrantRequests
                | IntentActionKind::Grant
                | IntentActionKind::Mint
                | IntentActionKind::Lock
                | IntentActionKind::Deliver
                | IntentActionKind::WithdrawLapsedLock
                | IntentActionKind::Replace
                | IntentActionKind::RegisterAsset
                | IntentActionKind::RegisterDeployment
                | IntentActionKind::AddSidecar
                | IntentActionKind::RegisterParameterSet
                | IntentActionKind::RetireParameterSet
                | IntentActionKind::RegisterEscrow
                | IntentActionKind::ClaimEscrow
                | IntentActionKind::TransferAuthority
                | IntentActionKind::RotateSourceKey
                | IntentActionKind::RevokeSourceKey
                | IntentActionKind::RotateVerifierKey
                | IntentActionKind::RevokeVerifierKey,
            )
            | (Self::Evm, IntentActionKind::RotatePqKeyCommitment) => {
                scheme_id.has_pq_rotation_and_migration_authority()
            }
            (
                Self::Evm,
                IntentActionKind::BindHandshakeKey
                | IntentActionKind::AdmitDevice
                | IntentActionKind::RescopeDevice
                | IntentActionKind::RevokeDevice
                | IntentActionKind::RegisterEnvelopeKeys
                | IntentActionKind::RequestGrants
                | IntentActionKind::WithdrawGrantRequests
                | IntentActionKind::Grant
                | IntentActionKind::Mint
                | IntentActionKind::Lock
                | IntentActionKind::Deliver
                | IntentActionKind::WithdrawLapsedLock
                | IntentActionKind::Replace
                | IntentActionKind::RegisterAsset
                | IntentActionKind::RegisterDeployment
                | IntentActionKind::AddSidecar
                | IntentActionKind::RegisterParameterSet
                | IntentActionKind::RetireParameterSet
                | IntentActionKind::RegisterEscrow
                | IntentActionKind::ClaimEscrow
                | IntentActionKind::TransferAuthority
                | IntentActionKind::RotateSourceKey
                | IntentActionKind::RevokeSourceKey
                | IntentActionKind::RotateVerifierKey
                | IntentActionKind::RevokeVerifierKey,
            ) => match scheme_id {
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => true,
            },
        }
    }
}

impl TryFrom<&str> for ChainFormsIdentifier {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: &str) -> ChainFormsIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsIdentifier {
    type Error = ChainFormsDeclarationError;

    fn try_from(value: u8) -> ChainFormsIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
