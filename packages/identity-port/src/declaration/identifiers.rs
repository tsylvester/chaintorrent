//! Implementations of `ALL`, `name`, `try_from_name`, `TryFrom<&str>`, `wire_code`, `try_from_wire_code`, `TryFrom<u8>`, and capability-layer projections for all ten closed identifier enums in [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use super::interface::{
    IdentityCapabilityLayer, IdentityCapabilityLayerAdmissionReturn, IdentityDeclarationDomain,
    IdentityDeclarationDomainAdmissionReturn, IdentityDeclarationSetKind,
    IdentityDeclarationSetKindAdmissionReturn, IdentityEncodingVersion,
    IdentityEncodingVersionAdmissionReturn, IdentityFinalityMode,
    IdentityFinalityModeAdmissionReturn, IdentityIdentifier, IdentityIdentifierAdmissionReturn,
    IdentityOperationKind, IdentityOperationKindAdmissionReturn, IdentityOutputProperty,
    IdentityOutputPropertyAdmissionReturn, IdentitySlotIdentifier,
    IdentitySlotIdentifierAdmissionReturn, IdentitySlotRelation,
    IdentitySlotRelationAdmissionReturn,
};
use super::interface_error::IdentityDeclarationError;

macro_rules! impl_wire_coded_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of every closed variant in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Boundary text admission mapping a canonical lowercase snake-case spelling to its owning variant.
            pub fn try_from_name(name: &str) -> $ret {
                for &candidate in &Self::ALL {
                    if candidate.name() == name {
                        return Ok(candidate);
                    }
                }
                Err(IdentityDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Distinct nonzero `u8` wire discriminant (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Boundary wire-code admission mapping a declared nonzero `u8` wire code to its owning variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                match wire_code {
                    $( $code => Ok(Self::$variant), )+
                    _ => Err(IdentityDeclarationError::UnknownWireCode {
                        domain: $domain,
                        wire_code,
                    }),
                }
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IdentityDeclarationError;

            fn try_from(name: &str) -> $ret {
                Self::try_from_name(name)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = IdentityDeclarationError;

            fn try_from(wire_code: u8) -> $ret {
                Self::try_from_wire_code(wire_code)
            }
        }
    };
}

impl_wire_coded_identifier!(
    IdentityDeclarationDomain,
    IdentityDeclarationDomainAdmissionReturn,
    IdentityDeclarationDomain::Domain,
    13,
    [
        (Domain, "domain", 1_u8),
        (DeclarationSetKind, "declaration_set_kind", 2_u8),
        (EncodingVersion, "encoding_version", 3_u8),
        (MemberIdentifier, "member_identifier", 4_u8),
        (OperationKind, "operation_kind", 5_u8),
        (CapabilityLayer, "capability_layer", 6_u8),
        (SlotIdentifier, "slot_identifier", 7_u8),
        (SlotRelation, "slot_relation", 8_u8),
        (OutputProperty, "output_property", 9_u8),
        (FinalityMode, "finality_mode", 10_u8),
        (
            PublisherAuthorityBindingForm,
            "publisher_authority_binding_form",
            11_u8
        ),
        (
            EscrowIdentityCommitmentForm,
            "escrow_identity_commitment_form",
            12_u8
        ),
        (DidAnchorRecordForm, "did_anchor_record_form", 13_u8),
    ]
);

impl_wire_coded_identifier!(
    IdentityDeclarationSetKind,
    IdentityDeclarationSetKindAdmissionReturn,
    IdentityDeclarationDomain::DeclarationSetKind,
    13,
    [
        (SupportedOperations, "supported_operations", 1_u8),
        (AcceptedChainForms, "accepted_chain_forms", 2_u8),
        (AcceptedPrincipalForms, "accepted_principal_forms", 3_u8),
        (
            AcceptedPublisherBindingForms,
            "accepted_publisher_binding_forms",
            4_u8
        ),
        (AcceptedHandshakeForms, "accepted_handshake_forms", 5_u8),
        (AcceptedPqAnchorForms, "accepted_pq_anchor_forms", 6_u8),
        (AcceptedDidAnchorForms, "accepted_did_anchor_forms", 7_u8),
        (
            AcceptedEnvelopePublicKeyForms,
            "accepted_envelope_public_key_forms",
            8_u8
        ),
        (
            AcceptedPopStatementForms,
            "accepted_pop_statement_forms",
            9_u8
        ),
        (
            AcceptedReplayKeyingModes,
            "accepted_replay_keying_modes",
            10_u8
        ),
        (AcceptedEscrowForms, "accepted_escrow_forms", 11_u8),
        (
            AcceptedUpstreamAttestationPresences,
            "accepted_upstream_attestation_presences",
            12_u8
        ),
        (RequiredSlotRelations, "required_slot_relations", 13_u8),
    ]
);

impl_wire_coded_identifier!(
    IdentityEncodingVersion,
    IdentityEncodingVersionAdmissionReturn,
    IdentityDeclarationDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_wire_coded_identifier!(
    IdentityIdentifier,
    IdentityIdentifierAdmissionReturn,
    IdentityDeclarationDomain::MemberIdentifier,
    2,
    [
        (PublisherAuthority, "publisher_authority", 1_u8),
        (Escrow, "escrow", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    IdentityOperationKind,
    IdentityOperationKindAdmissionReturn,
    IdentityDeclarationDomain::OperationKind,
    4,
    [
        (BindPublisherAuthority, "bind_publisher_authority", 1_u8),
        (
            CommitZeroMaintainerEscrow,
            "commit_zero_maintainer_escrow",
            2_u8
        ),
        (ConstructDidAnchor, "construct_did_anchor", 3_u8),
        (VerifyDidAnchor, "verify_did_anchor", 4_u8),
    ]
);

impl_wire_coded_identifier!(
    IdentityCapabilityLayer,
    IdentityCapabilityLayerAdmissionReturn,
    IdentityDeclarationDomain::CapabilityLayer,
    7,
    [
        (PrincipalAccount, "principal_account", 1_u8),
        (ChainSigning, "chain_signing", 2_u8),
        (HandshakeSigning, "handshake_signing", 3_u8),
        (PostQuantumAnchor, "post_quantum_anchor", 4_u8),
        (RecipientEnvelopeKey, "recipient_envelope_key", 5_u8),
        (KeyCustody, "key_custody", 6_u8),
        (AccountRecovery, "account_recovery", 7_u8),
    ]
);

impl IdentityCapabilityLayer {
    /// Secret material classification for this capability layer (`None` for public `PrincipalAccount`).
    #[must_use]
    pub const fn secret_material_kind(self) -> Option<SecretMaterialKind> {
        match self {
            Self::PrincipalAccount => None,
            Self::ChainSigning | Self::HandshakeSigning => {
                Some(SecretMaterialKind::IdentitySigningKey)
            }
            Self::PostQuantumAnchor => Some(SecretMaterialKind::PostQuantumAnchorKey),
            Self::RecipientEnvelopeKey => Some(SecretMaterialKind::RecipientEnvelopeSecret),
            Self::KeyCustody => Some(SecretMaterialKind::WrappingKey),
            Self::AccountRecovery => Some(SecretMaterialKind::HolderSeed),
        }
    }

    /// Persistence custody class delegating to [`SecretMaterialKind::custody_class`], proving every secret-bearing identity layer is `CustodyProtected`.
    #[must_use]
    pub const fn custody_class(self) -> Option<SecretCustodyClass> {
        match self.secret_material_kind() {
            Some(kind) => Some(kind.custody_class()),
            None => None,
        }
    }

    /// Returns `true` for every pair of distinct `IW-01` capability layers (`self != other`).
    #[must_use]
    pub const fn admits_distinct_key_from(self, other: Self) -> bool {
        self.wire_code() != other.wire_code()
    }

    /// Returns `true` whenever `RecipientEnvelopeKey` is paired with `ChainSigning`, `HandshakeSigning`, or `PostQuantumAnchor`.
    #[must_use]
    pub const fn forbids_key_reuse_with(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::RecipientEnvelopeKey,
                Self::ChainSigning | Self::HandshakeSigning | Self::PostQuantumAnchor,
            )
            | (
                Self::ChainSigning | Self::HandshakeSigning | Self::PostQuantumAnchor,
                Self::RecipientEnvelopeKey,
            ) => true,
            (
                Self::PrincipalAccount
                | Self::ChainSigning
                | Self::HandshakeSigning
                | Self::PostQuantumAnchor
                | Self::RecipientEnvelopeKey
                | Self::KeyCustody
                | Self::AccountRecovery,
                Self::PrincipalAccount
                | Self::ChainSigning
                | Self::HandshakeSigning
                | Self::PostQuantumAnchor
                | Self::RecipientEnvelopeKey
                | Self::KeyCustody
                | Self::AccountRecovery,
            ) => false,
        }
    }
}

impl_wire_coded_identifier!(
    IdentitySlotIdentifier,
    IdentitySlotIdentifierAdmissionReturn,
    IdentityDeclarationDomain::SlotIdentifier,
    9,
    [
        (Principal, "principal", 1_u8),
        (HandshakeCommitment, "handshake_commitment", 2_u8),
        (PostQuantumAnchor, "post_quantum_anchor", 3_u8),
        (EnvelopePublicKey, "envelope_public_key", 4_u8),
        (PopStatement, "pop_statement", 5_u8),
        (DidDocument, "did_document", 6_u8),
        (Deployment, "deployment", 7_u8),
        (EscrowParameterSet, "escrow_parameter_set", 8_u8),
        (UpstreamAttestation, "upstream_attestation", 9_u8),
    ]
);

impl_wire_coded_identifier!(
    IdentitySlotRelation,
    IdentitySlotRelationAdmissionReturn,
    IdentityDeclarationDomain::SlotRelation,
    5,
    [
        (
            ChainFormsMatchesPrincipalWidth,
            "chain_forms_matches_principal_width",
            1_u8
        ),
        (
            EnvelopeKeyMatchesPopAlgebra,
            "envelope_key_matches_pop_algebra",
            2_u8
        ),
        (
            DistinctCapabilityLayersBound,
            "distinct_capability_layers_bound",
            3_u8
        ),
        (
            DidProfileForbidsPrivateKeyAndMixedMethods,
            "did_profile_forbids_private_key_and_mixed_methods",
            4_u8
        ),
        (
            EscrowForbidsMaintainerCommitmentAndFinderRights,
            "escrow_forbids_maintainer_commitment_and_finder_rights",
            5_u8
        ),
    ]
);

impl_wire_coded_identifier!(
    IdentityOutputProperty,
    IdentityOutputPropertyAdmissionReturn,
    IdentityDeclarationDomain::OutputProperty,
    8,
    [
        (BoundPrincipal, "bound_principal", 1_u8),
        (HandshakeBinding, "handshake_binding", 2_u8),
        (PostQuantumAnchor, "post_quantum_anchor", 3_u8),
        (DidProfile, "did_profile", 4_u8),
        (RecipientEnvelope, "recipient_envelope", 5_u8),
        (EscrowDeployment, "escrow_deployment", 6_u8),
        (EscrowParameterSet, "escrow_parameter_set", 7_u8),
        (UpstreamAttestation, "upstream_attestation", 8_u8),
    ]
);

impl_wire_coded_identifier!(
    IdentityFinalityMode,
    IdentityFinalityModeAdmissionReturn,
    IdentityDeclarationDomain::FinalityMode,
    1,
    [(NonIrreversible, "non_irreversible", 1_u8)]
);
