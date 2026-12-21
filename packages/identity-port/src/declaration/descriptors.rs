//! Implementations of `ALL`, `name`, `try_from_name`, `TryFrom<&str>`, `wire_code`, `try_from_wire_code`, `TryFrom<u8>`, and closed projections for all three bounded form descriptors in [`super`].

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, DidVerificationMethodEncoding,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, DidAnchorRecordFormDescriptorAdmissionReturn,
    EscrowIdentityCommitmentFormDescriptor, EscrowIdentityCommitmentFormDescriptorAdmissionReturn,
    IdentityDeclarationDomain, PublisherAuthorityBindingFormDescriptor,
    PublisherAuthorityBindingFormDescriptorAdmissionReturn,
};
use super::interface_error::IdentityDeclarationError;

macro_rules! impl_wire_coded_descriptor {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of every closed form descriptor variant in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed form descriptor.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Boundary text admission mapping a canonical lowercase snake-case spelling to its owning form descriptor.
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

            /// Boundary wire-code admission mapping a declared nonzero `u8` wire code to its owning form descriptor.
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

impl_wire_coded_descriptor!(
    PublisherAuthorityBindingFormDescriptor,
    PublisherAuthorityBindingFormDescriptorAdmissionReturn,
    IdentityDeclarationDomain::PublisherAuthorityBindingForm,
    4,
    [
        (BaseEvmIdentityBinding, "base_evm_identity_binding", 1_u8),
        (ChainPqIdentityBinding, "chain_pq_identity_binding", 2_u8),
        (
            BaseEvmExplicitPublisher,
            "base_evm_explicit_publisher",
            3_u8
        ),
        (
            ChainPqExplicitPublisher,
            "chain_pq_explicit_publisher",
            4_u8
        ),
    ]
);

impl PublisherAuthorityBindingFormDescriptor {
    /// Projects the settlement chain-forms profile required by this binding form.
    #[must_use]
    pub const fn chain_forms(self) -> SuiteChainFormsIdentifier {
        match self {
            Self::BaseEvmIdentityBinding | Self::BaseEvmExplicitPublisher => {
                SuiteChainFormsIdentifier::Evm
            }
            Self::ChainPqIdentityBinding | Self::ChainPqExplicitPublisher => {
                SuiteChainFormsIdentifier::ChainPq
            }
        }
    }

    /// Projects the principal-width form descriptor required by this binding form.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::BaseEvmIdentityBinding | Self::BaseEvmExplicitPublisher => {
                PrincipalIdFormDescriptor::EvmBytes20
            }
            Self::ChainPqIdentityBinding | Self::ChainPqExplicitPublisher => {
                PrincipalIdFormDescriptor::ProtocolBytes64
            }
        }
    }

    /// Projects the deployment authority posture (`ExplicitPublisher` across all variants).
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::BaseEvmIdentityBinding
            | Self::ChainPqIdentityBinding
            | Self::BaseEvmExplicitPublisher
            | Self::ChainPqExplicitPublisher => DeploymentAuthorityPosture::ExplicitPublisher,
        }
    }

    /// Returns `true` when post-quantum or `P-384` hybrid handshake key commitments are mandatory (`ChainPq*`).
    #[must_use]
    pub const fn requires_post_quantum_or_hybrid_handshake(self) -> bool {
        match self {
            Self::ChainPqIdentityBinding | Self::ChainPqExplicitPublisher => true,
            Self::BaseEvmIdentityBinding | Self::BaseEvmExplicitPublisher => false,
        }
    }

    /// Returns `true` for explicit-publisher authority forms (`*ExplicitPublisher`) and `false` for `*IdentityBinding`.
    #[must_use]
    pub const fn is_explicit_publisher_binding(self) -> bool {
        match self {
            Self::BaseEvmExplicitPublisher | Self::ChainPqExplicitPublisher => true,
            Self::BaseEvmIdentityBinding | Self::ChainPqIdentityBinding => false,
        }
    }
}

impl_wire_coded_descriptor!(
    EscrowIdentityCommitmentFormDescriptor,
    EscrowIdentityCommitmentFormDescriptorAdmissionReturn,
    IdentityDeclarationDomain::EscrowIdentityCommitmentForm,
    3,
    [
        (InitialAssetEscrow, "initial_asset_escrow", 1_u8),
        (
            CoexistingEscrowDeployment,
            "coexisting_escrow_deployment",
            2_u8
        ),
        (
            AppendOnlyDeadRootReplacement,
            "append_only_dead_root_replacement",
            3_u8
        ),
    ]
);

impl EscrowIdentityCommitmentFormDescriptor {
    /// Projects the deployment authority posture (`FirstFinderEscrow` across all variants).
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::InitialAssetEscrow
            | Self::CoexistingEscrowDeployment
            | Self::AppendOnlyDeadRootReplacement => DeploymentAuthorityPosture::FirstFinderEscrow,
        }
    }

    /// Returns `true` solely on `AppendOnlyDeadRootReplacement` where a distinct non-zero `superseded_dead_root` is required.
    #[must_use]
    pub const fn requires_superseded_dead_root(self) -> bool {
        match self {
            Self::AppendOnlyDeadRootReplacement => true,
            Self::InitialAssetEscrow | Self::CoexistingEscrowDeployment => false,
        }
    }

    /// Enforces `PC-02`: zero-maintainer escrow forms never allow a maintainer commitment (`false` across all variants).
    #[must_use]
    pub const fn allows_maintainer_commitment(self) -> bool {
        match self {
            Self::InitialAssetEscrow
            | Self::CoexistingEscrowDeployment
            | Self::AppendOnlyDeadRootReplacement => false,
        }
    }

    /// Enforces `PC-02`: zero-maintainer escrow forms never grant finder publisher rights (`false` across all variants).
    #[must_use]
    pub const fn grants_finder_publisher_rights(self) -> bool {
        match self {
            Self::InitialAssetEscrow
            | Self::CoexistingEscrowDeployment
            | Self::AppendOnlyDeadRootReplacement => false,
        }
    }
}

impl_wire_coded_descriptor!(
    DidAnchorRecordFormDescriptor,
    DidAnchorRecordFormDescriptorAdmissionReturn,
    IdentityDeclarationDomain::DidAnchorRecordForm,
    6,
    [
        (BaseEvmOnChainDigest, "base_evm_on_chain_digest", 1_u8),
        (ChainPqOnChainDigest, "chain_pq_on_chain_digest", 2_u8),
        (BaseEvmRfc9964Akp, "base_evm_rfc9964_akp", 3_u8),
        (ChainPqRfc9964Akp, "chain_pq_rfc9964_akp", 4_u8),
        (BaseEvmMultikey, "base_evm_multikey", 5_u8),
        (ChainPqMultikey, "chain_pq_multikey", 6_u8),
    ]
);

impl DidAnchorRecordFormDescriptor {
    /// Projects the settlement chain-forms profile required by this DID anchor record form.
    #[must_use]
    pub const fn chain_forms(self) -> SuiteChainFormsIdentifier {
        match self {
            Self::BaseEvmOnChainDigest | Self::BaseEvmRfc9964Akp | Self::BaseEvmMultikey => {
                SuiteChainFormsIdentifier::Evm
            }
            Self::ChainPqOnChainDigest | Self::ChainPqRfc9964Akp | Self::ChainPqMultikey => {
                SuiteChainFormsIdentifier::ChainPq
            }
        }
    }

    /// Projects the principal-width form descriptor required by this DID anchor record form.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::BaseEvmOnChainDigest | Self::BaseEvmRfc9964Akp | Self::BaseEvmMultikey => {
                PrincipalIdFormDescriptor::EvmBytes20
            }
            Self::ChainPqOnChainDigest | Self::ChainPqRfc9964Akp | Self::ChainPqMultikey => {
                PrincipalIdFormDescriptor::ProtocolBytes64
            }
        }
    }

    /// Projects the embedded [`DidDocumentAnchorFormDescriptor`] required by this DID anchor record form.
    #[must_use]
    pub const fn did_document_anchor_form(self) -> DidDocumentAnchorFormDescriptor {
        match self {
            Self::BaseEvmOnChainDigest | Self::ChainPqOnChainDigest => {
                DidDocumentAnchorFormDescriptor::OnChainJcsDigest
            }
            Self::BaseEvmRfc9964Akp | Self::ChainPqRfc9964Akp => {
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile
            }
            Self::BaseEvmMultikey | Self::ChainPqMultikey => {
                DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument
            }
        }
    }

    /// Projects the verification-method public-key encoding (`None` for compact on-chain JCS digest forms).
    #[must_use]
    pub const fn verification_method_encoding(self) -> Option<DidVerificationMethodEncoding> {
        match self {
            Self::BaseEvmOnChainDigest | Self::ChainPqOnChainDigest => None,
            Self::BaseEvmRfc9964Akp | Self::ChainPqRfc9964Akp => {
                Some(DidVerificationMethodEncoding::JsonWebKeyAkp)
            }
            Self::BaseEvmMultikey | Self::ChainPqMultikey => {
                Some(DidVerificationMethodEncoding::Multikey)
            }
        }
    }

    /// Total constructor mapping any `(SuiteChainFormsIdentifier, DidDocumentAnchorFormDescriptor)` pair to its exact closed [`DidAnchorRecordFormDescriptor`].
    #[must_use]
    pub const fn from_chain_and_did_form(
        chain_forms: SuiteChainFormsIdentifier,
        did_form: DidDocumentAnchorFormDescriptor,
    ) -> Self {
        match (chain_forms, did_form) {
            (SuiteChainFormsIdentifier::Evm, DidDocumentAnchorFormDescriptor::OnChainJcsDigest) => {
                Self::BaseEvmOnChainDigest
            }
            (
                SuiteChainFormsIdentifier::ChainPq,
                DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            ) => Self::ChainPqOnChainDigest,
            (
                SuiteChainFormsIdentifier::Evm,
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            ) => Self::BaseEvmRfc9964Akp,
            (
                SuiteChainFormsIdentifier::ChainPq,
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            ) => Self::ChainPqRfc9964Akp,
            (
                SuiteChainFormsIdentifier::Evm,
                DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
            ) => Self::BaseEvmMultikey,
            (
                SuiteChainFormsIdentifier::ChainPq,
                DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
            ) => Self::ChainPqMultikey,
        }
    }
}
