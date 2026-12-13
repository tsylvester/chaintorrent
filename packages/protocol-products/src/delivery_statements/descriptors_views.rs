//! Typed form-descriptor and metadata projections on [`DeliveryStatementView`] and [`DeliveryProofView`].

use crate::credential_forms::{CredentialForm, IdentityScope};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use super::interface_products::{
    DeliveryProofView, DeliveryStatementCommonContext, DeliveryStatementView,
};

impl DeliveryStatementView {
    /// Projects the closed [`DeliveryStatementFormDescriptor`] owned by this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeliveryStatementFormDescriptor {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
            }
            Self::ChainedSchnorrBls12_381AssetTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
            }
            Self::ChainedSchnorrBls12_381EntitlementMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint
            }
            Self::ChainedSchnorrBls12_381EntitlementTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
            }
            Self::ChainedSchnorrBn254AssetMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
            }
            Self::ChainedSchnorrBn254AssetTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
            }
            Self::ChainedSchnorrBn254EntitlementMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint
            }
            Self::ChainedSchnorrBn254EntitlementTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer
            }
            Self::UnchainedLnp22RegimeBAsset(_) => {
                DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset
            }
            Self::UnchainedLnp22RegimeAAsset(_) => {
                DeliveryStatementFormDescriptor::UnchainedLnp22RegimeAAsset
            }
            Self::AlternativeDConjunctiveRegimeBMint(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
            }
            Self::AlternativeDConjunctiveRegimeBTransfer(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            }
            Self::AlternativeDConjunctiveRegimeAMint(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint
            }
            Self::AlternativeDConjunctiveRegimeATransfer(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer
            }
        }
    }

    /// Projects [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.form_descriptor().statement_version()
    }

    /// Projects [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.form_descriptor().verifier_form()
    }

    /// Projects [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.form_descriptor().credential_form()
    }

    /// Projects [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.form_descriptor().identity_scope()
    }

    /// Projects [`DeliveryPurpose`] from `self.common()`.
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        self.common().purpose
    }

    /// Borrows the `22`-field [`DeliveryStatementCommonContext`].
    #[must_use]
    pub const fn common(&self) -> &DeliveryStatementCommonContext {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint(m)
            | Self::ChainedSchnorrBls12_381EntitlementMint(m)
            | Self::ChainedSchnorrBn254AssetMint(m)
            | Self::ChainedSchnorrBn254EntitlementMint(m) => &m.common,
            Self::ChainedSchnorrBls12_381AssetTransfer(m)
            | Self::ChainedSchnorrBls12_381EntitlementTransfer(m)
            | Self::ChainedSchnorrBn254AssetTransfer(m)
            | Self::ChainedSchnorrBn254EntitlementTransfer(m) => &m.common,
            Self::UnchainedLnp22RegimeBAsset(m) | Self::UnchainedLnp22RegimeAAsset(m) => &m.common,
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => &m.common,
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => &m.common,
        }
    }

    /// Projects `Some(shared_t3_context_digest)` on `AlternativeDConjunctive*` forms and `None` otherwise.
    #[must_use]
    pub const fn shared_t3_context_digest(&self) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
        match self {
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => Some(m.shared_t3_context_digest),
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => Some(m.shared_t3_context_digest),
            _ => None,
        }
    }
}

impl DeliveryProofView {
    /// Projects the closed [`DeliveryProofFormDescriptor`] owned by this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeliveryProofFormDescriptor {
        match self {
            Self::SchnorrG2DirectMint(_) => DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            Self::SchnorrG2DirectTransfer(_) => {
                DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
            }
            Self::SchnorrBn254G2FirstMessageMint(_) => {
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
            }
            Self::SchnorrBn254G2FirstMessageTransfer(_) => {
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
            }
            Self::Lnp22VeRegimeB(_) => DeliveryProofFormDescriptor::Lnp22VeRegimeB,
            Self::Lnp22VeRegimeA(_) => DeliveryProofFormDescriptor::Lnp22VeRegimeA,
            Self::AlternativeDConjunctiveRegimeBMint(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
            }
            Self::AlternativeDConjunctiveRegimeBTransfer(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            }
            Self::AlternativeDConjunctiveRegimeAMint(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
            }
            Self::AlternativeDConjunctiveRegimeATransfer(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
            }
        }
    }

    /// Projects [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.form_descriptor().statement_version()
    }

    /// Projects [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.form_descriptor().verifier_form()
    }

    /// Projects [`DeliveryPurpose`].
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        match self {
            Self::SchnorrG2DirectMint(m) => m.purpose,
            Self::SchnorrG2DirectTransfer(m) => m.purpose,
            Self::SchnorrBn254G2FirstMessageMint(m) => m.purpose,
            Self::SchnorrBn254G2FirstMessageTransfer(m) => m.purpose,
            Self::Lnp22VeRegimeB(m) | Self::Lnp22VeRegimeA(m) => m.purpose,
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => m.purpose,
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => m.purpose,
        }
    }

    /// Projects `Some(shared_t3_context_digest)` on `AlternativeDConjunctive*` forms and `None` otherwise.
    #[must_use]
    pub const fn shared_t3_context_digest(&self) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
        match self {
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => Some(m.shared_t3_context_digest),
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => Some(m.shared_t3_context_digest),
            _ => None,
        }
    }
}
