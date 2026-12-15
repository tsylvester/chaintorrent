//! [`PayloadCipherIv`] constructor and projections, auxiliary view projections, and [`CompatibilityStatementView`] projections for [`super`].

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, IdentityScope};
use crate::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::CommitmentSchemeId;
use crate::piece_geometry::CounterLayout;

use super::interface::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, AdvisoryBacklinkPresence,
    CompatibilityStatementFormDescriptor, SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier,
    SuiteKdfIdentifier, UpstreamAttestationPresence,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_products::{
    CompatibilityStatementCommonContext, CompatibilityStatementView, HashCardAdvisoryBacklinkView,
    HashCardUpstreamAttestationView, PairingCollaboratorBindingView, PayloadCipherIv,
    PayloadCipherIvConstructorParams, PayloadCipherIvRepr, PayloadCipherIvTryNewReturn,
};

impl PayloadCipherIv {
    /// Validates non-zero `8`-byte (`SixtyFourIvSixtyFour`) or `12`-byte (`NinetySixIvThirtyTwo`) initialization vector width and content (`CR-06@v2`, `XA-01@v2`).
    pub fn try_new(params: PayloadCipherIvConstructorParams<'_>) -> PayloadCipherIvTryNewReturn {
        let expected_bytes = match params.counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => usize::from(params.counter_layout.iv_bits())
                .checked_div(8)
                .unwrap_or(AES_CTR_64_IV_BYTES),
            CounterLayout::NinetySixIvThirtyTwo => usize::from(params.counter_layout.iv_bits())
                .checked_div(8)
                .unwrap_or(AES_CTR_96_IV_BYTES),
        };
        if params.bytes.len() != expected_bytes {
            return Err(CompatibilitySuiteError::InvalidInitializationVectorLength {
                counter_layout: params.counter_layout,
                expected_bytes,
                actual_bytes: params.bytes.len(),
            });
        }
        if params.bytes.iter().all(|&byte| byte == 0) {
            return Err(CompatibilitySuiteError::ZeroInitializationVector);
        }
        let repr = match params.counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => {
                let mut arr = [0_u8; AES_CTR_64_IV_BYTES];
                arr.copy_from_slice(params.bytes);
                PayloadCipherIvRepr::AesCtr64(arr)
            }
            CounterLayout::NinetySixIvThirtyTwo => {
                let mut arr = [0_u8; AES_CTR_96_IV_BYTES];
                arr.copy_from_slice(params.bytes);
                PayloadCipherIvRepr::AesCtr96(arr)
            }
        };
        Ok(Self { repr })
    }

    /// Projects the validated [`CounterLayout`] governing this IV.
    #[must_use]
    pub const fn counter_layout(&self) -> CounterLayout {
        match self.repr {
            PayloadCipherIvRepr::AesCtr64(_) => CounterLayout::SixtyFourIvSixtyFour,
            PayloadCipherIvRepr::AesCtr96(_) => CounterLayout::NinetySixIvThirtyTwo,
        }
    }

    /// Borrows the validated `8`-byte or `12`-byte IV slice without allocation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match &self.repr {
            PayloadCipherIvRepr::AesCtr64(arr) => arr,
            PayloadCipherIvRepr::AesCtr96(arr) => arr,
        }
    }
}

impl HashCardUpstreamAttestationView {
    /// Projects the closed [`UpstreamAttestationPresence`] tag for this attestation view.
    #[must_use]
    pub const fn presence(&self) -> UpstreamAttestationPresence {
        match self {
            Self::RecordedAbsence => UpstreamAttestationPresence::RecordedAbsence,
            Self::SignedSourceStatement(_) => UpstreamAttestationPresence::SignedSourceStatement,
        }
    }
}

impl HashCardAdvisoryBacklinkView {
    /// Projects the closed [`AdvisoryBacklinkPresence`] tag for this advisory backlink view.
    #[must_use]
    pub const fn presence(&self) -> AdvisoryBacklinkPresence {
        match self {
            Self::Unanchored => AdvisoryBacklinkPresence::Unanchored,
            Self::Anchored { .. } => AdvisoryBacklinkPresence::Anchored,
        }
    }

    /// Projects the `64`-byte wire representation (`[0_u8; 64]` when `Unanchored`).
    #[must_use]
    pub const fn wire_root_bytes(&self) -> [u8; BYTES64_IDENTIFIER_BYTES] {
        match self {
            Self::Unanchored => [0_u8; BYTES64_IDENTIFIER_BYTES],
            Self::Anchored { advisory_root } => *advisory_root,
        }
    }
}

impl CompatibilityStatementView {
    /// Projects the closed [`CompatibilityStatementFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> CompatibilityStatementFormDescriptor {
        match self {
            Self::PurePostQuantumLattice(_) => {
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice
            }
            Self::HybridDualCombiner(_) => CompatibilityStatementFormDescriptor::HybridDualCombiner,
            Self::ClassicalPairingLaunch(_) => {
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
            }
        }
    }

    /// Borrows the `15`-field [`CompatibilityStatementCommonContext`].
    #[must_use]
    pub const fn common(&self) -> &CompatibilityStatementCommonContext {
        match self {
            Self::PurePostQuantumLattice(inner) => &inner.common,
            Self::HybridDualCombiner(inner) | Self::ClassicalPairingLaunch(inner) => &inner.common,
        }
    }

    /// Borrows the statement's [`CompatibilitySuiteId`].
    #[must_use]
    pub const fn suite_id(&self) -> &CompatibilitySuiteId {
        &self.common().suite_id
    }

    /// Projects the statement's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.common().credential_form
    }

    /// Projects the statement's [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.common().identity_scope
    }

    /// Projects the statement's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.common().capability_choice
    }

    /// Projects the statement's [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.common().envelope_algebra
    }

    /// Projects the statement's [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.common().statement_version
    }

    /// Projects the statement's [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.common().verifier_form
    }

    /// Projects the statement's [`SuiteKdfIdentifier`].
    #[must_use]
    pub const fn kdf(&self) -> SuiteKdfIdentifier {
        self.common().kdf
    }

    /// Projects the statement's [`CommitmentSchemeId`].
    #[must_use]
    pub const fn commitment_scheme(&self) -> CommitmentSchemeId {
        self.common().commitment_scheme
    }

    /// Projects the statement's [`SuiteCanonicalCodecIdentifier`].
    #[must_use]
    pub const fn canonical_codec(&self) -> SuiteCanonicalCodecIdentifier {
        self.common().canonical_codec
    }

    /// Projects the statement's [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.common().chain_forms
    }

    /// Projects subset-only [`PairingCollaboratorBindingView`] (`None` on `PurePostQuantumLattice`).
    #[must_use]
    pub const fn pairing_collaborators(&self) -> Option<PairingCollaboratorBindingView> {
        match self {
            Self::PurePostQuantumLattice(_) => None,
            Self::HybridDualCombiner(inner) | Self::ClassicalPairingLaunch(inner) => {
                Some(inner.pairing_collaborators)
            }
        }
    }
}
