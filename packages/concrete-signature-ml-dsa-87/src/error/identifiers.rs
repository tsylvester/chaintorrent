//! Closed identifier spellings, boundary text admissions, `Display`/`Error` implementations, and signing-key encoding narrowings for [`super`] (`CR-03`).

use std::error::Error;
use std::fmt;

use signature_port::declaration::{MlDsa87SigningKeyForm, SigningKeyFormDescriptor};

use crate::declaration::{ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES, ML_DSA_87_SEED_SIGNING_KEY_BYTES};

use super::interface::{
    MlDsa87ErrorKind, MlDsa87ErrorKindAdmissionReturn, MlDsa87ExpandedSigningKeyForm,
    MlDsa87ExpandedSigningKeyFormAdmissionReturn, MlDsa87IdentifierAdmissionError,
    MlDsa87IdentifierAdmissionErrorParams, MlDsa87IdentifierDomain,
    MlDsa87IdentifierDomainAdmissionReturn, MlDsa87SeedSigningKeyForm,
    MlDsa87SeedSigningKeyFormAdmissionReturn, MlDsa87SigningKeyDescriptorNarrowing,
    MlDsa87SigningKeyEncoding,
};

impl MlDsa87IdentifierDomain {
    /// Complete ordered array of all four closed [`MlDsa87IdentifierDomain`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::SeedSigningKeyForm,
        Self::ExpandedSigningKeyForm,
        Self::ErrorKind,
    ];

    /// Total canonical lowercase snake-case spelling for this closed identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SeedSigningKeyForm => "seed_signing_key_form",
            Self::ExpandedSigningKeyForm => "expanded_signing_key_form",
            Self::ErrorKind => "error_kind",
        }
    }

    /// Admits boundary text into its owning [`MlDsa87IdentifierDomain`] variant, refusing unrecognized names closed.
    pub fn try_from_name(name: &str) -> MlDsa87IdentifierDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MlDsa87IdentifierAdmissionError::new(
            MlDsa87IdentifierAdmissionErrorParams {
                domain: Self::Domain,
                unrecognized_name: name.to_owned(),
            },
        ))
    }
}

impl TryFrom<&str> for MlDsa87IdentifierDomain {
    type Error = MlDsa87IdentifierAdmissionError;

    fn try_from(value: &str) -> MlDsa87IdentifierDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl fmt::Display for MlDsa87IdentifierDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl MlDsa87SeedSigningKeyForm {
    /// Complete ordered array of both closed [`MlDsa87SeedSigningKeyForm`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Identity, Self::PqAnchor];

    /// Total canonical lowercase snake-case spelling for this `ML-DSA-87` seed signing-key form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identity => "ml_dsa_87_identity_seed",
            Self::PqAnchor => "ml_dsa_87_pq_anchor_seed",
        }
    }

    /// Admits boundary text into its owning [`MlDsa87SeedSigningKeyForm`] variant, refusing unrecognized names closed.
    pub fn try_from_name(name: &str) -> MlDsa87SeedSigningKeyFormAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MlDsa87IdentifierAdmissionError::new(
            MlDsa87IdentifierAdmissionErrorParams {
                domain: MlDsa87IdentifierDomain::SeedSigningKeyForm,
                unrecognized_name: name.to_owned(),
            },
        ))
    }

    /// Widens `self` infallibly into [`MlDsa87SigningKeyForm`].
    #[must_use]
    pub const fn into_signing_key_form(self) -> MlDsa87SigningKeyForm {
        match self {
            Self::Identity => MlDsa87SigningKeyForm::IdentitySeed,
            Self::PqAnchor => MlDsa87SigningKeyForm::PqAnchorSeed,
        }
    }

    /// Widens `self` infallibly into [`SigningKeyFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor {
        self.into_signing_key_form().into_form_descriptor()
    }
}

impl TryFrom<&str> for MlDsa87SeedSigningKeyForm {
    type Error = MlDsa87IdentifierAdmissionError;

    fn try_from(value: &str) -> MlDsa87SeedSigningKeyFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl fmt::Display for MlDsa87SeedSigningKeyForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl MlDsa87ExpandedSigningKeyForm {
    /// Complete ordered array of both closed [`MlDsa87ExpandedSigningKeyForm`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Identity, Self::PqAnchor];

    /// Total canonical lowercase snake-case spelling for this `ML-DSA-87` expanded signing-key form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identity => "ml_dsa_87_identity_expanded",
            Self::PqAnchor => "ml_dsa_87_pq_anchor_expanded",
        }
    }

    /// Admits boundary text into its owning [`MlDsa87ExpandedSigningKeyForm`] variant, refusing unrecognized names closed.
    pub fn try_from_name(name: &str) -> MlDsa87ExpandedSigningKeyFormAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MlDsa87IdentifierAdmissionError::new(
            MlDsa87IdentifierAdmissionErrorParams {
                domain: MlDsa87IdentifierDomain::ExpandedSigningKeyForm,
                unrecognized_name: name.to_owned(),
            },
        ))
    }

    /// Widens `self` infallibly into [`MlDsa87SigningKeyForm`].
    #[must_use]
    pub const fn into_signing_key_form(self) -> MlDsa87SigningKeyForm {
        match self {
            Self::Identity => MlDsa87SigningKeyForm::IdentityExpanded,
            Self::PqAnchor => MlDsa87SigningKeyForm::PqAnchorExpanded,
        }
    }

    /// Widens `self` infallibly into [`SigningKeyFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor {
        self.into_signing_key_form().into_form_descriptor()
    }
}

impl TryFrom<&str> for MlDsa87ExpandedSigningKeyForm {
    type Error = MlDsa87IdentifierAdmissionError;

    fn try_from(value: &str) -> MlDsa87ExpandedSigningKeyFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl fmt::Display for MlDsa87ExpandedSigningKeyForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl MlDsa87SigningKeyEncoding {
    /// Classifies an [`MlDsa87SigningKeyForm`] into its narrowed seed or expanded encoding.
    #[must_use]
    pub const fn from_signing_key_form(key_form: MlDsa87SigningKeyForm) -> Self {
        match key_form {
            MlDsa87SigningKeyForm::IdentitySeed => Self::Seed(MlDsa87SeedSigningKeyForm::Identity),
            MlDsa87SigningKeyForm::IdentityExpanded => {
                Self::Expanded(MlDsa87ExpandedSigningKeyForm::Identity)
            }
            MlDsa87SigningKeyForm::PqAnchorSeed => Self::Seed(MlDsa87SeedSigningKeyForm::PqAnchor),
            MlDsa87SigningKeyForm::PqAnchorExpanded => {
                Self::Expanded(MlDsa87ExpandedSigningKeyForm::PqAnchor)
            }
        }
    }

    /// Widens `self` infallibly into [`MlDsa87SigningKeyForm`].
    #[must_use]
    pub const fn into_signing_key_form(self) -> MlDsa87SigningKeyForm {
        match self {
            Self::Seed(seed) => seed.into_signing_key_form(),
            Self::Expanded(expanded) => expanded.into_signing_key_form(),
        }
    }

    /// Widens `self` infallibly into [`SigningKeyFormDescriptor`].
    #[must_use]
    pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor {
        self.into_signing_key_form().into_form_descriptor()
    }

    /// Returns the declared `FIPS 204` byte width (`32` for seed forms, `4,896` for expanded forms).
    #[must_use]
    pub const fn expected_key_bytes(self) -> usize {
        match self {
            Self::Seed(_) => ML_DSA_87_SEED_SIGNING_KEY_BYTES,
            Self::Expanded(_) => ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES,
        }
    }

    /// Narrows any family [`SigningKeyFormDescriptor`] exhaustively into an admitted `ML-DSA-87` encoding or a disallowed foreign-scheme descriptor.
    #[must_use]
    pub const fn narrow_descriptor(
        form_descriptor: SigningKeyFormDescriptor,
    ) -> MlDsa87SigningKeyDescriptorNarrowing {
        match form_descriptor {
            SigningKeyFormDescriptor::MlDsa87IdentitySeed => {
                MlDsa87SigningKeyDescriptorNarrowing::Admitted(Self::Seed(
                    MlDsa87SeedSigningKeyForm::Identity,
                ))
            }
            SigningKeyFormDescriptor::MlDsa87IdentityExpanded => {
                MlDsa87SigningKeyDescriptorNarrowing::Admitted(Self::Expanded(
                    MlDsa87ExpandedSigningKeyForm::Identity,
                ))
            }
            SigningKeyFormDescriptor::MlDsa87PqAnchorSeed => {
                MlDsa87SigningKeyDescriptorNarrowing::Admitted(Self::Seed(
                    MlDsa87SeedSigningKeyForm::PqAnchor,
                ))
            }
            SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded => {
                MlDsa87SigningKeyDescriptorNarrowing::Admitted(Self::Expanded(
                    MlDsa87ExpandedSigningKeyForm::PqAnchor,
                ))
            }
            SigningKeyFormDescriptor::MlDsa65IdentitySeed
            | SigningKeyFormDescriptor::MlDsa65IdentityExpanded
            | SigningKeyFormDescriptor::CompositeMlDsa87P384Seed
            | SigningKeyFormDescriptor::CompositeMlDsa87P384Expanded
            | SigningKeyFormDescriptor::CompositeMlDsa65P384Seed
            | SigningKeyFormDescriptor::CompositeMlDsa65P384Expanded
            | SigningKeyFormDescriptor::Ed25519IdentitySeed
            | SigningKeyFormDescriptor::Secp256k1IdentityScalar
            | SigningKeyFormDescriptor::EcdsaP256IdentityScalar
            | SigningKeyFormDescriptor::EcdsaP384IdentityScalar => {
                MlDsa87SigningKeyDescriptorNarrowing::Disallowed(form_descriptor)
            }
        }
    }
}

impl MlDsa87ErrorKind {
    /// Complete ordered array of all twenty-two closed [`MlDsa87ErrorKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 22] = [
        Self::Entropy,
        Self::IdempotencyPrimitive,
        Self::EntropyDeclaration,
        Self::EntropyAcceptance,
        Self::SignatureDeclaration,
        Self::SignatureAcceptance,
        Self::UnexpectedEntropyDrawForm,
        Self::EntropyDrawByteWidth,
        Self::DisallowedLayerRole,
        Self::DisallowedMessageForm,
        Self::DisallowedSigningKeyForm,
        Self::DisallowedVerifyingKeyForm,
        Self::DisallowedDigitalSignatureForm,
        Self::SigningKeyByteWidth,
        Self::MalformedExpandedSigningKey,
        Self::VerifyingKeyByteWidth,
        Self::MalformedVerifyingKey,
        Self::DomainContextLengthOutOfBounds,
        Self::HedgedSigningRejected,
        Self::SignatureByteWidth,
        Self::CryptographicVerificationFailed,
        Self::KeyCommitmentMismatch,
    ];

    /// Total canonical lowercase snake-case spelling for this closed error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entropy => "entropy",
            Self::IdempotencyPrimitive => "idempotency_primitive",
            Self::EntropyDeclaration => "entropy_declaration",
            Self::EntropyAcceptance => "entropy_acceptance",
            Self::SignatureDeclaration => "signature_declaration",
            Self::SignatureAcceptance => "signature_acceptance",
            Self::UnexpectedEntropyDrawForm => "unexpected_entropy_draw_form",
            Self::EntropyDrawByteWidth => "entropy_draw_byte_width",
            Self::DisallowedLayerRole => "disallowed_layer_role",
            Self::DisallowedMessageForm => "disallowed_message_form",
            Self::DisallowedSigningKeyForm => "disallowed_signing_key_form",
            Self::DisallowedVerifyingKeyForm => "disallowed_verifying_key_form",
            Self::DisallowedDigitalSignatureForm => "disallowed_digital_signature_form",
            Self::SigningKeyByteWidth => "signing_key_byte_width",
            Self::MalformedExpandedSigningKey => "malformed_expanded_signing_key",
            Self::VerifyingKeyByteWidth => "verifying_key_byte_width",
            Self::MalformedVerifyingKey => "malformed_verifying_key",
            Self::DomainContextLengthOutOfBounds => "domain_context_length_out_of_bounds",
            Self::HedgedSigningRejected => "hedged_signing_rejected",
            Self::SignatureByteWidth => "signature_byte_width",
            Self::CryptographicVerificationFailed => "cryptographic_verification_failed",
            Self::KeyCommitmentMismatch => "key_commitment_mismatch",
        }
    }

    /// Admits boundary text into its owning [`MlDsa87ErrorKind`] variant, refusing unrecognized names closed.
    pub fn try_from_name(name: &str) -> MlDsa87ErrorKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MlDsa87IdentifierAdmissionError::new(
            MlDsa87IdentifierAdmissionErrorParams {
                domain: MlDsa87IdentifierDomain::ErrorKind,
                unrecognized_name: name.to_owned(),
            },
        ))
    }
}

impl TryFrom<&str> for MlDsa87ErrorKind {
    type Error = MlDsa87IdentifierAdmissionError;

    fn try_from(value: &str) -> MlDsa87ErrorKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl fmt::Display for MlDsa87ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl MlDsa87IdentifierAdmissionError {
    /// Constructs [`MlDsa87IdentifierAdmissionError`] infallibly from [`MlDsa87IdentifierAdmissionErrorParams`].
    #[must_use]
    pub fn new(params: MlDsa87IdentifierAdmissionErrorParams) -> Self {
        Self {
            domain: params.domain,
            unrecognized_name: params.unrecognized_name,
        }
    }

    /// Projects the closed [`MlDsa87IdentifierDomain`] that rejected `self.unrecognized_name()`.
    #[must_use]
    pub const fn domain(&self) -> MlDsa87IdentifierDomain {
        self.domain
    }

    /// Borrows the rejected boundary spelling.
    #[must_use]
    pub fn unrecognized_name(&self) -> &str {
        self.unrecognized_name.as_str()
    }
}

impl fmt::Display for MlDsa87IdentifierAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unrecognized ml_dsa_87 error identifier in domain {}: '{}'",
            self.domain.name(),
            self.unrecognized_name,
        )
    }
}

impl Error for MlDsa87IdentifierAdmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
