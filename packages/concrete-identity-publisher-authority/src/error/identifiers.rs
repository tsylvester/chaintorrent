//! Closed error-classification identifier tables (`ALL`, `name`, `wire_code`, `Display`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, `TryFrom<u8>`) and [`PublisherAuthorityErrorIdentifierRefusal`] trait implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    AuthorityBindingRejectionReason, AuthorityBindingRejectionReasonAdmissionReturn,
    DidAnchorRejectionReason, DidAnchorRejectionReasonAdmissionReturn,
    PublisherAuthorityErrorDomain, PublisherAuthorityErrorDomainAdmissionReturn,
    PublisherAuthorityErrorIdentifierRefusal, PublisherAuthorityFailureCategory,
    PublisherAuthorityFailureCategoryAdmissionReturn, PublisherAuthorityInnerPortFamily,
    PublisherAuthorityInnerPortFamilyAdmissionReturn,
};

fn admit_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PublisherAuthorityErrorDomain,
    name: &str,
) -> Result<T, PublisherAuthorityErrorIdentifierRefusal> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(PublisherAuthorityErrorIdentifierRefusal::UnrecognizedName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
    domain: PublisherAuthorityErrorDomain,
    wire_code: u8,
) -> Result<T, PublisherAuthorityErrorIdentifierRefusal> {
    for &variant in all {
        if wire_code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(PublisherAuthorityErrorIdentifierRefusal::InvalidWireCode { domain, wire_code })
}

impl PublisherAuthorityErrorDomain {
    /// All closed variants in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::FailureCategory,
        Self::InnerPortFamily,
        Self::DidRejection,
        Self::BindingViolation,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::FailureCategory => "failure_category",
            Self::InnerPortFamily => "inner_port_family",
            Self::DidRejection => "did_rejection",
            Self::BindingViolation => "binding_violation",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::FailureCategory => 2_u8,
            Self::InnerPortFamily => 3_u8,
            Self::DidRejection => 4_u8,
            Self::BindingViolation => 5_u8,
        }
    }

    /// Boundary text admission failing closed on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> PublisherAuthorityErrorDomainAdmissionReturn {
        admit_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Boundary wire-code admission failing closed on `0_u8` or any unrecognized code.
    pub fn try_from_wire_code(wire_code: u8) -> PublisherAuthorityErrorDomainAdmissionReturn {
        admit_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl fmt::Display for PublisherAuthorityErrorDomain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for PublisherAuthorityErrorDomain {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: &str) -> PublisherAuthorityErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PublisherAuthorityErrorDomain {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: u8) -> PublisherAuthorityErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PublisherAuthorityFailureCategory {
    /// All closed variants in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::DeclarationInvariant,
        Self::CompositionAdmission,
        Self::ReceiptDecode,
        Self::DidAnchorConflict,
        Self::CapabilityLayerReuse,
        Self::AuthorityVerification,
        Self::InnerPortFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationInvariant => "declaration_invariant",
            Self::CompositionAdmission => "composition_admission",
            Self::ReceiptDecode => "receipt_decode",
            Self::DidAnchorConflict => "did_anchor_conflict",
            Self::CapabilityLayerReuse => "capability_layer_reuse",
            Self::AuthorityVerification => "authority_verification",
            Self::InnerPortFailure => "inner_port_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeclarationInvariant => 1_u8,
            Self::CompositionAdmission => 2_u8,
            Self::ReceiptDecode => 3_u8,
            Self::DidAnchorConflict => 4_u8,
            Self::CapabilityLayerReuse => 5_u8,
            Self::AuthorityVerification => 6_u8,
            Self::InnerPortFailure => 7_u8,
        }
    }

    /// Boundary text admission failing closed on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> PublisherAuthorityFailureCategoryAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            PublisherAuthorityErrorDomain::FailureCategory,
            name,
        )
    }

    /// Boundary wire-code admission failing closed on `0_u8` or any unrecognized code.
    pub fn try_from_wire_code(wire_code: u8) -> PublisherAuthorityFailureCategoryAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            PublisherAuthorityErrorDomain::FailureCategory,
            wire_code,
        )
    }
}

impl fmt::Display for PublisherAuthorityFailureCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for PublisherAuthorityFailureCategory {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: &str) -> PublisherAuthorityFailureCategoryAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PublisherAuthorityFailureCategory {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: u8) -> PublisherAuthorityFailureCategoryAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PublisherAuthorityInnerPortFamily {
    /// All closed variants in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::Hashing,
        Self::Signature,
        Self::TranscriptForms,
        Self::ChainLedger,
    ];

    /// Total canonical lowercase snake-case spelling for this inner family port.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hashing => "hashing",
            Self::Signature => "signature",
            Self::TranscriptForms => "transcript_forms",
            Self::ChainLedger => "chain_ledger",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Hashing => 1_u8,
            Self::Signature => 2_u8,
            Self::TranscriptForms => 3_u8,
            Self::ChainLedger => 4_u8,
        }
    }

    /// Boundary text admission failing closed on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> PublisherAuthorityInnerPortFamilyAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            PublisherAuthorityErrorDomain::InnerPortFamily,
            name,
        )
    }

    /// Boundary wire-code admission failing closed on `0_u8` or any unrecognized code.
    pub fn try_from_wire_code(wire_code: u8) -> PublisherAuthorityInnerPortFamilyAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            PublisherAuthorityErrorDomain::InnerPortFamily,
            wire_code,
        )
    }
}

impl fmt::Display for PublisherAuthorityInnerPortFamily {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for PublisherAuthorityInnerPortFamily {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: &str) -> PublisherAuthorityInnerPortFamilyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PublisherAuthorityInnerPortFamily {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: u8) -> PublisherAuthorityInnerPortFamilyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DidAnchorRejectionReason {
    /// All closed variants in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::ForbiddenPrivateKey,
        Self::MixedVerificationMethods,
        Self::AkpThumbprintDivergence,
        Self::JcsDigestConflict,
        Self::PrincipalBindingMismatch,
        Self::EnvelopeKeyDiscrepancy,
    ];

    /// Total canonical lowercase snake-case spelling for this DID anchor rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForbiddenPrivateKey => "forbidden_private_key",
            Self::MixedVerificationMethods => "mixed_verification_methods",
            Self::AkpThumbprintDivergence => "akp_thumbprint_divergence",
            Self::JcsDigestConflict => "jcs_digest_conflict",
            Self::PrincipalBindingMismatch => "principal_binding_mismatch",
            Self::EnvelopeKeyDiscrepancy => "envelope_key_discrepancy",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForbiddenPrivateKey => 1_u8,
            Self::MixedVerificationMethods => 2_u8,
            Self::AkpThumbprintDivergence => 3_u8,
            Self::JcsDigestConflict => 4_u8,
            Self::PrincipalBindingMismatch => 5_u8,
            Self::EnvelopeKeyDiscrepancy => 6_u8,
        }
    }

    /// Boundary text admission failing closed on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> DidAnchorRejectionReasonAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            PublisherAuthorityErrorDomain::DidRejection,
            name,
        )
    }

    /// Boundary wire-code admission failing closed on `0_u8` or any unrecognized code.
    pub fn try_from_wire_code(wire_code: u8) -> DidAnchorRejectionReasonAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            PublisherAuthorityErrorDomain::DidRejection,
            wire_code,
        )
    }
}

impl fmt::Display for DidAnchorRejectionReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for DidAnchorRejectionReason {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: &str) -> DidAnchorRejectionReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DidAnchorRejectionReason {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: u8) -> DidAnchorRejectionReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AuthorityBindingRejectionReason {
    /// All closed variants in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::UnsupportedAuthorityPosture,
        Self::PqAnchorCommitmentInvalid,
        Self::RecipientPopRejected,
        Self::HandshakePolicyViolation,
        Self::OnChainAuthorityDivergence,
    ];

    /// Total canonical lowercase snake-case spelling for this authority-binding rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnsupportedAuthorityPosture => "unsupported_authority_posture",
            Self::PqAnchorCommitmentInvalid => "pq_anchor_commitment_invalid",
            Self::RecipientPopRejected => "recipient_pop_rejected",
            Self::HandshakePolicyViolation => "handshake_policy_violation",
            Self::OnChainAuthorityDivergence => "on_chain_authority_divergence",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnsupportedAuthorityPosture => 1_u8,
            Self::PqAnchorCommitmentInvalid => 2_u8,
            Self::RecipientPopRejected => 3_u8,
            Self::HandshakePolicyViolation => 4_u8,
            Self::OnChainAuthorityDivergence => 5_u8,
        }
    }

    /// Boundary text admission failing closed on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> AuthorityBindingRejectionReasonAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            PublisherAuthorityErrorDomain::BindingViolation,
            name,
        )
    }

    /// Boundary wire-code admission failing closed on `0_u8` or any unrecognized code.
    pub fn try_from_wire_code(wire_code: u8) -> AuthorityBindingRejectionReasonAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            PublisherAuthorityErrorDomain::BindingViolation,
            wire_code,
        )
    }
}

impl fmt::Display for AuthorityBindingRejectionReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for AuthorityBindingRejectionReason {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: &str) -> AuthorityBindingRejectionReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AuthorityBindingRejectionReason {
    type Error = PublisherAuthorityErrorIdentifierRefusal;

    fn try_from(value: u8) -> AuthorityBindingRejectionReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for PublisherAuthorityErrorIdentifierRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized {} identifier name `{unrecognized_name}`",
                domain.name(),
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                formatter,
                "invalid {} identifier wire code `{wire_code}`",
                domain.name(),
            ),
        }
    }
}

impl Error for PublisherAuthorityErrorIdentifierRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
