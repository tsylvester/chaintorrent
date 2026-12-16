//! Closed identifier methods, `Bb1IdentityTarget::target_scope`, secret-free `Bb1KemError` formatting and `source` chains, and single-use recovery error implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::credential_forms::{
    IdentityScope, IssuanceSecretProduct, SingleUseCredentialProduct,
};

use super::interface::{
    Bb1CoinRole, Bb1CoinRoleAdmissionReturn, Bb1IssueError, Bb1KemError, Bb1KemIdentifierDomain,
    Bb1KemIdentifierDomainAdmissionReturn, Bb1ReissueError, Bb1ReissuePurpose,
    Bb1ReissuePurposeAdmissionReturn, InternalKemReturn,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{Bb1KemConformanceCheck, Bb1KemConformanceError};
use super::interface_types::Bb1IdentityTarget;

fn admit_identifier_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: Bb1KemIdentifierDomain,
    candidate: &str,
) -> InternalKemReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(Bb1KemError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl Bb1KemIdentifierDomain {
    /// Returns the distinct canonical snake-case spelling for this closed identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ReissuePurpose => "reissue_purpose",
            Self::CoinRole => "coin_role",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=3_u8`) for this identifier domain.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ReissuePurpose => 2_u8,
            Self::CoinRole => 3_u8,
        }
    }

    /// Admits boundary text into its owning [`Bb1KemIdentifierDomain`] variant.
    pub fn try_from_name(name: &str) -> Bb1KemIdentifierDomainAdmissionReturn {
        admit_identifier_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for Bb1KemIdentifierDomain {
    type Error = Bb1KemError;

    fn try_from(value: &str) -> Bb1KemIdentifierDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Bb1ReissuePurpose {
    /// Returns the distinct canonical snake-case spelling for this closed reissuance purpose.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SaleTransfer => "sale_transfer",
            Self::HolderAssistedGrant => "holder_assisted_grant",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`) for this reissuance purpose.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SaleTransfer => 1_u8,
            Self::HolderAssistedGrant => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`Bb1ReissuePurpose`] variant.
    pub fn try_from_name(name: &str) -> Bb1ReissuePurposeAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            Bb1KemIdentifierDomain::ReissuePurpose,
            name,
        )
    }

    /// Evaluates whether `scope` is admitted under this reissuance purpose (`CD-08`).
    #[must_use]
    pub const fn admits_identity_scope(self, scope: IdentityScope) -> bool {
        match self {
            Self::SaleTransfer => match scope {
                IdentityScope::Asset | IdentityScope::Entitlement => true,
            },
            Self::HolderAssistedGrant => scope.admits_holder_assisted_grant(),
        }
    }

    /// Maps this reissuance purpose onto its required [`SingleUseCommitMode`].
    #[must_use]
    pub const fn single_use_commit_mode(self) -> SingleUseCommitMode {
        match self {
            Self::SaleTransfer => SingleUseCommitMode::OutputEmission,
            Self::HolderAssistedGrant => SingleUseCommitMode::HolderAssistedGrantEmission,
        }
    }
}

impl TryFrom<&str> for Bb1ReissuePurpose {
    type Error = Bb1KemError;

    fn try_from(value: &str) -> Bb1ReissuePurposeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Bb1CoinRole {
    /// Returns the distinct canonical snake-case spelling for this closed coin role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MasterScalarAlpha => "master_scalar_alpha",
            Self::GeneratorU0 => "generator_u0",
            Self::GeneratorU1 => "generator_u1",
            Self::IssuanceScalarR => "issuance_scalar_r",
            Self::RerandomizationScalarS => "rerandomization_scalar_s",
            Self::EncapsulationScalarT => "encapsulation_scalar_t",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=6_u8`) for this coin role.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MasterScalarAlpha => 1_u8,
            Self::GeneratorU0 => 2_u8,
            Self::GeneratorU1 => 3_u8,
            Self::IssuanceScalarR => 4_u8,
            Self::RerandomizationScalarS => 5_u8,
            Self::EncapsulationScalarT => 6_u8,
        }
    }

    /// Admits boundary text into its owning [`Bb1CoinRole`] variant.
    pub fn try_from_name(name: &str) -> Bb1CoinRoleAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            Bb1KemIdentifierDomain::CoinRole,
            name,
        )
    }
}

impl TryFrom<&str> for Bb1CoinRole {
    type Error = Bb1KemError;

    fn try_from(value: &str) -> Bb1CoinRoleAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Bb1IdentityTarget<'_> {
    /// Projects this identity target onto its corresponding [`IdentityScope`].
    #[must_use]
    pub const fn target_scope(&self) -> IdentityScope {
        match self {
            Self::Asset { .. } => IdentityScope::Asset,
            Self::Entitlement { .. } => IdentityScope::Entitlement,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Bb1KemConformanceCheck {
    /// Returns the total canonical snake-case spelling for this conformance obligation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CollaboratorAdmissionAndCurveGating => "collaborator_admission_and_curve_gating",
            Self::SetupAndIssuanceSecretSealing => "setup_and_issuance_secret_sealing",
            Self::IdentityScopeBindingAndIdentityPointRejection => {
                "identity_scope_binding_and_identity_point_rejection"
            }
            Self::CrossHolderEncapsulationAgreement => "cross_holder_encapsulation_agreement",
            Self::UnboundedMultiHopReissueInvariance => "unbounded_multi_hop_reissue_invariance",
            Self::HolderAssistedGrantScopeEnforcement => "holder_assisted_grant_scope_enforcement",
            Self::CrossEntitlementNonConvertibilityAndCapsuleRejection => {
                "cross_entitlement_non_convertibility_and_capsule_rejection"
            }
        }
    }
}

impl Display for Bb1KemError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper refusal: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper refusal: {inner}"),
            Self::CredentialForms(inner) => write!(f, "credential forms refusal: {inner}"),
            Self::CapsuleAndKeyForms(inner) => write!(f, "capsule and key forms refusal: {inner}"),
            Self::PairingCapability(inner) => write!(f, "pairing capability refusal: {inner}"),
            Self::ScalarHash(inner) => write!(f, "scalar hash refusal: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::CollaboratorHashAlgorithmMismatch { expected, actual } => write!(
                f,
                "scalar-hash collaborator algorithm mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::UnsupportedCredentialForm { credential_form } => write!(
                f,
                "unsupported Boneh-Boyen credential form {}",
                credential_form.name()
            ),
            Self::CredentialFormCurveMismatch {
                expected_curve,
                credential_form,
            } => write!(
                f,
                "credential form {} does not match pairing curve {}",
                credential_form.name(),
                expected_curve.name()
            ),
            Self::CredentialFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "cross-slot credential form disagreement: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IdentityTargetScopeMismatch {
                parameter_set_scope,
                target_scope,
            } => write!(
                f,
                "identity target scope {} disagrees with parameter-set scope {}",
                target_scope.name(),
                parameter_set_scope.name()
            ),
            Self::HolderAssistedGrantRefusedForScope { scope } => write!(
                f,
                "holder-assisted grant authorship refused for identity scope {}",
                scope.name()
            ),
            Self::ParameterSetDigestMismatch => {
                write!(
                    f,
                    "cross-slot parameter-set digest disagreed with parameter set"
                )
            }
            Self::BoundIdentityTargetPointMismatch => {
                write!(
                    f,
                    "bound identity target point F_I disagreed with parameter-set u0 * u1^I"
                )
            }
            Self::SecretFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "secret form mismatch: expected {expected_form}, got {actual_form}"
            ),
            Self::InvalidSecretCoinByteLength { role, actual_bytes } => write!(
                f,
                "secret coin {} byte length {actual_bytes} must be 32 or 64 bytes",
                role.name()
            ),
            Self::IdentityComponentLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "identity component byte length {actual_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::InvalidCompressedCapsuleByteLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "compressed capsule byte length {actual_bytes} does not equal expected {expected_bytes}"
            ),
            Self::ParameterSetGeneratorMismatch { group } => write!(
                f,
                "parameter-set generator in group {} does not equal canonical curve generator",
                group.name()
            ),
            Self::IdentityTargetPointIsIdentity => {
                write!(
                    f,
                    "Boneh-Boyen identity target point F_I collapsed to G1 identity"
                )
            }
            Self::IssuanceSecretPublicKeyMismatch => {
                write!(
                    f,
                    "issuance scalar alpha does not generate parameter-set public key hpub"
                )
            }
            Self::DegenerateCredentialPoint { group } => write!(
                f,
                "Boneh-Boyen credential point in group {} collapsed to identity",
                group.name()
            ),
            Self::InvalidCredentialPairingEquation => {
                write!(f, "credential points failed Boneh-Boyen pairing equation")
            }
            Self::InvalidCapsulePairingEquation => {
                write!(
                    f,
                    "capsule points failed Boneh-Boyen capsule pairing equation"
                )
            }
        }
    }
}

impl Error for Bb1KemError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::CapsuleAndKeyForms(inner) => Some(inner),
            Self::PairingCapability(inner) => Some(inner),
            Self::ScalarHash(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::CollaboratorHashAlgorithmMismatch { .. }
            | Self::UnsupportedCredentialForm { .. }
            | Self::CredentialFormCurveMismatch { .. }
            | Self::CredentialFormDisagreement { .. }
            | Self::IdentityTargetScopeMismatch { .. }
            | Self::HolderAssistedGrantRefusedForScope { .. }
            | Self::ParameterSetDigestMismatch
            | Self::BoundIdentityTargetPointMismatch
            | Self::SecretFormMismatch { .. }
            | Self::InvalidSecretCoinByteLength { .. }
            | Self::IdentityComponentLengthOutOfBounds { .. }
            | Self::InvalidCompressedCapsuleByteLength { .. }
            | Self::ParameterSetGeneratorMismatch { .. }
            | Self::IdentityTargetPointIsIdentity
            | Self::IssuanceSecretPublicKeyMismatch
            | Self::DegenerateCredentialPoint { .. }
            | Self::InvalidCredentialPairingEquation
            | Self::InvalidCapsulePairingEquation => None,
        }
    }
}

impl Bb1IssueError {
    /// Borrows the secret-free [`Bb1KemError`] explaining why [`super::IBb1KemCapability::issue`] refused pre-commit emission.
    #[must_use]
    pub const fn reason(&self) -> &Bb1KemError {
        &self.reason
    }

    /// Consumes this recovery error and extracts the intact unconsumed [`IssuanceSecretProduct`] by move.
    #[must_use]
    pub fn into_unconsumed_issuance_secret(self) -> IssuanceSecretProduct {
        *self.unconsumed_issuance_secret
    }
}

impl Debug for Bb1IssueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bb1IssueError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_issuance_secret",
                self.unconsumed_issuance_secret.as_ref(),
            )
            .finish()
    }
}

impl Display for Bb1IssueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Boneh-Boyen issue refused with unconsumed {}: {}",
            self.unconsumed_issuance_secret, self.reason
        )
    }
}

impl Error for Bb1IssueError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Bb1IssueError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_issuance_secret.as_ref() == other.unconsumed_issuance_secret.as_ref()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Bb1IssueError {}

impl Bb1ReissueError {
    /// Borrows the secret-free [`Bb1KemError`] explaining why [`super::IBb1KemCapability::reissue`] refused pre-commit emission.
    #[must_use]
    pub const fn reason(&self) -> &Bb1KemError {
        &self.reason
    }

    /// Consumes this recovery error and extracts the intact unconsumed [`SingleUseCredentialProduct`] by move.
    #[must_use]
    pub fn into_unconsumed_credential(self) -> SingleUseCredentialProduct {
        *self.unconsumed_credential
    }
}

impl Debug for Bb1ReissueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bb1ReissueError")
            .field("reason", &self.reason)
            .field("unconsumed_credential", self.unconsumed_credential.as_ref())
            .finish()
    }
}

impl Display for Bb1ReissueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Boneh-Boyen reissue refused with unconsumed {}: {}",
            self.unconsumed_credential, self.reason
        )
    }
}

impl Error for Bb1ReissueError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Bb1ReissueError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_credential.as_ref() == other.unconsumed_credential.as_ref()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Bb1ReissueError {}

#[cfg(any(test, feature = "test-support"))]
impl Display for Bb1KemConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Boneh-Boyen conformance check {} failed on {}: {}",
            self.failed_check.name(),
            self.curve.name(),
            self.detail
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for Bb1KemConformanceError {}
