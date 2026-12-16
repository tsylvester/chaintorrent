//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`KemDeclarationError`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::credential_forms::CredentialForm;

use super::interface::{KemCollaboratorProfile, KemDeclarationError};

fn format_collaborator_profile(
    f: &mut Formatter<'_>,
    profile: KemCollaboratorProfile,
) -> std::fmt::Result {
    match profile {
        KemCollaboratorProfile::LatticeXofOnly => {
            write!(f, "{}", profile.collaborator_set().name())
        }
        KemCollaboratorProfile::ClassicalPairing {
            hash_to_scalar,
            target_group_encoding,
        }
        | KemCollaboratorProfile::DualCombiner {
            hash_to_scalar,
            target_group_encoding,
        } => write!(
            f,
            "{}({}, {})",
            profile.collaborator_set().name(),
            hash_to_scalar.name(),
            target_group_encoding.name()
        ),
    }
}

fn format_credential_form_set(
    f: &mut Formatter<'_>,
    forms: &BTreeSet<CredentialForm>,
) -> std::fmt::Result {
    write!(f, "[")?;
    for (idx, form) in forms.iter().enumerate() {
        if idx > 0 {
            write!(f, ", ")?;
        }
        write!(f, "{}", form.name())?;
    }
    write!(f, "]")
}

impl Display for KemDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::CapabilityChoiceMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires algebraic capability {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::KemConstructionMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires suite construction {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::CompatibilityStatementFormMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires compatibility statement form {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::CollaboratorProfileMismatch {
                identifier,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "kem member {} requires collaborator profile ",
                    identifier.name()
                )?;
                format_collaborator_profile(f, *expected)?;
                write!(f, ", received ")?;
                format_collaborator_profile(f, *actual)
            }
            Self::SupportedScopesMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires supported scopes {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::CapsuleGeometryMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires capsule geometry {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::ReissueHopBoundMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires reissue hop bound {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::EffectPostureMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires effect posture {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::CrashRepetitionMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires crash repetition {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::RuntimeFailurePostureMismatch {
                identifier,
                expected,
                actual,
            } => write!(
                f,
                "kem member {} requires runtime failure posture {}, received {}",
                identifier.name(),
                expected.name(),
                actual.name()
            ),
            Self::AdmittedCredentialFormsMismatch {
                identifier,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "kem member {} requires admitted credential forms ",
                    identifier.name()
                )?;
                format_credential_form_set(f, expected)?;
                write!(f, ", received ")?;
                format_credential_form_set(f, actual)
            }
            Self::UnsupportedIdentityScopeForMember {
                identifier,
                attempted_scope,
                supported_scopes,
            } => write!(
                f,
                "kem member {} (supported scopes {}) refuses identity scope {}",
                identifier.name(),
                supported_scopes.name(),
                attempted_scope.name()
            ),
            Self::CredentialForms(inner) => {
                write!(f, "credential forms resolution refusal: {inner}")
            }
        }
    }
}

impl Error for KemDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CredentialForms(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::CapabilityChoiceMismatch { .. }
            | Self::KemConstructionMismatch { .. }
            | Self::CompatibilityStatementFormMismatch { .. }
            | Self::CollaboratorProfileMismatch { .. }
            | Self::SupportedScopesMismatch { .. }
            | Self::CapsuleGeometryMismatch { .. }
            | Self::ReissueHopBoundMismatch { .. }
            | Self::EffectPostureMismatch { .. }
            | Self::CrashRepetitionMismatch { .. }
            | Self::RuntimeFailurePostureMismatch { .. }
            | Self::AdmittedCredentialFormsMismatch { .. }
            | Self::UnsupportedIdentityScopeForMember { .. } => None,
        }
    }
}
