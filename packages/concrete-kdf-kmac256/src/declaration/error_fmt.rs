//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::Kmac256DeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use super::interface::Kmac256DeclarationError;

const fn credential_form_spelling(form: Option<CredentialForm>) -> &'static str {
    match form {
        Some(credential_form) => credential_form.name(),
        None => "none",
    }
}

const fn identity_scope_spelling(scope: Option<IdentityScope>) -> &'static str {
    match scope {
        Some(identity_scope) => identity_scope.name(),
        None => "unscoped",
    }
}

impl Display for Kmac256DeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberMismatch {
                expected_member,
                actual_member,
            } => write!(
                f,
                "kmac256 static declaration expected kdf member {}, got {}",
                expected_member.name(),
                actual_member.name()
            ),
            Self::SuiteIdentifierMismatch {
                expected_suite_kdf,
                actual_suite_kdf,
            } => write!(
                f,
                "kmac256 static declaration expected suite kdf {}, got {}",
                expected_suite_kdf.name(),
                actual_suite_kdf.name()
            ),
            Self::WrapSuiteMismatch {
                expected_wrap_suite,
                actual_wrap_suite,
            } => write!(
                f,
                "kmac256 static declaration expected sidecar wrap suite {}, got {}",
                expected_wrap_suite.name(),
                actual_wrap_suite.name()
            ),
            Self::UnexpectedSecondaryKeySlot {
                domain_profile,
                secondary_key_form,
            } => write!(
                f,
                "single-key kdf domain profile {} refused unexpected secondary key slot ({}, {} bytes)",
                domain_profile.name(),
                secondary_key_form.kind().name(),
                secondary_key_form.declared_key_byte_length()
            ),
            Self::MissingSecondaryKeySlot { domain_profile } => write!(
                f,
                "dual-prf kdf domain profile {} requires a secondary key slot",
                domain_profile.name()
            ),
            Self::ContextKindMismatch {
                domain_profile,
                expected_context_kind,
                actual_context_kind,
            } => write!(
                f,
                "kdf domain profile {} requires context kind {}, got {}",
                domain_profile.name(),
                expected_context_kind.name(),
                actual_context_kind.name()
            ),
            Self::CounterLayoutMismatch {
                context_layout,
                output_layout,
            } => write!(
                f,
                "piece-group derivation context counter layout {} disagreed with output counter layout {}",
                context_layout.name(),
                output_layout.name()
            ),
            Self::SidecarCredentialFormMismatch {
                primary_key_credential_form,
                context_credential_form,
            } => write!(
                f,
                "sidecar wrapping primary key credential form {} disagreed with context credential form {}",
                credential_form_spelling(*primary_key_credential_form),
                context_credential_form.name()
            ),
            Self::LatticeFoSeedWidthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "c12-mp lattice kem encapsulated-key derivation requires {expected_bytes}-byte primary fo seed, got {actual_bytes} bytes"
            ),
            Self::DualKemHalfFormMismatch {
                primary_credential_form,
                secondary_credential_form,
            } => write!(
                f,
                "alternative d dual-kem combiner requires c12-mp primary and boneh_boyen_bls12_381_entitlement secondary halves, got ({}, {})",
                credential_form_spelling(*primary_credential_form),
                credential_form_spelling(*secondary_credential_form)
            ),
            Self::Q17gHybridHalfWidthMismatch {
                primary_bytes,
                secondary_bytes,
            } => write!(
                f,
                "q17g hybrid kem combiner requires (32, 48)-byte ml-kem-1024 and p-384 shared secrets, got ({primary_bytes}, {secondary_bytes}) bytes"
            ),
            Self::InheritedIdentityScopeMismatch {
                primary_scope,
                output_scope,
            } => write!(
                f,
                "scoped single-use output {} cannot inherit from primary key scope {}",
                output_scope.name(),
                identity_scope_spelling(*primary_scope)
            ),
            Self::PortDeclaration(inner) => {
                write!(
                    f,
                    "kdf-port declaration refusal in concrete-kdf-kmac256: {inner}"
                )
            }
        }
    }
}

impl Error for Kmac256DeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PortDeclaration(inner) => Some(inner),
            Self::MemberMismatch { .. }
            | Self::SuiteIdentifierMismatch { .. }
            | Self::WrapSuiteMismatch { .. }
            | Self::UnexpectedSecondaryKeySlot { .. }
            | Self::MissingSecondaryKeySlot { .. }
            | Self::ContextKindMismatch { .. }
            | Self::CounterLayoutMismatch { .. }
            | Self::SidecarCredentialFormMismatch { .. }
            | Self::LatticeFoSeedWidthMismatch { .. }
            | Self::DualKemHalfFormMismatch { .. }
            | Self::Q17gHybridHalfWidthMismatch { .. }
            | Self::InheritedIdentityScopeMismatch { .. } => None,
        }
    }
}
