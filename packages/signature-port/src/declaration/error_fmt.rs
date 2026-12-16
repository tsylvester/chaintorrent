//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`SignatureDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::SignatureDeclarationError;

impl Error for SignatureDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::IntentAndVoucherForms(inner) => Some(inner),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::TruncatedProductFrame { .. }
            | Self::TrailingUnconsumedBytes { .. }
            | Self::NonCanonicalProductEncoding
            | Self::ProductFrameLengthOverflow
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownU8WireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::InvalidByteWidthBounds { .. }
            | Self::SigningKeyFormMismatch { .. }
            | Self::VerifyingKeyFormMismatch { .. }
            | Self::SignatureMessageFormMismatch { .. }
            | Self::DigitalSignatureFormMismatch { .. }
            | Self::SignatureVerificationFormMismatch { .. }
            | Self::SchemeMismatch { .. }
            | Self::KeyUsageIsolationMismatch { .. }
            | Self::SecretMaterialKindMismatch { .. }
            | Self::SigningKeyLengthInvalid { .. }
            | Self::VerifyingKeyLengthInvalid { .. }
            | Self::SignatureLengthOutOfBounds { .. }
            | Self::ZeroSigningKeyBytes { .. }
            | Self::ZeroVerifyingKeyBytes { .. }
            | Self::ZeroSignatureBytes { .. }
            | Self::ZeroPublicKeyCommitment
            | Self::MissingCompositeComponentCommitments { .. }
            | Self::UnexpectedCompositeComponentCommitments { .. }
            | Self::ZeroCompositeComponentCommitment { .. }
            | Self::DuplicateCompositeComponentCommitment { .. }
            | Self::LayerRoleMismatch { .. }
            | Self::ContextPolicyMismatch { .. }
            | Self::SchemeDisallowedForLayerRole { .. }
            | Self::ContextPolicyDisallowedForLayerAndScheme { .. }
            | Self::DomainContextLengthOutOfBounds { .. }
            | Self::MessageLengthOutOfBounds { .. }
            | Self::ReplayBindingDisallowedForLayer { .. }
            | Self::ZeroExplicitRotationNonce
            | Self::TooManyDeclaredComponentExclusions { .. }
            | Self::ZeroDeclaredComponentExclusion
            | Self::CollaboratorSetMismatch { .. }
            | Self::PqRotationAuthorityMismatch { .. }
            | Self::AddressDerivationForbiddenOnSignaturePort
            | Self::SubsetPublicKeyRecoveryForbiddenOnSignaturePort
            | Self::EmptyAcceptedSlotForms { .. }
            | Self::ForeignSchemeFormInMemberDeclaration { .. }
            | Self::DisallowedMessageFormInMemberDeclaration { .. }
            | Self::EmittedFormMismatchForScheme { .. } => None,
        }
    }
}

impl Display for SignatureDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper error: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment error: {inner}"),
            Self::IntentAndVoucherForms(inner) => {
                write!(f, "intent and voucher forms error: {inner}")
            }
            Self::EmptyProductEncoding => write!(f, "signature product encoding is empty"),
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported signature product encoding version wire code {wire_code}"
                )
            }
            Self::TruncatedProductFrame {
                expected_min_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated signature product frame: expected at least {expected_min_bytes} bytes, got {actual_bytes}"
            ),
            Self::TrailingUnconsumedBytes {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "trailing unconsumed bytes in signature product frame: expected {expected_bytes} bytes, got {actual_bytes}"
            ),
            Self::NonCanonicalProductEncoding => {
                write!(f, "non-canonical signature product encoding")
            }
            Self::ProductFrameLengthOverflow => {
                write!(
                    f,
                    "signature product frame length overflowed checked sizing"
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' in signature declaration domain {}",
                domain.name()
            ),
            Self::UnknownU8WireCode { domain, wire_code } => write!(
                f,
                "unrecognized u8 wire code {wire_code} in signature declaration domain {}",
                domain.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "digest transcript sizing overflowed for context {context_bytes}B and encoding {encoding_bytes}B"
            ),
            Self::InvalidByteWidthBounds {
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "invalid byte-width bounds: min_bytes ({min_bytes}) exceeds max_bytes ({max_bytes})"
            ),
            Self::SigningKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "signing-key form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::VerifyingKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "verifying-key form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SignatureMessageFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "message-transcript form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DigitalSignatureFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "digital-signature form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SignatureVerificationFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "verification-receipt form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SchemeMismatch {
                expected_scheme,
                actual_scheme,
            } => write!(
                f,
                "signature scheme mismatch: expected {}, got {}",
                expected_scheme.name(),
                actual_scheme.name()
            ),
            Self::KeyUsageIsolationMismatch {
                expected_isolation,
                actual_isolation,
            } => write!(
                f,
                "key-usage isolation mismatch: expected {}, got {}",
                expected_isolation.name(),
                actual_isolation.name()
            ),
            Self::SecretMaterialKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "secret material kind mismatch: expected {}, got {}",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::SigningKeyLengthInvalid {
                scheme_id,
                actual_bytes,
            } => write!(
                f,
                "invalid signing-key byte length {actual_bytes} for scheme {}",
                scheme_id.name()
            ),
            Self::VerifyingKeyLengthInvalid {
                scheme_id,
                actual_bytes,
            } => write!(
                f,
                "invalid verifying-key byte length {actual_bytes} for scheme {}",
                scheme_id.name()
            ),
            Self::SignatureLengthOutOfBounds {
                scheme_id,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "signature length {actual_bytes} out of bounds {min_bytes}..={max_bytes} for scheme {}",
                scheme_id.name()
            ),
            Self::ZeroSigningKeyBytes { scheme_id } => write!(
                f,
                "all-zero signing-key bytes refused for scheme {}",
                scheme_id.name()
            ),
            Self::ZeroVerifyingKeyBytes { scheme_id } => write!(
                f,
                "all-zero verifying-key bytes refused for scheme {}",
                scheme_id.name()
            ),
            Self::ZeroSignatureBytes { scheme_id } => write!(
                f,
                "all-zero signature bytes refused for scheme {}",
                scheme_id.name()
            ),
            Self::ZeroPublicKeyCommitment => {
                write!(f, "all-zero 64-byte public-key commitment refused")
            }
            Self::MissingCompositeComponentCommitments { scheme_id } => write!(
                f,
                "missing RFC 10073 composite component commitments for scheme {}",
                scheme_id.name()
            ),
            Self::UnexpectedCompositeComponentCommitments { scheme_id } => write!(
                f,
                "unexpected composite component commitments on single-scheme {}",
                scheme_id.name()
            ),
            Self::ZeroCompositeComponentCommitment { scheme_id } => write!(
                f,
                "all-zero composite component commitment refused for scheme {}",
                scheme_id.name()
            ),
            Self::DuplicateCompositeComponentCommitment { scheme_id } => write!(
                f,
                "colliding composite component commitment refused for scheme {}",
                scheme_id.name()
            ),
            Self::LayerRoleMismatch {
                expected_role,
                actual_role,
            } => write!(
                f,
                "signature layer role mismatch: expected {}, got {}",
                expected_role.name(),
                actual_role.name()
            ),
            Self::ContextPolicyMismatch {
                expected_policy,
                actual_policy,
            } => write!(
                f,
                "signature context policy mismatch: expected {}, got {}",
                expected_policy.name(),
                actual_policy.name()
            ),
            Self::SchemeDisallowedForLayerRole {
                scheme_id,
                layer_role,
            } => write!(
                f,
                "signature scheme {} is disallowed on layer role {}",
                scheme_id.name(),
                layer_role.name()
            ),
            Self::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id,
                layer_role,
                context_policy,
            } => write!(
                f,
                "context policy {} is disallowed for scheme {} on layer role {}",
                context_policy.name(),
                scheme_id.name(),
                layer_role.name()
            ),
            Self::DomainContextLengthOutOfBounds {
                context_policy,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "domain-context length {actual_bytes} out of bounds {min_bytes}..={max_bytes} under policy {}",
                context_policy.name()
            ),
            Self::MessageLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "message length {actual_bytes} out of bounds {min_bytes}..={max_bytes}"
            ),
            Self::ReplayBindingDisallowedForLayer {
                layer_role,
                expected_mode,
                actual_kind,
            } => {
                let expected_label = match expected_mode {
                    None => "none",
                    Some(mode) => mode.name(),
                };
                write!(
                    f,
                    "replay binding {} is disallowed on layer {} (expected mode {expected_label})",
                    actual_kind.name(),
                    layer_role.name()
                )
            }
            Self::ZeroExplicitRotationNonce => {
                write!(f, "zero explicit rotation counter is refused")
            }
            Self::TooManyDeclaredComponentExclusions {
                actual_count,
                max_count,
            } => write!(
                f,
                "declared component exclusions count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ZeroDeclaredComponentExclusion => {
                write!(f, "all-zero 64-byte declared component exclusion refused")
            }
            Self::CollaboratorSetMismatch {
                declared_scheme,
                expected_set,
                actual_set,
            } => write!(
                f,
                "collaborator set mismatch for scheme {}: expected {}, got {}",
                declared_scheme.name(),
                expected_set.name(),
                actual_set.name()
            ),
            Self::PqRotationAuthorityMismatch {
                declared_scheme,
                expected_authority,
                actual_authority,
            } => write!(
                f,
                "PQ rotation authority mismatch for scheme {}: expected {expected_authority}, got {actual_authority}",
                declared_scheme.name()
            ),
            Self::AddressDerivationForbiddenOnSignaturePort => {
                write!(f, "address derivation is forbidden on signature-port")
            }
            Self::SubsetPublicKeyRecoveryForbiddenOnSignaturePort => {
                write!(
                    f,
                    "subset-only public-key recovery is forbidden on signature-port"
                )
            }
            Self::EmptyAcceptedSlotForms { slot } => write!(
                f,
                "member declaration accepted forms for slot {} cannot be empty",
                slot.name()
            ),
            Self::ForeignSchemeFormInMemberDeclaration {
                declared_scheme,
                slot,
            } => write!(
                f,
                "foreign-scheme form descriptor in slot {} for declared scheme {}",
                slot.name(),
                declared_scheme.name()
            ),
            Self::DisallowedMessageFormInMemberDeclaration {
                declared_scheme,
                message_form,
            } => write!(
                f,
                "message form {} is disallowed for declared scheme {}",
                message_form.name(),
                declared_scheme.name()
            ),
            Self::EmittedFormMismatchForScheme { declared_scheme } => write!(
                f,
                "emitted output form descriptor mismatches declared scheme {}",
                declared_scheme.name()
            ),
        }
    }
}
