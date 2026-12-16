//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`KdfDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::KdfDeclarationError;

impl Display for KdfDeclarationError {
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
            Self::EmptyCustomDomainLabel => {
                write!(f, "custom KDF domain customization label cannot be empty")
            }
            Self::CustomDomainLabelExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "custom KDF domain customization label length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidCustomDomainLabelAscii => write!(
                f,
                "custom KDF domain customization label must be non-padded printable ASCII (0x20..=0x7E)"
            ),
            Self::ReservedProtocolDomainLabel { attempted_label } => write!(
                f,
                "custom KDF domain customization label collides with reserved protocol domain ({} bytes)",
                attempted_label.len()
            ),
            Self::OutputWidthBelowMinimum {
                actual_bytes,
                min_bytes,
            } => write!(
                f,
                "KDF output width {actual_bytes} bytes is below minimum {min_bytes} bytes"
            ),
            Self::OutputWidthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "KDF output width {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::OutputBitLengthOverflow { actual_bytes } => write!(
                f,
                "KDF output width {actual_bytes} bytes overflows usize bit-length multiplication"
            ),
            Self::PublicSingleUseKeyMaterialForbidden { slot_kind } => write!(
                f,
                "non-secret public single-use material cannot serve as KDF key input ({})",
                slot_kind.name()
            ),
            Self::KeyLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "KDF key byte length {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::InvalidDualKemCapsuleForm { actual_form } => write!(
                f,
                "dual-KEM capsule transcript requires alternative_d_dual_entitlement capsule form (actual {})",
                actual_form.name()
            ),
            Self::IncompatibleSidecarWrapSuite {
                credential_form,
                wrap_suite,
            } => write!(
                f,
                "incompatible sidecar wrap suite {} for credential form {}",
                wrap_suite.name(),
                credential_form.name()
            ),
            Self::PublicSingleUseOutputForbidden => write!(
                f,
                "non-secret public single-use form cannot carry secret KDF output"
            ),
            Self::DecryptedCredentialOutputForbidden => write!(
                f,
                "decrypted_credential material classification is forbidden on KDF outputs"
            ),
            Self::OutputFormByteLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "KDF output form byte length {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::OperationModeProfileMismatch {
                operation_mode,
                domain_profile,
            } => write!(
                f,
                "KDF operation mode {} disagrees with domain profile {}",
                operation_mode.name(),
                domain_profile.name()
            ),
            Self::CustomizationPolicyProfileMismatch { domain_profile } => write!(
                f,
                "KDF customization policy disagrees with domain profile {}",
                domain_profile.name()
            ),
            Self::OutputWidthFormLengthMismatch {
                declared_width_bytes,
                output_form_bytes,
            } => write!(
                f,
                "KDF output width {declared_width_bytes} bytes disagrees with target output form {output_form_bytes} bytes"
            ),
            Self::ProfileOutputFormIncompatible {
                domain_profile,
                output_kind,
                output_bytes,
            } => write!(
                f,
                "KDF domain profile {} is incompatible with output form {} ({output_bytes} bytes)",
                domain_profile.name(),
                output_kind.name()
            ),
            Self::EmptyDeclarationCapabilitySet { domain } => write!(
                f,
                "KDF member declaration capability set {} cannot be empty",
                domain.name()
            ),
            Self::UnsupportedMemberOperationMode {
                member,
                operation_mode,
            } => write!(
                f,
                "KDF member {} does not support operation mode {}",
                member.name(),
                operation_mode.name()
            ),
            Self::SecondaryKeySetInconsistentWithMode { member } => write!(
                f,
                "KDF member {} secondary-key capability set is inconsistent with dual_prf_combine mode presence",
                member.name()
            ),
            Self::UnsupportedMemberDomainProfile {
                member,
                domain_profile,
            } => write!(
                f,
                "KDF member {} does not support domain profile {}",
                member.name(),
                domain_profile.name()
            ),
            Self::InvalidDeclarationByteBounds {
                min_bytes,
                max_bytes,
                ceiling_bytes,
            } => write!(
                f,
                "invalid KDF member declaration byte bounds ({min_bytes}..={max_bytes}, ceiling {ceiling_bytes})"
            ),
            Self::IrreversibleEffectForbiddenOnKdfPort { finality } => write!(
                f,
                "irreversible finality {} is forbidden on pure stateless kdf-port members",
                finality.name()
            ),
            Self::InvalidCrashRepetitionForPureKdf { crash_repetition } => write!(
                f,
                "crash repetition {} is invalid for pure stateless kdf-port members",
                crash_repetition.name()
            ),
            Self::InvalidPostAdmissionRefusalFlags {
                can_raise_post_admission_refusal,
                post_effect_refusal_possible,
            } => write!(
                f,
                "invalid kdf-port post-admission refusal flags (can_raise={can_raise_post_admission_refusal}, post_effect={post_effect_refusal_possible})"
            ),
        }
    }
}

impl Error for KdfDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
