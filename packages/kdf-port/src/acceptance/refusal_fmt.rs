//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`KdfCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::KdfContextKind;

use super::interface::KdfCompositionRefusal;

fn option_name<T: Copy>(value: Option<T>, name_of: fn(T) -> &'static str) -> &'static str {
    match value {
        Some(inner) => name_of(inner),
        None => "none",
    }
}

impl Display for KdfCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => write!(f, "{inner}"),
            Self::DecryptedCredentialKeyInputForbidden { slot } => write!(
                f,
                "decrypted_credential material is forbidden on KDF key slot {}",
                slot.name()
            ),
            Self::OperationModeNotAdmitted {
                member,
                operation_mode,
            } => write!(
                f,
                "KDF member {} does not admit operation mode {}",
                member.name(),
                operation_mode.name()
            ),
            Self::DomainProfileNotAdmitted {
                member,
                domain_profile,
            } => write!(
                f,
                "KDF member {} does not admit domain profile {}",
                member.name(),
                domain_profile.name()
            ),
            Self::SecondaryKeyPresenceMismatch {
                operation_mode,
                secondary_key_present,
            } => write!(
                f,
                "KDF operation mode {} disagrees with secondary_key_present={secondary_key_present}",
                operation_mode.name()
            ),
            Self::KeyKindNotAdmitted {
                member,
                slot,
                key_kind,
            } => write!(
                f,
                "KDF member {} does not admit key kind {} on slot {}",
                member.name(),
                key_kind.name(),
                slot.name()
            ),
            Self::ContextKindNotAdmitted {
                member,
                context_kind,
            } => write!(
                f,
                "KDF member {} does not admit context kind {}",
                member.name(),
                context_kind.name()
            ),
            Self::CustomizationLengthOutOfMemberBounds {
                member,
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "KDF member {} customization length {actual_bytes} bytes is outside {min_bytes}..={max_bytes}",
                member.name()
            ),
            Self::OutputWidthOutOfMemberBounds {
                member,
                output_width,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "KDF member {} output width {} ({} bytes) is outside {min_bytes}..={max_bytes}",
                member.name(),
                output_width.kind().name(),
                output_width.byte_length()
            ),
            Self::KeyLengthOutOfMemberBounds {
                member,
                slot,
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "KDF member {} slot {} key length {actual_bytes} bytes is outside {min_bytes}..={max_bytes}",
                member.name(),
                slot.name()
            ),
            Self::ContextFormExceedsMemberCeiling {
                member,
                context_kind,
                required_capacity_bytes,
                max_context_bytes,
            } => write!(
                f,
                "KDF member {} context kind {} requires {required_capacity_bytes} bytes exceeding ceiling {max_context_bytes}",
                member.name(),
                context_kind.name()
            ),
            Self::ProfileContextKindMismatch {
                domain_profile,
                expected_context_kind,
                actual_context_kind,
            } => write!(
                f,
                "KDF domain profile {} expected context kind {} but received {}",
                domain_profile.name(),
                option_name(*expected_context_kind, KdfContextKind::name),
                actual_context_kind.name()
            ),
            Self::OutputKindDisallowedForProfile {
                domain_profile,
                output_kind,
            } => write!(
                f,
                "KDF domain profile {} disallows output kind {}",
                domain_profile.name(),
                output_kind.name()
            ),
            Self::CustodyProtectedOutputForbiddenForProfile {
                domain_profile,
                material_kind,
            } => write!(
                f,
                "ephemeral KDF domain profile {} forbids custody_protected output material {}",
                domain_profile.name(),
                material_kind.name()
            ),
            Self::EncapsulatedKeyInputDisallowedForProfile {
                domain_profile,
                key_kind,
            } => write!(
                f,
                "KDF domain profile {} disallows encapsulated key input kind {}",
                domain_profile.name(),
                key_kind.name()
            ),
            Self::ClassicalMemberPostQuantumCapabilityRefused {
                member,
                capability_choice,
            } => write!(
                f,
                "classical KDF member {} refuses post-quantum capability choice {}",
                member.name(),
                capability_choice.name()
            ),
            Self::SidecarWrapSuiteMismatch {
                member,
                expected_wrap_suite,
                actual_wrap_suite,
            } => write!(
                f,
                "KDF member {} requires sidecar wrap suite {} but received {}",
                member.name(),
                expected_wrap_suite.name(),
                actual_wrap_suite.name()
            ),
            Self::SidecarCredentialFormMismatch {
                context_credential_form,
                primary_key_credential_form,
            } => write!(
                f,
                "sidecar context credential form {} disagrees with primary key credential form {}",
                context_credential_form.name(),
                option_name(*primary_key_credential_form, CredentialForm::name)
            ),
            Self::PieceGroupLayoutBindingViolation {
                domain_profile,
                piece_group_key_form,
                context_counter_layout,
            } => write!(
                f,
                "KDF domain profile {} piece-group key form {} disagrees with context counter layout {}",
                domain_profile.name(),
                piece_group_key_form.name(),
                option_name(*context_counter_layout, CounterLayout::name)
            ),
            Self::KemEncapsulatedLatticeRelationViolation {
                primary_key_kind,
                primary_key_bytes,
                primary_key_custody_class,
                primary_key_scope,
                output_encapsulated_key_form,
                context_credential_form,
            } => write!(
                f,
                "kem_encapsulated_key primary key {} ({primary_key_bytes} bytes, custody={}, scope={}) violates lattice relation (output={}, context={})",
                primary_key_kind.name(),
                option_name(*primary_key_custody_class, SecretCustodyClass::name),
                option_name(*primary_key_scope, SingleUseScope::name),
                option_name(
                    *output_encapsulated_key_form,
                    EncapsulatedKeyFormDescriptor::name
                ),
                option_name(*context_credential_form, CredentialForm::name)
            ),
            Self::DualKemHalvesRelationViolation {
                primary_key,
                secondary_key,
                capsule_form,
                output_scope,
            } => write!(
                f,
                "alternative_d_dual_kem halves (primary={} {}B, secondary={} {}B, capsule={}, output_scope={}) violate dual-KEM relation",
                primary_key.kind().name(),
                primary_key.declared_key_byte_length(),
                secondary_key.kind().name(),
                secondary_key.declared_key_byte_length(),
                capsule_form.name(),
                option_name(*output_scope, SingleUseScope::name)
            ),
            Self::Q17gHybridHalvesRelationViolation {
                primary_key_kind,
                primary_key_bytes,
                secondary_key_kind,
                secondary_key_bytes,
            } => write!(
                f,
                "q17g_hybrid_kem halves (primary={} {primary_key_bytes}B, secondary={} {secondary_key_bytes}B) violate (32B ML-KEM-1024, 48B P-384) memory_only unscoped relation",
                primary_key_kind.name(),
                secondary_key_kind.name()
            ),
            Self::SingleUseScopeInheritanceMismatch {
                expected_output_scope,
                primary_key_scope,
            } => write!(
                f,
                "single-use output scope {} disagrees with primary key scope {}",
                expected_output_scope.name(),
                option_name(*primary_key_scope, SingleUseScope::name)
            ),
            Self::CustomDualPrfScopeConflict {
                primary_scope,
                secondary_scope,
            } => write!(
                f,
                "custom_dual_prf_label cannot combine conflicting primary scope {} and secondary scope {}",
                primary_scope.name(),
                secondary_scope.name()
            ),
            Self::IncoherentSuitePosture {
                statement_form,
                suite_kdf,
                capability_choice,
                credential_form,
            } => write!(
                f,
                "incoherent KDF suite posture (statement={}, kdf={}, capability={}, credential={})",
                statement_form.name(),
                suite_kdf.name(),
                capability_choice.name(),
                credential_form.name()
            ),
            Self::SuiteKdfMemberMismatch {
                member,
                expected_suite_kdf,
            } => write!(
                f,
                "KDF member {} disagrees with suite posture KDF {}",
                member.name(),
                expected_suite_kdf.name()
            ),
            Self::PairwiseProfileDisallowedInDeploymentSuite { domain_profile } => write!(
                f,
                "pairwise KDF domain profile {} cannot bind to a deployment compatibility suite",
                domain_profile.name()
            ),
            Self::FirstFinderEscrowPolicyViolation {
                domain_profile,
                credential_form,
                attempted_scope,
            } => write!(
                f,
                "first_finder_escrow policy refused KDF profile {} under credential {} (attempted_scope={})",
                domain_profile.name(),
                credential_form.name(),
                option_name(*attempted_scope, IdentityScope::name)
            ),
            Self::SuiteSlotBindingMismatch {
                posture_credential_form,
                posture_counter_layout,
                bound_credential_form,
                bound_identity_scope,
                bound_counter_layout,
            } => write!(
                f,
                "suite posture (credential={}, layout={}) disagrees with stage bindings (credential={}, scope={}, layout={})",
                posture_credential_form.name(),
                option_name(*posture_counter_layout, CounterLayout::name),
                option_name(*bound_credential_form, CredentialForm::name),
                option_name(*bound_identity_scope, IdentityScope::name),
                option_name(*bound_counter_layout, CounterLayout::name)
            ),
        }
    }
}

impl Error for KdfCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::DecryptedCredentialKeyInputForbidden { .. }
            | Self::OperationModeNotAdmitted { .. }
            | Self::DomainProfileNotAdmitted { .. }
            | Self::SecondaryKeyPresenceMismatch { .. }
            | Self::KeyKindNotAdmitted { .. }
            | Self::ContextKindNotAdmitted { .. }
            | Self::CustomizationLengthOutOfMemberBounds { .. }
            | Self::OutputWidthOutOfMemberBounds { .. }
            | Self::KeyLengthOutOfMemberBounds { .. }
            | Self::ContextFormExceedsMemberCeiling { .. }
            | Self::ProfileContextKindMismatch { .. }
            | Self::OutputKindDisallowedForProfile { .. }
            | Self::CustodyProtectedOutputForbiddenForProfile { .. }
            | Self::EncapsulatedKeyInputDisallowedForProfile { .. }
            | Self::ClassicalMemberPostQuantumCapabilityRefused { .. }
            | Self::SidecarWrapSuiteMismatch { .. }
            | Self::SidecarCredentialFormMismatch { .. }
            | Self::PieceGroupLayoutBindingViolation { .. }
            | Self::KemEncapsulatedLatticeRelationViolation { .. }
            | Self::DualKemHalvesRelationViolation { .. }
            | Self::Q17gHybridHalvesRelationViolation { .. }
            | Self::SingleUseScopeInheritanceMismatch { .. }
            | Self::CustomDualPrfScopeConflict { .. }
            | Self::IncoherentSuitePosture { .. }
            | Self::SuiteKdfMemberMismatch { .. }
            | Self::PairwiseProfileDisallowedInDeploymentSuite { .. }
            | Self::FirstFinderEscrowPolicyViolation { .. }
            | Self::SuiteSlotBindingMismatch { .. } => None,
        }
    }
}
