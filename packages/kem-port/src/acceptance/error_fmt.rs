//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`KemCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{KemCollaboratorProfile, KemIdentityBindingForm};

use super::interface::KemCompositionRefusal;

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

fn format_identity_binding_form(
    f: &mut Formatter<'_>,
    binding: KemIdentityBindingForm,
) -> std::fmt::Result {
    match binding {
        KemIdentityBindingForm::AssetDeployment { deployment_id_form } => write!(
            f,
            "{}({})",
            binding.identity_scope().name(),
            deployment_id_form.name()
        ),
        KemIdentityBindingForm::EntitlementToken {
            deployment_id_form,
            entitlement_id_form,
        } => write!(
            f,
            "{}({}, {})",
            binding.identity_scope().name(),
            deployment_id_form.name(),
            entitlement_id_form.name()
        ),
    }
}

impl Display for KemCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOperationDeliveryPurpose {
                identifier,
                operation,
                attempted_purpose,
            } => {
                let purpose_spelling = match attempted_purpose {
                    Some(purpose) => purpose.name(),
                    None => "none",
                };
                write!(
                    f,
                    "kem member {} operation {} refuses delivery purpose {}",
                    identifier.name(),
                    operation.name(),
                    purpose_spelling
                )
            }
            Self::OperationInputSlotsDisagreement {
                identifier,
                planned_operation,
                provided_slots_operation,
            } => write!(
                f,
                "kem member {} planned operation {} disagrees with input slots operation {}",
                identifier.name(),
                planned_operation.name(),
                provided_slots_operation.name()
            ),
            Self::Declaration(error) => write!(f, "{error}"),
            Self::HolderAssistedGrantUnderEntitlementScope {
                identifier,
                operation,
                identity_scope,
                credential_form,
                attempted_purpose,
                required_grant_scope,
            } => write!(
                f,
                "kem member {} operation {} refuses delivery purpose {} on {} ({}); holder-assisted grants require {}",
                identifier.name(),
                operation.name(),
                attempted_purpose.name(),
                credential_form.name(),
                identity_scope.name(),
                required_grant_scope.name()
            ),
            Self::SuiteKemConstructionMismatch {
                identifier,
                declared_construction,
                expected_construction,
            } => write!(
                f,
                "kem member {} declares construction {}, suite expects {}",
                identifier.name(),
                declared_construction.name(),
                expected_construction.name()
            ),
            Self::CompatibilityStatementFormMismatch {
                identifier,
                declared_form,
                expected_form,
            } => write!(
                f,
                "kem member {} declares statement form {}, suite expects {}",
                identifier.name(),
                declared_form.name(),
                expected_form.name()
            ),
            Self::CollaboratorSetMismatch {
                identifier,
                declared_collaborators,
                expected_collaborators,
            } => write!(
                f,
                "kem member {} declares collaborators {}, suite expects {}",
                identifier.name(),
                declared_collaborators.name(),
                expected_collaborators.name()
            ),
            Self::CollaboratorProfileMismatch {
                identifier,
                declared_profile,
                expected_profile,
            } => {
                write!(
                    f,
                    "kem member {} declares collaborator profile ",
                    identifier.name()
                )?;
                format_collaborator_profile(f, *declared_profile)?;
                write!(f, ", suite expects ")?;
                format_collaborator_profile(f, *expected_profile)
            }
            Self::UnsupportedSuiteKdf {
                identifier,
                capability_choice,
                suite_kdf,
            } => write!(
                f,
                "kem member {} ({}) refuses suite kdf {}",
                identifier.name(),
                capability_choice.name(),
                suite_kdf.name()
            ),
            Self::UnsupportedSidecarWrapSuite {
                identifier,
                credential_form,
                sidecar_wrap_suite,
            } => write!(
                f,
                "kem member {} ({}) refuses sidecar wrap suite {}",
                identifier.name(),
                credential_form.name(),
                sidecar_wrap_suite.name()
            ),
            Self::UnsupportedChainForms {
                identifier,
                capability_choice,
                chain_forms,
            } => write!(
                f,
                "kem member {} ({}) refuses chain forms {}",
                identifier.name(),
                capability_choice.name(),
                chain_forms.name()
            ),
            Self::UnsupportedVerifierForm {
                identifier,
                credential_form,
                verifier_form,
            } => write!(
                f,
                "kem member {} ({}) refuses verifier form {}",
                identifier.name(),
                credential_form.name(),
                verifier_form.name()
            ),
            Self::ParameterSetSlotFormMismatch {
                identifier,
                operation,
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::IssuanceSecretSlotFormMismatch {
                identifier,
                operation,
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::CredentialSlotFormMismatch {
                identifier,
                operation,
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::CapsuleSlotFormMismatch {
                identifier,
                operation,
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::SourceSingleUseScopeMismatch {
                identifier,
                operation,
                slot,
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects single-use scope {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::IdentityBindingScopeMismatch {
                identifier,
                operation,
                slot,
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects identity scope {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::IdentityBindingCapabilityMismatch {
                identifier,
                operation,
                slot,
                capability_choice,
                identity_binding,
            } => {
                write!(
                    f,
                    "kem member {} ({}) operation {} slot {} refuses identity binding ",
                    identifier.name(),
                    capability_choice.name(),
                    operation.name(),
                    slot.name()
                )?;
                format_identity_binding_form(f, *identity_binding)
            }
            Self::EntitlementIdChainFormsMismatch {
                identifier,
                operation,
                slot,
                chain_forms,
                expected_form,
                actual_form,
            } => write!(
                f,
                "kem member {} operation {} slot {} under chain forms {} expects {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                chain_forms.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::UnexpectedSingleUseInputForOperation {
                identifier,
                operation,
                actual_form,
            } => write!(
                f,
                "kem member {} operation {} consumes zero single-use inputs, received {actual_form}",
                identifier.name(),
                operation.name()
            ),
            Self::SingleUseInputPayloadKindMismatch {
                identifier,
                operation,
                slot,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects single-use payload kind {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::SingleUseInputScopeMismatch {
                identifier,
                operation,
                slot,
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects single-use wrapper scope {}, received {}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::SingleUseInputSecretMaterialMismatch {
                identifier,
                operation,
                slot,
                expected_material,
                expected_custody,
                actual_material,
                actual_custody,
            } => write!(
                f,
                "kem member {} operation {} slot {} expects secret {}:{} , received {}:{}",
                identifier.name(),
                operation.name(),
                slot.name(),
                expected_material.name(),
                expected_custody.name(),
                actual_material.name(),
                actual_custody.name()
            ),
            Self::SingleUseInputByteLengthOutOfBounds {
                identifier,
                operation,
                slot,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "kem member {} operation {} slot {} single-use byte length {actual_bytes} lies outside {min_bytes}..={max_bytes}",
                identifier.name(),
                operation.name(),
                slot.name()
            ),
        }
    }
}

impl Error for KemCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(error) => Some(error),
            Self::InvalidOperationDeliveryPurpose { .. }
            | Self::OperationInputSlotsDisagreement { .. }
            | Self::HolderAssistedGrantUnderEntitlementScope { .. }
            | Self::SuiteKemConstructionMismatch { .. }
            | Self::CompatibilityStatementFormMismatch { .. }
            | Self::CollaboratorSetMismatch { .. }
            | Self::CollaboratorProfileMismatch { .. }
            | Self::UnsupportedSuiteKdf { .. }
            | Self::UnsupportedSidecarWrapSuite { .. }
            | Self::UnsupportedChainForms { .. }
            | Self::UnsupportedVerifierForm { .. }
            | Self::ParameterSetSlotFormMismatch { .. }
            | Self::IssuanceSecretSlotFormMismatch { .. }
            | Self::CredentialSlotFormMismatch { .. }
            | Self::CapsuleSlotFormMismatch { .. }
            | Self::SourceSingleUseScopeMismatch { .. }
            | Self::IdentityBindingScopeMismatch { .. }
            | Self::IdentityBindingCapabilityMismatch { .. }
            | Self::EntitlementIdChainFormsMismatch { .. }
            | Self::UnexpectedSingleUseInputForOperation { .. }
            | Self::SingleUseInputPayloadKindMismatch { .. }
            | Self::SingleUseInputScopeMismatch { .. }
            | Self::SingleUseInputSecretMaterialMismatch { .. }
            | Self::SingleUseInputByteLengthOutOfBounds { .. } => None,
        }
    }
}
