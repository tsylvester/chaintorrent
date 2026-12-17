//! Private slot-validation, capability-bound, profile, cross-slot-relation, suite-posture, and projection helpers for [`super::accept_kdf`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use crate::declaration::{
    KdfContextKind, KdfDomainProfile, KdfInputSlot, KdfKeyInputFormDescriptor, KdfKeyInputKind,
    KdfOutputFormDescriptor, KdfOutputKind, KdfSlotForms,
};

use super::interface::{
    BOUNDED_PUBLIC_TRANSCRIPT_MIN_CONTEXT_BYTES, DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES,
    DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES, InternalAcceptanceCheckReturn,
    KdfAcceptanceParams, KdfCompositionRefusal, PAIRWISE_SESSION_TRANSCRIPT_MIN_CONTEXT_BYTES,
    SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES,
};

const fn key_material_kind(key: KdfKeyInputFormDescriptor) -> Option<SecretMaterialKind> {
    match key {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form } => {
            Some(secret_form.material_kind())
        }
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => {
            single_use_form.material_kind()
        }
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey { .. } => None,
    }
}

const fn min_context_capacity_bytes(context_kind: KdfContextKind) -> usize {
    match context_kind {
        KdfContextKind::BoundedPublicTranscript => BOUNDED_PUBLIC_TRANSCRIPT_MIN_CONTEXT_BYTES,
        KdfContextKind::PairwiseSessionTranscript => PAIRWISE_SESSION_TRANSCRIPT_MIN_CONTEXT_BYTES,
        KdfContextKind::DeploymentPieceGroup => DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES,
        KdfContextKind::SidecarParameterSetGroup => SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES,
        KdfContextKind::DualKemCapsuleTranscript => DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES,
    }
}

pub(super) fn check_slots_and_member_bounds(
    params: &KdfAcceptanceParams,
    slot_forms: KdfSlotForms,
) -> InternalAcceptanceCheckReturn {
    slot_forms
        .primary_key
        .validate()
        .map_err(KdfCompositionRefusal::Declaration)?;
    if let Some(secondary) = slot_forms.secondary_key {
        secondary
            .validate()
            .map_err(KdfCompositionRefusal::Declaration)?;
    }
    slot_forms
        .derivation_context
        .validate()
        .map_err(KdfCompositionRefusal::Declaration)?;

    if key_material_kind(slot_forms.primary_key) == Some(SecretMaterialKind::DecryptedCredential) {
        return Err(
            KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
                slot: KdfInputSlot::PrimaryKey,
            },
        );
    }
    if let Some(secondary) = slot_forms.secondary_key
        && key_material_kind(secondary) == Some(SecretMaterialKind::DecryptedCredential)
    {
        return Err(
            KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
                slot: KdfInputSlot::SecondaryKey,
            },
        );
    }

    let member = params.declaration.member();
    let operation_mode = params.plan_params.operation_mode();
    if !params
        .declaration
        .accepted_operation_modes()
        .contains(&operation_mode)
    {
        return Err(KdfCompositionRefusal::OperationModeNotAdmitted {
            member,
            operation_mode,
        });
    }

    let domain_profile = params.plan_params.domain_profile();
    if !params
        .declaration
        .accepted_domain_profiles()
        .contains(&domain_profile)
    {
        return Err(KdfCompositionRefusal::DomainProfileNotAdmitted {
            member,
            domain_profile,
        });
    }

    let actual_customization_bytes = params.plan_params.effective_customization_bytes().len();
    let min_customization_bytes = params.declaration.min_customization_bytes();
    let max_customization_bytes = params.declaration.max_customization_bytes();
    if !(min_customization_bytes..=max_customization_bytes).contains(&actual_customization_bytes) {
        return Err(
            KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds {
                member,
                actual_bytes: actual_customization_bytes,
                min_bytes: min_customization_bytes,
                max_bytes: max_customization_bytes,
            },
        );
    }

    let output_width = params.plan_params.output_width();
    let min_output_bytes = params.declaration.min_output_bytes();
    let max_output_bytes = params.declaration.max_output_bytes();
    if !(min_output_bytes..=max_output_bytes).contains(&output_width.byte_length()) {
        return Err(KdfCompositionRefusal::OutputWidthOutOfMemberBounds {
            member,
            output_width,
            min_bytes: min_output_bytes,
            max_bytes: max_output_bytes,
        });
    }

    let secondary_key_present = slot_forms.secondary_key.is_some();
    if operation_mode.requires_secondary_key() != secondary_key_present {
        return Err(KdfCompositionRefusal::SecondaryKeyPresenceMismatch {
            operation_mode,
            secondary_key_present,
        });
    }

    let primary_kind = slot_forms.primary_key.kind();
    if !params
        .declaration
        .accepted_primary_key_kinds()
        .contains(&primary_kind)
    {
        return Err(KdfCompositionRefusal::KeyKindNotAdmitted {
            member,
            slot: KdfInputSlot::PrimaryKey,
            key_kind: primary_kind,
        });
    }
    if let Some(secondary) = slot_forms.secondary_key {
        let secondary_kind = secondary.kind();
        if !params
            .declaration
            .accepted_secondary_key_kinds()
            .contains(&secondary_kind)
        {
            return Err(KdfCompositionRefusal::KeyKindNotAdmitted {
                member,
                slot: KdfInputSlot::SecondaryKey,
                key_kind: secondary_kind,
            });
        }
    }

    let min_key_bytes = params.declaration.min_key_bytes();
    let max_key_bytes = params.declaration.max_key_bytes();
    let primary_bytes = slot_forms.primary_key.declared_key_byte_length();
    if !(min_key_bytes..=max_key_bytes).contains(&primary_bytes) {
        return Err(KdfCompositionRefusal::KeyLengthOutOfMemberBounds {
            member,
            slot: KdfInputSlot::PrimaryKey,
            actual_bytes: primary_bytes,
            min_bytes: min_key_bytes,
            max_bytes: max_key_bytes,
        });
    }
    if let Some(secondary) = slot_forms.secondary_key {
        let secondary_bytes = secondary.declared_key_byte_length();
        if !(min_key_bytes..=max_key_bytes).contains(&secondary_bytes) {
            return Err(KdfCompositionRefusal::KeyLengthOutOfMemberBounds {
                member,
                slot: KdfInputSlot::SecondaryKey,
                actual_bytes: secondary_bytes,
                min_bytes: min_key_bytes,
                max_bytes: max_key_bytes,
            });
        }
    }

    let context_kind = slot_forms.derivation_context.kind();
    if !params
        .declaration
        .accepted_context_kinds()
        .contains(&context_kind)
    {
        return Err(KdfCompositionRefusal::ContextKindNotAdmitted {
            member,
            context_kind,
        });
    }

    let required_capacity_bytes = min_context_capacity_bytes(context_kind);
    let max_context_bytes = params.declaration.max_context_bytes();
    if required_capacity_bytes > max_context_bytes {
        return Err(KdfCompositionRefusal::ContextFormExceedsMemberCeiling {
            member,
            context_kind,
            required_capacity_bytes,
            max_context_bytes,
        });
    }

    Ok(())
}

const fn is_ephemeral_memory_only_profile(domain_profile: KdfDomainProfile) -> bool {
    match domain_profile {
        KdfDomainProfile::PieceGroupCapsuleCoins
        | KdfDomainProfile::PublisherPieceGroupKey
        | KdfDomainProfile::KemEncapsulatedKey
        | KdfDomainProfile::AlternativeDDualKem
        | KdfDomainProfile::SidecarWrappingMask
        | KdfDomainProfile::PairingKemHedgeSeed
        | KdfDomainProfile::Q17gHybridKem
        | KdfDomainProfile::Q17gEnvelopeWrapKey
        | KdfDomainProfile::EnvelopeStreamMask => true,
        KdfDomainProfile::PublisherRoot
        | KdfDomainProfile::AssetSeed
        | KdfDomainProfile::ParameterSetIssuanceSeed
        | KdfDomainProfile::ParameterSetPublicCoins
        | KdfDomainProfile::PlaintextRootVerificationKey
        | KdfDomainProfile::HolderCustodySubkey
        | KdfDomainProfile::CustomDerivationLabel
        | KdfDomainProfile::CustomDualPrfLabel => false,
    }
}

const fn profile_admits_encapsulated_key_input(domain_profile: KdfDomainProfile) -> bool {
    match domain_profile {
        KdfDomainProfile::SidecarWrappingMask
        | KdfDomainProfile::AlternativeDDualKem
        | KdfDomainProfile::CustomDerivationLabel
        | KdfDomainProfile::CustomDualPrfLabel => true,
        KdfDomainProfile::PublisherRoot
        | KdfDomainProfile::AssetSeed
        | KdfDomainProfile::ParameterSetIssuanceSeed
        | KdfDomainProfile::ParameterSetPublicCoins
        | KdfDomainProfile::PieceGroupCapsuleCoins
        | KdfDomainProfile::PublisherPieceGroupKey
        | KdfDomainProfile::KemEncapsulatedKey
        | KdfDomainProfile::PlaintextRootVerificationKey
        | KdfDomainProfile::HolderCustodySubkey
        | KdfDomainProfile::PairingKemHedgeSeed
        | KdfDomainProfile::Q17gHybridKem
        | KdfDomainProfile::Q17gEnvelopeWrapKey
        | KdfDomainProfile::EnvelopeStreamMask => false,
    }
}

const fn is_encapsulated_key_kind(kind: KdfKeyInputKind) -> bool {
    match kind {
        KdfKeyInputKind::MultiUseEncapsulatedKey | KdfKeyInputKind::SingleUseEncapsulatedKey => {
            true
        }
        KdfKeyInputKind::MultiUseSecret | KdfKeyInputKind::SingleUseSecret => false,
    }
}

const fn custody_protected_output_material(
    output_form: KdfOutputFormDescriptor,
) -> Option<SecretMaterialKind> {
    match output_form {
        KdfOutputFormDescriptor::MultiUseSecret { secret_form } => {
            match secret_form.custody_class() {
                SecretCustodyClass::CustodyProtected => Some(secret_form.material_kind()),
                SecretCustodyClass::MemoryOnly => None,
            }
        }
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
            match single_use_form.secret_form() {
                Some(secret_form) => match secret_form.custody_class() {
                    SecretCustodyClass::CustodyProtected => Some(secret_form.material_kind()),
                    SecretCustodyClass::MemoryOnly => None,
                },
                None => None,
            }
        }
        KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
        | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. }
        | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => None,
    }
}

pub(super) fn check_profile_rules(
    domain_profile: KdfDomainProfile,
    target_output_form: KdfOutputFormDescriptor,
    slot_forms: KdfSlotForms,
) -> InternalAcceptanceCheckReturn {
    let actual_context_kind = slot_forms.derivation_context.kind();
    let expected_context_kind = domain_profile.required_context_kind();
    let kem_context_disallowed = domain_profile == KdfDomainProfile::KemEncapsulatedKey
        && match actual_context_kind {
            KdfContextKind::BoundedPublicTranscript | KdfContextKind::SidecarParameterSetGroup => {
                false
            }
            KdfContextKind::DeploymentPieceGroup
            | KdfContextKind::DualKemCapsuleTranscript
            | KdfContextKind::PairwiseSessionTranscript => true,
        };
    if expected_context_kind.is_some_and(|expected| expected != actual_context_kind)
        || (domain_profile != KdfDomainProfile::AlternativeDDualKem
            && actual_context_kind == KdfContextKind::DualKemCapsuleTranscript)
        || kem_context_disallowed
    {
        return Err(KdfCompositionRefusal::ProfileContextKindMismatch {
            domain_profile,
            expected_context_kind,
            actual_context_kind,
        });
    }

    let output_kind = target_output_form.kind();
    let output_kind_allowed = match output_kind {
        KdfOutputKind::MultiUseEncapsulatedKey | KdfOutputKind::SingleUseEncapsulatedKey => {
            domain_profile == KdfDomainProfile::KemEncapsulatedKey
                || domain_profile == KdfDomainProfile::AlternativeDDualKem
        }
        KdfOutputKind::MultiUsePieceGroupKey | KdfOutputKind::SingleUsePieceGroupKey => {
            domain_profile == KdfDomainProfile::PublisherPieceGroupKey
                || domain_profile == KdfDomainProfile::CustomDerivationLabel
        }
        KdfOutputKind::MultiUseSecret | KdfOutputKind::SingleUseSecret => true,
    };
    if !output_kind_allowed {
        return Err(KdfCompositionRefusal::OutputKindDisallowedForProfile {
            domain_profile,
            output_kind,
        });
    }

    if is_ephemeral_memory_only_profile(domain_profile)
        && let Some(material_kind) = custody_protected_output_material(target_output_form)
    {
        return Err(
            KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile {
                domain_profile,
                material_kind,
            },
        );
    }

    if !profile_admits_encapsulated_key_input(domain_profile) {
        let primary_kind = slot_forms.primary_key.kind();
        if is_encapsulated_key_kind(primary_kind) {
            return Err(
                KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile {
                    domain_profile,
                    key_kind: primary_kind,
                },
            );
        }
        if let Some(secondary) = slot_forms.secondary_key {
            let secondary_kind = secondary.kind();
            if is_encapsulated_key_kind(secondary_kind) {
                return Err(
                    KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile {
                        domain_profile,
                        key_kind: secondary_kind,
                    },
                );
            }
        }
    }

    Ok(())
}
