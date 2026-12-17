//! Private cross-slot KDF relation, single-use scope inheritance, and custom dual-PRF scope helpers for [`super::accept_kdf`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, C12_MP_ENCAPSULATED_KEY_BYTES,
    EncapsulatedKeyFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor,
    KdfCrossSlotRelation, KdfDomainProfile, KdfInheritedSlotProperty, KdfInputSlot,
    KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfOutputFormDescriptor, KdfOutputSlotInheritance,
    KdfSlotForms,
};

use super::interface::{InternalAcceptanceCheckReturn, KdfAcceptanceParams, KdfCompositionRefusal};

pub(super) const fn output_encapsulated_key_form(
    output_form: KdfOutputFormDescriptor,
) -> Option<EncapsulatedKeyFormDescriptor> {
    match output_form {
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        }
        | KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => Some(encapsulated_key_form),
        KdfOutputFormDescriptor::MultiUseSecret { .. }
        | KdfOutputFormDescriptor::SingleUseSecret { .. }
        | KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
        | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. } => None,
    }
}

pub(super) const fn output_single_use_scope(
    output_form: KdfOutputFormDescriptor,
) -> Option<SingleUseScope> {
    match output_form {
        KdfOutputFormDescriptor::MultiUseSecret { .. }
        | KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
        | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. } => None,
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
            Some(single_use_form.scope())
        }
        KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. } => Some(SingleUseScope::Unscoped),
        KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => Some(encapsulated_key_form.identity_scope().to_single_use_scope()),
    }
}

const fn key_secret_custody_class(key: KdfKeyInputFormDescriptor) -> Option<SecretCustodyClass> {
    match key {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form } => {
            Some(secret_form.custody_class())
        }
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => {
            single_use_form.custody_class()
        }
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey { .. } => None,
    }
}

const fn key_single_use_scope(key: KdfKeyInputFormDescriptor) -> Option<SingleUseScope> {
    match key {
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => {
            Some(single_use_form.scope())
        }
        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => Some(encapsulated_key_form.identity_scope().to_single_use_scope()),
        KdfKeyInputFormDescriptor::MultiUseSecret { .. }
        | KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey { .. } => None,
    }
}

fn is_unscoped_memory_only_secret_of_width(
    key: KdfKeyInputFormDescriptor,
    expected_bytes: usize,
) -> bool {
    let secret_kind = match key.kind() {
        KdfKeyInputKind::MultiUseSecret | KdfKeyInputKind::SingleUseSecret => true,
        KdfKeyInputKind::MultiUseEncapsulatedKey | KdfKeyInputKind::SingleUseEncapsulatedKey => {
            false
        }
    };
    secret_kind
        && key_secret_custody_class(key) == Some(SecretCustodyClass::MemoryOnly)
        && key.identity_scope().is_none()
        && key.declared_key_byte_length() == expected_bytes
}

const fn is_c12_mp_lattice_half(key: KdfKeyInputFormDescriptor) -> bool {
    match key {
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => {
            let is_c12 = match encapsulated_key_form {
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                | EncapsulatedKeyFormDescriptor::C12MpCat3Asset => true,
                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement
                | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement
                | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => false,
            };
            is_c12 && encapsulated_key_form.key_byte_length() == C12_MP_ENCAPSULATED_KEY_BYTES
        }
        KdfKeyInputFormDescriptor::MultiUseSecret { .. }
        | KdfKeyInputFormDescriptor::SingleUseSecret { .. } => false,
    }
}

const fn is_bls12_381_entitlement_half(key: KdfKeyInputFormDescriptor) -> bool {
    match key {
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => {
            let is_bls_entitlement = match encapsulated_key_form {
                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement => true,
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement
                | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement
                | EncapsulatedKeyFormDescriptor::C12MpCat3Asset => false,
            };
            is_bls_entitlement
                && encapsulated_key_form.key_byte_length() == BLS12_381_GT_ENCAPSULATED_KEY_BYTES
        }
        KdfKeyInputFormDescriptor::MultiUseSecret { .. }
        | KdfKeyInputFormDescriptor::SingleUseSecret { .. } => false,
    }
}

pub(super) fn check_cross_slot_relations(
    params: &KdfAcceptanceParams,
    slot_forms: KdfSlotForms,
) -> InternalAcceptanceCheckReturn {
    let member = params.declaration.member();
    let domain_profile = params.plan_params.domain_profile();
    let target_output_form = params.plan_params.target_output_form();

    if params
        .declaration
        .required_cross_slot_relations()
        .contains(&KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms)
        || !member.is_post_quantum_capable()
    {
        for capability_choice in [
            slot_forms.primary_key.capability_choice(),
            slot_forms
                .secondary_key
                .and_then(KdfKeyInputFormDescriptor::capability_choice),
            slot_forms.derivation_context.capability_choice(),
            target_output_form.capability_choice(),
        ]
        .into_iter()
        .flatten()
        {
            if !member.admits_capability_choice(capability_choice) {
                return Err(
                    KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused {
                        member,
                        capability_choice,
                    },
                );
            }
        }
    }

    if let KdfContextFormDescriptor::SidecarParameterSetGroup { wrap_suite, .. } =
        slot_forms.derivation_context
    {
        let expected_wrap_suite = member.to_sidecar_wrap_suite();
        if wrap_suite != expected_wrap_suite {
            return Err(KdfCompositionRefusal::SidecarWrapSuiteMismatch {
                member,
                expected_wrap_suite,
                actual_wrap_suite: wrap_suite,
            });
        }
    }

    if domain_profile == KdfDomainProfile::SidecarWrappingMask
        && let KdfContextFormDescriptor::SidecarParameterSetGroup {
            credential_form, ..
        } = slot_forms.derivation_context
        && slot_forms.primary_key.credential_form() != Some(credential_form)
    {
        return Err(KdfCompositionRefusal::SidecarCredentialFormMismatch {
            context_credential_form: credential_form,
            primary_key_credential_form: slot_forms.primary_key.credential_form(),
        });
    }

    match target_output_form {
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form,
        }
        | KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form,
        } => {
            let context_counter_layout = slot_forms.derivation_context.counter_layout();
            if context_counter_layout != Some(piece_group_key_form.counter_layout()) {
                return Err(KdfCompositionRefusal::PieceGroupLayoutBindingViolation {
                    domain_profile,
                    piece_group_key_form,
                    context_counter_layout,
                });
            }
        }
        KdfOutputFormDescriptor::MultiUseSecret { .. }
        | KdfOutputFormDescriptor::SingleUseSecret { .. }
        | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => {}
    }

    if domain_profile == KdfDomainProfile::KemEncapsulatedKey {
        let primary_key_bytes = slot_forms.primary_key.declared_key_byte_length();
        let primary_key_custody_class = key_secret_custody_class(slot_forms.primary_key);
        let primary_key_scope = key_single_use_scope(slot_forms.primary_key);
        let out_enc_form = output_encapsulated_key_form(target_output_form);
        let context_credential_form = slot_forms.derivation_context.credential_form();
        let context_disagrees = match context_credential_form {
            None => false,
            Some(cred_form) => match out_enc_form {
                Some(enc_form) => cred_form != enc_form.credential_form(),
                None => match cred_form {
                    CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => false,
                    CredentialForm::BonehBoyenBls12_381Asset
                    | CredentialForm::BonehBoyenBls12_381Entitlement
                    | CredentialForm::BonehBoyenBn254Asset
                    | CredentialForm::BonehBoyenBn254Entitlement
                    | CredentialForm::AlternativeDDualEntitlement => true,
                },
            },
        };
        if primary_key_custody_class == Some(SecretCustodyClass::CustodyProtected)
            || primary_key_scope == Some(SingleUseScope::EntitlementScope)
            || (primary_key_bytes != KDF_OUTPUT_256_BYTES
                && primary_key_bytes != KDF_OUTPUT_512_BYTES)
            || context_disagrees
        {
            return Err(
                KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation {
                    primary_key_kind: slot_forms.primary_key.kind(),
                    primary_key_bytes,
                    primary_key_custody_class,
                    primary_key_scope,
                    output_encapsulated_key_form: out_enc_form,
                    context_credential_form,
                },
            );
        }
    }

    if domain_profile == KdfDomainProfile::AlternativeDDualKem
        && let (
            Some(secondary),
            KdfContextFormDescriptor::DualKemCapsuleTranscript { capsule_form, .. },
        ) = (slot_forms.secondary_key, slot_forms.derivation_context)
    {
        let output_scope = output_single_use_scope(target_output_form);
        let asset_scoped_secret_output = match target_output_form {
            KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
                single_use_form.scope() == SingleUseScope::AssetScope
            }
            KdfOutputFormDescriptor::MultiUseSecret { .. }
            | KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
            | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. }
            | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
            | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => false,
        };
        if !is_c12_mp_lattice_half(slot_forms.primary_key)
            || !is_bls12_381_entitlement_half(secondary)
            || asset_scoped_secret_output
        {
            return Err(KdfCompositionRefusal::DualKemHalvesRelationViolation {
                primary_key: slot_forms.primary_key,
                secondary_key: secondary,
                capsule_form,
                output_scope,
            });
        }
    }

    if domain_profile == KdfDomainProfile::Q17gHybridKem
        && let Some(secondary) = slot_forms.secondary_key
        && (!is_unscoped_memory_only_secret_of_width(slot_forms.primary_key, KDF_OUTPUT_256_BYTES)
            || !is_unscoped_memory_only_secret_of_width(secondary, KDF_OUTPUT_384_BYTES))
    {
        return Err(KdfCompositionRefusal::Q17gHybridHalvesRelationViolation {
            primary_key_kind: slot_forms.primary_key.kind(),
            primary_key_bytes: slot_forms.primary_key.declared_key_byte_length(),
            secondary_key_kind: secondary.kind(),
            secondary_key_bytes: secondary.declared_key_byte_length(),
        });
    }

    if domain_profile != KdfDomainProfile::AlternativeDDualKem
        && target_output_form
            .inherited_slot_provenance(domain_profile)
            .contains(&KdfOutputSlotInheritance {
                source_slot: KdfInputSlot::PrimaryKey,
                property: KdfInheritedSlotProperty::SingleUseIdentityScope,
            })
        && let KdfOutputFormDescriptor::SingleUseSecret { single_use_form } = target_output_form
    {
        let expected_output_scope = single_use_form.scope();
        let primary_key_scope = slot_forms
            .primary_key
            .identity_scope()
            .map(IdentityScope::to_single_use_scope);
        if primary_key_scope != Some(expected_output_scope) {
            return Err(KdfCompositionRefusal::SingleUseScopeInheritanceMismatch {
                expected_output_scope,
                primary_key_scope,
            });
        }
    }

    if domain_profile == KdfDomainProfile::CustomDualPrfLabel
        && let (Some(primary_scope), Some(secondary)) = (
            slot_forms.primary_key.identity_scope(),
            slot_forms.secondary_key,
        )
        && let Some(secondary_scope) = secondary.identity_scope()
        && primary_scope != secondary_scope
    {
        return Err(KdfCompositionRefusal::CustomDualPrfScopeConflict {
            primary_scope,
            secondary_scope,
        });
    }

    Ok(())
}
