//! Exhaustive, zero-wildcard mapping from [`kdf_port::acceptance::KdfCompositionRefusal`] onto
//! `(KdfInputSlot, KdfReceiptFormMismatch)` for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use kdf_port::acceptance::KdfCompositionRefusal;
use kdf_port::declaration::{
    KdfContextFormDescriptor, KdfCrossSlotRelation, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfOutputFormDescriptor, KdfPlanParams, KdfSlotForms,
};
use kdf_port::error::KdfReceiptFormMismatch;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use crate::declaration::BLAKE3_KEYED_SUITE_KDF;

use super::interface::MappedReceiptRefusal;

const fn target_piece_group_key_form(
    output_form: KdfOutputFormDescriptor,
) -> Option<PieceGroupKeyFormDescriptor> {
    match output_form {
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form,
        }
        | KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form,
        } => Some(piece_group_key_form),
        KdfOutputFormDescriptor::MultiUseSecret { .. }
        | KdfOutputFormDescriptor::SingleUseSecret { .. }
        | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => None,
    }
}

const fn key_form_for_slot(
    slot: KdfInputSlot,
    slot_forms: KdfSlotForms,
) -> KdfKeyInputFormDescriptor {
    match slot {
        KdfInputSlot::SecondaryKey => match slot_forms.secondary_key {
            Some(secondary) => secondary,
            None => slot_forms.primary_key,
        },
        KdfInputSlot::PrimaryKey | KdfInputSlot::DerivationContext => slot_forms.primary_key,
    }
}

const fn scope_to_identity_scope(scope: SingleUseScope) -> Option<IdentityScope> {
    match scope {
        SingleUseScope::Unscoped => None,
        SingleUseScope::AssetScope => Some(IdentityScope::Asset),
        SingleUseScope::EntitlementScope => Some(IdentityScope::Entitlement),
    }
}

/// Exhaustively maps any pre-decode [`KdfCompositionRefusal`] onto a structured
/// [`MappedReceiptRefusal`] (`KdfInputSlot`, `KdfReceiptFormMismatch`) without panicking.
pub(super) fn map_composition_refusal(
    refusal: KdfCompositionRefusal,
    plan_params: &KdfPlanParams,
    slot_forms: KdfSlotForms,
) -> MappedReceiptRefusal {
    let target_output_form = plan_params.target_output_form();
    let piece_group_key_form = target_piece_group_key_form(target_output_form);
    let requested_width = plan_params.output_width();

    match refusal {
        KdfCompositionRefusal::Declaration(_) => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: slot_forms.primary_key,
            },
        },
        KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden { slot } => match slot {
            KdfInputSlot::PrimaryKey | KdfInputSlot::SecondaryKey => MappedReceiptRefusal {
                expected_slot: slot,
                mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                    received_form: key_form_for_slot(slot, slot_forms),
                },
            },
            KdfInputSlot::DerivationContext => MappedReceiptRefusal {
                expected_slot: KdfInputSlot::DerivationContext,
                mismatch: KdfReceiptFormMismatch::UnacceptedContextForm {
                    received_form: slot_forms.derivation_context,
                },
            },
        },
        KdfCompositionRefusal::OperationModeNotAdmitted { member, .. }
        | KdfCompositionRefusal::DomainProfileNotAdmitted { member, .. } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: member.to_suite_kdf_identifier(),
                capability_choice: slot_forms.primary_key.capability_choice(),
                identity_scope: slot_forms.primary_key.identity_scope(),
            },
        },
        KdfCompositionRefusal::SecondaryKeyPresenceMismatch {
            operation_mode,
            secondary_key_present,
        } => {
            if secondary_key_present {
                match slot_forms.secondary_key {
                    Some(received_form) => MappedReceiptRefusal {
                        expected_slot: KdfInputSlot::SecondaryKey,
                        mismatch: KdfReceiptFormMismatch::UnexpectedSecondaryKey {
                            operation_mode,
                            received_form,
                        },
                    },
                    None => MappedReceiptRefusal {
                        expected_slot: KdfInputSlot::SecondaryKey,
                        mismatch: KdfReceiptFormMismatch::MissingSecondaryKey { operation_mode },
                    },
                }
            } else {
                MappedReceiptRefusal {
                    expected_slot: KdfInputSlot::SecondaryKey,
                    mismatch: KdfReceiptFormMismatch::MissingSecondaryKey { operation_mode },
                }
            }
        }
        KdfCompositionRefusal::KeyKindNotAdmitted { slot, .. }
        | KdfCompositionRefusal::KeyLengthOutOfMemberBounds { slot, .. } => MappedReceiptRefusal {
            expected_slot: slot,
            mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: key_form_for_slot(slot, slot_forms),
            },
        },
        KdfCompositionRefusal::ContextKindNotAdmitted { .. }
        | KdfCompositionRefusal::ContextFormExceedsMemberCeiling { .. }
        | KdfCompositionRefusal::ProfileContextKindMismatch { .. } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::DerivationContext,
            mismatch: KdfReceiptFormMismatch::UnacceptedContextForm {
                received_form: slot_forms.derivation_context,
            },
        },
        KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds { .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::DerivationContext,
                mismatch: KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                    target_output_form,
                    piece_group_key_form,
                    requested_width,
                },
            }
        }
        KdfCompositionRefusal::OutputWidthOutOfMemberBounds { output_width, .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                    target_output_form,
                    piece_group_key_form,
                    requested_width: output_width,
                },
            }
        }
        KdfCompositionRefusal::OutputKindDisallowedForProfile { .. }
        | KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile { .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                    target_output_form,
                    piece_group_key_form,
                    requested_width,
                },
            }
        }
        KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile { .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                    received_form: slot_forms.primary_key,
                },
            }
        }
        KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused {
            member,
            capability_choice,
        } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: member.to_suite_kdf_identifier(),
                capability_choice: Some(capability_choice),
                identity_scope: slot_forms.primary_key.identity_scope(),
            },
        },
        KdfCompositionRefusal::SidecarWrapSuiteMismatch {
            actual_wrap_suite, ..
        } => {
            let credential_form = slot_forms
                .derivation_context
                .credential_form()
                .or_else(|| slot_forms.primary_key.credential_form())
                .unwrap_or(CredentialForm::BonehBoyenBls12_381Asset);
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::DerivationContext,
                mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                    credential_form,
                    wrap_suite: Some(actual_wrap_suite),
                    capsule_form: None,
                },
            }
        }
        KdfCompositionRefusal::SidecarCredentialFormMismatch {
            context_credential_form,
            ..
        } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form: context_credential_form,
                wrap_suite: slot_forms.derivation_context.wrap_suite(),
                capsule_form: None,
            },
        },
        KdfCompositionRefusal::PieceGroupLayoutBindingViolation {
            piece_group_key_form: target_pgk_form,
            ..
        } => match slot_forms.derivation_context {
            KdfContextFormDescriptor::DeploymentPieceGroup {
                group_index_form,
                counter_layout,
                ..
            }
            | KdfContextFormDescriptor::SidecarParameterSetGroup {
                group_index_form,
                counter_layout,
                ..
            } => MappedReceiptRefusal {
                expected_slot: KdfInputSlot::DerivationContext,
                mismatch: KdfReceiptFormMismatch::PieceGroupGeometryMismatch {
                    group_index_form,
                    counter_layout,
                },
            },
            KdfContextFormDescriptor::BoundedPublicTranscript
            | KdfContextFormDescriptor::DualKemCapsuleTranscript { .. }
            | KdfContextFormDescriptor::PairwiseSessionTranscript => MappedReceiptRefusal {
                expected_slot: KdfInputSlot::DerivationContext,
                mismatch: KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                    target_output_form,
                    piece_group_key_form: Some(target_pgk_form),
                    requested_width,
                },
            },
        },
        KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation { .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                    relation: KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm,
                    suite_kdf: BLAKE3_KEYED_SUITE_KDF,
                    capability_choice: slot_forms.primary_key.capability_choice(),
                    identity_scope: slot_forms.primary_key.identity_scope(),
                },
            }
        }
        KdfCompositionRefusal::DualKemHalvesRelationViolation { capsule_form, .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::DerivationContext,
                mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                    credential_form: capsule_form.credential_form(),
                    wrap_suite: None,
                    capsule_form: Some(capsule_form),
                },
            }
        }
        KdfCompositionRefusal::Q17gHybridHalvesRelationViolation { .. } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::Q17gHybridMlKem1024AndP384Halves,
                suite_kdf: BLAKE3_KEYED_SUITE_KDF,
                capability_choice: None,
                identity_scope: None,
            },
        },
        KdfCompositionRefusal::SingleUseScopeInheritanceMismatch {
            expected_output_scope,
            ..
        } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: BLAKE3_KEYED_SUITE_KDF,
                capability_choice: slot_forms.primary_key.capability_choice(),
                identity_scope: scope_to_identity_scope(expected_output_scope),
            },
        },
        KdfCompositionRefusal::CustomDualPrfScopeConflict { primary_scope, .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::SecondaryKey,
                mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                    relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                    suite_kdf: BLAKE3_KEYED_SUITE_KDF,
                    capability_choice: slot_forms.primary_key.capability_choice(),
                    identity_scope: Some(primary_scope),
                },
            }
        }
        KdfCompositionRefusal::IncoherentSuitePosture {
            suite_kdf,
            capability_choice,
            ..
        } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf,
                capability_choice: Some(capability_choice),
                identity_scope: slot_forms.primary_key.identity_scope(),
            },
        },
        KdfCompositionRefusal::SuiteKdfMemberMismatch {
            expected_suite_kdf, ..
        } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: expected_suite_kdf,
                capability_choice: slot_forms.primary_key.capability_choice(),
                identity_scope: slot_forms.primary_key.identity_scope(),
            },
        },
        KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite { .. } => {
            MappedReceiptRefusal {
                expected_slot: KdfInputSlot::DerivationContext,
                mismatch: KdfReceiptFormMismatch::UnacceptedContextForm {
                    received_form: slot_forms.derivation_context,
                },
            }
        }
        KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
            credential_form,
            attempted_scope,
            ..
        } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: BLAKE3_KEYED_SUITE_KDF,
                capability_choice: Some(credential_form.capability_choice()),
                identity_scope: attempted_scope,
            },
        },
        KdfCompositionRefusal::SuiteSlotBindingMismatch {
            posture_credential_form,
            ..
        } => MappedReceiptRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form: posture_credential_form,
                wrap_suite: slot_forms.derivation_context.wrap_suite(),
                capsule_form: None,
            },
        },
    }
}
