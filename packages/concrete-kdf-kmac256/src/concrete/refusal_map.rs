//! Exhaustive zero-wildcard mapping from [`kdf_port::acceptance::KdfCompositionRefusal`] onto `(KdfInputSlot, KdfReceiptFormMismatch)` for [`super`].

use kdf_port::acceptance::KdfCompositionRefusal;
use kdf_port::declaration::{
    KdfContextFormDescriptor, KdfCrossSlotRelation, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfKeyInputKind, KdfOutputFormDescriptor, KdfSlotForms,
};
use kdf_port::error::KdfReceiptFormMismatch;
use kdf_port::port::KdfPortParams;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::CredentialForm;

use super::interface::MappedReceiptFormRefusal;

fn key_form_for_slot(slot_forms: KdfSlotForms, slot: KdfInputSlot) -> KdfKeyInputFormDescriptor {
    match slot {
        KdfInputSlot::PrimaryKey | KdfInputSlot::DerivationContext => slot_forms.primary_key,
        KdfInputSlot::SecondaryKey => slot_forms.secondary_key.unwrap_or(slot_forms.primary_key),
    }
}

const fn target_piece_group_key_form(
    target_output_form: KdfOutputFormDescriptor,
) -> Option<PieceGroupKeyFormDescriptor> {
    match target_output_form {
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

fn context_group_index_form(
    context: KdfContextFormDescriptor,
) -> Option<protocol_products::piece_geometry::GroupIndexForm> {
    match context {
        KdfContextFormDescriptor::DeploymentPieceGroup {
            group_index_form, ..
        }
        | KdfContextFormDescriptor::SidecarParameterSetGroup {
            group_index_form, ..
        }
        | KdfContextFormDescriptor::DualKemCapsuleTranscript {
            group_index_form, ..
        } => Some(group_index_form),
        KdfContextFormDescriptor::BoundedPublicTranscript
        | KdfContextFormDescriptor::PairwiseSessionTranscript => None,
    }
}

fn map_encapsulated_key_disallowed(
    slot_forms: KdfSlotForms,
    key_kind: KdfKeyInputKind,
) -> MappedReceiptFormRefusal {
    if slot_forms.primary_key.kind() == key_kind {
        return MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: slot_forms.primary_key,
            },
        };
    }
    if let Some(secondary_form) = slot_forms.secondary_key
        && secondary_form.kind() == key_kind
    {
        return MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::SecondaryKey,
            mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: secondary_form,
            },
        };
    }
    MappedReceiptFormRefusal {
        expected_slot: KdfInputSlot::PrimaryKey,
        mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
            received_form: slot_forms.primary_key,
        },
    }
}

fn map_declaration_refusal(slot_forms: KdfSlotForms) -> MappedReceiptFormRefusal {
    if slot_forms.primary_key.validate().is_err() {
        return MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: slot_forms.primary_key,
            },
        };
    }
    if let Some(secondary_form) = slot_forms.secondary_key
        && secondary_form.validate().is_err()
    {
        return MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::SecondaryKey,
            mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: secondary_form,
            },
        };
    }
    MappedReceiptFormRefusal {
        expected_slot: KdfInputSlot::DerivationContext,
        mismatch: KdfReceiptFormMismatch::UnacceptedContextForm {
            received_form: slot_forms.derivation_context,
        },
    }
}

pub(super) fn map_composition_refusal(
    params: &KdfPortParams,
    slot_forms: KdfSlotForms,
    refusal: KdfCompositionRefusal,
) -> MappedReceiptFormRefusal {
    let target_output_form = params.target_output_form();
    let requested_width = params.output_width();
    let piece_group_key_form = target_piece_group_key_form(target_output_form);

    match refusal {
        KdfCompositionRefusal::Declaration(_) => map_declaration_refusal(slot_forms),
        KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden { slot }
        | KdfCompositionRefusal::KeyKindNotAdmitted { slot, .. }
        | KdfCompositionRefusal::KeyLengthOutOfMemberBounds { slot, .. } => {
            MappedReceiptFormRefusal {
                expected_slot: slot,
                mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                    received_form: key_form_for_slot(slot_forms, slot),
                },
            }
        }
        KdfCompositionRefusal::OperationModeNotAdmitted { .. }
        | KdfCompositionRefusal::DomainProfileNotAdmitted { .. }
        | KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds { .. }
        | KdfCompositionRefusal::OutputWidthOutOfMemberBounds { .. }
        | KdfCompositionRefusal::OutputKindDisallowedForProfile { .. }
        | KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile { .. }
        | KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite { .. } => {
            MappedReceiptFormRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                    target_output_form,
                    piece_group_key_form,
                    requested_width,
                },
            }
        }
        KdfCompositionRefusal::SecondaryKeyPresenceMismatch {
            operation_mode,
            secondary_key_present,
        } => {
            let mismatch = if secondary_key_present {
                if let Some(received_form) = slot_forms.secondary_key {
                    KdfReceiptFormMismatch::UnexpectedSecondaryKey {
                        operation_mode,
                        received_form,
                    }
                } else {
                    KdfReceiptFormMismatch::MissingSecondaryKey { operation_mode }
                }
            } else {
                KdfReceiptFormMismatch::MissingSecondaryKey { operation_mode }
            };
            MappedReceiptFormRefusal {
                expected_slot: KdfInputSlot::SecondaryKey,
                mismatch,
            }
        }
        KdfCompositionRefusal::ContextKindNotAdmitted { .. }
        | KdfCompositionRefusal::ContextFormExceedsMemberCeiling { .. }
        | KdfCompositionRefusal::ProfileContextKindMismatch { .. } => MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::DerivationContext,
            mismatch: KdfReceiptFormMismatch::UnacceptedContextForm {
                received_form: slot_forms.derivation_context,
            },
        },
        KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile { key_kind, .. } => {
            map_encapsulated_key_disallowed(slot_forms, key_kind)
        }
        KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused {
            member,
            capability_choice,
        } => MappedReceiptFormRefusal {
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
        } => MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::DerivationContext,
            mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form: slot_forms
                    .derivation_context
                    .credential_form()
                    .unwrap_or(CredentialForm::C12MpCat5Asset),
                wrap_suite: Some(actual_wrap_suite),
                capsule_form: None,
            },
        },
        KdfCompositionRefusal::SidecarCredentialFormMismatch {
            context_credential_form,
            ..
        } => MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form: context_credential_form,
                wrap_suite: slot_forms.derivation_context.wrap_suite(),
                capsule_form: None,
            },
        },
        KdfCompositionRefusal::PieceGroupLayoutBindingViolation {
            piece_group_key_form: target_pg_form,
            context_counter_layout,
            ..
        } => {
            if let Some(group_index_form) = context_group_index_form(slot_forms.derivation_context)
            {
                MappedReceiptFormRefusal {
                    expected_slot: KdfInputSlot::DerivationContext,
                    mismatch: KdfReceiptFormMismatch::PieceGroupGeometryMismatch {
                        group_index_form,
                        counter_layout: context_counter_layout
                            .unwrap_or_else(|| target_pg_form.counter_layout()),
                    },
                }
            } else {
                MappedReceiptFormRefusal {
                    expected_slot: KdfInputSlot::DerivationContext,
                    mismatch: KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                        target_output_form,
                        piece_group_key_form: Some(target_pg_form),
                        requested_width,
                    },
                }
            }
        }
        KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation { .. } => {
            MappedReceiptFormRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                    relation: KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm,
                    suite_kdf: SuiteKdfIdentifier::Kmac256,
                    capability_choice: target_output_form
                        .capability_choice()
                        .or_else(|| slot_forms.derivation_context.capability_choice()),
                    identity_scope: target_output_form
                        .identity_scope()
                        .or_else(|| slot_forms.primary_key.identity_scope()),
                },
            }
        }
        KdfCompositionRefusal::DualKemHalvesRelationViolation { capsule_form, .. } => {
            MappedReceiptFormRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                    credential_form: slot_forms
                        .derivation_context
                        .credential_form()
                        .unwrap_or(CredentialForm::AlternativeDDualEntitlement),
                    wrap_suite: None,
                    capsule_form: Some(capsule_form),
                },
            }
        }
        KdfCompositionRefusal::Q17gHybridHalvesRelationViolation { .. } => {
            MappedReceiptFormRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                    relation: KdfCrossSlotRelation::Q17gHybridMlKem1024AndP384Halves,
                    suite_kdf: SuiteKdfIdentifier::Kmac256,
                    capability_choice: None,
                    identity_scope: None,
                },
            }
        }
        KdfCompositionRefusal::SingleUseScopeInheritanceMismatch { .. } => {
            MappedReceiptFormRefusal {
                expected_slot: KdfInputSlot::PrimaryKey,
                mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                    received_form: slot_forms.primary_key,
                },
            }
        }
        KdfCompositionRefusal::CustomDualPrfScopeConflict { .. } => MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::SecondaryKey,
            mismatch: KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: key_form_for_slot(slot_forms, KdfInputSlot::SecondaryKey),
            },
        },
        KdfCompositionRefusal::IncoherentSuitePosture {
            credential_form, ..
        }
        | KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
            credential_form, ..
        }
        | KdfCompositionRefusal::SuiteSlotBindingMismatch {
            posture_credential_form: credential_form,
            ..
        } => MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form,
                wrap_suite: slot_forms.derivation_context.wrap_suite(),
                capsule_form: None,
            },
        },
        KdfCompositionRefusal::SuiteKdfMemberMismatch {
            expected_suite_kdf, ..
        } => MappedReceiptFormRefusal {
            expected_slot: KdfInputSlot::PrimaryKey,
            mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::SidecarWrapSuiteAndCredentialAgreement,
                suite_kdf: expected_suite_kdf,
                capability_choice: slot_forms.primary_key.capability_choice(),
                identity_scope: slot_forms.primary_key.identity_scope(),
            },
        },
    }
}
