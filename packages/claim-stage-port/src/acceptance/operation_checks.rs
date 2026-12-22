//! Post-claim sidecar, successor-deployment, retirement, member-table verification, and deterministic [`super::ClaimStageOutputForms`] computation for [`super::admit_claim_stage_composition`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageMemberDeclaration,
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
    FirstFinderDependencyPolicy, ParameterSetLifecycleAction, SidecarMutationPolicy,
};

use super::claim_escrow_checks::validate_claim_escrow;
use super::interface::{
    ClaimStageAcceptancePlanParams, ClaimStageInputForms, ClaimStageOutputForms,
};
use super::interface_error::ClaimStageCompositionRefusal;
use super::plan_checks::ValidatedSharedContext;
use super::replacement_checks::validate_replace_credential;

#[derive(Clone, Copy)]
struct ValidatedSidecarContext {
    sidecar_entry_form: SidecarEntryFormDescriptor,
    sidecar_root_form: MerkleRootForm,
    sidecar_root_scheme: CommitmentSchemeId,
    sidecar_codec_kind: MerkleCodecKind,
    sidecar_locator_form: SwarmLocatorForm,
}

fn validate_sidecar_bundle(
    plan_params: &ClaimStageAcceptancePlanParams,
    chain_forms: SuiteChainFormsIdentifier,
    input_forms: &ClaimStageInputForms,
) -> Result<ValidatedSidecarContext, ClaimStageCompositionRefusal> {
    let operation = plan_params.plan_parameters.operation();
    let descriptor = input_forms
        .slots
        .get(&ClaimStageInputSlot::SidecarBundle)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: ClaimStageInputSlot::SidecarBundle,
        })?;
    let ClaimStageInputFormDescriptor::SidecarBundle {
        sidecar_entry_form,
        capsule_form,
        wrap_suite,
        sidecar_root_form,
        sidecar_locator_form,
        mutation_policy,
    } = *descriptor
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::SidecarBundle,
            descriptor_slot: descriptor.input_slot(),
        });
    };

    let expected_policy = plan_params.plan_parameters.sidecar_mutation_policy();
    if mutation_policy != expected_policy {
        return Err(
            ClaimStageCompositionRefusal::SidecarMutationPolicyMismatch {
                expected_policy,
                actual_policy: mutation_policy,
            },
        );
    }

    let expected_capsule_form = sidecar_entry_form.capsule_form();
    if capsule_form != expected_capsule_form {
        return Err(ClaimStageCompositionRefusal::SidecarCapsuleFormMismatch {
            sidecar_entry_form,
            expected_capsule_form,
            actual_capsule_form: capsule_form,
        });
    }

    let expected_wrap_suite = sidecar_entry_form.wrap_suite();
    if wrap_suite != expected_wrap_suite {
        return Err(ClaimStageCompositionRefusal::SidecarWrapSuiteMismatch {
            sidecar_entry_form,
            expected_wrap_suite,
            actual_wrap_suite: wrap_suite,
        });
    }

    let (scheme_id, codec_kind) = match sidecar_root_form {
        MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        } => (scheme_id, codec_kind),
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            return Err(ClaimStageCompositionRefusal::InvalidSidecarRootForm {
                actual_form: sidecar_root_form,
            });
        }
    };

    let capability_choice = sidecar_entry_form.capability_choice();
    if (chain_forms == SuiteChainFormsIdentifier::ChainPq
        || capability_choice.uses_lattice_algebra())
        && scheme_id != CommitmentSchemeId::CtMerkle512_4kV1
    {
        return Err(
            ClaimStageCompositionRefusal::CtMerkle512RequiredForSidecar {
                chain_forms,
                capability_choice,
                actual_scheme: scheme_id,
            },
        );
    }

    if sidecar_locator_form.scope() != SwarmLocatorScope::DeploymentSidecar {
        return Err(ClaimStageCompositionRefusal::InvalidSidecarLocatorScope {
            actual_form: sidecar_locator_form,
        });
    }

    if sidecar_locator_form.scheme_id() != scheme_id {
        return Err(ClaimStageCompositionRefusal::SidecarLocatorSchemeMismatch {
            sidecar_root_scheme: scheme_id,
            locator_scheme: sidecar_locator_form.scheme_id(),
        });
    }

    let sidecar_statement_form =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    if !plan_params
        .release_form
        .admits_statement_form(sidecar_statement_form)
    {
        return Err(
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: plan_params.release_form,
                statement_form: sidecar_statement_form,
            },
        );
    }

    if !chain_forms.admits_capability_choice(capability_choice) {
        return Err(
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::SidecarBundle,
                chain_forms,
                capability_choice,
            },
        );
    }

    Ok(ValidatedSidecarContext {
        sidecar_entry_form,
        sidecar_root_form,
        sidecar_root_scheme: scheme_id,
        sidecar_codec_kind: codec_kind,
        sidecar_locator_form,
    })
}

fn validate_publish_successor(
    plan_params: &ClaimStageAcceptancePlanParams,
    shared: ValidatedSharedContext,
    input_forms: &ClaimStageInputForms,
) -> Result<
    BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
    ClaimStageCompositionRefusal,
> {
    let sidecar = validate_sidecar_bundle(plan_params, shared.chain_forms, input_forms)?;
    let succ_desc = input_forms
        .slots
        .get(&ClaimStageInputSlot::SuccessorDeployment)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation: ClaimStageOperation::PublishSuccessor,
            slot: ClaimStageInputSlot::SuccessorDeployment,
        })?;
    let ClaimStageInputFormDescriptor::SuccessorDeployment {
        deployment_id_form,
        deployment_id_single_use,
        piece_geometry_form,
        piece_group_key_form,
        content_terms_form,
        ciphertext_locator_form,
        settlement_tier: _,
    } = *succ_desc
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::SuccessorDeployment,
            descriptor_slot: succ_desc.input_slot(),
        });
    };

    if deployment_id_single_use != deployment_id_form.single_use_form_descriptor() {
        return Err(
            ClaimStageCompositionRefusal::SuccessorDeploymentIdSingleUseMismatch {
                deployment_id_form,
                actual_form: deployment_id_single_use,
            },
        );
    }

    let geometry_layout = piece_geometry_form.counter_layout();
    let piece_group_key_layout = piece_group_key_form.counter_layout();
    if geometry_layout != piece_group_key_layout {
        return Err(
            ClaimStageCompositionRefusal::SuccessorCounterLayoutMismatch {
                geometry_layout,
                piece_group_key_layout,
            },
        );
    }

    if ciphertext_locator_form.scope() != SwarmLocatorScope::DeploymentCiphertext {
        return Err(
            ClaimStageCompositionRefusal::InvalidSuccessorCiphertextLocatorScope {
                actual_form: ciphertext_locator_form,
            },
        );
    }

    if ciphertext_locator_form.scheme_id() != sidecar.sidecar_root_scheme {
        return Err(
            ClaimStageCompositionRefusal::SuccessorCiphertextSidecarSchemeMismatch {
                ciphertext_scheme: ciphertext_locator_form.scheme_id(),
                sidecar_scheme: sidecar.sidecar_root_scheme,
            },
        );
    }

    let hash_card_form = match (shared.plaintext_disclosure, content_terms_form) {
        (PlaintextRootDisclosureMode::Public, ContentTermsFormDescriptor::RightsHolder) => {
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        }
        (PlaintextRootDisclosureMode::Public, ContentTermsFormDescriptor::ProjectPackage) => {
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
        }
        (
            PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent,
            ContentTermsFormDescriptor::RightsHolder | ContentTermsFormDescriptor::ProjectPackage,
        ) => DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
    };

    let plaintext_root_form = match shared.plaintext_disclosure {
        PlaintextRootDisclosureMode::Public => MerkleRootForm::PlaintextPublic {
            codec_kind: sidecar.sidecar_codec_kind,
        },
        PlaintextRootDisclosureMode::Keyed => MerkleRootForm::PlaintextKeyed {
            scheme_id: sidecar.sidecar_root_scheme,
            codec_kind: sidecar.sidecar_codec_kind,
        },
        PlaintextRootDisclosureMode::Absent => MerkleRootForm::PlaintextAbsent {
            codec_kind: sidecar.sidecar_codec_kind,
        },
    };

    Ok(BTreeMap::from([(
        ClaimStageOutputSlot::SuccessorHashCard,
        ClaimStageOutputFormDescriptor::SuccessorHashCard {
            hash_card_form,
            deployment_id_form,
            piece_geometry_form,
            plaintext_root_form,
            ciphertext_root_form: MerkleRootForm::Ciphertext {
                scheme_id: ciphertext_locator_form.scheme_id(),
                codec_kind: sidecar.sidecar_codec_kind,
            },
            sidecar_entry_form: sidecar.sidecar_entry_form,
            ciphertext_locator_form,
            sidecar_locator_form: sidecar.sidecar_locator_form,
        },
    )]))
}

pub(super) fn validate_operation_and_build_output_forms(
    declaration: &ClaimStageMemberDeclaration,
    plan_params: &ClaimStageAcceptancePlanParams,
    shared: ValidatedSharedContext,
    input_forms: &ClaimStageInputForms,
) -> Result<ClaimStageOutputForms, ClaimStageCompositionRefusal> {
    let plan = &plan_params.plan_parameters;
    let operation = plan.operation();
    let output_slots = match operation {
        ClaimStageOperation::ClaimEscrow => {
            validate_claim_escrow(plan_params, shared, input_forms)?
        }
        ClaimStageOperation::AddSidecar => {
            let sidecar = validate_sidecar_bundle(plan_params, shared.chain_forms, input_forms)?;
            BTreeMap::from([(
                ClaimStageOutputSlot::AddedSidecar,
                ClaimStageOutputFormDescriptor::AddedSidecar {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    sidecar_entry_form: sidecar.sidecar_entry_form,
                    sidecar_root_form: sidecar.sidecar_root_form,
                    sidecar_locator_form: sidecar.sidecar_locator_form,
                    mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                },
            )])
        }
        ClaimStageOperation::PublishSuccessor => {
            validate_publish_successor(plan_params, shared, input_forms)?
        }
        ClaimStageOperation::ReplaceCredential => {
            validate_replace_credential(plan_params, shared, input_forms)?
        }
        ClaimStageOperation::RetireParameterSet => {
            let FirstFinderDependencyPolicy::Independent = plan.first_finder_dependency();
            BTreeMap::from([(
                ClaimStageOutputSlot::RetiredParameterSet,
                ClaimStageOutputFormDescriptor::RetiredParameterSet {
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    lifecycle_action: ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                    execution_scope: plan.execution_scope(),
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    outcome_record_version: plan.outcome_record_version(),
                },
            )])
        }
    };

    for (&slot, descriptor) in &input_forms.slots {
        let accepted = declaration
            .accepted_input_forms()
            .get(&slot)
            .is_some_and(|forms| forms.contains(descriptor));
        if !accepted {
            return Err(
                ClaimStageCompositionRefusal::InputFormNotAcceptedByDeclaration {
                    slot,
                    actual_form: *descriptor,
                },
            );
        }
    }

    for (&slot, &computed_form) in &output_slots {
        let emitted = declaration
            .emitted_output_forms()
            .get(&slot)
            .is_some_and(|forms| forms.contains(&computed_form));
        if !emitted {
            return Err(
                ClaimStageCompositionRefusal::OutputFormNotEmittedByDeclaration {
                    slot,
                    computed_form,
                },
            );
        }
    }

    let consumed_single_use_input_slots: BTreeSet<ClaimStageInputSlot> = input_forms
        .slots
        .keys()
        .copied()
        .filter(|slot| slot.is_single_use_slot())
        .collect();

    let output_custody_modes: BTreeMap<ClaimStageOutputSlot, OutputSlotCustodyMode> = output_slots
        .keys()
        .copied()
        .map(|slot| {
            let mode = match slot {
                ClaimStageOutputSlot::HandoverAcceptance => {
                    OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
                }
                ClaimStageOutputSlot::AuthorityReceipt
                | ClaimStageOutputSlot::AddedSidecar
                | ClaimStageOutputSlot::SuccessorHashCard
                | ClaimStageOutputSlot::MigratedCredential
                | ClaimStageOutputSlot::RetiredParameterSet => {
                    OutputSlotCustodyMode::PublicMultiUse
                }
            };
            (slot, mode)
        })
        .collect();

    let output_inheritances = declaration
        .output_inheritances()
        .iter()
        .copied()
        .filter(|inheritance| {
            input_forms
                .slots
                .contains_key(&inheritance.source_input_slot)
                && output_slots.contains_key(&inheritance.output_slot)
        })
        .collect();

    Ok(ClaimStageOutputForms {
        member_id: declaration.member_id(),
        operation,
        caip2_namespace: plan.caip2_namespace(),
        release_form: plan_params.release_form,
        finality_mode: plan.finality_mode(),
        crash_repetition_policy: plan.crash_repetition_policy(),
        execution_scope: plan.execution_scope(),
        outcome_record_version: plan.outcome_record_version(),
        consumed_single_use_input_slots,
        output_slots,
        output_custody_modes,
        output_inheritances,
    })
}
