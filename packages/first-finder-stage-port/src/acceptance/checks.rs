//! Private phase-validation helpers for [`super::admit_first_finder_stage_composition`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;

use crate::declaration::{
    FirstFinderDeclaredSlotKind, FirstFinderInnerFamilySelection,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageInputForm, FirstFinderStageOutputForm,
};

use super::interface::{
    FirstFinderStageAcceptanceParams, FirstFinderStageAcceptedOutputForms,
    FirstFinderStageCompositionRefusal,
};

pub(super) fn verify_collaborators_origin_and_slots(
    params: &FirstFinderStageAcceptanceParams<'_>,
) -> Result<(), FirstFinderStageCompositionRefusal> {
    let missing: BTreeSet<FirstFinderInnerFamilySelection> = params
        .declaration
        .inner_family_selections()
        .difference(params.collaborators.selections())
        .copied()
        .collect();
    if !missing.is_empty() {
        return Err(FirstFinderStageCompositionRefusal::MissingCollaboratorSelections { missing });
    }

    let plan_origin = params.plan_parameters.origin();
    if !params.declaration.admitted_origins().contains(&plan_origin) {
        return Err(FirstFinderStageCompositionRefusal::OriginNotAdmitted {
            origin: plan_origin,
        });
    }
    let slot_origin = params.input_forms.deployment_bootstrap.origin();
    if slot_origin != plan_origin {
        return Err(
            FirstFinderStageCompositionRefusal::BootstrapOriginConflict {
                plan_origin,
                slot_origin,
            },
        );
    }

    if !params
        .declaration
        .accepted_foreground_ingest_forms()
        .contains(&params.input_forms.foreground_ingest)
    {
        return Err(FirstFinderStageCompositionRefusal::SlotFormNotAccepted {
            slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
            actual_form: Box::new(FirstFinderStageInputForm::ForegroundIngest(
                params.input_forms.foreground_ingest,
            )),
        });
    }
    if !params
        .declaration
        .accepted_deployment_bootstrap_forms()
        .contains(&params.input_forms.deployment_bootstrap)
    {
        return Err(FirstFinderStageCompositionRefusal::SlotFormNotAccepted {
            slot_kind: FirstFinderDeclaredSlotKind::DeploymentBootstrap,
            actual_form: Box::new(FirstFinderStageInputForm::DeploymentBootstrap(
                params.input_forms.deployment_bootstrap,
            )),
        });
    }
    if !params
        .declaration
        .accepted_escrow_kem_and_delivery_forms()
        .contains(&params.input_forms.escrow_kem_and_delivery)
    {
        return Err(FirstFinderStageCompositionRefusal::SlotFormNotAccepted {
            slot_kind: FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
            actual_form: Box::new(FirstFinderStageInputForm::EscrowKemAndDelivery(
                params.input_forms.escrow_kem_and_delivery,
            )),
        });
    }
    if !params
        .declaration
        .accepted_registration_and_seeding_forms()
        .contains(&params.input_forms.registration_and_seeding)
    {
        return Err(FirstFinderStageCompositionRefusal::SlotFormNotAccepted {
            slot_kind: FirstFinderDeclaredSlotKind::RegistrationAndSeeding,
            actual_form: Box::new(FirstFinderStageInputForm::RegistrationAndSeeding(
                params.input_forms.registration_and_seeding,
            )),
        });
    }

    let declared_policy = params.declaration.content_byte_limit_policy();
    let plan_policy = params.plan_parameters.content_byte_limit_policy();
    if !plan_policy.is_within_policy(declared_policy) {
        return Err(
            FirstFinderStageCompositionRefusal::ContentByteLimitPolicyExceeded {
                effective_policy: declared_policy,
                actual_policy: plan_policy,
            },
        );
    }
    let slot_policy = params
        .input_forms
        .foreground_ingest
        .content_byte_limit_policy();
    if !slot_policy.is_within_policy(plan_policy) {
        return Err(
            FirstFinderStageCompositionRefusal::ContentByteLimitPolicyExceeded {
                effective_policy: plan_policy,
                actual_policy: slot_policy,
            },
        );
    }

    let declared_max_slice_bytes = params.declaration.max_verified_slice_bytes();
    let declared_max_frame_bytes = params.declaration.max_frame_bytes();
    let plan_slice_bytes = params.plan_parameters.max_verified_slice_bytes();
    let plan_frame_bytes = params.plan_parameters.max_frame_bytes();
    if plan_slice_bytes > declared_max_slice_bytes || plan_frame_bytes > declared_max_frame_bytes {
        return Err(
            FirstFinderStageCompositionRefusal::StreamingFrameLimitOutOfRange {
                declared_max_slice_bytes,
                declared_max_frame_bytes,
                actual_slice_bytes: plan_slice_bytes,
                actual_frame_bytes: plan_frame_bytes,
            },
        );
    }
    let slot_slice_bytes = params
        .input_forms
        .foreground_ingest
        .max_verified_slice_bytes();
    let slot_frame_bytes = params.input_forms.foreground_ingest.max_frame_bytes();
    if slot_slice_bytes > plan_slice_bytes || slot_frame_bytes > plan_frame_bytes {
        return Err(
            FirstFinderStageCompositionRefusal::StreamingFrameLimitOutOfRange {
                declared_max_slice_bytes: plan_slice_bytes,
                declared_max_frame_bytes: plan_frame_bytes,
                actual_slice_bytes: slot_slice_bytes,
                actual_frame_bytes: slot_frame_bytes,
            },
        );
    }

    Ok(())
}

pub(super) fn verify_suite_commitment_and_layout(
    params: &FirstFinderStageAcceptanceParams<'_>,
) -> Result<(), FirstFinderStageCompositionRefusal> {
    let plan_statement_form = params.plan_parameters.compatibility_statement_form();
    let bootstrap_statement_form = params
        .input_forms
        .deployment_bootstrap
        .compatibility_statement_form();
    if bootstrap_statement_form != plan_statement_form {
        return Err(
            FirstFinderStageCompositionRefusal::CompatibilityStatementConflict {
                plan_statement_form,
                bootstrap_statement_form,
            },
        );
    }

    let escrow_parameter_set = params
        .input_forms
        .escrow_kem_and_delivery
        .parameter_set_form();
    let capability_choice = escrow_parameter_set.capability_choice();
    let credential_form = escrow_parameter_set.credential_form();
    let derived_statement_form =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    if derived_statement_form != plan_statement_form {
        return Err(
            FirstFinderStageCompositionRefusal::CredentialStatementIncompatibility {
                plan_statement_form,
                credential_form,
                derived_statement_form,
            },
        );
    }

    let chain_forms = params.plan_parameters.chain_forms();
    if !chain_forms.admits_capability_choice(capability_choice) {
        return Err(
            FirstFinderStageCompositionRefusal::ChainFormsCapabilityRefusal {
                chain_forms,
                capability_choice,
            },
        );
    }

    let plan_scheme_id = params.plan_parameters.commitment_scheme_id();
    for root_form in [
        params
            .input_forms
            .deployment_bootstrap
            .ciphertext_root_form(),
        params.input_forms.deployment_bootstrap.sidecar_root_form(),
    ] {
        match root_form.scheme_id() {
            Some(slot_scheme_id) if slot_scheme_id == plan_scheme_id => {}
            Some(slot_scheme_id) => {
                return Err(
                    FirstFinderStageCompositionRefusal::BootstrapCommitmentSchemeConflict {
                        plan_scheme_id,
                        slot_scheme_id,
                    },
                );
            }
            None => {
                return Err(FirstFinderStageCompositionRefusal::SlotFormNotAccepted {
                    slot_kind: FirstFinderDeclaredSlotKind::DeploymentBootstrap,
                    actual_form: Box::new(FirstFinderStageInputForm::DeploymentBootstrap(
                        params.input_forms.deployment_bootstrap,
                    )),
                });
            }
        }
    }

    for locator_scheme_id in [
        params
            .input_forms
            .registration_and_seeding
            .ciphertext_locator_form()
            .scheme_id(),
        params
            .input_forms
            .registration_and_seeding
            .sidecar_locator_form()
            .scheme_id(),
    ] {
        if locator_scheme_id != plan_scheme_id {
            return Err(
                FirstFinderStageCompositionRefusal::LocatorCommitmentSchemeConflict {
                    plan_scheme_id,
                    locator_scheme_id,
                },
            );
        }
    }

    let plan_layout = params.plan_parameters.counter_layout();
    for slot_layout in [
        params
            .input_forms
            .deployment_bootstrap
            .piece_geometry_form()
            .counter_layout(),
        params
            .input_forms
            .deployment_bootstrap
            .piece_group_key_form()
            .counter_layout(),
    ] {
        if slot_layout != plan_layout {
            return Err(FirstFinderStageCompositionRefusal::CounterLayoutConflict {
                slot_kind: FirstFinderDeclaredSlotKind::DeploymentBootstrap,
                plan_layout,
                slot_layout,
            });
        }
    }

    let escrow_layout = params
        .input_forms
        .escrow_kem_and_delivery
        .wrapped_piece_group_key_form()
        .counter_layout();
    if escrow_layout != plan_layout {
        return Err(FirstFinderStageCompositionRefusal::CounterLayoutConflict {
            slot_kind: FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
            plan_layout,
            slot_layout: escrow_layout,
        });
    }

    let plan_wrap_suite = params.plan_parameters.wrap_suite();
    for slot_wrap_suite in [
        params
            .input_forms
            .escrow_kem_and_delivery
            .sidecar_entry_form()
            .wrap_suite(),
        params
            .input_forms
            .escrow_kem_and_delivery
            .wrapped_piece_group_key_form()
            .wrap_suite(),
    ] {
        if slot_wrap_suite != plan_wrap_suite {
            return Err(
                FirstFinderStageCompositionRefusal::SidecarWrapSuiteConflict {
                    plan_wrap_suite,
                    slot_wrap_suite,
                },
            );
        }
    }

    Ok(())
}

pub(super) fn verify_chain_policy_and_finality(
    params: &FirstFinderStageAcceptanceParams<'_>,
) -> Result<(), FirstFinderStageCompositionRefusal> {
    let plan_intent_form = params.plan_parameters.signed_intent_form();
    let slot_intent_form = params
        .input_forms
        .registration_and_seeding
        .signed_intent_form();
    if slot_intent_form != plan_intent_form {
        return Err(
            FirstFinderStageCompositionRefusal::SignedIntentFormConflict {
                plan_intent_form,
                slot_intent_form,
            },
        );
    }

    let expected_entitlement_form = params.plan_parameters.chain_forms().entitlement_form();
    let actual_entitlement_form = params
        .input_forms
        .registration_and_seeding
        .entitlement_form();
    if actual_entitlement_form != expected_entitlement_form {
        return Err(
            FirstFinderStageCompositionRefusal::EntitlementFormConflict {
                expected_entitlement_form,
                actual_entitlement_form,
            },
        );
    }

    let plan_minimum_tier = params.plan_parameters.min_settlement_tier();
    let slot_tier = params
        .input_forms
        .registration_and_seeding
        .min_settlement_tier();
    if !slot_tier.satisfies_minimum(plan_minimum_tier) {
        return Err(
            FirstFinderStageCompositionRefusal::SettlementTierBelowMinimum {
                plan_minimum_tier,
                slot_tier,
            },
        );
    }

    match params.declaration.crash_repetition_policy() {
        FirstFinderStageCrashRepetitionPolicy::LeaseFencedReconcileByKey
        | FirstFinderStageCrashRepetitionPolicy::IdempotentCheckpointResume => {}
        FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit => {
            return Err(
                FirstFinderStageCompositionRefusal::UnsupportedCrashRepetitionPolicy {
                    actual_policy: FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit,
                },
            );
        }
    }

    if !params.finality_wiring.compensable_finalizer_wired
        || !params.finality_wiring.compensable_compensation_wired
    {
        return Err(
            FirstFinderStageCompositionRefusal::IncompleteCompensableWiring {
                finalizer_wired: params.finality_wiring.compensable_finalizer_wired,
                compensation_wired: params.finality_wiring.compensable_compensation_wired,
            },
        );
    }
    if !params.finality_wiring.lease_fenced_reconciliation_wired {
        return Err(FirstFinderStageCompositionRefusal::MissingLeaseFencedReconciliation);
    }
    if params.declaration.can_raise_post_admission_refusal()
        && params
            .finality_wiring
            .upstream_non_compensable_irreversible_stage_present
    {
        return Err(FirstFinderStageCompositionRefusal::UpstreamNonCompensableStage);
    }
    if params
        .finality_wiring
        .downstream_refusal_capable_stage_after_terminal
    {
        return Err(FirstFinderStageCompositionRefusal::DownstreamRefusalAfterTerminal);
    }

    Ok(())
}

pub(super) fn compute_and_verify_output_forms(
    params: &FirstFinderStageAcceptanceParams<'_>,
) -> Result<FirstFinderStageAcceptedOutputForms, FirstFinderStageCompositionRefusal> {
    let foreground_cas_served = FirstFinderStageOutputForm::ForegroundCasServed {
        plaintext_root_form: params.input_forms.foreground_ingest.plaintext_root_form(),
        upstream_attestation_presence: params
            .input_forms
            .foreground_ingest
            .upstream_attestation_presence(),
    };
    let bootstrap_completed = FirstFinderStageOutputForm::BootstrapCompleted {
        deployment_id_form: params.input_forms.deployment_bootstrap.deployment_id_form(),
        hash_card_form: params.input_forms.registration_and_seeding.hash_card_form(),
        ciphertext_root_form: params
            .input_forms
            .deployment_bootstrap
            .ciphertext_root_form(),
        sidecar_root_form: params.input_forms.deployment_bootstrap.sidecar_root_form(),
        ciphertext_locator_form: params
            .input_forms
            .registration_and_seeding
            .ciphertext_locator_form(),
        sidecar_locator_form: params
            .input_forms
            .registration_and_seeding
            .sidecar_locator_form(),
        self_grant_envelope_form: params
            .input_forms
            .escrow_kem_and_delivery
            .self_grant_envelope_form(),
        self_grant_interval_form: params
            .input_forms
            .escrow_kem_and_delivery
            .self_grant_interval_form(),
    };
    let bootstrap_checkpoint_recorded = FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
        outcome_record_version: params
            .input_forms
            .registration_and_seeding
            .outcome_record_version(),
        idempotency_scope: params
            .input_forms
            .registration_and_seeding
            .idempotency_scope(),
        output_slot_custody_mode: params
            .input_forms
            .registration_and_seeding
            .output_slot_custody_mode(),
    };

    for computed_form in [
        foreground_cas_served,
        bootstrap_completed,
        bootstrap_checkpoint_recorded,
    ] {
        if !params
            .declaration
            .emitted_output_forms()
            .contains(&computed_form)
        {
            return Err(
                FirstFinderStageCompositionRefusal::ComputedOutputNotDeclared {
                    computed_form: Box::new(computed_form),
                },
            );
        }
    }

    Ok(FirstFinderStageAcceptedOutputForms {
        member: params.declaration.member(),
        origin: params.plan_parameters.origin(),
        compatibility_statement_form: params.plan_parameters.compatibility_statement_form(),
        commitment_scheme_id: params.plan_parameters.commitment_scheme_id(),
        counter_layout: params.plan_parameters.counter_layout(),
        wrap_suite: params.plan_parameters.wrap_suite(),
        chain_forms: params.plan_parameters.chain_forms(),
        foreground_cas_served,
        bootstrap_completed,
        bootstrap_checkpoint_recorded,
    })
}
