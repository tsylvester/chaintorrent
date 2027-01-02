//! Unit tests for collaborator-set mismatch, origin, slot-membership, and content-policy/streaming-limit refusals in [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use crate::declaration::{
    ContentByteLimitPolicy, DeploymentBootstrapInputFormOverrides, FirstFinderBootstrapOrigin,
    FirstFinderDeclaredSlotKind, FirstFinderInnerFamilySelection, FirstFinderStageInputForm,
    FirstFinderStageMemberDeclaration, FirstFinderStageMemberDeclarationOverrides,
    FirstFinderStagePlanParametersOverrides, ForegroundIngestInputFormOverrides,
    MAX_FIRST_FINDER_FRAME_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
    build_deployment_bootstrap_input_form, build_first_finder_stage_member_declaration,
    build_first_finder_stage_plan_parameters, build_foreground_ingest_input_form,
};

use super::admit_first_finder_stage_composition;
use super::interface::FirstFinderStageCompositionRefusal;
use super::mock::{
    FirstFinderStageAcceptanceParamsOverrides, FirstFinderStageCollaboratorSetOverrides,
    FirstFinderStageInputFormBundleOverrides, build_first_finder_stage_acceptance_params,
    build_first_finder_stage_collaborator_set, build_first_finder_stage_input_form_bundle,
};

/// Covers: IC-05, BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH
/// Contract: admit_first_finder_stage_composition refuses any collaborator set omitting required inner_family_selections with MissingCollaboratorSelections holding the exact missing set.
/// Arrange: canonical declaration with Custody and IdempotencyStore removed from collaborators.
/// Act: invoke admit_first_finder_stage_composition.
/// Assert: returns Err(MissingCollaboratorSelections { missing: {Custody, IdempotencyStore} }).
#[test]
fn admit_composition_refuses_missing_collaborator_selections() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let mut partial_selections = BTreeSet::from(FirstFinderInnerFamilySelection::ALL);
    partial_selections.remove(&FirstFinderInnerFamilySelection::Custody);
    partial_selections.remove(&FirstFinderInnerFamilySelection::IdempotencyStore);
    let collaborators =
        build_first_finder_stage_collaborator_set(FirstFinderStageCollaboratorSetOverrides {
            selections: Some(partial_selections),
        });
    let params = build_first_finder_stage_acceptance_params(
        &declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            collaborators: Some(collaborators),
            ..Default::default()
        },
    );

    // Act
    let result = admit_first_finder_stage_composition(params);

    // Assert
    assert_eq!(
        result,
        Err(
            FirstFinderStageCompositionRefusal::MissingCollaboratorSelections {
                missing: BTreeSet::from([
                    FirstFinderInnerFamilySelection::Custody,
                    FirstFinderInnerFamilySelection::IdempotencyStore,
                ]),
            }
        )
    );
} // admit_composition_refuses_missing_collaborator_selections

/// Covers: IC-05, FF-01, FF-02, FF-09, BRANCH-ACCEPT-ORIGIN-NOT-ADMITTED
/// Contract: admit_first_finder_stage_composition refuses plan origins absent from admitted_origins and refuses plan-to-bootstrap-slot origin disagreements.
/// Arrange: a declaration admitting only DirectOnMiss paired with an ExplicitPublisherDependencyClosure plan, and a canonical declaration pairing a DirectOnMiss plan with an ExplicitPublisherDependencyClosure deployment bootstrap slot.
/// Act: invoke admit_first_finder_stage_composition on both inputs.
/// Assert: first call returns OriginNotAdmitted and second call returns BootstrapOriginConflict with exact plan and slot origins.
#[test]
fn admit_composition_refuses_unadmitted_origin_and_bootstrap_origin_conflict() {
    // Arrange
    let direct_only_declaration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            admitted_origins: Some(BTreeSet::from([FirstFinderBootstrapOrigin::DirectOnMiss])),
            ..Default::default()
        });
    let closure_plan =
        build_first_finder_stage_plan_parameters(FirstFinderStagePlanParametersOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            ..Default::default()
        });
    let unadmitted_origin_params = build_first_finder_stage_acceptance_params(
        &direct_only_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(closure_plan),
            ..Default::default()
        },
    );

    let canonical_declaration =
        FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let conflicting_bootstrap_inputs =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                DeploymentBootstrapInputFormOverrides {
                    origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let conflict_params = build_first_finder_stage_acceptance_params(
        &canonical_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(conflicting_bootstrap_inputs),
            ..Default::default()
        },
    );

    // Act
    let unadmitted_result = admit_first_finder_stage_composition(unadmitted_origin_params);
    let conflict_result = admit_first_finder_stage_composition(conflict_params);

    // Assert
    assert_eq!(
        unadmitted_result,
        Err(FirstFinderStageCompositionRefusal::OriginNotAdmitted {
            origin: FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
        })
    );
    assert_eq!(
        conflict_result,
        Err(
            FirstFinderStageCompositionRefusal::BootstrapOriginConflict {
                plan_origin: FirstFinderBootstrapOrigin::DirectOnMiss,
                slot_origin: FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
            }
        )
    );
} // admit_composition_refuses_unadmitted_origin_and_bootstrap_origin_conflict

/// Covers: IC-05, FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-ACCEPT-SLOT-FORM-NOT-ADMITTED
/// Contract: admit_first_finder_stage_composition refuses any input slot form absent from its declared accepted_*_forms set with SlotFormNotAccepted naming the exact slot_kind and actual_form.
/// Arrange: default input bundle paired against four declarations each omitting one of the four default slot forms from its accepted set.
/// Act: invoke admit_first_finder_stage_composition against each restricted declaration.
/// Assert: each invocation returns Err(SlotFormNotAccepted { slot_kind, actual_form }) matching the exact omitted slot and descriptor.
#[test]
fn admit_composition_refuses_unaccepted_input_slot_forms_across_all_four_slots() {
    // Arrange
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let inputs = build_first_finder_stage_input_form_bundle(Default::default());

    let mut foreground_set = canonical.accepted_foreground_ingest_forms().clone();
    foreground_set.remove(&inputs.foreground_ingest);
    let decl_no_foreground =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            accepted_foreground_ingest_forms: Some(foreground_set),
            ..Default::default()
        });

    let mut bootstrap_set = canonical.accepted_deployment_bootstrap_forms().clone();
    bootstrap_set.remove(&inputs.deployment_bootstrap);
    let decl_no_bootstrap =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            accepted_deployment_bootstrap_forms: Some(bootstrap_set),
            ..Default::default()
        });

    let mut escrow_set = canonical.accepted_escrow_kem_and_delivery_forms().clone();
    escrow_set.remove(&inputs.escrow_kem_and_delivery);
    let decl_no_escrow =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            accepted_escrow_kem_and_delivery_forms: Some(escrow_set),
            ..Default::default()
        });

    let mut registration_set = canonical.accepted_registration_and_seeding_forms().clone();
    registration_set.remove(&inputs.registration_and_seeding);
    let decl_no_registration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            accepted_registration_and_seeding_forms: Some(registration_set),
            ..Default::default()
        });

    let cases = [
        (
            "BRANCH-ACCEPT-SLOT-FORM-NOT-ADMITTED: foreground_ingest omitted",
            build_first_finder_stage_acceptance_params(
                &decl_no_foreground,
                FirstFinderStageAcceptanceParamsOverrides {
                    input_forms: Some(inputs),
                    ..Default::default()
                },
            ),
            FirstFinderDeclaredSlotKind::ForegroundIngest,
            FirstFinderStageInputForm::ForegroundIngest(inputs.foreground_ingest),
        ),
        (
            "BRANCH-ACCEPT-SLOT-FORM-NOT-ADMITTED: deployment_bootstrap omitted",
            build_first_finder_stage_acceptance_params(
                &decl_no_bootstrap,
                FirstFinderStageAcceptanceParamsOverrides {
                    input_forms: Some(inputs),
                    ..Default::default()
                },
            ),
            FirstFinderDeclaredSlotKind::DeploymentBootstrap,
            FirstFinderStageInputForm::DeploymentBootstrap(inputs.deployment_bootstrap),
        ),
        (
            "BRANCH-ACCEPT-SLOT-FORM-NOT-ADMITTED: escrow_kem_and_delivery omitted",
            build_first_finder_stage_acceptance_params(
                &decl_no_escrow,
                FirstFinderStageAcceptanceParamsOverrides {
                    input_forms: Some(inputs),
                    ..Default::default()
                },
            ),
            FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
            FirstFinderStageInputForm::EscrowKemAndDelivery(inputs.escrow_kem_and_delivery),
        ),
        (
            "BRANCH-ACCEPT-SLOT-FORM-NOT-ADMITTED: registration_and_seeding omitted",
            build_first_finder_stage_acceptance_params(
                &decl_no_registration,
                FirstFinderStageAcceptanceParamsOverrides {
                    input_forms: Some(inputs),
                    ..Default::default()
                },
            ),
            FirstFinderDeclaredSlotKind::RegistrationAndSeeding,
            FirstFinderStageInputForm::RegistrationAndSeeding(inputs.registration_and_seeding),
        ),
    ];

    for (case_name, params, expected_slot_kind, expected_actual_form) in cases {
        // Act
        let result = admit_first_finder_stage_composition(params);

        // Assert
        assert_eq!(
            result,
            Err(FirstFinderStageCompositionRefusal::SlotFormNotAccepted {
                slot_kind: expected_slot_kind,
                actual_form: Box::new(expected_actual_form),
            }),
            "{case_name}"
        );
    }
} // admit_composition_refuses_unaccepted_input_slot_forms_across_all_four_slots

/// Covers: FF-01, FF-02, BRANCH-ACCEPT-CONTENT-OR-STREAMING-LIMIT-VIOLATION
/// Contract: admit_first_finder_stage_composition enforces monotonic ContentByteLimitPolicy narrowing and monotonic <= 1 MiB verified-slice / <= 2 MiB frame ceilings from declaration to plan_parameters to foreground_ingest.
/// Arrange: bounded declaration (policy=8192 B, slice=4096 B, frame=8192 B) plus canonical declaration with narrowed plan ceilings.
/// Act: invoke admit_first_finder_stage_composition across plan policy widening, slot policy widening, plan slice/frame excess, and slot slice/frame excess.
/// Assert: each invocation returns exact ContentByteLimitPolicyExceeded or StreamingFrameLimitOutOfRange refusals.
#[test]
fn admit_composition_refuses_content_policy_and_streaming_limits_outside_bounds() {
    // Arrange
    let policy_4k = ContentByteLimitPolicy::Bounded {
        max_object_bytes: NonZeroU64::new(4_096).unwrap_or(NonZeroU64::MIN),
    };
    let policy_8k = ContentByteLimitPolicy::Bounded {
        max_object_bytes: NonZeroU64::new(8_192).unwrap_or(NonZeroU64::MIN),
    };
    let policy_16k = ContentByteLimitPolicy::Bounded {
        max_object_bytes: NonZeroU64::new(16_384).unwrap_or(NonZeroU64::MIN),
    };
    let slot_narrow = build_foreground_ingest_input_form(ForegroundIngestInputFormOverrides {
        content_byte_limit_policy: Some(policy_4k),
        max_verified_slice_bytes: Some(4_096),
        max_frame_bytes: Some(8_192),
        ..Default::default()
    });
    let slot_wide_policy = build_foreground_ingest_input_form(ForegroundIngestInputFormOverrides {
        content_byte_limit_policy: Some(policy_8k),
        max_verified_slice_bytes: Some(4_096),
        max_frame_bytes: Some(8_192),
        ..Default::default()
    });
    let bounded_declaration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            accepted_foreground_ingest_forms: Some(BTreeSet::from([slot_narrow, slot_wide_policy])),
            content_byte_limit_policy: Some(policy_8k),
            max_verified_slice_bytes: Some(4_096),
            max_frame_bytes: Some(8_192),
            ..Default::default()
        });
    let canonical_declaration =
        FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();

    let plan_policy_wider_than_decl = build_first_finder_stage_acceptance_params(
        &bounded_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    content_byte_limit_policy: Some(policy_16k),
                    max_verified_slice_bytes: Some(4_096),
                    max_frame_bytes: Some(8_192),
                    ..Default::default()
                },
            )),
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    foreground_ingest: Some(slot_narrow),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let slot_policy_wider_than_plan = build_first_finder_stage_acceptance_params(
        &bounded_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    content_byte_limit_policy: Some(policy_4k),
                    max_verified_slice_bytes: Some(4_096),
                    max_frame_bytes: Some(8_192),
                    ..Default::default()
                },
            )),
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    foreground_ingest: Some(slot_wide_policy),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let plan_slice_above_decl = build_first_finder_stage_acceptance_params(
        &bounded_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    content_byte_limit_policy: Some(policy_8k),
                    max_verified_slice_bytes: Some(8_192),
                    max_frame_bytes: Some(16_384),
                    ..Default::default()
                },
            )),
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    foreground_ingest: Some(slot_narrow),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let slot_slice_above_plan = build_first_finder_stage_acceptance_params(
        &canonical_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    max_verified_slice_bytes: Some(4_096),
                    max_frame_bytes: Some(MAX_FIRST_FINDER_FRAME_BYTES),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let res_plan_policy = admit_first_finder_stage_composition(plan_policy_wider_than_decl);
    let res_slot_policy = admit_first_finder_stage_composition(slot_policy_wider_than_plan);
    let res_plan_slice = admit_first_finder_stage_composition(plan_slice_above_decl);
    let res_slot_slice = admit_first_finder_stage_composition(slot_slice_above_plan);

    // Assert
    assert_eq!(
        res_plan_policy,
        Err(
            FirstFinderStageCompositionRefusal::ContentByteLimitPolicyExceeded {
                effective_policy: policy_8k,
                actual_policy: policy_16k,
            }
        )
    );
    assert_eq!(
        res_slot_policy,
        Err(
            FirstFinderStageCompositionRefusal::ContentByteLimitPolicyExceeded {
                effective_policy: policy_4k,
                actual_policy: policy_8k,
            }
        )
    );
    assert_eq!(
        res_plan_slice,
        Err(
            FirstFinderStageCompositionRefusal::StreamingFrameLimitOutOfRange {
                declared_max_slice_bytes: 4_096,
                declared_max_frame_bytes: 8_192,
                actual_slice_bytes: 8_192,
                actual_frame_bytes: 16_384,
            }
        )
    );
    assert_eq!(
        res_slot_slice,
        Err(
            FirstFinderStageCompositionRefusal::StreamingFrameLimitOutOfRange {
                declared_max_slice_bytes: 4_096,
                declared_max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                actual_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                actual_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            }
        )
    );
} // admit_composition_refuses_content_policy_and_streaming_limits_outside_bounds
