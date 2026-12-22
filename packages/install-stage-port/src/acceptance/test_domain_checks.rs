//! Unit tests for consent mode, redirect consent/finality, onboarding-secret consent, repair-surface, and uninstall-confirmation checks in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    FirstRunClosureDisclosure, InstallConsentFormDescriptorOverrides, InstallConsentItem,
    InstallControlSurface, InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode,
    InstallStageInputSlot, InstallStageMemberDeclarationOverrides, InstallStagePlanParamsOverrides,
    RedirectConsentDecision, RedirectFormDescriptor, RepairFormDescriptorOverrides,
    UninstallPreservationPolicy, build_install_consent_form_descriptor,
    build_install_stage_member_declaration, build_install_stage_plan_params,
    build_platform_target_form_descriptor, build_repair_form_descriptor,
};

use super::{
    InstallStageAcceptancePlanParamsOverrides, InstallStageCompositionRefusal,
    InstallStageFinalityOrderingContextOverrides, InstallStageInputFormsOverrides,
    InstallStageInputSlotForm, UninstallRequestFormDescriptorOverrides,
    admit_install_stage_composition, build_install_stage_acceptance_plan_params,
    build_install_stage_finality_ordering_context, build_install_stage_input_forms,
    build_uninstall_request_form_descriptor,
};

/// Covers: SI-07, SI-08, SI-11, SI-19, SI-20, IC-06, IC-07, BRANCH-ACCEPT-CONSENT-MODE-MISMATCH, BRANCH-ACCEPT-REDIRECT-CONSENT-CONFLICT, BRANCH-ACCEPT-REDIRECT-MUTATION-REQUIRES-COMPENSABLE, BRANCH-ACCEPT-ONBOARDING-SECRET-CONSENT-MISSING
/// Contract: admit_install_stage_composition refuses consent mode mismatches, redirect consent conflicts (accepted without consent or declined despite accepted consent), mutating redirects on Resumable stages, and OnboardingSecret without CustodyUserPresence or RecoveryConfirmation consent.
/// Arrange: fixtures isolating each of the six refusal conditions.
/// Act: invoke admit_install_stage_composition on each fixture.
/// Assert: each returns its exact typed refusal variant.
#[test]
fn refuses_consent_mode_redirect_conflict_resumable_redirect_and_missing_onboarding_consent() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params = build_install_stage_acceptance_plan_params(Default::default());

    let mut wrong_mode_slots = build_install_stage_input_forms(Default::default()).slots;
    wrong_mode_slots.insert(
        InstallStageInputSlot::ConsentRecord,
        InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                operating_mode: Some(InstallOperatingMode::CacheOnly),
                item_decisions: Some(BTreeMap::new()),
                closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
            },
        )),
    );

    let mut accepted_without_consent = build_install_stage_input_forms(Default::default()).slots;
    accepted_without_consent.insert(
        InstallStageInputSlot::ConsentRecord,
        InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
            Default::default(),
        )),
    );

    let mut declined_with_accepted_consent =
        build_install_stage_input_forms(Default::default()).slots;
    declined_with_accepted_consent.insert(
        InstallStageInputSlot::RedirectConfig,
        InstallStageInputSlotForm::RedirectConfig(RedirectFormDescriptor::DeclinedNoMutation),
    );

    let resumable_decl =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            admitted_operations: Some(BTreeSet::from([InstallOperationKind::IdempotentReinstall])),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            declares_idempotent_compensation: Some(false),
            declares_idempotent_finalizer: Some(false),
            can_refuse_after_admission: Some(false),
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        });
    let resumable_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::IdempotentReinstall),
                    finality_mode: Some(InstallStageFinalityMode::Resumable),
                    ..Default::default()
                },
            )),
            finality_ordering: Some(build_install_stage_finality_ordering_context(
                InstallStageFinalityOrderingContextOverrides {
                    finalizer_wired_in_plan: Some(false),
                    compensation_wired_in_plan: Some(false),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let mut resumable_redirect_slots = build_install_stage_input_forms(Default::default()).slots;
    resumable_redirect_slots.remove(&InstallStageInputSlot::OnboardingSecret);

    let mut missing_custody_presence = build_install_stage_input_forms(Default::default()).slots;
    missing_custody_presence.insert(
        InstallStageInputSlot::ConsentRecord,
        InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                item_decisions: Some(BTreeMap::from([
                    (
                        InstallConsentItem::PackageManagerRedirect,
                        RedirectConsentDecision::Accepted,
                    ),
                    (
                        InstallConsentItem::AutomaticGrantRequests,
                        RedirectConsentDecision::Accepted,
                    ),
                    (
                        InstallConsentItem::CiphertextPrefetch,
                        RedirectConsentDecision::Declined,
                    ),
                    (
                        InstallConsentItem::RecoveryConfirmation,
                        RedirectConsentDecision::Accepted,
                    ),
                ])),
                ..Default::default()
            },
        )),
    );

    let mut missing_recovery_confirm = build_install_stage_input_forms(Default::default()).slots;
    missing_recovery_confirm.insert(
        InstallStageInputSlot::ConsentRecord,
        InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                item_decisions: Some(BTreeMap::from([
                    (
                        InstallConsentItem::PackageManagerRedirect,
                        RedirectConsentDecision::Accepted,
                    ),
                    (
                        InstallConsentItem::AutomaticGrantRequests,
                        RedirectConsentDecision::Accepted,
                    ),
                    (
                        InstallConsentItem::CiphertextPrefetch,
                        RedirectConsentDecision::Declined,
                    ),
                    (
                        InstallConsentItem::CustodyUserPresence,
                        RedirectConsentDecision::Accepted,
                    ),
                    (
                        InstallConsentItem::RecoveryConfirmation,
                        RedirectConsentDecision::Declined,
                    ),
                ])),
                ..Default::default()
            },
        )),
    );

    // Act
    let mode_refusal = admit_install_stage_composition(
        &declaration,
        plan_params.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(wrong_mode_slots),
        }),
    )
    .expect_err("consent mode mismatch must be refused");
    let accepted_conflict = admit_install_stage_composition(
        &declaration,
        plan_params.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(accepted_without_consent),
        }),
    )
    .expect_err("accepted redirect without consent must be refused");
    let declined_conflict = admit_install_stage_composition(
        &declaration,
        plan_params.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(declined_with_accepted_consent),
        }),
    )
    .expect_err("declined redirect with accepted consent must be refused");
    let resumable_redirect_refusal = admit_install_stage_composition(
        &resumable_decl,
        resumable_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(resumable_redirect_slots),
        }),
    )
    .expect_err("mutating redirect under Resumable finality must be refused");
    let presence_refusal = admit_install_stage_composition(
        &declaration,
        plan_params.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(missing_custody_presence),
        }),
    )
    .expect_err("missing CustodyUserPresence consent must be refused");
    let recovery_refusal = admit_install_stage_composition(
        &declaration,
        plan_params,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(missing_recovery_confirm),
        }),
    )
    .expect_err("declined RecoveryConfirmation consent must be refused");

    // Assert
    assert_eq!(
        mode_refusal,
        InstallStageCompositionRefusal::ConsentOperatingModeMismatch {
            plan_mode: InstallOperatingMode::FullNetworked,
            consent_mode: InstallOperatingMode::CacheOnly,
        }
    );
    assert_eq!(
        accepted_conflict,
        InstallStageCompositionRefusal::RedirectConsentConflict {
            redirect_decision: RedirectConsentDecision::Accepted,
            consent_decision: None,
        }
    );
    assert_eq!(
        declined_conflict,
        InstallStageCompositionRefusal::RedirectConsentConflict {
            redirect_decision: RedirectConsentDecision::Declined,
            consent_decision: Some(RedirectConsentDecision::Accepted),
        }
    );
    assert_eq!(
        resumable_redirect_refusal,
        InstallStageCompositionRefusal::RedirectMutationRequiresCompensableFinality {
            operation: InstallOperationKind::IdempotentReinstall,
            finality_mode: InstallStageFinalityMode::Resumable,
        }
    );
    assert_eq!(
        presence_refusal,
        InstallStageCompositionRefusal::OnboardingSecretRequiresConsentItem {
            missing_consent_item: InstallConsentItem::CustodyUserPresence,
        }
    );
    assert_eq!(
        recovery_refusal,
        InstallStageCompositionRefusal::OnboardingSecretRequiresConsentItem {
            missing_consent_item: InstallConsentItem::RecoveryConfirmation,
        }
    );
} // refuses_consent_mode_redirect_conflict_resumable_redirect_and_missing_onboarding_consent

/// Covers: SI-16, SI-18, IC-04, IC-08, BRANCH-ACCEPT-REPAIR-SURFACE-MISMATCH, BRANCH-ACCEPT-UNINSTALL-CONFIRMATION-REQUIRED, BRANCH-ACCEPT-UNINSTALL-UNEXPECTED-CONFIRMATION
/// Contract: admit_install_stage_composition refuses RepairRequest surface mismatches, unconfirmed destructive uninstalls, and confirmed default state-preserving uninstalls.
/// Arrange: Repair plan with Cli paired with DaemonIpc RepairRequest, plus StatePreservingUninstall with unconfirmed ExplicitRemovePlaintextCas and confirmed PreserveUserStateDefault.
/// Act: invoke admit_install_stage_composition on each fixture.
/// Assert: each returns its exact typed refusal variant.
#[test]
fn refuses_repair_surface_mismatch_and_uninstall_confirmation_contradictions() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let repair_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    control_surface: Some(InstallControlSurface::Cli),
                    operation: Some(InstallOperationKind::Repair),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let repair_slots = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::RepairRequest,
            InstallStageInputSlotForm::RepairRequest(build_repair_form_descriptor(
                RepairFormDescriptorOverrides {
                    invoking_surface: Some(InstallControlSurface::DaemonIpc),
                    ..Default::default()
                },
            )),
        ),
    ]);

    let uninstall_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::StatePreservingUninstall),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let unconfirmed_destructive = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::UninstallRequest,
            InstallStageInputSlotForm::UninstallRequest(build_uninstall_request_form_descriptor(
                UninstallRequestFormDescriptorOverrides {
                    preservation_policy: Some(
                        UninstallPreservationPolicy::ExplicitRemovePlaintextCas,
                    ),
                    explicit_removal_confirmed: Some(false),
                },
            )),
        ),
    ]);
    let confirmed_default = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::UninstallRequest,
            InstallStageInputSlotForm::UninstallRequest(build_uninstall_request_form_descriptor(
                UninstallRequestFormDescriptorOverrides {
                    preservation_policy: Some(
                        UninstallPreservationPolicy::PreserveUserStateDefault,
                    ),
                    explicit_removal_confirmed: Some(true),
                },
            )),
        ),
    ]);

    // Act
    let repair_refusal = admit_install_stage_composition(
        &declaration,
        repair_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(repair_slots),
        }),
    )
    .expect_err("mismatched repair control surface must be refused");
    let missing_confirm = admit_install_stage_composition(
        &declaration,
        uninstall_plan.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(unconfirmed_destructive),
        }),
    )
    .expect_err("unconfirmed destructive uninstall must be refused");
    let unexpected_confirm = admit_install_stage_composition(
        &declaration,
        uninstall_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(confirmed_default),
        }),
    )
    .expect_err("explicit confirmation on default uninstall must be refused");

    // Assert
    assert_eq!(
        repair_refusal,
        InstallStageCompositionRefusal::RepairControlSurfaceMismatch {
            plan_surface: InstallControlSurface::Cli,
            invoking_surface: InstallControlSurface::DaemonIpc,
        }
    );
    assert_eq!(
        missing_confirm,
        InstallStageCompositionRefusal::UninstallExplicitRemovalConfirmationRequired {
            policy: UninstallPreservationPolicy::ExplicitRemovePlaintextCas,
        }
    );
    assert_eq!(
        unexpected_confirm,
        InstallStageCompositionRefusal::UnexpectedExplicitRemovalConfirmationForDefaultUninstall
    );
} // refuses_repair_surface_mismatch_and_uninstall_confirmation_contradictions
