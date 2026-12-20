//! Unit tests for [`super::OperatorEscalationAlertFormDescriptor`], [`super::OperatorEscalationReceiptFormDescriptor`], [`super::OperatorEscalationPlanParams`], [`super::OperatorEscalationIdentifier::canonical_declaration_params`], [`super::OperatorEscalationIdentifier::canonical_declaration`], [`super::OperatorEscalationTypedDeclarationParams`], and [`super::OperatorEscalationMemberDeclaration`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use super::{
    EscalationCrashRepetition, EscalationInheritedProperty, EscalationOutputFieldInheritance,
    EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationDeclarationError, OperatorEscalationFinalityMode,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
    OperatorEscalationInnerDependencyKind, OperatorEscalationInputSlot,
    OperatorEscalationMemberDeclaration, OperatorEscalationMemberDeclarationParamsOverrides,
    OperatorEscalationPlanParamsOverrides, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationTypedDeclarationParamsOverrides,
    build_operator_escalation_member_declaration,
    build_operator_escalation_member_declaration_params, build_operator_escalation_plan_params,
    build_operator_escalation_typed_declaration_params,
};

/// Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-FORM-INCIDENT-KIND, BRANCH-ALERT-FORM-PROTOCOL-PROFILE, BRANCH-ALERT-FORM-RESOLVE
/// Contract: OperatorEscalationAlertFormDescriptor maps each of the 6 closed variants bijectively onto (OperatorEscalationIncidentKind, EscalationProtocolProfile) via incident_kind, protocol_profile, and resolve.
/// Arrange: table of all 6 closed (OperatorEscalationAlertFormDescriptor, OperatorEscalationIncidentKind, EscalationProtocolProfile) triples.
/// Act: evaluate incident_kind, protocol_profile, and resolve across all 6 rows.
/// Assert: every form projects its exact incident_kind and protocol_profile and resolve reconstructs that exact form.
#[test]
fn alert_form_descriptor_projects_and_resolves_all_six_closed_pairs() {
    // Arrange
    let cases = [
        (
            "host_unresolvable",
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::HostOnly,
        ),
        (
            "evm_unresolvable",
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::BaseEvm,
        ),
        (
            "pq_unresolvable",
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::ChainPq,
        ),
        (
            "host_compensation",
            OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::HostOnly,
        ),
        (
            "evm_compensation",
            OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert,
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::BaseEvm,
        ),
        (
            "pq_compensation",
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::ChainPq,
        ),
    ];

    for (case_name, form, expected_incident, expected_profile) in cases {
        // Act
        let actual_incident = form.incident_kind();
        let actual_profile = form.protocol_profile();
        let resolved =
            OperatorEscalationAlertFormDescriptor::resolve(expected_incident, expected_profile);

        // Assert
        assert_eq!(actual_incident, expected_incident, "case {case_name}");
        assert_eq!(actual_profile, expected_profile, "case {case_name}");
        assert_eq!(resolved, form, "case {case_name}");
    }
} // alert_form_descriptor_projects_and_resolves_all_six_closed_pairs

/// Covers: XA-04@v3, RO-05@v2, BRANCH-RECEIPT-FORM-FROM-ALERT-FORM, BRANCH-RECEIPT-FORM-INCIDENT-KIND-AND-PROFILE, BRANCH-RECEIPT-FORM-INHERITED-BINDINGS
/// Contract: OperatorEscalationReceiptFormDescriptor::from_alert_form maps all 6 alert forms 1-to-1 to receipt forms preserving incident_kind and protocol_profile and exposing the 2-element IncidentAlert inheritance slice.
/// Arrange: table of all 6 (OperatorEscalationAlertFormDescriptor, OperatorEscalationReceiptFormDescriptor) pairs and expected two-element inheritance slice.
/// Act: map each alert form via from_alert_form and inspect incident_kind, protocol_profile, and inherited_field_bindings.
/// Assert: every alert form maps to its unique receipt form with matching incident_kind, matching protocol_profile, and exact two-element IncidentAlert inheritance bindings.
#[test]
fn receipt_form_descriptor_maps_from_alert_forms_and_exposes_sorted_inheritance_bindings() {
    // Arrange
    let expected_bindings = [
        EscalationOutputFieldInheritance {
            source_slot: OperatorEscalationInputSlot::IncidentAlert,
            property: EscalationInheritedProperty::IncidentKind,
        },
        EscalationOutputFieldInheritance {
            source_slot: OperatorEscalationInputSlot::IncidentAlert,
            property: EscalationInheritedProperty::ProtocolProfile,
        },
    ];
    let cases = [
        (
            "host_recorded",
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
        ),
        (
            "evm_recorded",
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
        ),
        (
            "pq_recorded",
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            OperatorEscalationReceiptFormDescriptor::ChainPqUnresolvableLeaseRecorded,
        ),
        (
            "host_dispatched",
            OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            OperatorEscalationReceiptFormDescriptor::HostCompensationAlertDispatched,
        ),
        (
            "evm_dispatched",
            OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert,
            OperatorEscalationReceiptFormDescriptor::EvmCompensationAlertDispatched,
        ),
        (
            "pq_dispatched",
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched,
        ),
    ];

    for (case_name, alert_form, expected_receipt_form) in cases {
        // Act
        let mapped = OperatorEscalationReceiptFormDescriptor::from_alert_form(alert_form);

        // Assert
        assert_eq!(mapped, expected_receipt_form, "case {case_name}");
        assert_eq!(
            mapped.incident_kind(),
            alert_form.incident_kind(),
            "case {case_name}"
        );
        assert_eq!(
            mapped.protocol_profile(),
            alert_form.protocol_profile(),
            "case {case_name}"
        );
        assert_eq!(
            mapped.inherited_field_bindings(),
            &expected_bindings,
            "case {case_name}"
        );
    }
} // receipt_form_descriptor_maps_from_alert_forms_and_exposes_sorted_inheritance_bindings

/// Covers: XA-04@v3, RO-05@v2, BRANCH-PLAN-PARAMS-EXPECTED-ALERT-FORM, BRANCH-PLAN-PARAMS-EXPECTED-RECEIPT-FORM
/// Contract: OperatorEscalationPlanParams::expected_alert_form and expected_receipt_form compute the exact alert and receipt form descriptors from plan parameters alone.
/// Arrange: table of all 6 closed (OperatorEscalationIncidentKind, EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor, OperatorEscalationReceiptFormDescriptor) tuples.
/// Act: build OperatorEscalationPlanParams for each row and evaluate expected_alert_form and expected_receipt_form.
/// Assert: each row returns its exact independent expected alert and receipt form descriptors.
#[test]
fn plan_params_compute_expected_alert_and_receipt_forms() {
    // Arrange
    let cases = [
        (
            "host_unresolvable",
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::HostOnly,
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
        ),
        (
            "evm_unresolvable",
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::BaseEvm,
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
        ),
        (
            "pq_unresolvable",
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::ChainPq,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            OperatorEscalationReceiptFormDescriptor::ChainPqUnresolvableLeaseRecorded,
        ),
        (
            "host_compensation",
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::HostOnly,
            OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            OperatorEscalationReceiptFormDescriptor::HostCompensationAlertDispatched,
        ),
        (
            "evm_compensation",
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::BaseEvm,
            OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert,
            OperatorEscalationReceiptFormDescriptor::EvmCompensationAlertDispatched,
        ),
        (
            "pq_compensation",
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::ChainPq,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched,
        ),
    ];

    for (case_name, incident_kind, protocol_profile, expected_alert, expected_receipt) in cases {
        let plan_params =
            build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
                expected_incident_kind: Some(incident_kind),
                expected_protocol_profile: Some(protocol_profile),
            });

        // Act
        let alert_form = plan_params.expected_alert_form();
        let receipt_form = plan_params.expected_receipt_form();

        // Assert
        assert_eq!(alert_form, expected_alert, "case {case_name}");
        assert_eq!(receipt_form, expected_receipt, "case {case_name}");
    }
} // plan_params_compute_expected_alert_and_receipt_forms

/// Covers: XA-04@v3, RO-05@v2, BRANCH-CANONICAL-DECLARATION-PARAMS-IPC@v2, BRANCH-DECLARATION-TRY-NEW-VALID@v2, BRANCH-DECLARATION-INSPECT-PROPERTIES@v2, BRANCH-DECLARATION-ACCEPTS-ALERT-FORM-TRUE, BRANCH-DECLARATION-ACCEPTS-ALERT-FORM-FALSE, BRANCH-DECLARATION-ADMITS-PLAN-PARAMS-TRUE, BRANCH-DECLARATION-ADMITS-PLAN-PARAMS-FALSE
/// Contract: canonical_declaration_params for Ipc builds Resumable KeyDeduplicated parameters accepting all 6 alert forms and declaring {IdempotencyStore, ProcessClock}, and OperatorEscalationMemberDeclaration exposes every property (including declared_inner_dependencies and has_inner_family_selections projected as !declared_inner_dependencies.is_empty()) and checks form and plan admission accurately.
/// Arrange: canonical Ipc declaration parameters plus a restricted declaration accepting only HostProcessUnresolvableLease with empty declared_inner_dependencies and a singleton {IdempotencyStore} declaration, paired with HostOnly and BaseEvm plan parameters.
/// Act: construct all declarations via try_new and inspect all accessors, accepts_alert_form, and admits_plan_params.
/// Assert: canonical declaration accepts all 6 forms with declared_inner_dependencies == ALL (has_inner_family_selections == true), empty-dependency restricted declaration exposes empty declared_inner_dependencies (has_inner_family_selections == false) and refuses EvmProtocolUnresolvableLease, and singleton-dependency declaration exposes {IdempotencyStore} (has_inner_family_selections == true).
#[test]
fn canonical_declaration_params_and_valid_member_declaration_expose_all_resumable_properties() {
    // Arrange
    let canonical_params = OperatorEscalationIdentifier::Ipc.canonical_declaration_params();
    let restricted = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ])),
            declared_inner_dependencies: Some(BTreeSet::new()),
            crash_repetition: Some(EscalationCrashRepetition::MayRepeatAfterCrash),
            can_fail_after_plan_admission: Some(false),
            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
        },
    );
    let singleton_dep_decl = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            declared_inner_dependencies: Some(BTreeSet::from([
                OperatorEscalationInnerDependencyKind::IdempotencyStore,
            ])),
            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
        },
    );
    let admitted_plan =
        build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
            expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
            expected_protocol_profile: Some(EscalationProtocolProfile::HostOnly),
        });
    let refused_plan =
        build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
            expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
            expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
        });

    // Act
    let canonical_decl = OperatorEscalationMemberDeclaration::try_new(canonical_params)
        .expect("canonical Ipc params construct valid declaration");

    // Assert
    assert_eq!(
        canonical_decl.identifier(),
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(
        canonical_decl.accepted_incident_alert_forms(),
        &BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)
    );
    assert!(!canonical_decl.requires_cross_slot_relation());
    assert_eq!(
        canonical_decl.declared_inner_dependencies(),
        &BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)
    );
    assert!(canonical_decl.has_inner_family_selections());
    assert!(canonical_decl.performs_irreversible_side_effect());
    assert_eq!(
        canonical_decl.finality_mode(),
        OperatorEscalationFinalityMode::Resumable
    );
    assert_eq!(
        canonical_decl.crash_repetition(),
        EscalationCrashRepetition::KeyDeduplicated
    );
    assert!(canonical_decl.can_fail_after_plan_admission());
    assert!(!canonical_decl.refusal_can_follow_own_effect());
    for form in OperatorEscalationAlertFormDescriptor::ALL {
        assert!(canonical_decl.accepts_alert_form(form));
    }
    assert!(restricted.declared_inner_dependencies().is_empty());
    assert!(!restricted.has_inner_family_selections());
    assert_eq!(
        singleton_dep_decl.declared_inner_dependencies(),
        &BTreeSet::from([OperatorEscalationInnerDependencyKind::IdempotencyStore])
    );
    assert!(singleton_dep_decl.has_inner_family_selections());
    assert_eq!(
        restricted.crash_repetition(),
        EscalationCrashRepetition::MayRepeatAfterCrash
    );
    assert!(!restricted.can_fail_after_plan_admission());
    assert!(
        restricted.accepts_alert_form(
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease
        )
    );
    assert!(
        !restricted.accepts_alert_form(
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease
        )
    );
    assert!(restricted.admits_plan_params(admitted_plan));
    assert!(!restricted.admits_plan_params(refused_plan));
} // canonical_declaration_params_and_valid_member_declaration_expose_all_resumable_properties

/// Covers: XA-04@v3, RO-05@v2, BRANCH-DECLARATION-TRY-NEW-EMPTY-ACCEPTED-FORMS, BRANCH-DECLARATION-TRY-NEW-CROSS-SLOT-RELATION-REFUSED, BRANCH-DECLARATION-TRY-NEW-NON-IRREVERSIBLE-REFUSED, BRANCH-DECLARATION-TRY-NEW-NON-RESUMABLE-FINALITY-REFUSED, BRANCH-DECLARATION-TRY-NEW-POST-EFFECT-REFUSAL-FORBIDDEN
/// Contract: OperatorEscalationMemberDeclaration::try_new refuses empty accepted forms, cross-slot relations, non-irreversible flags, Compensable/Terminal finality modes, and post-effect refusal flags in declared precedence order.
/// Arrange: table of 6 single-violation OperatorEscalationMemberDeclarationParams instances built from single-field overrides.
/// Act: invoke OperatorEscalationMemberDeclaration::try_new on each row.
/// Assert: each row fails with its exact whole OperatorEscalationDeclarationError variant.
#[test]
fn member_declaration_try_new_refuses_every_non_resumable_or_single_slot_invariant_violation() {
    // Arrange
    let cases = [
        (
            "empty_accepted_forms",
            build_operator_escalation_member_declaration_params(
                OperatorEscalationMemberDeclarationParamsOverrides {
                    accepted_incident_alert_forms: Some(BTreeSet::new()),
                    ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                },
            ),
            OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
        ),
        (
            "cross_slot_relation",
            build_operator_escalation_member_declaration_params(
                OperatorEscalationMemberDeclarationParamsOverrides {
                    requires_cross_slot_relation: Some(true),
                    ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                },
            ),
            OperatorEscalationDeclarationError::CrossSlotRelationUnsupportedForSingleSlotFamily,
        ),
        (
            "non_irreversible",
            build_operator_escalation_member_declaration_params(
                OperatorEscalationMemberDeclarationParamsOverrides {
                    performs_irreversible_side_effect: Some(false),
                    ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                },
            ),
            OperatorEscalationDeclarationError::IrreversibleSideEffectRequired,
        ),
        (
            "compensable_finality",
            build_operator_escalation_member_declaration_params(
                OperatorEscalationMemberDeclarationParamsOverrides {
                    finality_mode: Some(OperatorEscalationFinalityMode::Compensable),
                    ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                },
            ),
            OperatorEscalationDeclarationError::NonResumableFinalityMode {
                attempted_mode: OperatorEscalationFinalityMode::Compensable,
            },
        ),
        (
            "terminal_finality",
            build_operator_escalation_member_declaration_params(
                OperatorEscalationMemberDeclarationParamsOverrides {
                    finality_mode: Some(OperatorEscalationFinalityMode::Terminal),
                    ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                },
            ),
            OperatorEscalationDeclarationError::NonResumableFinalityMode {
                attempted_mode: OperatorEscalationFinalityMode::Terminal,
            },
        ),
        (
            "post_effect_refusal",
            build_operator_escalation_member_declaration_params(
                OperatorEscalationMemberDeclarationParamsOverrides {
                    refusal_can_follow_own_effect: Some(true),
                    ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                },
            ),
            OperatorEscalationDeclarationError::RefusalAfterOwnEffectForbiddenForResumableFinality,
        ),
    ];

    for (case_name, params, expected_err) in cases {
        // Act
        let outcome = OperatorEscalationMemberDeclaration::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "case {case_name}");
    }
} // member_declaration_try_new_refuses_every_non_resumable_or_single_slot_invariant_violation

/// Covers: XA-04@v3, RO-05@v2, BRANCH-CANONICAL-DECLARATION-IPC@v2, BRANCH-DECLARATION-NEW@v2
/// Contract: OperatorEscalationIdentifier::Ipc.canonical_declaration() seals all 6 alert forms and {IdempotencyStore, ProcessClock} under Resumable KeyDeduplicated invariants matching try_new(canonical_declaration_params()), and OperatorEscalationMemberDeclaration::new seals all 63 non-empty subsets of OperatorEscalationAlertFormDescriptor::ALL across all 4 subsets of OperatorEscalationInnerDependencyKind::ALL, both crash-repetition variants, and both post-admission failure flags identically to try_new.
/// Arrange: OperatorEscalationIdentifier::Ipc, default built OperatorEscalationTypedDeclarationParams, overlapping primary-and-additional typed parameters with empty declared_inner_dependencies, and all 63 non-empty bitmask subsets of OperatorEscalationAlertFormDescriptor::ALL paired with all 4 subsets of declared_inner_dependencies, both EscalationCrashRepetition variants, and both can_fail_after_plan_admission values.
/// Act: invoke OperatorEscalationIdentifier::Ipc.canonical_declaration() and OperatorEscalationMemberDeclaration::new across every subset and parameter combination.
/// Assert: canonical_declaration() equals try_new(canonical_declaration_params()) and exposes {IdempotencyStore, ProcessClock} with has_inner_family_selections == true, default builder output seals to canonical_declaration(), overlapping primary-and-additional sets deduplicate cleanly with empty dependencies, and all 63 non-empty subsets match try_new identically.
#[test]
fn canonical_declaration_and_infallible_member_declaration_new_seal_all_sixty_three_subsets() {
    // Arrange
    let expected_canonical = OperatorEscalationMemberDeclaration::try_new(
        OperatorEscalationIdentifier::Ipc.canonical_declaration_params(),
    )
    .expect("canonical_declaration_params construct valid Resumable declaration");
    let default_typed_params = build_operator_escalation_typed_declaration_params(
        OperatorEscalationTypedDeclarationParamsOverrides::default(),
    );
    let overlapping_typed_params = build_operator_escalation_typed_declaration_params(
        OperatorEscalationTypedDeclarationParamsOverrides {
            primary_accepted_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            additional_accepted_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            ])),
            declared_inner_dependencies: Some(BTreeSet::new()),
            crash_repetition: Some(EscalationCrashRepetition::MayRepeatAfterCrash),
            can_fail_after_plan_admission: Some(false),
            ..OperatorEscalationTypedDeclarationParamsOverrides::default()
        },
    );
    let dep_subsets = [
        BTreeSet::new(),
        BTreeSet::from([OperatorEscalationInnerDependencyKind::IdempotencyStore]),
        BTreeSet::from([OperatorEscalationInnerDependencyKind::ProcessClock]),
        BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL),
    ];

    // Act
    let canonical = OperatorEscalationIdentifier::Ipc.canonical_declaration();
    let from_default_builder = OperatorEscalationMemberDeclaration::new(default_typed_params);
    let from_overlapping = OperatorEscalationMemberDeclaration::new(overlapping_typed_params);

    // Assert
    assert_eq!(canonical, expected_canonical);
    assert_eq!(from_default_builder, canonical);
    assert_eq!(canonical.identifier(), OperatorEscalationIdentifier::Ipc);
    assert_eq!(
        canonical.accepted_incident_alert_forms(),
        &BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)
    );
    assert!(!canonical.requires_cross_slot_relation());
    assert_eq!(
        canonical.declared_inner_dependencies(),
        &BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)
    );
    assert!(canonical.has_inner_family_selections());
    assert!(canonical.performs_irreversible_side_effect());
    assert_eq!(
        canonical.finality_mode(),
        OperatorEscalationFinalityMode::Resumable
    );
    assert_eq!(
        canonical.crash_repetition(),
        EscalationCrashRepetition::KeyDeduplicated
    );
    assert!(canonical.can_fail_after_plan_admission());
    assert!(!canonical.refusal_can_follow_own_effect());

    assert_eq!(
        from_overlapping.accepted_incident_alert_forms(),
        &BTreeSet::from([
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
        ])
    );
    assert_eq!(
        from_overlapping.crash_repetition(),
        EscalationCrashRepetition::MayRepeatAfterCrash
    );
    assert!(!from_overlapping.can_fail_after_plan_admission());
    assert!(!from_overlapping.requires_cross_slot_relation());
    assert!(from_overlapping.declared_inner_dependencies().is_empty());
    assert!(!from_overlapping.has_inner_family_selections());
    assert!(from_overlapping.performs_irreversible_side_effect());
    assert_eq!(
        from_overlapping.finality_mode(),
        OperatorEscalationFinalityMode::Resumable
    );
    assert!(!from_overlapping.refusal_can_follow_own_effect());

    for mask in 1_u8..64_u8 {
        let subset: Vec<OperatorEscalationAlertFormDescriptor> =
            OperatorEscalationAlertFormDescriptor::ALL
                .into_iter()
                .enumerate()
                .filter_map(|(idx, form)| (((mask >> idx) & 1_u8) == 1_u8).then_some(form))
                .collect();
        let primary = subset[0];
        let additional: BTreeSet<OperatorEscalationAlertFormDescriptor> =
            subset[1..].iter().copied().collect();
        let expected_set: BTreeSet<OperatorEscalationAlertFormDescriptor> =
            subset.into_iter().collect();

        for deps_subset in &dep_subsets {
            for crash_repetition in EscalationCrashRepetition::ALL {
                for can_fail in [false, true] {
                    let typed_decl = OperatorEscalationMemberDeclaration::new(
                        build_operator_escalation_typed_declaration_params(
                            OperatorEscalationTypedDeclarationParamsOverrides {
                                identifier: Some(OperatorEscalationIdentifier::Ipc),
                                primary_accepted_alert_form: Some(primary),
                                additional_accepted_alert_forms: Some(additional.clone()),
                                declared_inner_dependencies: Some(deps_subset.clone()),
                                crash_repetition: Some(crash_repetition),
                                can_fail_after_plan_admission: Some(can_fail),
                            },
                        ),
                    );
                    let boundary_decl = build_operator_escalation_member_declaration(
                        OperatorEscalationMemberDeclarationParamsOverrides {
                            identifier: Some(OperatorEscalationIdentifier::Ipc),
                            accepted_incident_alert_forms: Some(expected_set.clone()),
                            declared_inner_dependencies: Some(deps_subset.clone()),
                            crash_repetition: Some(crash_repetition),
                            can_fail_after_plan_admission: Some(can_fail),
                            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                        },
                    );
                    assert_eq!(typed_decl, boundary_decl, "subset mask {mask:#08b}");
                    assert_eq!(
                        typed_decl.accepted_incident_alert_forms(),
                        &expected_set,
                        "subset mask {mask:#08b}"
                    );
                    assert_eq!(
                        typed_decl.declared_inner_dependencies(),
                        deps_subset,
                        "subset mask {mask:#08b}"
                    );
                    assert_eq!(
                        typed_decl.has_inner_family_selections(),
                        !deps_subset.is_empty(),
                        "subset mask {mask:#08b}"
                    );
                }
            }
        }
    }
} // canonical_declaration_and_infallible_member_declaration_new_seal_all_sixty_three_subsets
