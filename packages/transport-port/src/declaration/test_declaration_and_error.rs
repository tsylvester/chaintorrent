//! Unit tests for `TransportStagePlanParams`, `TransportHolderScope`, and `TransportDeclaration`.

use std::collections::BTreeSet;

use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use super::{
    AdmittedTransportDeclarationParamsOverrides, AdmittedTransportHolderScopeParamsOverrides,
    AdmittedTransportStagePlanParamsOverrides, TransportCapabilityField,
    TransportCrashRepetitionPolicy, TransportDeclaration,
    TransportDeclarationConstructorParamsOverrides, TransportDeclarationError,
    TransportDeclarationOverrides, TransportDialingOperationKind, TransportFinalityProfile,
    TransportHolderOperationScope, TransportHolderScope,
    TransportHolderScopeConstructorParamsOverrides, TransportHolderScopeOverrides,
    TransportIdentifier, TransportLocatorTranslationFormOverrides, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation, TransportStageOperationPlan,
    TransportStagePlanParams, TransportStagePlanParamsConstructorParamsOverrides,
    TransportStagePlanParamsOverrides, TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_admitted_transport_declaration_params, build_admitted_transport_holder_scope_params,
    build_admitted_transport_stage_plan_params, build_transport_declaration,
    build_transport_declaration_constructor_params, build_transport_holder_scope,
    build_transport_holder_scope_constructor_params, build_transport_locator_translation_form,
    build_transport_object_target_form, build_transport_stage_plan_params,
    build_transport_stage_plan_params_constructor_params,
};

/// Covers: SW-01@v2, SW-06@v2, BRANCH-PLAN-PARAMS-POLICY-REFUSAL, BRANCH-PLAN-PARAMS-VALID-AND-PROJECTIONS
/// Contract: TransportStagePlanParams refuses ObservedUnfiltered, refuses peer_dial_policy on TranslateRootToLocator, refuses None peer_dial_policy on network operations, and deterministically computes input and output forms.
/// Arrange: constructor params for ObservedUnfiltered, translation with policy, network operations without policy, and valid params across all three TransportOperationKind variants.
/// Act: invoke TransportStagePlanParams::try_new, expected_input_form, and computed_output_form.
/// Assert: policy violations return exact TransportDeclarationError variants and valid params project matching input/output forms without runtime payloads.
#[test]
fn stage_plan_params_refuse_invalid_peer_dial_policies_and_project_deterministic_forms() {
    // Arrange
    let target_form = build_transport_object_target_form(Default::default());
    let expected_translate_form =
        build_transport_locator_translation_form(TransportLocatorTranslationFormOverrides {
            target_form: Some(target_form),
            locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        });
    let unfiltered = build_transport_stage_plan_params_constructor_params(
        TransportStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            peer_dial_policy: Some(Some(CandidatePeerPolicy::ObservedUnfiltered)),
            ..Default::default()
        },
    );
    let translation_with_policy = build_transport_stage_plan_params_constructor_params(
        TransportStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            peer_dial_policy: Some(Some(CandidatePeerPolicy::GlobalUnicastAdmitted)),
            ..Default::default()
        },
    );
    let acquire_missing_policy = build_transport_stage_plan_params_constructor_params(
        TransportStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            peer_dial_policy: Some(None),
            ..Default::default()
        },
    );
    let seed_missing_policy = build_transport_stage_plan_params_constructor_params(
        TransportStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
            peer_dial_policy: Some(None),
            ..Default::default()
        },
    );

    // Act
    let unfiltered_res = TransportStagePlanParams::try_new(unfiltered);
    let translation_policy_res = TransportStagePlanParams::try_new(translation_with_policy);
    let acquire_missing_res = TransportStagePlanParams::try_new(acquire_missing_policy);
    let seed_missing_res = TransportStagePlanParams::try_new(seed_missing_policy);
    let valid_translate = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(target_form),
        locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
        swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        peer_dial_policy: Some(None),
    });
    let valid_acquire = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(target_form),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
    });
    let valid_seed = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(target_form),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::GlobalUnicastAdmitted)),
    });

    // Assert
    assert_eq!(
        unfiltered_res,
        Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)
    );
    assert_eq!(
        translation_policy_res,
        Err(TransportDeclarationError::PeerDialPolicyForbiddenOnTranslation)
    );
    assert_eq!(
        acquire_missing_res,
        Err(
            TransportDeclarationError::MissingPeerDialPolicyForNetworkOperation {
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
            }
        )
    );
    assert_eq!(
        seed_missing_res,
        Err(
            TransportDeclarationError::MissingPeerDialPolicyForNetworkOperation {
                operation_kind: TransportOperationKind::StageVerifiedObjectForSeeding,
            }
        )
    );
    assert_eq!(
        valid_translate.expected_input_form(),
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form,
            emitted_locator_kind: SwarmLocatorKind::MerkleStreamNative,
            emitted_swarm_codec_kind: SwarmCodecKind::EvmAbi,
        }
    );
    assert_eq!(
        valid_translate.computed_output_form(),
        TransportVerifiedOutputForm::LocatorTranslation(expected_translate_form)
    );
    assert_eq!(
        valid_acquire.computed_output_form(),
        TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        }
    );
    assert_eq!(
        valid_seed.computed_output_form(),
        TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        }
    );
    assert_eq!(
        valid_acquire.peer_dial_policy(),
        Some(CandidatePeerPolicy::LocalNetworkAdmitted)
    );
} // stage_plan_params_refuse_invalid_peer_dial_policies_and_project_deterministic_forms

/// Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-HOLDER-SCOPE-TRY-NEW-REFUSAL, BRANCH-HOLDER-SCOPE-VALID-AND-CHECKS
/// Contract: TransportHolderScope refuses empty sets, ObservedUnfiltered policy, network operations without policies, and translation-only scopes with policies, and verifies permits_operation, permits_stage_plan_params, and non-widening is_narrower_or_equal_to.
/// Arrange: invalid holder-scope constructor params for each refusal condition plus valid parent, narrower network child, and translation-only holder scopes.
/// Act: invoke TransportHolderScope::try_new, permits_operation, permits_stage_plan_params, and is_narrower_or_equal_to.
/// Assert: each invalid scope returns its exact TransportDeclarationError and valid scopes enforce exact BTreeSet subset and membership authority.
#[test]
fn holder_scope_refuses_empty_unfiltered_or_inconsistent_sets_and_enforces_non_widening_authority()
{
    // Arrange
    let empty_ops = build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_operations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_objs = build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_object_kinds: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_locs = build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_locator_kinds: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let unfiltered = build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_peer_dial_policies: Some(BTreeSet::from([
                CandidatePeerPolicy::ObservedUnfiltered,
            ])),
            ..Default::default()
        },
    );
    let network_no_policies = build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_operations: Some(BTreeSet::from([
                TransportOperationKind::AcquireVerifiedPieces,
            ])),
            allowed_peer_dial_policies: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let translate_with_policies = build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_operations: Some(BTreeSet::from([
                TransportOperationKind::TranslateRootToLocator,
            ])),
            allowed_peer_dial_policies: Some(BTreeSet::from([
                CandidatePeerPolicy::GlobalUnicastAdmitted,
            ])),
            ..Default::default()
        },
    );

    // Act
    let empty_ops_res = TransportHolderScope::try_new(empty_ops);
    let empty_objs_res = TransportHolderScope::try_new(empty_objs);
    let empty_locs_res = TransportHolderScope::try_new(empty_locs);
    let unfiltered_res = TransportHolderScope::try_new(unfiltered);
    let network_no_pol_res = TransportHolderScope::try_new(network_no_policies);
    let translate_pol_res = TransportHolderScope::try_new(translate_with_policies);

    let parent = build_transport_holder_scope(Default::default());
    let child = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::AcquireVerifiedPieces,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([TransportObjectKind::DeploymentCiphertext])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::from([
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ])),
    });
    let translate_only = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::TranslateRootToLocator,
        ])),
        allowed_peer_dial_policies: Some(BTreeSet::new()),
        ..Default::default()
    });
    let permitted_plan = build_transport_stage_plan_params(Default::default());
    let forbidden_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        ..Default::default()
    });

    // Assert
    assert_eq!(
        empty_ops_res,
        Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
            field: TransportCapabilityField::AllowedOperations,
        })
    );
    assert_eq!(
        empty_objs_res,
        Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
            field: TransportCapabilityField::AllowedObjectKinds,
        })
    );
    assert_eq!(
        empty_locs_res,
        Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
            field: TransportCapabilityField::AllowedLocatorKinds,
        })
    );
    assert_eq!(
        unfiltered_res,
        Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)
    );
    assert_eq!(
        network_no_pol_res,
        Err(TransportDeclarationError::PeerDialPoliciesRequiredWhenNetworkOperationsPermitted)
    );
    assert_eq!(
        translate_pol_res,
        Err(TransportDeclarationError::PeerDialPoliciesForbiddenOnTranslationOnlyScope)
    );
    assert!(child.permits_operation(TransportOperationKind::AcquireVerifiedPieces));
    assert!(!child.permits_operation(TransportOperationKind::StageVerifiedObjectForSeeding));
    assert!(child.permits_stage_plan_params(permitted_plan));
    assert!(!child.permits_stage_plan_params(forbidden_plan));
    assert!(child.is_narrower_or_equal_to(&parent));
    assert!(translate_only.is_narrower_or_equal_to(&parent));
    assert!(!parent.is_narrower_or_equal_to(&child));
} // holder_scope_refuses_empty_unfiltered_or_inconsistent_sets_and_enforces_non_widening_authority

/// Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-DECLARATION-TRY-NEW-REFUSAL, BRANCH-DECLARATION-TRY-NEW-VALID
/// Contract: TransportDeclaration::try_new refuses empty capability BTreeSets, ObservedUnfiltered peer dial policies, non-cohesive operation sets, and incomplete slot-relation sets, and exposes validated capability accessors.
/// Arrange: declaration constructor params testing empty capability sets, ObservedUnfiltered policy, missing StageVerifiedObjectForSeeding, missing VerifiedPiecesCoverRequestedGeometrySpans, and a valid cohesive Rqbit declaration.
/// Act: invoke TransportDeclaration::try_new across all refusal cases and inspect all accessors on the valid declaration.
/// Assert: each invalid declaration returns its exact TransportDeclarationError and valid declaration exposes all accepted BTreeSets and execution profile fields.
#[test]
fn transport_declaration_enforces_cohesive_operations_complete_slot_relations_and_capability_sets()
{
    // Arrange
    let empty_schemes = build_transport_declaration_constructor_params(
        TransportDeclarationConstructorParamsOverrides {
            accepted_commitment_schemes: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_policies = build_transport_declaration_constructor_params(
        TransportDeclarationConstructorParamsOverrides {
            accepted_peer_dial_policies: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let unfiltered = build_transport_declaration_constructor_params(
        TransportDeclarationConstructorParamsOverrides {
            accepted_peer_dial_policies: Some(BTreeSet::from([
                CandidatePeerPolicy::ObservedUnfiltered,
            ])),
            ..Default::default()
        },
    );
    let non_cohesive = build_transport_declaration_constructor_params(
        TransportDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                TransportOperationKind::TranslateRootToLocator,
                TransportOperationKind::AcquireVerifiedPieces,
            ])),
            ..Default::default()
        },
    );
    let incomplete_relations = build_transport_declaration_constructor_params(
        TransportDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(BTreeSet::from([
                TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
            ])),
            ..Default::default()
        },
    );

    // Act
    let empty_schemes_res = TransportDeclaration::try_new(empty_schemes);
    let empty_policies_res = TransportDeclaration::try_new(empty_policies);
    let unfiltered_res = TransportDeclaration::try_new(unfiltered);
    let non_cohesive_res = TransportDeclaration::try_new(non_cohesive);
    let incomplete_relations_res = TransportDeclaration::try_new(incomplete_relations);
    let valid = build_transport_declaration(Default::default());

    // Assert
    assert_eq!(
        empty_schemes_res,
        Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
            field: TransportCapabilityField::AcceptedCommitmentSchemes,
        })
    );
    assert_eq!(
        empty_policies_res,
        Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
            field: TransportCapabilityField::AcceptedPeerDialPolicies,
        })
    );
    assert_eq!(
        unfiltered_res,
        Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)
    );
    assert_eq!(
        non_cohesive_res,
        Err(TransportDeclarationError::NonCohesiveOperationSet {
            missing_operation: TransportOperationKind::StageVerifiedObjectForSeeding,
        })
    );
    assert_eq!(
        incomplete_relations_res,
        Err(TransportDeclarationError::IncompleteDeclaredSlotRelations {
            missing_relation:
                TransportSlotRelation::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
        })
    );
    assert_eq!(valid.identifier(), TransportIdentifier::Rqbit);
    assert_eq!(valid.supported_operations().len(), 3);
    assert_eq!(valid.accepted_object_kinds().len(), 3);
    assert_eq!(valid.accepted_commitment_schemes().len(), 2);
    assert_eq!(valid.accepted_locator_kinds().len(), 2);
    assert_eq!(valid.accepted_merkle_codecs().len(), 2);
    assert_eq!(valid.accepted_swarm_codecs().len(), 2);
    assert_eq!(valid.accepted_geometry_forms().len(), 8);
    assert_eq!(valid.accepted_peer_dial_policies().len(), 2);
    assert_eq!(valid.required_slot_relations().len(), 5);
    assert_eq!(
        valid.verification_authority(),
        TransportPieceVerificationAuthority::StreamingMerkleRootOnly
    );
    assert_eq!(
        valid.finality_profile(),
        TransportFinalityProfile::NonIrreversible
    );
    assert_eq!(
        valid.crash_repetition_policy(),
        TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow
    );
    assert_eq!(
        valid.post_admission_refusal_capability(),
        TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure
    );
} // transport_declaration_enforces_cohesive_operations_complete_slot_relations_and_capability_sets

/// Covers: SW-01@v2, SW-06@v2, BRANCH-PLAN-PARAMS-INFALLIBLE
/// Contract: TransportStagePlanParams::from_operation_plan maps TranslateRootToLocator and Dialing stage operation plans infallibly in const and runtime contexts onto exact TransportStagePlanParams instances.
/// Arrange: AdmittedTransportStagePlanParams across TranslateRootToLocator, AcquireVerifiedPieces with LocalNetworkAdmitted, and StageVerifiedObjectForSeeding with GlobalUnicastAdmitted.
/// Act: invoke TransportStagePlanParams::from_operation_plan (including in a const binding) and compare against TransportStagePlanParams::try_new.
/// Assert: every constructed instance matches its try_new counterpart on operation_kind, peer_dial_policy, expected_input_form, and computed_output_form.
#[test]
fn stage_plan_params_from_operation_plan_maps_translation_and_dialing_plans_infallibly() {
    // Arrange
    let target_form = build_transport_object_target_form(Default::default());
    const CONST_PLAN: TransportStagePlanParams =
        TransportStagePlanParams::from_operation_plan(super::AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form: super::TransportObjectTargetForm::ALL[0],
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let translate_admitted =
        build_admitted_transport_stage_plan_params(AdmittedTransportStagePlanParamsOverrides {
            operation_plan: Some(TransportStageOperationPlan::TranslateRootToLocator),
            target_form: Some(target_form),
            locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        });
    let acquire_admitted =
        build_admitted_transport_stage_plan_params(AdmittedTransportStagePlanParamsOverrides {
            operation_plan: Some(TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
                peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
            }),
            target_form: Some(target_form),
            ..Default::default()
        });
    let seed_admitted =
        build_admitted_transport_stage_plan_params(AdmittedTransportStagePlanParamsOverrides {
            operation_plan: Some(TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::StageVerifiedObjectForSeeding,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            }),
            target_form: Some(target_form),
            ..Default::default()
        });

    // Act
    let translate_plan = TransportStagePlanParams::from_operation_plan(translate_admitted);
    let acquire_plan = TransportStagePlanParams::from_operation_plan(acquire_admitted);
    let seed_plan = TransportStagePlanParams::from_operation_plan(seed_admitted);

    // Assert
    assert_eq!(CONST_PLAN.peer_dial_policy(), None);
    assert_eq!(
        translate_plan,
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            target_form: Some(target_form),
            locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
            peer_dial_policy: Some(None),
        })
    );
    assert_eq!(
        acquire_plan,
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            target_form: Some(target_form),
            peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
            ..Default::default()
        })
    );
    assert_eq!(
        seed_plan,
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
            target_form: Some(target_form),
            peer_dial_policy: Some(Some(CandidatePeerPolicy::GlobalUnicastAdmitted)),
            ..Default::default()
        })
    );
} // stage_plan_params_from_operation_plan_maps_translation_and_dialing_plans_infallibly

/// Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-HOLDER-SCOPE-INFALLIBLE
/// Contract: TransportHolderScope::from_admitted constructs non-empty, bogon-filtered, operation-consistent capability BTreeSets across TranslationOnly and Dialing scopes with zero runtime checks.
/// Arrange: AdmittedTransportHolderScopeParams for a minimal TranslationOnly scope and a full Dialing scope.
/// Act: invoke TransportHolderScope::from_admitted on both parameter structs.
/// Assert: TranslationOnly permits solely TranslateRootToLocator with empty peer dial policies, Dialing unions first and additional capabilities with bogon-filtered policies, and both equal their try_new counterparts.
#[test]
fn holder_scope_from_admitted_constructs_translation_and_dialing_scopes_infallibly() {
    // Arrange
    let translation_params =
        build_admitted_transport_holder_scope_params(AdmittedTransportHolderScopeParamsOverrides {
            operation_scope: Some(TransportHolderOperationScope::TranslationOnly),
            first_object_kind: Some(TransportObjectKind::HeaderSidecar),
            additional_object_kinds: Some(BTreeSet::new()),
            first_locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
            additional_locator_kinds: Some(BTreeSet::new()),
        });
    let dialing_params = build_admitted_transport_holder_scope_params(Default::default());

    // Act
    let translation_scope = TransportHolderScope::from_admitted(translation_params);
    let dialing_scope = TransportHolderScope::from_admitted(dialing_params);

    // Assert
    assert_eq!(
        translation_scope,
        build_transport_holder_scope(TransportHolderScopeOverrides {
            allowed_operations: Some(BTreeSet::from([
                TransportOperationKind::TranslateRootToLocator,
            ])),
            allowed_object_kinds: Some(BTreeSet::from([TransportObjectKind::HeaderSidecar])),
            allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
            allowed_peer_dial_policies: Some(BTreeSet::new()),
        })
    );
    assert_eq!(
        dialing_scope,
        build_transport_holder_scope(Default::default())
    );
    assert!(translation_scope.is_narrower_or_equal_to(&dialing_scope));
} // holder_scope_from_admitted_constructs_translation_and_dialing_scopes_infallibly

/// Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-DECLARATION-INFALLIBLE
/// Contract: TransportDeclaration::from_admitted populates cohesive TransportOperationKind::ALL, complete TransportSlotRelation::ALL, and non-empty bogon-filtered capability BTreeSets from (first_*, additional_*) fields with zero runtime checks.
/// Arrange: default AdmittedTransportDeclarationParams covering all variants and a single-capability-per-field AdmittedTransportDeclarationParams.
/// Act: invoke TransportDeclaration::from_admitted on both parameter structs.
/// Assert: default admitted declaration equals build_transport_declaration(Default::default()) and minimal admitted declaration holds non-empty bogon-filtered capability sets plus full operations and slot relations.
#[test]
fn transport_declaration_from_admitted_constructs_cohesive_bogon_filtered_declaration_infallibly() {
    // Arrange
    let full_params = build_admitted_transport_declaration_params(Default::default());
    let single_locator_params =
        build_admitted_transport_declaration_params(AdmittedTransportDeclarationParamsOverrides {
            first_locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
            additional_locator_kinds: Some(BTreeSet::new()),
            first_peer_dial_policy: Some(TransportPeerDialPolicy::GlobalUnicastAdmitted),
            additional_peer_dial_policies: Some(BTreeSet::new()),
            ..Default::default()
        });

    // Act
    let full_decl = TransportDeclaration::from_admitted(full_params);
    let narrowed_decl = TransportDeclaration::from_admitted(single_locator_params);

    // Assert
    assert_eq!(full_decl, build_transport_declaration(Default::default()));
    assert_eq!(
        narrowed_decl,
        build_transport_declaration(TransportDeclarationOverrides {
            accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
            accepted_peer_dial_policies: Some(BTreeSet::from([
                CandidatePeerPolicy::GlobalUnicastAdmitted,
            ])),
            ..Default::default()
        })
    );
} // transport_declaration_from_admitted_constructs_cohesive_bogon_filtered_declaration_infallibly
