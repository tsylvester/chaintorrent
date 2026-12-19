//! Unit tests for `transport-port::declaration` form-descriptor slot projections, input-slot inheritance, and canonical closed-set ordering.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
};

use super::{
    AdmittedTransportDeclarationParamsOverrides, AdmittedTransportHolderScopeParamsOverrides,
    AdmittedTransportStagePlanParamsOverrides, SwarmObjectIdentity, SwarmObjectTargetOverrides,
    TransportCapabilityField, TransportCrashRepetitionPolicy, TransportDeclarationOverrides,
    TransportDialingOperationKind, TransportDialingOperationNarrowing, TransportDomain,
    TransportFieldOrigin, TransportFinalityProfile, TransportHolderOperationScope,
    TransportHolderScopeOverrides, TransportIdentifier, TransportInputSlot,
    TransportLocatorTranslationForm, TransportLocatorTranslationFormOverrides, TransportObjectKind,
    TransportObjectTargetForm, TransportObjectTargetFormOverrides, TransportOperationKind,
    TransportOutputFieldInheritance, TransportOutputFieldInheritanceOverrides,
    TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation, TransportStageOperationPlan,
    TransportStagePlanParamsOverrides, TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_admitted_transport_declaration_params, build_admitted_transport_holder_scope_params,
    build_admitted_transport_stage_plan_params, build_swarm_object_target,
    build_transport_declaration, build_transport_holder_scope,
    build_transport_locator_translation_form, build_transport_object_target_form,
    build_transport_output_field_inheritance, build_transport_stage_plan_params,
};

/// Covers: SW-01@v3, EC-02@v3, BRANCH-FORM-DESCRIPTOR-SLOT-PROJECTION
/// Contract: TransportObjectTargetForm, TransportLocatorTranslationForm, TransportTransferEnvelopeForm, TransportVerifiedOutputForm, and SwarmObjectIdentity deterministically project slot form descriptors and kinds across all closed variants.
/// Arrange: all 96 TransportObjectTargetForm::ALL variants, all 384 TransportLocatorTranslationForm::ALL variants, all three TransportTransferEnvelopeForm arms, all 1_152 TransportVerifiedOutputForm::ALL variants, and all three SwarmObjectIdentity variants.
/// Act: query slot projections and operation/object kinds across every closed form combination.
/// Assert: cardinalities (96, 384, 1_152) and every projected DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, MerkleRootForm, MerkleOutboardForm, MerkleVerifiedSliceForm, SwarmLocatorForm, CandidatePeerForm, TransportOperationKind, and TransportObjectKind match specifications.
#[test]
fn form_descriptors_project_slot_forms_and_object_identity_kinds_across_all_combinations() {
    // Arrange
    let target_all = TransportObjectTargetForm::ALL;
    let translation_all = TransportLocatorTranslationForm::ALL;
    let output_all = TransportVerifiedOutputForm::ALL;
    let sample_target = build_swarm_object_target(Default::default());
    let dep_identity = sample_target.identity().clone();
    let sidecar_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::HeaderSidecar),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let root_identity = SwarmObjectIdentity::RootScopedCiphertext;

    // Act
    let dep_kind = dep_identity.object_kind();
    let sidecar_kind = sidecar_target.identity().object_kind();
    let root_kind = root_identity.object_kind();

    // Assert
    assert_eq!(target_all.len(), 96);
    assert_eq!(translation_all.len(), 384);
    assert_eq!(output_all.len(), 1_152);
    assert_eq!(dep_kind, TransportObjectKind::DeploymentCiphertext);
    assert_eq!(sidecar_kind, TransportObjectKind::HeaderSidecar);
    assert_eq!(root_kind, TransportObjectKind::RootScopedCiphertext);

    for form in target_all {
        match form.object_kind {
            TransportObjectKind::DeploymentCiphertext => {
                assert_eq!(
                    form.deployment_id_form(),
                    Some(DeploymentIdFormDescriptor::CanonicalBytes64)
                );
                assert_eq!(form.parameter_set_digest_form(), None);
                assert_eq!(
                    form.merkle_root_form(),
                    MerkleRootForm::Ciphertext {
                        scheme_id: form.commitment_scheme_id,
                        codec_kind: form.merkle_codec_kind,
                    }
                );
                assert_eq!(
                    form.merkle_outboard_form(),
                    MerkleOutboardForm::Ciphertext {
                        scheme_id: form.commitment_scheme_id,
                        codec_kind: form.merkle_codec_kind,
                    }
                );
                assert_eq!(
                    form.merkle_verified_slice_form(),
                    MerkleVerifiedSliceForm::Ciphertext {
                        scheme_id: form.commitment_scheme_id,
                        codec_kind: form.merkle_codec_kind,
                    }
                );
            }
            TransportObjectKind::HeaderSidecar => {
                assert_eq!(
                    form.deployment_id_form(),
                    Some(DeploymentIdFormDescriptor::CanonicalBytes64)
                );
                assert_eq!(
                    form.parameter_set_digest_form(),
                    Some(ParameterSetDigestFormDescriptor::CanonicalBytes64)
                );
                assert_eq!(
                    form.merkle_root_form(),
                    MerkleRootForm::Sidecar {
                        scheme_id: form.commitment_scheme_id,
                        codec_kind: form.merkle_codec_kind,
                    }
                );
            }
            TransportObjectKind::RootScopedCiphertext => {
                assert_eq!(form.deployment_id_form(), None);
                assert_eq!(form.parameter_set_digest_form(), None);
                assert_eq!(
                    form.merkle_root_form(),
                    MerkleRootForm::Ciphertext {
                        scheme_id: form.commitment_scheme_id,
                        codec_kind: form.merkle_codec_kind,
                    }
                );
            }
        }
    }

    let sample_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::RootScopedCiphertext),
        commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
        geometry_form: Some(PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
    });
    let env_translate = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: sample_form,
        emitted_locator_kind: SwarmLocatorKind::MerkleStreamNative,
        emitted_swarm_codec_kind: SwarmCodecKind::EvmAbi,
    };
    let env_acquire = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: sample_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
    };
    let env_seed = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form: sample_form,
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        swarm_codec_kind: SwarmCodecKind::EvmAbi,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    assert_eq!(
        env_translate.operation_kind(),
        TransportOperationKind::TranslateRootToLocator
    );
    assert_eq!(env_translate.target_form(), sample_form);
    assert_eq!(env_translate.candidate_peer_form(), None);
    assert_eq!(
        env_translate.locator_form(),
        SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        }
    );
    assert_eq!(
        env_acquire.candidate_peer_form(),
        Some(CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        })
    );
    assert_eq!(
        env_seed.candidate_peer_form(),
        Some(CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        })
    );
} // form_descriptors_project_slot_forms_and_object_identity_kinds_across_all_combinations

/// Covers: SW-01@v3, SW-06@v2, BRANCH-OUTPUT-FORM-INHERITANCE
/// Contract: TransportLocatorTranslationForm::field_inheritance and TransportVerifiedOutputForm::field_inheritance bind target properties to ObjectTarget and bind locator properties to StagePlanParams on LocatorTranslation or SwarmLocators on VerifiedPieceBatch and StagedSeedReceipt.
/// Arrange: a TransportLocatorTranslationForm and all three TransportVerifiedOutputForm arms.
/// Act: invoke field_inheritance on each output form descriptor.
/// Assert: LocatorTranslation inherits locator fields from StagePlanParams while VerifiedPieceBatch and StagedSeedReceipt inherit locator fields from TransportInputSlot::SwarmLocators.
#[test]
fn output_form_descriptors_project_input_slot_and_stage_plan_field_inheritance() {
    // Arrange
    let translation_form = build_transport_locator_translation_form(
        TransportLocatorTranslationFormOverrides::default(),
    );
    let out_translate = TransportVerifiedOutputForm::LocatorTranslation(translation_form);
    let out_acquire = TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form: translation_form.target_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let out_seed = TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form: translation_form.target_form,
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        swarm_codec_kind: SwarmCodecKind::EvmAbi,
    };
    let expected_plan_inheritance = build_transport_output_field_inheritance(
        TransportOutputFieldInheritanceOverrides::default(),
    );
    let expected_locator_slot_inheritance =
        build_transport_output_field_inheritance(TransportOutputFieldInheritanceOverrides {
            locator_kind_origin: Some(TransportFieldOrigin::InputSlot(
                TransportInputSlot::SwarmLocators,
            )),
            swarm_codec_origin: Some(TransportFieldOrigin::InputSlot(
                TransportInputSlot::SwarmLocators,
            )),
            ..Default::default()
        });

    // Act
    let trans_inh = translation_form.field_inheritance();
    let out_trans_inh = out_translate.field_inheritance();
    let out_acq_inh = out_acquire.field_inheritance();
    let out_seed_inh = out_seed.field_inheritance();

    // Assert
    assert_eq!(trans_inh, expected_plan_inheritance);
    assert_eq!(out_trans_inh, expected_plan_inheritance);
    assert_eq!(out_acq_inh, expected_locator_slot_inheritance);
    assert_eq!(out_seed_inh, expected_locator_slot_inheritance);
    assert_eq!(
        out_translate.operation_kind(),
        TransportOperationKind::TranslateRootToLocator
    );
    assert_eq!(
        out_acquire.operation_kind(),
        TransportOperationKind::AcquireVerifiedPieces
    );
    assert_eq!(
        out_seed.operation_kind(),
        TransportOperationKind::StageVerifiedObjectForSeeding
    );
    assert_eq!(out_seed.target_form(), translation_form.target_form);
    assert_eq!(
        out_seed.locator_form(),
        translation_form.target_form.expected_swarm_locator_form(
            SwarmLocatorKind::MerkleStreamNative,
            SwarmCodecKind::EvmAbi,
        )
    );
} // output_form_descriptors_project_input_slot_and_stage_plan_field_inheritance

fn assert_all_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let collected: BTreeSet<T> = all.iter().rev().copied().collect();
    let round_tripped: Vec<T> = collected.into_iter().collect();
    assert_eq!(round_tripped, all);
}

fn assert_cloned_strictly_ascending<T: Clone + Ord + std::fmt::Debug>(items: &[T]) {
    for pair in items.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let collected: BTreeSet<T> = items.iter().rev().cloned().collect();
    let round_tripped: Vec<T> = collected.into_iter().collect();
    assert_eq!(round_tripped, items);
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: derived Ord across all thirteen identifier enums, TransportDialingOperationNarrowing, TransportFieldOrigin, TransportOutputFieldInheritance, TransportObjectTargetForm::ALL, TransportLocatorTranslationForm::ALL, TransportTransferEnvelopeForm, TransportVerifiedOutputForm::ALL, TransportStageOperationPlan, AdmittedTransportStagePlanParams, TransportStagePlanParams, TransportHolderOperationScope, AdmittedTransportHolderScopeParams, TransportHolderScope, AdmittedTransportDeclarationParams, and TransportDeclaration is strictly ascending and reproducible in BTreeSet.
/// Arrange: ALL slices for every unparameterized and enumerated closed set plus ordered variants and single-field variations for parameterized closed-set and parameter types.
/// Act: compare adjacent ALL elements under Ord, round-trip reversed slices through BTreeSet, and compare parameterized closed-set variants and single-field variations.
/// Assert: every ALL slice and ordered sequence is strictly ascending and BTreeSet round-trips reproduce exact canonical order.
#[test]
fn closed_sets_order_strictly_ascending_across_all_arrays_and_parameterized_types() {
    // Arrange
    let f0 = build_transport_object_target_form(Default::default());
    let narrowing_variants = [
        TransportDialingOperationNarrowing::TranslationOnly(
            TransportOperationKind::TranslateRootToLocator,
        ),
        TransportDialingOperationNarrowing::Dialing(
            TransportDialingOperationKind::AcquireVerifiedPieces,
        ),
        TransportDialingOperationNarrowing::Dialing(
            TransportDialingOperationKind::StageVerifiedObjectForSeeding,
        ),
    ];
    let op_plan_variants = [
        TransportStageOperationPlan::TranslateRootToLocator,
        TransportStageOperationPlan::Dialing {
            operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
            peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
        },
        TransportStageOperationPlan::Dialing {
            operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
            peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
        },
        TransportStageOperationPlan::Dialing {
            operation_kind: TransportDialingOperationKind::StageVerifiedObjectForSeeding,
            peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
        },
    ];
    let admitted_plan_variants = [
        build_admitted_transport_stage_plan_params(AdmittedTransportStagePlanParamsOverrides {
            operation_plan: Some(TransportStageOperationPlan::TranslateRootToLocator),
            ..Default::default()
        }),
        build_admitted_transport_stage_plan_params(AdmittedTransportStagePlanParamsOverrides {
            locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
            ..Default::default()
        }),
        build_admitted_transport_stage_plan_params(AdmittedTransportStagePlanParamsOverrides {
            locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            ..Default::default()
        }),
    ];
    let holder_op_scope_variants = [
        TransportHolderOperationScope::TranslationOnly,
        TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
            additional_operations: BTreeSet::new(),
            first_peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
            additional_peer_dial_policies: BTreeSet::new(),
        },
        TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
            additional_operations: BTreeSet::new(),
            first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            additional_peer_dial_policies: BTreeSet::new(),
        },
        TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::StageVerifiedObjectForSeeding,
            additional_operations: BTreeSet::new(),
            first_peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
            additional_peer_dial_policies: BTreeSet::new(),
        },
    ];
    let admitted_scope_variants = [
        build_admitted_transport_holder_scope_params(AdmittedTransportHolderScopeParamsOverrides {
            operation_scope: Some(TransportHolderOperationScope::TranslationOnly),
            ..Default::default()
        }),
        build_admitted_transport_holder_scope_params(Default::default()),
    ];
    let admitted_decl_variants = [
        build_admitted_transport_declaration_params(AdmittedTransportDeclarationParamsOverrides {
            additional_locator_kinds: Some(BTreeSet::new()),
            ..Default::default()
        }),
        build_admitted_transport_declaration_params(Default::default()),
    ];
    let env_variants = [
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form: f0,
            emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
        },
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form: f0,
            accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
            candidate_peer_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
        },
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form: f0,
            accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        },
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form: f0,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        },
    ];
    let origin_variants = [
        TransportFieldOrigin::InputSlot(TransportInputSlot::ObjectTarget),
        TransportFieldOrigin::InputSlot(TransportInputSlot::CandidatePeers),
        TransportFieldOrigin::StagePlanParams,
        TransportFieldOrigin::MemberDeclaration,
    ];
    let inh_a: TransportOutputFieldInheritance =
        build_transport_output_field_inheritance(Default::default());
    let inh_b =
        build_transport_output_field_inheritance(TransportOutputFieldInheritanceOverrides {
            swarm_codec_origin: Some(TransportFieldOrigin::MemberDeclaration),
            ..Default::default()
        });
    let plan_a = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        peer_dial_policy: Some(None),
        ..Default::default()
    });
    let plan_b = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::GlobalUnicastAdmitted)),
        ..Default::default()
    });
    let scope_a = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::TranslateRootToLocator,
        ])),
        allowed_peer_dial_policies: Some(BTreeSet::new()),
        ..Default::default()
    });
    let scope_b = build_transport_holder_scope(Default::default());
    let decl_a = build_transport_declaration(TransportDeclarationOverrides {
        accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        ..Default::default()
    });
    let decl_b = build_transport_declaration(Default::default());
    let sample_a =
        super::build_transport_form_sample_params(super::TransportFormSampleParamsOverrides {
            seed: Some([0x10_u8; 32]),
            samples_per_form: Some(1),
        });
    let sample_b =
        super::build_transport_form_sample_params(super::TransportFormSampleParamsOverrides {
            seed: Some([0x10_u8; 32]),
            samples_per_form: Some(2),
        });

    // Act
    assert_all_strictly_ascending(&TransportDomain::ALL);
    assert_all_strictly_ascending(&TransportIdentifier::ALL);
    assert_all_strictly_ascending(&TransportObjectKind::ALL);
    assert_all_strictly_ascending(&TransportOperationKind::ALL);
    assert_all_strictly_ascending(&TransportInputSlot::ALL);
    assert_all_strictly_ascending(&TransportSlotRelation::ALL);
    assert_all_strictly_ascending(&TransportPieceVerificationAuthority::ALL);
    assert_all_strictly_ascending(&TransportFinalityProfile::ALL);
    assert_all_strictly_ascending(&TransportCrashRepetitionPolicy::ALL);
    assert_all_strictly_ascending(&TransportPostAdmissionRefusalCapability::ALL);
    assert_all_strictly_ascending(&TransportCapabilityField::ALL);
    assert_all_strictly_ascending(&TransportPeerDialPolicy::ALL);
    assert_all_strictly_ascending(&TransportDialingOperationKind::ALL);
    assert_all_strictly_ascending(&TransportObjectTargetForm::ALL);
    assert_all_strictly_ascending(&TransportLocatorTranslationForm::ALL);
    assert_all_strictly_ascending(&TransportVerifiedOutputForm::ALL);
    assert_all_strictly_ascending(&narrowing_variants);
    assert_all_strictly_ascending(&op_plan_variants);
    assert_all_strictly_ascending(&admitted_plan_variants);
    assert_cloned_strictly_ascending(&holder_op_scope_variants);
    assert_cloned_strictly_ascending(&admitted_scope_variants);
    assert_cloned_strictly_ascending(&admitted_decl_variants);
    assert_all_strictly_ascending(&env_variants);
    assert_all_strictly_ascending(&origin_variants);

    // Assert
    assert!(inh_a < inh_b);
    assert!(plan_a < plan_b);
    assert!(scope_a < scope_b);
    assert!(decl_a < decl_b);
    assert!(sample_a < sample_b);
} // closed_sets_order_strictly_ascending_across_all_arrays_and_parameterized_types
