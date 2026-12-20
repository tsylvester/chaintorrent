//! Unit tests for member-declaration closed-set constraint refusals (`BRANCH-MEMBER-DECLARATION-CONSTRAINT-REFUSAL`).

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    HeaderSidecarBundleFormOverrides, SidecarCrossSlotRelation, SidecarLocatorSetKind,
    SidecarReleaseAdmissionPolicy, SidecarStageIdentifier, SidecarStageInputForm,
    SidecarStageMemberDeclarationOverrides, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarValidateInputFormOverrides, SidecarValidatePlanParamsOverrides,
    SidecarVerificationCarrierForm, SidecarWrapPlanParamsOverrides,
    build_header_sidecar_bundle_form, build_sidecar_stage_member_declaration,
    build_sidecar_unwrap_input_form, build_sidecar_unwrap_plan_params,
    build_sidecar_validate_input_form, build_sidecar_validate_plan_params,
    build_sidecar_wrap_input_form, build_sidecar_wrap_plan_params,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    SidecarAssetParameterSetSlotOverrides, SidecarParameterSetLifecycleState,
    SidecarParameterSetLivenessPolicy, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParamsOverrides, SidecarStageAcceptancePayloadOverrides,
    SidecarStageCompositionRefusal, SidecarUnmetDeclarationConstraint, accept_sidecar_stage_forms,
    build_sidecar_asset_parameter_set_slot, build_sidecar_stage_acceptance_params,
    build_sidecar_stage_acceptance_payload,
};

/// Covers: IC-05, CR-06, BRANCH-MEMBER-DECLARATION-CONSTRAINT-REFUSAL
/// Contract: accept_sidecar_stage_forms fails closed naming the first unmet SidecarUnmetDeclarationConstraint across all fourteen constraint variants including live-roster credential/wrap-suite omissions, Option C1 universal CtMerkle512_4kV1 under Public, and required cross-slot relations.
/// Arrange: declarations omitting one required closed-set item at a time across ValidateManifestAndSidecar, WrapPieceGroupKey, UnwrapPieceGroupKey, and AssetRosterCoverage.
/// Act: invoke accept_sidecar_stage_forms on each restricted declaration.
/// Assert: each returns UnacceptedMemberConstraint naming SidecarStageIdentifier::SidecarStage and the exact omitted constraint.
#[test]
fn member_declaration_constraint_omissions_fail_closed() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;
    let validate_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::ValidateManifestAndSidecar(
                build_sidecar_validate_plan_params(Default::default()),
            )),
            ..Default::default()
        });
    let validate_input = SidecarStageInputForm::ValidateManifestAndSidecar(
        build_sidecar_validate_input_form(Default::default()),
    );

    let validate_cases: Vec<(
        SidecarStageMemberDeclarationOverrides,
        SidecarUnmetDeclarationConstraint,
    )> = vec![
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_operations: Some(BTreeSet::from([
                    SidecarStageOperationKind::WrapPieceGroupKey,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::Operation(
                SidecarStageOperationKind::ValidateManifestAndSidecar,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_credential_forms: Some(BTreeSet::from([CredentialForm::C12MpCat3Asset])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::CredentialForm(CredentialForm::C12MpCat5Asset),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_counter_layouts: Some(BTreeSet::from([
                    CounterLayout::NinetySixIvThirtyTwo,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::CounterLayout(CounterLayout::SixtyFourIvSixtyFour),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_commitment_schemes: Some(BTreeSet::from([
                    CommitmentSchemeId::Blake3Bao1k,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::CommitmentScheme(
                CommitmentSchemeId::CtMerkle512_4kV1,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_plaintext_disclosure_modes: Some(BTreeSet::from([
                    PlaintextRootDisclosureMode::Keyed,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::PlaintextDisclosure(
                PlaintextRootDisclosureMode::Public,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_authority_postures: Some(BTreeSet::from([
                    DeploymentAuthorityPosture::ExplicitPublisher,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::AuthorityPosture(
                DeploymentAuthorityPosture::FirstFinderEscrow,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_hash_card_forms: Some(BTreeSet::from([
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::HashCardForm(
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_release_set_forms: Some(BTreeSet::from([
                    ReleaseCompatibilitySetFormDescriptor::DualStage,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::ReleaseSetForm(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::MerkleCodec(MerkleCodecKind::EvmAbi),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_geometry_wire_encodings: Some(BTreeSet::from([
                    PieceGeometryWireEncoding::FieldFrame,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::GeometryWireEncoding(
                PieceGeometryWireEncoding::EvmAbi,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_extent_wire_widths: Some(BTreeSet::from([ExtentWireWidth::TwoFiftySix])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::ExtentWireWidth(ExtentWireWidth::SixtyFour),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                accepted_swarm_locator_kinds: Some(BTreeSet::from([
                    SwarmLocatorKind::BitTorrentV1,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::SwarmLocatorKind(
                SwarmLocatorKind::MerkleStreamNative,
            ),
        ),
        (
            SidecarStageMemberDeclarationOverrides {
                required_cross_slot_relations: Some(BTreeSet::from([
                    SidecarCrossSlotRelation::OptionH1WrapSuiteCapability,
                    SidecarCrossSlotRelation::OptionC1CommitmentAndDisclosure,
                    SidecarCrossSlotRelation::DeploymentParameterSetAndGroupParity,
                    SidecarCrossSlotRelation::ContiguousGroupAndKeyedSlotCoverage,
                    SidecarCrossSlotRelation::LiveSetMembershipAndSidecarLocators,
                ])),
                ..Default::default()
            },
            SidecarUnmetDeclarationConstraint::CrossSlotRelation(
                SidecarCrossSlotRelation::StrictPreDecapsulationPhaseOrder,
            ),
        ),
    ];

    // WrapSuite omission (member accepts Kmac256OptionH1 only while classical plan requests Blake3KeyedClassical)
    let kmac_only_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            accepted_wrap_suites: Some(BTreeSet::from([
                SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            ])),
            ..Default::default()
        });
    let classical_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let classical_wrap_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(
                build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                    deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let classical_wrap_payload = build_sidecar_stage_acceptance_payload(
        &kmac_only_decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::WrapPieceGroupKey(
                build_sidecar_wrap_input_form(crate::declaration::SidecarWrapInputFormOverrides {
                    wrap_context_form: Some(classical_ctx),
                    ..Default::default()
                }),
            )),
        },
    );

    // Option C1 universal CtMerkle512_4kV1 required under Public on ValidateManifestAndSidecar even when deployment_commitment_scheme is Blake3Bao1k
    let bao_only_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            accepted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::Blake3Bao1k])),
            ..Default::default()
        });
    let classical_validate_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::ValidateManifestAndSidecar(
                build_sidecar_validate_plan_params(SidecarValidatePlanParamsOverrides {
                    release_admission_policy: Some(
                        SidecarReleaseAdmissionPolicy::StandaloneStatement,
                    ),
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                    deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                    locator_set_kind: Some(SidecarLocatorSetKind::BitTorrentV1Only),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let classical_validate_payload = build_sidecar_stage_acceptance_payload(
        &bao_only_decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::ValidateManifestAndSidecar(
                build_sidecar_validate_input_form(SidecarValidateInputFormOverrides {
                    release_compatibility_set_form: Some(None),
                    parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
                    sidecar_root_form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    locator_set_kind: Some(SidecarLocatorSetKind::BitTorrentV1Only),
                    verification_carrier_form: Some(SidecarVerificationCarrierForm::FullBundle(
                        build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
                            entry_form: Some(
                                SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
                            ),
                            piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                                extent_width: ExtentWireWidth::SixtyFour,
                            }),
                            deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                            ..Default::default()
                        }),
                    )),
                    ..Default::default()
                }),
            )),
        },
    );

    // PreEffectSingleUseMoveRecovery required on SingleUseMoveOnly Unwrap
    let no_recovery_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            required_cross_slot_relations: Some(BTreeSet::from([
                SidecarCrossSlotRelation::OptionH1WrapSuiteCapability,
                SidecarCrossSlotRelation::OptionC1CommitmentAndDisclosure,
                SidecarCrossSlotRelation::DeploymentParameterSetAndGroupParity,
                SidecarCrossSlotRelation::ContiguousGroupAndKeyedSlotCoverage,
                SidecarCrossSlotRelation::StrictPreDecapsulationPhaseOrder,
                SidecarCrossSlotRelation::LiveSetMembershipAndSidecarLocators,
            ])),
            ..Default::default()
        });
    let unwrap_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::UnwrapPieceGroupKey(
                build_sidecar_unwrap_plan_params(Default::default()),
            )),
            ..Default::default()
        });
    let unwrap_payload = build_sidecar_stage_acceptance_payload(
        &no_recovery_decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::UnwrapPieceGroupKey(
                build_sidecar_unwrap_input_form(Default::default()),
            )),
        },
    );

    // Live-roster slot credential form omission in AssetRosterCoverage
    let cat5_only_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            accepted_credential_forms: Some(BTreeSet::from([CredentialForm::C12MpCat5Asset])),
            ..Default::default()
        });
    let roster_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            liveness_policy: Some(SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([
                    build_sidecar_asset_parameter_set_slot(Default::default()),
                    build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(1),
                        credential_form: Some(CredentialForm::C12MpCat3Asset),
                        lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
                        ..Default::default()
                    }),
                ]),
                covered_live_set_ordinals: BTreeSet::from([0, 1]),
                target_slot_ordinal: 0,
            }),
            ..Default::default()
        });
    let roster_payload = build_sidecar_stage_acceptance_payload(
        &cat5_only_decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );

    // Live-roster slot wrap-suite omission in AssetRosterCoverage
    let roster_wrap_suite_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            liveness_policy: Some(SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([
                    build_sidecar_asset_parameter_set_slot(Default::default()),
                    build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(1),
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                        wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                        lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
                        ..Default::default()
                    }),
                ]),
                covered_live_set_ordinals: BTreeSet::from([0, 1]),
                target_slot_ordinal: 0,
            }),
            ..Default::default()
        });
    let roster_wrap_suite_payload = build_sidecar_stage_acceptance_payload(
        &kmac_only_decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );

    // Act
    let validate_results: Vec<_> = validate_cases
        .into_iter()
        .map(|(overrides, expected_unmet)| {
            let decl = build_sidecar_stage_member_declaration(overrides);
            let payload = build_sidecar_stage_acceptance_payload(
                &decl,
                SidecarStageAcceptancePayloadOverrides {
                    input_form: Some(validate_input),
                },
            );
            (
                accept_sidecar_stage_forms(&deps, validate_params.clone(), payload),
                expected_unmet,
            )
        })
        .collect();
    let classical_wrap_result =
        accept_sidecar_stage_forms(&deps, classical_wrap_params, classical_wrap_payload);
    let classical_validate_result =
        accept_sidecar_stage_forms(&deps, classical_validate_params, classical_validate_payload);
    let unwrap_result = accept_sidecar_stage_forms(&deps, unwrap_params, unwrap_payload);
    let roster_result = accept_sidecar_stage_forms(&deps, roster_params, roster_payload);
    let roster_wrap_suite_result =
        accept_sidecar_stage_forms(&deps, roster_wrap_suite_params, roster_wrap_suite_payload);

    // Assert
    for (actual, expected_unmet) in validate_results {
        assert_eq!(
            actual,
            Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: expected_unmet,
            })
        );
    }
    assert_eq!(
        classical_wrap_result,
        Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetDeclarationConstraint::WrapSuite(
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            ),
        })
    );
    assert_eq!(
        classical_validate_result,
        Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetDeclarationConstraint::CommitmentScheme(
                CommitmentSchemeId::CtMerkle512_4kV1,
            ),
        })
    );
    assert_eq!(
        unwrap_result,
        Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetDeclarationConstraint::CrossSlotRelation(
                SidecarCrossSlotRelation::PreEffectSingleUseMoveRecovery,
            ),
        })
    );
    assert_eq!(
        roster_result,
        Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetDeclarationConstraint::CredentialForm(
                CredentialForm::C12MpCat3Asset,
            ),
        })
    );
    assert_eq!(
        roster_wrap_suite_result,
        Err(SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetDeclarationConstraint::WrapSuite(
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            ),
        })
    );
} // member_declaration_constraint_omissions_fail_closed
