//! Unit tests for `SidecarInnerCapabilityExpectations` omissions (`BRANCH-INNER-CAPABILITY-REFUSAL`).

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{SuiteKdfIdentifier, SuiteKemConstructionIdentifier};
use protocol_products::credential_forms::CredentialForm;

use crate::declaration::{
    SidecarBuildInputFormOverrides, SidecarBuildPlanParamsOverrides, SidecarBuildSourceMode,
    SidecarBuildSourceSlotForm, SidecarInnerCapabilityExpectationsOverrides,
    SidecarRequiredInnerFamily, SidecarStageIdentifier, SidecarStageInputForm,
    SidecarStageMemberDeclarationOverrides, SidecarStagePlanParams, build_sidecar_build_input_form,
    build_sidecar_build_plan_params, build_sidecar_inner_capability_expectations,
    build_sidecar_stage_member_declaration,
};

use super::{
    SidecarAssetParameterSetSlotOverrides, SidecarParameterSetLifecycleState,
    SidecarParameterSetLivenessPolicy, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParamsOverrides, SidecarStageAcceptancePayloadOverrides,
    SidecarStageCompositionRefusal, SidecarUnmetInnerCapability, accept_sidecar_stage_forms,
    build_sidecar_asset_parameter_set_slot, build_sidecar_stage_acceptance_params,
    build_sidecar_stage_acceptance_payload,
};

/// Covers: IC-05, CR-06, BRANCH-INNER-CAPABILITY-REFUSAL
/// Contract: accept_sidecar_stage_forms refuses declarations omitting any required SidecarRequiredInnerFamily, SuiteKemConstructionIdentifier (target or live roster), or SuiteKdfIdentifier (target or live roster).
/// Arrange: declarations omitting RequiredFamily (Kdf on Wrap, Kem on EncapsulateAndWrap Build, Hashing on PreWrappedEntries Build), KemConstruction (C12Mp target and Bb1DepthOne on live roster), and WrappingKdf (Kmac256 target and Blake3Keyed on live roster).
/// Act: invoke accept_sidecar_stage_forms on each restricted declaration (and confirm PreWrappedEntries Public passes with Hashing and PayloadCipher alone).
/// Assert: each restricted declaration returns UnsupportedInnerCapability naming SidecarStageIdentifier::SidecarStage and the exact SidecarUnmetInnerCapability, while PreWrappedEntries Public with Hashing and PayloadCipher returns Ok.
#[test]
fn inner_capability_omissions_fail_closed() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;

    // 1. Wrap missing Kdf inner family
    let no_kdf_family_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    required_inner_families: Some(BTreeSet::from([
                        SidecarRequiredInnerFamily::PayloadCipher,
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let wrap_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides::default());
    let wrap_payload_no_kdf = build_sidecar_stage_acceptance_payload(
        &no_kdf_family_decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );

    // 2. Build (EncapsulateAndWrap) missing Kem inner family
    let no_kem_family_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    required_inner_families: Some(BTreeSet::from([
                        SidecarRequiredInnerFamily::Hashing,
                        SidecarRequiredInnerFamily::Kdf,
                        SidecarRequiredInnerFamily::PayloadCipher,
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let build_encap_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(Default::default()),
            )),
            ..Default::default()
        });
    let build_encap_payload = build_sidecar_stage_acceptance_payload(
        &no_kem_family_decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::BuildHeaderSidecar(
                build_sidecar_build_input_form(Default::default()),
            )),
        },
    );

    // 3. Build (PreWrappedEntries + Public) succeeds without Kem/Kdf but fails without Hashing
    let prewrapped_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(SidecarBuildPlanParamsOverrides {
                    build_source_mode: Some(SidecarBuildSourceMode::PreWrappedEntries),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let prewrapped_input = SidecarStageInputForm::BuildHeaderSidecar(
        build_sidecar_build_input_form(SidecarBuildInputFormOverrides {
            build_source_slot: Some(SidecarBuildSourceSlotForm::PreWrappedEntries {
                entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            }),
            ..Default::default()
        }),
    );
    let hashing_and_cipher_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    required_inner_families: Some(BTreeSet::from([
                        SidecarRequiredInnerFamily::Hashing,
                        SidecarRequiredInnerFamily::PayloadCipher,
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let cipher_only_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    required_inner_families: Some(BTreeSet::from([
                        SidecarRequiredInnerFamily::PayloadCipher,
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // 4. Missing KemConstruction (target C12Mp, and live-roster Bb1DepthOne)
    let bb1_only_kem_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    supported_kem_constructions: Some(BTreeSet::from([
                        SuiteKemConstructionIdentifier::Bb1DepthOne,
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let c12_only_kem_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    supported_kem_constructions: Some(BTreeSet::from([
                        SuiteKemConstructionIdentifier::C12Mp,
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let roster_with_bb1 =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            liveness_policy: Some(SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([
                    build_sidecar_asset_parameter_set_slot(Default::default()),
                    build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(1),
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                        wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
                        lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
                        ..Default::default()
                    }),
                ]),
                covered_live_set_ordinals: BTreeSet::from([0, 1]),
                target_slot_ordinal: 0,
            }),
            ..Default::default()
        });

    // 5. Missing WrappingKdf (target Kmac256, and live-roster Blake3Keyed)
    let blake3_only_kdf_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    supported_kdfs: Some(BTreeSet::from([SuiteKdfIdentifier::Blake3Keyed])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let kmac_only_kdf_decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides {
            inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides {
                    supported_kdfs: Some(BTreeSet::from([SuiteKdfIdentifier::Kmac256])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let roster_with_blake3_kdf =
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

    // Act
    let r_no_kdf = accept_sidecar_stage_forms(&deps, wrap_params.clone(), wrap_payload_no_kdf);
    let r_no_kem = accept_sidecar_stage_forms(&deps, build_encap_params, build_encap_payload);
    let r_prewrapped_ok = accept_sidecar_stage_forms(
        &deps,
        prewrapped_params.clone(),
        build_sidecar_stage_acceptance_payload(
            &hashing_and_cipher_decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(prewrapped_input),
            },
        ),
    );
    let r_prewrapped_no_hashing = accept_sidecar_stage_forms(
        &deps,
        prewrapped_params,
        build_sidecar_stage_acceptance_payload(
            &cipher_only_decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(prewrapped_input),
            },
        ),
    );
    let r_no_c12_kem = accept_sidecar_stage_forms(
        &deps,
        wrap_params.clone(),
        build_sidecar_stage_acceptance_payload(&bb1_only_kem_decl, Default::default()),
    );
    let r_no_bb1_kem = accept_sidecar_stage_forms(
        &deps,
        roster_with_bb1,
        build_sidecar_stage_acceptance_payload(&c12_only_kem_decl, Default::default()),
    );
    let r_no_kmac_kdf = accept_sidecar_stage_forms(
        &deps,
        wrap_params,
        build_sidecar_stage_acceptance_payload(&blake3_only_kdf_decl, Default::default()),
    );
    let r_no_blake3_kdf = accept_sidecar_stage_forms(
        &deps,
        roster_with_blake3_kdf,
        build_sidecar_stage_acceptance_payload(&kmac_only_kdf_decl, Default::default()),
    );

    // Assert
    assert_eq!(
        r_no_kdf,
        Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetInnerCapability::RequiredFamily(SidecarRequiredInnerFamily::Kdf),
        })
    );
    assert_eq!(
        r_no_kem,
        Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetInnerCapability::RequiredFamily(SidecarRequiredInnerFamily::Kem),
        })
    );
    assert!(r_prewrapped_ok.is_ok());
    assert_eq!(
        r_prewrapped_no_hashing,
        Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetInnerCapability::RequiredFamily(SidecarRequiredInnerFamily::Hashing),
        })
    );
    assert_eq!(
        r_no_c12_kem,
        Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetInnerCapability::KemConstruction(
                SuiteKemConstructionIdentifier::C12Mp,
            ),
        })
    );
    assert_eq!(
        r_no_bb1_kem,
        Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetInnerCapability::KemConstruction(
                SuiteKemConstructionIdentifier::Bb1DepthOne,
            ),
        })
    );
    assert_eq!(
        r_no_kmac_kdf,
        Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetInnerCapability::WrappingKdf(SuiteKdfIdentifier::Kmac256),
        })
    );
    assert_eq!(
        r_no_blake3_kdf,
        Err(SidecarStageCompositionRefusal::UnsupportedInnerCapability {
            member: SidecarStageIdentifier::SidecarStage,
            unmet: SidecarUnmetInnerCapability::WrappingKdf(SuiteKdfIdentifier::Blake3Keyed),
        })
    );
} // inner_capability_omissions_fail_closed
