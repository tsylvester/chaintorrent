//! Unit tests for finality, saga-settlement, crash-repetition, refusal diagnostics, and canonical bundle ordering in [`super`].

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    SeedHostCapacityQuotaOverrides, SeedHostCrashRepetitionBehavior, SeedHostDeclarationError,
    SeedHostDeclarationOverrides, SeedHostFinalityDeclarationOverrides, SeedHostFinalityMode,
    SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputFormOverrides, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostPlanParamsOverrides, SeedHostQuotaMode,
    build_seed_host_capacity_quota, build_seed_host_declaration,
    build_seed_host_finality_declaration, build_seed_host_input_form, build_seed_host_plan_params,
};

use super::{
    SeedHostAcceptanceDepsOverrides, SeedHostAcceptanceParamsOverrides,
    SeedHostAcceptancePayloadOverrides, SeedHostCompositionRefusal, accept_seed_host,
    build_seed_host_acceptance_deps, build_seed_host_acceptance_params,
    build_seed_host_acceptance_payload,
};

/// Covers: SW-07, BRANCH-REFUSE-SAGA-SETTLEMENT-ON-NON-COMPENSABLE-MEMBER, BRANCH-REFUSE-UNADMITTED-CUSTODY-FINALITY-MODE, BRANCH-REFUSE-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE-FINALITY, BRANCH-REFUSE-UNADMITTED-CRASH-REPETITION
/// Contract: accept_seed_host refuses saga settlement on non-compensable members, unadmitted primary custody finality modes, non-compensable execution when post-effect refusals can occur, and unadmitted MayRepeatAfterCrash repetition.
/// Arrange: five table rows exercising FinalizeCustody and CompensateCustody on Resumable-only members, Compensable PinCustody on a Resumable-only member, Resumable UpdateHoldingPolicy on a post-effect-refusal member, and EvictVoluntary disallowing MayRepeatAfterCrash.
/// Act: evaluate accept_seed_host for each finality or crash-repetition violation.
/// Assert: each row returns the exact typed SeedHostCompositionRefusal variant.
#[test]
fn accept_seed_host_refuses_saga_settlement_finality_and_crash_repetition_mismatches() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let settlement_payload =
        build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
            input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                piece_geometry_form: Some(None),
                outboard_form: Some(None),
                locator_form: Some(None),
                ..SeedHostInputFormOverrides::default()
            })),
        });
    let update_payload = build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
        input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            outboard_form: Some(None),
            ..SeedHostInputFormOverrides::default()
        })),
    });
    let evict_payload = build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
        input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            target_root_form: Some(None),
            piece_geometry_form: Some(None),
            outboard_form: Some(None),
            locator_form: Some(None),
            ..SeedHostInputFormOverrides::default()
        })),
    });
    let cases = [
        (
            "BRANCH-REFUSE-SAGA-SETTLEMENT-ON-NON-COMPENSABLE-MEMBER: FinalizeCustody on Resumable-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    finality: Some(build_seed_host_finality_declaration(
                        SeedHostFinalityDeclarationOverrides {
                            admitted_custody_finality_modes: Some(BTreeSet::from([
                                SeedHostFinalityMode::Resumable,
                            ])),
                            ..SeedHostFinalityDeclarationOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::FinalizeCustody),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            settlement_payload,
            SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
                member_id: SeedHostIdentifier::Owned,
                operation: SeedHostOperationKind::FinalizeCustody,
            },
        ),
        (
            "BRANCH-REFUSE-SAGA-SETTLEMENT-ON-NON-COMPENSABLE-MEMBER: CompensateCustody on Resumable-only Rqbit",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    member_id: Some(SeedHostIdentifier::Rqbit),
                    finality: Some(build_seed_host_finality_declaration(
                        SeedHostFinalityDeclarationOverrides {
                            admitted_custody_finality_modes: Some(BTreeSet::from([
                                SeedHostFinalityMode::Resumable,
                            ])),
                            ..SeedHostFinalityDeclarationOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::CompensateCustody),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            settlement_payload,
            SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
                member_id: SeedHostIdentifier::Rqbit,
                operation: SeedHostOperationKind::CompensateCustody,
            },
        ),
        (
            "BRANCH-REFUSE-UNADMITTED-CUSTODY-FINALITY-MODE: Compensable PinCustody on Resumable-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    finality: Some(build_seed_host_finality_declaration(
                        SeedHostFinalityDeclarationOverrides {
                            admitted_custody_finality_modes: Some(BTreeSet::from([
                                SeedHostFinalityMode::Resumable,
                            ])),
                            ..SeedHostFinalityDeclarationOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: None,
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default()),
            SeedHostCompositionRefusal::FinalityModeNotAdmitted {
                member_id: SeedHostIdentifier::Owned,
                operation: SeedHostOperationKind::PinCustody,
                requested_finality: SeedHostFinalityMode::Compensable,
            },
        ),
        (
            "BRANCH-REFUSE-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE-FINALITY: Resumable UpdateHoldingPolicy with post-effect refusal",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    finality: Some(build_seed_host_finality_declaration(
                        SeedHostFinalityDeclarationOverrides {
                            can_refuse_after_own_effect: Some(true),
                            ..SeedHostFinalityDeclarationOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
                    requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            update_payload,
            SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                member_id: SeedHostIdentifier::Owned,
                operation: SeedHostOperationKind::UpdateHoldingPolicy,
                requested_finality: SeedHostFinalityMode::Resumable,
            },
        ),
        (
            "BRANCH-REFUSE-UNADMITTED-CRASH-REPETITION: MayRepeatAfterCrash refused when plan disallows crash repetition",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    member_id: Some(SeedHostIdentifier::Rqbit),
                    finality: Some(build_seed_host_finality_declaration(
                        SeedHostFinalityDeclarationOverrides {
                            crash_repetition: Some(
                                SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash,
                            ),
                            ..SeedHostFinalityDeclarationOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::EvictVoluntary),
                    admits_crash_repetition: Some(false),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            evict_payload,
            SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan {
                member_id: SeedHostIdentifier::Rqbit,
                operation: SeedHostOperationKind::EvictVoluntary,
                crash_repetition: SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let result = accept_seed_host(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // accept_seed_host_refuses_saga_settlement_finality_and_crash_repetition_mismatches

/// Covers: IC-05, SW-03, SW-04, SW-05, SW-07, PR-05, BRANCH-REFUSAL-DISPLAY, BRANCH-REFUSAL-ERROR-SOURCE-DECLARATION, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// Contract: SeedHostCompositionRefusal is Send + Sync + 'static, formats canonical secret-free Display text across all fifteen variants, exposes Some(&SeedHostDeclarationError) via Error::source on Declaration, and returns None via Error::source on all fourteen acceptance-owned variants.
/// Arrange: a Declaration variant and all fourteen acceptance-owned SeedHostCompositionRefusal variants (including both Unbounded and BoundedBytes requested quotas).
/// Act: check Send + Sync + 'static bounds, format every variant via Display, and inspect std::error::Error::source.
/// Assert: Declaration delegates Display and returns Some(&inner) on downcast, while every acceptance-owned variant renders canonical name() spellings and returns None from Error::source.
#[test]
fn seed_host_composition_refusal_formats_canonical_diagnostics_and_error_sources() {
    fn assert_thread_safe_error<T: Error + Send + Sync + 'static>() {}

    // Arrange
    assert_thread_safe_error::<SeedHostCompositionRefusal>();
    let inner_error = SeedHostDeclarationError::MissingRequiredInputSlot {
        operation: SeedHostOperationKind::PinCustody,
        slot: SeedHostInputSlot::TargetRoot,
    };
    let declaration_refusal = SeedHostCompositionRefusal::Declaration(inner_error.clone());
    let ceiling_quota = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(4_096)),
    });
    let unbounded_quota = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::Unbounded),
        max_bytes: None,
    });
    let bounded_quota = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(8_192)),
    });
    let acceptance_owned_cases = [
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: OperationNotAdmittedByScope",
            SeedHostCompositionRefusal::OperationNotAdmittedByScope {
                member_id: SeedHostIdentifier::Rqbit,
                operation: SeedHostOperationKind::PinCustody,
            },
            "seed-host member rqbit authority scope does not admit operation pin_custody",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: ObjectRoleNotAdmittedByScope",
            SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
                member_id: SeedHostIdentifier::Owned,
                object_role: SeedHostObjectRole::Sidecar,
            },
            "seed-host member owned authority scope does not admit object role sidecar",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: HoldingKindNotAdmittedByScope",
            SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope {
                member_id: SeedHostIdentifier::Owned,
                holding_kind: SeedHostHoldingKind::Obligated,
            },
            "seed-host member owned authority scope does not admit holding kind obligated",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: CommitmentSchemeNotAdmittedByScope",
            SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
                member_id: SeedHostIdentifier::Rqbit,
                commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            "seed-host member rqbit authority scope does not admit commitment scheme blake3_bao_1k",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: CapacityQuotaExceedsAuthorityCeiling unbounded",
            SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling {
                member_id: SeedHostIdentifier::Owned,
                requested_quota: unbounded_quota,
                max_admitted_quota: ceiling_quota,
            },
            "seed-host member owned capacity quota unbounded exceeds authority ceiling bounded_bytes(4096)",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: CapacityQuotaExceedsAuthorityCeiling bounded",
            SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling {
                member_id: SeedHostIdentifier::Owned,
                requested_quota: bounded_quota,
                max_admitted_quota: ceiling_quota,
            },
            "seed-host member owned capacity quota bounded_bytes(8192) exceeds authority ceiling bounded_bytes(4096)",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: UnsupportedMerkleCodec",
            SeedHostCompositionRefusal::UnsupportedMerkleCodec {
                member_id: SeedHostIdentifier::Owned,
                merkle_codec_kind: MerkleCodecKind::EvmAbi,
            },
            "seed-host member owned does not accept Merkle codec evm_abi",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: UnsupportedSwarmCodec",
            SeedHostCompositionRefusal::UnsupportedSwarmCodec {
                member_id: SeedHostIdentifier::Owned,
                swarm_codec_kind: SwarmCodecKind::EvmAbi,
            },
            "seed-host member owned does not accept swarm codec evm_abi",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: UnsupportedSwarmLocatorKind",
            SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind {
                member_id: SeedHostIdentifier::Rqbit,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            },
            "seed-host member rqbit does not accept swarm locator kind merkle_stream_native",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: UnsupportedPieceGeometryForm",
            SeedHostCompositionRefusal::UnsupportedPieceGeometryForm {
                member_id: SeedHostIdentifier::Owned,
                piece_geometry_form: PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                    extent_width: ExtentWireWidth::TwoFiftySix,
                },
            },
            "seed-host member owned does not accept piece geometry form piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint256",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: SingleUseTicketFormNotAdmitted",
            SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted {
                member_id: SeedHostIdentifier::Owned,
                single_use_ticket_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                },
            },
            "seed-host member owned does not admit single-use ticket form unscoped:public:deployment_id:65B",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: FinalityModeNotAdmitted",
            SeedHostCompositionRefusal::FinalityModeNotAdmitted {
                member_id: SeedHostIdentifier::Owned,
                operation: SeedHostOperationKind::PinCustody,
                requested_finality: SeedHostFinalityMode::Compensable,
            },
            "seed-host member owned does not admit finality mode compensable for operation pin_custody",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: PostEffectRefusalRequiresCompensableFinality",
            SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                member_id: SeedHostIdentifier::Owned,
                operation: SeedHostOperationKind::UpdateHoldingPolicy,
                requested_finality: SeedHostFinalityMode::Resumable,
            },
            "seed-host member owned can refuse after own effect on operation update_holding_policy and requires compensable finality, got resumable",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: SagaSettlementRequiresCompensableMember",
            SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
                member_id: SeedHostIdentifier::Rqbit,
                operation: SeedHostOperationKind::FinalizeCustody,
            },
            "seed-host member rqbit does not admit compensable custody required by saga settlement operation finalize_custody",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY / BRANCH-REFUSAL-ERROR-SOURCE-NONE: CrashRepetitionNotAdmittedByPlan",
            SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan {
                member_id: SeedHostIdentifier::Rqbit,
                operation: SeedHostOperationKind::EvictVoluntary,
                crash_repetition: SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash,
            },
            "seed-host member rqbit crash repetition may_repeat_after_crash is not admitted by stage plan for operation evict_voluntary",
        ),
    ];

    // Act
    let declaration_display = declaration_refusal.to_string();
    let recovered_source = declaration_refusal
        .source()
        .and_then(|err| err.downcast_ref::<SeedHostDeclarationError>());

    // Assert
    assert_eq!(
        declaration_display,
        "operation pin_custody requires input slot target_root",
    );
    assert_eq!(recovered_source, Some(&inner_error));

    for (case_name, refusal, expected_display) in acceptance_owned_cases {
        // Act
        let display_text = refusal.to_string();
        let source = refusal.source();

        // Assert
        assert_eq!(display_text, expected_display, "{case_name}");
        assert!(source.is_none(), "{case_name}");
    }
} // seed_host_composition_refusal_formats_canonical_diagnostics_and_error_sources

/// Covers: IC-05, BRANCH-ACCEPTANCE-BUNDLE-ORDER
/// Contract: SeedHostAcceptanceDeps, SeedHostAcceptanceParams, and SeedHostAcceptancePayload derive deterministic total Ord ordering by declaration, plan_params, and input_form.
/// Arrange: two SeedHostAcceptanceDeps values, three SeedHostAcceptanceParams values differing by declaration then plan_params, and two SeedHostAcceptancePayload values differing by input_form.
/// Act: compare adjacent pairs with Ord::cmp and collect each bundle type into a BTreeSet.
/// Assert: SeedHostAcceptanceDeps compares Equal, SeedHostAcceptanceParams orders by declaration first and plan_params second, and SeedHostAcceptancePayload orders by input_form.
#[test]
fn seed_host_acceptance_bundles_order_deterministically() {
    // Arrange
    let deps_left = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let deps_right = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let owned_pin_params =
        build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides::default());
    let owned_inspect_params =
        build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
            declaration: None,
            plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                operation: Some(SeedHostOperationKind::InspectArchive),
                ..SeedHostPlanParamsOverrides::default()
            })),
        });
    let rqbit_pin_params = build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
        declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
            member_id: Some(SeedHostIdentifier::Rqbit),
            ..SeedHostDeclarationOverrides::default()
        })),
        plan_params: None,
    });
    let ciphertext_payload =
        build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default());
    let sidecar_payload = build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
        input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            target_root_form: Some(Some(MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..SeedHostInputFormOverrides::default()
        })),
    });

    // Act
    let deps_cmp = deps_left.cmp(&deps_right);
    let params_ordered = BTreeSet::from([
        rqbit_pin_params.clone(),
        owned_inspect_params.clone(),
        owned_pin_params.clone(),
    ])
    .into_iter()
    .collect::<Vec<_>>();
    let payload_cmp = ciphertext_payload.cmp(&sidecar_payload);

    // Assert
    assert_eq!(deps_cmp, Ordering::Equal);
    assert_eq!(
        params_ordered,
        vec![owned_pin_params, owned_inspect_params, rqbit_pin_params],
    );
    assert_eq!(payload_cmp, Ordering::Less);
} // seed_host_acceptance_bundles_order_deterministically
