//! Unit tests proving grant-batch, `SET_MATCH` prefetch, health-probe descriptor relations, and cache-only output inheritance for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    ResolutionCrossSlotRelation, ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageInputForm,
    ResolutionStageInputSlot, ResolutionStageMemberDeclarationConstructorParamsOverrides,
    ResolutionStageOperationKind, ResolutionStageOutputForm,
    ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_grant_request_batch_policy, build_resolution_stage_member_declaration,
    build_resolution_stage_plan_parameters,
};

use super::admit_resolution_stage_composition;
use super::interface::ResolutionStageCompositionRefusal;
use super::mock::{
    ResolutionStageAcceptanceParamsOverrides, build_resolution_stage_acceptance_params,
};

/// Covers: IC-05, PR-10, LC-12, BRANCH-ACCEPT-GRANT-BATCH-DESCRIPTOR-REFUSED, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: EnqueueGrantRequestBatch refuses signed-intent/principal mismatch, signed-intent/namespace mismatch, and policy-namespace/input-namespace mismatch, while admitting aligned ChainPq batches.
/// Arrange: declaration accepting both aligned and intentionally misaligned EnqueueGrantRequestBatch forms, Eip155 and ChainPq plans.
/// Act: invoke admit_resolution_stage_composition on all three refusal cases and a valid ChainPq batch.
/// Assert: intent mismatches return PrincipalAndSignedIntentFormMatch; policy mismatch returns GrantBatchNamespaceMismatch; valid ChainPq returns Ok(EnqueuedGrantRequestBatch { open_request_authorizes_nothing: true }).
#[test]
fn grant_batch_descriptor_relations_enforce_intent_principal_and_namespace_parity() {
    // Arrange
    let bad_principal_intent = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let bad_namespace_intent = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::ChainPq,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let chainpq_valid_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        caip2_namespace: Caip2ChainNamespace::ChainPq,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(BTreeSet::from([
                bad_principal_intent,
                bad_namespace_intent,
                chainpq_valid_form,
            ])),
            ..Default::default()
        },
    );
    let eip155_grant_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            ..Default::default()
        },
    );
    let chainpq_grant_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            grant_batch_policy: Some(Some(build_resolution_grant_request_batch_policy(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    require_zero_price_on_base: Some(false),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    );

    // Act
    let principal_mismatch =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_grant_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(bad_principal_intent),
            },
        ));
    let namespace_mismatch =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_grant_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(bad_namespace_intent),
            },
        ));
    let policy_namespace_mismatch =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_grant_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(chainpq_valid_form),
            },
        ));
    let chainpq_admitted =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &chainpq_grant_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(chainpq_valid_form),
            },
        ));

    // Assert
    let intent_violation = Err(
        ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
            relation: ResolutionCrossSlotRelation::PrincipalAndSignedIntentFormMatch,
            input_slot: ResolutionStageInputSlot::GrantRequestBatch,
        },
    );
    assert_eq!(principal_mismatch, intent_violation);
    assert_eq!(namespace_mismatch, intent_violation);
    assert_eq!(
        policy_namespace_mismatch,
        Err(
            ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch {
                policy_namespace: Caip2ChainNamespace::Eip155,
                input_namespace: Caip2ChainNamespace::ChainPq,
            }
        )
    );
    assert_eq!(
        chainpq_admitted,
        Ok(ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            caip2_namespace: Caip2ChainNamespace::ChainPq,
            finality_mode: ResolutionStageFinalityMode::Compensable,
            open_request_authorizes_nothing: true,
        })
    );
} // grant_batch_descriptor_relations_enforce_intent_principal_and_namespace_parity

/// Covers: IC-05, PR-11, BRANCH-ACCEPT-PREFETCH-SET-MATCH-DESCRIPTOR-REFUSED, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: PrefetchSetMatch refuses lattice+Blake3Bao1k, release-set incompatibility, and ChainPq+classical credentials, while admitting aligned suites across both SwarmLocatorKind variants.
/// Arrange: canonical declaration, DualStage Eip155, PostQuantumOnly Eip155, and DualStage ChainPq PrefetchSetMatch plans.
/// Act: invoke admit_resolution_stage_composition for all three refusal conditions and both SwarmLocatorKind variants.
/// Assert: each invalid combination returns its exact refusal; both SwarmLocatorKind variants return Ok(PrefetchedSetMatch { .. }).
#[test]
fn prefetch_set_match_descriptor_relations_enforce_suite_release_and_chain_alignment() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let eip155_dual_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            ..Default::default()
        },
    );
    let eip155_pq_only_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            admitted_release_set_form: Some(Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            )),
            ..Default::default()
        },
    );
    let chainpq_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            grant_batch_policy: Some(Some(build_resolution_grant_request_batch_policy(
                ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    require_zero_price_on_base: Some(false),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    );

    // Act
    let lattice_blake3 =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_dual_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::PrefetchSetMatch {
                    commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                    credential_form: CredentialForm::C12MpCat5Asset,
                    finality_mode: ResolutionStageFinalityMode::Compensable,
                }),
            },
        ));
    let release_incompatible =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_pq_only_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::PrefetchSetMatch {
                    commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                    credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                    finality_mode: ResolutionStageFinalityMode::Compensable,
                }),
            },
        ));
    let chainpq_classical =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &chainpq_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::PrefetchSetMatch {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    locator_kind: SwarmLocatorKind::MerkleStreamNative,
                    credential_form: CredentialForm::BonehBoyenBn254Asset,
                    finality_mode: ResolutionStageFinalityMode::Compensable,
                }),
            },
        ));

    // Assert
    let set_match_violation = Err(
        ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
            relation: ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment,
            input_slot: ResolutionStageInputSlot::SetMatchPrefetch,
        },
    );
    assert_eq!(lattice_blake3, set_match_violation);
    assert_eq!(
        release_incompatible,
        Err(
            ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible {
                release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(chainpq_classical, set_match_violation);
    for locator_kind in SwarmLocatorKind::ALL {
        let admitted =
            admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                &declaration,
                &chainpq_plan,
                ResolutionStageAcceptanceParamsOverrides {
                    input_form: Some(ResolutionStageInputForm::PrefetchSetMatch {
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        locator_kind,
                        credential_form: CredentialForm::C12MpCat3Asset,
                        finality_mode: ResolutionStageFinalityMode::Compensable,
                    }),
                },
            ));
        assert_eq!(
            admitted,
            Ok(ResolutionStageOutputForm::PrefetchedSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind,
                credential_form: CredentialForm::C12MpCat3Asset,
                finality_mode: ResolutionStageFinalityMode::Compensable,
            })
        );
    }
} // prefetch_set_match_descriptor_relations_enforce_suite_release_and_chain_alignment

/// Covers: IC-05, PR-12, SI-13, SI-20, BRANCH-ACCEPT-HEALTH-CACHE-ONLY-CUSTODY-REFUSED, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: EvaluateIndependenceHealth refuses CustodyProtected in CacheOnly with CacheOnlyZeroRemoteTraffic, admits MemoryOnly in CacheOnly across both TLS profiles, and admits all TLS/custody pairs in DefaultHedged.
/// Arrange: canonical declaration, CacheOnly and DefaultHedged EvaluateIndependenceHealth plans, and every (TlsProfileDescriptorFormDescriptor, SecretCustodyClass) combination.
/// Act: invoke admit_resolution_stage_composition across all combinations in both modes.
/// Assert: CacheOnly + CustodyProtected returns CacheOnlyZeroRemoteTraffic; all other combinations return Ok(EvaluatedIndependenceHealth { active_probe_verified: true }).
#[test]
fn health_probe_refuses_custody_protected_in_cache_only_and_admits_all_valid_pairs() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let cache_health_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
            ..Default::default()
        },
    );
    let hedged_health_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
            ..Default::default()
        },
    );

    // Act
    for tls_profile_form in TlsProfileDescriptorFormDescriptor::ALL {
        let refused = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &cache_health_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::EvaluateIndependenceHealth {
                    operating_mode: ResolutionOperatingMode::CacheOnly,
                    tls_profile_form,
                    secret_custody_class: SecretCustodyClass::CustodyProtected,
                }),
            },
        ));
        let cache_admitted =
            admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                &declaration,
                &cache_health_plan,
                ResolutionStageAcceptanceParamsOverrides {
                    input_form: Some(ResolutionStageInputForm::EvaluateIndependenceHealth {
                        operating_mode: ResolutionOperatingMode::CacheOnly,
                        tls_profile_form,
                        secret_custody_class: SecretCustodyClass::MemoryOnly,
                    }),
                },
            ));

        // Assert
        assert_eq!(
            refused,
            Err(
                ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                    relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
                    input_slot: ResolutionStageInputSlot::HealthProbeQuery,
                }
            )
        );
        assert_eq!(
            cache_admitted,
            Ok(ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                active_probe_verified: true,
            })
        );
        for secret_custody_class in SecretCustodyClass::ALL {
            let hedged_admitted =
                admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                    &declaration,
                    &hedged_health_plan,
                    ResolutionStageAcceptanceParamsOverrides {
                        input_form: Some(ResolutionStageInputForm::EvaluateIndependenceHealth {
                            operating_mode: ResolutionOperatingMode::DefaultHedged,
                            tls_profile_form,
                            secret_custody_class,
                        }),
                    },
                ));
            assert_eq!(
                hedged_admitted,
                Ok(ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                    active_probe_verified: true,
                })
            );
        }
    }
} // health_probe_refuses_custody_protected_in_cache_only_and_admits_all_valid_pairs

/// Covers: IC-05, PR-06, PR-08, SI-20, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: admit_resolution_stage_composition returns the exact inherited ResolutionStageOutputForm for ResolvePackageCacheOnly across both MerkleCodecKind values.
/// Arrange: canonical declaration, CacheOnly ResolvePackage plan, and ResolvePackageCacheOnly forms for EvmAbi and FieldFrame.
/// Act: invoke admit_resolution_stage_composition on both forms.
/// Assert: both return Ok(ResolvedPackageCacheOnly) preserving the exact plaintext_root_form.
#[test]
fn cache_only_resolve_package_inherits_plaintext_root_form() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            ..Default::default()
        },
    );

    // Act
    for codec_kind in MerkleCodecKind::ALL {
        let plaintext_root_form = MerkleRootForm::PlaintextPublic { codec_kind };
        let result = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageCacheOnly {
                    plaintext_root_form,
                }),
            },
        ));

        // Assert
        assert_eq!(
            result,
            Ok(ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                plaintext_root_form,
            })
        );
    }
} // cache_only_resolve_package_inherits_plaintext_root_form
