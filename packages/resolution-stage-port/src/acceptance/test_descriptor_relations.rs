//! Unit tests proving cache-only package, hedged package, and outage packument cross-slot descriptor relations for [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    ResolutionCrossSlotRelation, ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionOperatingMode, ResolutionStageInputForm, ResolutionStageInputSlot,
    ResolutionStageMemberDeclarationConstructorParamsOverrides, ResolutionStageOperationKind,
    ResolutionStageOutputForm, ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_grant_request_batch_policy, build_resolution_stage_member_declaration,
    build_resolution_stage_plan_parameters,
};

use super::admit_resolution_stage_composition;
use super::interface::ResolutionStageCompositionRefusal;
use super::mock::{
    ResolutionStageAcceptanceParamsOverrides, build_resolution_stage_acceptance_params,
};

/// Covers: IC-05, PR-06, PR-08, SI-20, BRANCH-ACCEPT-CACHE-ONLY-PACKAGE-DESCRIPTOR-REFUSED
/// Contract: ResolvePackageCacheOnly refuses every non-PlaintextPublic MerkleRootForm with UniversalCtMerkle512AssetRoot.
/// Arrange: CacheOnly ResolvePackage plan and declarations accepting each non-PlaintextPublic MerkleRootForm variant.
/// Act: invoke admit_resolution_stage_composition for PlaintextKeyed, PlaintextAbsent, Ciphertext, Sidecar, and ClaimSet.
/// Assert: every call returns Err(CrossSlotRelationViolation { relation: UniversalCtMerkle512AssetRoot, input_slot: PackageRequest }).
#[test]
fn cache_only_package_refuses_every_non_plaintext_public_merkle_root_form() {
    // Arrange
    let rejected_roots = [
        MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        MerkleRootForm::PlaintextAbsent {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        MerkleRootForm::ClaimSet {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];
    let accepted_forms: BTreeSet<ResolutionStageInputForm> = rejected_roots
        .into_iter()
        .map(
            |plaintext_root_form| ResolutionStageInputForm::ResolvePackageCacheOnly {
                plaintext_root_form,
            },
        )
        .collect();
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(accepted_forms),
            ..Default::default()
        },
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            ..Default::default()
        },
    );

    // Act
    for plaintext_root_form in rejected_roots {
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
            Err(
                ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                    relation: ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                    input_slot: ResolutionStageInputSlot::PackageRequest,
                }
            )
        );
    }
} // cache_only_package_refuses_every_non_plaintext_public_merkle_root_form

/// Covers: IC-05, PR-03, PR-06, PR-07, PR-08, BRANCH-ACCEPT-HEDGED-PACKAGE-DESCRIPTOR-REFUSED, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: ResolvePackageHedged refuses release-set incompatibility, chain-namespace/principal mismatch, lattice+Blake3Bao1k, ClassicalPairingLaunch+ProtocolBytes64, confidential+non-ChainPq/non-lattice, and FirstFinderEscrowPublic+HybridDualCombiner, while admitting valid ChainPq confidential and HybridDualCombiner explicit-publisher forms.
/// Arrange: canonical declaration, Eip155 and ChainPq plans (including PostQuantumOnly release set), and candidate ResolvePackageHedged forms covering every refusal arm and positive edge case.
/// Act: invoke admit_resolution_stage_composition on each candidate.
/// Assert: every invalid combination returns its exact refusal variant and valid combinations return Ok(ResolvedPackageHedged { .. }).
#[test]
fn hedged_package_descriptor_relations_refuse_every_incompatible_combination() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let eip155_pq_only_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            admitted_release_set_form: Some(Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            )),
            ..Default::default()
        },
    );
    let eip155_dual_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    );
    let chainpq_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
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
    let release_incompatible =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_pq_only_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                    statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));
    let eip155_principal_mismatch =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_dual_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }),
            },
        ));
    let chainpq_principal_mismatch =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &chainpq_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));
    let lattice_blake3 =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_dual_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));
    let classical_on_protocol64 =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &chainpq_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    hash_card_form:
                        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }),
            },
        ));
    let confidential_evm_principal =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_dual_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));
    let first_finder_hybrid =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_dual_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));
    let valid_confidential_chainpq =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &chainpq_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }),
            },
        ));
    let valid_hybrid_explicit =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_dual_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                    hash_card_form:
                        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));

    // Assert
    assert_eq!(
        release_incompatible,
        Err(
            ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible {
                release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        eip155_principal_mismatch,
        Err(
            ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                input_slot: ResolutionStageInputSlot::PackageRequest,
            }
        )
    );
    assert_eq!(
        chainpq_principal_mismatch,
        Err(
            ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch {
                expected_namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                input_slot: ResolutionStageInputSlot::PackageRequest,
            }
        )
    );
    let suite_violation = Err(
        ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
            relation: ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment,
            input_slot: ResolutionStageInputSlot::PackageRequest,
        },
    );
    assert_eq!(lattice_blake3, suite_violation);
    assert_eq!(classical_on_protocol64, suite_violation);
    assert_eq!(confidential_evm_principal, suite_violation);
    assert_eq!(first_finder_hybrid, suite_violation);
    assert_eq!(
        valid_confidential_chainpq,
        Ok(ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            non_blocking_upstream_serve: true,
        })
    );
    assert_eq!(
        valid_hybrid_explicit,
        Ok(ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            non_blocking_upstream_serve: true,
        })
    );
} // hedged_package_descriptor_relations_refuse_every_incompatible_combination

/// Covers: IC-05, PR-09, BRANCH-ACCEPT-OUTAGE-PACKUMENT-DESCRIPTOR-REFUSED, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: SynthesizeOutagePackument refuses namespace/principal mismatch, ProtocolBytes64+Blake3Bao1k, and confidential disclosure outside ChainPq+CtMerkle512_4kV1, while admitting aligned ChainPq confidential outage synthesis.
/// Arrange: canonical declaration, Eip155 and ChainPq SynthesizeOutagePackument plans, and invalid plus valid candidate descriptors.
/// Act: invoke admit_resolution_stage_composition on each candidate.
/// Assert: each invalid candidate returns ChainNamespacePrincipalMismatch or CompatibilityStatementSuiteAlignment; valid ChainPq confidential candidate returns Ok(SynthesizedOutagePackument { dist_tags_best_effort: true }).
#[test]
fn outage_packument_descriptor_relations_enforce_namespace_scheme_and_confidentiality() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let eip155_outage_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::SynthesizeOutagePackument),
            ..Default::default()
        },
    );
    let chainpq_outage_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::SynthesizeOutagePackument),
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
    let namespace_mismatch =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_outage_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::SynthesizeOutagePackument {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }),
            },
        ));
    let pq_blake3 = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
        &declaration,
        &chainpq_outage_plan,
        ResolutionStageAcceptanceParamsOverrides {
            input_form: Some(ResolutionStageInputForm::SynthesizeOutagePackument {
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
        },
    ));
    let confidential_on_evm =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &eip155_outage_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::SynthesizeOutagePackument {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));
    let valid_pq_confidential =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &chainpq_outage_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::SynthesizeOutagePackument {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }),
            },
        ));

    // Assert
    assert_eq!(
        namespace_mismatch,
        Err(
            ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                input_slot: ResolutionStageInputSlot::OutageAliasQuery,
            }
        )
    );
    let suite_violation = Err(
        ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
            relation: ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment,
            input_slot: ResolutionStageInputSlot::OutageAliasQuery,
        },
    );
    assert_eq!(pq_blake3, suite_violation);
    assert_eq!(confidential_on_evm, suite_violation);
    assert_eq!(
        valid_pq_confidential,
        Ok(ResolutionStageOutputForm::SynthesizedOutagePackument {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            dist_tags_best_effort: true,
        })
    );
} // outage_packument_descriptor_relations_enforce_namespace_scheme_and_confidentiality
