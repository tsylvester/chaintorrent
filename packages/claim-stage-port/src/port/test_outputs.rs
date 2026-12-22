//! Unit tests for invalid [`ClaimAuthorityReceiptOutput`], [`ClaimHandoverAcceptanceOutput`], [`AddedSidecarOutput`], and [`SuccessorHashCardOutput`] constructions in [`super`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, MAX_LOCATORS_PER_SWARM_OBJECT,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    build_delivery_proof_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_deployment_id, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorScope, build_swarm_locator_product,
};

use crate::declaration::{
    IssuanceHandoverPolicy, MAX_CLAIM_SET_RECORD_COUNT, MAX_LIVE_PARAMETER_SETS_PER_ASSET,
    MIN_LIVE_PARAMETER_SETS_AT_CLAIM, SidecarMutationPolicy,
};

use super::interface::{
    AddedSidecarOutput, ClaimAuthorityReceiptOutput, ClaimHandoverAcceptanceOutput,
    ClaimStagePortValidationError, MAX_SUCCESSOR_SIDECAR_LOCATORS, SuccessorHashCardOutput,
};
use super::mock::{
    AddedSidecarOutputConstructorParamsOverrides,
    ClaimAuthorityReceiptOutputConstructorParamsOverrides,
    ClaimHandoverAcceptanceOutputConstructorParamsOverrides,
    SuccessorHashCardOutputConstructorParamsOverrides,
    build_added_sidecar_output_constructor_params,
    build_claim_authority_receipt_output_constructor_params,
    build_claim_handover_acceptance_output_constructor_params,
    build_successor_hash_card_output_constructor_params,
};

/// Covers: PC-03, PC-05, PC-06, PC-07, CD-06, X33, BRANCH-AUTHORITY-RECEIPT-OUTPUT-INVALID, BRANCH-HANDOVER-ACCEPTANCE-OUTPUT-INVALID
/// Contract: ClaimAuthorityReceiptOutput::try_new and ClaimHandoverAcceptanceOutput::try_new refuse every invalid receipt and handover acceptance condition fail-closed.
/// Arrange: invalid authority receipt params (zero verifier key, principal mismatch, empty/duplicate claimed deployments, wrong root role, out-of-bounds live count, zero timestamp) and invalid handover acceptance params (policy, custody mode, envelope algebra, statement/proof mismatch).
/// Act: invoke try_new across all invalid configurations.
/// Assert: every call returns its exact ClaimStagePortValidationError variant.
#[test]
fn authority_receipt_and_handover_acceptance_refuse_invalid_outputs() {
    // Arrange
    let dep = build_deployment_id(Default::default());
    let zero_key = build_claim_authority_receipt_output_constructor_params(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    );
    let wrong_principal = build_claim_authority_receipt_output_constructor_params(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            claimant_principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: None,
            })),
            ..Default::default()
        },
    );
    let empty_deps = build_claim_authority_receipt_output_constructor_params(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            claimed_deployment_ids: Some(Vec::new()),
            ..Default::default()
        },
    );
    let dup_deps = build_claim_authority_receipt_output_constructor_params(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            claimed_deployment_ids: Some(vec![dep.clone(), dep]),
            ..Default::default()
        },
    );
    let wrong_root = build_claim_authority_receipt_output_constructor_params(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            claim_set_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let low_live_sets = build_claim_authority_receipt_output_constructor_params(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            live_parameter_set_count: Some(1),
            ..Default::default()
        },
    );
    let zero_ts = build_claim_authority_receipt_output_constructor_params(
        ClaimAuthorityReceiptOutputConstructorParamsOverrides {
            settled_at_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let bad_policy = build_claim_handover_acceptance_output_constructor_params(
        ClaimHandoverAcceptanceOutputConstructorParamsOverrides {
            handover_policy: Some(IssuanceHandoverPolicy::None),
            ..Default::default()
        },
    );
    let bad_custody = build_claim_handover_acceptance_output_constructor_params(
        ClaimHandoverAcceptanceOutputConstructorParamsOverrides {
            custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
            ..Default::default()
        },
    );
    let bad_algebra = build_claim_handover_acceptance_output_constructor_params(
        ClaimHandoverAcceptanceOutputConstructorParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
            ..Default::default()
        },
    );
    let bad_proof = build_claim_handover_acceptance_output_constructor_params(
        ClaimHandoverAcceptanceOutputConstructorParamsOverrides {
            verified_compatibility_proof: Some(build_delivery_proof_product(
                DeliveryProofConstructorParamsOverrides {
                    form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let zero_key_res = ClaimAuthorityReceiptOutput::try_new(zero_key);
    let wrong_principal_res = ClaimAuthorityReceiptOutput::try_new(wrong_principal);
    let empty_deps_res = ClaimAuthorityReceiptOutput::try_new(empty_deps);
    let dup_deps_res = ClaimAuthorityReceiptOutput::try_new(dup_deps);
    let wrong_root_res = ClaimAuthorityReceiptOutput::try_new(wrong_root);
    let low_live_sets_res = ClaimAuthorityReceiptOutput::try_new(low_live_sets);
    let zero_ts_res = ClaimAuthorityReceiptOutput::try_new(zero_ts);
    let bad_policy_res = ClaimHandoverAcceptanceOutput::try_new(bad_policy);
    let bad_custody_res = ClaimHandoverAcceptanceOutput::try_new(bad_custody);
    let bad_algebra_res = ClaimHandoverAcceptanceOutput::try_new(bad_algebra);
    let bad_proof_res = ClaimHandoverAcceptanceOutput::try_new(bad_proof);

    // Assert
    assert_eq!(
        zero_key_res,
        Err(ClaimStagePortValidationError::ZeroVerifierKeyId)
    );
    assert_eq!(
        wrong_principal_res,
        Err(ClaimStagePortValidationError::PrincipalNamespaceMismatch {
            caip2_namespace: Caip2ChainNamespace::ChainPq,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        empty_deps_res,
        Err(
            ClaimStagePortValidationError::ClaimedDeploymentCountOutOfBounds {
                min_count: 1,
                max_count: usize::try_from(MAX_CLAIM_SET_RECORD_COUNT).expect("fits"),
                actual_count: 0,
            }
        )
    );
    assert_eq!(
        dup_deps_res,
        Err(ClaimStagePortValidationError::DuplicateClaimedDeploymentId)
    );
    assert_eq!(
        wrong_root_res,
        Err(ClaimStagePortValidationError::InvalidClaimSetRootRole {
            actual_role: MerkleObjectRole::Sidecar,
        })
    );
    assert_eq!(
        low_live_sets_res,
        Err(
            ClaimStagePortValidationError::LiveParameterSetCountOutOfBounds {
                actual_count: 1,
                min_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
                max_count: MAX_LIVE_PARAMETER_SETS_PER_ASSET,
            }
        )
    );
    assert_eq!(
        zero_ts_res,
        Err(ClaimStagePortValidationError::ZeroSettlementTimestamp)
    );
    assert_eq!(
        bad_policy_res,
        Err(
            ClaimStagePortValidationError::InvalidHandoverAcceptancePolicy {
                actual_policy: IssuanceHandoverPolicy::None,
            }
        )
    );
    assert_eq!(
        bad_custody_res,
        Err(
            ClaimStagePortValidationError::InvalidHandoverAcceptanceCustodyMode {
                actual_mode: OutputSlotCustodyMode::PublicMultiUse,
            }
        )
    );
    assert_eq!(
        bad_algebra_res,
        Err(ClaimStagePortValidationError::EnvelopeMismatch)
    );
    assert_eq!(
        bad_proof_res,
        Err(ClaimStagePortValidationError::StatementProofMismatch)
    );
} // authority_receipt_and_handover_acceptance_refuse_invalid_outputs

/// Covers: PC-05, CD-06, LC-09, BRANCH-ADDED-SIDECAR-OUTPUT-INVALID, BRANCH-SUCCESSOR-HASH-CARD-OUTPUT-INVALID
/// Contract: AddedSidecarOutput::try_new and SuccessorHashCardOutput::try_new refuse invalid policies, root roles, disallowed disclosure modes, invalid/duplicate/oversized locators, invalid/duplicate covered digests, and zero timestamps.
/// Arrange: invalid AddedSidecarOutput and SuccessorHashCardOutput constructor params covering every validation arm.
/// Act: invoke try_new across all invalid configurations.
/// Assert: every invalid case returns its exact ClaimStagePortValidationError variant.
#[test]
fn added_sidecar_and_successor_hash_card_refuse_invalid_outputs() {
    // Arrange
    let sidecar_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: None,
    });
    let ct_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: None,
    });
    let dup_digest = build_parameter_set_digest(Default::default());

    let bad_added_policy = build_added_sidecar_output_constructor_params(
        AddedSidecarOutputConstructorParamsOverrides {
            mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
            ..Default::default()
        },
    );
    let bad_added_sidecar_root = build_added_sidecar_output_constructor_params(
        AddedSidecarOutputConstructorParamsOverrides {
            sidecar_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_added_ct_root = build_added_sidecar_output_constructor_params(
        AddedSidecarOutputConstructorParamsOverrides {
            unchanged_ciphertext_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_added_locators = build_added_sidecar_output_constructor_params(
        AddedSidecarOutputConstructorParamsOverrides {
            sidecar_locators: Some(vec![ct_loc.clone()]),
            ..Default::default()
        },
    );
    let bad_added_ts = build_added_sidecar_output_constructor_params(
        AddedSidecarOutputConstructorParamsOverrides {
            settled_at_unix_millis: Some(0),
            ..Default::default()
        },
    );

    let bad_succ_pt_role = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            plaintext_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_succ_disclosure = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            plaintext_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_succ_ct_role = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            ciphertext_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_succ_ct_locs = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            ciphertext_locators: Some(Vec::new()),
            ..Default::default()
        },
    );
    let bad_succ_sc_locs = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            sidecar_locators: Some(vec![sidecar_loc; MAX_SUCCESSOR_SIDECAR_LOCATORS + 1]),
            ..Default::default()
        },
    );
    let bad_succ_digests_count = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            covered_parameter_set_digests: Some(vec![dup_digest.clone()]),
            ..Default::default()
        },
    );
    let bad_succ_digests_dup = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            covered_parameter_set_digests: Some(vec![dup_digest.clone(), dup_digest]),
            ..Default::default()
        },
    );
    let bad_succ_ts = build_successor_hash_card_output_constructor_params(
        SuccessorHashCardOutputConstructorParamsOverrides {
            settled_at_unix_millis: Some(0),
            ..Default::default()
        },
    );

    // Act
    let added_policy_res = AddedSidecarOutput::try_new(bad_added_policy);
    let added_sidecar_root_res = AddedSidecarOutput::try_new(bad_added_sidecar_root);
    let added_ct_root_res = AddedSidecarOutput::try_new(bad_added_ct_root);
    let added_locators_res = AddedSidecarOutput::try_new(bad_added_locators);
    let added_ts_res = AddedSidecarOutput::try_new(bad_added_ts);
    let succ_pt_role_res = SuccessorHashCardOutput::try_new(bad_succ_pt_role);
    let succ_disclosure_res = SuccessorHashCardOutput::try_new(bad_succ_disclosure);
    let succ_ct_role_res = SuccessorHashCardOutput::try_new(bad_succ_ct_role);
    let succ_ct_locs_res = SuccessorHashCardOutput::try_new(bad_succ_ct_locs);
    let succ_sc_locs_res = SuccessorHashCardOutput::try_new(bad_succ_sc_locs);
    let succ_digests_count_res = SuccessorHashCardOutput::try_new(bad_succ_digests_count);
    let succ_digests_dup_res = SuccessorHashCardOutput::try_new(bad_succ_digests_dup);
    let succ_ts_res = SuccessorHashCardOutput::try_new(bad_succ_ts);

    // Assert
    assert_eq!(
        added_policy_res,
        Err(
            ClaimStagePortValidationError::InvalidAddedSidecarMutationPolicy {
                actual_policy: SidecarMutationPolicy::FullLiveSetCoverage,
            }
        )
    );
    assert_eq!(
        added_sidecar_root_res,
        Err(ClaimStagePortValidationError::InvalidSidecarRootRole {
            actual_role: MerkleObjectRole::Ciphertext,
        })
    );
    assert_eq!(
        added_ct_root_res,
        Err(ClaimStagePortValidationError::InvalidCiphertextRootRole {
            actual_role: MerkleObjectRole::Sidecar,
        })
    );
    assert_eq!(
        added_locators_res,
        Err(ClaimStagePortValidationError::InvalidLocatorScope {
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            actual_scope: SwarmLocatorScope::DeploymentCiphertext,
        })
    );
    assert_eq!(
        added_ts_res,
        Err(ClaimStagePortValidationError::ZeroSettlementTimestamp)
    );
    assert_eq!(
        succ_pt_role_res,
        Err(ClaimStagePortValidationError::InvalidPlaintextRootRole {
            actual_role: MerkleObjectRole::Sidecar,
        })
    );
    assert_eq!(
        succ_disclosure_res,
        Err(
            ClaimStagePortValidationError::HashCardDisclosureDisallowed {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            }
        )
    );
    assert_eq!(
        succ_ct_role_res,
        Err(ClaimStagePortValidationError::InvalidCiphertextRootRole {
            actual_role: MerkleObjectRole::Sidecar,
        })
    );
    assert_eq!(
        succ_ct_locs_res,
        Err(ClaimStagePortValidationError::LocatorCountOutOfBounds {
            min_count: 1,
            max_count: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_count: 0,
        })
    );
    assert_eq!(
        succ_sc_locs_res,
        Err(ClaimStagePortValidationError::LocatorCountOutOfBounds {
            min_count: 1,
            max_count: MAX_SUCCESSOR_SIDECAR_LOCATORS,
            actual_count: MAX_SUCCESSOR_SIDECAR_LOCATORS + 1,
        })
    );
    assert_eq!(
        succ_digests_count_res,
        Err(
            ClaimStagePortValidationError::CoveredParameterSetCountOutOfBounds {
                min_count: usize::from(MIN_LIVE_PARAMETER_SETS_AT_CLAIM),
                max_count: usize::from(MAX_LIVE_PARAMETER_SETS_PER_ASSET),
                actual_count: 1,
            }
        )
    );
    assert_eq!(
        succ_digests_dup_res,
        Err(ClaimStagePortValidationError::DuplicateCoveredParameterSetDigest)
    );
    assert_eq!(
        succ_ts_res,
        Err(ClaimStagePortValidationError::ZeroSettlementTimestamp)
    );
} // added_sidecar_and_successor_hash_card_refuse_invalid_outputs
