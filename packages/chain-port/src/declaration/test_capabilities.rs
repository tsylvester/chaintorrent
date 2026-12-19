//! Unit tests for capability/contract/bound witnesses, [`BaseServiceCapabilities`], [`ImportedHardBFreezeSnapshot`], [`ChainPqBFreezeContinuitySummary`], and [`ChainServiceCapabilities`].

use std::collections::BTreeSet;
use std::error::Error;
use std::num::NonZeroU64;

use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, DeploymentIdentityError,
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PaymentAssetIdFormDescriptor,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::ledger_views::{BFreezeContinuityPosture, BaseCatalogPricingPolicy, ChainIdentifier};

use super::{
    BaseServiceCapabilities, BaseServiceCapabilitiesConstructorParamsOverrides,
    BaseServiceCapabilitiesOverrides, BoundedQuorumEndpointCount,
    BoundedQuorumEndpointCountConstructorParamsOverrides, ChainDeclarationError,
    ChainPqBFreezeContinuitySummary, ChainPqServiceCapabilitiesOverrides, ChainServiceCapabilities,
    DistinctBaseContractPair, DistinctBaseContractPairConstructorParamsOverrides,
    EVM_BLOCK_HASH_BYTES, ImportedHardBFreezeSnapshot,
    ImportedHardBFreezeSnapshotConstructorParamsOverrides, MIN_QUORUM_ENDPOINT_COUNT,
    NonZeroEvmDigest32, NonZeroEvmDigest32ConstructorParamsOverrides,
    ValidatedBasePricingPolicySet, ValidatedBaseServiceCapabilitiesParamsOverrides,
    ValidatedImportedHardBFreezeSnapshotParamsOverrides, build_base_service_capabilities,
    build_base_service_capabilities_constructor_params,
    build_bounded_quorum_endpoint_count_constructor_params, build_chain_pq_service_capabilities,
    build_distinct_base_contract_pair_constructor_params,
    build_imported_hard_b_freeze_snapshot_constructor_params,
    build_non_zero_evm_digest32_constructor_params,
    build_validated_base_service_capabilities_params,
    build_validated_imported_hard_b_freeze_snapshot_params,
};

/// Covers: LC-01, LC-03, LC-06, LC-08, LC-11, FF-04, LI-01, R10, R13, LC04, S23, X33, BRANCH-BASE-CAPABILITIES-POLICY-OR-GUARD-REFUSAL
/// Contract: DistinctBaseContractPair::try_new, BoundedQuorumEndpointCount::try_new, and BaseServiceCapabilities::try_new refuse ChainPq CAIP-2, 64B or duplicate contracts, disabled Base $0.00/confidentiality or protocol security guards, empty form sets, and quorum < 3.
/// Arrange: ChainPq CAIP-2, 64B contract, duplicate contract pair, confidential_paid_catalogs_disabled = false, missing PublicPlaintextZeroPrice, disabled mandatory guard flags, empty content-terms/verifier/payment-asset sets, and quorum_endpoint_count = 2.
/// Act: evaluate DistinctBaseContractPair::try_new, BoundedQuorumEndpointCount::try_new, and BaseServiceCapabilities::try_new on each invalid case.
/// Assert: each refusal returns its exact ChainDeclarationError (with reference-downcast DeploymentIdentityError on 64B contract width mismatch).
#[test]
fn base_capabilities_and_witnesses_refuse_wrong_namespace_duplicate_contracts_disabled_guards_and_low_quorum()
 {
    // Arrange
    let pq_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let same_evm = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });

    // Act
    let width_err =
        DistinctBaseContractPair::try_new(build_distinct_base_contract_pair_constructor_params(
            DistinctBaseContractPairConstructorParamsOverrides {
                registry_contract: Some(pq_contract),
                ..DistinctBaseContractPairConstructorParamsOverrides::default()
            },
        ))
        .expect_err("64B contract on Base must fail");
    let dup_pair =
        DistinctBaseContractPair::try_new(build_distinct_base_contract_pair_constructor_params(
            DistinctBaseContractPairConstructorParamsOverrides {
                registry_contract: Some(same_evm.clone()),
                adapter_registry_contract: Some(same_evm),
            },
        ));
    let low_quorum_witness = BoundedQuorumEndpointCount::try_new(
        build_bounded_quorum_endpoint_count_constructor_params(
            BoundedQuorumEndpointCountConstructorParamsOverrides {
                endpoint_count: Some(2),
            },
        ),
    );
    let wrong_ns =
        BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
            BaseServiceCapabilitiesConstructorParamsOverrides {
                caip2_chain_id: Some(build_caip2_chain_id(
                    Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::ChainPq),
                        chain_id: Some(9_001),
                    },
                )),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ));
    let paid_confidential =
        BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
            BaseServiceCapabilitiesConstructorParamsOverrides {
                confidential_paid_catalogs_disabled: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ));
    let missing_zero_policy =
        BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
            BaseServiceCapabilitiesConstructorParamsOverrides {
                admitted_pricing_policies: Some(BTreeSet::from([
                    BaseCatalogPricingPolicy::ProjectDogfoodFlowProof,
                ])),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ));
    let empty_terms =
        BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
            BaseServiceCapabilitiesConstructorParamsOverrides {
                admitted_content_terms_forms: Some(BTreeSet::new()),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ));
    let empty_verifiers =
        BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
            BaseServiceCapabilitiesConstructorParamsOverrides {
                admitted_verifier_forms: Some(BTreeSet::new()),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ));
    let empty_payment_assets =
        BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
            BaseServiceCapabilitiesConstructorParamsOverrides {
                admitted_payment_asset_forms: Some(BTreeSet::new()),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ));
    let disabled_guards = [
        (
            "requires_mandatory_content_terms",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                requires_mandatory_content_terms: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
        (
            "requires_day_one_pq_key_commitment",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                requires_day_one_pq_key_commitment: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
        (
            "requires_mldsa87_rotation_self_signature",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                requires_mldsa87_rotation_self_signature: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
        (
            "rip7212_p256_attestation_verifier_enabled",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                rip7212_p256_attestation_verifier_enabled: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
        (
            "direct_entitlement_transfer_and_approval_disabled",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                direct_entitlement_transfer_and_approval_disabled: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
        (
            "reentrancy_and_envelope_recording_enforced",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                reentrancy_and_envelope_recording_enforced: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
        (
            "dynamic_unbounded_supply_enabled",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                dynamic_unbounded_supply_enabled: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
        (
            "state_locked_deployment_id_allocation_enabled",
            BaseServiceCapabilitiesConstructorParamsOverrides {
                state_locked_deployment_id_allocation_enabled: Some(false),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ),
    ];
    let low_quorum =
        BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
            BaseServiceCapabilitiesConstructorParamsOverrides {
                quorum_endpoint_count: Some(2),
                ..BaseServiceCapabilitiesConstructorParamsOverrides::default()
            },
        ));

    // Assert
    let expected_dep_err = DeploymentIdentityError::PrincipalIdFormMismatch {
        expected_form: PrincipalIdFormDescriptor::EvmBytes20,
        actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    assert_eq!(
        width_err,
        ChainDeclarationError::DeploymentIdentity(expected_dep_err.clone())
    );
    assert_eq!(
        width_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&expected_dep_err)
    );
    assert_eq!(
        dup_pair,
        Err(ChainDeclarationError::DuplicateRegistryAndAdapterContracts)
    );
    assert_eq!(
        low_quorum_witness,
        Err(ChainDeclarationError::QuorumEndpointCountBelowMinimum {
            actual_count: 2,
            min_count: MIN_QUORUM_ENDPOINT_COUNT,
        })
    );
    assert_eq!(
        wrong_ns,
        Err(ChainDeclarationError::ServiceCaip2NamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        paid_confidential,
        Err(ChainDeclarationError::BaseConfidentialOrUnrestrictedPricingDisallowed)
    );
    assert_eq!(
        missing_zero_policy,
        Err(ChainDeclarationError::BaseConfidentialOrUnrestrictedPricingDisallowed)
    );
    assert_eq!(
        empty_terms,
        Err(ChainDeclarationError::EmptyAdmittedFormSet)
    );
    assert_eq!(
        empty_verifiers,
        Err(ChainDeclarationError::EmptyAdmittedFormSet)
    );
    assert_eq!(
        empty_payment_assets,
        Err(ChainDeclarationError::EmptyAdmittedFormSet)
    );
    for (guard_name, overrides) in disabled_guards {
        assert_eq!(
            BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
                overrides
            )),
            Err(ChainDeclarationError::MandatoryProtocolGuardDisabled),
            "disabling Base guard '{guard_name}' must fail"
        );
    }
    assert_eq!(
        low_quorum,
        Err(ChainDeclarationError::QuorumEndpointCountBelowMinimum {
            actual_count: 2,
            min_count: MIN_QUORUM_ENDPOINT_COUNT,
        })
    );
} // base_capabilities_and_witnesses_refuse_wrong_namespace_duplicate_contracts_disabled_guards_and_low_quorum

/// Covers: LC-01, LC-03, LC-06, LC-08, LC-11, FF-04, LI-01, R10, R13, LC04, S23, X33, BRANCH-BASE-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID
/// Contract: BaseServiceCapabilities::try_new and BaseServiceCapabilities::from_validated encapsulate validated Eip155, 20-byte contract, $0.00/dogfood pricing, mandatory guard, and >= 3 quorum metadata with matching getters.
/// Arrange: default valid BaseServiceCapabilitiesConstructorParams and ValidatedBaseServiceCapabilitiesParams with ZeroPricePublicOnly.
/// Act: construct via try_new and from_validated and read all typed getters.
/// Assert: both instances expose Eip155 CAIP-2, distinct 20B contracts, all mandatory protocol guard flags equal to true, and >= 3 quorum endpoints.
#[test]
fn base_capabilities_try_new_and_from_validated_encapsulate_classical_launch_invariants() {
    // Arrange
    let try_params = build_base_service_capabilities_constructor_params(
        BaseServiceCapabilitiesConstructorParamsOverrides::default(),
    );
    let val_params = build_validated_base_service_capabilities_params(
        ValidatedBaseServiceCapabilitiesParamsOverrides {
            pricing_policy_set: Some(ValidatedBasePricingPolicySet::ZeroPricePublicOnly),
            ..ValidatedBaseServiceCapabilitiesParamsOverrides::default()
        },
    );

    // Act
    let from_try = BaseServiceCapabilities::try_new(try_params).expect("valid Base capabilities");
    let from_val = BaseServiceCapabilities::from_validated(val_params);

    // Assert
    for caps in [&from_try, &from_val] {
        assert_eq!(
            caps.caip2_chain_id().namespace(),
            Caip2ChainNamespace::Eip155
        );
        assert_eq!(
            caps.registry_contract().form_descriptor(),
            PrincipalIdFormDescriptor::EvmBytes20
        );
        assert_eq!(
            caps.adapter_registry_contract().form_descriptor(),
            PrincipalIdFormDescriptor::EvmBytes20
        );
        assert_ne!(caps.registry_contract(), caps.adapter_registry_contract());
        assert!(caps.confidential_paid_catalogs_disabled());
        assert!(caps.requires_mandatory_content_terms());
        assert!(caps.requires_day_one_pq_key_commitment());
        assert!(caps.requires_mldsa87_rotation_self_signature());
        assert!(caps.rip7212_p256_attestation_verifier_enabled());
        assert!(caps.direct_entitlement_transfer_and_approval_disabled());
        assert!(caps.reentrancy_and_envelope_recording_enforced());
        assert!(caps.dynamic_unbounded_supply_enabled());
        assert!(caps.state_locked_deployment_id_allocation_enabled());
        assert!(caps.quorum_endpoint_count() >= MIN_QUORUM_ENDPOINT_COUNT);
    }
    assert_eq!(from_try.quorum_endpoint_count(), 3);
    assert_eq!(
        from_val.admitted_pricing_policies(),
        &BTreeSet::from([BaseCatalogPricingPolicy::PublicPlaintextZeroPrice])
    );
} // base_capabilities_try_new_and_from_validated_encapsulate_classical_launch_invariants

/// Covers: LC09, S43, R11, R13, X33, BRANCH-BFREEZE-SUMMARY-POSTURE-AND-VALID-SNAPSHOT
/// Contract: NonZeroEvmDigest32::try_new, ImportedHardBFreezeSnapshot::try_new, ImportedHardBFreezeSnapshot::from_validated, and ChainPqBFreezeContinuitySummary::posture admit valid CtMerkle512_4kV1 B_freeze snapshots and project exact postures and false secp256k1/re-encryption flags.
/// Arrange: non-zero 32B digest, valid ImportedHardBFreezeSnapshotConstructorParams, ValidatedImportedHardBFreezeSnapshotParams at height 42, and both ChainPqBFreezeContinuitySummary arms.
/// Act: construct digest and snapshots via try_new and from_validated and inspect posture() and snapshot getters.
/// Assert: PreCutoverBaseLive projects PreCutoverBaseLive, ImportedHardSnapshot projects ImportedHardBFreezeSnapshot, and both snapshots report secp256k1_migration_authority_admitted == false and swarm_ciphertext_reencryption_required == false.
#[test]
fn bfreeze_continuity_summary_and_snapshot_admit_valid_ct_merkle_512_anchors_and_project_postures()
{
    // Arrange
    let digest_params = build_non_zero_evm_digest32_constructor_params(
        NonZeroEvmDigest32ConstructorParamsOverrides {
            bytes: Some([0x3A_u8; EVM_BLOCK_HASH_BYTES]),
        },
    );
    let snap_params = build_imported_hard_b_freeze_snapshot_constructor_params(
        ImportedHardBFreezeSnapshotConstructorParamsOverrides::default(),
    );
    let val_params = build_validated_imported_hard_b_freeze_snapshot_params(
        ValidatedImportedHardBFreezeSnapshotParamsOverrides {
            base_freeze_block_height: Some(NonZeroU64::new(42).expect("non-zero")),
            ..ValidatedImportedHardBFreezeSnapshotParamsOverrides::default()
        },
    );

    // Act
    let digest = NonZeroEvmDigest32::try_new(digest_params).expect("non-zero digest");
    let snap_try = ImportedHardBFreezeSnapshot::try_new(snap_params).expect("valid B_freeze");
    let snap_val = ImportedHardBFreezeSnapshot::from_validated(val_params);
    let pre = ChainPqBFreezeContinuitySummary::PreCutoverBaseLive;
    let post = ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(snap_val);

    // Assert
    assert_eq!(digest.to_bytes(), [0x3A_u8; EVM_BLOCK_HASH_BYTES]);
    assert_eq!(snap_try.base_freeze_block_height(), 10_000_000);
    assert_eq!(
        snap_try.imported_genesis_state_root().scheme_id(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert!(!snap_try.secp256k1_migration_authority_admitted());
    assert!(!snap_try.swarm_ciphertext_reencryption_required());
    assert_eq!(snap_val.base_freeze_block_height(), 42);
    assert!(!snap_val.secp256k1_migration_authority_admitted());
    assert!(!snap_val.swarm_ciphertext_reencryption_required());
    assert_eq!(pre.posture(), BFreezeContinuityPosture::PreCutoverBaseLive);
    assert_eq!(
        post.posture(),
        BFreezeContinuityPosture::ImportedHardBFreezeSnapshot
    );
} // bfreeze_continuity_summary_and_snapshot_admit_valid_ct_merkle_512_anchors_and_project_postures

/// Covers: LC09, S43, R11, R13, X33, BRANCH-BFREEZE-SUMMARY-REFUSE-INVALID-SNAPSHOT
/// Contract: NonZeroEvmDigest32::try_new and ImportedHardBFreezeSnapshot::try_new refuse all-zero 32B digests, zero block height, Blake3Bao1k genesis roots, secp256k1 migration authority, and swarm ciphertext re-encryption with InvalidBFreezeContinuitySnapshot.
/// Arrange: [0; 32] digest, height 0, zero block hash, zero state root, Blake3Bao1k genesis MerkleRoot, secp256k1_migration_authority_admitted = true, and swarm_ciphertext_reencryption_required = true.
/// Act: evaluate NonZeroEvmDigest32::try_new and ImportedHardBFreezeSnapshot::try_new across all 7 invalid inputs.
/// Assert: every call returns Err(ChainDeclarationError::InvalidBFreezeContinuitySnapshot).
#[test]
fn bfreeze_digest_and_snapshot_refuse_zero_height_zero_roots_blake3_secp256k1_and_reencryption() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let invalid_snapshots = [
        build_imported_hard_b_freeze_snapshot_constructor_params(
            ImportedHardBFreezeSnapshotConstructorParamsOverrides {
                base_freeze_block_height: Some(0),
                ..ImportedHardBFreezeSnapshotConstructorParamsOverrides::default()
            },
        ),
        build_imported_hard_b_freeze_snapshot_constructor_params(
            ImportedHardBFreezeSnapshotConstructorParamsOverrides {
                base_freeze_block_hash: Some([0_u8; EVM_BLOCK_HASH_BYTES]),
                ..ImportedHardBFreezeSnapshotConstructorParamsOverrides::default()
            },
        ),
        build_imported_hard_b_freeze_snapshot_constructor_params(
            ImportedHardBFreezeSnapshotConstructorParamsOverrides {
                base_freeze_state_root: Some([0_u8; EVM_BLOCK_HASH_BYTES]),
                ..ImportedHardBFreezeSnapshotConstructorParamsOverrides::default()
            },
        ),
        build_imported_hard_b_freeze_snapshot_constructor_params(
            ImportedHardBFreezeSnapshotConstructorParamsOverrides {
                imported_genesis_state_root: Some(bao_root),
                ..ImportedHardBFreezeSnapshotConstructorParamsOverrides::default()
            },
        ),
        build_imported_hard_b_freeze_snapshot_constructor_params(
            ImportedHardBFreezeSnapshotConstructorParamsOverrides {
                secp256k1_migration_authority_admitted: Some(true),
                ..ImportedHardBFreezeSnapshotConstructorParamsOverrides::default()
            },
        ),
        build_imported_hard_b_freeze_snapshot_constructor_params(
            ImportedHardBFreezeSnapshotConstructorParamsOverrides {
                swarm_ciphertext_reencryption_required: Some(true),
                ..ImportedHardBFreezeSnapshotConstructorParamsOverrides::default()
            },
        ),
    ];

    // Act
    let zero_digest = NonZeroEvmDigest32::try_new(build_non_zero_evm_digest32_constructor_params(
        NonZeroEvmDigest32ConstructorParamsOverrides {
            bytes: Some([0_u8; EVM_BLOCK_HASH_BYTES]),
        },
    ));

    // Assert
    assert_eq!(
        zero_digest,
        Err(ChainDeclarationError::InvalidBFreezeContinuitySnapshot)
    );
    for bad in invalid_snapshots {
        assert_eq!(
            ImportedHardBFreezeSnapshot::try_new(bad),
            Err(ChainDeclarationError::InvalidBFreezeContinuitySnapshot)
        );
    }
} // bfreeze_digest_and_snapshot_refuse_zero_height_zero_roots_blake3_secp256k1_and_reencryption

/// Covers: LC-03, LI-01, LC-10, BS29, S23, S43, BRANCH-SERVICE-CAPABILITIES-HASH-CARD-AND-FORM-PREDICATES
/// Contract: ChainServiceCapabilities projects chain_identifier, chain_forms_identifier, caip2_chain_id, contracts, tls_profile_form, and quorum_endpoint_count and evaluates admits_verifier_form, admits_content_terms_form, admits_payment_asset_form, and admits_hash_card_form across Base ($0.00/dogfood) and Chain_PQ (priced confidential catalog).
/// Arrange: Base capabilities with PublicPlaintextZeroPrice only, Base capabilities with ProjectDogfoodFlowProof, and Chain_PQ capabilities.
/// Act: evaluate projections and form predicates across both Base postures and Chain_PQ.
/// Assert: zero-price-only Base refuses priced ProjectPackage while dogfood Base admits it; both Base and Chain_PQ refuse priced FirstFinderEscrowPublic; Base refuses Confidential while Chain_PQ admits priced Confidential and RightsHolder.
#[test]
fn chain_service_capabilities_projects_common_metadata_and_enforces_hash_card_and_form_predicates()
{
    // Arrange
    let base_zero_only = ChainServiceCapabilities::Base(build_base_service_capabilities(
        BaseServiceCapabilitiesOverrides {
            admitted_pricing_policies: Some(BTreeSet::from([
                BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
            ])),
            admitted_content_terms_forms: Some(BTreeSet::from([
                ContentTermsFormDescriptor::RightsHolder,
            ])),
            admitted_payment_asset_forms: Some(BTreeSet::from([
                PaymentAssetIdFormDescriptor::Caip19Native,
            ])),
            ..Default::default()
        },
    ));
    let base_dogfood = ChainServiceCapabilities::Base(build_base_service_capabilities(
        BaseServiceCapabilitiesOverrides::default(),
    ));
    let pq_caps = ChainServiceCapabilities::ChainPq(build_chain_pq_service_capabilities(
        ChainPqServiceCapabilitiesOverrides::default(),
    ));

    // Act
    let zero_only_priced_dogfood = base_zero_only.admits_hash_card_form(
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
        true,
    );
    let dogfood_priced_dogfood = base_dogfood.admits_hash_card_form(
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
        true,
    );
    let pq_priced_confidential = pq_caps.admits_hash_card_form(
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
        true,
    );
    let pq_priced_escrow = pq_caps.admits_hash_card_form(
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        true,
    );

    // Assert
    assert_eq!(base_zero_only.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(
        base_zero_only.chain_forms_identifier(),
        ChainFormsIdentifier::Evm
    );
    assert_eq!(
        base_zero_only.caip2_chain_id().namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_ne!(
        base_zero_only.registry_contract(),
        base_zero_only.adapter_registry_contract()
    );
    assert_eq!(
        base_zero_only.tls_profile_form(),
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
    );
    assert_eq!(base_zero_only.quorum_endpoint_count(), 3);
    assert!(base_zero_only.admits_content_terms_form(ContentTermsFormDescriptor::RightsHolder));
    assert!(!base_zero_only.admits_content_terms_form(ContentTermsFormDescriptor::ProjectPackage));
    assert!(base_zero_only.admits_payment_asset_form(PaymentAssetIdFormDescriptor::Caip19Native));
    assert!(!base_zero_only.admits_payment_asset_form(PaymentAssetIdFormDescriptor::Digest));
    assert!(!zero_only_priced_dogfood);
    assert!(dogfood_priced_dogfood);
    assert!(base_zero_only.admits_hash_card_form(
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        false
    ));
    assert!(!base_dogfood.admits_hash_card_form(
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
        false
    ));
    assert_eq!(pq_caps.chain_identifier(), ChainIdentifier::ChainPq);
    assert_eq!(pq_caps.chain_forms_identifier(), ChainFormsIdentifier::Pq);
    assert_eq!(
        pq_caps.caip2_chain_id().namespace(),
        Caip2ChainNamespace::ChainPq
    );
    assert_ne!(
        pq_caps.registry_contract(),
        pq_caps.adapter_registry_contract()
    );
    assert!(pq_caps.admits_verifier_form(VerifierForm::Lnp22VeCat5RegimeB));
    assert!(!pq_caps.admits_verifier_form(VerifierForm::SchnorrG2Direct));
    assert!(pq_priced_confidential);
    assert!(pq_caps.admits_hash_card_form(
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
        true
    ));
    assert!(!pq_priced_escrow);
} // chain_service_capabilities_projects_common_metadata_and_enforces_hash_card_and_form_predicates
