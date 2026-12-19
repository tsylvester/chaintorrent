//! Unit tests for `DeploymentSidecarLocatorEntry`, `DeploymentLocatorsView`, and `DeploymentLedgerRecordView` (`FF-04`, `LI-01`, `LC-01`, `LC-03`, `LC-04`, `LC-09`, `R11`, `BS20`, `BS29`, `BX09`, `BX12`, `S23`).

use protocol_products::compatibility_suite::{
    AdvisoryBacklinkPresence, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    MAX_LOCATORS_PER_SWARM_OBJECT, build_compatibility_statement_product,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    SettlementTierIdentifier, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root, build_plaintext_root_commitment,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use super::{
    BaseCatalogPricingPolicy, ChainIdentifier, ChainLedgerViewError, DeploymentLedgerRecordView,
    DeploymentLedgerRecordViewConstructorParamsOverrides, DeploymentLocatorsView,
    DeploymentLocatorsViewConstructorParamsOverrides, DeploymentLocatorsViewOverrides,
    DeploymentSidecarLocatorEntry, DeploymentSidecarLocatorEntryConstructorParamsOverrides,
    DeploymentSidecarLocatorEntryOverrides, SettlementReferenceOverrides,
    build_deployment_ledger_record_view_constructor_params, build_deployment_locators_view,
    build_deployment_locators_view_constructor_params, build_deployment_sidecar_locator_entry,
    build_deployment_sidecar_locator_entry_constructor_params, build_settlement_reference,
};

/// Covers: FF-04, LC-09, R11, BS20, BX09, BX12, BRANCH-DEPLOYMENT-LOCATORS-REFUSE-INVALID-RECEIPT-SCOPE-OR-PEER-LITERALS, BRANCH-DEPLOYMENT-LOCATORS-VALID
/// Contract: DeploymentSidecarLocatorEntry::try_new and DeploymentLocatorsView::try_new admit magnet-sufficient ciphertext and per-live-set sidecar locators and refuse empty/>8 locators, duplicate ParameterSetDigests, commitment-scheme mismatches, and wrong-scope/target SwarmLocatorProduct instances.
/// Arrange: valid DeploymentLocatorsViewConstructorParams plus empty locators, root-only wrong-scope locator, duplicate sidecar ParameterSetDigest entries, and Blake3Bao1k vs CtMerkle512_4kV1 scheme mismatch.
/// Act: invoke DeploymentSidecarLocatorEntry::try_new and DeploymentLocatorsView::try_new on valid and invalid inputs.
/// Assert: valid locators view succeeds while empty, wrong-scope, duplicate-digest, and mismatched-scheme inputs fail with exact ChainLedgerViewError variants.
#[test]
fn deployment_locators_enforce_bounds_scheme_binding_and_magnet_sufficiency() {
    // Arrange
    let valid_params = build_deployment_locators_view_constructor_params(
        DeploymentLocatorsViewConstructorParamsOverrides::default(),
    );
    let empty_sidecar = build_deployment_sidecar_locator_entry_constructor_params(
        DeploymentSidecarLocatorEntryConstructorParamsOverrides {
            locators: Some(Vec::new()),
            ..DeploymentSidecarLocatorEntryConstructorParamsOverrides::default()
        },
    );
    let root_only_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: None,
        });
    let wrong_scope_sidecar = build_deployment_sidecar_locator_entry_constructor_params(
        DeploymentSidecarLocatorEntryConstructorParamsOverrides {
            locators: Some(vec![root_only_locator]),
            ..DeploymentSidecarLocatorEntryConstructorParamsOverrides::default()
        },
    );
    let sidecar_entry =
        build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
            deployment_id: Some(valid_params.deployment_id.clone()),
            ..DeploymentSidecarLocatorEntryOverrides::default()
        });
    let dup_sidecars = build_deployment_locators_view_constructor_params(
        DeploymentLocatorsViewConstructorParamsOverrides {
            deployment_id: Some(valid_params.deployment_id.clone()),
            sidecar_locators: Some(vec![sidecar_entry.clone(), sidecar_entry]),
            ..DeploymentLocatorsViewConstructorParamsOverrides::default()
        },
    );
    let mut bao_bytes = [0_u8; 64];
    bao_bytes[..32].copy_from_slice(&[0x77_u8; 32]);
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: Some(bao_bytes),
    });
    let scheme_mismatch = build_deployment_locators_view_constructor_params(
        DeploymentLocatorsViewConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            ciphertext_root: Some(bao_root),
            ..DeploymentLocatorsViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let valid_view = DeploymentLocatorsView::try_new(valid_params);

    // Assert
    assert_eq!(
        valid_view
            .as_ref()
            .map(|v| (v.ciphertext_locators().len(), v.sidecar_locators().len())),
        Ok((1, 1))
    );
    assert_eq!(
        DeploymentSidecarLocatorEntry::try_new(empty_sidecar),
        Err(ChainLedgerViewError::CollectionCountOutOfBounds {
            min_items: 1,
            max_items: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_items: 0,
        })
    );
    assert_eq!(
        DeploymentSidecarLocatorEntry::try_new(wrong_scope_sidecar),
        Err(ChainLedgerViewError::LocatorBindingMismatch)
    );
    assert_eq!(
        DeploymentLocatorsView::try_new(dup_sidecars),
        Err(ChainLedgerViewError::DuplicateCollectionKey)
    );
    assert_eq!(
        DeploymentLocatorsView::try_new(scheme_mismatch),
        Err(ChainLedgerViewError::CommitmentSchemeMismatch {
            expected: CommitmentSchemeId::CtMerkle512_4kV1,
            actual: CommitmentSchemeId::Blake3Bao1k,
        })
    );
} // deployment_locators_enforce_bounds_scheme_binding_and_magnet_sufficiency

/// Covers: FF-04, LI-01, LC-01, LC-03, LC-04, LC-09, R11, BS20, BS29, S23, BRANCH-DEPLOYMENT-RECORD-REFUSE-SUITE-PRICING-TERMS-OR-SIDECAR-COVERAGE, BRANCH-DEPLOYMENT-RECORD-VALID
/// Contract: DeploymentLedgerRecordView::try_new validates embedded statement, hash-card, piece-geometry, and LI-01 content-terms receipts, enforces Base $0.00/dogfood pricing and FirstFinderEscrow $0.00 policy, refuses standalone classical suites on Chain_PQ, enforces Option C1 plaintext root parity and advisory backlink presence, and verifies live sidecar coverage in locators_view.
/// Arrange: valid Chain_PQ and Base deployment params plus standalone classical statement on Chain_PQ, priced FirstFinderEscrow, mismatched Public PlaintextRootCommitment, inconsistent AdvisoryBacklinkPresence::Anchored with None root, and missing sidecar coverage in locators_view.
/// Act: invoke DeploymentLedgerRecordView::try_new on valid and invalid inputs.
/// Assert: valid Chain_PQ and Base records succeed while classical-on-PQ, priced escrow, mismatched plaintext commitment, advisory mismatch, and missing sidecar coverage fail with exact ChainLedgerViewError variants.
#[test]
fn deployment_ledger_record_enforces_chain_suite_pricing_terms_and_sidecar_coverage() {
    // Arrange
    let base_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..SettlementReferenceOverrides::default()
    });
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let valid_pq = build_deployment_ledger_record_view_constructor_params(
        DeploymentLedgerRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            ..DeploymentLedgerRecordViewConstructorParamsOverrides::default()
        },
    );
    let valid_base = build_deployment_ledger_record_view_constructor_params(
        DeploymentLedgerRecordViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            ..DeploymentLedgerRecordViewConstructorParamsOverrides::default()
        },
    );
    let classical_stmt =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
            view: None,
        });
    let classical_on_pq = build_deployment_ledger_record_view_constructor_params(
        DeploymentLedgerRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            compatibility_statement: Some(classical_stmt),
            hash_card: Some(valid_base.hash_card.clone()),
            ..DeploymentLedgerRecordViewConstructorParamsOverrides::default()
        },
    );
    let priced_escrow = build_deployment_ledger_record_view_constructor_params(
        DeploymentLedgerRecordViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            is_priced: Some(true),
            base_pricing_policy: Some(Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof)),
            min_settlement_tier: Some(SettlementTierIdentifier::Soft),
            hash_card: Some(valid_base.hash_card.clone()),
            ..DeploymentLedgerRecordViewConstructorParamsOverrides::default()
        },
    );
    let other_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xEE_u8; 64]),
    });
    let bad_plaintext = build_deployment_ledger_record_view_constructor_params(
        DeploymentLedgerRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            hash_card: Some(valid_pq.hash_card.clone()),
            plaintext_root_commitment: Some(build_plaintext_root_commitment(
                PlaintextRootCommitmentConstructorParamsOverrides {
                    disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                    deployment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    root_bytes: Some(other_root.to_bytes()),
                },
            )),
            ..DeploymentLedgerRecordViewConstructorParamsOverrides::default()
        },
    );
    let bad_advisory = build_deployment_ledger_record_view_constructor_params(
        DeploymentLedgerRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            hash_card: Some(valid_pq.hash_card.clone()),
            advisory_presence: Some(AdvisoryBacklinkPresence::Anchored),
            advisory_root: Some(None),
            ..DeploymentLedgerRecordViewConstructorParamsOverrides::default()
        },
    );
    let other_pset = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xDF_u8; 64]),
            },
        )),
    });
    let mismatched_sidecar =
        build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
            deployment_id: Some(valid_pq.deployment_id.clone()),
            parameter_set_digest: Some(other_pset),
            ..DeploymentSidecarLocatorEntryOverrides::default()
        });
    let bad_sidecar_coverage = build_deployment_ledger_record_view_constructor_params(
        DeploymentLedgerRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            asset_root: Some(valid_pq.asset_root),
            deployment_id: Some(valid_pq.deployment_id.clone()),
            hash_card: Some(valid_pq.hash_card.clone()),
            locators_view: Some(build_deployment_locators_view(
                DeploymentLocatorsViewOverrides {
                    settlement_reference: Some(pq_ref),
                    asset_root: Some(valid_pq.asset_root),
                    deployment_id: Some(valid_pq.deployment_id.clone()),
                    commitment_scheme_id: Some(valid_pq.commitment_scheme_id),
                    ciphertext_root: Some(valid_pq.ciphertext_root),
                    sidecar_locators: Some(vec![mismatched_sidecar]),
                    ..DeploymentLocatorsViewOverrides::default()
                },
            )),
            ..DeploymentLedgerRecordViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let pq_res = DeploymentLedgerRecordView::try_new(valid_pq);
    let base_res = DeploymentLedgerRecordView::try_new(valid_base);

    // Assert
    assert_eq!(
        pq_res
            .as_ref()
            .map(DeploymentLedgerRecordView::settlement_reference),
        Ok(&pq_ref)
    );
    assert_eq!(
        base_res
            .as_ref()
            .map(DeploymentLedgerRecordView::settlement_reference),
        Ok(&base_ref)
    );
    assert_eq!(
        DeploymentLedgerRecordView::try_new(classical_on_pq),
        Err(
            ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
                capability: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
    assert_eq!(
        DeploymentLedgerRecordView::try_new(priced_escrow),
        Err(ChainLedgerViewError::InvalidEscrowOrClaimState)
    );
    assert_eq!(
        DeploymentLedgerRecordView::try_new(bad_plaintext),
        Err(ChainLedgerViewError::PlaintextRootDisclosureMismatch)
    );
    assert_eq!(
        DeploymentLedgerRecordView::try_new(bad_advisory),
        Err(ChainLedgerViewError::AdvisoryPresenceMismatch)
    );
    assert_eq!(
        DeploymentLedgerRecordView::try_new(bad_sidecar_coverage),
        Err(ChainLedgerViewError::RecordFieldMismatch)
    );
} // deployment_ledger_record_enforces_chain_suite_pricing_terms_and_sidecar_coverage
