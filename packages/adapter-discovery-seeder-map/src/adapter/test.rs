//! Unit tests for `validate_chain_deployment_locators`.

use chain_port::declaration::ChainOperation;
use chain_port::ledger_views::{
    ChainIdentifier, DeploymentLedgerRecordViewOverrides, DeploymentLocatorsViewOverrides,
    DeploymentSidecarLocatorEntryOverrides, SettlementReferenceOverrides,
    build_deployment_ledger_record_view, build_deployment_locators_view,
    build_deployment_sidecar_locator_entry, build_settlement_reference,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdView,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestView, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView, SwarmLocatorView,
    build_swarm_locator_product,
};

use crate::error::{
    DeploymentLocatorQueryRefusalParams, MalformedLocatorHintParams, SeederMapDiscoveryError,
    SeederMapLocatorHintRejectReason,
};

use super::interface::{
    ValidateChainDeploymentLocatorsDeps, ValidateChainDeploymentLocatorsParams,
    ValidateChainDeploymentLocatorsPayload,
};
use super::mock::DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI;
use super::validate_chain_deployment_locators;

// Covers: BS20@v2, BRANCH-CHAIN-LOCATORS-DEPLOYMENT-MISMATCH
// Contract: validate_chain_deployment_locators refuses chain records whose DeploymentId disagrees with expected_deployment_id ahead of locator decoding.
// Arrange: a valid DeploymentLedgerRecordView for deployment_a and ValidateChainDeploymentLocatorsParams expecting distinct deployment_b.
// Act: invoke validate_chain_deployment_locators.
// Assert: returns Err equal to SeederMapDiscoveryError::deployment_locator_query_refusal(ReadDeploymentAndLocators).
#[test]
fn validate_chain_deployment_locators_refuses_deployment_mismatch() {
    // Arrange
    let deployment_a = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [0x11_u8; 64],
        }),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let deployment_b = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [0x22_u8; 64],
        }),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let record = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
        deployment_id: Some(deployment_a),
        ..DeploymentLedgerRecordViewOverrides::default()
    });
    let expected_err = SeederMapDiscoveryError::deployment_locator_query_refusal(
        DeploymentLocatorQueryRefusalParams {
            chain_operation: ChainOperation::ReadDeploymentAndLocators,
        },
    );

    // Act
    let actual = validate_chain_deployment_locators(
        &ValidateChainDeploymentLocatorsDeps {},
        ValidateChainDeploymentLocatorsParams {
            expected_deployment_id: deployment_b,
            expected_object_root: *record.ciphertext_root(),
            expected_parameter_set_digest: None,
            max_deployment_locators_per_query: 8,
        },
        ValidateChainDeploymentLocatorsPayload {
            deployment: &record,
        },
    );

    // Assert
    assert_eq!(actual, Err(expected_err));
} // validate_chain_deployment_locators_refuses_deployment_mismatch

// Covers: BS20@v2, BRANCH-CHAIN-LOCATORS-SIDECAR-SET-MISSING
// Contract: validate_chain_deployment_locators fails closed when expected_parameter_set_digest is absent from sidecar_locators.
// Arrange: a DeploymentLedgerRecordView whose sidecar_locators carry digest_a, and params querying absent digest_b.
// Act: invoke validate_chain_deployment_locators.
// Assert: returns Err equal to SeederMapDiscoveryError::deployment_locator_query_refusal(ReadDeploymentAndLocators).
#[test]
fn validate_chain_deployment_locators_refuses_missing_sidecar_set() {
    // Arrange
    let record =
        build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides::default());
    let missing_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(ParameterSetDigestView {
            bytes: [0xEE_u8; 64],
        }),
        ..ParameterSetDigestConstructorParamsOverrides::default()
    });
    let expected_err = SeederMapDiscoveryError::deployment_locator_query_refusal(
        DeploymentLocatorQueryRefusalParams {
            chain_operation: ChainOperation::ReadDeploymentAndLocators,
        },
    );

    // Act
    let actual = validate_chain_deployment_locators(
        &ValidateChainDeploymentLocatorsDeps {},
        ValidateChainDeploymentLocatorsParams {
            expected_deployment_id: record.deployment_id().clone(),
            expected_object_root: *record.ciphertext_root(),
            expected_parameter_set_digest: Some(missing_digest),
            max_deployment_locators_per_query: 8,
        },
        ValidateChainDeploymentLocatorsPayload {
            deployment: &record,
        },
    );

    // Assert
    assert_eq!(actual, Err(expected_err));
} // validate_chain_deployment_locators_refuses_missing_sidecar_set

// Covers: BS20@v2, BX09, BX12, BRANCH-CHAIN-LOCATORS-INVALID-OR-NON-DEPLOYMENT-SCOPED
// Contract: validate_chain_deployment_locators refuses locators whose decoded object_root disagrees with expected_object_root.
// Arrange: a valid DeploymentLedgerRecordView and params expecting a distinct MerkleRoot.
// Act: invoke validate_chain_deployment_locators.
// Assert: returns Err equal to SeederMapDiscoveryError::malformed_locator_hint(NonDeploymentScopedLocator).
#[test]
fn validate_chain_deployment_locators_refuses_mismatched_object_root() {
    // Arrange
    let record =
        build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides::default());
    let wrong_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(record.commitment_scheme_id()),
        bytes: Some([0xDD_u8; 64]),
    });
    let expected_err =
        SeederMapDiscoveryError::malformed_locator_hint(MalformedLocatorHintParams {
            reason: SeederMapLocatorHintRejectReason::NonDeploymentScopedLocator,
        });

    // Act
    let actual = validate_chain_deployment_locators(
        &ValidateChainDeploymentLocatorsDeps {},
        ValidateChainDeploymentLocatorsParams {
            expected_deployment_id: record.deployment_id().clone(),
            expected_object_root: wrong_root,
            expected_parameter_set_digest: None,
            max_deployment_locators_per_query: 8,
        },
        ValidateChainDeploymentLocatorsPayload {
            deployment: &record,
        },
    );

    // Assert
    assert_eq!(actual, Err(expected_err));
} // validate_chain_deployment_locators_refuses_mismatched_object_root

// Covers: BS20@v2, BRANCH-CHAIN-LOCATORS-VALIDATED
// Contract: validate_chain_deployment_locators validates ciphertext and sidecar locators in observation order and sets truncated when chain locators exceed max_deployment_locators_per_query.
// Arrange: a DeploymentLedgerRecordView carrying two ciphertext locators and one sidecar locator entry.
// Act: validate ciphertext with limit 1 (truncated) and sidecar with limit 8 (not truncated).
// Assert: ciphertext returns 1 locator with truncated == true; sidecar returns 1 locator with truncated == false.
#[test]
fn validate_chain_deployment_locators_validates_and_tracks_truncation() {
    // Arrange
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let cipher_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x31_u8; 64]),
    });
    let sidecar_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let sidecar_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x32_u8; 64]),
    });
    let loc_1 = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: dep_id.clone(),
                object_root: cipher_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    });
    let loc_2 = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: dep_id.clone(),
                object_root: cipher_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: Some(DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI.to_owned()),
            }),
        }),
    });
    let sidecar_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: dep_id.clone(),
                parameter_set_digest: sidecar_digest.clone(),
                object_root: sidecar_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    });
    let sidecar_entry =
        build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
            deployment_id: Some(dep_id.clone()),
            parameter_set_digest: Some(sidecar_digest.clone()),
            sidecar_root: Some(sidecar_root),
            locators: Some(vec![sidecar_loc.clone()]),
        });
    let settlement_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..SettlementReferenceOverrides::default()
    });
    let locators_view = build_deployment_locators_view(DeploymentLocatorsViewOverrides {
        settlement_reference: Some(settlement_ref),
        deployment_id: Some(dep_id.clone()),
        commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ciphertext_root: Some(cipher_root),
        ciphertext_locators: Some(vec![loc_1.clone(), loc_2]),
        sidecar_locators: Some(vec![sidecar_entry]),
        ..DeploymentLocatorsViewOverrides::default()
    });
    let record = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
        settlement_reference: Some(settlement_ref),
        deployment_id: Some(dep_id.clone()),
        commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ciphertext_root: Some(cipher_root),
        locators_view: Some(locators_view),
        ..DeploymentLedgerRecordViewOverrides::default()
    });

    // Act
    let cipher_res = validate_chain_deployment_locators(
        &ValidateChainDeploymentLocatorsDeps {},
        ValidateChainDeploymentLocatorsParams {
            expected_deployment_id: dep_id.clone(),
            expected_object_root: cipher_root,
            expected_parameter_set_digest: None,
            max_deployment_locators_per_query: 1,
        },
        ValidateChainDeploymentLocatorsPayload {
            deployment: &record,
        },
    )
    .expect("valid ciphertext locators must succeed");
    let sidecar_res = validate_chain_deployment_locators(
        &ValidateChainDeploymentLocatorsDeps {},
        ValidateChainDeploymentLocatorsParams {
            expected_deployment_id: dep_id,
            expected_object_root: sidecar_root,
            expected_parameter_set_digest: Some(sidecar_digest),
            max_deployment_locators_per_query: 8,
        },
        ValidateChainDeploymentLocatorsPayload {
            deployment: &record,
        },
    )
    .expect("valid sidecar locators must succeed");

    // Assert
    assert!(cipher_res.truncated);
    assert_eq!(cipher_res.locators, vec![loc_1]);
    assert!(!sidecar_res.truncated);
    assert_eq!(sidecar_res.locators, vec![sidecar_loc]);
} // validate_chain_deployment_locators_validates_and_tracks_truncation
