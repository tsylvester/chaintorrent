//! Multi-sample `proptest` valid and shrinking malformed archive-record generators for [`super`] (`XA-01@v2`, `X33@v2`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use proptest::prelude::*;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, SettlementTierIdentifier, build_deployment_id,
};
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};

use super::interface::{
    BaseArchiveEventKind, BaseArchiveRawEventLog, BaseArchiveRawTransactionFrame,
    EVM_LOG_TOPIC_BYTES, MAX_ARCHIVE_CALLDATA_BYTES, MAX_ARCHIVE_EVENT_DATA_BYTES,
};
use super::interface_async::{
    BaseArchiveCalldataFrameStrategy, BaseArchiveEventLogStrategy, BaseFreezeExportSnapshotStrategy,
};
use super::mock::{
    BaseArchiveRawEventLogOverrides, BaseArchiveRawTransactionFrameOverrides,
    DEFAULT_TEST_BINDING_CONTRACT_ADDRESS, DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS,
    build_base_archive_raw_event_log, build_base_archive_raw_transaction_frame,
    build_default_bn254_envelope, build_valid_archive_envelope_calldata_bytes,
    build_valid_archive_envelope_log_parts, build_valid_pq_rotation_calldata_bytes,
};
use super::mock_export::{
    BaseFreezeDeploymentEntryOverrides, BaseFreezeExportSnapshotInputOverrides,
    build_base_freeze_deployment_entry, build_base_freeze_export_snapshot_input,
};

/// Generates valid `VerifyAndSettleDelivery` archive transaction frames.
pub fn arb_valid_archive_envelope_calldata_frame() -> BaseArchiveCalldataFrameStrategy {
    (1_u8..=0xFE_u8, 0_u64..=100_u64)
        .prop_map(|(seed, interval)| {
            let env = build_default_bn254_envelope();
            let calldata = build_valid_archive_envelope_calldata_bytes(
                [seed; BYTES64_IDENTIFIER_BYTES],
                [seed; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                interval,
                [seed; EVM_PRINCIPAL_ID_BYTES],
                DeliveryPurpose::Mint,
                &env,
                None,
            );
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                calldata_bytes: Some(calldata),
                ..Default::default()
            })
        })
        .boxed()
}

/// Generates shrinking malformed archive envelope transaction frames (wrong selector, truncated ABI, oversized calldata, zero contract address).
pub fn arb_malformed_archive_calldata_frame() -> BaseArchiveCalldataFrameStrategy {
    prop_oneof![
        // Wrong 4-byte selector
        proptest::collection::vec(any::<u8>(), 0..=64).prop_map(|mut body| {
            let mut calldata = vec![0xDE, 0xAD, 0xBE, 0xEF];
            calldata.append(&mut body);
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                calldata_bytes: Some(calldata),
                ..Default::default()
            })
        }),
        // Truncated calldata (< 4 bytes)
        proptest::collection::vec(any::<u8>(), 0..4).prop_map(|calldata| {
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                calldata_bytes: Some(calldata),
                ..Default::default()
            })
        }),
        // Zero destination address
        Just(build_base_archive_raw_transaction_frame(
            BaseArchiveRawTransactionFrameOverrides {
                to_address: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                ..Default::default()
            }
        )),
        // Misaligned ABI body after valid selector
        (1_usize..=31_usize).prop_map(|len| {
            let mut calldata = vec![0x11, 0x07, 0xA7, 0x07];
            calldata.extend(vec![0x55_u8; len]);
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                calldata_bytes: Some(calldata),
                ..Default::default()
            })
        }),
        // Oversized calldata exceeding MAX_ARCHIVE_CALLDATA_BYTES
        Just(BaseArchiveRawTransactionFrame {
            tx_hash: [0xA1_u8; 32],
            block_number: 1_u64,
            block_hash: [0xB2_u8; 32],
            to_address: DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS,
            calldata_bytes: vec![0x11_u8; MAX_ARCHIVE_CALLDATA_BYTES + 1],
        }),
    ]
    .boxed()
}

/// Generates valid `DeliveryEnvelopeRecorded` archive event logs.
pub fn arb_valid_archive_envelope_event_log() -> BaseArchiveEventLogStrategy {
    (1_u8..=0xFE_u8, 0_u64..=100_u64)
        .prop_map(|(seed, interval)| {
            let env = build_default_bn254_envelope();
            let (topics, data_bytes) = build_valid_archive_envelope_log_parts(
                [seed; BYTES64_IDENTIFIER_BYTES],
                [seed; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                interval,
                [seed; EVM_PRINCIPAL_ID_BYTES],
                DeliveryPurpose::Mint,
                &env,
            );
            build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
                topics: Some(topics),
                data_bytes: Some(data_bytes),
                ..Default::default()
            })
        })
        .boxed()
}

/// Generates shrinking malformed archive event logs (empty topics, wrong `topic[0]`, zero emitter, oversized data, truncated data).
pub fn arb_malformed_archive_event_log() -> BaseArchiveEventLogStrategy {
    prop_oneof![
        // Empty topics
        Just(build_base_archive_raw_event_log(
            BaseArchiveRawEventLogOverrides {
                topics: Some(Vec::new()),
                ..Default::default()
            }
        )),
        // Wrong event topic[0]
        Just(build_base_archive_raw_event_log(
            BaseArchiveRawEventLogOverrides {
                topics: Some(vec![
                    BaseArchiveEventKind::DeploymentRegistered.topic_zero(),
                    [0x11_u8; EVM_LOG_TOPIC_BYTES],
                    [0x22_u8; EVM_LOG_TOPIC_BYTES],
                ]),
                ..Default::default()
            }
        )),
        // Zero emitter address
        Just(build_base_archive_raw_event_log(
            BaseArchiveRawEventLogOverrides {
                emitter_address: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                ..Default::default()
            }
        )),
        // Misaligned / truncated log data
        (1_usize..=31_usize).prop_map(|len| {
            build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
                data_bytes: Some(vec![0x99_u8; len]),
                ..Default::default()
            })
        }),
        // Oversized log data
        Just(BaseArchiveRawEventLog {
            tx_hash: [0xA1_u8; 32],
            block_number: 1_u64,
            block_hash: [0xB2_u8; 32],
            log_index: 0_u64,
            emitter_address: DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS,
            topics: vec![
                BaseArchiveEventKind::DeliveryEnvelopeRecorded.topic_zero(),
                [0_u8; EVM_LOG_TOPIC_BYTES],
                [0x22_u8; EVM_LOG_TOPIC_BYTES],
            ],
            data_bytes: vec![0xAA_u8; MAX_ARCHIVE_EVENT_DATA_BYTES + 1],
        }),
    ]
    .boxed()
}

/// Generates valid `ML-DSA-87` `RotatePqKeyCommitment` archive transaction frames.
pub fn arb_valid_pq_rotation_calldata() -> BaseArchiveCalldataFrameStrategy {
    (1_u8..=0xFD_u8, 1_u64..=1_000_u64)
        .prop_map(|(seed, nonce)| {
            let next_seed = seed.wrapping_add(1).max(1);
            let calldata = build_valid_pq_rotation_calldata_bytes(
                SignatureSchemeId::MlDsa87,
                [seed; EVM_PRINCIPAL_ID_BYTES],
                [seed; BYTES64_IDENTIFIER_BYTES],
                [next_seed; BYTES64_IDENTIFIER_BYTES],
                nonce,
                vec![seed; ML_DSA_87_PUBLIC_KEY_BYTES],
                vec![next_seed; ML_DSA_87_SIGNATURE_BYTES],
            );
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                calldata_bytes: Some(calldata),
                ..Default::default()
            })
        })
        .boxed()
}

/// Generates shrinking malformed `RotatePqKeyCommitment` frames (`Secp256k1`-forged, zero nonce, identical commitments, wrong widths).
pub fn arb_malformed_pq_rotation_calldata() -> BaseArchiveCalldataFrameStrategy {
    prop_oneof![
        // Secp256k1-forged rotation calldata (X33@v2)
        Just(build_base_archive_raw_transaction_frame(
            BaseArchiveRawTransactionFrameOverrides {
                to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                    SignatureSchemeId::Secp256k1,
                    [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                    [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                    [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                    1_u64,
                    vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                    vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
                )),
                ..Default::default()
            }
        )),
        // Zero rotation nonce
        Just(build_base_archive_raw_transaction_frame(
            BaseArchiveRawTransactionFrameOverrides {
                to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                    SignatureSchemeId::MlDsa87,
                    [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                    [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                    [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                    0_u64,
                    vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                    vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
                )),
                ..Default::default()
            }
        )),
        // Identical previous and new commitments
        Just(build_base_archive_raw_transaction_frame(
            BaseArchiveRawTransactionFrameOverrides {
                to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                    SignatureSchemeId::MlDsa87,
                    [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                    [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                    [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                    1_u64,
                    vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                    vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
                )),
                ..Default::default()
            }
        )),
        // Truncated public key width
        Just(build_base_archive_raw_transaction_frame(
            BaseArchiveRawTransactionFrameOverrides {
                to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                    SignatureSchemeId::MlDsa87,
                    [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                    [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                    [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                    1_u64,
                    vec![0x11_u8; 32],
                    vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
                )),
                ..Default::default()
            }
        )),
    ]
    .boxed()
}

/// Generates valid `HARD`/`Settled` `B_freeze` state export snapshots.
pub fn arb_valid_b_freeze_export_snapshot() -> BaseFreezeExportSnapshotStrategy {
    prop_oneof![
        Just(SettlementTierIdentifier::Hard),
        Just(SettlementTierIdentifier::Settled),
    ]
    .prop_flat_map(|tier| {
        (1_u64..=10_000_000_u64).prop_map(move |block_number| {
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                freeze_block_number: Some(block_number),
                settlement_tier: Some(tier),
                ..Default::default()
            })
        })
    })
    .boxed()
}

/// Generates shrinking malformed `B_freeze` state export snapshots (sub-`HARD` tier, duplicate `DeploymentId`, `MemoryOnly` secret export, zero state root).
pub fn arb_malformed_b_freeze_export_snapshot() -> BaseFreezeExportSnapshotStrategy {
    prop_oneof![
        // Sub-HARD tier (Included)
        Just(build_base_freeze_export_snapshot_input(
            BaseFreezeExportSnapshotInputOverrides {
                settlement_tier: Some(SettlementTierIdentifier::Included),
                ..Default::default()
            }
        )),
        // Sub-HARD tier (Soft)
        Just(build_base_freeze_export_snapshot_input(
            BaseFreezeExportSnapshotInputOverrides {
                settlement_tier: Some(SettlementTierIdentifier::Soft),
                ..Default::default()
            }
        )),
        // Duplicate DeploymentId
        Just({
            let dup = build_base_freeze_deployment_entry(BaseFreezeDeploymentEntryOverrides {
                deployment_id: Some(build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                )),
                ..Default::default()
            });
            build_base_freeze_export_snapshot_input(BaseFreezeExportSnapshotInputOverrides {
                deployments: Some(vec![dup.clone(), dup]),
                ..Default::default()
            })
        }),
        // MemoryOnly secret export attempt
        Just(build_base_freeze_export_snapshot_input(
            BaseFreezeExportSnapshotInputOverrides {
                exported_secret_forms: Some(vec![SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                }]),
                ..Default::default()
            }
        )),
        // Zero state root
        Just(build_base_freeze_export_snapshot_input(
            BaseFreezeExportSnapshotInputOverrides {
                state_root: Some([0_u8; 32]),
                ..Default::default()
            }
        )),
    ]
    .boxed()
}
