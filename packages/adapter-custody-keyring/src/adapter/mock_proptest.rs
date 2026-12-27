//! Shrinking `proptest` malformed custody-blob frame generator and persisted regression fixtures for [`super`].

use std::collections::BTreeSet;

use custody_port::declaration::{
    CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyBlobHeaderOverrides, CustodyBlobVersion,
    CustodyRecordKind, DeviceRole, build_custody_blob_header,
};
use custody_port::error::{
    CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
};
use proptest::prelude::{Just, Strategy, any, prop_oneof};

use crate::error::{
    KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyError, KeyringCustodyErrorOutcome,
    KeyringCustodyErrorParams,
};
use crate::settings::DEFAULT_MAX_CUSTODY_BLOB_BYTES;

use super::interface::{
    CUSTODY_BLOB_FRAME_PREFIX_BYTES, CustodyBlobFrameBytesStrategy, CustodyBlobFrameRegressionCase,
    MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES,
};
use super::mock::{DecodeCustodyBlobFrameParamsOverrides, build_decode_custody_blob_frame_params};

pub(super) fn build_framing_error(
    reason: KeyringBlobFramingReason,
    blob_version: Option<CustodyBlobVersion>,
    record_kind: Option<CustodyRecordKind>,
) -> KeyringCustodyError {
    KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: None,
        failed_capability: CustodyFailedCapability::SlotFormAcceptance,
        recovery_action: CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BlobFraming {
            reason,
            blob_version,
            record_kind,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::ValueRefusal,
            unconsumed_inputs: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::Empty,
                },
            ),
        },
    })
}

pub(super) fn build_truncated_frame_error() -> KeyringCustodyError {
    build_framing_error(KeyringBlobFramingReason::TruncatedFrame, None, None)
}

fn valid_header_wire() -> [u8; CUSTODY_BLOB_HEADER_WIRE_BYTES] {
    build_custody_blob_header(CustodyBlobHeaderOverrides::default()).encode_wire()
}

const MIN_CT_LEN_U32: u32 = 16_u32;

/// Shrinking `proptest` generator composing empty, truncated, oversized, unrecognized-version, invalid-header-wire, role-mismatched, length-mismatched, tagless, and trailing-garbage custody blob frames (`IW-02`, `CR-07`, `XA-01`).
pub fn arb_malformed_custody_blob_frame_bytes() -> CustodyBlobFrameBytesStrategy {
    let base_header = valid_header_wire();
    let empty_or_truncated =
        proptest::collection::vec(any::<u8>(), 0..CUSTODY_BLOB_FRAME_PREFIX_BYTES);
    let oversized = (1_usize..=64_usize).prop_map(move |extra| {
        let mut buf = base_header.to_vec();
        let len = DEFAULT_MAX_CUSTODY_BLOB_BYTES.saturating_add(extra);
        buf.resize(
            len.min(DEFAULT_MAX_CUSTODY_BLOB_BYTES.saturating_add(64)),
            0xAB_u8,
        );
        buf
    });
    let invalid_version_tag = (2_u8..=255_u8).prop_map(move |bad_ver| {
        let mut buf = base_header.to_vec();
        buf[0] = bad_ver;
        buf.extend_from_slice(&MIN_CT_LEN_U32.to_be_bytes());
        buf.extend_from_slice(&[0x55_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]);
        buf
    });
    let invalid_header_wire = (0_usize..8_usize).prop_map(move |tag_idx| {
        let mut buf = base_header.to_vec();
        buf[tag_idx] = 0_u8;
        buf.extend_from_slice(&MIN_CT_LEN_U32.to_be_bytes());
        buf.extend_from_slice(&[0x44_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]);
        buf
    });
    let reader_root_only = Just({
        let mut buf = base_header.to_vec();
        buf[2] = DeviceRole::Reader.wire_code();
        buf.extend_from_slice(&MIN_CT_LEN_U32.to_be_bytes());
        buf.extend_from_slice(&[0x33_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]);
        buf
    });
    let tagless_ciphertext =
        (0_usize..MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES).prop_map(move |short_len| {
            let mut buf = base_header.to_vec();
            let len_u32 = u32::try_from(short_len).unwrap_or(0_u32);
            buf.extend_from_slice(&len_u32.to_be_bytes());
            buf.extend(std::iter::repeat_n(0x22_u8, short_len));
            buf
        });
    let trailing_garbage = (1_usize..=16_usize).prop_map(move |extra| {
        let mut buf = base_header.to_vec();
        buf.extend_from_slice(&MIN_CT_LEN_U32.to_be_bytes());
        buf.extend_from_slice(&[0x11_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]);
        buf.extend(std::iter::repeat_n(0xFF_u8, extra));
        buf
    });
    let mismatched_length_prefix = (32_u32..=512_u32).prop_map(move |claimed| {
        let mut buf = base_header.to_vec();
        buf.extend_from_slice(&claimed.to_be_bytes());
        buf.extend_from_slice(&[0x77_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]);
        buf
    });

    prop_oneof![
        empty_or_truncated,
        oversized,
        invalid_version_tag,
        invalid_header_wire,
        reader_root_only,
        tagless_ciphertext,
        trailing_garbage,
        mismatched_length_prefix,
    ]
    .boxed()
}

/// Deterministic persisted malformed custody-blob frame regression fixtures replayed by unit tests and `fuzz/fuzz_targets/adapter.rs` (`IW-02`, `CR-07`, `XA-01`).
#[must_use]
pub fn persisted_custody_blob_frame_regression_cases() -> Vec<CustodyBlobFrameRegressionCase> {
    let base_header = valid_header_wire();
    let default_params =
        build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides::default());

    let mut oversized_frame = base_header.to_vec();
    oversized_frame.extend_from_slice(&(256_u32).to_be_bytes());
    oversized_frame.extend_from_slice(&[0xAA_u8; 256]);

    let mut tagless_frame = base_header.to_vec();
    tagless_frame.extend_from_slice(&(8_u32).to_be_bytes());
    tagless_frame.extend_from_slice(&[0xBB_u8; 8]);

    let mut trailing_frame = base_header.to_vec();
    trailing_frame.extend_from_slice(&MIN_CT_LEN_U32.to_be_bytes());
    trailing_frame.extend_from_slice(&[0xCC_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]);
    trailing_frame.push(0x99_u8);

    let mut valid_root_frame = base_header.to_vec();
    valid_root_frame.extend_from_slice(&MIN_CT_LEN_U32.to_be_bytes());
    valid_root_frame.extend_from_slice(&[0xDD_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]);

    vec![
        CustodyBlobFrameRegressionCase {
            label: "empty_slice_truncated".to_owned(),
            raw_bytes: Vec::new(),
            params: default_params.clone(),
            expected_error: build_truncated_frame_error(),
        },
        CustodyBlobFrameRegressionCase {
            label: "short_header_truncated".to_owned(),
            raw_bytes: vec![0x01_u8; CUSTODY_BLOB_HEADER_WIRE_BYTES],
            params: default_params.clone(),
            expected_error: build_truncated_frame_error(),
        },
        CustodyBlobFrameRegressionCase {
            label: "oversized_frame_refused".to_owned(),
            raw_bytes: oversized_frame,
            params: build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides {
                max_custody_blob_bytes: Some(256),
                ..Default::default()
            }),
            expected_error: build_framing_error(
                KeyringBlobFramingReason::OversizedPayload,
                None,
                None,
            ),
        },
        CustodyBlobFrameRegressionCase {
            label: "unreadable_version_refused".to_owned(),
            raw_bytes: valid_root_frame.clone(),
            params: build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides {
                readable_blob_versions: Some(BTreeSet::new()),
                ..Default::default()
            }),
            expected_error: build_framing_error(
                KeyringBlobFramingReason::VersionHeaderMismatch,
                Some(CustodyBlobVersion::V1),
                Some(CustodyRecordKind::HolderSeed),
            ),
        },
        CustodyBlobFrameRegressionCase {
            label: "device_role_mismatch_refused".to_owned(),
            raw_bytes: valid_root_frame.clone(),
            params: build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides {
                expected_device_role: Some(DeviceRole::Reader),
                ..Default::default()
            }),
            expected_error: build_framing_error(
                KeyringBlobFramingReason::AuthenticatedDataConflict,
                Some(CustodyBlobVersion::V1),
                Some(CustodyRecordKind::HolderSeed),
            ),
        },
        CustodyBlobFrameRegressionCase {
            label: "record_kind_spoofing_refused".to_owned(),
            raw_bytes: valid_root_frame,
            params: build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides {
                expected_record_kind: Some(Some(CustodyRecordKind::RootIdentitySigningKey)),
                ..Default::default()
            }),
            expected_error: build_framing_error(
                KeyringBlobFramingReason::AuthenticatedDataConflict,
                Some(CustodyBlobVersion::V1),
                Some(CustodyRecordKind::HolderSeed),
            ),
        },
        CustodyBlobFrameRegressionCase {
            label: "tagless_ciphertext_refused".to_owned(),
            raw_bytes: tagless_frame,
            params: default_params.clone(),
            expected_error: build_framing_error(
                KeyringBlobFramingReason::CiphertextLengthInvalid,
                Some(CustodyBlobVersion::V1),
                Some(CustodyRecordKind::HolderSeed),
            ),
        },
        CustodyBlobFrameRegressionCase {
            label: "trailing_bytes_refused".to_owned(),
            raw_bytes: trailing_frame,
            params: default_params,
            expected_error: build_framing_error(
                KeyringBlobFramingReason::CiphertextLengthInvalid,
                Some(CustodyBlobVersion::V1),
                Some(CustodyRecordKind::HolderSeed),
            ),
        },
    ]
}
