//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_chain_base::archive_decoder` untrusted archive calldata/event-log decoding, `ML-DSA-87` rotation calldata decoding, `HARD` `B_freeze` export verification, and closed-set `try_from_name`/`try_from_wire_code` admissions (`XA-01@v2`, `LC-01`, `CD-04`, `CR-03@v4`, `CR-04@v3`, `X33@v2`).
//!
//! Configuration: `-max_len=524352 -runs=65536 -max_total_time=60` (bounded per-input length `MAX_ARCHIVE_FUZZ_INPUT_BYTES` strictly exceeding `MAX_ARCHIVE_EVENT_DATA_BYTES`, seeded from `arb_malformed_archive_calldata_frame`, `arb_malformed_archive_event_log`, `arb_malformed_pq_rotation_calldata`, and `arb_malformed_b_freeze_export_snapshot`, with reduced failing inputs persisted as `BaseArchiveDecoderFuzzRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_chain_base::archive_decoder::{
    BaseArchiveDecoderDomain, BaseArchiveEnvelopeSourceKind, BaseArchiveEventKind,
    BaseArchiveRawEventLogOverrides, BaseArchiveRawTransactionFrameOverrides,
    BaseFreezeExportRecordKind, DEFAULT_TEST_BINDING_CONTRACT_ADDRESS,
    DecodeArchiveEnvelopeCalldataParamsOverrides, DecodeArchiveEnvelopeLogParamsOverrides,
    DecodePqRotationCalldataParamsOverrides, MAX_ARCHIVE_FUZZ_INPUT_BYTES,
    VerifyHardBFreezeExportParamsOverrides, arb_malformed_archive_calldata_frame,
    arb_malformed_archive_event_log, arb_malformed_b_freeze_export_snapshot,
    arb_malformed_pq_rotation_calldata, arb_valid_archive_envelope_calldata_frame,
    arb_valid_archive_envelope_event_log, arb_valid_b_freeze_export_snapshot,
    arb_valid_pq_rotation_calldata, base_archive_decoder_fuzz_regression_cases,
    build_base_archive_raw_event_log, build_base_archive_raw_transaction_frame,
    build_decode_archive_envelope_calldata_params, build_decode_archive_envelope_log_params,
    build_decode_pq_rotation_calldata_params, build_verify_hard_b_freeze_export_params,
    decode_archive_envelope_from_calldata, decode_archive_envelope_from_log,
    decode_pq_rotation_calldata, verify_hard_b_freeze_export,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x4B_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let calldata_params = build_decode_archive_envelope_calldata_params(
            DecodeArchiveEnvelopeCalldataParamsOverrides::default(),
        );
        let log_params = build_decode_archive_envelope_log_params(
            DecodeArchiveEnvelopeLogParamsOverrides::default(),
        );
        let rot_params = build_decode_pq_rotation_calldata_params(
            DecodePqRotationCalldataParamsOverrides::default(),
        );
        for case in base_archive_decoder_fuzz_regression_cases() {
            if case.source_kind == Some(BaseArchiveEnvelopeSourceKind::EventLog) {
                let log = build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
                    data_bytes: Some(case.raw_input),
                    ..Default::default()
                });
                assert!(decode_archive_envelope_from_log(log_params, &log).is_err());
            } else if case.event_kind == Some(BaseArchiveEventKind::PqKeyCommitmentRotated) {
                let frame = build_base_archive_raw_transaction_frame(
                    BaseArchiveRawTransactionFrameOverrides {
                        to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                        calldata_bytes: Some(case.raw_input),
                        ..Default::default()
                    },
                );
                assert!(decode_pq_rotation_calldata(rot_params, &frame).is_err());
            } else {
                let frame = build_base_archive_raw_transaction_frame(
                    BaseArchiveRawTransactionFrameOverrides {
                        calldata_bytes: Some(case.raw_input),
                        ..Default::default()
                    },
                );
                assert!(decode_archive_envelope_from_calldata(calldata_params, &frame).is_err());
            }
        }
    });
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let calldata_params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides::default(),
    );
    let log_params =
        build_decode_archive_envelope_log_params(DecodeArchiveEnvelopeLogParamsOverrides::default());
    let rot_params =
        build_decode_pq_rotation_calldata_params(DecodePqRotationCalldataParamsOverrides::default());
    let export_params = build_verify_hard_b_freeze_export_params(
        None,
        None,
        VerifyHardBFreezeExportParamsOverrides::default(),
    );

    if let Ok(tree) = arb_malformed_archive_calldata_frame().new_tree(&mut runner) {
        assert!(decode_archive_envelope_from_calldata(calldata_params, &tree.current()).is_err());
    }
    if let Ok(tree) = arb_valid_archive_envelope_calldata_frame().new_tree(&mut runner) {
        assert!(decode_archive_envelope_from_calldata(calldata_params, &tree.current()).is_ok());
    }
    if let Ok(tree) = arb_malformed_archive_event_log().new_tree(&mut runner) {
        assert!(decode_archive_envelope_from_log(log_params, &tree.current()).is_err());
    }
    if let Ok(tree) = arb_valid_archive_envelope_event_log().new_tree(&mut runner) {
        assert!(decode_archive_envelope_from_log(log_params, &tree.current()).is_ok());
    }
    if let Ok(tree) = arb_malformed_pq_rotation_calldata().new_tree(&mut runner) {
        assert!(decode_pq_rotation_calldata(rot_params, &tree.current()).is_err());
    }
    if let Ok(tree) = arb_valid_pq_rotation_calldata().new_tree(&mut runner) {
        assert!(decode_pq_rotation_calldata(rot_params, &tree.current()).is_ok());
    }
    if let Ok(tree) = arb_malformed_b_freeze_export_snapshot().new_tree(&mut runner) {
        assert!(verify_hard_b_freeze_export(export_params, &tree.current()).is_err());
    }
    if let Ok(tree) = arb_valid_b_freeze_export_snapshot().new_tree(&mut runner) {
        assert!(verify_hard_b_freeze_export(export_params, &tree.current()).is_ok());
    }
}

fn exercise_closed_identifiers(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            BaseArchiveDecoderDomain::try_from_name(text),
            BaseArchiveDecoderDomain::try_from(text),
        );
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from_name(text),
            BaseArchiveEnvelopeSourceKind::try_from(text),
        );
        assert_eq!(
            BaseArchiveEventKind::try_from_name(text),
            BaseArchiveEventKind::try_from(text),
        );
        assert_eq!(
            BaseFreezeExportRecordKind::try_from_name(text),
            BaseFreezeExportRecordKind::try_from(text),
        );
    }
    if let Some(&first_byte) = raw.first() {
        assert_eq!(
            BaseArchiveDecoderDomain::try_from_wire_code(first_byte),
            BaseArchiveDecoderDomain::try_from(first_byte),
        );
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from_wire_code(first_byte),
            BaseArchiveEnvelopeSourceKind::try_from(first_byte),
        );
        assert_eq!(
            BaseArchiveEventKind::try_from_wire_code(first_byte),
            BaseArchiveEventKind::try_from(first_byte),
        );
        assert_eq!(
            BaseFreezeExportRecordKind::try_from_wire_code(first_byte),
            BaseFreezeExportRecordKind::try_from(first_byte),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_ARCHIVE_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_identifiers(bounded);

    let calldata_params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides::default(),
    );
    let log_params =
        build_decode_archive_envelope_log_params(DecodeArchiveEnvelopeLogParamsOverrides::default());
    let rot_params =
        build_decode_pq_rotation_calldata_params(DecodePqRotationCalldataParamsOverrides::default());

    let raw_cd_frame =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            calldata_bytes: Some(bounded.to_vec()),
            ..Default::default()
        });
    let _ = decode_archive_envelope_from_calldata(calldata_params, &raw_cd_frame);

    let raw_rot_frame =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
            calldata_bytes: Some(bounded.to_vec()),
            ..Default::default()
        });
    let _ = decode_pq_rotation_calldata(rot_params, &raw_rot_frame);

    let raw_log = build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
        data_bytes: Some(bounded.to_vec()),
        ..Default::default()
    });
    let _ = decode_archive_envelope_from_log(log_params, &raw_log);
});
