//! Unit tests for closed-set identifiers, domain error projection/Display, and fuzz regression replay in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::abi_bindings::BaseContractKind;
use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::{
    BaseArchiveDecoderDomain, BaseArchiveDecoderDomainError, BaseArchiveEnvelopeSourceKind,
    BaseArchiveEventKind, BaseArchiveRawEventLogOverrides, BaseArchiveRawTransactionFrameOverrides,
    BaseFreezeExportRecordKind, DEFAULT_TEST_BINDING_CONTRACT_ADDRESS,
    DecodeArchiveEnvelopeCalldataParamsOverrides, DecodeArchiveEnvelopeLogParamsOverrides,
    DecodePqRotationCalldataParamsOverrides, VerifyHardBFreezeExportParamsOverrides,
    arb_malformed_archive_calldata_frame, arb_malformed_archive_event_log,
    arb_malformed_b_freeze_export_snapshot, arb_malformed_pq_rotation_calldata,
    arb_valid_archive_envelope_calldata_frame, arb_valid_archive_envelope_event_log,
    arb_valid_b_freeze_export_snapshot, arb_valid_pq_rotation_calldata,
    base_archive_decoder_fuzz_regression_cases, build_base_archive_raw_event_log,
    build_base_archive_raw_transaction_frame, build_decode_archive_envelope_calldata_params,
    build_decode_archive_envelope_log_params, build_decode_pq_rotation_calldata_params,
    build_verify_hard_b_freeze_export_params, decode_archive_envelope_from_calldata,
    decode_archive_envelope_from_log, decode_pq_rotation_calldata, verify_hard_b_freeze_export,
};

/// Covers: XA-01@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set members across all four identifier enums order strictly ascending in ALL and wire_code, and BTreeSet iteration reproduces ALL.
/// Arrange: reversed slices of BaseArchiveDecoderDomain, BaseArchiveEnvelopeSourceKind, BaseArchiveEventKind, and BaseFreezeExportRecordKind.
/// Act: collect each reversed slice into BTreeSet and verify strictly ascending wire codes.
/// Assert: BTreeSet iteration equals ALL and wire codes are 1..=N in strictly ascending order.
#[test]
fn closed_set_identifiers_order_strictly_ascending_in_btreeset() {
    // Arrange
    let domains_rev: Vec<_> = BaseArchiveDecoderDomain::ALL.into_iter().rev().collect();
    let sources_rev: Vec<_> = BaseArchiveEnvelopeSourceKind::ALL
        .into_iter()
        .rev()
        .collect();
    let events_rev: Vec<_> = BaseArchiveEventKind::ALL.into_iter().rev().collect();
    let freeze_rev: Vec<_> = BaseFreezeExportRecordKind::ALL.into_iter().rev().collect();

    // Act
    let domains_set: Vec<_> = domains_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sources_set: Vec<_> = sources_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let events_set: Vec<_> = events_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let freeze_set: Vec<_> = freeze_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domains_set, BaseArchiveDecoderDomain::ALL);
    assert_eq!(sources_set, BaseArchiveEnvelopeSourceKind::ALL);
    assert_eq!(events_set, BaseArchiveEventKind::ALL);
    assert_eq!(freeze_set, BaseFreezeExportRecordKind::ALL);
    for (idx, item) in BaseArchiveDecoderDomain::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
    for (idx, item) in BaseArchiveEnvelopeSourceKind::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
    for (idx, item) in BaseArchiveEventKind::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
    for (idx, item) in BaseFreezeExportRecordKind::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
} // closed_set_identifiers_order_strictly_ascending_in_btreeset

/// Covers: XA-01@v2, CD-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed identifier variant maps to its canonical name, nonzero wire code, event topic_zero/contract, and round-trips through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>.
/// Arrange: all variants of BaseArchiveDecoderDomain, BaseArchiveEnvelopeSourceKind, BaseArchiveEventKind, and BaseFreezeExportRecordKind.
/// Act: query name(), wire_code(), topic_zero(), contract(), and round-trip through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>.
/// Assert: every round-trip returns Ok(variant), all event topic_zero values are distinct and non-zero, and contracts match owning contracts.
#[test]
fn closed_set_identifiers_round_trip_names_wire_codes_and_event_metadata() {
    // Arrange
    let expected_event_contracts = [
        (
            "delivery_envelope_recorded",
            BaseArchiveEventKind::DeliveryEnvelopeRecorded,
            BaseContractKind::DeliveryVerifier,
        ),
        (
            "identity_pq_key_bound",
            BaseArchiveEventKind::IdentityPqKeyBound,
            BaseContractKind::Binding,
        ),
        (
            "pq_key_commitment_rotated",
            BaseArchiveEventKind::PqKeyCommitmentRotated,
            BaseContractKind::IdentityAccount,
        ),
        (
            "deployment_registered",
            BaseArchiveEventKind::DeploymentRegistered,
            BaseContractKind::Registry,
        ),
        (
            "entitlement_state_locked",
            BaseArchiveEventKind::EntitlementStateLocked,
            BaseContractKind::Erc721Entitlement,
        ),
    ];

    // Act
    let mut topics = BTreeSet::new();
    for item in BaseArchiveDecoderDomain::ALL {
        assert_eq!(
            BaseArchiveDecoderDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(BaseArchiveDecoderDomain::try_from(item.name()), Ok(item));
        assert_eq!(
            BaseArchiveDecoderDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            BaseArchiveDecoderDomain::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in BaseArchiveEnvelopeSourceKind::ALL {
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for (case_name, event, expected_contract) in expected_event_contracts {
        assert_eq!(event.name(), case_name);
        assert_eq!(event.contract(), expected_contract);
        assert_eq!(BaseArchiveEventKind::try_from_name(event.name()), Ok(event));
        assert_eq!(BaseArchiveEventKind::try_from(event.name()), Ok(event));
        assert_eq!(
            BaseArchiveEventKind::try_from_wire_code(event.wire_code()),
            Ok(event)
        );
        assert_eq!(BaseArchiveEventKind::try_from(event.wire_code()), Ok(event));
        assert_ne!(event.topic_zero(), [0_u8; 32]);
        topics.insert(event.topic_zero());
    }
    for item in BaseFreezeExportRecordKind::ALL {
        assert_eq!(
            BaseFreezeExportRecordKind::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(BaseFreezeExportRecordKind::try_from(item.name()), Ok(item));
        assert_eq!(
            BaseFreezeExportRecordKind::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            BaseFreezeExportRecordKind::try_from(item.wire_code()),
            Ok(item)
        );
    }

    // Assert
    assert_eq!(topics.len(), BaseArchiveEventKind::ALL.len());
} // closed_set_identifiers_round_trip_names_wire_codes_and_event_metadata

/// Covers: XA-01@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unknown, empty, uppercase, or padded spellings return UnknownName and reserved 0_u8 or out-of-range wire codes return UnrecognizedWireCode.
/// Arrange: table of invalid names and out-of-range/zero wire codes across all four closed identifier sets.
/// Act: invoke try_from_name and try_from_wire_code on every invalid candidate.
/// Assert: every candidate fails closed with exact BaseArchiveDecoderDomainError variant and domain.
#[test]
fn closed_set_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = [
        ("empty", ""),
        ("uppercase", "DOMAIN"),
        ("padded", " domain "),
        ("unknown", "not_a_variant"),
    ];
    let bad_codes = [("reserved_zero", 0_u8), ("out_of_range", 255_u8)];

    // Act & Assert
    for (_case_name, candidate) in bad_names {
        assert_eq!(
            BaseArchiveDecoderDomain::try_from_name(candidate),
            Err(BaseArchiveDecoderDomainError::UnknownName {
                domain: BaseArchiveDecoderDomain::Domain,
            }),
        );
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from_name(candidate),
            Err(BaseArchiveDecoderDomainError::UnknownName {
                domain: BaseArchiveDecoderDomain::RecordSource,
            }),
        );
        assert_eq!(
            BaseArchiveEventKind::try_from_name(candidate),
            Err(BaseArchiveDecoderDomainError::UnknownName {
                domain: BaseArchiveDecoderDomain::EventKind,
            }),
        );
        assert_eq!(
            BaseFreezeExportRecordKind::try_from_name(candidate),
            Err(BaseArchiveDecoderDomainError::UnknownName {
                domain: BaseArchiveDecoderDomain::FreezeRecordKind,
            }),
        );
    }
    for (_case_name, code) in bad_codes {
        assert_eq!(
            BaseArchiveDecoderDomain::try_from_wire_code(code),
            Err(BaseArchiveDecoderDomainError::UnrecognizedWireCode {
                domain: BaseArchiveDecoderDomain::Domain,
                wire_code: code,
            }),
        );
        assert_eq!(
            BaseArchiveEnvelopeSourceKind::try_from_wire_code(code),
            Err(BaseArchiveDecoderDomainError::UnrecognizedWireCode {
                domain: BaseArchiveDecoderDomain::RecordSource,
                wire_code: code,
            }),
        );
        assert_eq!(
            BaseArchiveEventKind::try_from_wire_code(code),
            Err(BaseArchiveDecoderDomainError::UnrecognizedWireCode {
                domain: BaseArchiveDecoderDomain::EventKind,
                wire_code: code,
            }),
        );
        assert_eq!(
            BaseFreezeExportRecordKind::try_from_wire_code(code),
            Err(BaseArchiveDecoderDomainError::UnrecognizedWireCode {
                domain: BaseArchiveDecoderDomain::FreezeRecordKind,
                wire_code: code,
            }),
        );
    }
} // closed_set_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-01@v2, BRANCH-DOMAIN-ERROR-PROJECTION-AND-DISPLAY
/// Contract: every BaseArchiveDecoderDomainError variant projects to its exact BaseArchiveRecoveryReason and BaseChainErrorDetail, returns None from Error::source, and formats secret-free Display text.
/// Arrange: table of all seven BaseArchiveDecoderDomainError variants paired with expected BaseArchiveRecoveryReason and expected Display substring.
/// Act: evaluate into_archive_recovery_reason, into_base_chain_error_detail, Error::source, and to_string on each row.
/// Assert: exact reason, BaseChainErrorDetail::ArchiveRecovery, None source, and non-empty secret-free Display text.
#[test]
fn domain_error_projects_recovery_reason_detail_and_secret_free_display() {
    // Arrange
    let cases = [
        (
            "unknown_name",
            BaseArchiveDecoderDomainError::UnknownName {
                domain: BaseArchiveDecoderDomain::EventKind,
            },
            BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            "event_kind",
        ),
        (
            "unrecognized_wire_code",
            BaseArchiveDecoderDomainError::UnrecognizedWireCode {
                domain: BaseArchiveDecoderDomain::RecordSource,
                wire_code: 99,
            },
            BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            "record_source",
        ),
        (
            "invalid_byte_ceiling",
            BaseArchiveDecoderDomainError::InvalidByteCeiling {
                actual_bytes: 0,
                max_allowed_bytes: 524_288,
            },
            BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            "524288",
        ),
        (
            "invalid_hex_encoding",
            BaseArchiveDecoderDomainError::InvalidHexEncoding { actual_bytes: 3 },
            BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            "3",
        ),
        (
            "empty_record_set",
            BaseArchiveDecoderDomainError::EmptyRecordSet,
            BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
            "empty",
        ),
        (
            "record_set_exceeds_maximum",
            BaseArchiveDecoderDomainError::RecordSetExceedsMaximum {
                actual_records: 5_000,
                max_records: 4_096,
            },
            BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
            "4096",
        ),
        (
            "freeze_export_requires_hard_tier",
            BaseArchiveDecoderDomainError::FreezeExportRequiresHardTier {
                observed_tier: SettlementTierIdentifier::Soft,
            },
            BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
            "soft",
        ),
    ];

    // Act & Assert
    for (_case_name, err, expected_reason, expected_substr) in cases {
        assert_eq!(err.into_archive_recovery_reason(), expected_reason);
        assert_eq!(
            err.into_base_chain_error_detail(),
            BaseChainErrorDetail::ArchiveRecovery {
                reason: expected_reason,
            },
        );
        assert!(err.source().is_none());
        let rendered = err.to_string();
        assert!(rendered.contains(expected_substr));
    }
} // domain_error_projects_recovery_reason_detail_and_secret_free_display

/// Covers: XA-01@v2, CD-04, LC-01, X33@v2, BRANCH-DECODE-CALLDATA-SUCCESS, BRANCH-DECODE-LOG-SUCCESS, BRANCH-ROTATION-DECODE-SUCCESS, BRANCH-FREEZE-EXPORT-SUCCESS
/// Contract: persisted fuzz regression cases all fail closed, and valid/malformed proptest generators produce accepted valid samples and rejected malformed samples.
/// Arrange: persisted regression corpus and deterministic ChaCha TestRunner over all eight valid/malformed proptest strategies.
/// Act: replay every regression case and draw seeded valid and malformed samples through each pure decoder/verifier.
/// Assert: every regression case and malformed sample returns Err, and every valid sample returns Ok.
#[test]
fn fuzz_regressions_and_proptest_generators_conform() {
    // Arrange
    let calldata_params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides::default(),
    );
    let log_params = build_decode_archive_envelope_log_params(
        DecodeArchiveEnvelopeLogParamsOverrides::default(),
    );
    let rot_params = build_decode_pq_rotation_calldata_params(
        DecodePqRotationCalldataParamsOverrides::default(),
    );
    let export_params = build_verify_hard_b_freeze_export_params(
        None,
        None,
        VerifyHardBFreezeExportParamsOverrides::default(),
    );
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 4,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x3C_u8; 32]),
    );

    // Act & Assert
    for case in base_archive_decoder_fuzz_regression_cases() {
        if case.source_kind == Some(BaseArchiveEnvelopeSourceKind::EventLog) {
            let log = build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
                data_bytes: Some(case.raw_input),
                ..Default::default()
            });
            assert!(decode_archive_envelope_from_log(log_params, &log).is_err());
        } else if case.event_kind == Some(BaseArchiveEventKind::PqKeyCommitmentRotated) {
            let frame =
                build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                    to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
                    calldata_bytes: Some(case.raw_input),
                    ..Default::default()
                });
            assert!(decode_pq_rotation_calldata(rot_params, &frame).is_err());
        } else {
            let frame =
                build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                    calldata_bytes: Some(case.raw_input),
                    ..Default::default()
                });
            assert!(decode_archive_envelope_from_calldata(calldata_params, &frame).is_err());
        }
    }

    for _ in 0..4 {
        let valid_cd = arb_valid_archive_envelope_calldata_frame()
            .new_tree(&mut runner)
            .expect("valid calldata sample")
            .current();
        assert!(decode_archive_envelope_from_calldata(calldata_params, &valid_cd).is_ok());

        let bad_cd = arb_malformed_archive_calldata_frame()
            .new_tree(&mut runner)
            .expect("malformed calldata sample")
            .current();
        assert!(decode_archive_envelope_from_calldata(calldata_params, &bad_cd).is_err());

        let valid_log = arb_valid_archive_envelope_event_log()
            .new_tree(&mut runner)
            .expect("valid log sample")
            .current();
        assert!(decode_archive_envelope_from_log(log_params, &valid_log).is_ok());

        let bad_log = arb_malformed_archive_event_log()
            .new_tree(&mut runner)
            .expect("malformed log sample")
            .current();
        assert!(decode_archive_envelope_from_log(log_params, &bad_log).is_err());

        let valid_rot = arb_valid_pq_rotation_calldata()
            .new_tree(&mut runner)
            .expect("valid rotation sample")
            .current();
        assert!(decode_pq_rotation_calldata(rot_params, &valid_rot).is_ok());

        let bad_rot = arb_malformed_pq_rotation_calldata()
            .new_tree(&mut runner)
            .expect("malformed rotation sample")
            .current();
        assert!(decode_pq_rotation_calldata(rot_params, &bad_rot).is_err());

        let valid_exp = arb_valid_b_freeze_export_snapshot()
            .new_tree(&mut runner)
            .expect("valid export sample")
            .current();
        assert!(verify_hard_b_freeze_export(export_params, &valid_exp).is_ok());

        let bad_exp = arb_malformed_b_freeze_export_snapshot()
            .new_tree(&mut runner)
            .expect("malformed export sample")
            .current();
        assert!(verify_hard_b_freeze_export(export_params, &bad_exp).is_err());
    }
} // fuzz_regressions_and_proptest_generators_conform
