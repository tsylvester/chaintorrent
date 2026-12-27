//! Unit tests for closed error identifiers, `into_port_reason`, canonical ordering, and
//! [`RqbitEngineDiagnosticSummary`] in [`super`].

use std::collections::BTreeSet;

use transport_port::error::TransportPieceVerificationFailureReason;

use super::{
    MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES, RqbitEngineDiagnosticSummary,
    RqbitEngineDiagnosticSummaryParams, RqbitEngineFaultKind, RqbitErrorDomain,
    RqbitFailureCategory, RqbitRecoveryAction, RqbitTransportErrorValidationError,
    RqbitVerificationDefectKind,
};

/// Covers: XA-04@v4, SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-ERR-IDENTIFIER-SPELLING, BRANCH-ERR-IDENTIFIER-WIRE-CODE, BRANCH-ERR-IDENTIFIER-ADMIT-NAME, BRANCH-ERR-IDENTIFIER-REFUSE-NAME, BRANCH-ERR-IDENTIFIER-ADMIT-WIRE-CODE, BRANCH-ERR-IDENTIFIER-REFUSE-WIRE-CODE, BRANCH-ERR-CLOSED-SET-ORDER
/// Contract: every closed error identifier projects distinct canonical spellings and strictly ascending nonzero wire codes 1..=N, round-trips try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and fails closed with exact validation errors on unknown names and wire codes.
/// Arrange: ALL slices for all five closed error identifier enums plus unknown name and zero/out-of-range wire code probes.
/// Act: inspect ALL ordering, spellings, wire codes, and valid/invalid name and wire-code admissions across all five enums.
/// Assert: all valid variants round-trip identically in ascending Ord/BTreeSet order and all invalid probes return exact UnrecognizedName or InvalidWireCode errors.
#[test]
fn closed_error_identifiers_spellings_wire_codes_ordering_and_admissions() {
    // Arrange
    let domain_expected = [
        (RqbitErrorDomain::Domain, "domain", 1_u8),
        (RqbitErrorDomain::Category, "category", 2_u8),
        (RqbitErrorDomain::Recovery, "recovery", 3_u8),
        (RqbitErrorDomain::EngineFault, "engine_fault", 4_u8),
        (
            RqbitErrorDomain::VerificationDefect,
            "verification_defect",
            5_u8,
        ),
    ];
    let category_expected = [
        (
            RqbitFailureCategory::DeclarationRefusal,
            "declaration_refusal",
            1_u8,
        ),
        (
            RqbitFailureCategory::HashingFailure,
            "hashing_failure",
            2_u8,
        ),
        (RqbitFailureCategory::ClockFault, "clock_fault", 3_u8),
        (
            RqbitFailureCategory::MerkleVerification,
            "merkle_verification",
            4_u8,
        ),
        (
            RqbitFailureCategory::EngineOperation,
            "engine_operation",
            5_u8,
        ),
        (
            RqbitFailureCategory::TransferInterruption,
            "transfer_interruption",
            6_u8,
        ),
    ];
    let recovery_expected = [
        (
            RqbitRecoveryAction::ReconcileDeclaration,
            "reconcile_declaration",
            1_u8,
        ),
        (
            RqbitRecoveryAction::ResumeMissingWindow,
            "resume_missing_window",
            2_u8,
        ),
        (
            RqbitRecoveryAction::RefreshPeerCandidates,
            "refresh_peer_candidates",
            3_u8,
        ),
        (
            RqbitRecoveryAction::DiscardUnverifiedPiece,
            "discard_unverified_piece",
            4_u8,
        ),
        (
            RqbitRecoveryAction::InspectClockService,
            "inspect_clock_service",
            5_u8,
        ),
        (
            RqbitRecoveryAction::RestartTransportSession,
            "restart_transport_session",
            6_u8,
        ),
    ];
    let fault_expected = [
        (
            RqbitEngineFaultKind::SessionUnavailable,
            "session_unavailable",
            1_u8,
        ),
        (
            RqbitEngineFaultKind::BindPortRefused,
            "bind_port_refused",
            2_u8,
        ),
        (
            RqbitEngineFaultKind::TorrentMetadataInvalid,
            "torrent_metadata_invalid",
            3_u8,
        ),
        (
            RqbitEngineFaultKind::PeerEncryptionRequired,
            "peer_encryption_required",
            4_u8,
        ),
        (
            RqbitEngineFaultKind::StorageIoBlocked,
            "storage_io_blocked",
            5_u8,
        ),
        (
            RqbitEngineFaultKind::RuntimeTrapContained,
            "runtime_trap_contained",
            6_u8,
        ),
    ];
    let defect_expected = [
        (
            RqbitVerificationDefectKind::MerkleProofMismatch,
            "merkle_proof_mismatch",
            1_u8,
        ),
        (
            RqbitVerificationDefectKind::EmptyLeafLengthInvalid,
            "empty_leaf_length_invalid",
            2_u8,
        ),
        (
            RqbitVerificationDefectKind::PieceSpanDivergence,
            "piece_span_divergence",
            3_u8,
        ),
        (
            RqbitVerificationDefectKind::OutboardHeaderDisagreement,
            "outboard_header_disagreement",
            4_u8,
        ),
        (
            RqbitVerificationDefectKind::SchemeAlignmentBroken,
            "scheme_alignment_broken",
            5_u8,
        ),
    ];

    // Act
    let domain_projected: Vec<_> = RqbitErrorDomain::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();
    let category_projected: Vec<_> = RqbitFailureCategory::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();
    let recovery_projected: Vec<_> = RqbitRecoveryAction::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();
    let fault_projected: Vec<_> = RqbitEngineFaultKind::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();
    let defect_projected: Vec<_> = RqbitVerificationDefectKind::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();

    let domain_set: BTreeSet<_> = RqbitErrorDomain::ALL.iter().copied().collect();
    let category_set: BTreeSet<_> = RqbitFailureCategory::ALL.iter().copied().collect();
    let recovery_set: BTreeSet<_> = RqbitRecoveryAction::ALL.iter().copied().collect();
    let fault_set: BTreeSet<_> = RqbitEngineFaultKind::ALL.iter().copied().collect();
    let defect_set: BTreeSet<_> = RqbitVerificationDefectKind::ALL.iter().copied().collect();

    // Assert
    assert_eq!(domain_projected, domain_expected);
    assert_eq!(category_projected, category_expected);
    assert_eq!(recovery_projected, recovery_expected);
    assert_eq!(fault_projected, fault_expected);
    assert_eq!(defect_projected, defect_expected);

    assert_eq!(
        domain_set.into_iter().collect::<Vec<_>>(),
        RqbitErrorDomain::ALL
    );
    assert_eq!(
        category_set.into_iter().collect::<Vec<_>>(),
        RqbitFailureCategory::ALL
    );
    assert_eq!(
        recovery_set.into_iter().collect::<Vec<_>>(),
        RqbitRecoveryAction::ALL
    );
    assert_eq!(
        fault_set.into_iter().collect::<Vec<_>>(),
        RqbitEngineFaultKind::ALL
    );
    assert_eq!(
        defect_set.into_iter().collect::<Vec<_>>(),
        RqbitVerificationDefectKind::ALL
    );

    for &(variant, name, code) in &domain_expected {
        assert_eq!(RqbitErrorDomain::try_from_name(name), Ok(variant));
        assert_eq!(RqbitErrorDomain::try_from(name), Ok(variant));
        assert_eq!(RqbitErrorDomain::try_from_wire_code(code), Ok(variant));
        assert_eq!(RqbitErrorDomain::try_from(code), Ok(variant));
    }
    for &(variant, name, code) in &category_expected {
        assert_eq!(RqbitFailureCategory::try_from_name(name), Ok(variant));
        assert_eq!(RqbitFailureCategory::try_from(name), Ok(variant));
        assert_eq!(RqbitFailureCategory::try_from_wire_code(code), Ok(variant));
        assert_eq!(RqbitFailureCategory::try_from(code), Ok(variant));
    }
    for &(variant, name, code) in &recovery_expected {
        assert_eq!(RqbitRecoveryAction::try_from_name(name), Ok(variant));
        assert_eq!(RqbitRecoveryAction::try_from(name), Ok(variant));
        assert_eq!(RqbitRecoveryAction::try_from_wire_code(code), Ok(variant));
        assert_eq!(RqbitRecoveryAction::try_from(code), Ok(variant));
    }
    for &(variant, name, code) in &fault_expected {
        assert_eq!(RqbitEngineFaultKind::try_from_name(name), Ok(variant));
        assert_eq!(RqbitEngineFaultKind::try_from(name), Ok(variant));
        assert_eq!(RqbitEngineFaultKind::try_from_wire_code(code), Ok(variant));
        assert_eq!(RqbitEngineFaultKind::try_from(code), Ok(variant));
    }
    for &(variant, name, code) in &defect_expected {
        assert_eq!(
            RqbitVerificationDefectKind::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(RqbitVerificationDefectKind::try_from(name), Ok(variant));
        assert_eq!(
            RqbitVerificationDefectKind::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(RqbitVerificationDefectKind::try_from(code), Ok(variant));
    }

    assert_eq!(
        RqbitErrorDomain::try_from_name("unknown_domain"),
        Err(RqbitTransportErrorValidationError::UnrecognizedName {
            domain: RqbitErrorDomain::Domain,
            unrecognized_name: String::from("unknown_domain"),
        })
    );
    assert_eq!(
        RqbitErrorDomain::try_from_wire_code(0_u8),
        Err(RqbitTransportErrorValidationError::InvalidWireCode {
            domain: RqbitErrorDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        RqbitFailureCategory::try_from("unknown_cat"),
        Err(RqbitTransportErrorValidationError::UnrecognizedName {
            domain: RqbitErrorDomain::Category,
            unrecognized_name: String::from("unknown_cat"),
        })
    );
    assert_eq!(
        RqbitFailureCategory::try_from(99_u8),
        Err(RqbitTransportErrorValidationError::InvalidWireCode {
            domain: RqbitErrorDomain::Category,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        RqbitRecoveryAction::try_from_name("bypass_verify"),
        Err(RqbitTransportErrorValidationError::UnrecognizedName {
            domain: RqbitErrorDomain::Recovery,
            unrecognized_name: String::from("bypass_verify"),
        })
    );
    assert_eq!(
        RqbitRecoveryAction::try_from_wire_code(0_u8),
        Err(RqbitTransportErrorValidationError::InvalidWireCode {
            domain: RqbitErrorDomain::Recovery,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        RqbitEngineFaultKind::try_from_name("vendor_panic"),
        Err(RqbitTransportErrorValidationError::UnrecognizedName {
            domain: RqbitErrorDomain::EngineFault,
            unrecognized_name: String::from("vendor_panic"),
        })
    );
    assert_eq!(
        RqbitEngineFaultKind::try_from_wire_code(7_u8),
        Err(RqbitTransportErrorValidationError::InvalidWireCode {
            domain: RqbitErrorDomain::EngineFault,
            wire_code: 7_u8,
        })
    );
    assert_eq!(
        RqbitVerificationDefectKind::try_from_name("sha1_only"),
        Err(RqbitTransportErrorValidationError::UnrecognizedName {
            domain: RqbitErrorDomain::VerificationDefect,
            unrecognized_name: String::from("sha1_only"),
        })
    );
    assert_eq!(
        RqbitVerificationDefectKind::try_from_wire_code(0_u8),
        Err(RqbitTransportErrorValidationError::InvalidWireCode {
            domain: RqbitErrorDomain::VerificationDefect,
            wire_code: 0_u8,
        })
    );
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-ERR-VERIFICATION-DEFECT-PORT-REASON
/// Contract: RqbitVerificationDefectKind::into_port_reason maps all five defect variants onto the exact TransportPieceVerificationFailureReason values.
/// Arrange: all five RqbitVerificationDefectKind variants.
/// Act: project each variant via into_port_reason.
/// Assert: each defect maps to its documented transport_port::error verification failure reason.
#[test]
fn verification_defect_projects_onto_port_failure_reason() {
    // Arrange
    let defects = RqbitVerificationDefectKind::ALL;

    // Act
    let projected: Vec<_> = defects.iter().map(|&d| (d, d.into_port_reason())).collect();

    // Assert
    assert_eq!(
        projected,
        vec![
            (
                RqbitVerificationDefectKind::MerkleProofMismatch,
                TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
            ),
            (
                RqbitVerificationDefectKind::EmptyLeafLengthInvalid,
                TransportPieceVerificationFailureReason::FinalLeafByteLengthMismatch,
            ),
            (
                RqbitVerificationDefectKind::PieceSpanDivergence,
                TransportPieceVerificationFailureReason::PieceSpanCoverageMismatch,
            ),
            (
                RqbitVerificationDefectKind::OutboardHeaderDisagreement,
                TransportPieceVerificationFailureReason::ObjectRootOrExtentDisagreement,
            ),
            (
                RqbitVerificationDefectKind::SchemeAlignmentBroken,
                TransportPieceVerificationFailureReason::ObjectRootOrExtentDisagreement,
            ),
        ]
    );
}

/// Covers: XA-04@v4, BRANCH-ENGINE-SUMMARY-BLANK-REFUSED, BRANCH-ENGINE-SUMMARY-OVERSIZED-REFUSED, BRANCH-ENGINE-SUMMARY-ADMITTED, BRANCH-ERR-CLOSED-SET-ORDER
/// Contract: RqbitEngineDiagnosticSummary::try_new refuses blank and oversized inputs with exact validation errors, trims and admits bounded non-empty inputs, and from_static_fault produces fault.name() deterministically ordered by UTF-8 text.
/// Arrange: blank/whitespace strings, a 513-byte string, a padded 512-byte string, and two static faults.
/// Act: construct summaries via try_new and from_static_fault and sort them in a BTreeSet.
/// Assert: blank returns BlankEngineMessage, 513-byte returns OversizedDiagnostic { max_bytes: 512, actual_bytes: 513 }, 512-byte padded trims cleanly, and static faults order by text.
#[test]
fn engine_diagnostic_summary_bounds_static_fault_and_ordering() {
    // Arrange
    let exact_max = "a".repeat(MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES);
    let padded_exact_max = format!("  {exact_max}\t\n");
    let oversized = "b".repeat(MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES + 1);

    // Act
    let empty_err = RqbitEngineDiagnosticSummary::try_new(RqbitEngineDiagnosticSummaryParams {
        raw_summary: "",
    });
    let whitespace_err =
        RqbitEngineDiagnosticSummary::try_new(RqbitEngineDiagnosticSummaryParams {
            raw_summary: "   \n\t  ",
        });
    let oversized_err = RqbitEngineDiagnosticSummary::try_new(RqbitEngineDiagnosticSummaryParams {
        raw_summary: &oversized,
    });
    let admitted_max = RqbitEngineDiagnosticSummary::try_new(RqbitEngineDiagnosticSummaryParams {
        raw_summary: &padded_exact_max,
    });
    let static_bind =
        RqbitEngineDiagnosticSummary::from_static_fault(RqbitEngineFaultKind::BindPortRefused);
    let static_session =
        RqbitEngineDiagnosticSummary::from_static_fault(RqbitEngineFaultKind::SessionUnavailable);
    let ordered: Vec<_> = BTreeSet::from([static_session.clone(), static_bind.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        empty_err,
        Err(RqbitTransportErrorValidationError::BlankEngineMessage)
    );
    assert_eq!(
        whitespace_err,
        Err(RqbitTransportErrorValidationError::BlankEngineMessage)
    );
    assert_eq!(
        oversized_err,
        Err(RqbitTransportErrorValidationError::OversizedDiagnostic {
            max_bytes: MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES,
            actual_bytes: MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES + 1,
        })
    );
    assert_eq!(
        admitted_max
            .as_ref()
            .map(RqbitEngineDiagnosticSummary::as_str),
        Ok(exact_max.as_str())
    );
    assert_eq!(static_bind.as_str(), "bind_port_refused");
    assert_eq!(static_session.as_str(), "session_unavailable");
    assert_eq!(ordered, vec![static_bind, static_session]);
}
