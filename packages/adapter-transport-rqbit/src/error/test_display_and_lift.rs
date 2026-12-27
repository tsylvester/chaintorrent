//! Unit tests for `RqbitTransportError` accessors, `into_transport_error` lift and downcast,
//! `std::error::Error::source` traversal, secret-free `Display`, and `Send + Sync + 'static`
//! conformance in [`super`].

use std::error::Error;

use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, build_hashing_error,
};
use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
use transport_port::error::{
    TransportDisposition, TransportResumableWindowProgressConstructorParamsOverrides,
    build_transport_resumable_window_progress,
};

use crate::declaration::RqbitTransportDeclarationError;

use super::{
    RqbitClockErrorParamsOverrides, RqbitDeclarationErrorParamsOverrides, RqbitEngineFaultKind,
    RqbitEngineFaultParamsOverrides, RqbitErrorDomain, RqbitFailureCategory,
    RqbitHashingErrorParamsOverrides, RqbitTransferInterruptionParamsOverrides,
    RqbitTransportError, RqbitTransportErrorValidationError, RqbitVerificationDefectKind,
    RqbitVerificationDefectParamsOverrides, build_rqbit_clock_error_params,
    build_rqbit_declaration_error_params, build_rqbit_engine_fault_params,
    build_rqbit_hashing_error_params, build_rqbit_transfer_interruption_params,
    build_rqbit_transport_error, build_rqbit_verification_defect_params,
};

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, BRANCH-ERR-INSPECT-METADATA-AND-INNER-SOURCES, BRANCH-ERR-STD-ERROR-SOURCE-WRAPPED, BRANCH-ERR-STD-ERROR-SOURCE-LOCAL-NONE
/// Contract: accessors project inner Declaration/Hashing/Clock/resumable_progress on matching arms and None on all others, while Error::source returns Some for wrapped upstream errors and None for local causes.
/// Arrange: all six RqbitTransportError cause variants built with typed constructors.
/// Act: query declaration_error, hashing_error, clock_error, resumable_progress, cause, and Error::source on each variant.
/// Assert: each accessor returns Some only on its owning variant, Error::source downcasts to the intact upstream error on Declaration/Hashing/Clock and returns None on Verification/Engine/Interruption.
#[test]
fn accessors_and_std_error_source_preserve_upstream_causes_and_local_boundaries() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<RqbitTransportError>();
    assert_send_sync_static::<RqbitTransportErrorValidationError>();

    let expected_progress = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides::default(),
    );
    let decl_err = RqbitTransportError::from_declaration_error(
        build_rqbit_declaration_error_params(RqbitDeclarationErrorParamsOverrides::default()),
    );
    let hash_err = RqbitTransportError::from_hashing_error(build_rqbit_hashing_error_params(
        RqbitHashingErrorParamsOverrides::default(),
    ));
    let clock_err = RqbitTransportError::from_clock_error(build_rqbit_clock_error_params(
        RqbitClockErrorParamsOverrides::default(),
    ));
    let verif_err = RqbitTransportError::from_verification_defect(
        build_rqbit_verification_defect_params(RqbitVerificationDefectParamsOverrides::default()),
    );
    let engine_err = RqbitTransportError::from_engine_fault(build_rqbit_engine_fault_params(
        RqbitEngineFaultParamsOverrides::default(),
    ));
    let interrupt_err = RqbitTransportError::from_transfer_interruption(
        build_rqbit_transfer_interruption_params(RqbitTransferInterruptionParamsOverrides {
            progress: Some(expected_progress),
            ..Default::default()
        }),
    );

    // Act
    let decl_std_source = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<RqbitTransportDeclarationError>());
    let hash_std_source = hash_err
        .source()
        .and_then(|s| s.downcast_ref::<HashingError>());
    let clock_std_source = clock_err
        .source()
        .and_then(|s| s.downcast_ref::<ClockError>());

    // Assert
    assert_eq!(
        decl_err.declaration_error(),
        Some(&RqbitTransportDeclarationError::HolderScopeWidening)
    );
    assert_eq!(decl_err.hashing_error(), None);
    assert_eq!(decl_err.clock_error(), None);
    assert_eq!(decl_err.resumable_progress(), None);
    assert_eq!(
        decl_std_source,
        Some(&RqbitTransportDeclarationError::HolderScopeWidening)
    );

    assert_eq!(hash_err.declaration_error(), None);
    assert_eq!(
        hash_err.hashing_error(),
        Some(&build_hashing_error(
            HashingErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(hash_err.clock_error(), None);
    assert_eq!(hash_err.resumable_progress(), None);
    assert_eq!(
        hash_std_source,
        Some(&build_hashing_error(
            HashingErrorConstructorParamsOverrides::default()
        ))
    );

    assert_eq!(clock_err.declaration_error(), None);
    assert_eq!(clock_err.hashing_error(), None);
    assert_eq!(
        clock_err.clock_error(),
        Some(&build_clock_error(
            ClockErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(clock_err.resumable_progress(), None);
    assert_eq!(
        clock_std_source,
        Some(&build_clock_error(
            ClockErrorConstructorParamsOverrides::default()
        ))
    );

    assert_eq!(verif_err.declaration_error(), None);
    assert_eq!(verif_err.hashing_error(), None);
    assert_eq!(verif_err.clock_error(), None);
    assert_eq!(verif_err.resumable_progress(), None);
    assert!(verif_err.source().is_none());

    assert_eq!(engine_err.declaration_error(), None);
    assert_eq!(engine_err.hashing_error(), None);
    assert_eq!(engine_err.clock_error(), None);
    assert_eq!(engine_err.resumable_progress(), None);
    assert!(engine_err.source().is_none());

    assert_eq!(interrupt_err.declaration_error(), None);
    assert_eq!(interrupt_err.hashing_error(), None);
    assert_eq!(interrupt_err.clock_error(), None);
    assert_eq!(interrupt_err.resumable_progress(), Some(expected_progress));
    assert!(interrupt_err.source().is_none());
    assert_eq!(
        interrupt_err.cause().category(),
        RqbitFailureCategory::TransferInterruption
    );
}

/// Covers: SW-01@v3, SW-06@v2, XA-04@v4, BRANCH-ERR-INTO-TRANSPORT-ERROR
/// Contract: RqbitTransportError::into_transport_error lifts self unchanged into TransportError under TransportIdentifier::Rqbit, preserving disposition and operation_kind and allowing typed downcast_member_source_ref recovery.
/// Arrange: an RqbitTransportError built with build_rqbit_transport_error and an identical expected copy.
/// Act: lift into TransportError via into_transport_error and downcast via downcast_member_source_ref::<RqbitTransportError>().
/// Assert: member_identifier is Some(TransportIdentifier::Rqbit), disposition/operation_kind match, idempotency_key is None, and downcast_member_source_ref recovers the exact RqbitTransportError.
#[test]
fn into_transport_error_lifts_and_downcasts_unchanged() {
    // Arrange
    let err = build_rqbit_transport_error(Default::default());
    let expected = build_rqbit_transport_error(Default::default());

    // Act
    let lifted = err.into_transport_error();
    let recovered = lifted.downcast_member_source_ref::<RqbitTransportError>();

    // Assert
    assert_eq!(lifted.member_identifier(), Some(TransportIdentifier::Rqbit));
    assert_eq!(lifted.disposition(), expected.disposition());
    assert_eq!(lifted.operation_kind(), expected.operation_kind());
    assert_eq!(lifted.idempotency_key(), None);
    assert_eq!(recovered, Some(&expected));
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, BRANCH-ERR-DISPLAY-SECRET-FREE, BRANCH-ERR-STD-ERROR-SOURCE-LOCAL-NONE
/// Contract: Display across all RqbitTransportError cause variants and all RqbitTransportErrorValidationError variants renders canonical identifier spellings with zero secret bytes and zero bypass suggestions, and validation errors return None from Error::source.
/// Arrange: all six RqbitTransportError cause variants (including Verification with Some and None piece index) and all six RqbitTransportErrorValidationError variants.
/// Act: format every error via Display and inspect Error::source on every validation error.
/// Assert: every formatted message contains its expected canonical spellings and non-secret metadata, and every validation error reports None for Error::source.
#[test]
fn display_is_secret_free_and_validation_errors_have_no_source() {
    // Arrange
    let transport_errors = [
        (
            RqbitTransportError::from_declaration_error(build_rqbit_declaration_error_params(
                RqbitDeclarationErrorParamsOverrides::default(),
            )),
            "declaration_refusal",
            "reconcile_declaration",
        ),
        (
            RqbitTransportError::from_hashing_error(build_rqbit_hashing_error_params(
                RqbitHashingErrorParamsOverrides::default(),
            )),
            "hashing_failure",
            "discard_unverified_piece",
        ),
        (
            RqbitTransportError::from_clock_error(build_rqbit_clock_error_params(
                RqbitClockErrorParamsOverrides::default(),
            )),
            "clock_fault",
            "inspect_clock_service",
        ),
        (
            RqbitTransportError::from_verification_defect(build_rqbit_verification_defect_params(
                RqbitVerificationDefectParamsOverrides {
                    defect: Some(RqbitVerificationDefectKind::MerkleProofMismatch),
                    offending_piece_index: Some(Some(3_u64)),
                    ..Default::default()
                },
            )),
            "merkle_proof_mismatch",
            "piece 3",
        ),
        (
            RqbitTransportError::from_verification_defect(build_rqbit_verification_defect_params(
                RqbitVerificationDefectParamsOverrides {
                    defect: Some(RqbitVerificationDefectKind::EmptyLeafLengthInvalid),
                    offending_piece_index: Some(None),
                    ..Default::default()
                },
            )),
            "empty_leaf_length_invalid",
            "empty_object_root_leaf",
        ),
        (
            RqbitTransportError::from_engine_fault(build_rqbit_engine_fault_params(
                RqbitEngineFaultParamsOverrides {
                    fault: Some(RqbitEngineFaultKind::BindPortRefused),
                    ..Default::default()
                },
            )),
            "bind_port_refused",
            "restart_transport_session",
        ),
        (
            RqbitTransportError::from_transfer_interruption(
                build_rqbit_transfer_interruption_params(
                    RqbitTransferInterruptionParamsOverrides::default(),
                ),
            ),
            "transfer_interruption",
            "peer_disconnected",
        ),
    ];

    let validation_errors = [
        (
            RqbitTransportErrorValidationError::UnrecognizedName {
                domain: RqbitErrorDomain::Recovery,
                unrecognized_name: String::from("bad_action"),
            },
            "recovery",
        ),
        (
            RqbitTransportErrorValidationError::InvalidWireCode {
                domain: RqbitErrorDomain::EngineFault,
                wire_code: 0_u8,
            },
            "engine_fault",
        ),
        (
            RqbitTransportErrorValidationError::BlankEngineMessage,
            "blank",
        ),
        (
            RqbitTransportErrorValidationError::OversizedDiagnostic {
                max_bytes: 512,
                actual_bytes: 600,
            },
            "512",
        ),
        (
            RqbitTransportErrorValidationError::NonNetworkInterruption {
                operation_kind: TransportOperationKind::TranslateRootToLocator,
            },
            "translate_root_to_locator",
        ),
        (
            RqbitTransportErrorValidationError::IncompatibleDisposition {
                category: RqbitFailureCategory::MerkleVerification,
                disposition: TransportDisposition::PreEffectFailure,
            },
            "merkle_verification",
        ),
    ];

    // Act
    let rendered_transport: Vec<_> = transport_errors
        .iter()
        .map(|(err, expected_a, expected_b)| {
            (
                err.to_string(),
                err.disposition().name(),
                *expected_a,
                *expected_b,
            )
        })
        .collect();
    let rendered_validation: Vec<_> = validation_errors
        .iter()
        .map(|(err, expected_token)| (err.to_string(), err.source().is_none(), *expected_token))
        .collect();

    // Assert
    for (rendered, disposition_name, expected_a, expected_b) in rendered_transport {
        assert!(rendered.contains(expected_a));
        assert!(rendered.contains(expected_b));
        assert!(rendered.contains(disposition_name));
    }
    for (rendered, source_is_none, expected_token) in rendered_validation {
        assert!(rendered.contains(expected_token));
        assert!(source_is_none);
    }
}
