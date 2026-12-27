//! Unit tests covering closed-set identifiers, constructors, and read-only accessors for [`super`].

use std::collections::BTreeSet;

use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use ipc_port::declaration::{IpcDeclarationError, IpcFrameDirection, IpcIdentifier};
use ipc_port::error::{
    IpcUnconsumedInputs, IpcUnconsumedInputsOverrides, build_ipc_unconsumed_inputs,
};

use crate::declaration::{
    NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER, NAMED_PIPE_INNER_ENTROPY_IDENTIFIER,
    NamedPipeIpcDeclarationError,
};

use super::{
    NamedPipeErrorKind, NamedPipeInnerEntropyErrorParamsOverrides, NamedPipeIpcError,
    NamedPipeIpcErrorCause, NamedPipeIpcErrorConstructorParamsOverrides, NamedPipeOperationKind,
    NamedPipeWin32IoErrorParamsOverrides, build_named_pipe_inner_entropy_error,
    build_named_pipe_ipc_error, build_named_pipe_win32_io_error,
};

/// Covers: XA-01@v2, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE
/// Contract: NamedPipeOperationKind::ALL is ordered strictly ascending under Ord and nonzero wire_code 1..=9 with canonical lowercase snake-case spellings.
/// Arrange: expected (variant, name, wire_code) table across all 9 NamedPipeOperationKind variants and reversed insertion order.
/// Act: collect reversed ALL into a BTreeSet and inspect name() and wire_code() for every variant.
/// Assert: BTreeSet iteration reproduces ALL, adjacent pairs ascend strictly, and every name and nonzero wire_code matches the specification.
#[test]
fn operation_kind_order_names_and_wire_codes() {
    // Arrange
    let expected = [
        (
            NamedPipeOperationKind::CreatePipeInstance,
            "create_pipe_instance",
            1_u8,
        ),
        (
            NamedPipeOperationKind::ConnectClient,
            "connect_client",
            2_u8,
        ),
        (
            NamedPipeOperationKind::VerifyClientAcl,
            "verify_client_acl",
            3_u8,
        ),
        (NamedPipeOperationKind::ReadFrame, "read_frame", 4_u8),
        (NamedPipeOperationKind::WriteFrame, "write_frame", 5_u8),
        (
            NamedPipeOperationKind::ReadTokenFile,
            "read_token_file",
            6_u8,
        ),
        (
            NamedPipeOperationKind::IssuePresenceNonce,
            "issue_presence_nonce",
            7_u8,
        ),
        (
            NamedPipeOperationKind::ConfirmLocalPresence,
            "confirm_local_presence",
            8_u8,
        ),
        (
            NamedPipeOperationKind::ClosePipeInstance,
            "close_pipe_instance",
            9_u8,
        ),
    ];

    // Act
    let reversed: BTreeSet<NamedPipeOperationKind> =
        NamedPipeOperationKind::ALL.into_iter().rev().collect();
    let ordered: Vec<NamedPipeOperationKind> = reversed.into_iter().collect();
    let actual: Vec<(NamedPipeOperationKind, &'static str, u8)> = NamedPipeOperationKind::ALL
        .into_iter()
        .map(|variant| (variant, variant.name(), variant.wire_code()))
        .collect();

    // Assert
    assert_eq!(ordered, NamedPipeOperationKind::ALL.to_vec());
    assert_eq!(actual, expected.to_vec());
    assert!(
        NamedPipeOperationKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code())
    );
    assert!(
        NamedPipeOperationKind::ALL
            .iter()
            .all(|v| v.wire_code() > 0)
    );
} // operation_kind_order_names_and_wire_codes

/// Covers: XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE
/// Contract: NamedPipeErrorKind::ALL is ordered strictly ascending under Ord and nonzero wire_code 1..=9 with canonical lowercase snake-case spellings.
/// Arrange: expected (variant, name, wire_code) table across all 9 NamedPipeErrorKind variants and reversed insertion order.
/// Act: collect reversed ALL into a BTreeSet and inspect name() and wire_code() for every variant.
/// Assert: BTreeSet iteration reproduces ALL, adjacent pairs ascend strictly, and every name and nonzero wire_code matches the specification.
#[test]
fn error_kind_order_names_and_wire_codes() {
    // Arrange
    let expected = [
        (NamedPipeErrorKind::Win32PipeIo, "win32_pipe_io", 1_u8),
        (
            NamedPipeErrorKind::PipeAccessDeniedOrDaclViolation,
            "pipe_access_denied_or_dacl_violation",
            2_u8,
        ),
        (
            NamedPipeErrorKind::RemoteClientRejected,
            "remote_client_rejected",
            3_u8,
        ),
        (
            NamedPipeErrorKind::FirstInstanceSquattingDetected,
            "first_instance_squatting_detected",
            4_u8,
        ),
        (
            NamedPipeErrorKind::TokenFileAccessOrPermissionViolation,
            "token_file_access_or_permission_violation",
            5_u8,
        ),
        (
            NamedPipeErrorKind::FrameEncodingOrBoundaryViolation,
            "frame_encoding_or_boundary_violation",
            6_u8,
        ),
        (
            NamedPipeErrorKind::PipeDeadlineExceeded,
            "pipe_deadline_exceeded",
            7_u8,
        ),
        (
            NamedPipeErrorKind::InnerEntropyFailure,
            "inner_entropy_failure",
            8_u8,
        ),
        (
            NamedPipeErrorKind::DeclarationFailure,
            "declaration_failure",
            9_u8,
        ),
    ];

    // Act
    let reversed: BTreeSet<NamedPipeErrorKind> =
        NamedPipeErrorKind::ALL.into_iter().rev().collect();
    let ordered: Vec<NamedPipeErrorKind> = reversed.into_iter().collect();
    let actual: Vec<(NamedPipeErrorKind, &'static str, u8)> = NamedPipeErrorKind::ALL
        .into_iter()
        .map(|variant| (variant, variant.name(), variant.wire_code()))
        .collect();

    // Assert
    assert_eq!(ordered, NamedPipeErrorKind::ALL.to_vec());
    assert_eq!(actual, expected.to_vec());
    assert!(
        NamedPipeErrorKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code())
    );
    assert!(NamedPipeErrorKind::ALL.iter().all(|v| v.wire_code() > 0));
} // error_kind_order_names_and_wire_codes

/// Covers: XA-01@v2, XA-04, BRANCH-ERROR-NEW, BRANCH-ERROR-WIN32-PIPE-IO, BRANCH-ERROR-FROM-INNER-ENTROPY
/// Contract: NamedPipeIpcError constructors bind member_id to NamedPipe and construct matching Win32PipeIo and InnerEntropyFailure causes without copying wrappers.
/// Arrange: Win32Io overrides for ReadFrame with code 233 and an inner EntropyError with PreEffectFailure disposition.
/// Act: construct errors via build_named_pipe_win32_io_error, build_named_pipe_inner_entropy_error, and build_named_pipe_ipc_error.
/// Assert: constructed errors match whole-error expectations and bind member_id to NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER and entropy_member_id to NAMED_PIPE_INNER_ENTROPY_IDENTIFIER.
#[test]
fn constructors_bind_member_and_inner_entropy_identifiers() {
    // Arrange
    let win32_err = build_named_pipe_win32_io_error(NamedPipeWin32IoErrorParamsOverrides {
        operation: Some(NamedPipeOperationKind::ReadFrame),
        win32_error_code: Some(Some(233)),
        unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
    });
    let expected_win32 = build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
        cause: Some(NamedPipeIpcErrorCause::Win32PipeIo {
            operation: NamedPipeOperationKind::ReadFrame,
            win32_error_code: Some(233),
        }),
        unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
    });
    let inner_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: None,
    });
    let expected_inner_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: None,
    });

    // Act
    let entropy_err = build_named_pipe_inner_entropy_error(
        inner_entropy,
        NamedPipeInnerEntropyErrorParamsOverrides::default(),
    );
    let expected_entropy =
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::InnerEntropyFailure {
                entropy_member_id: NAMED_PIPE_INNER_ENTROPY_IDENTIFIER,
                source: expected_inner_entropy,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                IpcUnconsumedInputsOverrides::default(),
            )),
        });

    // Assert
    assert_eq!(win32_err, expected_win32);
    assert_eq!(
        win32_err.member_id(),
        NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER
    );
    assert_eq!(win32_err.member_id(), IpcIdentifier::NamedPipe);
    assert_eq!(entropy_err, expected_entropy);
    assert_eq!(entropy_err.member_id(), IpcIdentifier::NamedPipe);
    assert_eq!(NAMED_PIPE_INNER_ENTROPY_IDENTIFIER, EntropyIdentifier::Os);
} // constructors_bind_member_and_inner_entropy_identifiers

struct AccessorCase<'a> {
    error: NamedPipeIpcError,
    kind: NamedPipeErrorKind,
    operation: Option<NamedPipeOperationKind>,
    win32_error_code: Option<u32>,
    expect_entropy: bool,
    declaration_error: Option<&'a NamedPipeIpcDeclarationError>,
}

struct InspectedAccessors<'a> {
    member_id: IpcIdentifier,
    kind: NamedPipeErrorKind,
    operation: Option<NamedPipeOperationKind>,
    win32_error_code: Option<u32>,
    inner_entropy_error: Option<&'a EntropyError>,
    declaration_error: Option<&'a NamedPipeIpcDeclarationError>,
    is_declaration_cause: bool,
}

/// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-ERROR-INSPECT-ACCESSORS
/// Contract: inspection accessors return exact kind, cause, operation, win32_error_code, inner_entropy_error, and declaration_error across all 9 cause variants.
/// Arrange: one NamedPipeIpcError for each of the 9 NamedPipeIpcErrorCause variants.
/// Act: evaluate member_id, kind, cause, operation, win32_error_code, inner_entropy_error, and declaration_error on every variant.
/// Assert: every accessor returns the exact expected Some/None value and matching NamedPipeErrorKind.
#[test]
fn inspect_accessors_cover_every_cause_variant() {
    // Arrange
    let decl_err = NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
        declared_bytes: 16,
        min_bytes: 32,
        max_bytes: 64,
    };
    let entropy_err = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::ValueRefusal),
        cause: None,
    });
    let expected_entropy_ref = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::ValueRefusal),
        cause: None,
    });
    let cases = [
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::Win32PipeIo {
                    operation: NamedPipeOperationKind::WriteFrame,
                    win32_error_code: Some(109),
                }),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::Win32PipeIo,
            operation: Some(NamedPipeOperationKind::WriteFrame),
            win32_error_code: Some(109),
            expect_entropy: false,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::PipeAccessDeniedOrDaclViolation {
                    operation: NamedPipeOperationKind::VerifyClientAcl,
                    win32_error_code: Some(5),
                }),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::PipeAccessDeniedOrDaclViolation,
            operation: Some(NamedPipeOperationKind::VerifyClientAcl),
            win32_error_code: Some(5),
            expect_entropy: false,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::RemoteClientRejected {
                    operation: NamedPipeOperationKind::ConnectClient,
                    win32_error_code: Some(5),
                }),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::RemoteClientRejected,
            operation: Some(NamedPipeOperationKind::ConnectClient),
            win32_error_code: Some(5),
            expect_entropy: false,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::FirstInstanceSquattingDetected {
                    win32_error_code: Some(183),
                }),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::FirstInstanceSquattingDetected,
            operation: None,
            win32_error_code: Some(183),
            expect_entropy: false,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(
                    NamedPipeIpcErrorCause::TokenFileAccessOrPermissionViolation {
                        win32_error_code: None,
                    },
                ),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::TokenFileAccessOrPermissionViolation,
            operation: None,
            win32_error_code: None,
            expect_entropy: false,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation {
                    direction: IpcFrameDirection::Inbound,
                    detail: IpcDeclarationError::EmptyFrame,
                }),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::FrameEncodingOrBoundaryViolation,
            operation: None,
            win32_error_code: None,
            expect_entropy: false,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::PipeDeadlineExceeded {
                    operation: NamedPipeOperationKind::ConfirmLocalPresence,
                    deadline_millis: 5_000,
                }),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::PipeDeadlineExceeded,
            operation: Some(NamedPipeOperationKind::ConfirmLocalPresence),
            win32_error_code: None,
            expect_entropy: false,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_inner_entropy_error(
                entropy_err,
                NamedPipeInnerEntropyErrorParamsOverrides::default(),
            ),
            kind: NamedPipeErrorKind::InnerEntropyFailure,
            operation: None,
            win32_error_code: None,
            expect_entropy: true,
            declaration_error: None,
        },
        AccessorCase {
            error: build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::DeclarationFailure(decl_err.clone())),
                unconsumed_inputs: None,
            }),
            kind: NamedPipeErrorKind::DeclarationFailure,
            operation: None,
            win32_error_code: None,
            expect_entropy: false,
            declaration_error: Some(&decl_err),
        },
    ];

    // Act
    let inspected: Vec<InspectedAccessors<'_>> = cases
        .iter()
        .map(|case| InspectedAccessors {
            member_id: case.error.member_id(),
            kind: case.error.kind(),
            operation: case.error.operation(),
            win32_error_code: case.error.win32_error_code(),
            inner_entropy_error: case.error.inner_entropy_error(),
            declaration_error: case.error.declaration_error(),
            is_declaration_cause: matches!(
                case.error.cause(),
                NamedPipeIpcErrorCause::DeclarationFailure(_)
            ),
        })
        .collect();

    // Assert
    for (idx, case) in cases.iter().enumerate() {
        let row = &inspected[idx];
        assert_eq!(row.member_id, IpcIdentifier::NamedPipe);
        assert_eq!(row.kind, case.kind);
        assert_eq!(row.operation, case.operation);
        assert_eq!(row.win32_error_code, case.win32_error_code);
        assert_eq!(
            row.inner_entropy_error,
            if case.expect_entropy {
                Some(&expected_entropy_ref)
            } else {
                None
            }
        );
        assert_eq!(row.declaration_error, case.declaration_error);
        assert_eq!(
            row.is_declaration_cause,
            case.kind == NamedPipeErrorKind::DeclarationFailure
        );
    }
} // inspect_accessors_cover_every_cause_variant
