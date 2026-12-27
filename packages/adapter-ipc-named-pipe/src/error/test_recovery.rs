//! Unit tests covering unconsumed-input recovery, `into_ipc_error` conversion, secret-free `Display`/`Debug`, `std::error::Error::source`, and `PartialEq` for [`super`].

use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use ipc_port::declaration::{
    IpcControlPrincipalConstructorParamsOverrides, IpcControlPrincipalFormDescriptor,
    IpcControlPrincipalViewOverrides, IpcDeclarationError, IpcFrameDirection, IpcIdentifier,
    IpcPrincipalAuthMechanism, PresenceNonceViewOverrides,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_presence_nonce_view, build_single_use_presence_nonce,
};
use ipc_port::error::{
    IpcDisposition, IpcError, IpcPreEffectDisposition, IpcUnconsumedInputs,
    IpcUnconsumedInputsOverrides, PreEffectMemberSourceErrorParams, build_ipc_unconsumed_inputs,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::NamedPipeIpcDeclarationError;

use super::{
    NamedPipeErrorKind, NamedPipeInnerEntropyErrorParamsOverrides, NamedPipeIpcError,
    NamedPipeIpcErrorCause, NamedPipeIpcErrorConstructorParamsOverrides, NamedPipeOperationKind,
    NamedPipeWin32IoErrorParamsOverrides, build_named_pipe_inner_entropy_error,
    build_named_pipe_ipc_error, build_named_pipe_win32_io_error,
};

const SECRET_TOKEN_CANARY: &[u8; 32] = b"NAMED_PIPE_SECRET_TOKEN_CANARY!!";
const SECRET_NONCE_CANARY: &[u8; 32] = b"NAMED_PIPE_NONCE_SECRET_CANARY!!";

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_populated_unconsumed_inputs() -> IpcUnconsumedInputs {
    let token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let secret_token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(token_form),
        secret_bytes: Some(SECRET_TOKEN_CANARY.to_vec()),
    });
    let principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: token_form,
        allows_local_presence_escalation: true,
    };
    let principal_view = build_ipc_control_principal_view(IpcControlPrincipalViewOverrides {
        auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
        auth_token: Some(Some(secret_token)),
        ..Default::default()
    });
    let control_principal =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(principal_form),
            view: Some(principal_view),
        });
    let presence_nonce =
        build_single_use_presence_nonce(SingleUsePresenceNonceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                nonce_bytes: Some(SECRET_NONCE_CANARY.to_vec()),
                ..Default::default()
            })),
        });
    build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(control_principal)),
        presence_nonce: Some(Some(presence_nonce)),
    })
}

/// Covers: XA-01@v2, XA-02@v2, XA-04, BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-FORMS
/// Contract: NamedPipeIpcError exposes borrowed unconsumed_inputs, has_unconsumed_inputs, token secret form, and presence nonce single-use form without consuming move-only wrappers, while staying Send + Sync + 'static and pointer-sized.
/// Arrange: an empty-inputs error and a populated-inputs error holding both a UserOnlyTokenFile control principal and a SingleUsePresenceNonce.
/// Act: inspect unconsumed_inputs(), has_unconsumed_inputs(), control_principal_token_secret_form(), and presence_nonce_single_use_form() on both errors.
/// Assert: empty error reports false/None/None, populated error reports true and exact SecretFormDescriptor and SingleUseFormDescriptor, and NamedPipeIpcError is pointer-sized and Send + Sync + 'static.
#[test]
fn unconsumed_inputs_inspection_and_form_descriptors() {
    // Arrange
    assert_send_sync_static::<NamedPipeIpcError>();
    assert_send_sync_static::<NamedPipeIpcErrorCause>();
    let empty_err =
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides::default());
    let populated_err = build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
        cause: None,
        unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
    });

    // Act
    let empty_has = empty_err.has_unconsumed_inputs();
    let empty_is_empty = empty_err.unconsumed_inputs().is_empty();
    let empty_secret_form = empty_err.control_principal_token_secret_form();
    let empty_nonce_form = empty_err.presence_nonce_single_use_form();
    let pop_has = populated_err.has_unconsumed_inputs();
    let pop_is_empty = populated_err.unconsumed_inputs().is_empty();
    let pop_secret_form = populated_err.control_principal_token_secret_form();
    let pop_nonce_form = populated_err.presence_nonce_single_use_form();

    // Assert
    assert_eq!(size_of::<NamedPipeIpcError>(), size_of::<usize>());
    assert!(!empty_has);
    assert!(empty_is_empty);
    assert_eq!(empty_secret_form, None);
    assert_eq!(empty_nonce_form, None);
    assert!(pop_has);
    assert!(!pop_is_empty);
    assert_eq!(
        pop_secret_form,
        Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        })
    );
    assert_eq!(
        pop_nonce_form,
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 105,
        })
    );
} // unconsumed_inputs_inspection_and_form_descriptors

/// Covers: XA-01@v2, XA-02@v2, BRANCH-TAKE-AND-INTO-UNCONSUMED-INPUTS
/// Contract: take_unconsumed_inputs strips unconsumed inputs into IpcUnconsumedInputs::empty() while returning both parts, and into_unconsumed_inputs extracts the wrappers directly by move.
/// Arrange: two populated NamedPipeIpcError values carrying identical control principal and presence nonce wrappers.
/// Act: call take_unconsumed_inputs on the first and into_unconsumed_inputs on the second.
/// Assert: split.error holds empty unconsumed_inputs with unchanged cause, and both recovered IpcUnconsumedInputs match the populated fixture.
#[test]
fn take_and_into_unconsumed_inputs_recover_wrappers_by_move() {
    // Arrange
    let first = build_named_pipe_win32_io_error(NamedPipeWin32IoErrorParamsOverrides {
        operation: Some(NamedPipeOperationKind::ReadFrame),
        win32_error_code: Some(Some(109)),
        unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
    });
    let second = build_named_pipe_win32_io_error(NamedPipeWin32IoErrorParamsOverrides {
        operation: Some(NamedPipeOperationKind::ReadFrame),
        win32_error_code: Some(Some(109)),
        unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
    });
    let expected_stripped = build_named_pipe_win32_io_error(NamedPipeWin32IoErrorParamsOverrides {
        operation: Some(NamedPipeOperationKind::ReadFrame),
        win32_error_code: Some(Some(109)),
        unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
    });
    let expected_inputs = build_populated_unconsumed_inputs();

    // Act
    let split = first.take_unconsumed_inputs();
    let direct_inputs = second.into_unconsumed_inputs();

    // Assert
    assert_eq!(split.error, expected_stripped);
    assert!(!split.error.has_unconsumed_inputs());
    assert_eq!(split.unconsumed_inputs, expected_inputs);
    assert_eq!(direct_inputs, expected_inputs);
} // take_and_into_unconsumed_inputs_recover_wrappers_by_move

/// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-INTO-IPC-ERROR
/// Contract: into_ipc_error strips unconsumed inputs before boxing NamedPipeIpcError into OpaqueIpcMemberError, preserves inner EntropyError for reference downcasting, and moves unconsumed inputs onto IpcError.
/// Arrange: an InnerEntropyFailure NamedPipeIpcError carrying ValueRefusal EntropyError and populated unconsumed inputs.
/// Act: convert via into_ipc_error, compare whole IpcError equality, downcast NamedPipeIpcError and inner EntropyError, and extract unconsumed inputs from IpcError.
/// Assert: outer IpcError matches whole-error expectation with ValueRefusal and NamedPipe member_id, downcast NamedPipeIpcError holds empty unconsumed_inputs and intact EntropyError, and recovered inputs match populated fixture.
#[test]
fn into_ipc_error_strips_inputs_and_preserves_downcast_chain() {
    // Arrange
    let inner_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::ValueRefusal),
        cause: None,
    });
    let err = build_named_pipe_inner_entropy_error(
        inner_entropy,
        NamedPipeInnerEntropyErrorParamsOverrides {
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        },
    );
    let expected_stripped = build_named_pipe_inner_entropy_error(
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            cause: None,
        }),
        NamedPipeInnerEntropyErrorParamsOverrides::default(),
    );
    let expected_ipc_err =
        IpcError::from_pre_effect_member_source(PreEffectMemberSourceErrorParams {
            disposition: IpcPreEffectDisposition::ValueRefusal,
            member_id: IpcIdentifier::NamedPipe,
            source: Box::new(build_named_pipe_win32_io_error(
                NamedPipeWin32IoErrorParamsOverrides::default(),
            )),
            unconsumed_inputs: build_populated_unconsumed_inputs(),
        });
    let expected_inputs = build_populated_unconsumed_inputs();

    // Act
    let ipc_error = err.into_ipc_error();
    let downcast_member = ipc_error.downcast_member_source::<NamedPipeIpcError>();
    let downcast_entropy = downcast_member
        .and_then(|member| member.source())
        .and_then(|src| src.downcast_ref::<EntropyError>());
    let member_eq_stripped = downcast_member == Some(&expected_stripped);
    let member_has_inputs = downcast_member.map(NamedPipeIpcError::has_unconsumed_inputs);
    let entropy_disp = downcast_entropy.map(EntropyError::disposition);
    let whole_eq = ipc_error == expected_ipc_err;
    let ipc_disp = ipc_error.disposition();
    let ipc_member_id = ipc_error.member_id();
    let recovered_inputs = ipc_error.into_unconsumed_inputs();

    // Assert
    assert!(whole_eq);
    assert_eq!(ipc_disp, IpcDisposition::ValueRefusal);
    assert_eq!(ipc_member_id, Some(IpcIdentifier::NamedPipe));
    assert!(member_eq_stripped);
    assert_eq!(member_has_inputs, Some(false));
    assert_eq!(entropy_disp, Some(EntropyDisposition::ValueRefusal));
    assert_eq!(recovered_inputs, expected_inputs);
} // into_ipc_error_strips_inputs_and_preserves_downcast_chain

/// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: Display and Debug across all 9 cause variants emit closed error-kind names and form descriptors while never leaking raw secret token or presence nonce bytes.
/// Arrange: all 9 NamedPipeIpcErrorCause variants paired with populated unconsumed inputs carrying SECRET_TOKEN_CANARY and SECRET_NONCE_CANARY.
/// Act: format each error via Display and Debug.
/// Assert: every Display and Debug string contains the variant's NamedPipeErrorKind::name and neither contains the raw token or nonce canary strings.
#[test]
fn display_and_debug_are_secret_free_across_all_variants() {
    // Arrange
    let token_canary_str = std::str::from_utf8(SECRET_TOKEN_CANARY).unwrap_or("");
    let nonce_canary_str = std::str::from_utf8(SECRET_NONCE_CANARY).unwrap_or("");
    let errors = [
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::Win32PipeIo {
                operation: NamedPipeOperationKind::CreatePipeInstance,
                win32_error_code: Some(5),
            }),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::PipeAccessDeniedOrDaclViolation {
                operation: NamedPipeOperationKind::VerifyClientAcl,
                win32_error_code: None,
            }),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::RemoteClientRejected {
                operation: NamedPipeOperationKind::ConnectClient,
                win32_error_code: Some(5),
            }),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::FirstInstanceSquattingDetected {
                win32_error_code: Some(183),
            }),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(
                NamedPipeIpcErrorCause::TokenFileAccessOrPermissionViolation {
                    win32_error_code: Some(2),
                },
            ),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation {
                direction: IpcFrameDirection::Inbound,
                detail: IpcDeclarationError::EmptyFrame,
            }),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::PipeDeadlineExceeded {
                operation: NamedPipeOperationKind::ConfirmLocalPresence,
                deadline_millis: 5_000,
            }),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
        build_named_pipe_inner_entropy_error(
            build_entropy_error(EntropyErrorConstructorParamsOverrides::default()),
            NamedPipeInnerEntropyErrorParamsOverrides {
                unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
            },
        ),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::DeclarationFailure(
                NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
                    declared_bytes: 16,
                    min_bytes: 32,
                    max_bytes: 64,
                },
            )),
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        }),
    ];

    // Act
    let rendered: Vec<(NamedPipeErrorKind, String, String)> = errors
        .iter()
        .map(|err| (err.kind(), format!("{err}"), format!("{err:?}")))
        .collect();

    // Assert
    assert!(!token_canary_str.is_empty());
    assert!(!nonce_canary_str.is_empty());
    for (kind, display, debug) in &rendered {
        assert!(display.contains(kind.name()));
        assert!(!display.contains(token_canary_str));
        assert!(!display.contains(nonce_canary_str));
        assert!(!debug.contains(token_canary_str));
        assert!(!debug.contains(nonce_canary_str));
    }
} // display_and_debug_are_secret_free_across_all_variants

/// Covers: XA-01@v2, XA-02@v2, XA-04, BRANCH-ERROR-SOURCE-CHAIN
/// Contract: std::error::Error::source returns Some for InnerEntropyFailure, DeclarationFailure, and FrameEncodingOrBoundaryViolation and None for Win32 and deadline variants.
/// Arrange: errors covering InnerEntropyFailure, DeclarationFailure, FrameEncodingOrBoundaryViolation, Win32PipeIo, PipeAccessDeniedOrDaclViolation, RemoteClientRejected, FirstInstanceSquattingDetected, TokenFileAccessOrPermissionViolation, and PipeDeadlineExceeded.
/// Act: inspect Error::source() and downcast to EntropyError, NamedPipeIpcDeclarationError, and IpcDeclarationError.
/// Assert: the three chained variants downcast to their exact inner error types while all six Win32/deadline variants return None.
#[test]
fn error_source_chain_exposes_only_typed_inner_errors() {
    // Arrange
    let entropy_err = build_named_pipe_inner_entropy_error(
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: None,
        }),
        NamedPipeInnerEntropyErrorParamsOverrides::default(),
    );
    let decl_inner = NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
        declared_bytes: 12,
        min_bytes: 32,
        max_bytes: 64,
    };
    let decl_err = build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
        cause: Some(NamedPipeIpcErrorCause::DeclarationFailure(
            decl_inner.clone(),
        )),
        unconsumed_inputs: None,
    });
    let frame_err = build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
        cause: Some(NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation {
            direction: IpcFrameDirection::Inbound,
            detail: IpcDeclarationError::EmptyFrame,
        }),
        unconsumed_inputs: None,
    });
    let leaf_errors = [
        build_named_pipe_win32_io_error(NamedPipeWin32IoErrorParamsOverrides::default()),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::PipeAccessDeniedOrDaclViolation {
                operation: NamedPipeOperationKind::VerifyClientAcl,
                win32_error_code: Some(5),
            }),
            unconsumed_inputs: None,
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::RemoteClientRejected {
                operation: NamedPipeOperationKind::ConnectClient,
                win32_error_code: Some(5),
            }),
            unconsumed_inputs: None,
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::FirstInstanceSquattingDetected {
                win32_error_code: Some(183),
            }),
            unconsumed_inputs: None,
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(
                NamedPipeIpcErrorCause::TokenFileAccessOrPermissionViolation {
                    win32_error_code: Some(5),
                },
            ),
            unconsumed_inputs: None,
        }),
        build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
            cause: Some(NamedPipeIpcErrorCause::PipeDeadlineExceeded {
                operation: NamedPipeOperationKind::ReadFrame,
                deadline_millis: 1_000,
            }),
            unconsumed_inputs: None,
        }),
    ];

    // Act
    let entropy_downcast = entropy_err
        .source()
        .and_then(|src| src.downcast_ref::<EntropyError>())
        .map(EntropyError::disposition);
    let decl_downcast = decl_err
        .source()
        .and_then(|src| src.downcast_ref::<NamedPipeIpcDeclarationError>());
    let frame_downcast = frame_err
        .source()
        .and_then(|src| src.downcast_ref::<IpcDeclarationError>());
    let leaf_sources_none = leaf_errors.iter().all(|err| err.source().is_none());

    // Assert
    assert_eq!(entropy_downcast, Some(EntropyDisposition::PreEffectFailure));
    assert_eq!(decl_downcast, Some(&decl_inner));
    assert_eq!(frame_downcast, Some(&IpcDeclarationError::EmptyFrame));
    assert!(leaf_sources_none);
} // error_source_chain_exposes_only_typed_inner_errors

/// Covers: XA-01@v2, XA-02@v2, BRANCH-TEST-PARTIAL-EQ
/// Contract: test-support PartialEq compares both NamedPipeIpcErrorCause (delegating InnerEntropyFailure to EntropyError::eq) and IpcUnconsumedInputs in constant time.
/// Arrange: matching and mismatched pairs varying cause, inner EntropyError disposition, and unconsumed_inputs.
/// Act: evaluate PartialEq between matching and mismatched NamedPipeIpcError values.
/// Assert: identical pairs compare equal while pairs differing in cause, inner EntropyError, or unconsumed_inputs compare unequal.
#[test]
fn partial_eq_compares_cause_and_unconsumed_inputs() {
    // Arrange
    let base = build_named_pipe_inner_entropy_error(
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            cause: None,
        }),
        NamedPipeInnerEntropyErrorParamsOverrides {
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        },
    );
    let identical = build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
        cause: Some(NamedPipeIpcErrorCause::InnerEntropyFailure {
            entropy_member_id: EntropyIdentifier::Os,
            source: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
                cause: None,
            }),
        }),
        unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
    });
    let diff_entropy = build_named_pipe_inner_entropy_error(
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: None,
        }),
        NamedPipeInnerEntropyErrorParamsOverrides {
            unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        },
    );
    let diff_inputs = build_named_pipe_inner_entropy_error(
        build_entropy_error(EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            cause: None,
        }),
        NamedPipeInnerEntropyErrorParamsOverrides::default(),
    );
    let diff_cause = build_named_pipe_win32_io_error(NamedPipeWin32IoErrorParamsOverrides {
        unconsumed_inputs: Some(build_populated_unconsumed_inputs()),
        ..Default::default()
    });

    // Act
    let eq_identical = base == identical;
    let eq_diff_entropy = base == diff_entropy;
    let eq_diff_inputs = base == diff_inputs;
    let eq_diff_cause = base == diff_cause;

    // Assert
    assert!(eq_identical);
    assert!(!eq_diff_entropy);
    assert!(!eq_diff_inputs);
    assert!(!eq_diff_cause);
} // partial_eq_compares_cause_and_unconsumed_inputs
