//! Unit tests for [`super::UnixSocketIpcError`] construction, inspection, unconsumed-input recovery, [`ipc_port::error::IpcError`] conversion, secret-free formatting, `std::error::Error::source`, and test equality.

use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides,
    EntropyMemberSourceParams, build_entropy_error,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcDeclarationError, IpcFrameDirection, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, IpcSupplyChainThreatKind, PresenceNonceViewOverrides,
    SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParamsOverrides,
    build_ipc_control_principal_product, build_presence_nonce_view,
    build_single_use_presence_nonce,
};
use ipc_port::error::{
    IpcDisposition, IpcFailedCapability, IpcPreEffectDisposition, IpcRecoveryAction,
    IpcUnconsumedInputs, IpcUnconsumedInputsOverrides, PreEffectMemberSourceErrorParamsOverrides,
    build_ipc_unconsumed_inputs, build_pre_effect_member_source_ipc_error,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_principal_id,
};

use crate::declaration::{UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER, UNIX_SOCKET_IPC_IDENTIFIER};

use super::{
    InnerEntropyErrorParams, InnerEntropyErrorParamsOverrides, UnixSocketIpcCauseKind,
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
    UnixSocketIpcErrorConstructorParamsOverrides, UnixSocketIpcErrorParts,
    UnixSocketIpcErrorPartsOverrides, UnixSocketOperation, UnixSocketOsFailureKind,
    build_inner_entropy_error_params, build_inner_entropy_unix_socket_ipc_error,
    build_unix_socket_ipc_error, build_unix_socket_ipc_error_constructor_params,
    build_unix_socket_ipc_error_parts,
};

const SENTINEL_SECRET_BYTES: &[u8; 32] = b"TOP_SECRET_CONTROL_TOKEN_9876543";
const SENTINEL_NONCE_BYTES: &[u8; 32] = b"SINGLE_USE_PRESENCE_NONCE_123456";

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_token_file_control_principal(
    secret_bytes: &[u8],
) -> (IpcControlPrincipalProduct, SecretFormDescriptor) {
    let token_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_bytes.len(),
    };
    let form_descriptor = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form,
        allows_local_presence_escalation: true,
    };
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides::default()),
        )),
    });
    let auth_token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(token_secret_form),
        secret_bytes: Some(secret_bytes.to_vec()),
    });
    let product =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: Some(IpcControlPrincipalView {
                authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                principal: Some(principal),
                auth_token: Some(auth_token),
            }),
        });
    (product, token_secret_form)
}

fn build_sentinel_presence_nonce(nonce_bytes: &[u8]) -> SingleUsePresenceNonce {
    let view = build_presence_nonce_view(PresenceNonceViewOverrides {
        nonce_bytes: Some(nonce_bytes.to_vec()),
        ..Default::default()
    });
    build_single_use_presence_nonce(SingleUsePresenceNonceConstructorParamsOverrides {
        view: Some(view),
        ..Default::default()
    })
}

fn build_populated_sentinel_inputs() -> (
    IpcUnconsumedInputs,
    SecretFormDescriptor,
    SingleUseFormDescriptor,
) {
    let (control_principal, secret_form) =
        build_token_file_control_principal(SENTINEL_SECRET_BYTES);
    let presence_nonce = build_sentinel_presence_nonce(SENTINEL_NONCE_BYTES);
    let single_use_form = presence_nonce.single_use_form_descriptor();
    let inputs = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(control_principal)),
        presence_nonce: Some(Some(presence_nonce)),
    });
    (inputs, secret_form, single_use_form)
}

// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-ERROR-NEW-AND-FROM-INNER-ENTROPY
// Contract: UnixSocketIpcError::new and from_inner_entropy build pointer-sized Send + Sync + 'static errors bound to UNIX_SOCKET_IPC_IDENTIFIER with exact pre-effect disposition and XA-04/XA-09@v2 classifications.
// Arrange: construct one error via UnixSocketIpcError::new (OsTransport) and one via UnixSocketIpcError::from_inner_entropy.
// Act: verify pointer size, Send + Sync + 'static bounds, and inspect member_id, cause_kind, pre_effect_disposition, disposition, failed_capability, recovery_action, and countered_threat.
// Assert: size equals usize, both errors report UNIX_SOCKET_IPC_IDENTIFIER, and every classification matches the underlying cause.
#[test]
fn new_and_from_inner_entropy_construct_pointer_sized_classified_errors() {
    // Arrange
    assert_send_sync_static::<UnixSocketIpcError>();
    assert_send_sync_static::<UnixSocketIpcErrorCause>();
    assert_send_sync_static::<UnixSocketIpcErrorConstructorParams>();
    assert_send_sync_static::<InnerEntropyErrorParams>();
    assert_send_sync_static::<UnixSocketIpcErrorParts>();
    let os_error = build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
        cause: Some(UnixSocketIpcErrorCause::OsTransport {
            operation: UnixSocketOperation::PeerCredentialVerification,
            failure_kind: UnixSocketOsFailureKind::PeerCredentialsRejected,
            deadline_millis: None,
        }),
        ..Default::default()
    });
    let entropy_error =
        build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides::default());

    // Act
    let error_size = size_of::<UnixSocketIpcError>();
    let pointer_size = size_of::<usize>();

    // Assert
    assert_eq!(error_size, pointer_size);
    assert_eq!(os_error.member_id(), UNIX_SOCKET_IPC_IDENTIFIER);
    assert_eq!(os_error.cause_kind(), UnixSocketIpcCauseKind::OsTransport);
    assert_eq!(
        os_error.pre_effect_disposition(),
        IpcPreEffectDisposition::ValueRefusal
    );
    assert_eq!(os_error.disposition(), IpcDisposition::ValueRefusal);
    assert_eq!(
        os_error.failed_capability(),
        IpcFailedCapability::ControlPrincipalAuthentication
    );
    assert_eq!(
        os_error.recovery_action(),
        IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal
    );
    assert_eq!(
        os_error.countered_threat(),
        Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation)
    );

    assert_eq!(entropy_error.member_id(), UNIX_SOCKET_IPC_IDENTIFIER);
    assert_eq!(
        entropy_error.cause_kind(),
        UnixSocketIpcCauseKind::InnerEntropy
    );
    assert_eq!(
        entropy_error.pre_effect_disposition(),
        IpcPreEffectDisposition::PreEffectFailure
    );
    assert_eq!(
        entropy_error.disposition(),
        IpcDisposition::PreEffectFailure
    );
    assert_eq!(
        entropy_error.failed_capability(),
        IpcFailedCapability::InteractivePresenceConfirmation
    );
    assert_eq!(
        entropy_error.recovery_action(),
        IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry
    );
    assert_eq!(entropy_error.countered_threat(), None);
}

// Covers: XA-02@v2, XA-04, BRANCH-ERROR-INNER-ENTROPY-PRESENT, BRANCH-ERROR-INNER-ENTROPY-ABSENT
// Contract: inner_entropy_error() returns Some(&EntropyError) unchanged for InnerEntropy causes and None for all non-entropy causes.
// Arrange: build an InnerEntropy UnixSocketIpcError carrying a concrete EntropyDeclarationError member source, an expected EntropyError, and a local OsTransport UnixSocketIpcError.
// Act: call inner_entropy_error() on both errors and downcast the inner EntropyError member source.
// Assert: InnerEntropy returns Some(&EntropyError) equal to expected_inner with exact member source downcast, while OsTransport returns None.
#[test]
fn inner_entropy_error_accessor_reports_presence_and_absence() {
    // Arrange
    let inner = EntropyError::from_member_source(EntropyMemberSourceParams {
        disposition: EntropyDisposition::PreEffectFailure,
        source: EntropyDeclarationError::ZeroDrawByteLength,
    });
    let expected_inner = EntropyError::from_member_source(EntropyMemberSourceParams {
        disposition: EntropyDisposition::PreEffectFailure,
        source: EntropyDeclarationError::ZeroDrawByteLength,
    });
    let with_entropy =
        build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides {
            inner_member_id: Some(UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER),
            source: Some(inner),
            ..Default::default()
        });
    let without_entropy =
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides::default());

    // Act
    let present = with_entropy.inner_entropy_error();
    let absent = without_entropy.inner_entropy_error();

    // Assert
    assert!(absent.is_none());
    let borrowed = present.expect("InnerEntropy cause must expose inner EntropyError");
    assert_eq!(borrowed, &expected_inner);
    assert_eq!(
        borrowed.downcast_member_source::<EntropyDeclarationError>(),
        Some(&EntropyDeclarationError::ZeroDrawByteLength)
    );
}

// Covers: XA-01@v2, XA-02@v2, XA-04, BRANCH-ERROR-UNCONSUMED-INPUTS-INSPECT-AND-FORMS
// Contract: unconsumed_inputs(), has_unconsumed_inputs(), unconsumed_control_token_secret_form(), and unconsumed_presence_nonce_single_use_form() report empty vs populated custody and exact form descriptors without consuming wrappers.
// Arrange: build one error with empty IpcUnconsumedInputs and one error carrying both a token-file control principal and a single-use presence nonce.
// Act: inspect all four unconsumed-input accessors on both errors.
// Assert: empty error reports has_unconsumed_inputs() == false and None forms; populated error reports true and exact SecretFormDescriptor and SingleUseFormDescriptor.
#[test]
fn unconsumed_inputs_inspection_projects_exact_form_descriptors() {
    // Arrange
    let empty_error =
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides::default());
    let (populated_inputs, expected_secret_form, expected_single_use_form) =
        build_populated_sentinel_inputs();
    let populated_error =
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
            unconsumed_inputs: Some(populated_inputs),
            ..Default::default()
        });

    // Act
    let empty_has = empty_error.has_unconsumed_inputs();
    let empty_secret = empty_error.unconsumed_control_token_secret_form();
    let empty_nonce = empty_error.unconsumed_presence_nonce_single_use_form();
    let populated_has = populated_error.has_unconsumed_inputs();
    let populated_secret = populated_error.unconsumed_control_token_secret_form();
    let populated_nonce = populated_error.unconsumed_presence_nonce_single_use_form();

    // Assert
    assert!(!empty_has);
    assert!(empty_error.unconsumed_inputs().is_empty());
    assert_eq!(empty_secret, None);
    assert_eq!(empty_nonce, None);

    assert!(populated_has);
    assert!(!populated_error.unconsumed_inputs().is_empty());
    assert_eq!(populated_secret, Some(expected_secret_form));
    assert_eq!(populated_nonce, Some(expected_single_use_form));
}

// Covers: XA-01@v2, XA-02@v2, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS-AND-PARTS
// Contract: into_unconsumed_inputs() and into_parts() move out unconsumed boundary inputs and cause intact without cloning or dropping single-use custody.
// Arrange: build two populated UnixSocketIpcError instances with identical sentinel unconsumed inputs and expected UnixSocketIpcErrorParts.
// Act: consume the first with into_unconsumed_inputs() and the second with into_parts().
// Assert: recovered inputs match expected inputs by constant-time equality and parts match build_unix_socket_ipc_error_parts exactly.
#[test]
fn into_unconsumed_inputs_and_into_parts_recover_move_only_custody_intact() {
    // Arrange
    let (inputs_for_first, _, _) = build_populated_sentinel_inputs();
    let (expected_first_inputs, _, _) = build_populated_sentinel_inputs();
    let first = build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(inputs_for_first),
        ..Default::default()
    });

    let (inputs_for_second, _, _) = build_populated_sentinel_inputs();
    let (expected_parts_inputs, _, _) = build_populated_sentinel_inputs();
    let cause_for_second = UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
        direction: IpcFrameDirection::Inbound,
        declared_frame_bytes: 2_048,
        max_bound_bytes: 1_024,
    };
    let expected_parts = build_unix_socket_ipc_error_parts(UnixSocketIpcErrorPartsOverrides {
        cause: Some(UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            declared_frame_bytes: 2_048,
            max_bound_bytes: 1_024,
        }),
        unconsumed_inputs: Some(expected_parts_inputs),
    });
    let second = build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
        cause: Some(cause_for_second),
        unconsumed_inputs: Some(inputs_for_second),
    });

    // Act
    let recovered_inputs = first.into_unconsumed_inputs();
    let recovered_parts = second.into_parts();

    // Assert
    assert_eq!(recovered_inputs, expected_first_inputs);
    assert_eq!(recovered_parts, expected_parts);
}

// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-ERROR-INTO-IPC-ERROR
// Contract: into_ipc_error() moves unconsumed_inputs into IpcError while boxing UnixSocketIpcError (with empty unconsumed_inputs) as a reference-downcastable member source preserving inner EntropyError chains.
// Arrange: construct an InnerEntropy UnixSocketIpcError carrying populated sentinel IpcUnconsumedInputs and a ValueRefusal inner EntropyError, alongside expected outer IpcError, member UnixSocketIpcError, inner EntropyError, and recovered IpcUnconsumedInputs.
// Act: convert via into_ipc_error(), downcast the opaque UnixSocketIpcError member source and its nested EntropyError source, and recover IpcUnconsumedInputs by move.
// Assert: outer IpcError, downcast UnixSocketIpcError, inner EntropyError, nested EntropyDeclarationError, and recovered IpcUnconsumedInputs all match expected values by whole-value equality.
#[test]
fn into_ipc_error_transfers_inputs_and_preserves_downcastable_member_source() {
    // Arrange
    let (inputs, _, _) = build_populated_sentinel_inputs();
    let (expected_outer_inputs, _, _) = build_populated_sentinel_inputs();
    let (expected_recovered_inputs, _, _) = build_populated_sentinel_inputs();
    let inner_entropy = EntropyError::from_member_source(EntropyMemberSourceParams {
        disposition: EntropyDisposition::ValueRefusal,
        source: EntropyDeclarationError::ZeroDrawByteLength,
    });
    let expected_inner_entropy = EntropyError::from_member_source(EntropyMemberSourceParams {
        disposition: EntropyDisposition::ValueRefusal,
        source: EntropyDeclarationError::ZeroDrawByteLength,
    });
    let expected_member_source =
        build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides {
            inner_member_id: Some(EntropyIdentifier::Os),
            source: Some(EntropyError::from_member_source(
                EntropyMemberSourceParams {
                    disposition: EntropyDisposition::ValueRefusal,
                    source: EntropyDeclarationError::ZeroDrawByteLength,
                },
            )),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let expected_ipc_error =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(UNIX_SOCKET_IPC_IDENTIFIER),
            unconsumed_inputs: Some(expected_outer_inputs),
            ..Default::default()
        });
    let adapter_error =
        build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides {
            inner_member_id: Some(EntropyIdentifier::Os),
            source: Some(inner_entropy),
            unconsumed_inputs: Some(inputs),
        });

    // Act
    let ipc_error = adapter_error.into_ipc_error();
    let downcast = ipc_error
        .downcast_member_source::<UnixSocketIpcError>()
        .expect("UnixSocketIpcError must remain reference-downcastable inside IpcError");
    let downcast_inner_entropy = downcast.inner_entropy_error();
    let downcast_inner_source = downcast_inner_entropy
        .and_then(EntropyError::downcast_member_source::<EntropyDeclarationError>)
        .copied();

    // Assert
    assert_eq!(ipc_error, expected_ipc_error);
    assert_eq!(downcast, &expected_member_source);
    assert_eq!(downcast_inner_entropy, Some(&expected_inner_entropy));
    assert_eq!(
        downcast_inner_source,
        Some(EntropyDeclarationError::ZeroDrawByteLength)
    );
    let recovered_inputs = ipc_error.into_unconsumed_inputs();
    assert_eq!(recovered_inputs, expected_recovered_inputs);
}

// Covers: XA-04, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
// Contract: Display and Debug on UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams, InnerEntropyErrorParams, and UnixSocketIpcErrorParts emit canonical spellings and form descriptors with zero raw secret or single-use nonce bytes.
// Arrange: build all five types populated with sentinel UTF-8 secret token bytes and sentinel UTF-8 presence nonce bytes.
// Act: format every value through both Display and Debug.
// Assert: none of the rendered strings contain the sentinel secret or nonce substrings, while canonical cause names and form descriptors appear.
#[test]
fn display_and_debug_render_canonical_metadata_without_leaking_secrets() {
    // Arrange
    let secret_needle =
        std::str::from_utf8(SENTINEL_SECRET_BYTES).expect("sentinel secret is UTF-8");
    let nonce_needle = std::str::from_utf8(SENTINEL_NONCE_BYTES).expect("sentinel nonce is UTF-8");

    let (inputs_params, _, _) = build_populated_sentinel_inputs();
    let params = build_unix_socket_ipc_error_constructor_params(
        UnixSocketIpcErrorConstructorParamsOverrides {
            cause: Some(UnixSocketIpcErrorCause::PresenceConfirmationDenied {
                operation: IpcOperationIdentifier::IdentityCreate,
                surface: Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
                expired: false,
            }),
            unconsumed_inputs: Some(inputs_params),
        },
    );

    let (inputs_entropy, _, _) = build_populated_sentinel_inputs();
    let entropy_params = build_inner_entropy_error_params(InnerEntropyErrorParamsOverrides {
        unconsumed_inputs: Some(inputs_entropy),
        ..Default::default()
    });

    let (inputs_parts, _, _) = build_populated_sentinel_inputs();
    let parts = build_unix_socket_ipc_error_parts(UnixSocketIpcErrorPartsOverrides {
        cause: Some(UnixSocketIpcErrorCause::OsTransport {
            operation: UnixSocketOperation::FrameExchange,
            failure_kind: UnixSocketOsFailureKind::CallDeadlineExceeded,
            deadline_millis: Some(2_500),
        }),
        unconsumed_inputs: Some(inputs_parts),
    });

    let (inputs_error, _, _) = build_populated_sentinel_inputs();
    let error = build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
        cause: Some(UnixSocketIpcErrorCause::OsTransport {
            operation: UnixSocketOperation::PeerCredentialVerification,
            failure_kind: UnixSocketOsFailureKind::TokenFileVerificationFailed,
            deadline_millis: None,
        }),
        unconsumed_inputs: Some(inputs_error),
    });

    // Act
    let rendered = [
        format!("{params}"),
        format!("{params:?}"),
        format!("{entropy_params}"),
        format!("{entropy_params:?}"),
        format!("{parts}"),
        format!("{parts:?}"),
        format!("{}", error.cause()),
        format!("{:?}", error.cause()),
        format!("{error}"),
        format!("{error:?}"),
    ];

    // Assert
    for output in &rendered {
        assert!(!output.contains(secret_needle));
        assert!(!output.contains(nonce_needle));
    }
    assert!(rendered[8].contains("token_file_verification_failed"));
    assert!(rendered[8].contains("peer_credential_verification"));
    assert!(rendered[4].contains("call_deadline_exceeded"));
    assert!(rendered[4].contains("2500"));
}

// Covers: XA-01@v2, XA-02@v2, XA-04, BRANCH-ERROR-STD-SOURCE-INNER-ENTROPY, BRANCH-ERROR-STD-SOURCE-UPSTREAM-PRODUCT, BRANCH-ERROR-STD-SOURCE-LOCAL
// Contract: std::error::Error::source() returns Some(&EntropyError) for InnerEntropy, Some(&IpcDeclarationError) or Some(&IdempotencyPrimitiveError) for upstream product causes, and None for all four local adapter causes.
// Arrange: construct UnixSocketIpcError instances for InnerEntropy, BoundaryDeclaration, IdempotencyPrimitive, OsTransport, PreParseFrameBoundExceeded, ResourceCeilingReached, and PresenceConfirmationDenied.
// Act: call Error::source() on each error and downcast expected upstream sources.
// Assert: InnerEntropy, BoundaryDeclaration, and IdempotencyPrimitive downcast to their exact upstream errors while all four local causes return None.
#[test]
fn std_error_source_preserves_upstream_chains_and_confines_local_causes() {
    // Arrange
    let inner_entropy_err =
        build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides::default());
    let boundary_decl_err =
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
            cause: Some(UnixSocketIpcErrorCause::BoundaryDeclaration(
                IpcDeclarationError::EmptyEncodedBytes,
            )),
            ..Default::default()
        });
    let idempotency_err =
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
            cause: Some(UnixSocketIpcErrorCause::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroCorrelationId,
            )),
            ..Default::default()
        });
    let local_errors = [
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides::default()),
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
            cause: Some(UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
                direction: IpcFrameDirection::Inbound,
                declared_frame_bytes: 512,
                max_bound_bytes: 256,
            }),
            ..Default::default()
        }),
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
            cause: Some(UnixSocketIpcErrorCause::ResourceCeilingReached {
                ceiling_kind: super::UnixSocketResourceCeiling::InboundQueueDepth,
                limit: 32,
            }),
            ..Default::default()
        }),
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides {
            cause: Some(UnixSocketIpcErrorCause::PresenceConfirmationDenied {
                operation: IpcOperationIdentifier::IdentityCreate,
                surface: None,
                expired: false,
            }),
            ..Default::default()
        }),
    ];

    // Act
    let entropy_source = inner_entropy_err
        .source()
        .and_then(|src| src.downcast_ref::<EntropyError>());
    let decl_source = boundary_decl_err
        .source()
        .and_then(|src| src.downcast_ref::<IpcDeclarationError>());
    let idemp_source = idempotency_err
        .source()
        .and_then(|src| src.downcast_ref::<IdempotencyPrimitiveError>());

    // Assert
    assert_eq!(
        entropy_source,
        Some(&build_entropy_error(
            EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
                ..Default::default()
            }
        ))
    );
    assert_eq!(decl_source, Some(&IpcDeclarationError::EmptyEncodedBytes));
    assert_eq!(
        idemp_source,
        Some(&IdempotencyPrimitiveError::ZeroCorrelationId)
    );
    for local_error in &local_errors {
        assert!(local_error.source().is_none());
    }
}

// Covers: XA-04, BRANCH-ERROR-TEST-PARTIAL-EQ
// Contract: PartialEq and Eq on UnixSocketIpcErrorCause, UnixSocketIpcError, and UnixSocketIpcErrorParts compare causes structurally (including EntropyError::eq) and unconsumed_inputs via constant-time equality.
// Arrange: construct equal and unequal pairs of UnixSocketIpcError, UnixSocketIpcErrorCause, and UnixSocketIpcErrorParts (differing by cause and by unconsumed_inputs).
// Act: evaluate == and != across equal and unequal pairs.
// Assert: matching pairs compare equal and mismatched cause or unconsumed_inputs pairs compare unequal.
#[test]
fn test_partial_eq_compares_causes_and_unconsumed_inputs() {
    // Arrange
    let (inputs_a, _, _) = build_populated_sentinel_inputs();
    let (inputs_b, _, _) = build_populated_sentinel_inputs();
    let equal_left = build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides {
        unconsumed_inputs: Some(inputs_a),
        ..Default::default()
    });
    let equal_right = build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides {
        unconsumed_inputs: Some(inputs_b),
        ..Default::default()
    });
    let diff_inputs =
        build_inner_entropy_unix_socket_ipc_error(InnerEntropyErrorParamsOverrides::default());
    let diff_cause =
        build_unix_socket_ipc_error(UnixSocketIpcErrorConstructorParamsOverrides::default());

    let parts_left = build_unix_socket_ipc_error_parts(UnixSocketIpcErrorPartsOverrides::default());
    let parts_right =
        build_unix_socket_ipc_error_parts(UnixSocketIpcErrorPartsOverrides::default());
    let parts_diff = build_unix_socket_ipc_error_parts(UnixSocketIpcErrorPartsOverrides {
        cause: Some(UnixSocketIpcErrorCause::BoundaryDeclaration(
            IpcDeclarationError::EmptyEncodedBytes,
        )),
        ..Default::default()
    });

    // Act
    let equal_errors = equal_left == equal_right;
    let equal_causes = equal_left.cause() == equal_right.cause();
    let diff_inputs_eq = equal_left == diff_inputs;
    let diff_cause_eq = equal_left == diff_cause;
    let diff_cause_ref_eq = equal_left.cause() == diff_cause.cause();
    let equal_parts = parts_left == parts_right;
    let diff_parts_eq = parts_left == parts_diff;

    // Assert
    assert!(equal_errors);
    assert!(equal_causes);
    assert!(!diff_inputs_eq);
    assert!(!diff_cause_eq);
    assert!(!diff_cause_ref_eq);
    assert!(equal_parts);
    assert!(!diff_parts_eq);
}
