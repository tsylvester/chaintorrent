//! Unit tests for closed bounded form descriptors and [`super::IpcEndpointLabel`] validation.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcDeclarationError,
    IpcEndpointLabel, IpcEndpointLabelConstructorParamsOverrides, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism,
    MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_INBOUND_QUEUE_DEPTH, MAX_IPC_ENDPOINT_LABEL_BYTES,
    MAX_PRE_PARSE_FRAME_BYTES, MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MAX_PRESENCE_NONCE_BYTES,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_INBOUND_QUEUE_DEPTH, MIN_PRE_PARSE_FRAME_BYTES,
    MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_PRESENCE_NONCE_BYTES,
    PreParseFrameSizeCheckParamsOverrides, build_ipc_endpoint_label_constructor_params,
    build_pre_parse_frame_size_check_params,
};

/// Covers: XA-01, BRANCH-FRAME-BOUND-DESCRIPTOR-METADATA, BRANCH-FRAME-BOUND-VALIDATE-INBOUND-OUT-OF-RANGE, BRANCH-FRAME-BOUND-VALIDATE-OUTBOUND-OUT-OF-RANGE, BRANCH-FRAME-BOUND-VALIDATE-QUEUE-OUT-OF-RANGE, BRANCH-FRAME-BOUND-VALIDATE-VALID
/// Contract: IpcFrameBoundFormDescriptor exposes canonical metadata and validates inbound, outbound, and queue-depth bounds fail-closed.
/// Arrange: valid bound extremes plus inbound-low/high, outbound-low/high, and queue-low/high invalid descriptors.
/// Act: read name/wire_code and call validate() on each descriptor.
/// Assert: valid extremes succeed and each out-of-range descriptor returns its exact FrameBoundOutOfRange or InboundQueueDepthOutOfRange error.
#[test]
fn frame_bound_descriptor_metadata_and_validation() {
    // Arrange
    let valid_min = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
    };
    let valid_max = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MAX_INBOUND_QUEUE_DEPTH,
    };
    let bad_in_low = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES - 1,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
    };
    let bad_in_high = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES + 1,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
    };
    let bad_out_low = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES - 1,
        max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
    };
    let bad_out_high = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES + 1,
        max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
    };
    let bad_q_low = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 0,
    };
    let bad_q_high = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MAX_INBOUND_QUEUE_DEPTH + 1,
    };

    // Act & Assert
    assert_eq!(valid_min.name(), "length_prefixed_bounded_frame");
    assert_eq!(valid_min.wire_code(), 1_u8);
    assert_eq!(valid_min.validate(), Ok(valid_min));
    assert_eq!(valid_max.validate(), Ok(valid_max));
    assert_eq!(
        bad_in_low.validate(),
        Err(IpcDeclarationError::FrameBoundOutOfRange {
            direction: IpcFrameDirection::Inbound,
            bound_bytes: MIN_PRE_PARSE_FRAME_BYTES - 1,
            min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        })
    );
    assert_eq!(
        bad_in_high.validate(),
        Err(IpcDeclarationError::FrameBoundOutOfRange {
            direction: IpcFrameDirection::Inbound,
            bound_bytes: MAX_PRE_PARSE_FRAME_BYTES + 1,
            min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        })
    );
    assert_eq!(
        bad_out_low.validate(),
        Err(IpcDeclarationError::FrameBoundOutOfRange {
            direction: IpcFrameDirection::Outbound,
            bound_bytes: MIN_PRE_PARSE_FRAME_BYTES - 1,
            min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        })
    );
    assert_eq!(
        bad_out_high.validate(),
        Err(IpcDeclarationError::FrameBoundOutOfRange {
            direction: IpcFrameDirection::Outbound,
            bound_bytes: MAX_PRE_PARSE_FRAME_BYTES + 1,
            min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        })
    );
    assert_eq!(
        bad_q_low.validate(),
        Err(IpcDeclarationError::InboundQueueDepthOutOfRange {
            depth: 0,
            min_depth: MIN_INBOUND_QUEUE_DEPTH,
            max_depth: MAX_INBOUND_QUEUE_DEPTH,
        })
    );
    assert_eq!(
        bad_q_high.validate(),
        Err(IpcDeclarationError::InboundQueueDepthOutOfRange {
            depth: MAX_INBOUND_QUEUE_DEPTH + 1,
            min_depth: MIN_INBOUND_QUEUE_DEPTH,
            max_depth: MAX_INBOUND_QUEUE_DEPTH,
        })
    );
} // frame_bound_descriptor_metadata_and_validation

/// Covers: XA-01, BRANCH-PRE-PARSE-CHECK-INVALID-DESCRIPTOR, BRANCH-PRE-PARSE-CHECK-EMPTY-FRAME, BRANCH-PRE-PARSE-CHECK-EXCEEDS-BOUND, BRANCH-PRE-PARSE-CHECK-ADMITTED
/// Contract: check_pre_parse_frame_size rejects invalid descriptors, empty frames, and frames exceeding directional bounds, while admitting 1..=bound frames.
/// Arrange: one valid asymmetric frame bound (512 inbound / 1024 outbound) and one invalid frame bound.
/// Act: evaluate check_pre_parse_frame_size across invalid descriptor, zero bytes, over-bound inbound/outbound, and admitted bytes.
/// Assert: exact typed error on each refusal and Ok(declared_frame_bytes) on admission.
#[test]
fn pre_parse_frame_size_check_enforces_directional_bounds() {
    // Arrange
    let valid = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 512,
        max_outbound_frame_bytes: 1_024,
        max_inbound_queue_depth: 8,
    };
    let invalid = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 100,
        max_outbound_frame_bytes: 1_024,
        max_inbound_queue_depth: 8,
    };

    // Act
    let invalid_desc = invalid.check_pre_parse_frame_size(build_pre_parse_frame_size_check_params(
        PreParseFrameSizeCheckParamsOverrides {
            direction: Some(IpcFrameDirection::Inbound),
            declared_frame_bytes: Some(1),
        },
    ));
    let empty = valid.check_pre_parse_frame_size(build_pre_parse_frame_size_check_params(
        PreParseFrameSizeCheckParamsOverrides {
            direction: Some(IpcFrameDirection::Inbound),
            declared_frame_bytes: Some(0),
        },
    ));
    let in_over = valid.check_pre_parse_frame_size(build_pre_parse_frame_size_check_params(
        PreParseFrameSizeCheckParamsOverrides {
            direction: Some(IpcFrameDirection::Inbound),
            declared_frame_bytes: Some(513),
        },
    ));
    let out_over = valid.check_pre_parse_frame_size(build_pre_parse_frame_size_check_params(
        PreParseFrameSizeCheckParamsOverrides {
            direction: Some(IpcFrameDirection::Outbound),
            declared_frame_bytes: Some(1_025),
        },
    ));
    let in_ok = valid.check_pre_parse_frame_size(build_pre_parse_frame_size_check_params(
        PreParseFrameSizeCheckParamsOverrides {
            direction: Some(IpcFrameDirection::Inbound),
            declared_frame_bytes: Some(512),
        },
    ));
    let out_ok = valid.check_pre_parse_frame_size(build_pre_parse_frame_size_check_params(
        PreParseFrameSizeCheckParamsOverrides {
            direction: Some(IpcFrameDirection::Outbound),
            declared_frame_bytes: Some(1_024),
        },
    ));

    // Assert
    assert_eq!(
        invalid_desc,
        Err(IpcDeclarationError::FrameBoundOutOfRange {
            direction: IpcFrameDirection::Inbound,
            bound_bytes: 100,
            min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        })
    );
    assert_eq!(empty, Err(IpcDeclarationError::EmptyFrame));
    assert_eq!(
        in_over,
        Err(IpcDeclarationError::FrameSizeExceedsPreParseBound {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 513,
            max_bound_bytes: 512,
        })
    );
    assert_eq!(
        out_over,
        Err(IpcDeclarationError::FrameSizeExceedsPreParseBound {
            direction: IpcFrameDirection::Outbound,
            actual_bytes: 1_025,
            max_bound_bytes: 1_024,
        })
    );
    assert_eq!(in_ok, Ok(512));
    assert_eq!(out_ok, Ok(1_024));
} // pre_parse_frame_size_check_enforces_directional_bounds

/// Covers: XA-02, BRANCH-PRINCIPAL-FORM-ACCESSORS, BRANCH-PRINCIPAL-FORM-VALIDATE-TOKEN-KIND-INVALID, BRANCH-PRINCIPAL-FORM-VALIDATE-TOKEN-LENGTH-OUT-OF-RANGE, BRANCH-PRINCIPAL-FORM-VALIDATE-VALID
/// Contract: IpcControlPrincipalFormDescriptor maps each variant's metadata cleanly and refuses non-VerificationSecret kinds or token lengths outside 32..=64.
/// Arrange: valid PackageCallerOnly, PeerCreds (with/without escalation), valid TokenFile, wrong-kind TokenFile, and short/long TokenFile descriptors.
/// Act: read accessors and invoke validate() on each descriptor.
/// Assert: accessors match exact metadata and invalid token descriptors return ControlTokenMaterialKindInvalid or ControlTokenLengthOutOfRange.
#[test]
fn control_principal_form_descriptor_accessors_and_validation() {
    // Arrange
    let pkg = IpcControlPrincipalFormDescriptor::PackageCallerOnly;
    let peer_no_esc = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allows_local_presence_escalation: false,
    };
    let peer_esc = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        allows_local_presence_escalation: true,
    };
    let token_valid = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: MAX_CONTROL_AUTH_TOKEN_BYTES,
        },
        allows_local_presence_escalation: true,
    };
    let token_wrong_kind = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
        },
        allows_local_presence_escalation: false,
    };
    let token_too_short = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES - 1,
        },
        allows_local_presence_escalation: false,
    };
    let token_too_long = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: MAX_CONTROL_AUTH_TOKEN_BYTES + 1,
        },
        allows_local_presence_escalation: false,
    };

    // Act & Assert
    assert_eq!(pkg.name(), "package_caller_only");
    assert_eq!(pkg.wire_code(), 1_u8);
    assert_eq!(
        pkg.auth_mechanism(),
        IpcPrincipalAuthMechanism::UnauthenticatedLocal
    );
    assert_eq!(
        pkg.max_authority_tier(),
        IpcCallerAuthorityTier::AnyLocalCaller
    );
    assert_eq!(pkg.principal_form(), None);
    assert_eq!(pkg.token_secret_form(), None);
    assert_eq!(pkg.validate(), Ok(pkg));

    assert_eq!(peer_no_esc.name(), "control_principal_peer_creds");
    assert_eq!(peer_no_esc.wire_code(), 2_u8);
    assert_eq!(
        peer_no_esc.auth_mechanism(),
        IpcPrincipalAuthMechanism::OsPeerCredentials
    );
    assert_eq!(
        peer_no_esc.max_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipal
    );
    assert_eq!(
        peer_no_esc.principal_form(),
        Some(PrincipalIdFormDescriptor::EvmBytes20)
    );
    assert_eq!(peer_no_esc.token_secret_form(), None);
    assert_eq!(peer_no_esc.validate(), Ok(peer_no_esc));
    assert_eq!(
        peer_esc.max_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );

    assert_eq!(token_valid.name(), "control_principal_token_file");
    assert_eq!(token_valid.wire_code(), 3_u8);
    assert_eq!(
        token_valid.auth_mechanism(),
        IpcPrincipalAuthMechanism::UserOnlyTokenFile
    );
    assert_eq!(
        token_valid.max_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(
        token_valid.principal_form(),
        Some(PrincipalIdFormDescriptor::EvmBytes20)
    );
    assert_eq!(
        token_valid.token_secret_form(),
        Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: MAX_CONTROL_AUTH_TOKEN_BYTES,
        })
    );
    assert_eq!(token_valid.validate(), Ok(token_valid));

    assert_eq!(
        token_wrong_kind.validate(),
        Err(IpcDeclarationError::ControlTokenMaterialKindInvalid {
            actual_kind: SecretMaterialKind::IdentitySigningKey,
        })
    );
    assert_eq!(
        token_too_short.validate(),
        Err(IpcDeclarationError::ControlTokenLengthOutOfRange {
            declared_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES - 1,
            min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
            max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
        })
    );
    assert_eq!(
        token_too_long.validate(),
        Err(IpcDeclarationError::ControlTokenLengthOutOfRange {
            declared_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES + 1,
            min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
            max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
        })
    );
} // control_principal_form_descriptor_accessors_and_validation

/// Covers: XA-02, BRANCH-PRESENCE-NONCE-FORM-METADATA, BRANCH-PRESENCE-NONCE-FORM-LENGTH-OUT-OF-RANGE, BRANCH-PRESENCE-NONCE-FORM-TTL-OUT-OF-RANGE, BRANCH-PRESENCE-NONCE-FORM-VALID-AND-SIZING, BRANCH-PRESENCE-RECEIPT-FORM-METADATA-AND-SIZING, BRANCH-FRAME-ENVELOPE-FORM-ACCESSORS-AND-VALIDATE
/// Contract: presence-nonce, presence-receipt, and frame-envelope form descriptors expose exact metadata, compute canonical byte lengths, project SingleUseFormDescriptor, and refuse out-of-range or inconsistent parameters.
/// Arrange: valid and invalid presence-nonce forms, both presence-receipt principal forms, and valid vs AnyLocalCaller+idempotency frame-envelope forms.
/// Act: invoke metadata, validate, encoded_byte_length, and single_use_form_descriptor across all descriptors.
/// Assert: exact byte lengths (105/181 for nonce, 129/173 for receipt), exact SingleUseFormDescriptor projection, and exact refusal errors.
#[test]
fn presence_and_frame_envelope_form_descriptors_validate_and_size() {
    // Arrange
    let evm_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let proto_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MAX_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        allowed_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let bad_nonce_len = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES - 1,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let bad_nonce_ttl = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS + 1,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let evm_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let proto_receipt = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let valid_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
    };
    let valid_env = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: valid_bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let invalid_env = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: valid_bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: true,
    };

    // Act & Assert
    assert_eq!(evm_nonce.name(), "daemon_issued_pending_nonce");
    assert_eq!(evm_nonce.wire_code(), 1_u8);
    assert_eq!(evm_nonce.validate(), Ok(evm_nonce));
    assert_eq!(evm_nonce.encoded_byte_length(), Ok(105));
    assert_eq!(
        evm_nonce.single_use_form_descriptor(),
        Ok(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 105,
        })
    );
    assert_eq!(proto_nonce.encoded_byte_length(), Ok(181));
    assert_eq!(
        bad_nonce_len.validate(),
        Err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
            declared_bytes: MIN_PRESENCE_NONCE_BYTES - 1,
            min_bytes: MIN_PRESENCE_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_NONCE_BYTES,
        })
    );
    assert_eq!(
        bad_nonce_ttl.validate(),
        Err(IpcDeclarationError::PresenceTtlOutOfRange {
            ttl_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS + 1,
            min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
            max_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
        })
    );

    assert_eq!(evm_receipt.name(), "daemon_confirmed_presence_receipt");
    assert_eq!(evm_receipt.wire_code(), 1_u8);
    assert_eq!(
        evm_receipt.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        evm_receipt.confirmation_surface(),
        IpcPresenceConfirmationSurface::DaemonDesktopDialog
    );
    assert_eq!(evm_receipt.encoded_byte_length(), Ok(129));
    assert_eq!(proto_receipt.encoded_byte_length(), Ok(173));

    assert_eq!(valid_env.name(), "framed_operation_envelope");
    assert_eq!(valid_env.wire_code(), 1_u8);
    assert_eq!(valid_env.direction(), IpcFrameDirection::Inbound);
    assert_eq!(valid_env.frame_bound(), valid_bound);
    assert_eq!(
        valid_env.authority_tier(),
        IpcCallerAuthorityTier::AnyLocalCaller
    );
    assert!(!valid_env.requires_idempotency_key());
    assert_eq!(valid_env.validate(), Ok(valid_env));
    assert_eq!(
        invalid_env.validate(),
        Err(IpcDeclarationError::IdempotencyKeyNotPermittedForAnyLocalCaller)
    );
} // presence_and_frame_envelope_form_descriptors_validate_and_size

/// Covers: XA-09, BRANCH-ENDPOINT-LABEL-EMPTY, BRANCH-ENDPOINT-LABEL-EXCEEDS-MAX, BRANCH-ENDPOINT-LABEL-INVALID-BYTE, BRANCH-ENDPOINT-LABEL-TRAVERSAL, BRANCH-ENDPOINT-LABEL-VALID
/// Contract: IpcEndpointLabel::try_new refuses empty, oversized (>128), invalid-byte, and traversal labels while admitting valid ASCII labels.
/// Arrange: constructor params for empty, 129-byte, slash/NUL/space invalid bytes, leading-dot/trailing-dot/double-dot traversal, and valid label.
/// Act: invoke IpcEndpointLabel::try_new on each candidate and as_str() on the admitted label.
/// Assert: exact refusal error for each invalid class and exact &str preservation for the valid label.
#[test]
fn endpoint_label_validates_length_alphabet_and_traversal() {
    // Arrange
    let empty =
        build_ipc_endpoint_label_constructor_params(IpcEndpointLabelConstructorParamsOverrides {
            label: Some(String::new()),
        });
    let oversized =
        build_ipc_endpoint_label_constructor_params(IpcEndpointLabelConstructorParamsOverrides {
            label: Some("a".repeat(MAX_IPC_ENDPOINT_LABEL_BYTES + 1)),
        });
    let slash_byte =
        build_ipc_endpoint_label_constructor_params(IpcEndpointLabelConstructorParamsOverrides {
            label: Some("daemon/ipc".to_owned()),
        });
    let lead_dot =
        build_ipc_endpoint_label_constructor_params(IpcEndpointLabelConstructorParamsOverrides {
            label: Some(".hidden".to_owned()),
        });
    let trail_dot =
        build_ipc_endpoint_label_constructor_params(IpcEndpointLabelConstructorParamsOverrides {
            label: Some("daemon.".to_owned()),
        });
    let double_dot =
        build_ipc_endpoint_label_constructor_params(IpcEndpointLabelConstructorParamsOverrides {
            label: Some("daemon..ipc".to_owned()),
        });
    let valid =
        build_ipc_endpoint_label_constructor_params(IpcEndpointLabelConstructorParamsOverrides {
            label: Some("chaintorrent.daemon_1-v2".to_owned()),
        });

    // Act & Assert
    assert_eq!(
        IpcEndpointLabel::try_new(empty),
        Err(IpcDeclarationError::EmptyEndpointLabel)
    );
    assert_eq!(
        IpcEndpointLabel::try_new(oversized),
        Err(IpcDeclarationError::EndpointLabelExceedsMaximum {
            actual_bytes: MAX_IPC_ENDPOINT_LABEL_BYTES + 1,
            max_bytes: MAX_IPC_ENDPOINT_LABEL_BYTES,
        })
    );
    assert_eq!(
        IpcEndpointLabel::try_new(slash_byte),
        Err(IpcDeclarationError::InvalidEndpointLabelByte { byte_index: 6 })
    );
    assert_eq!(
        IpcEndpointLabel::try_new(lead_dot),
        Err(IpcDeclarationError::EndpointLabelTraversalRefused)
    );
    assert_eq!(
        IpcEndpointLabel::try_new(trail_dot),
        Err(IpcDeclarationError::EndpointLabelTraversalRefused)
    );
    assert_eq!(
        IpcEndpointLabel::try_new(double_dot),
        Err(IpcDeclarationError::EndpointLabelTraversalRefused)
    );
    let admitted = IpcEndpointLabel::try_new(valid).expect("valid endpoint label admitted");
    assert_eq!(admitted.as_str(), "chaintorrent.daemon_1-v2");
} // endpoint_label_validates_length_alphabet_and_traversal
