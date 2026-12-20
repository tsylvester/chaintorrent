//! Unit tests for move-only [`super::SingleUsePresenceNonce`] and [`super::SingleUsePresenceNonceCommitError`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use subtle::ConstantTimeEq;

use super::{
    IpcDeclarationDomain, IpcDeclarationError, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor, MAX_IPC_DIGEST_CONTEXT_BYTES,
    MAX_PRESENCE_NONCE_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_PRESENCE_NONCE_BYTES,
    PresenceNonceKeyedDigestParamsOverrides, PresenceNonceReceiptParamsOverrides,
    PresenceNonceViewOverrides, RawPresenceNonceDecodeParamsOverrides, SingleUsePresenceNonce,
    SingleUsePresenceNonceConstructorParamsOverrides, build_presence_nonce_keyed_digest_params,
    build_presence_nonce_receipt_params, build_presence_nonce_view,
    build_raw_presence_nonce_decode_params, build_single_use_presence_nonce,
    build_single_use_presence_nonce_constructor_params,
};

/// Covers: XA-02, XA-09, BRANCH-PRESENCE-NONCE-TRY-NEW-INVALID-FORM, BRANCH-PRESENCE-NONCE-TRY-NEW-OPERATION-NOT-PRESENCE-REQUIRED, BRANCH-PRESENCE-NONCE-TRY-NEW-SURFACE-MISMATCH, BRANCH-PRESENCE-NONCE-TRY-NEW-ZERO-CORRELATION, BRANCH-PRESENCE-NONCE-TRY-NEW-PRINCIPAL-FORM-MISMATCH, BRANCH-PRESENCE-NONCE-TRY-NEW-INVALID-TIMESTAMPS, BRANCH-PRESENCE-NONCE-TRY-NEW-INVALID-NONCE-BYTES
/// Contract: SingleUsePresenceNonce::try_new refuses every invalid form, non-presence operation, surface mismatch, zero correlation ID, mismatched principal form, bad timestamp, and bad nonce length or all-zero nonce fail-closed.
/// Arrange: constructor params exercising each distinct refusal condition from build_single_use_presence_nonce_constructor_params.
/// Act: call SingleUsePresenceNonce::try_new on each invalid case.
/// Assert: every call returns its exact expected IpcDeclarationError variant.
#[test]
fn presence_nonce_try_new_refuses_all_invariant_violations() {
    // Arrange
    let base_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let bad_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: 16,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });

    // Act & Assert
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(bad_form),
                view: Some(build_presence_nonce_view(Default::default())),
            },
        )),
        Err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
            declared_bytes: 16,
            min_bytes: MIN_PRESENCE_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_NONCE_BYTES,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    operation: Some(IpcOperationIdentifier::StatusHealth),
                    expires_at_unix_millis: Some(1_700_000_005_000),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::OperationDoesNotRequireLocalPresence {
            operation: IpcOperationIdentifier::StatusHealth,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    allowed_surface: Some(IpcPresenceConfirmationSurface::PlatformNativePrompt),
                    expires_at_unix_millis: Some(1_700_000_005_000),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::PresenceSurfaceMismatch {
            expected: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
            actual: IpcPresenceConfirmationSurface::PlatformNativePrompt,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    correlation_id: Some([0_u8; CORRELATION_ID_BYTE_LENGTH]),
                    expires_at_unix_millis: Some(1_700_000_005_000),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::ZeroCorrelationId)
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    principal: Some(proto_principal),
                    expires_at_unix_millis: Some(1_700_000_005_000),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::PrincipalFormMismatch {
            expected: PrincipalIdFormDescriptor::EvmBytes20,
            actual: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    issued_at_unix_millis: Some(0),
                    expires_at_unix_millis: Some(5_000),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::ZeroTimestamp)
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    issued_at_unix_millis: Some(1_000),
                    expires_at_unix_millis: Some(1_000),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::PresenceExpiryNotAfterIssue {
            issued_at_unix_millis: 1_000,
            expires_at_unix_millis: 1_000,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    issued_at_unix_millis: Some(1_000),
                    expires_at_unix_millis: Some(1_000 + MIN_PRESENCE_CONFIRMATION_TTL_MILLIS + 1),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::PresenceLifetimeExceedsFormTtl {
            actual_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS + 1,
            max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    expires_at_unix_millis: Some(1_700_000_005_000),
                    nonce_bytes: Some(vec![0xAB_u8; MIN_PRESENCE_NONCE_BYTES + 1]),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
            declared_bytes: MIN_PRESENCE_NONCE_BYTES + 1,
            min_bytes: MIN_PRESENCE_NONCE_BYTES,
            max_bytes: MIN_PRESENCE_NONCE_BYTES,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
            SingleUsePresenceNonceConstructorParamsOverrides {
                form_descriptor: Some(base_form),
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    expires_at_unix_millis: Some(1_700_000_005_000),
                    nonce_bytes: Some(vec![0_u8; MIN_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                })),
            },
        )),
        Err(IpcDeclarationError::ZeroPresenceNonce)
    );
} // presence_nonce_try_new_refuses_all_invariant_violations

/// Covers: XA-02, XA-09, BRANCH-PRESENCE-NONCE-TRY-NEW-VALID, BRANCH-PRESENCE-NONCE-DECODE-FORM-MISMATCH, BRANCH-PRESENCE-NONCE-DECODE-VALID, BRANCH-PRESENCE-NONCE-KEYED-DIGEST-CONTEXT-TOO-LARGE, BRANCH-PRESENCE-NONCE-KEYED-DIGEST-DELEGATED, BRANCH-PRESENCE-NONCE-DEBUG-DISPLAY-FORM-ONLY
/// Contract: valid SingleUsePresenceNonce preserves its form descriptor and SingleUseFormDescriptor, refuses mismatched accepted_form, round-trips via borrow-only decode_receipt, delegates keyed_digest (refusing >32 KiB context), and renders form-descriptor-only Debug/Display omitting nonce bytes.
/// Arrange: a SingleUsePresenceNonce with recognizable ASCII nonce bytes "SECRET_NONCE_MARKER_32_BYTES!!!!".
/// Act: inspect form_descriptor/single_use_form_descriptor, call decode_receipt with wrong and right forms, call keyed_digest with valid and oversized context, and format Debug/Display.
/// Assert: exact form metadata, ReceiptFormMismatch on wrong form, exact view round-trip, deterministic 64-byte digest and DigestContextExceedsMaximum on oversized context, and Debug/Display omitting nonce bytes.
#[test]
fn presence_nonce_decode_keyed_digest_and_form_only_formatting() {
    // Arrange
    let marker = b"SECRET_NONCE_MARKER_32_BYTES!!!!".to_vec();
    let expected_view = build_presence_nonce_view(PresenceNonceViewOverrides {
        nonce_bytes: Some(marker.clone()),
        ..Default::default()
    });
    let nonce = build_single_use_presence_nonce(SingleUsePresenceNonceConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(expected_view.clone()),
    });
    let accepted = nonce.form_descriptor();
    let mismatched = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MAX_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let oversized_context = vec![0x42_u8; MAX_IPC_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let single_use_form = nonce.single_use_form_descriptor();
    let wrong_form_res = nonce.decode_receipt(build_presence_nonce_receipt_params(
        PresenceNonceReceiptParamsOverrides {
            accepted_form: Some(mismatched),
        },
    ));
    let decoded = nonce
        .decode_receipt(build_presence_nonce_receipt_params(
            PresenceNonceReceiptParamsOverrides {
                accepted_form: Some(accepted),
            },
        ))
        .expect("matching form decodes cleanly");
    let digest_a = nonce
        .keyed_digest(build_presence_nonce_keyed_digest_params(Default::default()))
        .expect("bounded context keyed_digest succeeds");
    let digest_b = nonce
        .keyed_digest(build_presence_nonce_keyed_digest_params(Default::default()))
        .expect("keyed_digest is deterministic");
    let digest_other_ctx = nonce
        .keyed_digest(build_presence_nonce_keyed_digest_params(
            PresenceNonceKeyedDigestParamsOverrides {
                context: Some(b"other-context"),
                ..Default::default()
            },
        ))
        .expect("alternate context keyed_digest succeeds");
    let digest_oversized = nonce.keyed_digest(build_presence_nonce_keyed_digest_params(
        PresenceNonceKeyedDigestParamsOverrides {
            context: Some(&oversized_context),
            ..Default::default()
        },
    ));
    let debug_text = format!("{nonce:?}");
    let display_text = format!("{nonce}");

    // Assert
    assert_eq!(
        single_use_form,
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 105,
        }
    );
    assert_eq!(
        wrong_form_res,
        Err(IpcDeclarationError::ReceiptFormMismatch {
            domain: IpcDeclarationDomain::PresenceNonceForm,
        })
    );
    assert_eq!(decoded, expected_view);
    assert_eq!(digest_a, digest_b);
    assert_ne!(digest_a, digest_other_ctx);
    assert_eq!(
        digest_oversized,
        Err(IpcDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES,
        })
    );
    assert!(!debug_text.contains("SECRET_NONCE_MARKER"));
    assert!(!display_text.contains("SECRET_NONCE_MARKER"));
} // presence_nonce_decode_keyed_digest_and_form_only_formatting

/// Covers: XA-02, XA-09, BRANCH-PRESENCE-NONCE-COMMIT-MODE-REFUSED, BRANCH-PRESENCE-NONCE-COMMIT-SUCCESS, BRANCH-PRESENCE-NONCE-COMMIT-ERROR-SOURCE, BRANCH-PRESENCE-NONCE-DEBUG-DISPLAY-FORM-ONLY
/// Contract: SingleUsePresenceNonce::commit refuses HolderAssistedGrantEmission preserving the unconsumed nonce intact with Error::source() pointing to reason, then commits cleanly under OutputEmission and DurableStoreCustody.
/// Arrange: two identical SingleUsePresenceNonce instances built from identical constructor params.
/// Act: attempt commit(HolderAssistedGrantEmission) on the first, inspect error reason/source/Debug/Display, recover via into_unconsumed, compare via ConstantTimeEq with the second, and commit both under OutputEmission and DurableStoreCustody.
/// Assert: exact PresenceNonceCommitModeRefused reason and Error::source, constant-time equality with intact peer, form-only error formatting, and successful single commit outcomes.
#[test]
fn presence_nonce_commit_refuses_grant_mode_recovers_and_commits_once() {
    // Arrange
    let first = build_single_use_presence_nonce(Default::default());
    let peer = build_single_use_presence_nonce(Default::default());
    let expected_view = first
        .decode_receipt(build_presence_nonce_receipt_params(
            PresenceNonceReceiptParamsOverrides {
                accepted_form: Some(first.form_descriptor()),
            },
        ))
        .expect("seed nonce decodes cleanly");

    // Act
    let commit_err = first
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        })
        .expect_err("HolderAssistedGrantEmission is refused on public presence nonce");
    let reason = commit_err.reason().clone();
    let source_err = commit_err
        .source()
        .expect("commit error exposes underlying IpcDeclarationError source")
        .downcast_ref::<IpcDeclarationError>()
        .cloned();
    let err_debug = format!("{commit_err:?}");
    let err_display = format!("{commit_err}");
    let recovered = commit_err.into_unconsumed();
    let equal_after_recovery = bool::from(recovered.ct_eq(&peer));
    let output_outcome = recovered
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered nonce commits under OutputEmission");
    let custody_outcome = peer
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .expect("peer nonce commits under DurableStoreCustody");

    // Assert
    assert_eq!(
        reason,
        IpcDeclarationError::PresenceNonceCommitModeRefused {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        }
    );
    assert_eq!(source_err, Some(reason));
    assert!(err_debug.contains("SingleUsePresenceNonceCommitError"));
    assert!(err_display.contains("holder_assisted_grant_emission"));
    assert!(equal_after_recovery);
    assert_eq!(output_outcome.view, expected_view);
    assert_eq!(
        output_outcome.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        custody_outcome.commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
} // presence_nonce_commit_refuses_grant_mode_recovers_and_commits_once

/// Covers: XA-01, XA-02, BRANCH-PRESENCE-NONCE-DECODE-RAW-REFUSALS
/// Contract: SingleUsePresenceNonce::decode_raw_bytes refuses empty, unknown version, truncated, and trailing slices with exact typed errors.
/// Arrange: valid nonce form descriptor and raw slices for empty, unknown version, truncated, and trailing bytes.
/// Act: invoke SingleUsePresenceNonce::decode_raw_bytes on each slice.
/// Assert: exact EmptyEncodedBytes, UnsupportedEncodingVersion, TruncatedEncoding, and TrailingBytes errors.
#[test]
fn presence_nonce_decode_raw_bytes_reports_exact_wire_errors() {
    // Arrange
    let form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let bad_ver = vec![9_u8; 105];
    let truncated = vec![1_u8; 104];
    let trailing = vec![1_u8; 106];

    // Act & Assert
    assert_eq!(
        SingleUsePresenceNonce::decode_raw_bytes(build_raw_presence_nonce_decode_params(
            &[],
            RawPresenceNonceDecodeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(IpcDeclarationError::EmptyEncodedBytes)
    );
    assert_eq!(
        SingleUsePresenceNonce::decode_raw_bytes(build_raw_presence_nonce_decode_params(
            &bad_ver,
            RawPresenceNonceDecodeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(IpcDeclarationError::UnsupportedEncodingVersion { version_tag: 9 })
    );
    assert_eq!(
        SingleUsePresenceNonce::decode_raw_bytes(build_raw_presence_nonce_decode_params(
            &truncated,
            RawPresenceNonceDecodeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: 105,
            actual_bytes: 104,
        })
    );
    assert_eq!(
        SingleUsePresenceNonce::decode_raw_bytes(build_raw_presence_nonce_decode_params(
            &trailing,
            RawPresenceNonceDecodeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(IpcDeclarationError::TrailingBytes {
            expected_bytes: 105,
            actual_bytes: 106,
        })
    );
} // presence_nonce_decode_raw_bytes_reports_exact_wire_errors
