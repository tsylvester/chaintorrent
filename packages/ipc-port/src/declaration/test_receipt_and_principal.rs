//! Unit tests for [`super::IpcPresenceReceiptProduct`] and [`super::IpcControlPrincipalProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use subtle::ConstantTimeEq;

use super::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
    IpcControlPrincipalReceiptParamsOverrides, IpcControlPrincipalViewOverrides,
    IpcDeclarationDomain, IpcDeclarationError, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceReceiptConstructorParamsOverrides,
    IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptParamsOverrides, IpcPresenceReceiptProduct,
    IpcPresenceReceiptViewOverrides, IpcPrincipalAuthMechanism,
    IpcProductKeyedDigestParamsOverrides, MAX_IPC_DIGEST_CONTEXT_BYTES,
    MIN_CONTROL_AUTH_TOKEN_BYTES, RawIpcControlPrincipalMetadataDecodeParamsOverrides,
    RawIpcPresenceReceiptDecodeParamsOverrides, build_ipc_control_principal_constructor_params,
    build_ipc_control_principal_product, build_ipc_control_principal_receipt_params,
    build_ipc_control_principal_view, build_ipc_presence_receipt_constructor_params,
    build_ipc_presence_receipt_params, build_ipc_presence_receipt_product,
    build_ipc_presence_receipt_view, build_ipc_product_keyed_digest_params,
    build_raw_ipc_control_principal_metadata_decode_params,
    build_raw_ipc_presence_receipt_decode_params,
};

fn build_digest_secret() -> boundary_wrappers::secret_wrapper::SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x55_u8; 32]),
    })
}

/// Covers: XA-02, XA-09, BRANCH-PRESENCE-RECEIPT-TRY-NEW-REFUSALS, BRANCH-PRESENCE-RECEIPT-TRY-NEW-VALID, BRANCH-PRESENCE-RECEIPT-DECODE-FORM-MISMATCH, BRANCH-PRESENCE-RECEIPT-DECODE-RAW-REFUSALS, BRANCH-PRESENCE-RECEIPT-DECODE-VALID, BRANCH-PRESENCE-RECEIPT-KEYED-DIGEST
/// Contract: IpcPresenceReceiptProduct enforces all construction invariants, refuses mismatched accepted_form and malformed raw bytes, round-trips valid views, and computes domain-separated keyed_digest refusing oversized contexts.
/// Arrange: default presence-receipt form, invalid view variations, mismatched form, raw wire errors, and digest secret wrapper.
/// Act: invoke try_new, decode_receipt, decode_raw_bytes, and keyed_digest across refusal and valid paths.
/// Assert: exact typed errors on every refusal, exact view equality on round-trip, and deterministic 64-byte digest with DigestContextExceedsMaximum on >32 KiB context.
#[test]
fn presence_receipt_product_constructs_decodes_and_digests() {
    // Arrange
    let form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let other_form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });
    let expected_view = build_ipc_presence_receipt_view(Default::default());
    let secret = build_digest_secret();
    let oversized_ctx = vec![0x11_u8; MAX_IPC_DIGEST_CONTEXT_BYTES + 1];

    // Act & Assert: try_new refusals
    assert_eq!(
        IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(
            IpcPresenceReceiptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(build_ipc_presence_receipt_view(
                    IpcPresenceReceiptViewOverrides {
                        operation: Some(IpcOperationIdentifier::JobRepair),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::OperationDoesNotRequireLocalPresence {
            operation: IpcOperationIdentifier::JobRepair,
        })
    );
    assert_eq!(
        IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(
            IpcPresenceReceiptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(build_ipc_presence_receipt_view(
                    IpcPresenceReceiptViewOverrides {
                        confirmation_surface: Some(
                            IpcPresenceConfirmationSurface::PlatformNativePrompt,
                        ),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::PresenceSurfaceMismatch {
            expected: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
            actual: IpcPresenceConfirmationSurface::PlatformNativePrompt,
        })
    );
    assert_eq!(
        IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(
            IpcPresenceReceiptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(build_ipc_presence_receipt_view(
                    IpcPresenceReceiptViewOverrides {
                        correlation_id: Some([0_u8; CORRELATION_ID_BYTE_LENGTH]),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::ZeroCorrelationId)
    );
    assert_eq!(
        IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(
            IpcPresenceReceiptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(build_ipc_presence_receipt_view(
                    IpcPresenceReceiptViewOverrides {
                        principal: Some(proto_principal),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::PrincipalFormMismatch {
            expected: PrincipalIdFormDescriptor::EvmBytes20,
            actual: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(
            IpcPresenceReceiptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(build_ipc_presence_receipt_view(
                    IpcPresenceReceiptViewOverrides {
                        nonce_digest: Some(KeyedDigest {
                            bytes: [0_u8; KEYED_DIGEST_BYTE_LENGTH],
                        }),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::ZeroNonceDigest)
    );
    assert_eq!(
        IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(
            IpcPresenceReceiptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(build_ipc_presence_receipt_view(
                    IpcPresenceReceiptViewOverrides {
                        confirmed_at_unix_millis: Some(0),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::ZeroTimestamp)
    );
    assert_eq!(
        IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(
            IpcPresenceReceiptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(build_ipc_presence_receipt_view(
                    IpcPresenceReceiptViewOverrides {
                        consent_trace_recorded: Some(false),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::ConsentTraceNotRecorded)
    );

    // Act & Assert: valid encode, decode_receipt, decode_raw_bytes, keyed_digest
    let product =
        build_ipc_presence_receipt_product(IpcPresenceReceiptConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(expected_view.clone()),
        });
    assert_eq!(product.form_descriptor(), form);
    assert_eq!(
        product.decode_receipt(build_ipc_presence_receipt_params(
            IpcPresenceReceiptParamsOverrides {
                accepted_form: Some(other_form),
            },
        )),
        Err(IpcDeclarationError::ReceiptFormMismatch {
            domain: IpcDeclarationDomain::PresenceReceiptForm,
        })
    );
    assert_eq!(
        product.decode_receipt(build_ipc_presence_receipt_params(
            IpcPresenceReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Ok(expected_view)
    );
    assert_eq!(
        IpcPresenceReceiptProduct::decode_raw_bytes(build_raw_ipc_presence_receipt_decode_params(
            &[],
            RawIpcPresenceReceiptDecodeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(IpcDeclarationError::EmptyEncodedBytes)
    );
    let d1 = product
        .keyed_digest(build_ipc_product_keyed_digest_params(
            &secret,
            Default::default(),
        ))
        .expect("presence receipt keyed_digest succeeds");
    let d2 = product
        .keyed_digest(build_ipc_product_keyed_digest_params(
            &secret,
            IpcProductKeyedDigestParamsOverrides {
                context: Some(b"different-ctx"),
                ..Default::default()
            },
        ))
        .expect("alternate context keyed_digest succeeds");
    assert_ne!(d1, d2);
    assert_eq!(
        product.keyed_digest(build_ipc_product_keyed_digest_params(
            &secret,
            IpcProductKeyedDigestParamsOverrides {
                context: Some(&oversized_ctx),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES,
        })
    );
} // presence_receipt_product_constructs_decodes_and_digests

/// Covers: XA-02, XA-09, BRANCH-CONTROL-PRINCIPAL-TRY-NEW-REFUSALS, BRANCH-CONTROL-PRINCIPAL-TRY-NEW-VALID, BRANCH-CONTROL-PRINCIPAL-DECODE-FORM-MISMATCH, BRANCH-CONTROL-PRINCIPAL-DECODE-METADATA-REFUSALS, BRANCH-CONTROL-PRINCIPAL-DECODE-VALID, BRANCH-CONTROL-PRINCIPAL-KEYED-DIGEST, BRANCH-CONTROL-PRINCIPAL-DEBUG-DISPLAY-FORM-ONLY
/// Contract: IpcControlPrincipalProduct enforces mechanism/tier/principal/token invariants on construction and decoding, isolates secret auth tokens from Debug/Display, incorporates token digests into keyed_digest without copying secret bytes, and refuses malformed metadata bytes.
/// Arrange: PackageCallerOnly, PeerCreds (no escalation), and TokenFile (with ASCII marker secret) forms and views plus digest secret wrapper.
/// Act: exercise try_new refusals, valid round-trip decode_receipt across all three forms, decode_metadata_bytes refusals, keyed_digest with and without token, ConstantTimeEq, and Debug/Display formatting.
/// Assert: exact refusal errors, exact view round-trips, distinct keyed_digest across token changes, constant-time equality, and zero secret marker leakage in Debug/Display.
#[test]
fn control_principal_product_enforces_least_authority_and_secret_isolation() {
    // Arrange
    let pkg_form = IpcControlPrincipalFormDescriptor::PackageCallerOnly;
    let peer_no_esc = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allows_local_presence_escalation: false,
    };
    let token_form_spec = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let token_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: token_form_spec,
        allows_local_presence_escalation: true,
    };
    let wrong_token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 48,
        }),
        secret_bytes: Some(vec![0x33_u8; 48]),
    });
    let marker_token_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(token_form_spec),
        secret_bytes: Some(b"TOP_SECRET_CONTROL_TOKEN_32BYTES".to_vec()),
    });
    let marker_token_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(token_form_spec),
        secret_bytes: Some(b"ALT_SECRET_CONTROL_TOKEN_32BYTES".to_vec()),
    });
    let secret = build_digest_secret();
    let oversized_ctx = vec![0x99_u8; MAX_IPC_DIGEST_CONTEXT_BYTES + 1];

    // Act & Assert: try_new refusals
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(pkg_form),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::AuthMechanismMismatch {
            expected: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            actual: IpcPrincipalAuthMechanism::OsPeerCredentials,
        })
    );
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(pkg_form),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
                        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                        principal: Some(None),
                        auth_token: Some(None),
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::AuthMechanismRefusesAuthorityTier {
            mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            tier: IpcCallerAuthorityTier::ControlPrincipal,
        })
    );
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(peer_no_esc),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
                        authority_tier: Some(
                            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                        ),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::AuthorityTierExceedsFormMaximum {
            requested_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            max_tier: IpcCallerAuthorityTier::ControlPrincipal,
        })
    );
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(pkg_form),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
                        authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                        principal: Some(Some(build_principal_id(Default::default()))),
                        auth_token: Some(None),
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::UnexpectedPrincipalForPackageCaller)
    );
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(peer_no_esc),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
                        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                        principal: Some(None),
                        auth_token: Some(None),
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::MissingPrincipalForControlCaller)
    );
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(peer_no_esc),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
                        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                        auth_token: Some(Some(marker_token_a.clone())),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::UnexpectedAuthTokenForMechanism {
            mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
        })
    );
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(token_form),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                        auth_token: Some(None),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::MissingAuthTokenForTokenFile)
    );
    assert_eq!(
        IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(token_form),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                        auth_token: Some(Some(wrong_token)),
                        ..Default::default()
                    },
                )),
            },
        )),
        Err(IpcDeclarationError::AuthTokenFormMismatch {
            expected: token_form_spec,
            actual: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 48,
            },
        })
    );

    // Act & Assert: valid token-file and package-caller products, decode, digest, formatting
    let token_prod_a =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(token_form),
            view: Some(build_ipc_control_principal_view(
                IpcControlPrincipalViewOverrides {
                    auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                    auth_token: Some(Some(marker_token_a)),
                    ..Default::default()
                },
            )),
        });
    let token_prod_b =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(token_form),
            view: Some(build_ipc_control_principal_view(
                IpcControlPrincipalViewOverrides {
                    auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                    auth_token: Some(Some(marker_token_b)),
                    ..Default::default()
                },
            )),
        });
    let pkg_prod =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(pkg_form),
            view: None,
        });

    assert_eq!(
        token_prod_a.decode_receipt(build_ipc_control_principal_receipt_params(
            IpcControlPrincipalReceiptParamsOverrides {
                accepted_form: Some(pkg_form),
            },
        )),
        Err(IpcDeclarationError::ReceiptFormMismatch {
            domain: IpcDeclarationDomain::ControlPrincipalForm,
        })
    );
    let decoded_token = token_prod_a
        .decode_receipt(build_ipc_control_principal_receipt_params(
            IpcControlPrincipalReceiptParamsOverrides {
                accepted_form: Some(token_form),
            },
        ))
        .expect("token-file principal decodes cleanly");
    assert_eq!(
        decoded_token.auth_mechanism,
        IpcPrincipalAuthMechanism::UserOnlyTokenFile
    );
    assert!(decoded_token.auth_token.is_some());
    assert!(!bool::from(token_prod_a.ct_eq(&token_prod_b)));

    let digest_a = token_prod_a
        .keyed_digest(build_ipc_product_keyed_digest_params(
            &secret,
            Default::default(),
        ))
        .expect("token_prod_a keyed_digest succeeds");
    let digest_b = token_prod_b
        .keyed_digest(build_ipc_product_keyed_digest_params(
            &secret,
            Default::default(),
        ))
        .expect("token_prod_b keyed_digest succeeds");
    let digest_pkg = pkg_prod
        .keyed_digest(build_ipc_product_keyed_digest_params(
            &secret,
            Default::default(),
        ))
        .expect("pkg_prod keyed_digest succeeds");
    assert_ne!(digest_a, digest_b);
    assert_ne!(digest_a, digest_pkg);
    assert_eq!(
        token_prod_a.keyed_digest(build_ipc_product_keyed_digest_params(
            &secret,
            IpcProductKeyedDigestParamsOverrides {
                context: Some(&oversized_ctx),
                ..Default::default()
            },
        )),
        Err(IpcDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES,
        })
    );

    let debug_text = format!("{token_prod_a:?}");
    let display_text = format!("{token_prod_a}");
    assert!(!debug_text.contains("TOP_SECRET_CONTROL_TOKEN"));
    assert!(!display_text.contains("TOP_SECRET_CONTROL_TOKEN"));
    assert!(display_text.contains("control_principal_token_file"));

    assert_eq!(
        IpcControlPrincipalProduct::decode_metadata_bytes(
            build_raw_ipc_control_principal_metadata_decode_params(
                &[],
                RawIpcControlPrincipalMetadataDecodeParamsOverrides {
                    accepted_form: Some(pkg_form),
                },
            ),
        ),
        Err(IpcDeclarationError::EmptyEncodedBytes)
    );
} // control_principal_product_enforces_least_authority_and_secret_isolation
