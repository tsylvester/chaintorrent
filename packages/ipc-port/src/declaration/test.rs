//! Persisted regression-fixture replay and deterministic seeded `proptest` form-conformance and malformed-encoding verification for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::{
    CONTROL_PRINCIPAL_REGRESSION_FIXTURES, FRAME_ENVELOPE_REGRESSION_FIXTURES,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
    IpcControlPrincipalReceiptParamsOverrides, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct,
    IpcFrameEnvelopeReceiptParamsOverrides, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor,
    IpcPresenceReceiptParamsOverrides, IpcPresenceReceiptProduct, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_INBOUND_QUEUE_DEPTH, MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
    MIN_PRESENCE_NONCE_BYTES, PRESENCE_NONCE_REGRESSION_FIXTURES,
    PRESENCE_RECEIPT_REGRESSION_FIXTURES, PresenceNonceReceiptParamsOverrides,
    RawIpcControlPrincipalMetadataDecodeParamsOverrides, RawIpcFrameEnvelopeDecodeParamsOverrides,
    RawIpcPresenceReceiptDecodeParamsOverrides, RawPresenceNonceDecodeParamsOverrides,
    SingleUsePresenceNonce, arb_ipc_control_principal_product, arb_ipc_endpoint_label,
    arb_ipc_frame_envelope_product, arb_ipc_presence_receipt_product,
    arb_malformed_control_principal_metadata_bytes, arb_malformed_frame_envelope_bytes,
    arb_malformed_ipc_control_principal_product, arb_malformed_ipc_frame_envelope_product,
    arb_malformed_ipc_presence_receipt_product, arb_malformed_presence_nonce_bytes,
    arb_malformed_presence_receipt_bytes, arb_malformed_single_use_presence_nonce,
    arb_single_use_presence_nonce, build_ipc_control_principal_receipt_params,
    build_ipc_frame_envelope_receipt_params, build_ipc_presence_receipt_params,
    build_presence_nonce_receipt_params, build_raw_ipc_control_principal_metadata_decode_params,
    build_raw_ipc_frame_envelope_decode_params, build_raw_ipc_presence_receipt_decode_params,
    build_raw_presence_nonce_decode_params,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

fn deterministic_runner(seed: [u8; 32]) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 24,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    )
}

/// Covers: XA-01, XA-02, XA-09, BRANCH-PRESENCE-NONCE-DECODE-VALID, BRANCH-PRESENCE-NONCE-DECODE-RAW-REFUSALS, BRANCH-PRESENCE-NONCE-COMMIT-SUCCESS
/// Contract: persisted regression fixtures fail decode_raw_bytes ahead of seeded generation; every valid seeded SingleUsePresenceNonce round-trips via decode_receipt and commits once; every malformed sample fails decode_receipt and decode_raw_bytes.
/// Arrange: default nonce form descriptor, persisted PRESENCE_NONCE_REGRESSION_FIXTURES, and deterministic TestRunner instances over arb_single_use_presence_nonce and malformed generators.
/// Act: replay regression fixtures first, then generate and verify valid and malformed nonce samples.
/// Assert: all regression fixtures return Err, all valid seeded nonces decode and commit cleanly, and all malformed samples return Err.
#[test]
fn presence_nonce_regression_replay_and_seeded_form_conformance() {
    // Arrange
    let form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let mut valid_runner = deterministic_runner([0x11_u8; 32]);
    let mut malformed_runner = deterministic_runner([0x22_u8; 32]);
    let valid_strat = arb_single_use_presence_nonce();
    let malformed_bytes_strat = arb_malformed_presence_nonce_bytes(form);
    let malformed_product_strat = arb_malformed_single_use_presence_nonce(form);

    // Act & Assert
    for fixture in PRESENCE_NONCE_REGRESSION_FIXTURES {
        let decoded =
            SingleUsePresenceNonce::decode_raw_bytes(build_raw_presence_nonce_decode_params(
                fixture,
                RawPresenceNonceDecodeParamsOverrides {
                    accepted_form: Some(form),
                },
            ));
        assert!(decoded.is_err());
    }

    for _ in 0..24 {
        let nonce = valid_strat
            .new_tree(&mut valid_runner)
            .expect("valid strategy generates tree")
            .current();
        let accepted_form = nonce.form_descriptor();
        let decoded = nonce
            .decode_receipt(build_presence_nonce_receipt_params(
                PresenceNonceReceiptParamsOverrides {
                    accepted_form: Some(accepted_form),
                },
            ))
            .expect("valid nonce decodes under its own form");
        let outcome = nonce
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .expect("valid nonce commits under DurableStoreCustody");
        assert_eq!(outcome.view, decoded);
    }

    for _ in 0..24 {
        let bad_bytes = malformed_bytes_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed bytes strategy generates tree")
            .current();
        assert!(
            SingleUsePresenceNonce::decode_raw_bytes(build_raw_presence_nonce_decode_params(
                &bad_bytes,
                RawPresenceNonceDecodeParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .is_err()
        );
        let bad_product = malformed_product_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed product strategy generates tree")
            .current();
        assert!(
            bad_product
                .decode_receipt(build_presence_nonce_receipt_params(
                    PresenceNonceReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_err()
        );
    }
} // presence_nonce_regression_replay_and_seeded_form_conformance

/// Covers: XA-01, XA-02, XA-09, BRANCH-PRESENCE-RECEIPT-DECODE-VALID, BRANCH-PRESENCE-RECEIPT-DECODE-RAW-REFUSALS
/// Contract: persisted presence-receipt regression fixtures fail decode_raw_bytes ahead of seeded generation; every valid seeded receipt round-trips and every malformed receipt fails decode_receipt and decode_raw_bytes.
/// Arrange: receipt form descriptor, PRESENCE_RECEIPT_REGRESSION_FIXTURES, and deterministic TestRunner instances.
/// Act: replay regression fixtures, then decode valid and malformed seeded samples.
/// Assert: all regression fixtures fail, all valid samples round-trip cleanly, and all malformed samples fail.
#[test]
fn presence_receipt_regression_replay_and_seeded_form_conformance() {
    // Arrange
    let form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let mut valid_runner = deterministic_runner([0x33_u8; 32]);
    let mut malformed_runner = deterministic_runner([0x44_u8; 32]);
    let valid_strat = arb_ipc_presence_receipt_product();
    let malformed_bytes_strat = arb_malformed_presence_receipt_bytes(form);
    let malformed_product_strat = arb_malformed_ipc_presence_receipt_product(form);

    // Act & Assert
    for fixture in PRESENCE_RECEIPT_REGRESSION_FIXTURES {
        assert!(
            IpcPresenceReceiptProduct::decode_raw_bytes(
                build_raw_ipc_presence_receipt_decode_params(
                    fixture,
                    RawIpcPresenceReceiptDecodeParamsOverrides {
                        accepted_form: Some(form),
                    },
                ),
            )
            .is_err()
        );
    }

    for _ in 0..24 {
        let receipt = valid_strat
            .new_tree(&mut valid_runner)
            .expect("valid receipt strategy generates tree")
            .current();
        let accepted_form = receipt.form_descriptor();
        let view = receipt
            .decode_receipt(build_ipc_presence_receipt_params(
                IpcPresenceReceiptParamsOverrides {
                    accepted_form: Some(accepted_form),
                },
            ))
            .expect("valid presence receipt decodes cleanly");
        assert!(view.consent_trace_recorded);
        assert!(view.operation.requires_local_presence());
    }

    for _ in 0..24 {
        let bad_bytes = malformed_bytes_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed receipt bytes strategy generates tree")
            .current();
        assert!(
            IpcPresenceReceiptProduct::decode_raw_bytes(
                build_raw_ipc_presence_receipt_decode_params(
                    &bad_bytes,
                    RawIpcPresenceReceiptDecodeParamsOverrides {
                        accepted_form: Some(form),
                    },
                ),
            )
            .is_err()
        );
        let bad_product = malformed_product_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed receipt product strategy generates tree")
            .current();
        assert!(
            bad_product
                .decode_receipt(build_ipc_presence_receipt_params(
                    IpcPresenceReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_err()
        );
    }
} // presence_receipt_regression_replay_and_seeded_form_conformance

/// Covers: XA-01, XA-02, XA-09, BRANCH-CONTROL-PRINCIPAL-DECODE-VALID, BRANCH-CONTROL-PRINCIPAL-DECODE-METADATA-REFUSALS
/// Contract: persisted control-principal regression fixtures fail decode_metadata_bytes ahead of seeded generation; every valid seeded principal decodes via decode_receipt and every malformed sample fails decode_receipt and decode_metadata_bytes.
/// Arrange: token-file control-principal form descriptor, CONTROL_PRINCIPAL_REGRESSION_FIXTURES, and deterministic TestRunner instances.
/// Act: replay regression fixtures, then decode valid and malformed seeded control-principal samples.
/// Assert: all regression fixtures fail, all valid seeded samples decode consistently with their form descriptor, and all malformed samples fail.
#[test]
fn control_principal_regression_replay_and_seeded_form_conformance() {
    // Arrange
    let form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
        },
        allows_local_presence_escalation: true,
    };
    let mut valid_runner = deterministic_runner([0x55_u8; 32]);
    let mut malformed_runner = deterministic_runner([0x66_u8; 32]);
    let valid_strat = arb_ipc_control_principal_product();
    let malformed_bytes_strat = arb_malformed_control_principal_metadata_bytes(form);
    let malformed_product_strat = arb_malformed_ipc_control_principal_product(form);

    // Act & Assert
    for fixture in CONTROL_PRINCIPAL_REGRESSION_FIXTURES {
        assert!(
            IpcControlPrincipalProduct::decode_metadata_bytes(
                build_raw_ipc_control_principal_metadata_decode_params(
                    fixture,
                    RawIpcControlPrincipalMetadataDecodeParamsOverrides {
                        accepted_form: Some(form),
                    },
                ),
            )
            .is_err()
        );
    }

    for _ in 0..24 {
        let product = valid_strat
            .new_tree(&mut valid_runner)
            .expect("valid principal strategy generates tree")
            .current();
        let accepted_form = product.form_descriptor();
        let view = product
            .decode_receipt(build_ipc_control_principal_receipt_params(
                IpcControlPrincipalReceiptParamsOverrides {
                    accepted_form: Some(accepted_form),
                },
            ))
            .expect("valid control principal decodes cleanly");
        assert_eq!(view.auth_mechanism, accepted_form.auth_mechanism());
        assert_eq!(
            view.auth_token.is_some(),
            accepted_form.auth_mechanism().requires_secret_token()
        );
    }

    for _ in 0..24 {
        let bad_bytes = malformed_bytes_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed metadata bytes strategy generates tree")
            .current();
        assert!(
            IpcControlPrincipalProduct::decode_metadata_bytes(
                build_raw_ipc_control_principal_metadata_decode_params(
                    &bad_bytes,
                    RawIpcControlPrincipalMetadataDecodeParamsOverrides {
                        accepted_form: Some(form),
                    },
                ),
            )
            .is_err()
        );
        let bad_product = malformed_product_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed principal product strategy generates tree")
            .current();
        assert!(
            bad_product
                .decode_receipt(build_ipc_control_principal_receipt_params(
                    IpcControlPrincipalReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_err()
        );
    }
} // control_principal_regression_replay_and_seeded_form_conformance

/// Covers: XA-01, XA-02, XA-09, BRANCH-FRAME-ENVELOPE-DECODE-VALID, BRANCH-FRAME-ENVELOPE-DECODE-RAW-MALFORMED, BRANCH-ENDPOINT-LABEL-VALID
/// Contract: persisted frame-envelope regression fixtures fail decode_raw_bytes ahead of seeded generation; every valid seeded envelope and endpoint label passes verification; every malformed frame sample fails.
/// Arrange: bounded frame-envelope form descriptor at MIN_PRE_PARSE_FRAME_BYTES, FRAME_ENVELOPE_REGRESSION_FIXTURES, and deterministic TestRunner instances.
/// Act: replay regression fixtures, then decode valid and malformed seeded frame envelopes and generate endpoint labels.
/// Assert: all regression fixtures fail, all valid frames and endpoint labels verify cleanly, and all malformed frame samples fail.
#[test]
fn frame_envelope_regression_replay_and_seeded_form_conformance() {
    // Arrange
    let form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
        },
        authority_tier: super::IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: true,
    };
    let mut valid_runner = deterministic_runner([0x77_u8; 32]);
    let mut malformed_runner = deterministic_runner([0x88_u8; 32]);
    let valid_strat = arb_ipc_frame_envelope_product();
    let label_strat = arb_ipc_endpoint_label();
    let malformed_bytes_strat = arb_malformed_frame_envelope_bytes(form);
    let malformed_product_strat = arb_malformed_ipc_frame_envelope_product(form);

    // Act & Assert
    for fixture in FRAME_ENVELOPE_REGRESSION_FIXTURES {
        assert!(
            IpcFrameEnvelopeProduct::decode_raw_bytes(build_raw_ipc_frame_envelope_decode_params(
                fixture,
                RawIpcFrameEnvelopeDecodeParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .is_err()
        );
    }

    for _ in 0..24 {
        let envelope = valid_strat
            .new_tree(&mut valid_runner)
            .expect("valid frame envelope strategy generates tree")
            .current();
        let accepted_form = envelope.form_descriptor();
        let view = envelope
            .decode_receipt(build_ipc_frame_envelope_receipt_params(
                IpcFrameEnvelopeReceiptParamsOverrides {
                    accepted_form: Some(accepted_form),
                },
            ))
            .expect("valid frame envelope decodes cleanly");
        assert_eq!(view.direction, accepted_form.direction());
        assert_eq!(
            view.idempotency_key.is_some(),
            accepted_form.requires_idempotency_key()
        );
        let label = label_strat
            .new_tree(&mut valid_runner)
            .expect("valid endpoint label strategy generates tree")
            .current();
        assert!(!label.as_str().is_empty());
    }

    for _ in 0..24 {
        let bad_bytes = malformed_bytes_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed frame bytes strategy generates tree")
            .current();
        assert!(
            IpcFrameEnvelopeProduct::decode_raw_bytes(build_raw_ipc_frame_envelope_decode_params(
                &bad_bytes,
                RawIpcFrameEnvelopeDecodeParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .is_err()
        );
        let bad_product = malformed_product_strat
            .new_tree(&mut malformed_runner)
            .expect("malformed frame product strategy generates tree")
            .current();
        assert!(
            bad_product
                .decode_receipt(build_ipc_frame_envelope_receipt_params(
                    IpcFrameEnvelopeReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_err()
        );
    }
} // frame_envelope_regression_replay_and_seeded_form_conformance
