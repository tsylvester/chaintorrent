//! Coverage-guided `libfuzzer-sys` fuzz target for `ipc_port::declaration` untrusted intakes (`XA-01`, `XA-02`, `XA-09`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60` (bounded per-input length and run duration).

#![no_main]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
    IpcControlPrincipalReceiptParams, IpcCrossSlotRelation, IpcDeclarationDomain,
    IpcEncodingVersion, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams, IpcIdentifier,
    IpcInheritedPropertyKind, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptParams,
    IpcPresenceReceiptProduct, IpcPrincipalAuthMechanism, IpcSlotIdentifier,
    IpcSupplyChainThreatKind, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_INBOUND_QUEUE_DEPTH,
    MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_PRESENCE_NONCE_BYTES,
    PresenceNonceReceiptParams, RawIpcControlPrincipalMetadataDecodeParams,
    RawIpcFrameEnvelopeDecodeParams, RawIpcPresenceReceiptDecodeParams,
    RawPresenceNonceDecodeParams, SingleUsePresenceNonce, arb_ipc_control_principal_product,
    arb_ipc_frame_envelope_product, arb_ipc_presence_receipt_product,
    arb_malformed_control_principal_metadata_bytes, arb_malformed_frame_envelope_bytes,
    arb_malformed_presence_nonce_bytes, arb_malformed_presence_receipt_bytes,
    arb_single_use_presence_nonce,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA7_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

macro_rules! check_closed_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
            }
        )*
    };
}

fn exercise_closed_identifiers(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                IpcDeclarationDomain,
                IpcIdentifier,
                IpcEncodingVersion,
                IpcFrameDirection,
                IpcCallerAuthorityTier,
                IpcPrincipalAuthMechanism,
                IpcPresenceConfirmationSurface,
                IpcOperationIdentifier,
                IpcSupplyChainThreatKind,
                IpcSlotIdentifier,
                IpcInheritedPropertyKind,
                IpcCrossSlotRelation,
            ]
        );
    }
    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                IpcDeclarationDomain,
                IpcIdentifier,
                IpcEncodingVersion,
                IpcFrameDirection,
                IpcCallerAuthorityTier,
                IpcPrincipalAuthMechanism,
                IpcPresenceConfirmationSurface,
                IpcOperationIdentifier,
                IpcSupplyChainThreatKind,
                IpcSlotIdentifier,
                IpcInheritedPropertyKind,
                IpcCrossSlotRelation,
            ]
        );
        if let Ok(label) = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
            label: text.to_owned(),
        }) {
            assert_eq!(label.as_str(), text);
        }
    }
}

fn exercise_raw_decoders(data: &[u8]) {
    let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let _ = SingleUsePresenceNonce::decode_raw_bytes(RawPresenceNonceDecodeParams {
        accepted_form: nonce_form,
        raw_bytes: data,
    });

    let receipt_form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let _ = IpcPresenceReceiptProduct::decode_raw_bytes(RawIpcPresenceReceiptDecodeParams {
        accepted_form: receipt_form,
        raw_bytes: data,
    });

    let principal_forms = [
        IpcControlPrincipalFormDescriptor::PackageCallerOnly,
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allows_local_presence_escalation: true,
        },
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            token_secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
            },
            allows_local_presence_escalation: true,
        },
    ];
    for form in principal_forms {
        let _ = IpcControlPrincipalProduct::decode_metadata_bytes(
            RawIpcControlPrincipalMetadataDecodeParams {
                accepted_form: form,
                raw_bytes: data,
            },
        );
    }

    let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
    };
    let envelope_forms = [
        IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound: bound,
            authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            requires_idempotency_key: false,
        },
        IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound: bound,
            authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            requires_idempotency_key: true,
        },
    ];
    for form in envelope_forms {
        let _ = IpcFrameEnvelopeProduct::decode_raw_bytes(RawIpcFrameEnvelopeDecodeParams {
            accepted_form: form,
            raw_bytes: data,
        });
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_single_use_presence_nonce().new_tree(&mut runner) {
        let nonce = tree.current();
        let form = nonce.form_descriptor();
        assert!(
            nonce
                .decode_receipt(PresenceNonceReceiptParams {
                    accepted_form: form,
                })
                .is_ok()
        );
        if let Ok(bad_tree) = arb_malformed_presence_nonce_bytes(form).new_tree(&mut runner) {
            assert!(
                SingleUsePresenceNonce::decode_raw_bytes(RawPresenceNonceDecodeParams {
                    accepted_form: form,
                    raw_bytes: &bad_tree.current(),
                })
                .is_err()
            );
        }
    }
    if let Ok(tree) = arb_ipc_presence_receipt_product().new_tree(&mut runner) {
        let receipt = tree.current();
        let form = receipt.form_descriptor();
        assert!(
            receipt
                .decode_receipt(IpcPresenceReceiptParams {
                    accepted_form: form,
                })
                .is_ok()
        );
        if let Ok(bad_tree) = arb_malformed_presence_receipt_bytes(form).new_tree(&mut runner) {
            assert!(
                IpcPresenceReceiptProduct::decode_raw_bytes(RawIpcPresenceReceiptDecodeParams {
                    accepted_form: form,
                    raw_bytes: &bad_tree.current(),
                })
                .is_err()
            );
        }
    }
    if let Ok(tree) = arb_ipc_control_principal_product().new_tree(&mut runner) {
        let principal = tree.current();
        let form = principal.form_descriptor();
        assert!(
            principal
                .decode_receipt(IpcControlPrincipalReceiptParams {
                    accepted_form: form,
                })
                .is_ok()
        );
        if let Ok(bad_tree) =
            arb_malformed_control_principal_metadata_bytes(form).new_tree(&mut runner)
        {
            assert!(
                IpcControlPrincipalProduct::decode_metadata_bytes(
                    RawIpcControlPrincipalMetadataDecodeParams {
                        accepted_form: form,
                        raw_bytes: &bad_tree.current(),
                    },
                )
                .is_err()
            );
        }
    }
    if let Ok(tree) = arb_ipc_frame_envelope_product().new_tree(&mut runner) {
        let env = tree.current();
        let form = env.form_descriptor();
        assert!(
            env.decode_receipt(IpcFrameEnvelopeReceiptParams {
                accepted_form: form,
            })
            .is_ok()
        );
        if let Ok(bad_tree) = arb_malformed_frame_envelope_bytes(form).new_tree(&mut runner) {
            assert!(
                IpcFrameEnvelopeProduct::decode_raw_bytes(RawIpcFrameEnvelopeDecodeParams {
                    accepted_form: form,
                    raw_bytes: &bad_tree.current(),
                })
                .is_err()
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_identifiers(bounded);
    exercise_raw_decoders(bounded);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
});
