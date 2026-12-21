//! Shared deterministic polling, closed-set form-descriptor constants, and fingerprint computation for [`super`] unit tests.

use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcFrameFingerprintParamsOverrides,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcProductKeyedDigestParamsOverrides,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRESENCE_NONCE_BYTES,
    PresenceNonceKeyedDigestParamsOverrides, build_ipc_frame_fingerprint_params,
    build_ipc_product_keyed_digest_params, build_presence_nonce_keyed_digest_params,
};
use crate::error::IpcError;
use crate::port::IpcInput;

use super::interface_contract::BoxedSendTestFuture;

pub(super) const TEST_OBSERVED_MILLIS: u64 = 1_700_000_005_000_u64;
pub(super) const TEST_ISSUED_MILLIS: u64 = 1_700_000_000_000_u64;
pub(super) const TEST_EXPIRES_MILLIS: u64 = 1_700_000_030_000_u64;

pub(super) fn poll_ready<T>(mut future: BoxedSendTestFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("deterministic port_substitute future must resolve immediately"),
    }
}

pub(super) const fn default_test_frame_bound() -> IpcFrameBoundFormDescriptor {
    IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 64,
    }
}

pub(super) const fn default_test_token_form() -> SecretFormDescriptor {
    SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    }
}

pub(super) const fn default_test_nonce_form() -> IpcPresenceNonceFormDescriptor {
    IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    }
}

pub(super) const fn default_test_receipt_form() -> IpcPresenceReceiptFormDescriptor {
    IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    }
}

pub(super) const fn default_package_inbound_form() -> IpcFrameEnvelopeFormDescriptor {
    IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: default_test_frame_bound(),
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    }
}

pub(super) const fn default_package_outbound_form() -> IpcFrameEnvelopeFormDescriptor {
    IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: default_test_frame_bound(),
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    }
}

pub(super) const fn default_token_file_principal_form() -> IpcControlPrincipalFormDescriptor {
    IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: default_test_token_form(),
        allows_local_presence_escalation: true,
    }
}

pub(super) fn compute_aligned_fingerprint(
    digest_key_wrapper: &SecretWrapper,
    input: &IpcInput,
) -> InputFingerprint {
    let key = digest_key_wrapper.expose_secret_bytes();
    let p_digest = input
        .caller_principal
        .keyed_digest(build_ipc_product_keyed_digest_params(
            digest_key_wrapper,
            IpcProductKeyedDigestParamsOverrides {
                digest_key: Some(key),
                context: Some(&[]),
            },
        ))
        .expect("caller principal digest");
    let mut digests = vec![p_digest];
    if let Some(ref nonce) = input.presence_nonce {
        let n_digest = nonce
            .keyed_digest(build_presence_nonce_keyed_digest_params(
                PresenceNonceKeyedDigestParamsOverrides {
                    digest_key: Some(key),
                    context: Some(&[]),
                },
            ))
            .expect("presence nonce digest");
        digests.push(n_digest);
    }
    input
        .inbound_frame
        .input_fingerprint(build_ipc_frame_fingerprint_params(
            IpcFrameFingerprintParamsOverrides {
                digest_key: Some(key),
                secret_digests: Some(&digests),
            },
        ))
        .expect("aligned input fingerprint")
}

pub(super) fn assert_error_and_recovery(
    case_name: &str,
    actual_error: IpcError,
    expected_error: IpcError,
) {
    assert_eq!(
        actual_error, expected_error,
        "{case_name}: whole outer IpcError"
    );
    assert_eq!(
        actual_error.into_unconsumed_inputs(),
        expected_error.into_unconsumed_inputs(),
        "{case_name}: extracted unconsumed inputs"
    );
}
